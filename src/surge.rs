//! Read-only adapter for Surge Mac's local CLI.

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashSet},
    io::Read,
    net::IpAddr,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{host, score::Geo};

pub const DEFAULT_CLI: &str = "/Applications/Surge.app/Contents/Applications/surge-cli";
pub type DnsCache = BTreeMap<String, BTreeSet<IpAddr>>;

#[derive(Debug)]
pub struct Traffic {
    pub host: String,
    pub hits: u64,
    pub bytes: u64,
}

pub struct Surge<'a>(pub &'a Path);

impl Surge<'_> {
    fn query(&self, args: &[&str]) -> Result<Value> {
        let mut child = Command::new(self.0)
            .arg("--raw")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("无法运行 {}", self.0.display()))?;

        // A request dump can be larger than a pipe buffer. Drain while waiting for exit.
        let mut stdout = child.stdout.take().context("missing CLI stdout")?;
        let reader = thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).map(|_| bytes)
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("surge-cli {} 超时", args[0]);
            }
            thread::sleep(Duration::from_millis(5));
        }
        let output = reader
            .join()
            .map_err(|_| anyhow::anyhow!("读取 Surge 输出失败"))??;
        ensure!(
            child.wait()?.success(),
            "surge-cli {} 失败，请确认 Surge 正在运行",
            args[0]
        );
        let data: Value = serde_json::from_slice(&output).context("Surge 返回了无效 JSON")?;
        ensure!(
            data.is_object()
                && (data["error"].is_null() || data["error"] == "" || data["error"] == false),
            "Surge 查询失败"
        );
        Ok(data)
    }

    pub fn traffic(&self, marks: &[String]) -> Result<Vec<Traffic>> {
        aggregate(&self.query(&["dump", "request"])?, marks)
    }

    pub fn dns(&self, now: f64, traffic: &[Traffic]) -> Result<DnsCache> {
        dns_cache(&self.query(&["dump", "dns"])?, now, traffic)
    }

    pub fn geo(&self, ip: IpAddr) -> Result<Geo> {
        parse_geo(ip, &self.query(&["geoip", &ip.to_string()])?)
    }
}

fn text<'a>(row: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .filter_map(|k| row[k].as_str())
        .map(str::trim)
        .find(|s| !s.is_empty())
}

fn proxied_final(row: &Value) -> bool {
    let Some(rule) = row["rule"].as_str().and_then(|s| s.split(',').next()) else {
        return false;
    };
    let policy = text(row, &["policyName", "policy"])
        .unwrap_or_default()
        .to_ascii_uppercase();
    rule.trim().eq_ignore_ascii_case("FINAL")
        && row["rejected"] != true
        && !matches!(policy.as_str(), "" | "DIRECT" | "BYPASS" | "UNKNOWN")
        && !policy.starts_with("REJECT")
}

fn aggregate(data: &Value, marks: &[String]) -> Result<Vec<Traffic>> {
    let recent = data["recent-requests"]
        .as_array()
        .context("Surge 缺少最近请求")?;
    let active = data
        .get("active-requests")
        .map(|r| r.as_array().context("无效的活跃请求"))
        .transpose()?;
    let mut hosts = BTreeMap::new();
    let mut seen = HashSet::new();
    // Prefer the completed record if the same request appears in both buffers.
    for event in recent.iter().chain(active.into_iter().flatten()) {
        let row = event.get("request").unwrap_or(event);
        if !proxied_final(row) {
            continue;
        }
        let Some(host) = text(row, &["remoteHost", "URL", "hostname"]).and_then(host::normalize)
        else {
            continue;
        };
        if marks.iter().any(|mark| host::matches(&host, mark)) {
            continue;
        }

        if let Some(id) = row["id"].as_u64().filter(|id| *id != 0) {
            let key = (
                row["engineIdentifier"].to_string(),
                id,
                row["startDate"].as_f64().map(f64::to_bits),
                host.clone(),
            );
            if !seen.insert(key) {
                continue;
            }
        }

        let entry = hosts.entry(host.clone()).or_insert(Traffic {
            host,
            hits: 0,
            bytes: 0,
        });
        entry.hits += 1;
        for field in ["inBytes", "outBytes"] {
            entry.bytes = entry.bytes.saturating_add(row[field].as_u64().unwrap_or(0));
        }
    }
    let mut ranked: Vec<_> = hosts.into_values().collect();
    // Stable sort preserves the alphabetical tie-breaker from BTreeMap.
    ranked.sort_by_key(|row| Reverse((row.hits, row.bytes)));
    Ok(ranked)
}

fn dns_cache(data: &Value, now: f64, traffic: &[Traffic]) -> Result<DnsCache> {
    let mut cache = DnsCache::new();
    let mut blocked = HashSet::new();
    for row in data["dnsCache"]
        .as_array()
        .context("Surge DNS 缓存不可用")?
    {
        let Some(name) = row["domain"].as_str().and_then(host::normalize) else {
            continue;
        };
        // A private or synthetic answer on any interface vetoes public DNS for this host.
        let ips = row["data"].as_array().and_then(|entries| {
            entries
                .iter()
                .map(|entry| {
                    entry
                        .as_str()?
                        .parse()
                        .ok()
                        .filter(|ip| host::public_ip(*ip))
                })
                .collect::<Option<BTreeSet<IpAddr>>>()
        });
        match (ips, row["expiresTime"].as_f64()) {
            (Some(ips), Some(until)) if !ips.is_empty() => {
                if until > now {
                    cache.entry(name).or_default().extend(ips);
                }
            }
            _ => {
                blocked.insert(name);
            }
        }
    }
    // Surge Host overrides may cover a whole suffix, including multiple labels.
    if let Some(local) = data.get("local").filter(|value| !value.is_null()) {
        for row in local.as_array().context("无效的 Surge 本地 DNS 记录")? {
            let raw = row["domain"].as_str().context("本地 DNS 缺少域名")?;
            if raw.contains(['*', '?']) {
                let pattern =
                    glob::Pattern::new(&raw.trim().trim_end_matches('.').to_ascii_lowercase())?;
                blocked.extend(
                    traffic
                        .iter()
                        .filter(|t| pattern.matches(&t.host))
                        .map(|t| t.host.clone()),
                );
            } else if let Some(name) = host::normalize(raw) {
                blocked.insert(name);
            }
        }
    }
    for name in blocked {
        cache.insert(name, BTreeSet::new());
    }
    Ok(cache)
}

fn parse_geo(ip: IpAddr, payload: &Value) -> Result<Geo> {
    let mut row = payload;
    for key in ["result", "data"] {
        if row[key].is_object() {
            row = &row[key];
        }
    }
    let country = [
        "countryCode",
        "country_code",
        "isoCode",
        "iso_code",
        "country",
        "geoip",
    ]
    .iter()
    .find_map(|key| {
        let val = &row[key];
        let code = val
            .as_str()
            .or_else(|| text(val, &["isoCode", "iso_code", "code", "countryCode"]))?
            .trim();
        (code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
            .then(|| code.to_ascii_uppercase())
    })
    .context("GeoIP 缺少地区")?;
    let asn = ["asn", "asNumber", "as_number"]
        .iter()
        .find_map(|key| {
            let raw = &row[key];
            let value = raw
                .get("number")
                .or_else(|| raw.get("asn"))
                .or_else(|| raw.get("autonomousSystemNumber"))
                .unwrap_or(raw);
            value
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .or_else(|| {
                    value
                        .as_str()?
                        .trim()
                        .trim_start_matches("AS")
                        .trim()
                        .parse()
                        .ok()
                })
        })
        .filter(|n| *n > 0);
    Ok(Geo {
        ip,
        country_code: country,
        asn,
        conflict: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn filters_by_actual_policy_and_counts_each_event_once() {
        let mut event = json!({"id":1,"remoteHost":"IMG.example.com.:443","rule":"FINAL,Final",
            "policyName":"Proxy","inBytes":190,"outBytes":10,"engineIdentifier":12});
        let mut batch = json!({"recent-requests":[event], "active-requests":[event]});
        let recent = batch["recent-requests"].as_array_mut().unwrap();
        event["id"] = json!(2);
        recent.push(event.clone());
        for (id, name) in [
            (3, "api.example.com"),
            (4, "a.keep.com"),
            (5, "printer.local"),
            (6, "8.8.8.8"),
        ] {
            recent.push(json!({"id":id,"remoteHost":name,"rule":"FINAL","policyName":"Proxy"}));
        }
        for policy in ["", "DIRECT", "REJECT", "reject-drop", "BYPASS", "UNKNOWN"] {
            recent.push(json!({"remoteHost":"x.example.com","rule":"FINAL","policyName":policy,"originalPolicyName":"Proxy"}));
        }
        recent.push(json!({"remoteHost":"bad.com","rule":"FINALITY","policyName":"Proxy"}));
        recent.push(
            json!({"remoteHost":"bad.com","rule":"FINAL","policyName":"Proxy","rejected":true}),
        );
        let rows = aggregate(&batch, &["keep.com".into()]).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].host, "img.example.com");
        assert_eq!((rows[0].hits, rows[0].bytes), (2, 400));
        assert_eq!(rows[1].host, "api.example.com");
        assert!(aggregate(&json!({}), &[]).is_err());
    }

    #[test]
    fn dns_cache_unions_interfaces_with_override_and_expiry_guards() {
        let rows = json!({"dnsCache":[
          {"domain":"A.example.com.","data":["223.5.5.5"],"expiresTime":101},
          {"domain":"a.example.com","data":["8.8.8.8"],"expiresTime":200},
          {"domain":"stale.com","data":["1.1.1.1"],"expiresTime":100},
          {"domain":"local-only.com","data":["223.5.5.5"],"expiresTime":101},
          {"domain":"fake.com","data":["198.18.1.1","127.0.0.1"],"expiresTime":101},
          {"domain":"fake.com","data":["223.5.5.5"],"expiresTime":101}
        ],"local":[{"domain":"local-only.com","data":"127.0.0.1"}]});
        let cache = dns_cache(&rows, 100., &[]).unwrap();
        assert_eq!(cache["a.example.com"].len(), 2);
        assert!(!cache.contains_key("stale.com"));
        assert!(cache["fake.com"].is_empty() && cache["local-only.com"].is_empty());
        assert!(dns_cache(&json!({}), 100., &[]).is_err());
    }

    #[test]
    fn parse_flat_and_nested_geoip() {
        let ip = "223.5.5.5".parse().unwrap();
        for payload in [
            json!({"country":"CN", "asn":45102}),
            json!({"result":{"country":{"isoCode":"cn"}, "asn":{"number":"AS45102"}}}),
        ] {
            let g = parse_geo(ip, &payload).unwrap();
            assert_eq!(g.country_code, "CN");
            assert_eq!(g.asn, Some(45102));
        }
        assert!(parse_geo(ip, &json!({"country":"unknown"})).is_err());
    }
    #[test]
    fn wildcard_overrides_and_expired_private_answers_block_external_dns() {
        let data = json!({"local":[{"domain":"*.Example.com."}],
            "dnsCache":[{"domain":"internal.example.net","data":["10.0.0.1"],"expiresTime":1}]});
        let hosts = ["a.b.example.com", "notexample.com"].map(|host| Traffic {
            host: host.into(),
            hits: 1,
            bytes: 2,
        });
        let cache = dns_cache(&data, 10., &hosts).unwrap();
        assert!(cache["a.b.example.com"].is_empty());
        assert!(cache["internal.example.net"].is_empty());
        assert!(!cache.contains_key("notexample.com"));
        assert!(dns_cache(&json!({"dnsCache":[], "local":{}}), 10., &hosts).is_err());
    }
}
