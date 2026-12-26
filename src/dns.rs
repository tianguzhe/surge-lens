//! Independent DNS views. Never mix A and AAAA answers from different providers.
use crate::host;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    net::IpAddr,
    process::{Command, Stdio},
    thread,
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Provider {
    AliDns,
    DnsPod,
    Google,
}

impl Provider {
    pub fn label(self) -> &'static str {
        match self {
            Self::AliDns => "阿里",
            Self::DnsPod => "DNSPod",
            Self::Google => "Google",
        }
    }

    fn url(self) -> &'static str {
        match self {
            Self::AliDns => "https://dns.alidns.com/resolve",
            Self::DnsPod => "https://doh.pub/resolve",
            Self::Google => "https://dns.google/resolve",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Answer {
    pub provider: Provider,
    pub ips: BTreeSet<IpAddr>,
    pub cnames: BTreeSet<String>,
    pub failed: bool,
}

impl Answer {
    pub fn new(provider: Provider) -> Self {
        Self {
            provider,
            ips: BTreeSet::new(),
            cnames: BTreeSet::new(),
            failed: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Comparison {
    pub domestic: Answer,
    pub overseas: Answer,
}

impl Comparison {
    pub fn sides(&self) -> [&Answer; 2] {
        [&self.domestic, &self.overseas]
    }
}

/// Probe traffic itself can show up in Surge's next request dump.
pub fn is_resolver(name: &str) -> bool {
    [Provider::AliDns, Provider::DnsPod, Provider::Google]
        .iter()
        .any(|provider| provider.url().split('/').nth(2) == Some(name))
}

pub fn lookup(name: &str) -> Comparison {
    compare(|provider| {
        let mut answer = Answer::new(provider);
        for kind in ["A", "AAAA"] {
            query(provider.url(), name, kind, &mut answer)?;
        }
        Ok(answer)
    })
}

fn compare(resolve: impl Fn(Provider) -> Result<Answer> + Sync) -> Comparison {
    use Provider::*;
    let failed = |provider| Answer {
        failed: true,
        ..Answer::new(provider)
    };
    thread::scope(|scope| {
        let abroad = scope.spawn(|| resolve(Google).unwrap_or_else(|_| failed(Google)));
        let domestic = resolve(AliDns)
            .or_else(|_| resolve(DnsPod))
            .unwrap_or_else(|_| failed(DnsPod));
        let overseas = abroad.join().unwrap_or_else(|_| failed(Google));
        Comparison { domestic, overseas }
    })
}

fn query(url: &str, name: &str, kind: &str, answers: &mut Answer) -> Result<()> {
    // Disable .curlrc, never follow redirects, and keep the hostname out of process arguments.
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--silent",
            "--fail",
            "--proto",
            "=https",
            "--max-time",
            "5",
            "--max-filesize",
            "1048576",
            "--header",
            "Accept: application/dns-json",
            "--get",
            "--data-urlencode",
            "name@-",
            "--data",
            &format!("type={kind}"),
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .context("curl stdin")?
        .write_all(name.as_bytes());
    let result = child.wait_with_output()?;
    sent?;
    ensure!(result.status.success(), "DoH 请求失败");
    parse(
        &serde_json::from_slice(&result.stdout)?,
        name,
        kind,
        answers,
    )
}

fn dns_name(value: &Value) -> Result<String> {
    // Wire names must be hostnames. Do not accept a URL, credentials or a port here.
    let raw = value.as_str().context("DNS 域名缺失")?;
    let name = host::normalize(raw).context("无效 DNS 域名")?;
    ensure!(
        raw.trim_end_matches('.').eq_ignore_ascii_case(&name),
        "非规范 DNS 域名"
    );
    Ok(name)
}

fn parse(json: &Value, name: &str, kind: &str, answers: &mut Answer) -> Result<()> {
    ensure!(
        json["Status"] == 0 && json["TC"] == false,
        "无效或截断的 DNS 响应"
    );
    // AliDNS returns a single object. Google and DNSPod use a one-element array.
    let question = match &json["Question"] {
        Value::Array(items) if items.len() == 1 => &items[0],
        other => other,
    };
    let expected = if kind == "A" { 1 } else { 28 };
    ensure!(
        dns_name(&question["name"])? == name && question["type"] == expected,
        "DNS 问题不匹配"
    );
    let Some(records) = json.get("Answer") else {
        return Ok(());
    };

    let mut aliases = BTreeMap::new();
    let mut addresses = Vec::new();
    for record in records.as_array().context("无效的 DNS Answer")? {
        let owner = dns_name(&record["name"])?;
        let ty = record["type"].as_u64().context("缺少记录类型")?;
        if ty == 5 {
            let target = dns_name(&record["data"])?;
            ensure!(aliases.insert(owner, target).is_none(), "重复的 CNAME");
        } else if matches!(ty, 1 | 28) {
            let ip: IpAddr = record["data"].as_str().context("缺少 IP")?.parse()?;
            ensure!(
                ty == expected && ip.is_ipv4() == (ty == 1),
                "地址类型不匹配"
            );
            ensure!(host::public_ip(ip), "回答包含非公网 IP");
            addresses.push((owner, ip));
        }
    }

    // Follow only the requested name's CNAME chain, independent of record order.
    let mut terminal = name.to_owned();
    let mut chain = BTreeSet::new();
    while let Some(next) = aliases.remove(&terminal) {
        ensure!(next != name && chain.insert(next.clone()), "CNAME 循环");
        terminal = next;
    }
    ensure!(
        aliases.is_empty() && addresses.iter().all(|(owner, _)| owner == &terminal),
        "回答包含无关域名"
    );
    answers.cnames.extend(chain);
    answers.ips.extend(addresses.into_iter().map(|(_, ip)| ip));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn response() -> Value {
        json!({"Status":0,"TC":false,"Question":{"name":"example.com.","type":1},
            "Answer":[{"name":"example.com.","type":1,"data":"223.5.5.5"}]})
    }

    #[test]
    fn rejects_truncated_unrelated_or_non_public_answers() {
        for (field, value) in [
            ("Status", json!(3)),
            ("TC", json!(true)),
            ("Question", json!({"name":"other.com","type":1})),
            (
                "Answer",
                json!([{"name":"unrelated.com","type":1,"data":"223.5.5.5"}]),
            ),
            (
                "Answer",
                json!([{"name":"example.com","type":1,"data":"198.18.0.1"}]),
            ),
            (
                "Answer",
                json!([{"name":"example.com","type":1,"data":"::1"}]),
            ),
            (
                "Answer",
                json!([{"name":"example.com","type":5,"data":"example.com."}]),
            ),
            (
                "Answer",
                json!([{"name":"example.com","type":5,"data":"http://edge.cdngslb.com"}]),
            ),
            (
                "Answer",
                json!([{"name":"example.com","type":28,"data":"2606:4700:4700::1111"}]),
            ),
        ] {
            let mut message = response();
            message[field] = value;
            assert!(
                parse(
                    &message,
                    "example.com",
                    "A",
                    &mut Answer::new(Provider::AliDns)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn supports_both_question_formats_and_unordered_alias_chains() {
        let mut data = Answer::new(Provider::AliDns);
        parse(&response(), "example.com", "A", &mut data).unwrap();
        let v6 = json!({"Status":0,"TC":false,"Question":[{"name":"example.com","type":28}],
        "Answer":[
            {"name":"edge.cdngslb.com.","type":28,"data":"2606:4700:4700::1111"},
            {"name":"example.com","type":5,"data":"EDGE.CDNGSLB.COM."}
        ]});
        parse(&v6, "example.com", "AAAA", &mut data).unwrap();
        assert_eq!(data.ips.len(), 2);
        assert!(data.cnames.contains("edge.cdngslb.com"));
        let mut empty = v6;
        empty.as_object_mut().unwrap().remove("Answer");
        parse(&empty, "example.com", "AAAA", &mut data).unwrap();
        assert_eq!(data.ips.len(), 2);
    }

    #[test]
    fn providers_run_concurrently_and_domestic_fallback_stays_on_its_side() {
        use std::{sync::mpsc::sync_channel, time::Duration};
        let (tx, rx) = sync_channel(0);
        let received = std::sync::Mutex::new(rx);
        let pair = compare(|provider| {
            match provider {
                Provider::AliDns => {
                    received
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(2))
                        .expect("Google must start while AliDNS is running");
                    anyhow::bail!("domestic timeout");
                }
                Provider::Google => tx.send(())?,
                Provider::DnsPod => {}
            }
            Ok(Answer::new(provider))
        });
        assert_eq!(pair.domestic.provider, Provider::DnsPod);
        assert_eq!(pair.overseas.provider, Provider::Google);
    }

    #[test]
    fn a_failed_foreign_query_never_uses_the_domestic_provider_as_a_second_vote() {
        let pair = compare(|provider| {
            ensure!(provider != Provider::Google, "timeout");
            Ok(Answer::new(provider))
        });
        assert!(pair.overseas.failed);
        assert!(pair.overseas.ips.is_empty());
        assert_eq!(pair.domestic.provider, Provider::AliDns);
    }
}
