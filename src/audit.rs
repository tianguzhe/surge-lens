//! Select eligible traffic before spending any DNS budget.

use anyhow::{Result, ensure};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    time::SystemTime,
};

use crate::{
    AuditArgs,
    dns::{self, Comparison},
    host,
    iplocate::Databases,
    score::{Action, Evidence, Geo, HOUR, Verdict},
    store::{self, History},
    surge::{DnsCache, Surge, Traffic},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    None,
    Surge,
    Cache,
    Doh,
}

pub struct Finding {
    pub traffic: Traffic,
    pub verdict: Verdict,
    pub source: Source,
    pub evidence: Evidence,
}

impl Finding {
    fn unscored(traffic: Traffic, action: Action, reason: &str) -> Self {
        Self {
            traffic,
            verdict: Verdict::unscored(action, reason),
            source: Source::None,
            evidence: Evidence::default(),
        }
    }

    fn observed(traffic: Traffic, source: Source, evidence: Evidence, sampled_at: f64) -> Self {
        Self {
            traffic,
            verdict: evidence.assess(sampled_at),
            source,
            evidence,
        }
    }
}

fn now() -> Result<f64> {
    Ok(SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs_f64())
}

pub fn run(
    opts: &AuditArgs,
    databases: &Databases,
    probe: impl FnMut(&str) -> Comparison,
) -> Result<Vec<Finding>> {
    let db = store::marks_path(opts.db.as_deref())?;
    let cache = store::cache_path(opts.probe_cache.as_deref())?;
    ensure!(db != cache, "标记与探测缓存应使用不同文件");
    let surge = Surge(&opts.surge_cli);
    let traffic = surge.traffic(&store::marks(&db)?)?;
    if traffic.is_empty() {
        return Ok(Vec::new());
    }

    let mut session = Session {
        dns: surge.dns(now()?, &traffic)?,
        databases,
        surge,
        locations: HashMap::new(),
        history: History::open(&cache, opts.probe && opts.top > 0)?,
        remaining: opts.probe.then_some(opts.top),
        probe,
    };
    let mut findings = traffic
        .into_iter()
        .map(|row| session.inspect(row))
        .collect::<Result<Vec<_>>>()?;
    findings.sort_by_key(|f| (f.verdict.action, Reverse(f.verdict.score)));
    Ok(findings)
}

fn protection(host: &str) -> Option<(Action, &'static str)> {
    if dns::is_resolver(host) {
        Some((Action::Skipped, "DNS 服务"))
    } else if host::listed(host, host::OVERSEAS) {
        Some((Action::Proxy, "海外服务"))
    } else if host::listed(host, host::CROSS_BORDER) || host::listed(host, host::GLOBAL_CDN) {
        Some((Action::Review, "跨境服务"))
    } else {
        None
    }
}

struct Session<'a, F> {
    surge: Surge<'a>,
    databases: &'a Databases,
    dns: DnsCache,
    locations: HashMap<IpAddr, Option<Geo>>,
    history: History,
    remaining: Option<usize>,
    probe: F,
}

impl<F: FnMut(&str) -> Comparison> Session<'_, F> {
    fn inspect(&mut self, row: Traffic) -> Result<Finding> {
        let host = row.host.as_str();
        if let Some((action, reason)) = protection(host) {
            return Ok(Finding::unscored(row, action, reason));
        }
        let local = self.dns.remove(host);
        if local.as_ref().is_some_and(|ips| ips.is_empty()) {
            return Ok(Finding::unscored(row, Action::Review, "无公网 IP"));
        }

        let time = now()?;
        let allow_single_source = self.remaining.is_none() && local.is_none();
        let prior = match self.history.get(host, time)? {
            Some((at, mut old))
                if time - at < HOUR && (old.comparison.is_some() || allow_single_source) =>
            {
                // Reuse the DNS sample at its original time, but apply any newer IP database.
                if self.databases.available() {
                    self.locate(&mut old);
                }
                self.include_local(&mut old, local);
                return Ok(Finding::observed(row, Source::Cache, old, at));
            }
            prior => prior,
        };

        if let Some(left) = self.remaining.as_mut().filter(|n| **n > 0) {
            *left -= 1;
            let previous_cn_at = prior.map_or(0.0, |(at, old)| self.corroborating_sample(at, old));
            return self.probe_host(row, local, previous_cn_at);
        }

        if let Some(ips) = local {
            let mut data = Evidence {
                ips,
                ..Default::default()
            };
            self.locate(&mut data);
            return Ok(Finding::observed(row, Source::Surge, data, time));
        }
        let reason = if self.remaining.is_some() {
            "已达上限"
        } else {
            "无缓存"
        };
        Ok(Finding::unscored(row, Action::Skipped, reason))
    }

    fn corroborating_sample(&mut self, at: f64, mut old: Evidence) -> f64 {
        if old.comparison.is_none() || !old.assess(at).is_mainland() {
            return 0.0;
        }
        // A database correction can invalidate an older mainland observation.
        self.locate(&mut old);
        if old.assess(at).is_mainland() {
            at
        } else {
            0.0
        }
    }

    fn probe_host(
        &mut self,
        row: Traffic,
        local: Option<BTreeSet<IpAddr>>,
        previous_cn_at: f64,
    ) -> Result<Finding> {
        let mut answer = Evidence::from((self.probe)(&row.host));
        self.locate(&mut answer);
        answer.previous_cn_at = previous_cn_at;
        let sampled_at = now()?;

        // Keep local addresses out of the persistent DNS cache. If they change the
        // verdict, the remote answer alone would misrepresent this observation.
        let mut combined = answer.clone();
        self.include_local(&mut combined, local);
        let finding = Finding::observed(row, Source::Doh, combined, sampled_at);
        if finding.evidence.complete() && finding.verdict.score == answer.assess(sampled_at).score {
            self.history
                .save(&finding.traffic.host, sampled_at, &answer)?;
        }
        Ok(finding)
    }

    fn include_local(&mut self, data: &mut Evidence, local: Option<BTreeSet<IpAddr>>) {
        for ip in local.into_iter().flatten() {
            if data.ips.insert(ip)
                && let Some(record) = self.location(ip)
            {
                data.geo_records.push(record);
            }
        }
    }

    fn location(&mut self, ip: IpAddr) -> Option<Geo> {
        self.locations
            .entry(ip)
            .or_insert_with(|| self.databases.locate(ip, || self.surge.geo(ip).ok()))
            .clone()
    }

    fn locate(&mut self, answer: &mut Evidence) {
        answer.geo_records = answer
            .ips
            .iter()
            .filter_map(|&ip| self.location(ip))
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dns::{Answer, Provider},
        render,
    };
    use std::{fs, os::unix::fs::PermissionsExt};
    use tempfile::TempDir;

    const NAME: &str = "video.example.com";

    fn fixture() -> (TempDir, AuditArgs) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let cli = path.join("mock surge");
        fs::write(
            &cli,
            r#"#!/bin/sh
case "$2 $3" in
 'dump request') echo '{"recent-requests":[
 {"id":1,"remoteHost":"video.example.com","rule":"FINAL","policyName":"Proxy","inBytes":12000},
 {"id":2,"remoteHost":"video.example.com","rule":"FINAL","policyName":"Proxy"},
 {"id":3,"remoteHost":"api.apple.com","rule":"FINAL","policyName":"Proxy"},
 {"id":4,"remoteHost":"api.openai.com","rule":"FINAL","policyName":"Proxy"},
 {"id":5,"remoteHost":"a.keep.com","rule":"FINAL","policyName":"Proxy"},
 {"id":6,"remoteHost":"fake.com","rule":"FINAL","policyName":"Proxy"},
 {"id":7,"remoteHost":"cached.com","rule":"FINAL","policyName":"Proxy"},
 {"id":8,"remoteHost":"low.example.com","rule":"FINAL","policyName":"Proxy"},
 {"id":9,"remoteHost":"dns.alidns.com","rule":"FINAL","policyName":"Proxy"},
 {"id":10,"remoteHost":"dns.google","rule":"FINAL","policyName":"Proxy"},
 {"id":11,"remoteHost":"doh.pub","rule":"FINAL","policyName":"Proxy"}
 ]}' ;;
 'dump dns') echo '{"dnsCache":[
 {"domain":"fake.com","expiresTime":4102444800,"data":["198.18.0.2"]},
 {"domain":"cached.com","expiresTime":4102444800,"data":["223.5.5.5"]}
 ]}' ;;
 'geoip 223.5.5.5') echo '{"country":"CN","asn":45102}' ;;
 'geoip 119.29.29.29') echo '{"country":"CN","asn":4134}' ;;
 'geoip 8.8.8.8') echo '{"country":"US","asn":15169}' ;;
 *) exit 2 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o700)).unwrap();
        let options = AuditArgs {
            offline: false,
            mmdb_dir: None,
            surge_cli: cli,
            db: Some(path.join("db")),
            probe_cache: Some(path.join("probe.db")),
            probe: false,
            top: 1,
        };
        (dir, options)
    }

    fn no_network(host: &str) -> Comparison {
        panic!("unexpected external DNS lookup for {host}")
    }

    fn answer() -> Comparison {
        let side = |provider| {
            let mut answer = Answer::new(provider);
            answer.ips.insert("223.5.5.5".parse().unwrap());
            answer
        };
        Comparison {
            domestic: side(Provider::AliDns),
            overseas: side(Provider::Google),
        }
    }

    #[test]
    fn offline_and_zero_budget_have_no_side_effects() {
        let (_dir, mut opts) = fixture();
        let rows = run(&opts, &Databases::default(), no_network).unwrap();
        let report = render::report(&rows, false);
        assert!(report.contains("Surge 缓存") && report.contains("AS45102"));
        assert!(report.contains("无公网 IP") && report.contains("跨境服务"));
        assert!(!report.contains("DOMAIN,"));
        opts.probe = true;
        opts.top = 0;
        run(&opts, &Databases::default(), no_network).unwrap();
        assert!(
            !opts.db.as_ref().unwrap().exists() && !opts.probe_cache.as_ref().unwrap().exists()
        );
    }

    #[test]
    fn marks_guards_and_probe_priority() {
        let (_dir, mut opts) = fixture();
        store::mark(
            opts.db.as_deref().unwrap(),
            "KEEP.com.",
            Some("keep_proxy"),
            "note",
        )
        .unwrap();
        opts.probe = true;
        let mut names = Vec::new();
        let rows = run(&opts, &Databases::default(), |name| {
            names.push(name.to_owned());
            answer()
        })
        .unwrap();
        assert_eq!(names, [NAME]);
        assert!(rows.iter().any(|r| r.verdict.reason == "已达上限"));
        opts.top = 10;
        let more = run(&opts, &Databases::default(), |name| {
            assert!(matches!(name, "low.example.com" | "cached.com"));
            let mut pair = answer();
            pair.overseas.failed = true;
            pair
        })
        .unwrap();
        assert_eq!(
            more.iter()
                .filter(|r| r.verdict.action == Action::Failed)
                .count(),
            2
        );
        opts.probe = false;
        let offline = run(&opts, &Databases::default(), no_network).unwrap();
        assert!(!offline.iter().any(|f| f.traffic.host == "a.keep.com"));
        let cached = offline.iter().find(|r| r.traffic.host == NAME).unwrap();
        assert!(cached.source == Source::Cache);
        assert_eq!(cached.verdict.score, Some(85));
        assert!(offline.iter().any(|r| r.traffic.host=="low.example.com" && r.verdict.action==Action::Skipped));
    }

    #[test]
    fn only_fresh_independent_lookups_earn_repeat_points() {
        let (_dir, mut opts) = fixture();
        let mut old = Evidence::from(answer());
        old.geo_records.push(Geo {
            ip: "223.5.5.5".parse().unwrap(),
            country_code: "CN".into(),
            asn: Some(45102),
            conflict: false,
        });
        let history = History::open(opts.probe_cache.as_deref().unwrap(), true).unwrap();
        let at = now().unwrap() - HOUR - 1.;
        history.save(NAME, at, &old).unwrap();
        assert!(history.get(NAME, at - 1.).unwrap().is_none());
        assert!(
            history
                .get(NAME, at + crate::score::WEEK + 1.)
                .unwrap()
                .is_none()
        );
        assert!(
            history
                .save("bad.com", at, &Evidence::from(answer()))
                .is_err()
        );
        opts.probe = true;
        let rows = run(&opts, &Databases::default(), |_| answer()).unwrap();
        assert_eq!(rows[0].verdict.score, Some(100));
        let text = render::report(&rows, false);
        assert!(text.contains("DOMAIN,video.example.com,DIRECT"));
        assert!(!text.contains("DOMAIN-SUFFIX"));
        opts.probe = false;
        let cached = run(&opts, &Databases::default(), no_network).unwrap();
        assert_eq!(cached[0].verdict.score, Some(100));
    }

    #[test]
    fn public_cache_is_supplemented_and_dual_results_are_reused() {
        let (_dir, mut opts) = fixture();
        opts.probe = true;
        opts.top = 10;
        let mut hosts = Vec::new();
        let rows = run(&opts, &Databases::default(), |host| {
            hosts.push(host.to_string());
            let mut pair = answer();
            pair.overseas.ips = ["119.29.29.29".parse().unwrap()].into();
            pair.domestic.cnames.insert("edge.cdngslb.com".into());
            pair
        })
        .unwrap();
        assert!(hosts.iter().any(|h| h == "cached.com"));
        assert!(
            !hosts
                .iter()
                .any(|h| h == "fake.com" || crate::dns::is_resolver(h))
        );
        let checked = rows
            .iter()
            .find(|f| f.traffic.host == "cached.com")
            .unwrap();
        assert_eq!(checked.verdict.score, Some(95));
        let md = render::report(&rows, false);
        assert!(md.contains("CN / CN") && md.contains("仅国内") && md.contains("edge.cdngslb.com"));
        assert!(md.contains("DOMAIN,cached.com,DIRECT") && md.contains("IP 不同"));
        let cached = run(&opts, &Databases::default(), no_network).unwrap();
        assert!(cached.iter().any(|f| f.traffic.host == "cached.com"
            && f.source == Source::Cache
            && f.verdict.score == Some(95)));
    }

    #[test]
    fn diverging_views_incomplete_results_and_global_cdn_are_never_direct() {
        let (_dir, mut opts) = fixture();
        opts.probe = true;
        opts.top = 10;
        let us: std::collections::BTreeSet<IpAddr> = ["8.8.8.8".parse().unwrap()].into();
        let rows = run(&opts, &Databases::default(), |host| {
            let mut pair = answer();
            match host {
                NAME => pair.overseas.ips = us.clone(),
                "cached.com" => {
                    pair.domestic.ips = us.clone();
                    pair.overseas.ips = us.clone();
                }
                "low.example.com" => pair.overseas.ips.clear(),
                "a.keep.com" => {
                    pair.overseas.cnames.insert("edge.cloudfront.net".into());
                }
                _ => panic!("unexpected candidate {host}"),
            }
            pair
        })
        .unwrap();
        let md = render::report(&rows, false);
        for expected in [
            "CN / US",
            "境内外混合",
            "Surge 与双源冲突",
            "全球 CDN",
            "DNS 缺少公网地址",
        ] {
            assert!(md.contains(expected), "{expected} in {md}");
        }
        assert!(!md.contains("DOMAIN,"));
        let history = History::open(opts.probe_cache.as_deref().unwrap(), false).unwrap();
        assert!(history.get("cached.com", now().unwrap()).unwrap().is_none());
        assert!(
            History::open(opts.probe_cache.as_deref().unwrap(), false)
                .unwrap()
                .get("low.example.com", now().unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn single_source_cache_is_not_dual_evidence() {
        let (_dir, mut opts) = fixture();
        let ip = "223.5.5.5".parse().unwrap();
        let legacy = Evidence {
            ips: [ip].into(),
            geo_records: vec![Geo {
                ip,
                country_code: "CN".into(),
                asn: Some(45102),
                conflict: false,
            }],
            ..Default::default()
        };
        let db = History::open(opts.probe_cache.as_deref().unwrap(), true).unwrap();
        db.save(NAME, now().unwrap(), &legacy).unwrap();
        let offline = run(&opts, &Databases::default(), no_network).unwrap();
        assert_eq!(
            offline
                .iter()
                .find(|r| r.traffic.host == NAME)
                .unwrap()
                .verdict
                .score,
            Some(75)
        );
        opts.probe = true;
        let active = run(&opts, &Databases::default(), |name| {
            assert_eq!(name, NAME);
            answer()
        })
        .unwrap();
        assert_eq!(active[0].verdict.score, Some(85));
        assert_eq!(active[0].evidence.previous_cn_at, 0.);
    }
}
