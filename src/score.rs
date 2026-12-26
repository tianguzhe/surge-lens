//! Evidence and scoring have no IO. A score describes endpoints, never a whole suffix.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr, sync::LazyLock};

use crate::dns::{Comparison, Provider};
use crate::host::{self, CN_CDN, GLOBAL_CDN};

static CN_ASNS: LazyLock<BTreeSet<u32>> = LazyLock::new(|| {
    include_str!("lists/cn_asns.txt")
        .lines()
        .map(|s| s.parse().expect("invalid bundled ASN"))
        .collect()
});
const DIRECT_THRESHOLD: u8 = 85;
pub const HOUR: f64 = 3600.0;
pub const WEEK: f64 = 7.0 * 24.0 * HOUR;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Geo {
    pub ip: IpAddr,
    pub country_code: String,
    pub asn: Option<u32>,
    #[serde(skip)]
    pub conflict: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Evidence {
    pub ips: BTreeSet<IpAddr>,
    pub cnames: BTreeSet<String>,
    pub geo_records: Vec<Geo>,
    pub previous_cn_at: f64,
    pub error: String,
    // Single-provider cache entries from earlier versions have no comparison.
    pub comparison: Option<Comparison>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Action {
    Direct,
    Review,
    Proxy,
    Failed,
    Skipped,
}

#[derive(Debug)]
pub struct Verdict {
    pub action: Action,
    pub score: Option<u8>,
    pub reason: String,
}

impl Verdict {
    pub fn is_mainland(&self) -> bool {
        self.score.is_some_and(|score| score > 0)
    }

    pub fn unscored(action: Action, reason: &str) -> Self {
        Self {
            action,
            score: None,
            reason: reason.into(),
        }
    }
}

impl From<Comparison> for Evidence {
    fn from(pair: Comparison) -> Self {
        let mut data = Self::default();
        for answer in pair.sides() {
            data.ips.extend(&answer.ips);
            data.cnames.extend(answer.cnames.iter().cloned());
        }
        data.comparison = Some(pair);
        data
    }
}

impl Evidence {
    fn valid_comparison(&self, pair: &Comparison) -> bool {
        pair.domestic.provider != Provider::Google
            && pair.overseas.provider == Provider::Google
            && pair.sides().iter().all(|side| {
                !side.failed
                    && !side.ips.is_empty()
                    && side.ips.is_subset(&self.ips)
                    && side.cnames.is_subset(&self.cnames)
                    && side
                        .cnames
                        .iter()
                        .all(|name| host::normalize(name).as_ref() == Some(name))
            })
    }

    pub fn complete(&self) -> bool {
        if !self.error.is_empty() || self.ips.is_empty() || self.ips.len() != self.geo_records.len()
        {
            return false;
        }
        if self
            .comparison
            .as_ref()
            .is_some_and(|pair| !self.valid_comparison(pair))
        {
            return false;
        }

        // Every requested IP must have exactly one usable location, in any order.
        let located = self
            .geo_records
            .iter()
            .filter(|geo| {
                !geo.conflict
                    && host::public_ip(geo.ip)
                    && geo.country_code.len() == 2
                    && geo.country_code.bytes().all(|b| b.is_ascii_uppercase())
            })
            .map(|geo| geo.ip)
            .collect::<BTreeSet<_>>();
        self.ips == located
    }

    pub fn assess(&self, sampled_at: f64) -> Verdict {
        use Action::*;
        if !self.error.is_empty() {
            return Verdict::unscored(Failed, "DNS 查询失败");
        }
        if let Some(pair) = &self.comparison {
            for side in pair.sides() {
                if side.failed {
                    return Verdict::unscored(Failed, "DNS 查询失败");
                }
                if side.ips.is_empty() {
                    return Verdict::unscored(Review, "DNS 缺少公网地址");
                }
            }
        }
        if self.cnames.iter().any(|c| host::listed(c, GLOBAL_CDN)) {
            return Verdict::unscored(Review, "全球 CDN");
        }
        if self
            .cnames
            .iter()
            .any(|c| host::listed(c, host::CROSS_BORDER) || host::listed(c, host::OVERSEAS))
        {
            return Verdict::unscored(Review, "CNAME 指向受保护服务");
        }
        if self.ips.is_empty() {
            return Verdict::unscored(Review, "无公网 IP");
        }
        if self.geo_records.iter().any(|geo| geo.conflict) {
            return Verdict::unscored(Review, "IPLocate 与 Surge 地区冲突");
        }
        if !self.complete() {
            return Verdict::unscored(Review, "归属不完整");
        }

        let domestic_cdn = self.cnames.iter().any(|c| host::listed(c, CN_CDN));
        let any_cn = self.geo_records.iter().any(|geo| geo.country_code == "CN");
        if !any_cn {
            return if domestic_cdn {
                Verdict::unscored(Review, "CDN 与 IP 冲突")
            } else {
                Verdict {
                    action: Proxy,
                    score: Some(0),
                    reason: "境外节点".into(),
                }
            };
        }
        if self.geo_records.iter().any(|geo| geo.country_code != "CN") {
            return Verdict::unscored(Review, self.mixed_region_reason());
        }
        self.score_mainland(sampled_at, domestic_cdn)
    }

    fn mixed_region_reason(&self) -> &'static str {
        if let Some(pair) = &self.comparison {
            let mut remote = self
                .geo_records
                .iter()
                .filter(|geo| {
                    pair.domestic.ips.contains(&geo.ip) || pair.overseas.ips.contains(&geo.ip)
                })
                .map(|geo| geo.country_code == "CN");
            if let Some(first) = remote.next()
                && remote.all(|region| region == first)
            {
                return "Surge 与双源冲突";
            }
        }
        "境内外混合"
    }

    fn score_mainland(&self, sampled_at: f64, domestic_cdn: bool) -> Verdict {
        let dual = self.comparison.is_some();
        let mut score = 60;
        let mut reasons = Vec::new();
        // A simultaneous cross-check and a later independent observation are distinct signals.
        if dual {
            score += 10;
            reasons.push("双源均为大陆");
        } else {
            reasons.push("IP 均在大陆");
        }
        if self
            .geo_records
            .iter()
            .all(|g| g.asn.is_some_and(|asn| CN_ASNS.contains(&asn)))
        {
            score += 15;
            reasons.push("大陆 ASN");
        }
        if dual && domestic_cdn {
            score += 10;
            reasons.push("国内 CDN");
        }
        if dual
            && self.previous_cn_at > 0.0
            && (HOUR..=WEEK).contains(&(sampled_at - self.previous_cn_at))
        {
            score += 15;
            reasons.push("多次一致");
        }
        Verdict {
            action: if dual && score >= DIRECT_THRESHOLD {
                Action::Direct
            } else {
                Action::Review
            },
            score: Some(score.min(100)),
            reason: reasons.join(" / "),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(country: &str, asn: Option<u32>) -> Evidence {
        let ip = "223.5.5.5".parse().unwrap();
        Evidence {
            ips: BTreeSet::from([ip]),
            geo_records: vec![Geo {
                ip,
                country_code: country.into(),
                asn,
                conflict: false,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn individual_signals_and_threshold() {
        let mut data = endpoint("CN", None);
        assert_eq!(data.assess(0.).score, Some(60));
        data.geo_records[0].asn = Some(4134);
        assert_eq!(data.assess(0.).score, Some(75));
        assert_eq!(data.assess(0.).action, Action::Review);
        // An older, single-source entry may have both a CNAME and a previous timestamp.
        data.cnames.insert("edge.cdngslb.com".into());
        data.previous_cn_at = 10.;
        assert_eq!(data.assess(HOUR + 10.).score, Some(75));
        assert_eq!(data.assess(HOUR + 10.).action, Action::Review);

        let side = |provider| crate::dns::Answer {
            provider,
            ips: data.ips.clone(),
            cnames: BTreeSet::new(),
            failed: false,
        };
        data.cnames.clear();
        data.comparison = Some(Comparison {
            domestic: side(Provider::AliDns),
            overseas: side(Provider::Google),
        });
        assert_eq!(data.assess(HOUR + 9.).score, Some(85));
        assert_eq!(data.assess(HOUR + 9.).action, Action::Direct);
        assert_eq!(data.assess(HOUR + 10.).score, Some(100));
        assert_eq!(data.assess(WEEK + 11.).score, Some(85));
    }

    #[test]
    fn complete_requires_a_one_to_one_ip_mapping() {
        let mut data = endpoint("CN", Some(4134));
        data.ips.insert("8.8.8.8".parse().unwrap());
        data.geo_records.push(data.geo_records[0].clone());
        assert!(!data.complete());
        data.geo_records[0].ip = "8.8.8.8".parse().unwrap();
        assert!(data.complete());
        data.geo_records[1].conflict = true;
        assert!(!data.complete());
    }

    #[test]
    fn mixed_incomplete_or_conflicting_evidence_cannot_suggest_direct() {
        let mut data = endpoint("CN", Some(4134));
        data.cnames.insert("edge.cdngslb.com".into());
        let ip = "8.8.8.8".parse().unwrap();
        data.ips.insert(ip);
        assert_eq!(data.assess(0.).reason, "归属不完整");
        data.geo_records.push(Geo {
            ip,
            country_code: "US".into(),
            asn: None,
            conflict: false,
        });
        assert_eq!(data.assess(0.).reason, "境内外混合");
        data.geo_records[1].country_code = "CN".into();
        assert_eq!(data.assess(0.).score, Some(60));
        data.cnames.insert("cdn.github.com".into());
        assert_eq!(data.assess(0.).reason, "CNAME 指向受保护服务");
        data.cnames.insert("media.cloudfront.net".into());
        assert_eq!(data.assess(0.).score, None);
        assert_eq!(data.assess(0.).action, Action::Review);
        assert_eq!(Evidence::default().assess(0.).action, Action::Review);
    }

    #[test]
    fn overseas_is_not_mainland_even_with_known_asn() {
        for code in ["US", "HK", "TW", "MO"] {
            let mut data = endpoint(code, Some(4134));
            assert_eq!(data.assess(0.).score, Some(0));
            data.cnames.insert("edge.cdngslb.com".into());
            assert_eq!(data.assess(0.).action, Action::Review);
        }
    }
}
