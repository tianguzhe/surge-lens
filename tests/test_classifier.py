"""Comprehensive unit tests for the optimized CNClassifier (L0 -> Veto -> L1 -> L2 -> L4)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from surgelens.cn_detector.classifier import ClassifierConfig, CNClassifier
from surgelens.cn_detector.domain_db import DomainDatabase
from surgelens.cn_detector.models import (
    Classification,
    DomainObservation,
    IPGeoInfo,
    ProbeResult,
    RuleSuggestionKind,
    UserDecision,
    UserDecisionAction,
)
from surgelens.cn_detector.prober import ProbeCache


class MockProber:
    """Deterministic offline fake prober that tracks every call for leak verification."""

    def __init__(
        self,
        responses: dict[str, ProbeResult] | None = None,
        ip_responses: dict[str, IPGeoInfo] | None = None,
    ) -> None:
        self.responses = responses or {}
        self.ip_responses = ip_responses or {}
        self.called_hosts: list[str] = []
        self.called_ips: list[str] = []

    def probe(self, hostname: str) -> ProbeResult:
        self.called_hosts.append(hostname)
        if hostname in self.responses:
            return self.responses[hostname]
        return ProbeResult(hostname=hostname, backend="mock", error="not_mocked")

    def probe_ip(self, ip: str) -> IPGeoInfo | None:
        self.called_ips.append(ip)
        return self.ip_responses.get(ip)


class TestCNClassifier(unittest.TestCase):
    def setUp(self) -> None:
        # Intentionally pollute L1 DB with grey-zone & overseas domains to test Veto precedence!
        self.db = DomainDatabase(
            suffix_domains=[
                "bilibili.com",
                "taobao.com",
                "douyin.com",
                "aliyuncs.com",
                # Polluted upstream entries (common in ChinaMax_Domain.list):
                "apple.com",
                "steamcontent.com",
                "github.com",
                "openai.com",
                "tiktok.com",
            ],
            exact_domains=["exact-only.cn-service.io"],
        )

    def test_l0_fake_ip_and_local_domains(self) -> None:
        clf = CNClassifier(domain_db=self.db)
        for target in ("198.18.0.55", "192.168.1.1", "100.64.0.1", "my-nas.local", "localhost"):
            res = clf.classify(target)
            self.assertEqual(res.classification, Classification.LOCAL_OR_SPECIAL, target)
            self.assertEqual(res.recommended_rule_kind, RuleSuggestionKind.NONE)

    def test_veto_precedence_over_polluted_l1_db(self) -> None:
        """L3 Grey-Zone and Hard Overseas MUST override polluted L1 entries."""
        clf = CNClassifier(domain_db=self.db)

        # Grey zone protected despite being in L1 DB
        for host in ("swcdn.apple.com", "cache1.steamcontent.com", "api.github.com"):
            res = clf.classify(host)
            self.assertEqual(res.classification, Classification.GREY_ZONE, host)
            self.assertEqual(res.matched_layer, "VETO")
            self.assertEqual(res.recommended_rule_kind, RuleSuggestionKind.NONE)
            self.assertTrue(res.vetoed_l1_match, f"Expected audit trail of vetoed L1 match for {host}")

        # Hard overseas protected despite being in L1 DB AND accessed by WeChat!
        for host in ("api.openai.com", "v16.tiktok.com", "www.browserleaks.com"):
            obs = DomainObservation(hostname=host, request_count=20, process_counts={"WeChat": 20})
            res = clf.classify(obs)
            self.assertEqual(res.classification, Classification.OVERSEAS, host)
            self.assertEqual(res.matched_layer, "VETO")

    def test_explicit_cn_localized_entities_exempt_from_grey_zone(self) -> None:
        clf = CNClassifier(domain_db=self.db)
        for host in ("p01-caldav.icloud.com.cn", "s3.cn-north-1.amazonaws.com.cn", "www.steamchina.com"):
            res = clf.classify(host)
            self.assertEqual(res.classification, Classification.CONFIRMED_CN, host)
            self.assertEqual(res.matched_layer, "L1")

    def test_region_aware_multi_region_cn_cloud(self) -> None:
        """cn-hongkong / ap-singapore / us-west-1 on aliyuncs.com MUST NOT be Mainland China."""
        clf = CNClassifier(domain_db=self.db)

        # Non-Mainland regions on Alibaba / Tencent / Huawei cloud -> VETO OVERSEAS
        for host in (
            "my-bucket.oss-cn-hongkong.aliyuncs.com",
            "my-bucket.oss-hk-1.aliyuncs.com",
            "my-bucket.oss-us-west-1.aliyuncs.com",
            "app.cos.ap-singapore.myqcloud.com",
            "app.cos.ap-hongkong.myqcloud.com",
            "data.obs.ap-southeast-3.myhuaweicloud.com",
        ):
            res = clf.classify(host)
            self.assertEqual(res.classification, Classification.OVERSEAS, host)
            self.assertEqual(res.matched_layer, "VETO")

        # Mainland region on Baidu BOS -> L2 LIKELY_CN with Mainland region signal
        bos = clf.classify("my-bucket.bj.bcebos.com")
        self.assertEqual(bos.classification, Classification.LIKELY_CN)
        self.assertTrue(any(s.code == "cn_cloud_mainland_region" for s in bos.signals))

        # Mainland region on Alibaba cloud -> CONFIRMED_CN, but safe DOMAIN (not blanket aliyuncs.com)
        hz = clf.classify("my-bucket.oss-cn-hangzhou.aliyuncs.com")
        self.assertEqual(hz.classification, Classification.CONFIRMED_CN)
        self.assertEqual(hz.recommended_rule_kind, RuleSuggestionKind.DOMAIN)
        self.assertEqual(hz.recommended_target, "my-bucket.oss-cn-hangzhou.aliyuncs.com")

        # Mainland region on Huawei cloud (not in self.db) -> L2 LIKELY_CN with safe DOMAIN rule
        hw = clf.classify("bucket.obs.cn-north-4.myhuaweicloud.com")
        self.assertEqual(hw.classification, Classification.LIKELY_CN)
        self.assertEqual(hw.recommended_rule_kind, RuleSuggestionKind.DOMAIN)

    def test_l1_confirmed_cn_and_institutional_tlds(self) -> None:
        clf = CNClassifier(domain_db=self.db)

        bili = clf.classify("api.bilibili.com")
        self.assertEqual(bili.classification, Classification.CONFIRMED_CN)
        self.assertEqual(bili.recommended_rule_kind, RuleSuggestionKind.DOMAIN_SUFFIX)
        self.assertEqual(bili.recommended_target, "bilibili.com")

        exact = clf.classify("exact-only.cn-service.io")
        self.assertEqual(exact.classification, Classification.CONFIRMED_CN)
        self.assertEqual(exact.recommended_rule_kind, RuleSuggestionKind.DOMAIN)
        self.assertEqual(exact.recommended_target, "exact-only.cn-service.io")

        edu = clf.classify("mirrors.tuna.tsinghua.edu.cn")
        self.assertEqual(edu.classification, Classification.CONFIRMED_CN)
        self.assertEqual(edu.recommended_target, "tsinghua.edu.cn")

    def test_l2_process_affinity_prevents_superapp_false_positives(self) -> None:
        clf = CNClassifier(domain_db=self.db)

        # Single or few clicks on an unknown blog inside WeChat -> stays UNKNOWN (NOT false LIKELY_CN!)
        wechat_click = clf.classify(
            DomainObservation(
                hostname="indie-overseas-blog.dev",
                request_count=2,
                process_counts={"WeChat": 2},
            )
        )
        self.assertEqual(wechat_click.classification, Classification.UNKNOWN)

        # Mixed WeChat + Chrome traffic to an unknown site -> stays UNKNOWN
        mixed = clf.classify(
            DomainObservation(
                hostname="shared-saas.dev",
                request_count=10,
                process_counts={"WeChat": 4, "Google Chrome Helper (Renderer)": 6},
            )
        )
        self.assertEqual(mixed.classification, Classification.UNKNOWN)

        # High-volume 100% exclusive WeChat background CDN -> LIKELY_CN (still never auto-DIRECT!)
        wechat_exclusive = clf.classify(
            DomainObservation(
                hostname="wx-internal-edge.net",
                request_count=25,
                process_counts={"WeChat Helper": 25},
            )
        )
        self.assertEqual(wechat_exclusive.classification, Classification.LIKELY_CN)
        self.assertFalse(wechat_exclusive.should_recommend_direct)

        # Dedicated CN app (NeteaseMusic) -> LIKELY_CN
        netease = clf.classify(
            DomainObservation(
                hostname="custom-audio-edge.net",
                request_count=5,
                process_counts={"NeteaseMusic": 5},
            )
        )
        self.assertEqual(netease.classification, Classification.LIKELY_CN)

        # Overseas app (Telegram) -> OVERSEAS
        tg = clf.classify(
            DomainObservation(
                hostname="unknown-relay.net",
                request_count=5,
                process_counts={"Telegram": 5},
            )
        )
        self.assertEqual(tg.classification, Classification.OVERSEAS)

    def test_non_mainland_hk_tw_cctld_not_treated_as_mainland(self) -> None:
        clf = CNClassifier(domain_db=self.db)
        hk = clf.classify("news.example.com.hk")
        self.assertNotIn(
            hk.classification,
            (Classification.CONFIRMED_CN, Classification.LIKELY_CN, Classification.PROBED_CN),
        )
        self.assertLess(hk.score, 0.0)

    def test_zero_dns_leak_when_probe_disabled(self) -> None:
        prober = MockProber()
        clf = CNClassifier(domain_db=self.db, prober=prober)  # enable_probe defaults to False!
        obs = [
            DomainObservation(hostname="mystery-site-1.com", request_count=100),
            DomainObservation(hostname="mystery-site-2.com", request_count=50),
            DomainObservation(hostname="223.5.5.5", request_count=20),
        ]
        results = clf.classify_batch(obs)
        self.assertEqual(len(results), 3)
        self.assertEqual(prober.called_hosts, [])
        self.assertEqual(prober.called_ips, [])

    def test_l4_probe_cname_geoip_asn_and_mixed_ip_verdicts(self) -> None:
        prober = MockProber(
            responses={
                # 1. Pure Mainland CN IP + China Telecom ASN + AliCDN CNAME -> PROBED_CN
                "new-cn-app.com": ProbeResult(
                    hostname="new-cn-app.com",
                    backend="mock",
                    cnames=("new-cn-app.com.w.cdngslb.com",),
                    ips=("114.80.10.20",),
                    geo_records=(IPGeoInfo(ip="114.80.10.20", country_code="CN", asn=4134, as_org="CHINANET"),),
                ),
                # 2. Global CDN CNAME (CloudFront) even with CN edge IP -> GREY_ZONE
                "global-cdn-site.com": ProbeResult(
                    hostname="global-cdn-site.com",
                    backend="mock",
                    cnames=("d12345.cloudfront.net",),
                    ips=("52.80.1.1",),
                    geo_records=(IPGeoInfo(ip="52.80.1.1", country_code="CN", asn=38365),),
                ),
                # 3. Mixed CN + HK IPs -> GREY_ZONE (split-horizon / multi-region)
                "split-region.com": ProbeResult(
                    hostname="split-region.com",
                    backend="mock",
                    ips=("114.80.10.20", "45.10.20.30"),
                    geo_records=(
                        IPGeoInfo(ip="114.80.10.20", country_code="CN", asn=4134),
                        IPGeoInfo(ip="45.10.20.30", country_code="HK", asn=13335),
                    ),
                ),
                # 4. All Hong Kong / US IPs -> OVERSEAS (HK is NOT Mainland China)
                "hk-service.com": ProbeResult(
                    hostname="hk-service.com",
                    backend="mock",
                    ips=("45.10.20.30",),
                    geo_records=(IPGeoInfo(ip="45.10.20.30", country_code="HK", asn=4760),),
                ),
            },
            ip_responses={
                "223.5.5.5": IPGeoInfo(ip="223.5.5.5", country_code="CN", asn=37963, as_org="Alibaba"),
            },
        )
        clf = CNClassifier(
            domain_db=self.db,
            prober=prober,
            config=ClassifierConfig(enable_probe=True, max_probes=10),
        )

        r1 = clf.classify("new-cn-app.com")
        self.assertEqual(r1.classification, Classification.PROBED_CN)
        self.assertGreaterEqual(r1.confidence, 0.90)

        r2 = clf.classify("global-cdn-site.com")
        self.assertEqual(r2.classification, Classification.GREY_ZONE)

        r3 = clf.classify("split-region.com")
        self.assertEqual(r3.classification, Classification.GREY_ZONE)

        r4 = clf.classify("hk-service.com")
        self.assertEqual(r4.classification, Classification.OVERSEAS)

        r_ip = clf.classify("223.5.5.5")
        self.assertEqual(r_ip.classification, Classification.PROBED_CN)
        self.assertEqual(r_ip.recommended_rule_kind, RuleSuggestionKind.NONE)

    def test_l4_probe_budget_prioritizes_highest_traffic_and_skips_user_decided(self) -> None:
        prober = MockProber(
            responses={
                "high-traffic.com": ProbeResult(
                    hostname="high-traffic.com",
                    backend="mock",
                    ips=("114.80.1.1",),
                    geo_records=(IPGeoInfo(ip="114.80.1.1", country_code="CN", asn=4134),),
                ),
                "low-traffic.com": ProbeResult(
                    hostname="low-traffic.com",
                    backend="mock",
                    ips=("1.1.1.1",),
                    geo_records=(IPGeoInfo(ip="1.1.1.1", country_code="US", asn=13335),),
                ),
            }
        )
        decisions = {
            "decided-high.com": UserDecision(
                domain="decided-high.com", action=UserDecisionAction.KEEP_PROXY
            )
        }
        clf = CNClassifier(domain_db=self.db, prober=prober, decisions=decisions)
        obs = [
            DomainObservation(hostname="low-traffic.com", request_count=2),
            DomainObservation(hostname="decided-high.com", request_count=999),
            DomainObservation(hostname="high-traffic.com", request_count=500),
        ]
        results = clf.classify_batch(obs, enable_probe=True, max_probes=1)
        # Budget = 1: decided-high.com skipped, high-traffic.com probed, low-traffic.com untouched
        self.assertEqual(prober.called_hosts, ["high-traffic.com"])
        self.assertEqual(results[0].classification, Classification.UNKNOWN)
        self.assertEqual(results[2].classification, Classification.PROBED_CN)

    def test_probe_cache_roundtrip_and_ttl(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cache = ProbeCache(Path(tmpdir) / "cache.db", ttl_seconds=60)
            sample = ProbeResult(
                hostname="cached.cn-app.com",
                backend="hybrid",
                cnames=("cached.cn-app.com.w.cdngslb.com",),
                ips=("114.80.1.1",),
                geo_records=(IPGeoInfo(ip="114.80.1.1", country_code="CN", asn=4134, as_org="CHINANET"),),
                probed_at=1000.0,
            )
            cache.put(sample)
            hit = cache.get("cached.cn-app.com", now=1030.0)
            self.assertIsNotNone(hit)
            assert hit is not None
            self.assertTrue(hit.from_cache)
            self.assertEqual(hit.cnames, ("cached.cn-app.com.w.cdngslb.com",))
            self.assertEqual(hit.geo_records[0].asn, 4134)

            # Expired after TTL
            self.assertIsNone(cache.get("cached.cn-app.com", now=1100.0))


if __name__ == "__main__":
    unittest.main()
