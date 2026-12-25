"""Unit tests for root-domain aggregation, conflict detection, and safe Surge rule rendering."""

from __future__ import annotations

import unittest

from surgelens.cn_detector.aggregator import (
    aggregate_recommendations,
    render_markdown_summary,
    render_surge_rules,
)
from surgelens.cn_detector.classifier import CNClassifier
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


class _SimpleProber:
    def __init__(self, responses: dict[str, ProbeResult]) -> None:
        self.responses = responses

    def probe(self, hostname: str) -> ProbeResult:
        return self.responses[hostname]

    def probe_ip(self, ip: str) -> IPGeoInfo | None:
        return None


class TestAggregator(unittest.TestCase):
    def test_aggregates_subdomains_and_deduplicates_rules(self) -> None:
        db = DomainDatabase(suffix_domains=["bilibili.com", "taobao.com"])
        clf = CNClassifier(domain_db=db)
        obs = [
            DomainObservation(hostname="api.bilibili.com", request_count=30, process_counts={"Bilibili": 30}),
            DomainObservation(hostname="live.bilibili.com", request_count=20, process_counts={"Bilibili": 20}),
            DomainObservation(hostname="img.taobao.com", request_count=10, process_counts={"Safari": 10}),
            DomainObservation(hostname="198.18.0.10", request_count=100),  # Fake-IP filtered out
        ]
        results = clf.classify_batch(obs)
        recs = aggregate_recommendations(list(zip(obs, results)))

        self.assertEqual(len(recs), 2)
        bili = next(r for r in recs if r.group_key == "bilibili.com")
        self.assertEqual(bili.subdomain_count, 2)
        self.assertEqual(bili.request_count, 50)
        self.assertTrue(bili.auto_direct)
        self.assertEqual(bili.to_surge_rule(), "DOMAIN-SUFFIX,bilibili.com,DIRECT,extended-matching")

        rules_text = render_surge_rules(recs)
        self.assertIn("DOMAIN-SUFFIX,bilibili.com,DIRECT,extended-matching", rules_text)
        self.assertIn("DOMAIN-SUFFIX,taobao.com,DIRECT,extended-matching", rules_text)

    def test_mixed_subdomain_conflict_blocks_broad_root_rule(self) -> None:
        """If cn.dual.com is CN while us.dual.com is OVERSEAS, NEVER emit DOMAIN-SUFFIX,dual.com!"""
        db = DomainDatabase(suffix_domains=["cn.dual.com"])
        prober = _SimpleProber(
            {
                "us.dual.com": ProbeResult(
                    hostname="us.dual.com",
                    backend="mock",
                    ips=("8.8.8.8",),
                    geo_records=(IPGeoInfo(ip="8.8.8.8", country_code="US", asn=15169),),
                )
            }
        )
        clf = CNClassifier(domain_db=db, prober=prober)
        obs = [
            DomainObservation(hostname="api.cn.dual.com", request_count=40),
            DomainObservation(hostname="us.dual.com", request_count=15),
        ]
        results = clf.classify_batch(obs, enable_probe=True)
        recs = aggregate_recommendations(list(zip(obs, results)))

        cn_rec = next(r for r in recs if r.classification == Classification.CONFIRMED_CN)
        self.assertTrue(cn_rec.has_conflict)
        # Safe: uses cn.dual.com (which does NOT match us.dual.com), NOT dual.com!
        self.assertEqual(cn_rec.rule_kind, RuleSuggestionKind.DOMAIN_SUFFIX)
        self.assertEqual(cn_rec.rule_target, "cn.dual.com")

        rules_text = render_surge_rules(recs)
        self.assertNotIn("DOMAIN-SUFFIX,dual.com,", rules_text)
        self.assertIn("DOMAIN-SUFFIX,cn.dual.com,DIRECT,extended-matching", rules_text)

    def test_multi_tenant_cloud_hosts_never_collapsed(self) -> None:
        db = DomainDatabase(suffix_domains=["aliyuncs.com"])
        clf = CNClassifier(domain_db=db)
        obs = [
            DomainObservation(hostname="bucket-a.oss-cn-hangzhou.aliyuncs.com", request_count=15),
            DomainObservation(hostname="bucket-b.oss-cn-hongkong.aliyuncs.com", request_count=12),
        ]
        results = clf.classify_batch(obs)
        recs = aggregate_recommendations(list(zip(obs, results)))
        rules_text = render_surge_rules(recs)

        self.assertIn("DOMAIN,bucket-a.oss-cn-hangzhou.aliyuncs.com,DIRECT", rules_text)
        self.assertNotIn("DOMAIN-SUFFIX,aliyuncs.com", rules_text)
        self.assertNotIn("bucket-b.oss-cn-hongkong.aliyuncs.com", rules_text)

    def test_user_decisions_filtered_and_markdown_rendered(self) -> None:
        db = DomainDatabase(suffix_domains=["bilibili.com", "taobao.com"])
        decisions = {
            "taobao.com": UserDecision(
                domain="taobao.com",
                action=UserDecisionAction.ADDED_DIRECT,
                note="already in surge.conf",
            )
        }
        clf = CNClassifier(domain_db=db, decisions=decisions)
        obs = [
            DomainObservation(hostname="api.bilibili.com", request_count=10),
            DomainObservation(hostname="img.taobao.com", request_count=20),
        ]
        results = clf.classify_batch(obs)
        recs = aggregate_recommendations(list(zip(obs, results)))
        self.assertEqual([r.group_key for r in recs], ["bilibili.com"])

        md = render_markdown_summary(recs)
        self.assertIn("bilibili.com", md)
        self.assertIn("DOMAIN-SUFFIX,bilibili.com,DIRECT,extended-matching", md)


if __name__ == "__main__":
    unittest.main()
