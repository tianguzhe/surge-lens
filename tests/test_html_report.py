import json
import re
import unittest

from surgelens.cn_detector.models import (
    AggregatedRecommendation,
    Classification,
    RuleSuggestionKind,
)
from surgelens.html_report import render_static_html_report
from surgelens.pipeline import AuditReport
from surgelens.storage import AnomalyRow, BenchmarkPoint, RuleUsageSummary


def _rec(name: str, cls: Classification, **kw) -> AggregatedRecommendation:
    is_cn = cls in (Classification.CONFIRMED_CN, Classification.LIKELY_CN, Classification.PROBED_CN)
    values = {
        "group_key": name,
        "classification": cls,
        "confidence": 0.9,
        "rule_kind": RuleSuggestionKind.DOMAIN_SUFFIX if is_cn else RuleSuggestionKind.NONE,
        "rule_target": name if is_cn else "",
        "auto_direct": cls == Classification.CONFIRMED_CN,
        "hostnames": [name],
        "request_count": 10,
        "total_bytes": 2048,
    }
    return AggregatedRecommendation(**(values | kw))


def _report(**kw) -> AuditReport:
    values = {
        "generated_at": "2026-01-01 00:00:00", "days": 14, "min_hits": 5, "probe_enabled": False, "cn_db_entries": 1,
        "recommendations": [], "top_rules": [], "zombie_rules": [], "benchmarks": [], "anomalies": [], "decisions": {}, "markdown": "",
        "rule_sample_days": 7,
    }
    return AuditReport(**(values | kw))


def _data(page: str) -> list[dict]:
    match = re.search(r'<script type="application/json" id="data">(.*?)</script>', page, re.DOTALL)
    assert match
    return json.loads(match.group(1))


class HtmlReportTests(unittest.TestCase):
    def test_only_confirmed_is_preselected_and_only_cn_is_selectable(self) -> None:
        page = render_static_html_report(_report(recommendations=[
            _rec("a.com", Classification.CONFIRMED_CN),
            _rec("b.cn", Classification.LIKELY_CN),
            _rec("apple.com", Classification.GREY_ZONE),
        ]))
        self.assertEqual(
            [(i["name"], i["checked"], i["rule"]) for i in _data(page)],
            [("a.com", True, "DOMAIN-SUFFIX"), ("b.cn", False, "DOMAIN-SUFFIX"), ("apple.com", False, "")],
        )
        self.assertEqual(page.count('class="pick"'), 2)

    def test_untrusted_text_cannot_inject_markup_or_placeholders(self) -> None:
        evil = "</script><img src=x>{{data}}"
        page = render_static_html_report(_report(
            recommendations=[_rec("a.com", Classification.CONFIRMED_CN, top_processes=[(evil, 1)])],
            top_rules=[RuleUsageSummary("k", f"DOMAIN,{evil}", "", 3)],
            zombie_rules=[RuleUsageSummary("z", f"DOMAIN,{evil}", "", 0)],
            anomalies=[AnomalyRow("2026-01-01", "x.com", evil, "P", "", 1, 1, evil)],
        ))
        self.assertNotIn("<img", page)
        self.assertEqual(_data(page)[0]["procs"], evil)

    def test_empty_report_has_no_leftover_placeholders(self) -> None:
        page = render_static_html_report(_report())
        self.assertNotRegex(page, r"\{\{\w+\}\}")
        self.assertIn("surgelens snapshot", page)

    def test_benchmark_trend_ignores_other_devices(self) -> None:
        page = render_static_html_report(_report(benchmarks=[
            BenchmarkPoint("t3", "p", "mac", 2000),
            BenchmarkPoint("t2", "p", "phone", 9000),
            BenchmarkPoint("t1", "p", "mac", 1000),
        ]))
        self.assertIn("慢 100.0%", page)


if __name__ == "__main__":
    unittest.main()
