"""Unit tests for SurgeClient parsing, SQLite storage, snapshot idempotency, watch, and report."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from surgelens.cli import main as cli_main
from surgelens.cn_detector.domain_utils import normalize_process_name
from surgelens.cn_detector.models import Classification, UserDecisionAction
from surgelens.pipeline import generate_report, run_snapshot, run_watch
from surgelens.storage import FinalHitRow, SurgeLensDB, today_str
from surgelens.surge_cli import (
    RequestEvent,
    RuleMatchResult,
    SurgeStatus,
    TrafficStatRecord,
    canonical_rule_key,
    iter_json_stream,
    parse_request_event,
)


class _FakeWatchProc:
    def __init__(self, lines: list[str]) -> None:
        self.stdout = io.StringIO("\n".join(lines) + "\n")
        self.stderr = io.StringIO("")
        self.stdin = None
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.terminated = True

    def wait(self, timeout: float | None = None) -> int:
        return 0


class _FakeSurgeClient:
    """Offline mock of SurgeClient aligned with Surge 6.13.1 real JSON shapes."""

    def __init__(
        self,
        *,
        status: SurgeStatus | None = None,
        rules: list[str] | None = None,
        usage: dict[str, int] | None = None,
        benchmark_ns: int = 132097,
        traffic: list[TrafficStatRecord] | None = None,
        breakdown: dict[str, dict[str, int]] | None = None,
        final_hosts: set[str] | None = None,
        recent: list[RequestEvent] | None = None,
        watch_lines: list[str] | None = None,
    ) -> None:
        self._status = status or SurgeStatus(
            profile="surge",
            profile_path="/Users/mac/Library/Application Support/Surge/Profiles/surge.conf",
            version="6.13.1",
            device_name="mac mini",
            mode="rule",
            start_time=1798080742.9,
            uptime=1000.0,
        )
        self._rules = rules or [
            "DEST-PORT,123,DIRECT",
            "RULE-SET,https://example.com/Direct.list,DIRECT,extended-matching",
            "RULE-SET,https://example.com/Proxy.list,Proxy,extended-matching",
            "RULE-SET,https://example.com/Zombie.list,DIRECT,extended-matching",
            'IP-ASN,59930,"United States",no-resolve',
            "FINAL,Final",
        ]
        self._usage = usage or {
            "DEST-PORT,123": 9,
            "RULE-SET,https://example.com/Proxy.list": 142,
            "FINAL,(null)": 368,
        }
        self._benchmark_ns = benchmark_ns
        self._traffic = traffic or [
            TrafficStatRecord("feishu.cn", "US-West HY2", "en1", 200, 10000, 50000),
            TrafficStatRecord("feishucdn.com", "US-West HY2", "en1", 50, 2000, 80000),
            TrafficStatRecord("cdn-apple.com", "US-West HY2", "en1", 30, 1000, 40000),
            TrafficStatRecord("api.openai.com", "US-West HY2", "en1", 100, 5000, 20000),
            TrafficStatRecord("198.18.0.5", "DIRECT", "en1", 999, 100, 100),  # Fake-IP skipped
            TrafficStatRecord("already-matched.com", "DIRECT", "en1", 500, 1000, 1000),
        ]
        self._breakdown = breakdown or {
            "feishu.cn": {"/Applications/Lark.app/": 60000},
            "feishucdn.com": {"/Applications/Lark.app/": 82000},
            "cdn-apple.com": {"SYSTEM": 41000},
        }
        self._final_hosts = final_hosts if final_hosts is not None else {
            "feishu.cn",
            "feishucdn.com",
            "cdn-apple.com",
            "api.openai.com",
        }
        self._recent = recent or [
            RequestEvent(
                request_id=101,
                remote_host="timeout.example.net:443",
                rule="FINAL",
                policy_name="US-West HY2",
                original_policy_name="Final",
                process_name="/Applications/Lark.app/",
                up_bytes=120,
                down_bytes=0,
                failed=True,
                rejected=False,
                remark="Connection timeout",
            ),
            # Intentional REJECT rule must NOT pollute anomaly table!
            RequestEvent(
                request_id=102,
                remote_host="api.segment.io:443",
                rule="RULE-SET Tracking.list",
                policy_name="REJECT",
                original_policy_name="REJECT",
                process_name="/Applications/Dia.app/",
                up_bytes=0,
                down_bytes=0,
                failed=True,
                rejected=True,
                remark="Rejected by rule",
            ),
        ]
        self._watch_lines = watch_lines or []

    def get_status(self) -> SurgeStatus:
        return self._status

    def dump_rules(self) -> list[str]:
        return list(self._rules)

    def dump_rule_usage(self) -> dict[str, int]:
        return dict(self._usage)

    def benchmark_rule_matching(self) -> int:
        return self._benchmark_ns

    def dump_traffic_stat_records(self, period: str = "today") -> list[TrafficStatRecord]:
        return list(self._traffic)

    def dump_host_process_breakdown(self, period: str = "today") -> dict[str, dict[str, int]]:
        return dict(self._breakdown)

    def rule_match(self, host: str, port: int = 443) -> RuleMatchResult:
        if host in self._final_hosts:
            return RuleMatchResult(rule="FINAL,Final", policy="Local")
        return RuleMatchResult(rule="RULE-SET,Direct.list", policy="DIRECT")

    def dump_recent_requests(self) -> list[RequestEvent]:
        return list(self._recent)

    def open_watch_request_process(self) -> _FakeWatchProc:
        return _FakeWatchProc(self._watch_lines)


class TestSurgeAdapterAndStorage(unittest.TestCase):
    def test_canonical_rule_key_aligns_dump_rule_and_rule_usage(self) -> None:
        self.assertEqual(
            canonical_rule_key("RULE-SET,https://a.com/AI.list,AI,extended-matching"),
            canonical_rule_key("RULE-SET,https://a.com/AI.list"),
        )
        self.assertEqual(canonical_rule_key("DEST-PORT,123,DIRECT"), "DEST-PORT,123")
        self.assertEqual(canonical_rule_key("FINAL,Final"), "FINAL")
        self.assertEqual(canonical_rule_key("FINAL,(null)"), "FINAL")
        self.assertEqual(canonical_rule_key('IP-ASN,59930,"United States",no-resolve'), "IP-ASN,59930")
        self.assertEqual(canonical_rule_key("# comment"), "")

    def test_trailing_slash_process_normalization(self) -> None:
        self.assertEqual(normalize_process_name("/Applications/Lark.app/"), "lark")
        self.assertEqual(normalize_process_name("/Applications/UURemote.app/"), "uuremote")

    def test_rule_usage_monotonic_delta_across_restarts_and_zombie_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "surgelens.db")
            rules = [
                "DEST-PORT,123,DIRECT",
                "RULE-SET,https://a.com/Proxy.list,Proxy,extended-matching",
                "RULE-SET,https://a.com/Zombie.list,DIRECT,extended-matching",
                "FINAL,Final",
            ]
            db.sync_profile_rules("surge", rules)
            rule_map = {canonical_rule_key(r): r for r in rules}

            # Sample 1: initial counter = 100
            d1 = db.record_rule_usage_sample(
                {"RULE-SET,https://a.com/Proxy.list": 100, "FINAL,(null)": 50},
                engine_start_time=1000.0,
                engine_uptime=500.0,
                profile_rules=rule_map,
                sample_date="2026-12-24",
            )
            self.assertEqual(d1["RULE-SET,https://a.com/Proxy.list"], 100)

            # Sample 2: same engine run, counter increases 100 -> 145 (delta = +45)
            d2 = db.record_rule_usage_sample(
                {"RULE-SET,https://a.com/Proxy.list": 145, "FINAL,(null)": 60},
                engine_start_time=1000.0,
                engine_uptime=900.0,
                profile_rules=rule_map,
                sample_date="2026-12-24",
            )
            self.assertEqual(d2["RULE-SET,https://a.com/Proxy.list"], 45)

            # Sample 3: Surge engine restarted (new start_time & lower counter 25 -> delta = +25)
            d3 = db.record_rule_usage_sample(
                {"RULE-SET,https://a.com/Proxy.list": 25, "DEST-PORT,123": 3},
                engine_start_time=2000.0,
                engine_uptime=30.0,
                profile_rules=rule_map,
                sample_date="2026-12-24",
            )
            self.assertEqual(d3["RULE-SET,https://a.com/Proxy.list"], 25)
            self.assertEqual(d3["DEST-PORT,123"], 3)

            # Sample 4: counter cleared mid-session (25 -> 10, delta = +10)
            d4 = db.record_rule_usage_sample(
                {"RULE-SET,https://a.com/Proxy.list": 10},
                engine_start_time=2000.0,
                engine_uptime=120.0,
                profile_rules=rule_map,
                sample_date="2026-12-24",
            )
            self.assertEqual(d4["RULE-SET,https://a.com/Proxy.list"], 10)

            top_rules, zombies = db.query_rule_usage(days=7, end_date="2026-12-24")
            proxy_summary = next(r for r in top_rules if "Proxy.list" in r.rule_key)
            # 100 + 45 + 25 + 10 = 180
            self.assertEqual(proxy_summary.total_hits, 180)
            # Zombie.list had 0 hits; FINAL is excluded from zombies
            zombie_keys = [z.rule_key for z in zombies]
            self.assertEqual(zombie_keys, ["RULE-SET,https://a.com/Zombie.list"])

    def test_snapshot_idempotency_and_report_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "surgelens.db"
            cn_db_path = Path(tmp) / "cn_domains.txt"
            cn_db_path.write_text("feishu.cn\nfeishucdn.com\ncdn-apple.com\n", encoding="utf-8")

            db = SurgeLensDB(db_path)
            client = _FakeSurgeClient()

            # Run snapshot TWICE on same day -> must be strictly idempotent!
            s1 = run_snapshot(client, db, period="today", top=50)
            s2 = run_snapshot(client, db, period="today", top=50)
            self.assertEqual(s1.final_hosts_matched, 4)
            self.assertEqual(s2.final_hosts_matched, 4)
            self.assertEqual(s2.rule_usage_deltas, 0)  # No new hits on immediate repeat

            obs = db.query_final_observations(days=7)
            feishu = next(o for o in obs if o.hostname == "feishu.cn")
            # Request count MUST stay 200 (NOT doubled to 400!)
            self.assertEqual(feishu.request_count, 200)
            self.assertEqual(feishu.up_bytes, 10000)
            self.assertEqual(feishu.down_bytes, 50000)
            self.assertIn("Lark", feishu.process_counts)

            # Generate full report (Markdown + static HTML), 100% offline
            report = generate_report(
                db,
                days=14,
                min_hits=5,
                cn_db_path=cn_db_path,
                probe_cn=False,
                include_html=True,
            )
            by_key = {r.group_key: r for r in report.recommendations}
            self.assertEqual(by_key["feishu.cn"].classification, Classification.CONFIRMED_CN)
            self.assertEqual(by_key["feishucdn.com"].classification, Classification.CONFIRMED_CN)
            # cdn-apple.com was polluted into cn_db_path, MUST be vetoed to GREY_ZONE!
            self.assertEqual(by_key["cdn-apple.com"].classification, Classification.GREY_ZONE)
            self.assertEqual(by_key["openai.com"].classification, Classification.OVERSEAS)

            self.assertIn("DOMAIN-SUFFIX,feishu.cn,DIRECT,extended-matching", report.markdown)
            self.assertNotIn("cdn-apple.com,DIRECT", report.markdown)
            self.assertIn("timeout.example.net", report.markdown)
            self.assertNotIn("api.segment.io", report.markdown)  # REJECT excluded from anomalies!
            self.assertIn("<!DOCTYPE html>", report.html_content)
            self.assertIn("feishu.cn", report.html_content)

            # Mark feishu.cn as added-direct -> filtered out on next report
            db.set_decision("feishu.cn", UserDecisionAction.ADDED_DIRECT, note="added")
            report2 = generate_report(db, days=14, min_hits=5, cn_db_path=cn_db_path)
            self.assertNotIn("feishu.cn", {r.group_key for r in report2.recommendations})

    def test_no_double_counting_between_snapshot_and_watch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "surgelens.db")
            day = today_str()
            db.upsert_final_hits(
                [
                    FinalHitRow(day, "feishu.cn", "Proxy", "Lark", "snapshot:today", "feishu.cn", "FINAL", 100, 1000, 5000),
                    FinalHitRow(day, "feishu.cn", "Proxy", "Lark", "watch", "feishu.cn", "FINAL", 80, 900, 4500),
                ],
                mode="replace",
            )
            obs = db.query_final_observations(days=1)
            self.assertEqual(len(obs), 1)
            # Takes max(100, 80) = 100 rather than 180!
            self.assertEqual(obs[0].request_count, 100)

    def test_watch_deduplicates_request_id_and_flushes_on_exit(self) -> None:
        stream_events = [
            # Active -> Completed updates for SAME request id 5001 (must count as 1 request, 1500 inBytes!)
            json.dumps(
                {
                    "id": 5001,
                    "remoteHost": "internal.feishu.cn:443",
                    "rule": "FINAL",
                    "policyName": "US-West HY2",
                    "pathForStatistics": "/Applications/Lark.app/",
                    "outBytes": 100,
                    "inBytes": 500,
                    "failed": False,
                    "rejected": False,
                }
            ),
            json.dumps(
                {
                    "id": 5001,
                    "remoteHost": "internal.feishu.cn:443",
                    "rule": "FINAL",
                    "policyName": "US-West HY2",
                    "pathForStatistics": "/Applications/Lark.app/",
                    "outBytes": 200,
                    "inBytes": 1500,
                    "failed": False,
                    "rejected": False,
                }
            ),
            # Unexpected failure event
            json.dumps(
                {
                    "id": 5002,
                    "remoteHost": "broken-api.example.com:443",
                    "rule": "FINAL",
                    "policyName": "US-West HY2",
                    "pathForStatistics": "/Applications/Lark.app/",
                    "outBytes": 50,
                    "inBytes": 0,
                    "failed": True,
                    "rejected": False,
                    "remark": "TLS handshake timeout",
                }
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "surgelens.db")
            client = _FakeSurgeClient(watch_lines=stream_events)
            log_buf = io.StringIO()
            summary = run_watch(
                client,
                db,
                flush_interval=60.0,
                usage_interval=3600.0,
                max_seconds=0.6,
                log_stream=log_buf,
            )
            self.assertEqual(summary.events_processed, 2)
            self.assertEqual(summary.final_events_matched, 2)
            self.assertGreaterEqual(summary.flushes_completed, 1)

            obs = db.query_final_observations(days=1)
            by_host = {o.hostname: o for o in obs}
            self.assertEqual(by_host["internal.feishu.cn"].request_count, 1)
            self.assertEqual(by_host["internal.feishu.cn"].down_bytes, 1500)
            self.assertEqual(by_host["broken-api.example.com"].fail_count, 1)

            anomalies = db.query_top_anomalies(days=1)
            self.assertEqual(len(anomalies), 1)
            self.assertEqual(anomalies[0].hostname, "broken-api.example.com")

    def test_iter_json_stream_handles_ndjson_and_pretty_json(self) -> None:
        raw = ['{"id": 1, "remoteHost": "a.com:443"}\n', "{\n", '  "id": 2,\n', '  "remoteHost": "b.com:443"\n', "}\n"]
        parsed = list(iter_json_stream(iter(raw)))
        self.assertEqual(len(parsed), 2)
        ev2 = parse_request_event(parsed[1])
        self.assertIsNotNone(ev2)
        assert ev2 is not None
        self.assertEqual(ev2.remote_host, "b.com:443")

    def test_cli_mark_and_report_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "surgelens.db")
            out_md = str(Path(tmp) / "out.md")
            self.assertEqual(cli_main(["mark", "example.com", "keep-proxy", "--note", "prefer proxy", "--db", db_path]), 0)
            self.assertEqual(cli_main(["mark", "--list", "--db", db_path]), 0)
            self.assertEqual(cli_main(["report", "--db", db_path, "--out", out_md, "--html"]), 0)
            self.assertTrue(Path(out_md).exists())
            self.assertTrue(Path(out_md).with_suffix(".html").exists())
            self.assertEqual(cli_main(["mark", "example.com", "--remove", "--db", db_path]), 0)


if __name__ == "__main__":
    unittest.main()
