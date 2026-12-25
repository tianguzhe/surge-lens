"""Regression tests for audit accuracy: user decisions, stream recovery, window and sampling limits."""

from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from surgelens.cn_detector.models import UserDecisionAction
from surgelens.html_report import render_static_html_report
from surgelens.pipeline import generate_report, run_snapshot, run_watch
from surgelens.storage import FinalHitRow, SurgeLensDB
from surgelens.surge_cli import (
    RequestEvent,
    RuleMatchResult,
    SurgeStatus,
    TrafficStatRecord,
    canonical_rule_key,
    iter_json_stream,
)

DAY = "2026-12-24"


def _hit(host: str, count: int = 50, day: str = DAY, source: str = "watch", device: str = "local") -> FinalHitRow:
    return FinalHitRow(day, host, "P", "Safari", source, "", "FINAL", count, device_key=device)


class _Proc:
    def __init__(self, events: list[dict]) -> None:
        self.stdout = io.StringIO("".join(json.dumps(e) + "\n" for e in events))
        self.stderr = None

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        pass

    def wait(self, timeout: float | None = None) -> int:
        return 0


class _Client:
    """Minimal Surge stand-in; `restarts` controls whether each reconnect is a new engine."""

    def __init__(self, *, hosts: tuple[str, ...] = (), restarts: bool = False, empty_match: bool = False) -> None:
        self.hosts = hosts
        self.restarts = restarts
        self.empty_match = empty_match
        self.connects = 0
        self.recent: list[RequestEvent] = []

    def get_status(self) -> SurgeStatus:
        start = 1000.0 + (500.0 * max(0, self.connects - 1) if self.restarts else 0.0)
        return SurgeStatus(profile="p", device_id="dev", start_time=start)

    def dump_rules(self) -> list[str]:
        return ["DEST-PORT,123,DIRECT", "FINAL,Final"]

    def dump_rule_usage(self) -> dict[str, int]:
        return {"FINAL,(null)": 1}

    def dump_traffic_stat_records(self, period: str) -> list[TrafficStatRecord]:
        return [TrafficStatRecord(h, "P", "en0", 5, 1, 1) for h in self.hosts]

    def dump_host_process_breakdown(self, period: str) -> dict[str, dict[str, int]]:
        return {}

    def rule_match(self, host: str, port: int = 443) -> RuleMatchResult:
        if self.empty_match:
            return RuleMatchResult("", "")
        return RuleMatchResult("DEST-PORT,123,DIRECT" if port == 123 else "FINAL,Final", "P")

    def dump_recent_requests(self) -> list[RequestEvent]:
        return self.recent

    def open_watch_request_process(self) -> _Proc:
        self.connects += 1
        if self.connects > 2:
            return _Proc([])
        return _Proc([{"id": i, "remoteHost": "a.example.com:443", "rule": "FINAL", "policyName": "P"} for i in (1, 2, 3)])


class _TempDirCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.db = SurgeLensDB(self.tmp / "t.db")
        self.cn_db = self.tmp / "cn.txt"
        self.cn_db.write_text("foo.com\nrare.com\n", encoding="utf-8")

    def report(self, **kw):
        return generate_report(self.db, cn_db_path=self.cn_db, end_date=DAY, **kw)

    def snapshot(self, client: _Client, day: str = DAY, **kw):
        return run_snapshot(client, self.db, snapshot_date=day, include_benchmark=False, **kw)


class KeepProxyTests(_TempDirCase):
    def test_keep_proxy_subdomain_blocks_parent_suffix(self) -> None:
        # Second case: the marked host had no traffic in the window but must still be protected.
        for marked in ("api.foo.com", "idle.foo.com"):
            with self.subTest(marked):
                self.db.upsert_final_hits([_hit("foo.com"), _hit("www.foo.com"), _hit("api.foo.com")])
                self.db.set_decision(marked, UserDecisionAction.KEEP_PROXY)
                report = self.report(include_html=True)
                self.assertNotIn("DOMAIN-SUFFIX,foo.com", report.markdown)
                self.assertIn("DOMAIN,www.foo.com,DIRECT", report.markdown)
                self.assertNotIn(f"DOMAIN,{marked}", report.markdown)
                self.assertIn("标记为走代理", report.html_content)
                self.db.remove_decision(marked)

    def test_other_decisions_do_not_block_parent_suffix(self) -> None:
        self.db.upsert_final_hits([_hit("foo.com"), _hit("api.foo.com")])
        self.db.set_decision("api.foo.com", UserDecisionAction.IGNORE)
        self.assertIn("DOMAIN-SUFFIX,foo.com,DIRECT", self.report().markdown)


class LowFrequencyTests(_TempDirCase):
    def test_low_hit_cn_sites_are_listed_separately_and_others_stay_hidden(self) -> None:
        self.db.upsert_final_hits([_hit("foo.com"), _hit("rare.com", 2), _hit("unknown-site.com", 2)])
        report = self.report(min_hits=5, include_html=True)
        main, low = report.markdown.split("### 低频国内域名")
        self.assertNotIn("rare.com", main)
        self.assertIn("rare.com", low)
        self.assertIn("DOMAIN-SUFFIX,rare.com,DIRECT", low)
        self.assertIn("rare.com", report.html_content)
        self.assertNotIn("unknown-site.com", report.markdown)


class StreamTests(unittest.TestCase):
    def test_garbage_is_discarded_and_later_events_survive(self) -> None:
        for bad in ("notice\n", '{"broken": \n', '{"broken"}\n', '{"id": 0} trailing\n'):
            with self.subTest(bad):
                dropped: list[str] = []
                stream = iter([bad, '{"id": 1}\n', "{\n", '  "id": 2,\n', '  "x": {}\n', "}\n"])
                parsed = [o["id"] for o in iter_json_stream(stream, on_discard=dropped.append)]
                self.assertEqual(parsed[-2:], [1, 2])
                self.assertEqual(len(dropped), 1)

    def test_logic_rule_key_ignores_parentheses_in_policy(self) -> None:
        cond = "AND,((DOMAIN,a.com),(DEST-PORT,1))"
        self.assertEqual(canonical_rule_key(f"{cond},Proxy (HK)"), canonical_rule_key(cond))


class WatchReconnectTests(_TempDirCase):
    def _count(self, client: _Client) -> int:
        return run_watch(client, self.db, max_seconds=2.0, log_stream=io.StringIO()).final_events_matched

    def test_reused_ids_count_again_after_engine_restart(self) -> None:
        self.assertEqual(self._count(_Client(restarts=True)), 6)

    def test_plain_reconnect_does_not_double_count(self) -> None:
        self.assertEqual(self._count(_Client()), 3)


class SnapshotTests(_TempDirCase):
    def test_empty_rule_match_is_an_error_and_keeps_existing_rows(self) -> None:
        self.db.upsert_final_hits([_hit("a.com", 5, source="snapshot:today", device="dev")])
        summary = self.snapshot(_Client(hosts=("a.com",), empty_match=True))
        self.assertEqual(summary.rule_match_errors, 1)
        self.assertEqual(len(self.db.query_final_observations(days=1, end_date=DAY)), 1)

    def test_ntp_servers_are_matched_on_port_123(self) -> None:
        self.snapshot(_Client(hosts=("time.apple.com", "0.pool.ntp.org", "ntp.aliyun.com", "time.com", "a.com")))
        hosts = {o.hostname for o in self.db.query_final_observations(days=1, end_date=DAY)}
        self.assertEqual(hosts, {"time.com", "a.com"})

    def test_same_failure_seen_on_two_days_counts_once(self) -> None:
        client = _Client()
        client.recent = [
            RequestEvent(9, "bad.com:443", "FINAL", "P", "P", "x", 0, 0, True, False,
                         start_date=datetime(2026, 12, 23, 23, 50).timestamp())
        ]
        for day in ("2026-12-23", DAY):
            self.snapshot(client, day)
        self.assertEqual([a.fail_count for a in self.db.query_top_anomalies(end_date=DAY)], [1])


class IdleRuleTests(_TempDirCase):
    def _sample(self, days: int) -> None:
        self.db.sync_profile_rules("p", ["DOMAIN,idle.com,DIRECT", "FINAL,Final"])
        for i in range(days):
            self.db.record_rule_usage_sample({"FINAL": i + 1}, sample_date=f"2026-12-{24 - i:02d}", engine_start_time=i * 100 + 1)

    def test_idle_rules_need_seven_sampled_days(self) -> None:
        self._sample(6)
        report = self.report(include_html=True)
        self.assertEqual(report.rule_sample_days, 6)
        for text in (report.markdown, report.html_content):
            self.assertNotIn("idle.com", text)
            self.assertIn("不足 7 天", text)

    def test_idle_rules_listed_once_sampled_enough(self) -> None:
        self._sample(7)
        report = self.report()
        self.assertIn("DOMAIN,idle.com,DIRECT", report.markdown)
        self.assertIn("idle.com", render_static_html_report(report))


class MonthWindowTests(_TempDirCase):
    def test_running_month_total_needs_a_window_covering_the_month(self) -> None:
        self.db.upsert_final_hits([_hit("a.com", 3, source="snapshot:today"), _hit("a.com", 900, source="snapshot:this-month:2026-12")])
        for days, expected in ((1, 3), (23, 3), (24, 900)):
            with self.subTest(days):
                obs = self.db.query_final_observations(days=days, end_date=DAY)
                self.assertEqual([o.request_count for o in obs], [expected])


class MigrationTests(unittest.TestCase):
    def test_interrupted_migration_rolls_back_and_can_be_retried(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "v1.db"
            SurgeLensDB(path).upsert_final_hits([_hit("a.com", 7)])
            conn = sqlite3.connect(path)
            conn.executescript(
                """
                CREATE TABLE old AS SELECT date, hostname, policy, process, source, root_domain, rule_text,
                    request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen FROM final_hits_daily;
                DROP TABLE final_hits_daily;
                ALTER TABLE old RENAME TO final_hits_daily;
                """
            )
            conn.close()

            real = sqlite3.Connection

            class _Crashing(real):
                def execute(self, sql, *args):  # type: ignore[no-untyped-def]
                    if "FROM final_hits_daily_v1" in sql:
                        raise sqlite3.OperationalError("disk I/O error")
                    return super().execute(sql, *args)

                def executescript(self, sql):  # type: ignore[no-untyped-def]
                    if "FROM final_hits_daily_v1" in sql:
                        super().executescript(sql.split("INSERT OR REPLACE")[0])
                        raise sqlite3.OperationalError("disk I/O error")
                    return super().executescript(sql)

            connect = sqlite3.connect
            with (
                patch("surgelens.storage.sqlite3.connect", lambda *a, **k: connect(*a, factory=_Crashing, **k)),
                self.assertRaises(sqlite3.OperationalError),
            ):
                SurgeLensDB(path)

            obs = SurgeLensDB(path).query_final_observations(days=1, end_date=DAY)
            self.assertEqual([o.request_count for o in obs], [7])


if __name__ == "__main__":
    unittest.main()
