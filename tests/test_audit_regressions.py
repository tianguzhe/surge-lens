"""Regression checks for routing scope, collection failures, and cross-source accounting."""

from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from surgelens import storage
from surgelens.cli import main
from surgelens.cn_detector.classifier import CNClassifier
from surgelens.cn_detector.domain_db import DomainDatabase, download_and_build_cn_db
from surgelens.cn_detector.domain_utils import (
    extract_root_domain,
    is_safe_suffix,
    match_suffix_set,
)
from surgelens.cn_detector.models import IPGeoInfo, ProbeResult, UserDecisionAction
from surgelens.cn_detector.prober import ProbeCache, SurgeCliProber
from surgelens.pipeline import (
    _build_snapshot_final_rows,
    _ingest_recent_anomalies,
    _WatchSession,
    generate_report,
    run_snapshot,
)
from surgelens.ruleset_builder import (
    CN_DIRECT_PUBLIC_SUFFIXES,
    build_all_rulesets,
    load_rule_entries_from_file,
)
from surgelens.storage import FinalHitRow, SurgeLensDB
from surgelens.surge_cli import (
    SurgeClient,
    SurgeStatus,
    TrafficStatRecord,
    parse_request_event,
)

DAY = "2026-12-24"
HOST = "api.sample.net"


def hit(n, day=DAY, src="snapshot:today", host=HOST):
    return FinalHitRow(day, host, "P", "Safari", src, "", "FINAL", n, down_bytes=10 * n)


ROOT = Path(__file__).resolve().parents[1]


class AuditRegressionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.db = SurgeLensDB(self.tmp / "audit.db")
        self.l1 = self.tmp / "cn.txt"
        self.cache = self.tmp / "cache.db"
        # 避免意外的网络访问或调用实机 CLI。
        self.enterContext(patch("urllib.request.urlopen", side_effect=AssertionError("network disabled")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("external command disabled")))

    def report(self, **kw):
        return generate_report(self.db, cn_db_path=self.l1, end_date=DAY, include_html=True, **kw)

    def observations(self):
        return self.db.query_final_observations(days=24, end_date=DAY)

    def session(self):
        client = Mock()
        client.get_status.return_value = SurgeStatus(profile="Demo")
        client.dump_rules.return_value = ["FINAL,P"]
        client.dump_rule_usage.return_value = {}
        return _WatchSession(
            client,
            self.db,
            flush_interval=30,
            usage_interval=1800,
            max_seconds=None,
            log_stream=io.StringIO(),
        )

    def test_public_suffix_wildcards_and_exceptions(self):
        for name in ("com.cn", "in.th", "github.io", "x.kawasaki.jp", "zone.id", "sinaapp.com"):
            self.assertFalse(is_safe_suffix(name), name)
        self.assertTrue(is_safe_suffix("city.kawasaki.jp"))
        self.assertEqual(extract_root_domain("store.city.kawasaki.jp"), "city.kawasaki.jp")
        self.assertEqual(extract_root_domain("blog.sample.in.th"), "sample.in.th")

    def test_help_page_renders(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exit_status:
            main(["--help"])
        self.assertEqual(exit_status.exception.code, 0)
        self.assertIn("watch", output.getvalue())

    def test_watch_creation_only_then_batch_lookup(self):
        # Surge 6.13.1 sends only the initial request. No rule or counters arrive on stdout.
        start = {
            "id": 51,
            "remoteHost": HOST,
            "engineIdentifier": "engine",
            "startDate": 1000,
            "completed": False,
        }
        stream = [{"request": start}, {"request": dict(start, id=52)}]
        proc = Mock()
        proc.stdout = io.StringIO("".join(json.dumps(row) + "\n" for row in stream))
        proc.stderr = None
        done = dict(start, rule="FINAL,P", completed=True, inBytes=500, outBytes=9, policyName="P")
        responses = {
            ("status",): {"profile": "demo", "start-time": 900},
            ("dump", "rule"): {"rules": ["FINAL,P"]},
            ("dump", "rule-usage"): {"rules": {}},
            ("dump", "request"): {
                "active-requests": [dict(done, completed=False, inBytes=100)],
                "recent-requests": [
                    done,
                    dict(done, id=52, rule="DOMAIN,sample.net,DIRECT"),
                    dict(done, id=500),
                    dict(done, engineIdentifier="other"),
                    dict(done, startDate=2000),
                    dict(done, remoteHost="other.net"),
                ],
            },
        }
        session = self.session()
        session.client = SurgeClient()
        session.max_seconds = 0.1
        with (
            patch.object(SurgeClient, "open_watch_request_process", return_value=proc),
            patch.object(SurgeClient, "_run_json", side_effect=lambda *a, **kw: responses[a]),
        ):
            summary = session.run()
        self.assertEqual(
            (summary.events_processed, summary.rules_resolved, summary.final_events_matched), (2, 2, 1)
        )
        self.assertEqual(summary.lookup_errors, 0)
        with contextlib.closing(sqlite3.connect(self.db.db_path)) as conn:
            rows = conn.execute("SELECT hostname, request_count, down_bytes, up_bytes FROM final_hits_daily")
            self.assertEqual(rows.fetchall(), [(HOST, 1, 500, 9)])

    def test_watch_retries_lookup_and_keeps_unmatched_history_out(self):
        session = self.session()
        event = {"id": 15, "remoteHost": HOST, "engineIdentifier": "original", "completed": False}
        session.handle_event(parse_request_event(event))
        done = dict(event, completed=True, rule="FINAL", inBytes=500)
        session.client.dump_request_updates.side_effect = [
            RuntimeError("temporary error"),
            [
                parse_request_event(dict(done, engineIdentifier="other")),
                parse_request_event(dict(done, startDate=2000)),
                parse_request_event(dict(done, remoteHost="other.net")),
            ],
            [parse_request_event(done), parse_request_event(done)],
        ]
        for _ in range(2):
            session.reconcile_requests()
            self.assertEqual(session.summary.unresolved_events, 1)
            self.assertEqual(session.summary.final_events_matched, 0)
        session.reconcile_requests()
        session.reconcile_requests()
        session.flush_buffers()
        self.assertEqual(session.client.dump_request_updates.call_count, 3)
        self.assertEqual(session.summary.unresolved_events, 0)
        self.assertEqual(session.summary.lookup_errors, 1)
        self.assertEqual(session.summary.final_events_matched, 1)

    def test_profile_switch_shared_counter_restart_and_reset(self):
        def sample(profile, counter, start=1000):
            return self.db.record_rule_usage_sample(
                {"FINAL": counter}, engine_start_time=start, profile_name=profile, sample_date=DAY
            ).get("FINAL", 0)

        self.assertEqual(sample("A", 100), 100)
        self.assertEqual(sample("B", 110), 10)
        self.assertEqual(self.db.query_rule_usage(end_date=DAY)[0][0].total_hits, 110)
        self.assertEqual(self.db.query_rule_usage(profile_name="B", end_date=DAY)[0][0].total_hits, 10)
        self.assertEqual(sample("A", 120), 10)
        self.assertEqual(sample("B", 5), 5)
        self.assertEqual(sample("A", 200, start=2000), 200)

    def test_custom_direct_rejections_and_effective_counts(self):
        config = self.tmp / "sources.json"
        config.write_text('{"lean":[{"name":"fixture","url":"https://example.org/list"}]}')
        direct = self.tmp / "direct.txt"
        direct.write_text("gov.cn\nin.th\napi.gov.cn\nexcluded.net\n")
        exclude = self.tmp / "exclude.txt"
        exclude.write_text("excluded.net\n")
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch("surgelens.ruleset_builder.fetch_url_text", return_value="com.cn"),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(
                [
                    "build-rules",
                    "--sources",
                    str(config),
                    "--custom-direct",
                    str(direct),
                    "--custom-exclude",
                    str(exclude),
                    "--out-dir",
                    str(self.tmp),
                    "--min-lean",
                    "1",
                    "--min-full",
                    "1",
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(stdout.getvalue().count("custom_added=1"), 2)
        self.assertIn("in.th", stderr.getvalue())
        self.assertIn("excluded.net", stderr.getvalue())
        for tier in ("Lean", "Full"):
            suffixes, _ = load_rule_entries_from_file(self.tmp / f"CN_Direct_{tier}_RuleSet.list")
            self.assertEqual(suffixes, {"com.cn", "gov.cn"})

    def test_keep_proxy_other_root(self):
        self.l1.write_text("in.th\n")
        self.db.set_decision("private.other.in.th", UserDecisionAction.KEEP_PROXY)
        self.db.upsert_final_hits([hit(5, host="blog.sample.in.th")])
        recs = self.report().recommendations
        self.assertTrue(recs)
        self.assertFalse(any(r.auto_direct for r in recs))

    def test_mixed_certainty(self):
        self.l1.write_text("DOMAIN,api.sample.cn\n")
        self.db.upsert_final_hits([hit(5, host="api.sample.cn"), hit(5, host="news.sample.cn")])
        recs = self.report().recommendations
        self.assertEqual(
            [(r.rule_kind.value, r.rule_target) for r in recs if r.auto_direct], [("DOMAIN", "api.sample.cn")]
        )

    def test_individual_hints_never_recommend_descendants(self):
        prober = Mock()
        prober.probe.return_value = ProbeResult(
            HOST, "mock", ips=("223.5.5.5",), geo_records=(IPGeoInfo("223.5.5.5", "CN"),)
        )
        clf = CNClassifier(prober=prober)
        for host in ("news.sample.cn", HOST):
            data = clf.classify(host, enable_probe=True).to_dict()
            self.assertEqual(data["recommended_rule_kind"], "DOMAIN")
            self.assertEqual(data["recommended_target"], host)

    def test_same_name_devices_never_share_trend(self):
        for key, ns in (("device-a", 100), ("device-b", 1000)):
            self.db.record_run(mode="snapshot", device_name="Mac", device_key=key, benchmark_ns=ns)
        report = self.report()
        self.assertNotIn("900.0%", report.markdown)
        self.assertNotIn("900.0%", report.html_content)

    def test_domain_set_roundtrip(self):
        excluded, exact_exclusions = load_rule_entries_from_file(ROOT / "rules/custom_exclude.txt")
        blocked = {
            parent for d in excluded | exact_exclusions
            if (parent := match_suffix_set(d, CN_DIRECT_PUBLIC_SUFFIXES))
        }
        for tier in ("Lean", "Full"):
            with self.subTest(tier=tier):
                prefix = str(ROOT / f"rules/CN_Direct_{tier}_")
                suffixes, exacts = load_rule_entries_from_file(prefix + "RuleSet.list")
                self.assertTrue(suffixes)
                self.assertTrue(exacts)
                self.assertNotIn("in.th", suffixes)
                public = {s for s in suffixes if not is_safe_suffix(s)}
                self.assertLessEqual(public, CN_DIRECT_PUBLIC_SUFFIXES)
                self.assertTrue(CN_DIRECT_PUBLIC_SUFFIXES - blocked <= public)
                for host in ("www.sina.com.cn", "www.beijing.gov.cn", "www.tsinghua.edu.cn"):
                    if not match_suffix_set(host, blocked):
                        self.assertIsNotNone(match_suffix_set(host, suffixes))
                other_suffixes, other_exacts = load_rule_entries_from_file(prefix + "DomainSet.list")
                self.assertEqual(suffixes ^ other_suffixes, set())
                self.assertEqual(exacts ^ other_exacts, set())

    def test_bad_dump(self):
        self.db.upsert_final_hits([hit(100)])

        def raw(*args, **kw):
            return {
                ("dump", "rule"): {"rules": ["FINAL,P"]},
                ("dump", "traffic-stat-records", "today"): {"error": "no result"},
            }.get(args, {})

        with patch.object(SurgeClient, "_run_json", side_effect=raw), self.assertRaises(ValueError):
            run_snapshot(
                SurgeClient(), self.db, snapshot_date=DAY, include_benchmark=False, include_recent=False
            )
        self.assertEqual([o.request_count for o in self.observations()], [100])

    def test_empty_array_is_different_from_malformed_dump(self):
        with patch.object(SurgeClient, "_run_json", return_value={"result": []}):
            self.assertEqual(SurgeClient().dump_traffic_stat_records(), [])
        for value in ({}, {"result": "error"}, {"result": [{}]}, {"result": [], "error": "unavailable"}):
            with patch.object(SurgeClient, "_run_json", return_value=value):
                with self.assertRaises(ValueError):
                    SurgeClient().dump_traffic_stat_records()
                with self.assertRaises(ValueError):
                    SurgeClient().dump_rules()

    def test_partial_source_aborts_before_publish(self):
        sources = self.tmp / "sources.json"
        sources.write_text(
            json.dumps(
                {
                    "lean": [
                        {"name": "ok", "url": "fixture1"},
                        {"name": "short", "url": "fixture2", "min_entries": 2},
                    ]
                }
            )
        )
        target = self.tmp / "CN_Direct_Lean_DomainSet.list"
        target.write_text("preserved")
        with self.assertRaisesRegex(RuntimeError, "short"):
            build_all_rulesets(
                sources_path=sources,
                out_dir=self.tmp,
                min_lean_entries=1,
                min_full_entries=1,
                fetcher={"fixture1": "valid.net", "fixture2": "only.net"},
            )
        self.assertEqual(target.read_text(), "preserved")

    def test_late_sample_does_not_reset_counter(self):
        for ns, count in ((1, 100), (3, 120), (2, 110), (4, 130)):
            self.db.record_rule_usage_sample({"FINAL": count}, sampled_ns=ns, sample_date=DAY)
        top, _ = self.db.query_rule_usage(end_date=DAY)
        self.assertEqual(top[0].total_hits, 130)

    def test_new_rule_does_not_inherit_old_sample_days(self):
        self.db.sync_profile_rules("p", ["DOMAIN,old.net,DIRECT", "FINAL,P"])
        for i in range(1, 8):
            self.db.record_rule_usage_sample({"FINAL": i}, sample_date=f"2026-12-{i + 10}")
        self.db.sync_profile_rules("p", ["DOMAIN,old.net,DIRECT", "DOMAIN,new.net,DIRECT", "FINAL,P"])
        self.db.record_rule_usage_sample({"FINAL": 8}, sample_date=DAY)
        self.assertEqual([r.rule_key for r in self.report().zombie_rules], ["DOMAIN,old.net"])

    def test_v2_upgrade_preserves_baseline_and_history(self):
        self.db.sync_profile_rules("p", ["FINAL,P"])
        with contextlib.closing(sqlite3.connect(self.db.db_path)) as conn, conn:
            conn.executescript("""
                DROP TABLE rule_usage_daily;
                DROP TABLE rule_usage_state;
                CREATE TABLE rule_usage_daily (
                    date TEXT, device_key TEXT, rule_key TEXT, rule_text TEXT, source_file TEXT,
                    hit_delta INTEGER, PRIMARY KEY(date,device_key,rule_key)
                );
                CREATE TABLE rule_usage_state (
                    device_key TEXT, rule_key TEXT, last_counter INTEGER, engine_start_time REAL,
                    engine_uptime REAL, updated_at TEXT, PRIMARY KEY(device_key,rule_key)
                );
                INSERT INTO rule_usage_daily VALUES ('2026-12-24','local','FINAL','FINAL,P','src',100);
                INSERT INTO rule_usage_state VALUES ('local','FINAL',100,1000,11,'t');
            """)
        for _ in range(2):
            db = SurgeLensDB(self.db.db_path)
            db.record_rule_usage_sample({"FINAL": 110}, profile_name="p", sample_date=DAY)
            db.record_rule_usage_sample({"FINAL": 5}, profile_name="q", sample_date=DAY)
            self.assertEqual(db.query_rule_usage(profile_name="p", end_date=DAY)[0][0].total_hits, 110)
            self.assertEqual(db.query_rule_usage(end_date=DAY)[0][0].total_hits, 115)

    def test_concurrent_same_counter(self):
        self.db.record_rule_usage_sample({"FINAL": 100}, sample_date=DAY)
        barrier = threading.Barrier(2)
        impl = storage._compute_monotonic_delta

        def simultaneous(*args, **kwargs):
            # 让两次读取十分接近。若已串行化，首个写者等一秒后继续。
            with contextlib.suppress(threading.BrokenBarrierError):
                barrier.wait(timeout=1.0)
            return impl(*args, **kwargs)

        with (
            patch.object(storage, "_compute_monotonic_delta", simultaneous),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            tasks = [
                pool.submit(self.db.record_rule_usage_sample, {"FINAL": 110}, sample_date=DAY)
                for _ in range(2)
            ]
            for task in tasks:
                task.result(timeout=10)
        top, _ = self.db.query_rule_usage(end_date=DAY)
        self.assertEqual(top[0].total_hits, 110)

    def test_month_then_later_day(self):
        self.db.upsert_final_hits([hit(100, "2026-12-20", "snapshot:this-month:2026-12"), hit(30)])
        (o,) = self.observations()
        self.assertEqual((o.request_count, o.down_bytes), (130, 1300))

    def test_apportionment(self):
        record = TrafficStatRecord(HOST, "P", "en0", 5, 5, 5)
        rows = _build_snapshot_final_rows(
            {HOST: "FINAL"},
            {HOST: [record]},
            {HOST: {"A": 3, "B": 3, "C": 3, "D": 1}},
            day=DAY,
            source_tag="snapshot:today",
            device_key="local",
        )
        self.assertEqual(
            tuple(sum(getattr(r, k) for r in rows) for k in ("request_count", "up_bytes", "down_bytes")),
            (5, 5, 5),
        )

    def test_watch_shutdown(self):
        session = self.session()

        def consume():
            session.handle_event(parse_request_event({"remoteHost": HOST, "id": 1, "rule": "FINAL"}))
            session.stop_event.set()
            return 0

        with (
            patch.object(session, "_consume_stream_once", consume),
            patch.object(
                self.db, "upsert_final_hits", side_effect=sqlite3.OperationalError("database is locked")
            ),
            self.assertRaisesRegex(RuntimeError, "unsaved data: 1 FINAL"),
        ):
            session.run()

    def test_late_final(self):
        session = self.session()
        base = {"remoteHost": HOST, "id": 1}
        with patch("surgelens.pipeline.today_str", return_value=DAY):
            session.handle_event(parse_request_event(dict(base, inBytes=50)))
            session.handle_event(parse_request_event(dict(base, inBytes=100, rule="FINAL")))
            session.flush_buffers()
        (o,) = self.observations()
        self.assertEqual((o.request_count, o.down_bytes), (1, 100))

    def test_anomaly_order(self):
        ev = parse_request_event({"remoteHost": HOST, "id": 55, "rule": "FINAL", "failed": True})
        session = self.session()
        with patch("surgelens.pipeline.today_str", return_value=DAY):
            session.handle_event(ev)
            _ingest_recent_anomalies(self.db, [ev], day=DAY)
            session.flush_buffers()
        (row,) = self.db.query_top_anomalies(end_date=DAY)
        self.assertEqual(row.fail_count, 1)

    def test_no_probe_cache(self):
        ProbeCache(self.cache).put(
            ProbeResult(HOST, "surge-cli", ips=("8.8.8.8",), geo_records=(IPGeoInfo("8.8.8.8", "US"),))
        )
        out = io.StringIO()
        with (
            patch.object(
                SurgeCliProber, "_run_raw", side_effect=[{"addresses": ["223.5.5.5"]}, {"country": "CN"}]
            ) as fake,
            contextlib.redirect_stdout(out),
        ):
            main(
                [
                    "classify",
                    HOST,
                    "--cn-db",
                    str(self.l1),
                    "--json",
                    "--probe-cn",
                    "--probe-backend",
                    "surge-cli",
                    "--no-probe-cache",
                    "--probe-cache",
                    str(self.cache),
                ]
            )
        self.assertEqual((json.loads(out.getvalue())[0]["classification"], fake.call_count), ("PROBED_CN", 2))

    def test_requested_backend(self):
        ProbeCache(self.cache).put(
            ProbeResult(
                HOST, "hybrid-doh+surge-geoip", ips=("8.8.8.8",), geo_records=(IPGeoInfo("8.8.8.8", "US"),)
            )
        )
        out = io.StringIO()
        with (
            patch.object(
                SurgeCliProber, "_run_raw", side_effect=[{"addresses": ["223.5.5.5"]}, {"country": "CN"}]
            ) as fake,
            contextlib.redirect_stdout(out),
        ):
            main(
                [
                    "classify",
                    HOST,
                    "--cn-db",
                    str(self.l1),
                    "--json",
                    "--probe-cn",
                    "--probe-backend",
                    "surge-cli",
                    "--probe-cache",
                    str(self.cache),
                ]
            )
        self.assertEqual((json.loads(out.getvalue())[0]["classification"], fake.call_count), ("PROBED_CN", 2))

    def test_geo_partial(self):
        p = SurgeCliProber(cache=ProbeCache(self.cache))
        with patch.object(
            p,
            "_run_raw",
            side_effect=[
                {"addresses": ["223.5.5.5", "8.8.8.8"]},
                {"country": "CN", "asn": 37963},
                TimeoutError(),
            ],
        ):
            r = CNClassifier(prober=p).classify(HOST, enable_probe=True)
        self.assertNotIn(r.classification.value, ("PROBED_CN", "OVERSEAS"))

    def test_empty_cache(self):
        p = SurgeCliProber(cache=ProbeCache(self.cache))
        with patch.object(p, "_run_raw", return_value={}):
            p.probe(HOST)
        self.assertIsNone(ProbeCache(self.cache, read_only=True).get_offline_geo_result(HOST))

    def test_empty_update(self):
        self.l1.write_text("previous.net\n")
        response = io.BytesIO(b"openai.com\n")
        with patch("urllib.request.urlopen", return_value=response):
            n, _ = download_and_build_cn_db(
                self.l1, sources=["https://example.org/list"], exclude_suffixes={"openai.com"}
            )
        self.assertEqual(n, 0)
        self.assertEqual(self.l1.read_text(), "previous.net\n")

    def test_profile_filter(self):
        self.db.sync_profile_rules("new", ["DOMAIN,api.sample.net,DIRECT"])
        self.db.record_rule_usage_sample({"DOMAIN,api.sample.net": 10}, source_file="old", sample_date=DAY)
        top, _ = self.db.query_rule_usage(profile_name="new", device_key="local", end_date=DAY)
        self.assertEqual([r.total_hits for r in top], [])

    def test_benchmark_scope(self):
        for device, ns in [("A", 100), ("B", 1000)]:
            self.db.record_run(
                mode="snapshot", device_name=device, device_key=device, benchmark_ns=ns, profile_name="same"
            )
        report = self.report()
        trend = next((s for s in report.markdown.splitlines() if "average-ns" in s), "")
        self.assertNotIn("900.0%", trend)

    def test_exclusion_serialization(self):
        db = DomainDatabase(suffix_domains=["sample.net"], exclude_exact=[HOST])
        self.assertFalse(db.match(HOST).matched)
        db.dump_normalized_file(self.l1)
        self.assertFalse(DomainDatabase.from_files([self.l1]).match(HOST).matched)

    def test_anomaly_latest(self):
        for day, remark in [("2026-12-23", "zzz older"), (DAY, "aaa newer")]:
            ev = parse_request_event({"remoteHost": HOST, "failed": True, "remark": remark})
            _ingest_recent_anomalies(self.db, [ev], day=day)
        (row,) = self.db.query_top_anomalies(end_date=DAY)
        self.assertEqual(row.last_remark, "aaa newer")

    def test_control_offline(self):
        self.db.upsert_final_hits([hit(7)])
        with (
            patch("socket.getaddrinfo", side_effect=AssertionError("DNS disabled")) as dns,
            patch("urllib.request.urlopen", side_effect=AssertionError("network disabled")) as net,
            patch("subprocess.Popen", side_effect=AssertionError("external command disabled")) as cli,
        ):
            report = self.report()
            self.assertFalse(report.probe_enabled)
            self.assertTrue(report.html_content and report.markdown)
            for call in (dns, net, cli):
                call.assert_not_called()

    def test_control_same_day_overlap(self):
        self.db.upsert_final_hits([hit(100, src="snapshot:this-month:2026-12"), hit(30)])
        (o,) = self.observations()
        self.assertEqual((o.request_count, o.down_bytes), (100, 1000))


if __name__ == "__main__":
    unittest.main(verbosity=2)
