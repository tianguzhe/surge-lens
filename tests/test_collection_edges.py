"""Boundaries between the CLI, concurrent collection and durable report data."""

from __future__ import annotations

import io
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from surgelens import CNClassifier, DomainDatabase, SurgeClient, SurgeLensDB
from surgelens.cli import main
from surgelens.cn_detector.classifier import ClassifierConfig
from surgelens.cn_detector.prober import (
    ProbeCache,
    SurgeCliProber,
    _extract_geo_from_surge_json,
)
from surgelens.pipeline import _WatchSession
from surgelens.storage import FinalHitRow
from surgelens.surge_cli import InvalidSurgeResponse, parse_request_event

DAY = "2026-12-24"
HOST = "api.example.net"


class CollectionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = SurgeLensDB(self.root / "audit.db")

    def test_late_snapshot_cannot_replace_newer_data_or_resurrect_deleted_rows(self):
        def save(count, when, device="local"):
            rows = (
                [FinalHitRow(DAY, HOST, "P", "A", "snapshot:today", "", "FINAL", count, device_key=device)]
                if count
                else []
            )
            return self.db.replace_snapshot_hits(
                rows, day=DAY, source="snapshot:today", sampled_ns=when, device_key=device
            )

        save(30, 20)
        with self.assertRaisesRegex(RuntimeError, "Newer snapshot"):
            save(5, 10)
        self.assertEqual(self.db.query_final_observations(end_date=DAY)[0].request_count, 30)
        save(0, 40)
        with self.assertRaises(RuntimeError):
            save(35, 30)
        self.assertEqual(self.db.query_final_observations(end_date=DAY), [])
        self.assertEqual(save(10, 10, "mobile"), 1)

    def test_inventory_and_usage_rollback_together(self):
        def sample(rule, ns):
            self.db.record_rule_usage_sample(
                {"FINAL": ns},
                profile_name="p",
                profile_rules={rule: f"{rule},P"},
                sync_inventory=True,
                sampled_ns=ns,
                sample_date=DAY,
            )

        sample("DOMAIN,kept.net", 20)
        sample("DOMAIN,late.net", 10)
        with (
            patch("surgelens.storage._compute_monotonic_delta", side_effect=RuntimeError("interrupted")),
            self.assertRaises(RuntimeError),
        ):
            sample("DOMAIN,failed.net", 40)
        top, idle = self.db.query_rule_usage(end_date=DAY)
        self.assertEqual([r.total_hits for r in top], [20])
        self.assertEqual([r.rule_key for r in idle], ["DOMAIN,kept.net"])
        sample("DOMAIN,next.net", 30)
        self.assertEqual(self.db.query_rule_usage(end_date=DAY)[0][0].total_hits, 30)

    def test_connections_close_on_success_and_failure(self):
        for store in (self.db, ProbeCache(self.root / "cache.db")):
            with store._connect() as conn:
                conn.execute("SELECT 1")
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
            with self.assertRaises(RuntimeError), store._connect() as conn:
                raise RuntimeError("interrupted")
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")

    def test_active_request_survives_slow_rule_evaluation_and_malformed_neighbours(self):
        client = Mock()
        session = _WatchSession(
            client, self.db, flush_interval=30, usage_interval=30, max_seconds=None, log_stream=io.StringIO()
        )
        session._read_stream(
            io.StringIO(
                '{"id":2,"remoteHost":"bad.example.net","startDate":1e30}\n'
                '{"id":3,"remoteHost":"api.example.net","completed":false}\n'
            )
        )
        event = {"id": 3, "remoteHost": HOST, "completed": False}
        client.dump_request_updates.return_value = [parse_request_event(event)]
        for _ in range(8):
            session.reconcile_requests()
        client.dump_request_updates.return_value = [
            parse_request_event(dict(event, rule="FINAL", inBytes=10)),
            parse_request_event(dict(event, rule="FINAL", inBytes=30, completed=True)),
        ]
        session.reconcile_requests()
        session.flush_buffers()
        self.assertEqual(session.summary.unresolved_events, 0)
        (obs,) = self.db.query_final_observations()
        self.assertEqual((obs.hostname, obs.request_count, obs.down_bytes), (HOST, 1, 30))

    def test_report_cannot_replace_input_database(self):
        path = self.db.db_path
        before = path.read_bytes()
        with redirect_stderr(io.StringIO()):
            code = main(["report", "--db", str(path), "--out", str(path)])
        self.assertNotEqual(code, 0)
        self.assertEqual(path.read_bytes(), before)

    def test_html_output_does_not_destroy_markdown(self):
        out = self.root / "audit.html"
        with redirect_stdout(io.StringIO()):
            code = main(
                [
                    "report",
                    "--db",
                    str(self.db.db_path),
                    "--out",
                    str(out),
                    "--cn-db",
                    str(self.root / "empty"),
                    "--no-probe-cache",
                    "--html",
                ]
            )
        self.assertEqual(code, 0)
        self.assertTrue(out.read_text().startswith("<!DOCTYPE html>"))
        self.assertTrue(out.with_suffix(".md").read_text().startswith("# SurgeLens"))


class AdapterTests(unittest.TestCase):
    def test_invalid_fields_cannot_erase_real_matches(self):
        for bad in (" ", [], None, {"error": "bad rule"}):
            with (
                patch.object(SurgeClient, "_run_json", return_value={"rule": bad}),
                self.assertRaises(InvalidSurgeResponse),
            ):
                SurgeClient().rule_match(HOST)
        for count in (-1, True, 0.9, 2**63, "error"):
            data = {"result": [{"host": HOST, "requestCount": count}]}
            with (
                patch.object(SurgeClient, "_run_json", return_value=data),
                self.assertRaises(InvalidSurgeResponse),
            ):
                SurgeClient().dump_traffic_stat_records()

    def test_malformed_recent_record_does_not_discard_other_failures(self):
        data = {
            "requests": [{"remoteHost": HOST, "id": "invalid"}, {"remoteHost": HOST, "id": 7, "failed": True}]
        }
        with patch.object(SurgeClient, "_run_json", return_value=data):
            self.assertEqual([r.request_id for r in SurgeClient().dump_recent_requests()], [7])

    def test_geoip_prefers_iso_code_over_name_and_handles_null_results(self):
        payload = {"result": {"data": {"country": "China", "countryCode": "cn", "asn": "AS4134"}}}
        geo = _extract_geo_from_surge_json("223.5.5.5", payload)
        self.assertEqual((geo.country_code, geo.asn), ("CN", 4134))
        self.assertFalse(_extract_geo_from_surge_json("8.8.8.8", {"result": None}).country_code)

    def test_password_is_never_in_repr_or_command_line(self):
        for adapter in (SurgeClient, SurgeCliProber):
            client = adapter(password="test-password")
            self.assertNotIn("test-password", repr(client))
            self.assertNotIn("test-password", client._build_cmd("status"))

    def test_unobserved_exceptions_limit_live_rule_suggestions(self):
        db = DomainDatabase(suffix_domains=["example.net"])
        clf = CNClassifier(domain_db=db)
        self.assertEqual(clf.classify(HOST).recommended_target, "example.net")
        db.add_line("DOMAIN,private.example.net", exclude=True)
        self.assertEqual(clf.classify(HOST).recommended_target, HOST)
        protected = ClassifierConfig(extra_grey_zone=frozenset({"international.example.net"}))
        clf = CNClassifier(domain_db=DomainDatabase(suffix_domains=["example.net"]), config=protected)
        self.assertEqual(clf.classify(HOST).recommended_target, HOST)
