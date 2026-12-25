"""Regression tests covering all 7 code-review findings."""

from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from surgelens.cn_detector.aggregator import (
    aggregate_recommendations,
    render_surge_rules,
)
from surgelens.cn_detector.classifier import CNClassifier
from surgelens.cn_detector.domain_db import DomainDatabase
from surgelens.cn_detector.models import (
    Classification,
    DomainObservation,
    IPGeoInfo,
    ProbeResult,
)
from surgelens.cn_detector.prober import (
    DohProber,
    HybridProber,
    ProbeCache,
    SurgeCliProber,
)
from surgelens.pipeline import run_snapshot, run_watch
from surgelens.storage import FinalHitRow, SurgeLensDB
from surgelens.surge_cli import RuleMatchResult, SurgeStatus, TrafficStatRecord


class _StubClient:
    def __init__(
        self,
        *,
        status: SurgeStatus,
        traffic: list[TrafficStatRecord],
        final_hosts: set[str],
        error_hosts: set[str] | None = None,
        usage: dict[str, int] | None = None,
        rules: list[str] | None = None,
        watch_proc: object | None = None,
    ) -> None:
        self._status = status
        self._traffic = traffic
        self._final_hosts = final_hosts
        self._error_hosts = error_hosts or set()
        self._usage = usage or {}
        self._rules = rules or ["RULE-SET,https://example.com/Proxy.list,Proxy", "FINAL,Final"]
        self._watch_proc = watch_proc

    def get_status(self) -> SurgeStatus:
        return self._status

    def dump_rules(self) -> list[str]:
        return list(self._rules)

    def dump_rule_usage(self) -> dict[str, int]:
        return dict(self._usage)

    def benchmark_rule_matching(self) -> int:
        return 100_000

    def dump_traffic_stat_records(self, period: str = "today") -> list[TrafficStatRecord]:
        return list(self._traffic)

    def dump_host_process_breakdown(self, period: str = "today") -> dict[str, dict[str, int]]:
        return {}

    def rule_match(self, host: str, port: int = 443) -> RuleMatchResult:
        if host in self._error_hosts:
            raise RuntimeError("IPC connection refused")
        if host in self._final_hosts:
            return RuleMatchResult(rule="FINAL,Final", policy="Proxy")
        return RuleMatchResult(rule="RULE-SET,Direct.list", policy="DIRECT")

    def dump_recent_requests(self) -> list[object]:
        return []

    def open_watch_request_process(self) -> object:
        assert self._watch_proc is not None
        return self._watch_proc


class TestReviewRegressions(unittest.TestCase):
    # ------------------------------------------------------------------
    # Finding 1: Never widen narrower subdomain matches to root DOMAIN-SUFFIX
    # ------------------------------------------------------------------
    def test_finding1_never_widens_two_cn_subdomains_to_root(self) -> None:
        db = DomainDatabase(suffix_domains=["a.foo.com", "b.foo.com"])
        clf = CNClassifier(domain_db=db)
        obs = [
            DomainObservation(hostname="x.a.foo.com", request_count=20),
            DomainObservation(hostname="y.b.foo.com", request_count=15),
        ]
        results = clf.classify_batch(obs)
        recs = aggregate_recommendations(list(zip(obs, results)))
        rules = render_surge_rules(recs)

        self.assertIn("DOMAIN-SUFFIX,a.foo.com,DIRECT,extended-matching", rules)
        self.assertIn("DOMAIN-SUFFIX,b.foo.com,DIRECT,extended-matching", rules)
        self.assertNotIn("DOMAIN-SUFFIX,foo.com,", rules)

    def test_finding1_unknown_sibling_not_swept_into_confirmed_cn(self) -> None:
        db = DomainDatabase(suffix_domains=["a.foo.com"])
        clf = CNClassifier(domain_db=db)
        obs = [
            DomainObservation(hostname="a.foo.com", request_count=30),
            DomainObservation(hostname="unknown-sibling.foo.com", request_count=25),
        ]
        results = clf.classify_batch(obs)
        recs = aggregate_recommendations(list(zip(obs, results)))
        rules = render_surge_rules(recs)

        self.assertIn("DOMAIN-SUFFIX,a.foo.com,DIRECT,extended-matching", rules)
        self.assertNotIn("DOMAIN-SUFFIX,foo.com,", rules)
        self.assertTrue(
            any(r.classification == Classification.UNKNOWN and "unknown-sibling.foo.com" in r.hostnames for r in recs)
        )

    def test_finding1_multiple_exact_matches_under_same_root_all_preserved(self) -> None:
        db = DomainDatabase(exact_domains=["a.foo.com", "b.foo.com"])
        clf = CNClassifier(domain_db=db)
        obs = [
            DomainObservation(hostname="a.foo.com", request_count=10),
            DomainObservation(hostname="b.foo.com", request_count=12),
        ]
        results = clf.classify_batch(obs)
        recs = aggregate_recommendations(list(zip(obs, results)))
        rules = render_surge_rules(recs)

        self.assertIn("DOMAIN,a.foo.com,DIRECT", rules)
        self.assertIn("DOMAIN,b.foo.com,DIRECT", rules)
        self.assertNotIn("DOMAIN-SUFFIX,foo.com,", rules)

    # ------------------------------------------------------------------
    # Finding 2: Snapshot failure must NOT wipe today's existing data
    # ------------------------------------------------------------------
    def test_finding2_all_rule_match_failures_preserve_prior_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "surgelens.db")
            status = SurgeStatus(profile="surge", device_name="mac", device_id="dev-mac")
            traffic = [TrafficStatRecord("moonvy.com", "Proxy", "en1", 100, 1000, 5000)]

            # Good run stores moonvy.com
            c_ok = _StubClient(status=status, traffic=traffic, final_hosts={"moonvy.com"})
            s1 = run_snapshot(c_ok, db, period="today", snapshot_date="2026-12-24")
            self.assertEqual(s1.final_hosts_matched, 1)

            # Broken run where EVERY rule_match raises IPC error -> must NOT wipe moonvy.com!
            c_fail = _StubClient(
                status=status,
                traffic=traffic,
                final_hosts=set(),
                error_hosts={"moonvy.com"},
            )
            s2 = run_snapshot(c_fail, db, period="today", snapshot_date="2026-12-24")
            self.assertEqual(s2.rule_match_errors, 1)
            self.assertEqual(s2.final_rows_written, 0)

            obs = db.query_final_observations(days=1, end_date="2026-12-24")
            self.assertEqual([o.hostname for o in obs], ["moonvy.com"])
            self.assertEqual(obs[0].request_count, 100)

    def test_finding2_partial_rule_match_failure_preserves_failed_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "surgelens.db")
            status = SurgeStatus(profile="surge", device_name="mac", device_id="dev-mac")
            traffic = [
                TrafficStatRecord("moonvy.com", "Proxy", "en1", 100, 1000, 5000),
                TrafficStatRecord("doubao.com", "Proxy", "en1", 80, 500, 2000),
            ]
            c_ok = _StubClient(status=status, traffic=traffic, final_hosts={"moonvy.com", "doubao.com"})
            run_snapshot(c_ok, db, period="today", snapshot_date="2026-12-24")

            # Partial failure: moonvy.com errors out, doubao.com updates to 95
            traffic2 = [
                TrafficStatRecord("moonvy.com", "Proxy", "en1", 100, 1000, 5000),
                TrafficStatRecord("doubao.com", "Proxy", "en1", 95, 600, 2500),
            ]
            c_partial = _StubClient(
                status=status,
                traffic=traffic2,
                final_hosts={"doubao.com"},
                error_hosts={"moonvy.com"},
            )
            run_snapshot(c_partial, db, period="today", snapshot_date="2026-12-24")

            obs = {o.hostname: o for o in db.query_final_observations(days=1, end_date="2026-12-24")}
            self.assertIn("moonvy.com", obs)
            self.assertEqual(obs["moonvy.com"].request_count, 100)
            self.assertEqual(obs["doubao.com"].request_count, 95)

    # ------------------------------------------------------------------
    # Finding 3: Monthly cumulative snapshots across multiple days must NOT double-count
    # ------------------------------------------------------------------
    def test_finding3_this_month_snapshots_across_days_no_double_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "surgelens.db")
            status = SurgeStatus(profile="surge", device_name="mac", device_id="dev-mac")

            c1 = _StubClient(
                status=status,
                traffic=[TrafficStatRecord("moonvy.com", "Proxy", "en1", 300, 3000, 9000)],
                final_hosts={"moonvy.com"},
            )
            run_snapshot(c1, db, period="this-month", snapshot_date="2026-12-23")
            run_snapshot(c1, db, period="this-month", snapshot_date="2026-12-24")

            # Also run a today snapshot (50 hits) in the same month -> total must stay 300, not 350 or 600!
            c_today = _StubClient(
                status=status,
                traffic=[TrafficStatRecord("moonvy.com", "Proxy", "en1", 50, 500, 1000)],
                final_hosts={"moonvy.com"},
            )
            run_snapshot(c_today, db, period="today", snapshot_date="2026-12-24")

            obs = db.query_final_observations(days=24, end_date="2026-12-24")
            self.assertEqual(len(obs), 1)
            self.assertEqual(obs[0].request_count, 300)

    # ------------------------------------------------------------------
    # Finding 4: Multi-device shared DB isolation + lossless v1 -> v2 migration
    # ------------------------------------------------------------------
    def test_finding4_multi_device_alternating_rule_usage_and_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "surgelens.db")
            mac = SurgeStatus(profile="surge", device_name="Mac", device_id="mac-uuid", start_time=1000.0, uptime=500.0)
            ios = SurgeStatus(profile="surge", device_name="iPhone", device_id="ios-uuid", start_time=2000.0, uptime=300.0)

            c_mac = _StubClient(
                status=mac,
                traffic=[TrafficStatRecord("moonvy.com", "Proxy", "en1", 100, 1000, 5000)],
                final_hosts={"moonvy.com"},
                usage={"RULE-SET,https://example.com/Proxy.list": 200},
            )
            c_ios = _StubClient(
                status=ios,
                traffic=[TrafficStatRecord("moonvy.com", "Proxy", "en0", 40, 400, 2000)],
                final_hosts={"moonvy.com"},
                usage={"RULE-SET,https://example.com/Proxy.list": 342},
            )

            # Alternate Mac -> iPhone -> Mac -> iPhone with NO new hits!
            run_snapshot(c_mac, db, period="today", snapshot_date="2026-12-24")
            run_snapshot(c_ios, db, period="today", snapshot_date="2026-12-24")
            run_snapshot(c_mac, db, period="today", snapshot_date="2026-12-24")
            run_snapshot(c_ios, db, period="today", snapshot_date="2026-12-24")

            top_all, _ = db.query_rule_usage(days=7, end_date="2026-12-24")
            proxy_all = next(r for r in top_all if "Proxy.list" in r.rule_key)
            # MUST be 200 + 342 = 542 (NOT 1084!)
            self.assertEqual(proxy_all.total_hits, 542)

            # Per-device query works independently
            top_mac, _ = db.query_rule_usage(days=7, device_key="mac-uuid", end_date="2026-12-24")
            self.assertEqual(top_mac[0].total_hits, 200)

            # Final hits from both devices preserved and summed cleanly (100 + 40 = 140)
            obs_all = db.query_final_observations(days=1, end_date="2026-12-24")
            self.assertEqual(obs_all[0].request_count, 140)
            obs_ios = db.query_final_observations(days=1, device_key="ios-uuid", end_date="2026-12-24")
            self.assertEqual(obs_ios[0].request_count, 40)

    def test_finding4_lossless_v1_to_v2_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy_v1.db"
            # Create a genuine v1 schema DB (without device_key columns)
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
                CREATE TABLE runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL, finished_at TEXT DEFAULT '',
                    mode TEXT NOT NULL, profile_name TEXT DEFAULT '', device_name TEXT DEFAULT '',
                    engine_start_time REAL DEFAULT 0, engine_uptime REAL DEFAULT 0,
                    benchmark_ns INTEGER DEFAULT 0, period TEXT DEFAULT '', notes TEXT DEFAULT ''
                );
                CREATE TABLE final_hits_daily (
                    date TEXT NOT NULL, hostname TEXT NOT NULL, policy TEXT NOT NULL,
                    process TEXT NOT NULL, source TEXT NOT NULL, root_domain TEXT NOT NULL,
                    rule_text TEXT DEFAULT 'FINAL', request_count INTEGER NOT NULL DEFAULT 0,
                    up_bytes INTEGER NOT NULL DEFAULT 0, down_bytes INTEGER NOT NULL DEFAULT 0,
                    fail_count INTEGER NOT NULL DEFAULT 0, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    PRIMARY KEY (date, hostname, policy, process, source)
                );
                CREATE TABLE rule_usage_state (
                    rule_key TEXT PRIMARY KEY, last_counter INTEGER NOT NULL,
                    engine_start_time REAL NOT NULL DEFAULT 0, engine_uptime REAL NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE rule_usage_daily (
                    date TEXT NOT NULL, rule_key TEXT NOT NULL, rule_text TEXT NOT NULL,
                    source_file TEXT DEFAULT '', hit_delta INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (date, rule_key)
                );
                CREATE TABLE profile_rules (
                    profile_name TEXT NOT NULL, rule_key TEXT NOT NULL, rule_text TEXT NOT NULL,
                    line_order INTEGER NOT NULL DEFAULT 0, last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (profile_name, rule_key)
                );
                CREATE TABLE domain_decisions (
                    domain TEXT PRIMARY KEY, action TEXT NOT NULL, note TEXT DEFAULT '', updated_at TEXT NOT NULL
                );
                CREATE TABLE anomaly_hits_daily (
                    date TEXT NOT NULL, hostname TEXT NOT NULL, process TEXT NOT NULL, policy TEXT NOT NULL,
                    rule_text TEXT DEFAULT '', fail_count INTEGER NOT NULL DEFAULT 0,
                    request_count INTEGER NOT NULL DEFAULT 0, last_remark TEXT DEFAULT '', last_seen TEXT NOT NULL,
                    PRIMARY KEY (date, hostname, process, policy)
                );
                INSERT INTO final_hits_daily VALUES (
                    '2026-12-24','moonvy.com','Proxy','Edge','snapshot:today','moonvy.com','FINAL',123,10,20,0,'t','t'
                );
                INSERT INTO rule_usage_daily VALUES ('2026-12-24','FINAL','FINAL,Final','',77);
                """
            )
            conn.commit()
            conn.close()

            # Opening via SurgeLensDB must migrate cleanly and preserve all rows
            db = SurgeLensDB(db_path)
            obs = db.query_final_observations(days=1, end_date="2026-12-24")
            self.assertEqual(len(obs), 1)
            self.assertEqual(obs[0].request_count, 123)
            top, _ = db.query_rule_usage(days=1, end_date="2026-12-24")
            self.assertEqual(top[0].total_hits, 77)

    # ------------------------------------------------------------------
    # Finding 5: `--probe-backend doh` must NOT poison HybridProber cache
    # ------------------------------------------------------------------
    def test_finding5_doh_backend_does_not_poison_hybrid_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = ProbeCache(Path(tmp) / "probe_cache.db")
            # 1. Standalone DohProber (no geoip) populates "doh" slot with empty geo_records
            doh_only = DohProber(geo_lookup_fn=None, cache=cache, min_interval_seconds=0.0)
            with patch.object(doh_only, "_query_doh_type", side_effect=[([], ["114.80.10.20"]), ([], [])]):
                res_doh = doh_only.probe("example-cn.com")
            self.assertEqual(res_doh.geo_records, ())

            # 2. HybridProber MUST NOT reuse the geo-less "doh" cache entry!
            surge_stub = SurgeCliProber(cache=None)
            hybrid = HybridProber(surge_cli=surge_stub, cache=cache, min_interval_seconds=0.0)
            with (
                patch.object(hybrid.doh, "_query_doh_type", side_effect=[([], ["114.80.10.20"]), ([], [])]),
                patch.object(
                    surge_stub,
                    "probe_ip",
                    return_value=IPGeoInfo(ip="114.80.10.20", country_code="CN", asn=4134, as_org="CHINANET"),
                ),
            ):
                res_hybrid = hybrid.probe("example-cn.com")

            self.assertFalse(res_hybrid.from_cache)
            self.assertEqual(res_hybrid.backend, "hybrid-doh+surge-geoip")
            self.assertEqual(len(res_hybrid.geo_records), 1)
            self.assertEqual(res_hybrid.geo_records[0].country_code, "CN")

            # 3. Second HybridProber call hits hybrid cache WITH geo_records intact
            res_hybrid_cached = hybrid.probe("example-cn.com")
            self.assertTrue(res_hybrid_cached.from_cache)
            self.assertEqual(res_hybrid_cached.geo_records[0].country_code, "CN")

    # ------------------------------------------------------------------
    # Finding 6 & 7: Watch DB flush rollback + stderr pipe draining
    # ------------------------------------------------------------------
    def test_finding6_and_7_watch_requeues_on_db_error_and_drains_large_stderr(self) -> None:
        class _NoisyWatchProc:
            def __init__(self) -> None:
                self.stdout = io.StringIO(
                    json.dumps(
                        {
                            "id": 9001,
                            "remoteHost": "moonvy.com:443",
                            "rule": "FINAL",
                            "policyName": "Proxy",
                            "pathForStatistics": "/Applications/Dia.app/",
                            "outBytes": 100,
                            "inBytes": 500,
                            "failed": False,
                            "rejected": False,
                        }
                    )
                    + "\n"
                )
                # >128KB of stderr output (would deadlock an undrained 64KB pipe)
                self.stderr = io.StringIO("warn: noisy line\n" * 9000)
                self.stdin = None

            def terminate(self) -> None:
                pass

            def kill(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                return 0

        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "surgelens.db")
            status = SurgeStatus(profile="surge", device_name="mac", device_id="mac-1")
            proc = _NoisyWatchProc()
            client = _StubClient(status=status, traffic=[], final_hosts=set(), watch_proc=proc)

            real_upsert = db.upsert_final_hits
            attempts = {"n": 0}

            def _flaky_upsert(rows, *, mode="replace"):  # type: ignore[no-untyped-def]
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise sqlite3.OperationalError("database is locked")
                return real_upsert(rows, mode=mode)

            log_buf = io.StringIO()
            with patch.object(db, "upsert_final_hits", side_effect=_flaky_upsert):
                run_watch(
                    client,
                    db,
                    flush_interval=1.0,
                    usage_interval=3600.0,
                    max_seconds=1.4,
                    log_stream=log_buf,
                )

            # First flush failed & re-queued; shutdown flush retried and persisted without data loss!
            self.assertGreaterEqual(attempts["n"], 2)
            obs = db.query_final_observations(days=1)
            self.assertEqual(len(obs), 1)
            self.assertEqual(obs[0].hostname, "moonvy.com")
            self.assertEqual(obs[0].request_count, 1)
            # Stderr was completely drained to EOF
            self.assertEqual(proc.stderr.read(), "")

    def test_offline_report_reuses_probe_cache_readonly_without_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = SurgeLensDB(root / "surgelens.db")
            cache_path = root / "probe_cache.db"

            # Pre-populate probe_cache.db with:
            # 1) hybrid CN domain, 2) hybrid US domain, 3) geo-less doh entry (must be ignored!), 4) IP geoip
            cache = ProbeCache(cache_path)
            cache.put(
                ProbeResult(
                    hostname="cached-cn.example.net",
                    backend="hybrid-doh+surge-geoip",
                    ips=("114.80.10.20",),
                    geo_records=(IPGeoInfo(ip="114.80.10.20", country_code="CN", asn=4134),),
                )
            )
            cache.put(
                ProbeResult(
                    hostname="cached-us.example.net",
                    backend="hybrid-doh+surge-geoip",
                    ips=("8.8.8.8",),
                    geo_records=(IPGeoInfo(ip="8.8.8.8", country_code="US", asn=15169),),
                )
            )
            cache.put(
                ProbeResult(
                    hostname="doh-only.example.net",
                    backend="doh",
                    ips=("1.2.3.4",),
                    geo_records=(),
                )
            )
            cache.put_ip_geo(IPGeoInfo(ip="34.102.215.99", country_code="US", asn=15169))

            db.upsert_final_hits(
                [
                    FinalHitRow("2026-12-24", "cached-cn.example.net", "Proxy", "Dia", "snapshot:today", "example.net", "FINAL", 20),
                    FinalHitRow("2026-12-24", "cached-us.example.net", "Proxy", "Dia", "snapshot:today", "example.net", "FINAL", 20),
                    FinalHitRow("2026-12-24", "doh-only.example.net", "Proxy", "Dia", "snapshot:today", "example.net", "FINAL", 20),
                    FinalHitRow("2026-12-24", "34.102.215.99", "Proxy", "Lark", "snapshot:today", "", "FINAL", 20),
                ],
                mode="replace",
            )

            from surgelens.pipeline import generate_report

            # Default offline report (probe_cn=False, prober=None) reuses valid cache read-only!
            rep = generate_report(
                db,
                days=1,
                min_hits=5,
                cn_db_path=root / "nonexistent.txt",
                probe_cn=False,
                prober=None,
                end_date="2026-12-24",
            )
            self.assertEqual(rep.cached_probe_hits, 3)
            self.assertIn("已只读复用缓存 3 条", rep.markdown)

            by_host = {h: r.classification for r in rep.recommendations for h in r.hostnames}
            self.assertEqual(by_host["cached-cn.example.net"], Classification.PROBED_CN)
            self.assertEqual(by_host["cached-us.example.net"], Classification.OVERSEAS)
            self.assertEqual(by_host["34.102.215.99"], Classification.OVERSEAS)
            # Geo-less doh entry ignored -> stays UNKNOWN
            self.assertEqual(by_host["doh-only.example.net"], Classification.UNKNOWN)

            # Opting out via use_probe_cache=False returns all to UNKNOWN
            rep_no_cache = generate_report(
                db,
                days=1,
                min_hits=5,
                cn_db_path=root / "nonexistent.txt",
                probe_cn=False,
                use_probe_cache=False,
                end_date="2026-12-24",
            )
            self.assertEqual(rep_no_cache.cached_probe_hits, 0)


if __name__ == "__main__":
    unittest.main()
