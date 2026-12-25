"""SQLite storage layer for SurgeLens (daily-aggregated, restart-safe, idempotent).

Implements the exact schema from `plan.md` Section 4:
- `runs`: audit session metadata, profile, device, engine uptime, benchmark_ns
- `final_hits_daily`: daily FINAL hits aggregated by (date, hostname, policy, process, source)
- `rule_usage_state` & `rule_usage_daily`: cross-restart monotonic delta rule-usage tracking
- `profile_rules`: active profile rule inventory for 0-hit zombie rule detection
- `domain_decisions`: user manual marks (`ignore` / `keep_proxy` / `added_direct`)
- `anomaly_hits_daily`: daily unexpected failure/timeout records (excluding REJECT)
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Iterable, Mapping

from surgelens.cn_detector.domain_utils import extract_root_domain, normalize_host
from surgelens.cn_detector.models import DomainObservation, UserDecision, UserDecisionAction
from surgelens.surge_cli import canonical_rule_key

DEFAULT_DB_PATH = "data/surgelens.db"


@dataclass(slots=True)
class FinalHitRow:
    date: str
    hostname: str
    policy: str
    process: str
    source: str
    root_domain: str
    rule_text: str
    request_count: int
    up_bytes: int = 0
    down_bytes: int = 0
    fail_count: int = 0
    first_seen: str = ""
    last_seen: str = ""


@dataclass(slots=True)
class AnomalyRow:
    date: str
    hostname: str
    process: str
    policy: str
    rule_text: str
    fail_count: int
    request_count: int
    last_remark: str = ""
    last_seen: str = ""


@dataclass(frozen=True, slots=True)
class RuleUsageSummary:
    rule_key: str
    rule_text: str
    source_file: str
    total_hits: int


@dataclass(frozen=True, slots=True)
class BenchmarkPoint:
    recorded_at: str
    profile_name: str
    device_name: str
    benchmark_ns: int


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def today_str() -> str:
    return date.today().isoformat()


class SurgeLensDB:
    """Thread-safe / WAL-enabled SQLite repository for SurgeLens."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT DEFAULT '',
                    mode TEXT NOT NULL,
                    profile_name TEXT DEFAULT '',
                    device_name TEXT DEFAULT '',
                    engine_start_time REAL DEFAULT 0,
                    engine_uptime REAL DEFAULT 0,
                    benchmark_ns INTEGER DEFAULT 0,
                    period TEXT DEFAULT '',
                    notes TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS final_hits_daily (
                    date TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    policy TEXT NOT NULL,
                    process TEXT NOT NULL,
                    source TEXT NOT NULL,
                    root_domain TEXT NOT NULL,
                    rule_text TEXT DEFAULT 'FINAL',
                    request_count INTEGER NOT NULL DEFAULT 0,
                    up_bytes INTEGER NOT NULL DEFAULT 0,
                    down_bytes INTEGER NOT NULL DEFAULT 0,
                    fail_count INTEGER NOT NULL DEFAULT 0,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    PRIMARY KEY (date, hostname, policy, process, source)
                );

                CREATE INDEX IF NOT EXISTS idx_final_hits_date
                    ON final_hits_daily (date);

                CREATE TABLE IF NOT EXISTS rule_usage_state (
                    rule_key TEXT PRIMARY KEY,
                    last_counter INTEGER NOT NULL,
                    engine_start_time REAL NOT NULL DEFAULT 0,
                    engine_uptime REAL NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rule_usage_daily (
                    date TEXT NOT NULL,
                    rule_key TEXT NOT NULL,
                    rule_text TEXT NOT NULL,
                    source_file TEXT DEFAULT '',
                    hit_delta INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (date, rule_key)
                );

                CREATE INDEX IF NOT EXISTS idx_rule_usage_date
                    ON rule_usage_daily (date);

                CREATE TABLE IF NOT EXISTS profile_rules (
                    profile_name TEXT NOT NULL,
                    rule_key TEXT NOT NULL,
                    rule_text TEXT NOT NULL,
                    line_order INTEGER NOT NULL DEFAULT 0,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (profile_name, rule_key)
                );

                CREATE TABLE IF NOT EXISTS domain_decisions (
                    domain TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    note TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS anomaly_hits_daily (
                    date TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    process TEXT NOT NULL,
                    policy TEXT NOT NULL,
                    rule_text TEXT DEFAULT '',
                    fail_count INTEGER NOT NULL DEFAULT 0,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    last_remark TEXT DEFAULT '',
                    last_seen TEXT NOT NULL,
                    PRIMARY KEY (date, hostname, process, policy)
                );
                """
            )

    # ------------------------------------------------------------------
    # Runs metadata
    # ------------------------------------------------------------------
    def record_run(
        self,
        *,
        mode: str,
        profile_name: str = "",
        device_name: str = "",
        engine_start_time: float = 0.0,
        engine_uptime: float = 0.0,
        benchmark_ns: int = 0,
        period: str = "",
        notes: str = "",
        started_at: str | None = None,
        finished_at: str | None = None,
    ) -> int:
        now = _now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO runs (
                    started_at, finished_at, mode, profile_name, device_name,
                    engine_start_time, engine_uptime, benchmark_ns, period, notes
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    started_at or now,
                    finished_at or now,
                    mode,
                    profile_name,
                    device_name,
                    engine_start_time,
                    engine_uptime,
                    benchmark_ns,
                    period,
                    notes,
                ),
            )
            return int(cur.lastrowid or 0)

    def get_benchmark_history(self, *, limit: int = 10) -> list[BenchmarkPoint]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT started_at, profile_name, device_name, benchmark_ns
                FROM runs
                WHERE benchmark_ns > 0
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            BenchmarkPoint(
                recorded_at=str(r["started_at"]),
                profile_name=str(r["profile_name"]),
                device_name=str(r["device_name"]),
                benchmark_ns=int(r["benchmark_ns"]),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # FINAL hits (idempotent replace for snapshots, additive for watch)
    # ------------------------------------------------------------------
    def upsert_final_hits(
        self,
        rows: Iterable[FinalHitRow],
        *,
        mode: str = "replace",
    ) -> int:
        """Persist FINAL hit records.

        - mode="replace": idempotent overwrite for repeated `snapshot` runs of the same day/period.
        - mode="increment": additive accumulation for streaming `watch` mode batches.
        """
        now = _now_iso()
        items = list(rows)
        if not items:
            return 0

        if mode == "increment":
            sql = """
                INSERT INTO final_hits_daily (
                    date, hostname, policy, process, source, root_domain, rule_text,
                    request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date, hostname, policy, process, source) DO UPDATE SET
                    rule_text = excluded.rule_text,
                    request_count = final_hits_daily.request_count + excluded.request_count,
                    up_bytes = final_hits_daily.up_bytes + excluded.up_bytes,
                    down_bytes = final_hits_daily.down_bytes + excluded.down_bytes,
                    fail_count = final_hits_daily.fail_count + excluded.fail_count,
                    last_seen = excluded.last_seen
            """
        else:
            sql = """
                INSERT INTO final_hits_daily (
                    date, hostname, policy, process, source, root_domain, rule_text,
                    request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date, hostname, policy, process, source) DO UPDATE SET
                    root_domain = excluded.root_domain,
                    rule_text = excluded.rule_text,
                    request_count = excluded.request_count,
                    up_bytes = excluded.up_bytes,
                    down_bytes = excluded.down_bytes,
                    fail_count = MAX(final_hits_daily.fail_count, excluded.fail_count),
                    last_seen = excluded.last_seen
            """

        params = [
            (
                r.date,
                r.hostname,
                r.policy,
                r.process,
                r.source,
                r.root_domain or extract_root_domain(r.hostname),
                r.rule_text or "FINAL",
                int(r.request_count),
                int(r.up_bytes),
                int(r.down_bytes),
                int(r.fail_count),
                r.first_seen or now,
                r.last_seen or now,
            )
            for r in items
        ]
        with self._connect() as conn:
            conn.executemany(sql, params)
        return len(params)

    def clear_snapshot_hits_for_day(self, day: str, source: str) -> None:
        """Remove stale rows for a snapshot source on a given day before replacing cleanly."""
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM final_hits_daily WHERE date = ? AND source = ?",
                (day, source),
            )

    def query_final_observations(
        self,
        *,
        days: int = 14,
        end_date: str | None = None,
    ) -> list[DomainObservation]:
        """Aggregate `final_hits_daily` into per-hostname DomainObservations without double counting.

        If both `watch` and `snapshot:*` exist on the same `(date, hostname)`, takes the larger
        request/byte count per day while preserving process breakdown from all available sources.
        """
        end = date.fromisoformat(end_date) if end_date else date.today()
        start = (end - timedelta(days=max(1, days) - 1)).isoformat()
        end_iso = end.isoformat()

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT date, hostname, policy, process, source, rule_text,
                       request_count, up_bytes, down_bytes, fail_count
                FROM final_hits_daily
                WHERE date >= ? AND date <= ?
                """,
                (start, end_iso),
            ).fetchall()

        # Group by (hostname, date, source) first to avoid double-counting watch vs snapshot
        per_host_day_source: dict[str, dict[str, dict[str, dict[str, int]]]] = {}
        host_procs: dict[str, dict[str, int]] = {}
        host_policy: dict[str, str] = {}
        host_rule: dict[str, str] = {}

        for r in rows:
            host = str(r["hostname"])
            day = str(r["date"])
            src = str(r["source"])
            proc = str(r["process"] or "").strip()
            reqs = int(r["request_count"])
            up = int(r["up_bytes"])
            down = int(r["down_bytes"])
            fails = int(r["fail_count"])

            bucket = (
                per_host_day_source.setdefault(host, {})
                .setdefault(day, {})
                .setdefault(src, {"req": 0, "up": 0, "down": 0, "fail": 0})
            )
            bucket["req"] += reqs
            bucket["up"] += up
            bucket["down"] += down
            bucket["fail"] += fails

            if proc and proc != "-" and proc.upper() != "UNKNOWN":
                proc_map = host_procs.setdefault(host, {})
                proc_map[proc] = proc_map.get(proc, 0) + max(1, reqs)
            if r["policy"] and host not in host_policy:
                host_policy[host] = str(r["policy"])
            if r["rule_text"] and host not in host_rule:
                host_rule[host] = str(r["rule_text"])

        observations: list[DomainObservation] = []
        for host, day_map in per_host_day_source.items():
            total_req = 0
            total_up = 0
            total_down = 0
            total_fail = 0
            for _day, src_map in day_map.items():
                # Take max across snapshot/watch sources on the same day to prevent double counting
                total_req += max(v["req"] for v in src_map.values())
                total_up += max(v["up"] for v in src_map.values())
                total_down += max(v["down"] for v in src_map.values())
                total_fail += max(v["fail"] for v in src_map.values())

            observations.append(
                DomainObservation(
                    hostname=host,
                    request_count=total_req,
                    up_bytes=total_up,
                    down_bytes=total_down,
                    fail_count=total_fail,
                    process_counts=host_procs.get(host, {}),
                    policy=host_policy.get(host, ""),
                    rule_text=host_rule.get(host, "FINAL"),
                )
            )

        observations.sort(key=lambda o: (o.request_count, o.total_bytes), reverse=True)
        return observations

    # ------------------------------------------------------------------
    # Rule usage monotonic delta accounting (survives Surge engine restarts)
    # ------------------------------------------------------------------
    def sync_profile_rules(self, profile_name: str, rules: list[str]) -> int:
        """Persist current active profile rule inventory for 0-hit zombie detection."""
        if not profile_name:
            profile_name = "default"
        now = _now_iso()
        seen: set[str] = set()
        rows: list[tuple[str, str, str, int, str]] = []
        for idx, line in enumerate(rules, start=1):
            key = canonical_rule_key(line)
            if not key or key in seen:
                continue
            seen.add(key)
            rows.append((profile_name, key, line, idx, now))

        with self._connect() as conn:
            conn.execute("DELETE FROM profile_rules WHERE profile_name = ?", (profile_name,))
            conn.executemany(
                """
                INSERT INTO profile_rules (profile_name, rule_key, rule_text, line_order, last_seen_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def record_rule_usage_sample(
        self,
        raw_usage: Mapping[str, int],
        *,
        engine_start_time: float = 0.0,
        engine_uptime: float = 0.0,
        profile_rules: Mapping[str, str] | None = None,
        source_file: str = "",
        sample_date: str | None = None,
    ) -> dict[str, int]:
        """Compute cross-restart monotonic deltas and accumulate into `rule_usage_daily`.

        Delta rule (matching `plan.md` Section 4):
        - If engine restarted (`engine_start_time` changed or `engine_uptime < prev_uptime`)
          OR `current < last_counter` (Surge cleared counters): `delta = current`
        - Else: `delta = current - last_counter`
        Returns `{rule_key: delta}` for rules with `delta > 0`.
        """
        day = sample_date or today_str()
        now = _now_iso()

        # Normalize raw Surge keys (e.g. `FINAL,(null)` -> `FINAL`)
        normalized_usage: dict[str, int] = {}
        raw_text_by_key: dict[str, str] = {}
        for raw_key, count in raw_usage.items():
            key = canonical_rule_key(raw_key)
            if not key:
                continue
            normalized_usage[key] = normalized_usage.get(key, 0) + max(0, int(count))
            raw_text_by_key[key] = raw_key

        deltas: dict[str, int] = {}
        with self._connect() as conn:
            prev_rows = {
                str(r["rule_key"]): (
                    int(r["last_counter"]),
                    float(r["engine_start_time"]),
                    float(r["engine_uptime"]),
                )
                for r in conn.execute(
                    "SELECT rule_key, last_counter, engine_start_time, engine_uptime FROM rule_usage_state"
                ).fetchall()
            }

            for key, current in normalized_usage.items():
                prev = prev_rows.get(key)
                if prev is None:
                    delta = current
                else:
                    last_counter, prev_start, prev_uptime = prev
                    restarted = False
                    if engine_start_time > 0 and prev_start > 0 and abs(engine_start_time - prev_start) > 2.0:
                        restarted = True
                    elif engine_uptime > 0 and prev_uptime > 0 and engine_uptime + 2.0 < prev_uptime:
                        restarted = True

                    if restarted or current < last_counter:
                        delta = current
                    else:
                        delta = current - last_counter

                conn.execute(
                    """
                    INSERT INTO rule_usage_state (rule_key, last_counter, engine_start_time, engine_uptime, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(rule_key) DO UPDATE SET
                        last_counter = excluded.last_counter,
                        engine_start_time = excluded.engine_start_time,
                        engine_uptime = excluded.engine_uptime,
                        updated_at = excluded.updated_at
                    """,
                    (key, current, engine_start_time, engine_uptime, now),
                )

                if delta > 0:
                    deltas[key] = delta
                    display_text = (
                        profile_rules.get(key)
                        if profile_rules and key in profile_rules
                        else raw_text_by_key.get(key, key)
                    )
                    conn.execute(
                        """
                        INSERT INTO rule_usage_daily (date, rule_key, rule_text, source_file, hit_delta)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(date, rule_key) DO UPDATE SET
                            rule_text = excluded.rule_text,
                            hit_delta = rule_usage_daily.hit_delta + excluded.hit_delta
                        """,
                        (day, key, display_text, source_file, delta),
                    )
        return deltas

    def query_rule_usage(
        self,
        *,
        days: int = 14,
        profile_name: str | None = None,
        end_date: str | None = None,
    ) -> tuple[list[RuleUsageSummary], list[RuleUsageSummary]]:
        """Return (top_hit_rules, zero_hit_zombie_rules) over the last `days`."""
        end = date.fromisoformat(end_date) if end_date else date.today()
        start = (end - timedelta(days=max(1, days) - 1)).isoformat()
        end_iso = end.isoformat()

        with self._connect() as conn:
            usage_rows = conn.execute(
                """
                SELECT rule_key, MAX(rule_text) AS rule_text, MAX(source_file) AS source_file,
                       SUM(hit_delta) AS total_hits
                FROM rule_usage_daily
                WHERE date >= ? AND date <= ?
                GROUP BY rule_key
                ORDER BY total_hits DESC
                """,
                (start, end_iso),
            ).fetchall()

            if not profile_name:
                latest = conn.execute(
                    "SELECT profile_name FROM profile_rules ORDER BY last_seen_at DESC LIMIT 1"
                ).fetchone()
                profile_name = str(latest["profile_name"]) if latest else ""

            inv_rows = (
                conn.execute(
                    """
                    SELECT rule_key, rule_text, line_order
                    FROM profile_rules
                    WHERE profile_name = ?
                    ORDER BY line_order ASC
                    """,
                    (profile_name,),
                ).fetchall()
                if profile_name
                else []
            )

        hits_by_key: dict[str, RuleUsageSummary] = {}
        for r in usage_rows:
            key = str(r["rule_key"])
            hits_by_key[key] = RuleUsageSummary(
                rule_key=key,
                rule_text=str(r["rule_text"]),
                source_file=str(r["source_file"] or ""),
                total_hits=int(r["total_hits"] or 0),
            )

        top_rules = sorted(hits_by_key.values(), key=lambda x: x.total_hits, reverse=True)

        zombies: list[RuleUsageSummary] = []
        for r in inv_rows:
            key = str(r["rule_key"])
            if key == "FINAL":
                continue
            hit = hits_by_key.get(key)
            if hit is None or hit.total_hits == 0:
                zombies.append(
                    RuleUsageSummary(
                        rule_key=key,
                        rule_text=str(r["rule_text"]),
                        source_file=profile_name or "",
                        total_hits=0,
                    )
                )
        return top_rules, zombies

    # ------------------------------------------------------------------
    # Anomalies (unexpected failures/timeouts excluding intentional REJECT)
    # ------------------------------------------------------------------
    def upsert_anomalies(self, rows: Iterable[AnomalyRow], *, mode: str = "increment") -> int:
        now = _now_iso()
        items = list(rows)
        if not items:
            return 0

        if mode == "replace":
            sql = """
                INSERT INTO anomaly_hits_daily (
                    date, hostname, process, policy, rule_text,
                    fail_count, request_count, last_remark, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date, hostname, process, policy) DO UPDATE SET
                    rule_text = excluded.rule_text,
                    fail_count = MAX(anomaly_hits_daily.fail_count, excluded.fail_count),
                    request_count = MAX(anomaly_hits_daily.request_count, excluded.request_count),
                    last_remark = CASE WHEN excluded.last_remark != '' THEN excluded.last_remark ELSE anomaly_hits_daily.last_remark END,
                    last_seen = excluded.last_seen
            """
        else:
            sql = """
                INSERT INTO anomaly_hits_daily (
                    date, hostname, process, policy, rule_text,
                    fail_count, request_count, last_remark, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date, hostname, process, policy) DO UPDATE SET
                    rule_text = excluded.rule_text,
                    fail_count = anomaly_hits_daily.fail_count + excluded.fail_count,
                    request_count = anomaly_hits_daily.request_count + excluded.request_count,
                    last_remark = CASE WHEN excluded.last_remark != '' THEN excluded.last_remark ELSE anomaly_hits_daily.last_remark END,
                    last_seen = excluded.last_seen
            """

        params = [
            (
                r.date,
                r.hostname,
                r.process,
                r.policy,
                r.rule_text,
                int(r.fail_count),
                int(r.request_count),
                r.last_remark,
                r.last_seen or now,
            )
            for r in items
        ]
        with self._connect() as conn:
            conn.executemany(sql, params)
        return len(params)

    def query_top_anomalies(
        self,
        *,
        days: int = 14,
        limit: int = 10,
        end_date: str | None = None,
    ) -> list[AnomalyRow]:
        end = date.fromisoformat(end_date) if end_date else date.today()
        start = (end - timedelta(days=max(1, days) - 1)).isoformat()
        end_iso = end.isoformat()

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT hostname, process, policy, MAX(rule_text) AS rule_text,
                       SUM(fail_count) AS fail_count, SUM(request_count) AS request_count,
                       MAX(last_remark) AS last_remark, MAX(last_seen) AS last_seen
                FROM anomaly_hits_daily
                WHERE date >= ? AND date <= ?
                GROUP BY hostname, process, policy
                HAVING SUM(fail_count) > 0
                ORDER BY fail_count DESC, request_count DESC
                LIMIT ?
                """,
                (start, end_iso, limit),
            ).fetchall()

        return [
            AnomalyRow(
                date=end_iso,
                hostname=str(r["hostname"]),
                process=str(r["process"]),
                policy=str(r["policy"]),
                rule_text=str(r["rule_text"] or ""),
                fail_count=int(r["fail_count"]),
                request_count=int(r["request_count"]),
                last_remark=str(r["last_remark"] or ""),
                last_seen=str(r["last_seen"] or ""),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Manual user domain decisions (`surgelens mark`)
    # ------------------------------------------------------------------
    def set_decision(self, domain: str, action: UserDecisionAction, note: str = "") -> UserDecision:
        norm = normalize_host(domain)
        key = norm.normalized if norm.is_valid else domain.strip().lower().rstrip(".")
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO domain_decisions (domain, action, note, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    action = excluded.action,
                    note = excluded.note,
                    updated_at = excluded.updated_at
                """,
                (key, action.value, note, now),
            )
        return UserDecision(domain=key, action=action, note=note, updated_at=now)

    def remove_decision(self, domain: str) -> bool:
        norm = normalize_host(domain)
        key = norm.normalized if norm.is_valid else domain.strip().lower().rstrip(".")
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM domain_decisions WHERE domain = ?", (key,))
            return cur.rowcount > 0

    def list_decisions(self) -> dict[str, UserDecision]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT domain, action, note, updated_at FROM domain_decisions ORDER BY updated_at DESC"
            ).fetchall()
        out: dict[str, UserDecision] = {}
        for r in rows:
            try:
                act = UserDecisionAction(str(r["action"]))
            except ValueError:
                continue
            dom = str(r["domain"])
            out[dom] = UserDecision(
                domain=dom,
                action=act,
                note=str(r["note"] or ""),
                updated_at=str(r["updated_at"] or ""),
            )
        return out
