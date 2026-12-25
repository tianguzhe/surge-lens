"""SQLite storage layer for SurgeLens (multi-device isolated, restart-safe, period-safe, atomic).

Schema v2 (auto-migrates lossless from v1):
- `runs`: audit session metadata, profile, device_key/device_name, engine uptime, benchmark_ns
- `final_hits_daily`: PK (date, device_key, hostname, policy, process, source)
- `rule_usage_state`: PK (device_key, rule_key) — prevents cross-device counter corruption
- `rule_usage_daily`: PK (date, device_key, rule_key)
- `profile_rules`: PK (device_key, profile_name, rule_key)
- `domain_decisions`: PK (domain)
- `anomaly_hits_daily`: PK (date, device_key, hostname, process, policy)
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Iterable, Mapping

from surgelens.cn_detector.domain_utils import extract_root_domain, normalize_host
from surgelens.cn_detector.models import DomainObservation, UserDecision, UserDecisionAction
from surgelens.surge_cli import canonical_rule_key

DEFAULT_DB_PATH = "data/surgelens.db"
DEFAULT_DEVICE_KEY = "local"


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
    device_key: str = DEFAULT_DEVICE_KEY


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
    device_key: str = DEFAULT_DEVICE_KEY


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
    device_key: str = ""


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def today_str() -> str:
    return date.today().isoformat()


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(r[1]) for r in rows}


def _is_monthly_cumulative_source(source: str) -> bool:
    return source.startswith(("snapshot:this-month", "snapshot:last-month"))


def _month_bucket_for_row(day: str, source: str) -> str:
    """Resolve canonical YYYY-MM bucket for a row (handles both legacy & v2 month source tags)."""
    parts = source.split(":")
    if len(parts) >= 3 and len(parts[2]) == 7 and parts[2][4] == "-":
        return parts[2]
    if source == "snapshot:last-month":
        try:
            d = date.fromisoformat(day)
            first = d.replace(day=1)
            prev_last = first - timedelta(days=1)
            return prev_last.strftime("%Y-%m")
        except ValueError:
            pass
    return day[:7]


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
            # 1. Create fresh v2 tables if they don't exist yet
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT DEFAULT '',
                    mode TEXT NOT NULL,
                    profile_name TEXT DEFAULT '',
                    device_name TEXT DEFAULT '',
                    device_key TEXT DEFAULT '',
                    engine_start_time REAL DEFAULT 0,
                    engine_uptime REAL DEFAULT 0,
                    benchmark_ns INTEGER DEFAULT 0,
                    period TEXT DEFAULT '',
                    notes TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS final_hits_daily (
                    date TEXT NOT NULL,
                    device_key TEXT NOT NULL DEFAULT 'local',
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
                    PRIMARY KEY (date, device_key, hostname, policy, process, source)
                );

                CREATE INDEX IF NOT EXISTS idx_final_hits_date
                    ON final_hits_daily (date);

                CREATE TABLE IF NOT EXISTS rule_usage_state (
                    device_key TEXT NOT NULL DEFAULT 'local',
                    rule_key TEXT NOT NULL,
                    last_counter INTEGER NOT NULL,
                    engine_start_time REAL NOT NULL DEFAULT 0,
                    engine_uptime REAL NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (device_key, rule_key)
                );

                CREATE TABLE IF NOT EXISTS rule_usage_daily (
                    date TEXT NOT NULL,
                    device_key TEXT NOT NULL DEFAULT 'local',
                    rule_key TEXT NOT NULL,
                    rule_text TEXT NOT NULL,
                    source_file TEXT DEFAULT '',
                    hit_delta INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (date, device_key, rule_key)
                );

                CREATE INDEX IF NOT EXISTS idx_rule_usage_date
                    ON rule_usage_daily (date);

                CREATE TABLE IF NOT EXISTS profile_rules (
                    device_key TEXT NOT NULL DEFAULT 'local',
                    profile_name TEXT NOT NULL,
                    rule_key TEXT NOT NULL,
                    rule_text TEXT NOT NULL,
                    line_order INTEGER NOT NULL DEFAULT 0,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (device_key, profile_name, rule_key)
                );

                CREATE TABLE IF NOT EXISTS domain_decisions (
                    domain TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    note TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS anomaly_hits_daily (
                    date TEXT NOT NULL,
                    device_key TEXT NOT NULL DEFAULT 'local',
                    hostname TEXT NOT NULL,
                    process TEXT NOT NULL,
                    policy TEXT NOT NULL,
                    rule_text TEXT DEFAULT '',
                    fail_count INTEGER NOT NULL DEFAULT 0,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    last_remark TEXT DEFAULT '',
                    last_seen TEXT NOT NULL,
                    PRIMARY KEY (date, device_key, hostname, process, policy)
                );
                """
            )
            # 2. Lossless in-place migration if opening an existing v1 database
            self._migrate_v1_to_v2(conn)

    def _migrate_v1_to_v2(self, conn: sqlite3.Connection) -> None:
        """Atomically migrate v1 tables lacking `device_key` into v2 multi-device schema."""
        # runs.device_key
        if "device_key" not in _table_columns(conn, "runs"):
            conn.execute("ALTER TABLE runs ADD COLUMN device_key TEXT DEFAULT ''")

        # Determine fallback legacy device_key (keep 'local' for clean deterministic compatibility)
        legacy_dev = DEFAULT_DEVICE_KEY

        if "device_key" not in _table_columns(conn, "final_hits_daily"):
            conn.executescript(
                f"""
                ALTER TABLE final_hits_daily RENAME TO final_hits_daily_v1;
                CREATE TABLE final_hits_daily (
                    date TEXT NOT NULL,
                    device_key TEXT NOT NULL DEFAULT 'local',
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
                    PRIMARY KEY (date, device_key, hostname, policy, process, source)
                );
                CREATE INDEX IF NOT EXISTS idx_final_hits_date ON final_hits_daily (date);
                INSERT OR REPLACE INTO final_hits_daily (
                    date, device_key, hostname, policy, process, source, root_domain, rule_text,
                    request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen
                )
                SELECT
                    date, '{legacy_dev}', hostname, policy, process, source, root_domain, rule_text,
                    request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen
                FROM final_hits_daily_v1;
                DROP TABLE final_hits_daily_v1;
                """
            )

        if "device_key" not in _table_columns(conn, "rule_usage_state"):
            conn.executescript(
                f"""
                ALTER TABLE rule_usage_state RENAME TO rule_usage_state_v1;
                CREATE TABLE rule_usage_state (
                    device_key TEXT NOT NULL DEFAULT 'local',
                    rule_key TEXT NOT NULL,
                    last_counter INTEGER NOT NULL,
                    engine_start_time REAL NOT NULL DEFAULT 0,
                    engine_uptime REAL NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (device_key, rule_key)
                );
                INSERT OR REPLACE INTO rule_usage_state (
                    device_key, rule_key, last_counter, engine_start_time, engine_uptime, updated_at
                )
                SELECT '{legacy_dev}', rule_key, last_counter, engine_start_time, engine_uptime, updated_at
                FROM rule_usage_state_v1;
                DROP TABLE rule_usage_state_v1;
                """
            )

        if "device_key" not in _table_columns(conn, "rule_usage_daily"):
            conn.executescript(
                f"""
                ALTER TABLE rule_usage_daily RENAME TO rule_usage_daily_v1;
                CREATE TABLE rule_usage_daily (
                    date TEXT NOT NULL,
                    device_key TEXT NOT NULL DEFAULT 'local',
                    rule_key TEXT NOT NULL,
                    rule_text TEXT NOT NULL,
                    source_file TEXT DEFAULT '',
                    hit_delta INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (date, device_key, rule_key)
                );
                CREATE INDEX IF NOT EXISTS idx_rule_usage_date ON rule_usage_daily (date);
                INSERT OR REPLACE INTO rule_usage_daily (
                    date, device_key, rule_key, rule_text, source_file, hit_delta
                )
                SELECT date, '{legacy_dev}', rule_key, rule_text, source_file, hit_delta
                FROM rule_usage_daily_v1;
                DROP TABLE rule_usage_daily_v1;
                """
            )

        if "device_key" not in _table_columns(conn, "profile_rules"):
            conn.executescript(
                f"""
                ALTER TABLE profile_rules RENAME TO profile_rules_v1;
                CREATE TABLE profile_rules (
                    device_key TEXT NOT NULL DEFAULT 'local',
                    profile_name TEXT NOT NULL,
                    rule_key TEXT NOT NULL,
                    rule_text TEXT NOT NULL,
                    line_order INTEGER NOT NULL DEFAULT 0,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (device_key, profile_name, rule_key)
                );
                INSERT OR REPLACE INTO profile_rules (
                    device_key, profile_name, rule_key, rule_text, line_order, last_seen_at
                )
                SELECT '{legacy_dev}', profile_name, rule_key, rule_text, line_order, last_seen_at
                FROM profile_rules_v1;
                DROP TABLE profile_rules_v1;
                """
            )

        if "device_key" not in _table_columns(conn, "anomaly_hits_daily"):
            conn.executescript(
                f"""
                ALTER TABLE anomaly_hits_daily RENAME TO anomaly_hits_daily_v1;
                CREATE TABLE anomaly_hits_daily (
                    date TEXT NOT NULL,
                    device_key TEXT NOT NULL DEFAULT 'local',
                    hostname TEXT NOT NULL,
                    process TEXT NOT NULL,
                    policy TEXT NOT NULL,
                    rule_text TEXT DEFAULT '',
                    fail_count INTEGER NOT NULL DEFAULT 0,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    last_remark TEXT DEFAULT '',
                    last_seen TEXT NOT NULL,
                    PRIMARY KEY (date, device_key, hostname, process, policy)
                );
                INSERT OR REPLACE INTO anomaly_hits_daily (
                    date, device_key, hostname, process, policy, rule_text,
                    fail_count, request_count, last_remark, last_seen
                )
                SELECT
                    date, '{legacy_dev}', hostname, process, policy, rule_text,
                    fail_count, request_count, last_remark, last_seen
                FROM anomaly_hits_daily_v1;
                DROP TABLE anomaly_hits_daily_v1;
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
        device_key: str = DEFAULT_DEVICE_KEY,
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
                    started_at, finished_at, mode, profile_name, device_name, device_key,
                    engine_start_time, engine_uptime, benchmark_ns, period, notes
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    started_at or now,
                    finished_at or now,
                    mode,
                    profile_name,
                    device_name,
                    device_key or DEFAULT_DEVICE_KEY,
                    engine_start_time,
                    engine_uptime,
                    benchmark_ns,
                    period,
                    notes,
                ),
            )
            return int(cur.lastrowid or 0)

    def get_benchmark_history(
        self, *, limit: int = 10, device_key: str | None = None
    ) -> list[BenchmarkPoint]:
        with self._connect() as conn:
            if device_key:
                rows = conn.execute(
                    """
                    SELECT started_at, profile_name, device_name, device_key, benchmark_ns
                    FROM runs
                    WHERE benchmark_ns > 0 AND device_key = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (device_key, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT started_at, profile_name, device_name, device_key, benchmark_ns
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
                device_key=str(r["device_key"] or ""),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # FINAL hits (atomic replace for snapshots, additive for watch)
    # ------------------------------------------------------------------
    def _upsert_final_hits_conn(
        self,
        conn: sqlite3.Connection,
        items: list[FinalHitRow],
        *,
        mode: str = "replace",
    ) -> int:
        if not items:
            return 0
        now = _now_iso()
        if mode == "increment":
            sql = """
                INSERT INTO final_hits_daily (
                    date, device_key, hostname, policy, process, source, root_domain, rule_text,
                    request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date, device_key, hostname, policy, process, source) DO UPDATE SET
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
                    date, device_key, hostname, policy, process, source, root_domain, rule_text,
                    request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date, device_key, hostname, policy, process, source) DO UPDATE SET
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
                r.device_key or DEFAULT_DEVICE_KEY,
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
        conn.executemany(sql, params)
        return len(params)

    def upsert_final_hits(
        self,
        rows: Iterable[FinalHitRow],
        *,
        mode: str = "replace",
    ) -> int:
        """Persist FINAL hit records (`replace` for snapshots, `increment` for watch)."""
        items = list(rows)
        if not items:
            return 0
        with self._connect() as conn:
            return self._upsert_final_hits_conn(conn, items, mode=mode)

    def replace_snapshot_hits(
        self,
        rows: Iterable[FinalHitRow],
        *,
        day: str,
        source: str,
        device_key: str = DEFAULT_DEVICE_KEY,
        preserve_hosts: frozenset[str] | set[str] = frozenset(),
        replace_across_source: bool = False,
    ) -> int:
        """Atomically replace snapshot rows while preserving hosts whose rule_match failed.

        - When `replace_across_source=True` (used for monthly cumulative periods like
          `snapshot:this-month:2026-12`), clears prior days' rows for the same `(device_key, source)`
          so repeated monthly runs across days never duplicate counts.
        - Runs DELETE + INSERT in a single SQLite transaction so crashes never wipe the day.
        """
        items = list(rows)
        dev = device_key or DEFAULT_DEVICE_KEY
        preserve = sorted(preserve_hosts)

        with self._connect() as conn:
            if replace_across_source:
                if preserve:
                    placeholders = ",".join("?" for _ in preserve)
                    conn.execute(
                        f"DELETE FROM final_hits_daily WHERE device_key = ? AND source = ? "
                        f"AND hostname NOT IN ({placeholders})",
                        (dev, source, *preserve),
                    )
                else:
                    conn.execute(
                        "DELETE FROM final_hits_daily WHERE device_key = ? AND source = ?",
                        (dev, source),
                    )
            else:
                if preserve:
                    placeholders = ",".join("?" for _ in preserve)
                    conn.execute(
                        f"DELETE FROM final_hits_daily WHERE date = ? AND device_key = ? AND source = ? "
                        f"AND hostname NOT IN ({placeholders})",
                        (day, dev, source, *preserve),
                    )
                else:
                    conn.execute(
                        "DELETE FROM final_hits_daily WHERE date = ? AND device_key = ? AND source = ?",
                        (day, dev, source),
                    )
            return self._upsert_final_hits_conn(conn, items, mode="replace")

    def clear_snapshot_hits_for_day(
        self,
        day: str,
        source: str,
        *,
        device_key: str = DEFAULT_DEVICE_KEY,
    ) -> None:
        """Remove stale rows for one device's snapshot source on a given day."""
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM final_hits_daily WHERE date = ? AND device_key = ? AND source = ?",
                (day, device_key or DEFAULT_DEVICE_KEY, source),
            )

    def query_final_observations(
        self,
        *,
        days: int = 14,
        end_date: str | None = None,
        device_key: str | None = None,
    ) -> list[DomainObservation]:
        """Aggregate `final_hits_daily` into DomainObservations without double counting.

        Guarantees:
        1. Within the same `(device_key, date)`, takes max across `snapshot:today` vs `watch`.
        2. For cumulative monthly snapshots (`snapshot:this-month*`, `snapshot:last-month*`),
           takes ONLY the latest snapshot date per `(device_key, month)` — never sums across days!
        3. When a month has both daily rows and a monthly cumulative snapshot for the same device,
           takes `max(sum_of_daily_in_month, latest_monthly_snapshot)` so today+month never double-count.
        4. A finished month's total counts only when the window covers that whole month.
        5. Distinct devices (`device_key`) sum cleanly without colliding.
        """
        end = date.fromisoformat(end_date) if end_date else date.today()
        start = (end - timedelta(days=max(1, days) - 1)).isoformat()
        end_iso = end.isoformat()

        with self._connect() as conn:
            if device_key:
                rows = conn.execute(
                    """
                    SELECT date, device_key, hostname, policy, process, source, rule_text,
                           request_count, up_bytes, down_bytes, fail_count
                    FROM final_hits_daily
                    WHERE date >= ? AND date <= ? AND device_key = ?
                    """,
                    (start, end_iso, device_key),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT date, device_key, hostname, policy, process, source, rule_text,
                           request_count, up_bytes, down_bytes, fail_count
                    FROM final_hits_daily
                    WHERE date >= ? AND date <= ?
                    """,
                    (start, end_iso),
                ).fetchall()

        # Structure:
        #   daily_buckets[host][dev][month][day][src] = {"req", "up", "down", "fail", "procs": {...}}
        #   monthly_buckets[host][dev][month][day][src] = {"req", "up", "down", "fail", "procs": {...}}
        daily_buckets: dict[str, dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]] = {}
        monthly_buckets: dict[str, dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]]] = {}
        host_policy: dict[str, str] = {}
        host_rule: dict[str, str] = {}
        all_hosts: set[str] = set()

        for r in rows:
            host = str(r["hostname"])
            dev = str(r["device_key"] or DEFAULT_DEVICE_KEY)
            day = str(r["date"])
            src = str(r["source"])
            proc = str(r["process"] or "").strip()
            reqs = int(r["request_count"])
            up = int(r["up_bytes"])
            down = int(r["down_bytes"])
            fails = int(r["fail_count"])

            month = _month_bucket_for_row(day, src)
            is_monthly = _is_monthly_cumulative_source(src)
            # A month total cannot be split by day. Once the month is over, count it only when the
            # window covers all of it; otherwise older traffic would leak into a "recent N days" report.
            if is_monthly and month != end_iso[:7] and f"{month}-01" < start:
                continue

            all_hosts.add(host)
            if r["policy"] and host not in host_policy:
                host_policy[host] = str(r["policy"])
            if r["rule_text"] and host not in host_rule:
                host_rule[host] = str(r["rule_text"])

            target_root = monthly_buckets if is_monthly else daily_buckets
            bucket = (
                target_root.setdefault(host, {})
                .setdefault(dev, {})
                .setdefault(month, {})
                .setdefault(day, {})
                .setdefault(src, {"req": 0, "up": 0, "down": 0, "fail": 0, "procs": {}})
            )
            bucket["req"] = int(bucket["req"]) + reqs
            bucket["up"] = int(bucket["up"]) + up
            bucket["down"] = int(bucket["down"]) + down
            bucket["fail"] = int(bucket["fail"]) + fails
            if proc and proc != "-" and proc.upper() != "UNKNOWN":
                pmap: dict[str, int] = bucket["procs"]  # type: ignore[assignment]
                pmap[proc] = pmap.get(proc, 0) + max(1, reqs)

        observations: list[DomainObservation] = []
        for host in all_hosts:
            total_req = 0
            total_up = 0
            total_down = 0
            total_fail = 0
            merged_procs: dict[str, int] = {}

            devs = set(daily_buckets.get(host, {}).keys()) | set(monthly_buckets.get(host, {}).keys())
            for dev in devs:
                dev_daily = daily_buckets.get(host, {}).get(dev, {})
                dev_monthly = monthly_buckets.get(host, {}).get(dev, {})
                months = set(dev_daily.keys()) | set(dev_monthly.keys())

                for month in months:
                    # 1. Sum deduplicated daily totals within this (device, month)
                    d_req = d_up = d_down = d_fail = 0
                    d_procs: dict[str, int] = {}
                    for _day, src_map in dev_daily.get(month, {}).items():
                        # Pick winning source per day (largest req, then bytes)
                        best_day = max(
                            src_map.values(),
                            key=lambda v: (int(v["req"]), int(v["up"]) + int(v["down"])),
                        )
                        d_req += max(int(v["req"]) for v in src_map.values())
                        d_up += max(int(v["up"]) for v in src_map.values())
                        d_down += max(int(v["down"]) for v in src_map.values())
                        d_fail += max(int(v["fail"]) for v in src_map.values())
                        for p, c in best_day["procs"].items():  # type: ignore[union-attr]
                            d_procs[p] = d_procs.get(p, 0) + int(c)

                    # 2. Pick ONLY the latest monthly cumulative snapshot for this (device, month)
                    m_req = m_up = m_down = m_fail = 0
                    m_procs: dict[str, int] = {}
                    month_days = dev_monthly.get(month, {})
                    if month_days:
                        latest_day = max(month_days.keys())
                        src_map = month_days[latest_day]
                        best_m = max(
                            src_map.values(),
                            key=lambda v: (int(v["req"]), int(v["up"]) + int(v["down"])),
                        )
                        m_req = int(best_m["req"])
                        m_up = int(best_m["up"])
                        m_down = int(best_m["down"])
                        m_fail = int(best_m["fail"])
                        m_procs = dict(best_m["procs"])  # type: ignore[arg-type]

                    # 3. Combine daily vs monthly cumulative without double-counting
                    if m_req > d_req or (m_req == d_req and (m_up + m_down) > (d_up + d_down)):
                        total_req += m_req
                        total_up += max(m_up, d_up)
                        total_down += max(m_down, d_down)
                        total_fail += max(m_fail, d_fail)
                        chosen_procs = m_procs or d_procs
                    else:
                        total_req += d_req
                        total_up += max(d_up, m_up)
                        total_down += max(d_down, m_down)
                        total_fail += max(d_fail, m_fail)
                        chosen_procs = d_procs or m_procs

                    for p, c in chosen_procs.items():
                        merged_procs[p] = merged_procs.get(p, 0) + c

            observations.append(
                DomainObservation(
                    hostname=host,
                    request_count=total_req,
                    up_bytes=total_up,
                    down_bytes=total_down,
                    fail_count=total_fail,
                    process_counts=merged_procs,
                    policy=host_policy.get(host, ""),
                    rule_text=host_rule.get(host, "FINAL"),
                )
            )

        observations.sort(key=lambda o: (o.request_count, o.total_bytes), reverse=True)
        return observations

    # ------------------------------------------------------------------
    # Rule usage monotonic delta accounting (device-isolated & restart-safe)
    # ------------------------------------------------------------------
    def sync_profile_rules(
        self,
        profile_name: str,
        rules: list[str],
        *,
        device_key: str = DEFAULT_DEVICE_KEY,
    ) -> int:
        """Persist current active profile rule inventory scoped by `(device_key, profile_name)`."""
        if not profile_name:
            profile_name = "default"
        dev = device_key or DEFAULT_DEVICE_KEY
        now = _now_iso()
        seen: set[str] = set()
        rows: list[tuple[str, str, str, str, int, str]] = []
        for idx, line in enumerate(rules, start=1):
            key = canonical_rule_key(line)
            if not key or key in seen:
                continue
            seen.add(key)
            rows.append((dev, profile_name, key, line, idx, now))

        with self._connect() as conn:
            conn.execute(
                "DELETE FROM profile_rules WHERE device_key = ? AND profile_name = ?",
                (dev, profile_name),
            )
            conn.executemany(
                """
                INSERT INTO profile_rules (device_key, profile_name, rule_key, rule_text, line_order, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def record_rule_usage_sample(
        self,
        raw_usage: Mapping[str, int],
        *,
        device_key: str = DEFAULT_DEVICE_KEY,
        engine_start_time: float = 0.0,
        engine_uptime: float = 0.0,
        profile_rules: Mapping[str, str] | None = None,
        source_file: str = "",
        sample_date: str | None = None,
    ) -> dict[str, int]:
        """Compute per-device, cross-restart monotonic deltas and accumulate into `rule_usage_daily`.

        Isolated per `device_key` so alternating Mac & Surge iOS samples never trigger false restarts.
        """
        day = sample_date or today_str()
        dev = device_key or DEFAULT_DEVICE_KEY
        now = _now_iso()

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
                    """
                    SELECT rule_key, last_counter, engine_start_time, engine_uptime
                    FROM rule_usage_state
                    WHERE device_key = ?
                    """,
                    (dev,),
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
                    INSERT INTO rule_usage_state (
                        device_key, rule_key, last_counter, engine_start_time, engine_uptime, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_key, rule_key) DO UPDATE SET
                        last_counter = excluded.last_counter,
                        engine_start_time = excluded.engine_start_time,
                        engine_uptime = excluded.engine_uptime,
                        updated_at = excluded.updated_at
                    """,
                    (dev, key, current, engine_start_time, engine_uptime, now),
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
                        INSERT INTO rule_usage_daily (date, device_key, rule_key, rule_text, source_file, hit_delta)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(date, device_key, rule_key) DO UPDATE SET
                            rule_text = excluded.rule_text,
                            hit_delta = rule_usage_daily.hit_delta + excluded.hit_delta
                        """,
                        (day, dev, key, display_text, source_file, delta),
                    )
        return deltas

    def query_rule_usage(
        self,
        *,
        days: int = 14,
        profile_name: str | None = None,
        device_key: str | None = None,
        end_date: str | None = None,
    ) -> tuple[list[RuleUsageSummary], list[RuleUsageSummary]]:
        """Return (top_hit_rules, zero_hit_zombie_rules) over the last `days`."""
        end = date.fromisoformat(end_date) if end_date else date.today()
        start = (end - timedelta(days=max(1, days) - 1)).isoformat()
        end_iso = end.isoformat()

        with self._connect() as conn:
            if device_key:
                usage_rows = conn.execute(
                    """
                    SELECT rule_key, MAX(rule_text) AS rule_text, MAX(source_file) AS source_file,
                           SUM(hit_delta) AS total_hits
                    FROM rule_usage_daily
                    WHERE date >= ? AND date <= ? AND device_key = ?
                    GROUP BY rule_key
                    ORDER BY total_hits DESC
                    """,
                    (start, end_iso, device_key),
                ).fetchall()
            else:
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

            inv_device = device_key or ""
            inv_profile = profile_name or ""
            if not inv_profile or not inv_device:
                if device_key:
                    latest = conn.execute(
                        """
                        SELECT device_key, profile_name FROM profile_rules
                        WHERE device_key = ?
                        ORDER BY last_seen_at DESC LIMIT 1
                        """,
                        (device_key,),
                    ).fetchone()
                else:
                    latest = conn.execute(
                        "SELECT device_key, profile_name FROM profile_rules ORDER BY last_seen_at DESC LIMIT 1"
                    ).fetchone()
                if latest:
                    inv_device = inv_device or str(latest["device_key"])
                    inv_profile = inv_profile or str(latest["profile_name"])

            inv_rows = (
                conn.execute(
                    """
                    SELECT rule_key, rule_text, line_order
                    FROM profile_rules
                    WHERE device_key = ? AND profile_name = ?
                    ORDER BY line_order ASC
                    """,
                    (inv_device, inv_profile),
                ).fetchall()
                if (inv_device and inv_profile)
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
                        source_file=inv_profile,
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
                    date, device_key, hostname, process, policy, rule_text,
                    fail_count, request_count, last_remark, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date, device_key, hostname, process, policy) DO UPDATE SET
                    rule_text = excluded.rule_text,
                    fail_count = MAX(anomaly_hits_daily.fail_count, excluded.fail_count),
                    request_count = MAX(anomaly_hits_daily.request_count, excluded.request_count),
                    last_remark = CASE WHEN excluded.last_remark != '' THEN excluded.last_remark ELSE anomaly_hits_daily.last_remark END,
                    last_seen = excluded.last_seen
            """
        else:
            sql = """
                INSERT INTO anomaly_hits_daily (
                    date, device_key, hostname, process, policy, rule_text,
                    fail_count, request_count, last_remark, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date, device_key, hostname, process, policy) DO UPDATE SET
                    rule_text = excluded.rule_text,
                    fail_count = anomaly_hits_daily.fail_count + excluded.fail_count,
                    request_count = anomaly_hits_daily.request_count + excluded.request_count,
                    last_remark = CASE WHEN excluded.last_remark != '' THEN excluded.last_remark ELSE anomaly_hits_daily.last_remark END,
                    last_seen = excluded.last_seen
            """

        params = [
            (
                r.date,
                r.device_key or DEFAULT_DEVICE_KEY,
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
        device_key: str | None = None,
        end_date: str | None = None,
    ) -> list[AnomalyRow]:
        end = date.fromisoformat(end_date) if end_date else date.today()
        start = (end - timedelta(days=max(1, days) - 1)).isoformat()
        end_iso = end.isoformat()

        with self._connect() as conn:
            if device_key:
                rows = conn.execute(
                    """
                    SELECT hostname, process, policy, MAX(rule_text) AS rule_text,
                           SUM(fail_count) AS fail_count, SUM(request_count) AS request_count,
                           MAX(last_remark) AS last_remark, MAX(last_seen) AS last_seen
                    FROM anomaly_hits_daily
                    WHERE date >= ? AND date <= ? AND device_key = ?
                    GROUP BY hostname, process, policy
                    HAVING SUM(fail_count) > 0
                    ORDER BY fail_count DESC, request_count DESC
                    LIMIT ?
                    """,
                    (start, end_iso, device_key, limit),
                ).fetchall()
            else:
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
                device_key=device_key or DEFAULT_DEVICE_KEY,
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
