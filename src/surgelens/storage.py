"""SQLite storage layer for SurgeLens (multi-device isolated, restart-safe, period-safe, atomic).

Schema v2 (auto-migrates lossless from v1 in a single atomic transaction):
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
from dataclasses import dataclass, field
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


@dataclass(slots=True)
class _TrafficBucket:
    """Typed traffic accumulator replacing deeply nested untyped dicts."""

    req: int = 0
    up: int = 0
    down: int = 0
    fail: int = 0
    procs: dict[str, int] = field(default_factory=dict)

    @property
    def total_bytes(self) -> int:
        return self.up + self.down

    def add(self, req: int, up: int, down: int, fail: int, proc: str) -> None:
        self.req += req
        self.up += up
        self.down += down
        self.fail += fail
        if proc and proc != "-" and proc.upper() != "UNKNOWN":
            self.procs[proc] = self.procs.get(proc, 0) + max(1, req)


# ---------------------------------------------------------------------------
# Schema DDL & v1 -> v2 Migration Definitions (Single Source of Truth)
# ---------------------------------------------------------------------------
_DDL_TABLES: dict[str, str] = {
    "runs": """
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
        )
    """,
    "final_hits_daily": """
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
        )
    """,
    "rule_usage_state": """
        CREATE TABLE IF NOT EXISTS rule_usage_state (
            device_key TEXT NOT NULL DEFAULT 'local',
            rule_key TEXT NOT NULL,
            last_counter INTEGER NOT NULL,
            engine_start_time REAL NOT NULL DEFAULT 0,
            engine_uptime REAL NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (device_key, rule_key)
        )
    """,
    "rule_usage_daily": """
        CREATE TABLE IF NOT EXISTS rule_usage_daily (
            date TEXT NOT NULL,
            device_key TEXT NOT NULL DEFAULT 'local',
            rule_key TEXT NOT NULL,
            rule_text TEXT NOT NULL,
            source_file TEXT DEFAULT '',
            hit_delta INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (date, device_key, rule_key)
        )
    """,
    "profile_rules": """
        CREATE TABLE IF NOT EXISTS profile_rules (
            device_key TEXT NOT NULL DEFAULT 'local',
            profile_name TEXT NOT NULL,
            rule_key TEXT NOT NULL,
            rule_text TEXT NOT NULL,
            line_order INTEGER NOT NULL DEFAULT 0,
            last_seen_at TEXT NOT NULL,
            PRIMARY KEY (device_key, profile_name, rule_key)
        )
    """,
    "domain_decisions": """
        CREATE TABLE IF NOT EXISTS domain_decisions (
            domain TEXT PRIMARY KEY,
            action TEXT NOT NULL,
            note TEXT DEFAULT '',
            updated_at TEXT NOT NULL
        )
    """,
    "anomaly_hits_daily": """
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
        )
    """,
}

_DDL_INDEXES: dict[str, str] = {
    "final_hits_daily": "CREATE INDEX IF NOT EXISTS idx_final_hits_date ON final_hits_daily (date)",
    "rule_usage_daily": "CREATE INDEX IF NOT EXISTS idx_rule_usage_date ON rule_usage_daily (date)",
}

# (table_name, target_columns_sql, select_columns_sql)
_V1_TABLE_MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    (
        "final_hits_daily",
        "date, device_key, hostname, policy, process, source, root_domain, rule_text, "
        "request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen",
        f"date, '{DEFAULT_DEVICE_KEY}', hostname, policy, process, source, root_domain, rule_text, "
        "request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen",
    ),
    (
        "rule_usage_state",
        "device_key, rule_key, last_counter, engine_start_time, engine_uptime, updated_at",
        f"'{DEFAULT_DEVICE_KEY}', rule_key, last_counter, engine_start_time, engine_uptime, updated_at",
    ),
    (
        "rule_usage_daily",
        "date, device_key, rule_key, rule_text, source_file, hit_delta",
        f"date, '{DEFAULT_DEVICE_KEY}', rule_key, rule_text, source_file, hit_delta",
    ),
    (
        "profile_rules",
        "device_key, profile_name, rule_key, rule_text, line_order, last_seen_at",
        f"'{DEFAULT_DEVICE_KEY}', profile_name, rule_key, rule_text, line_order, last_seen_at",
    ),
    (
        "anomaly_hits_daily",
        "date, device_key, hostname, process, policy, rule_text, fail_count, request_count, last_remark, last_seen",
        f"date, '{DEFAULT_DEVICE_KEY}', hostname, process, policy, rule_text, fail_count, request_count, last_remark, last_seen",
    ),
)


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def today_str() -> str:
    return date.today().isoformat()


def _date_window(days: int, end_date: str | None) -> tuple[str, str]:
    end = date.fromisoformat(end_date) if end_date else date.today()
    start = end - timedelta(days=max(1, days) - 1)
    return start.isoformat(), end.isoformat()


def _device_clause(device_key: str | None) -> tuple[str, tuple[object, ...]]:
    if device_key:
        return " AND device_key = ?", (device_key,)
    return "", ()


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _execute_statements(conn: sqlite3.Connection, script: str) -> None:
    """Run `;`-separated statements in the open transaction (`executescript` would commit it first)."""
    for statement in script.split(";"):
        if statement.strip():
            conn.execute(statement)


def _is_monthly_cumulative_source(source: str) -> bool:
    return source.startswith(("snapshot:this-month", "snapshot:last-month"))


def _monthly_snapshot_covered(source: str, month: str, start_iso: str, end_iso: str) -> bool:
    """Monthly cumulative snapshots count only when the query window covers the month from day 1."""
    if start_iso > f"{month}-01":
        return False
    if source.startswith("snapshot:this-month") and end_iso[:7] != month:
        return False
    return True


def _month_bucket_for_row(day: str, source: str) -> str:
    """Resolve canonical YYYY-MM bucket for a row (handles both legacy & v2 month source tags)."""
    parts = source.split(":")
    if len(parts) >= 3 and len(parts[2]) == 7 and parts[2][4] == "-":
        return parts[2]
    if source == "snapshot:last-month":
        try:
            prev_last = date.fromisoformat(day).replace(day=1) - timedelta(days=1)
            return prev_last.strftime("%Y-%m")
        except ValueError:
            pass
    return day[:7]


def _pick_winning_bucket(src_map: Mapping[str, _TrafficBucket]) -> _TrafficBucket:
    return max(src_map.values(), key=lambda b: (b.req, b.total_bytes))


def _merge_device_month_traffic(
    daily_days: Mapping[str, Mapping[str, _TrafficBucket]],
    monthly_days: Mapping[str, Mapping[str, _TrafficBucket]],
) -> _TrafficBucket:
    """Combine daily rows and cumulative monthly snapshots for one `(device, month)` without double counting."""
    daily_sum = _TrafficBucket()
    for src_map in daily_days.values():
        best_day = _pick_winning_bucket(src_map)
        daily_sum.req += max(b.req for b in src_map.values())
        daily_sum.up += max(b.up for b in src_map.values())
        daily_sum.down += max(b.down for b in src_map.values())
        daily_sum.fail += max(b.fail for b in src_map.values())
        for proc, cnt in best_day.procs.items():
            daily_sum.procs[proc] = daily_sum.procs.get(proc, 0) + cnt

    monthly_latest = _TrafficBucket()
    if monthly_days:
        latest_day = max(monthly_days.keys())
        best_m = _pick_winning_bucket(monthly_days[latest_day])
        monthly_latest = _TrafficBucket(
            req=best_m.req,
            up=best_m.up,
            down=best_m.down,
            fail=best_m.fail,
            procs=dict(best_m.procs),
        )

    prefer_monthly = monthly_latest.req > daily_sum.req or (
        monthly_latest.req == daily_sum.req and monthly_latest.total_bytes > daily_sum.total_bytes
    )
    chosen_procs = (monthly_latest.procs or daily_sum.procs) if prefer_monthly else (daily_sum.procs or monthly_latest.procs)
    return _TrafficBucket(
        req=monthly_latest.req if prefer_monthly else daily_sum.req,
        up=max(monthly_latest.up, daily_sum.up),
        down=max(monthly_latest.down, daily_sum.down),
        fail=max(monthly_latest.fail, daily_sum.fail),
        procs=dict(chosen_procs),
    )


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
            full_ddl = ";\n".join((*_DDL_TABLES.values(), *_DDL_INDEXES.values())) + ";"
            conn.executescript(full_ddl)
            self._migrate_v1_to_v2(conn)

    def _migrate_v1_to_v2(self, conn: sqlite3.Connection) -> None:
        """Atomically migrate v1 tables lacking `device_key` into v2 multi-device schema."""
        checked = ("runs", *(t for t, _, _ in _V1_TABLE_MIGRATIONS))
        if all("device_key" in _table_columns(conn, t) for t in checked):
            return

        # One explicit transaction for every table: a crash must not strand rows in a *_v1 table.
        conn.execute("BEGIN IMMEDIATE")
        if "device_key" not in _table_columns(conn, "runs"):
            conn.execute("ALTER TABLE runs ADD COLUMN device_key TEXT DEFAULT ''")

        for table, target_cols, select_cols in _V1_TABLE_MIGRATIONS:
            if "device_key" in _table_columns(conn, table):
                continue
            create_sql = _DDL_TABLES[table].replace("IF NOT EXISTS ", "")
            index_sql = _DDL_INDEXES.get(table, "")
            _execute_statements(
                conn,
                f"""
                ALTER TABLE {table} RENAME TO {table}_v1;
                {create_sql};
                {index_sql};
                INSERT OR REPLACE INTO {table} ({target_cols})
                SELECT {select_cols} FROM {table}_v1;
                DROP TABLE {table}_v1;
                """,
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
        dev_sql, dev_params = _device_clause(device_key)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT started_at, profile_name, device_name, device_key, benchmark_ns
                FROM runs
                WHERE benchmark_ns > 0{dev_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                (*dev_params, limit),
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
            update_clause = """
                rule_text = excluded.rule_text,
                request_count = final_hits_daily.request_count + excluded.request_count,
                up_bytes = final_hits_daily.up_bytes + excluded.up_bytes,
                down_bytes = final_hits_daily.down_bytes + excluded.down_bytes,
                fail_count = final_hits_daily.fail_count + excluded.fail_count,
                last_seen = excluded.last_seen
            """
        else:
            update_clause = """
                root_domain = excluded.root_domain,
                rule_text = excluded.rule_text,
                request_count = excluded.request_count,
                up_bytes = excluded.up_bytes,
                down_bytes = excluded.down_bytes,
                fail_count = MAX(final_hits_daily.fail_count, excluded.fail_count),
                last_seen = excluded.last_seen
            """
        sql = f"""
            INSERT INTO final_hits_daily (
                date, device_key, hostname, policy, process, source, root_domain, rule_text,
                request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(date, device_key, hostname, policy, process, source) DO UPDATE SET
                {update_clause}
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

    def upsert_final_hits(self, rows: Iterable[FinalHitRow], *, mode: str = "replace") -> int:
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
        """Atomically replace snapshot rows while preserving hosts whose `rule_match` failed."""
        items = list(rows)
        dev = device_key or DEFAULT_DEVICE_KEY
        preserve = sorted(preserve_hosts)

        where = "device_key = ? AND source = ?" if replace_across_source else "date = ? AND device_key = ? AND source = ?"
        base_params: tuple[object, ...] = (dev, source) if replace_across_source else (day, dev, source)

        with self._connect() as conn:
            if preserve:
                placeholders = ",".join("?" for _ in preserve)
                conn.execute(
                    f"DELETE FROM final_hits_daily WHERE {where} AND hostname NOT IN ({placeholders})",
                    (*base_params, *preserve),
                )
            else:
                conn.execute(f"DELETE FROM final_hits_daily WHERE {where}", base_params)
            return self._upsert_final_hits_conn(conn, items, mode="replace")

    def clear_snapshot_hits_for_day(
        self, day: str, source: str, *, device_key: str = DEFAULT_DEVICE_KEY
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
        """Aggregate `final_hits_daily` into DomainObservations without double counting."""
        start, end_iso = _date_window(days, end_date)
        dev_sql, dev_params = _device_clause(device_key)

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT date, device_key, hostname, policy, process, source, rule_text,
                       request_count, up_bytes, down_bytes, fail_count
                FROM final_hits_daily
                WHERE date >= ? AND date <= ?{dev_sql}
                """,
                (start, end_iso, *dev_params),
            ).fetchall()

        # Partition rows by host -> device -> month -> day -> source into typed buckets
        daily_map: dict[str, dict[str, dict[str, dict[str, dict[str, _TrafficBucket]]]]] = {}
        monthly_map: dict[str, dict[str, dict[str, dict[str, dict[str, _TrafficBucket]]]]] = {}
        host_meta: dict[str, tuple[str, str]] = {}
        all_hosts: set[str] = set()

        for r in rows:
            host = str(r["hostname"])
            dev = str(r["device_key"] or DEFAULT_DEVICE_KEY)
            day = str(r["date"])
            src = str(r["source"])
            month = _month_bucket_for_row(day, src)
            is_monthly = _is_monthly_cumulative_source(src)
            if is_monthly and not _monthly_snapshot_covered(src, month, start, end_iso):
                continue

            all_hosts.add(host)
            if host not in host_meta:
                host_meta[host] = (str(r["policy"] or ""), str(r["rule_text"] or "FINAL"))

            target = monthly_map if is_monthly else daily_map
            src_buckets = (
                target.setdefault(host, {})
                .setdefault(dev, {})
                .setdefault(month, {})
                .setdefault(day, {})
            )
            bucket = src_buckets.setdefault(src, _TrafficBucket())
            bucket.add(
                int(r["request_count"]),
                int(r["up_bytes"]),
                int(r["down_bytes"]),
                int(r["fail_count"]),
                str(r["process"] or "").strip(),
            )

        observations: list[DomainObservation] = []
        for host in all_hosts:
            total = _TrafficBucket()
            devs = set(daily_map.get(host, {})) | set(monthly_map.get(host, {}))
            for dev in devs:
                dev_daily = daily_map.get(host, {}).get(dev, {})
                dev_monthly = monthly_map.get(host, {}).get(dev, {})
                for month in set(dev_daily) | set(dev_monthly):
                    merged = _merge_device_month_traffic(
                        dev_daily.get(month, {}),
                        dev_monthly.get(month, {}),
                    )
                    total.req += merged.req
                    total.up += merged.up
                    total.down += merged.down
                    total.fail += merged.fail
                    for proc, cnt in merged.procs.items():
                        total.procs[proc] = total.procs.get(proc, 0) + cnt

            policy, rule_text = host_meta.get(host, ("", "FINAL"))
            observations.append(
                DomainObservation(
                    hostname=host,
                    request_count=total.req,
                    up_bytes=total.up,
                    down_bytes=total.down,
                    fail_count=total.fail,
                    process_counts=total.procs,
                    policy=policy,
                    rule_text=rule_text,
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
        profile = profile_name or "default"
        dev = device_key or DEFAULT_DEVICE_KEY
        now = _now_iso()
        seen: set[str] = set()
        rows: list[tuple[str, str, str, str, int, str]] = []
        for idx, line in enumerate(rules, start=1):
            key = canonical_rule_key(line)
            if not key or key in seen:
                continue
            seen.add(key)
            rows.append((dev, profile, key, line, idx, now))

        with self._connect() as conn:
            conn.execute(
                "DELETE FROM profile_rules WHERE device_key = ? AND profile_name = ?",
                (dev, profile),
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
        """Compute per-device, cross-restart monotonic deltas and accumulate into `rule_usage_daily`."""
        day = sample_date or today_str()
        dev = device_key or DEFAULT_DEVICE_KEY
        now = _now_iso()

        normalized_usage: dict[str, int] = {}
        raw_text_by_key: dict[str, str] = {}
        for raw_key, count in raw_usage.items():
            key = canonical_rule_key(raw_key)
            if key:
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
                    "SELECT rule_key, last_counter, engine_start_time, engine_uptime "
                    "FROM rule_usage_state WHERE device_key = ?",
                    (dev,),
                ).fetchall()
            }

            for key, current in normalized_usage.items():
                delta = _compute_monotonic_delta(
                    current, prev_rows.get(key), engine_start_time, engine_uptime
                )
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
                        profile_rules[key]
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
        """Return `(top_hit_rules, zero_hit_zombie_rules)` over the last `days`."""
        start, end_iso = _date_window(days, end_date)
        dev_sql, dev_params = _device_clause(device_key)

        with self._connect() as conn:
            usage_rows = conn.execute(
                f"""
                SELECT rule_key, MAX(rule_text) AS rule_text, MAX(source_file) AS source_file,
                       SUM(hit_delta) AS total_hits
                FROM rule_usage_daily
                WHERE date >= ? AND date <= ?{dev_sql}
                GROUP BY rule_key
                ORDER BY total_hits DESC
                """,
                (start, end_iso, *dev_params),
            ).fetchall()

            inv_device = device_key or ""
            inv_profile = profile_name or ""
            if not inv_profile or not inv_device:
                where = "WHERE device_key = ?" if device_key else ""
                latest = conn.execute(
                    f"SELECT device_key, profile_name FROM profile_rules {where} ORDER BY last_seen_at DESC LIMIT 1",
                    dev_params,
                ).fetchone()
                if latest:
                    inv_device = inv_device or str(latest["device_key"])
                    inv_profile = inv_profile or str(latest["profile_name"])

            inv_rows = (
                conn.execute(
                    "SELECT rule_key, rule_text, line_order FROM profile_rules "
                    "WHERE device_key = ? AND profile_name = ? ORDER BY line_order ASC",
                    (inv_device, inv_profile),
                ).fetchall()
                if (inv_device and inv_profile)
                else []
            )

        hits_by_key = {
            str(r["rule_key"]): RuleUsageSummary(
                rule_key=str(r["rule_key"]),
                rule_text=str(r["rule_text"]),
                source_file=str(r["source_file"] or ""),
                total_hits=int(r["total_hits"] or 0),
            )
            for r in usage_rows
        }
        top_rules = sorted(hits_by_key.values(), key=lambda x: x.total_hits, reverse=True)
        zombies = [
            RuleUsageSummary(
                rule_key=str(r["rule_key"]),
                rule_text=str(r["rule_text"]),
                source_file=inv_profile,
                total_hits=0,
            )
            for r in inv_rows
            if str(r["rule_key"]) != "FINAL"
            and (str(r["rule_key"]) not in hits_by_key or hits_by_key[str(r["rule_key"])].total_hits == 0)
        ]
        return top_rules, zombies

    def count_rule_sample_days(
        self, *, days: int = 14, device_key: str | None = None, end_date: str | None = None
    ) -> int:
        """Count days in the window with recorded rule hits for the inspected device."""
        start, end_iso = _date_window(days, end_date)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(DISTINCT date) FROM rule_usage_daily
                WHERE date >= ? AND date <= ? AND device_key = COALESCE(
                    ?, (SELECT device_key FROM profile_rules ORDER BY last_seen_at DESC LIMIT 1)
                )
                """,
                (start, end_iso, device_key or None),
            ).fetchone()
        return int(row[0])

    # ------------------------------------------------------------------
    # Anomalies (unexpected failures/timeouts excluding intentional REJECT)
    # ------------------------------------------------------------------
    def upsert_anomalies(self, rows: Iterable[AnomalyRow], *, mode: str = "increment") -> int:
        items = list(rows)
        if not items:
            return 0
        now = _now_iso()
        if mode == "replace":
            count_expr = (
                "fail_count = MAX(anomaly_hits_daily.fail_count, excluded.fail_count), "
                "request_count = MAX(anomaly_hits_daily.request_count, excluded.request_count)"
            )
        else:
            count_expr = (
                "fail_count = anomaly_hits_daily.fail_count + excluded.fail_count, "
                "request_count = anomaly_hits_daily.request_count + excluded.request_count"
            )
        sql = f"""
            INSERT INTO anomaly_hits_daily (
                date, device_key, hostname, process, policy, rule_text,
                fail_count, request_count, last_remark, last_seen
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(date, device_key, hostname, process, policy) DO UPDATE SET
                rule_text = excluded.rule_text,
                {count_expr},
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
        start, end_iso = _date_window(days, end_date)
        dev_sql, dev_params = _device_clause(device_key)

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT hostname, process, policy, MAX(rule_text) AS rule_text,
                       SUM(fail_count) AS fail_count, SUM(request_count) AS request_count,
                       MAX(last_remark) AS last_remark, MAX(last_seen) AS last_seen
                FROM anomaly_hits_daily
                WHERE date >= ? AND date <= ?{dev_sql}
                GROUP BY hostname, process, policy
                HAVING SUM(fail_count) > 0
                ORDER BY fail_count DESC, request_count DESC
                LIMIT ?
                """,
                (start, end_iso, *dev_params, limit),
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
    @staticmethod
    def _decision_key(domain: str) -> str:
        norm = normalize_host(domain)
        return norm.normalized if norm.is_valid else domain.strip().lower().rstrip(".")

    def set_decision(self, domain: str, action: UserDecisionAction, note: str = "") -> UserDecision:
        key = self._decision_key(domain)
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
        key = self._decision_key(domain)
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


def _compute_monotonic_delta(
    current: int,
    previous: tuple[int, float, float] | None,
    engine_start_time: float,
    engine_uptime: float,
) -> int:
    """Compute restart-safe hit delta between previous state and current Surge counter."""
    if previous is None:
        return current
    last_counter, prev_start, prev_uptime = previous
    restarted = (
        (engine_start_time > 0 and prev_start > 0 and abs(engine_start_time - prev_start) > 2.0)
        or (engine_uptime > 0 and prev_uptime > 0 and engine_uptime + 2.0 < prev_uptime)
    )
    return current if (restarted or current < last_counter) else (current - last_counter)
