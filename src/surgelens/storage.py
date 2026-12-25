"""SQLite storage layer for SurgeLens (multi-device isolated, restart-safe, period-safe, atomic).

Schema v3 (upgrades older tables in one transaction):
- `runs`: audit session metadata, profile, device_key/device_name, engine uptime, benchmark_ns
- `final_hits_daily`: PK (date, device_key, hostname, policy, process, source)
- `rule_usage_state`: PK (device_key, profile_name, rule_key)
- `rule_usage_daily`: PK (date, device_key, profile_name, rule_key)
- `profile_rules`: PK (device_key, profile_name, rule_key)
- `domain_decisions`: PK (domain)
- `anomaly_hits_daily`: PK (date, device_key, hostname, process, policy)
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from surgelens.cn_detector.domain_utils import extract_root_domain, normalize_host
from surgelens.cn_detector.models import (
    DomainObservation,
    UserDecision,
    UserDecisionAction,
)
from surgelens.schema import DEFAULT_DEVICE_KEY, initialize_schema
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
    request_id: int = 0
    engine_start: int = 0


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

    def comparable_to(self, other: BenchmarkPoint) -> bool:
        return self.profile_name == other.profile_name and (
            self.device_key or self.device_name
        ) == (other.device_key or other.device_name)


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
        if req > 0 and proc and proc != "-" and proc.upper() != "UNKNOWN":
            self.procs[proc] = self.procs.get(proc, 0) + req


def index_rules(rules: Iterable[str]) -> dict[str, str]:
    """Keep the first occurrence of each condition, in Surge evaluation order."""
    inventory: dict[str, str] = {}
    for line in rules:
        if key := canonical_rule_key(line):
            inventory.setdefault(key, line)
    return inventory


def _normalize_usage(raw_usage: Mapping[str, int]) -> tuple[dict[str, int], dict[str, str]]:
    normalized_usage: dict[str, int] = {}
    raw_text_by_key: dict[str, str] = {}
    for raw_key, count in raw_usage.items():
        key = canonical_rule_key(raw_key)
        if key:
            normalized_usage[key] = normalized_usage.get(key, 0) + max(0, int(count))
            raw_text_by_key[key] = raw_key

    return normalized_usage, raw_text_by_key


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


def _is_monthly_cumulative_source(source: str) -> bool:
    return source.startswith(("snapshot:this-month", "snapshot:last-month"))


def _monthly_snapshot_covered(source: str, month: str, start_iso: str, end_iso: str) -> bool:
    """Monthly cumulative snapshots count only when the query window covers the month from day 1."""
    if start_iso > f"{month}-01":
        return False
    return not (source.startswith("snapshot:this-month") and end_iso[:7] != month)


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
    subsequent = _TrafficBucket()
    cutoff = max(monthly_days, default="")
    for day, src_map in daily_days.items():
        target = subsequent if cutoff and day > cutoff else daily_sum
        best_day = _pick_winning_bucket(src_map)
        target.req += max(b.req for b in src_map.values())
        target.up += max(b.up for b in src_map.values())
        target.down += max(b.down for b in src_map.values())
        target.fail += max(b.fail for b in src_map.values())
        for proc, cnt in best_day.procs.items():
            target.procs[proc] = target.procs.get(proc, 0) + cnt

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
    subsequent.req += max(monthly_latest.req, daily_sum.req)
    subsequent.up += max(monthly_latest.up, daily_sum.up)
    subsequent.down += max(monthly_latest.down, daily_sum.down)
    subsequent.fail += max(monthly_latest.fail, daily_sum.fail)
    for proc, count in chosen_procs.items():
        subsequent.procs[proc] = subsequent.procs.get(proc, 0) + count
    return subsequent


class SurgeLensDB:
    """Thread-safe / WAL-enabled SQLite repository for SurgeLens."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            initialize_schema(conn)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        # sqlite3's context manager commits or rolls back, but does not close.
        with closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            yield conn

    @staticmethod
    def _accept_sample(
        conn: sqlite3.Connection, device: str, source: str, period: str, sampled_ns: int
    ) -> bool:
        """Order writes by acquisition, including newer samples that contain zero rows."""
        result = conn.execute("""
            INSERT INTO collection_times (device_key, source, period_key, sampled_ns)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(device_key, source, period_key) DO UPDATE SET sampled_ns = excluded.sampled_ns
            WHERE excluded.sampled_ns >= collection_times.sampled_ns
        """, (device, source, period, sampled_ns))
        return result.rowcount == 1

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
        sampled_ns: int | None = None,
    ) -> int:
        """Atomically replace snapshot rows while preserving hosts whose `rule_match` failed."""
        items = list(rows)
        dev = device_key or DEFAULT_DEVICE_KEY
        preserve = sorted(preserve_hosts)

        where = "device_key = ? AND source = ?" if replace_across_source else "date = ? AND device_key = ? AND source = ?"
        base_params: tuple[object, ...] = (dev, source) if replace_across_source else (day, dev, source)

        with self._connect() as conn:
            acquired = time.time_ns() if sampled_ns is None else sampled_ns
            if not self._accept_sample(conn, dev, source, "" if replace_across_source else day, acquired):
                raise RuntimeError("Newer snapshot already saved for this period, discarded the late result")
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
        inventory = index_rules(rules)
        with self._connect() as conn:
            self._replace_inventory(conn, device_key or DEFAULT_DEVICE_KEY, profile_name or "default", inventory)
        return len(inventory)

    @staticmethod
    def _replace_inventory(
        conn: sqlite3.Connection, device: str, profile: str, rules: Mapping[str, str]
    ) -> None:
        now = datetime.now().isoformat(timespec="microseconds")
        conn.execute(
            "DELETE FROM profile_rules WHERE device_key = ? AND profile_name = ?",
            (device, profile),
        )
        conn.executemany(
            """
            INSERT INTO profile_rules (device_key, profile_name, rule_key, rule_text, line_order, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ((device, profile, key, line, idx, now) for idx, (key, line) in enumerate(rules.items(), 1)),
        )

    def record_rule_usage_sample(
        self,
        raw_usage: Mapping[str, int],
        *,
        device_key: str = DEFAULT_DEVICE_KEY,
        engine_start_time: float = 0.0,
        engine_uptime: float = 0.0,
        profile_rules: Mapping[str, str] | None = None,
        sync_inventory: bool = False,
        profile_name: str | None = None,
        sampled_ns: int | None = None,
        source_file: str = "",
        sample_date: str | None = None,
    ) -> dict[str, int]:
        """Compute per-device, cross-restart monotonic deltas and accumulate into `rule_usage_daily`."""
        day = sample_date or today_str()
        dev = device_key or DEFAULT_DEVICE_KEY
        now = _now_iso()

        normalized_usage, raw_text_by_key = _normalize_usage(raw_usage)
        deltas: dict[str, int] = {}
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if not profile_name and not source_file:
                current_profile = conn.execute(
                    "SELECT profile_name FROM profile_rules WHERE device_key = ? "
                    "ORDER BY last_seen_at DESC, rowid DESC LIMIT 1", (dev,),
                ).fetchone()
                profile_name = current_profile[0] if current_profile else None
            profile = profile_name or source_file or "default"
            sampled_ns = time.time_ns() if sampled_ns is None else sampled_ns
            prior = conn.execute(
                "SELECT profile_name, rule_key, last_counter, engine_start_time, engine_uptime, sampled_ns "
                "FROM rule_usage_state WHERE device_key = ? ORDER BY sampled_ns DESC, rowid DESC",
                (dev,),
            ).fetchall()
            if prior and prior[0]["sampled_ns"] > sampled_ns:
                return {}
            if not self._accept_sample(conn, dev, "rule-usage", "", sampled_ns):
                return {}
            if sync_inventory and profile_rules is not None:
                self._replace_inventory(conn, dev, profile, profile_rules)
            profile_last: dict[str, tuple[int, float, float]] = {}
            device_last: dict[str, tuple[int, float, float]] = {}
            for r in prior:
                sample = (r["last_counter"], r["engine_start_time"], r["engine_uptime"])
                device_last.setdefault(r["rule_key"], sample)
                if r["profile_name"] == profile:
                    profile_last[r["rule_key"]] = sample

            for key, current in normalized_usage.items():
                # A profile switch need not restart the engine. Both a continued
                # device counter and a resumed profile counter are possible. Only
                # credit the smaller increase when the evidence is ambiguous.
                delta = min(
                    _compute_monotonic_delta(current, profile_last.get(key), engine_start_time, engine_uptime),
                    _compute_monotonic_delta(current, device_last.get(key), engine_start_time, engine_uptime),
                )
                conn.execute(
                    """
                    INSERT INTO rule_usage_state (
                        device_key, profile_name, rule_key, last_counter, engine_start_time, engine_uptime,
                        updated_at, sampled_ns
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_key, profile_name, rule_key) DO UPDATE SET
                        sampled_ns = excluded.sampled_ns,
                        last_counter = excluded.last_counter,
                        engine_start_time = excluded.engine_start_time,
                        engine_uptime = excluded.engine_uptime,
                        updated_at = excluded.updated_at
                    """,
                    (dev, profile, key, current, engine_start_time, engine_uptime, now, sampled_ns),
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
                        INSERT INTO rule_usage_daily (date, device_key, profile_name, rule_key, rule_text, source_file, hit_delta)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(date, device_key, profile_name, rule_key) DO UPDATE SET
                            rule_text = excluded.rule_text,
                            source_file = excluded.source_file,
                            hit_delta = rule_usage_daily.hit_delta + excluded.hit_delta
                        """,
                        (day, dev, profile, key, display_text, source_file, delta),
                    )
            if deltas:
                # Record actual coverage of each rule. An old profile must not make
                # a rule added this morning appear to have been idle for a week.
                conn.execute("""
                    INSERT OR IGNORE INTO rule_usage_daily
                        (date, device_key, profile_name, rule_key, rule_text, source_file, hit_delta)
                    SELECT ?, device_key, profile_name, rule_key, rule_text, ?, 0
                    FROM profile_rules WHERE device_key = ? AND profile_name = ?
                """, (day, source_file, dev, profile))
        return deltas

    def query_rule_usage(
        self,
        *,
        days: int = 14,
        profile_name: str | None = None,
        device_key: str | None = None,
        end_date: str | None = None,
        min_sample_days: int = 0,
    ) -> tuple[list[RuleUsageSummary], list[RuleUsageSummary]]:
        """Sum matching usage, but evaluate idle rules independently per active inventory."""
        start, end_iso = _date_window(days, end_date)
        params = {"start": start, "end": end_iso, "device": device_key, "profile": profile_name,
                  "minimum": min_sample_days}
        with self._connect() as conn:
            conn.execute("BEGIN")
            usage_rows = conn.execute("""
                SELECT rule_key, MAX(rule_text) AS rule_text, MAX(source_file) AS source_file,
                       SUM(hit_delta) AS total_hits
                FROM rule_usage_daily
                WHERE date BETWEEN :start AND :end
                  AND (:device IS NULL OR device_key = :device)
                  AND (:profile IS NULL OR profile_name = :profile)
                GROUP BY rule_key HAVING SUM(hit_delta) > 0
                ORDER BY total_hits DESC, rule_key
            """, params).fetchall()
            idle_rows = conn.execute("""
                WITH active AS (
                    SELECT device_key, profile_name, ROW_NUMBER() OVER (
                        PARTITION BY device_key ORDER BY MAX(last_seen_at) DESC, MAX(rowid) DESC
                    ) AS n
                    FROM profile_rules
                    WHERE (:device IS NULL OR device_key = :device)
                      AND (:profile IS NULL OR profile_name = :profile)
                    GROUP BY device_key, profile_name
                )
                SELECT p.device_key, p.profile_name, p.rule_key, p.rule_text
                FROM profile_rules p JOIN active a USING (device_key, profile_name)
                LEFT JOIN rule_usage_daily u
                  ON u.device_key = p.device_key AND u.profile_name = p.profile_name
                 AND u.rule_key = p.rule_key AND u.date BETWEEN :start AND :end
                WHERE a.n = 1 AND p.rule_key != 'FINAL'
                GROUP BY p.device_key, p.profile_name, p.rule_key
                HAVING COALESCE(SUM(u.hit_delta), 0) = 0 AND COUNT(u.date) >= :minimum
                ORDER BY p.device_key, p.line_order
            """, params).fetchall()

        top = [RuleUsageSummary(r["rule_key"], r["rule_text"], r["source_file"] or "", r["total_hits"])
               for r in usage_rows]
        idle = [RuleUsageSummary(r["rule_key"], r["rule_text"], f"{r['device_key']} / {r['profile_name']}", 0)
                for r in idle_rows]
        return top, idle

    def count_rule_sample_days(
        self, *, days: int = 14, device_key: str | None = None, end_date: str | None = None
    ) -> int:
        """Do not combine partial sampling on different devices or profiles to reach the threshold."""
        start, end_iso = _date_window(days, end_date)
        with self._connect() as conn:
            row = conn.execute("""
                WITH active AS (
                    SELECT device_key, profile_name, ROW_NUMBER() OVER (
                        PARTITION BY device_key ORDER BY MAX(last_seen_at) DESC, MAX(rowid) DESC
                    ) AS n
                    FROM profile_rules WHERE (? IS NULL OR device_key = ?)
                    GROUP BY device_key, profile_name
                )
                SELECT COALESCE(MAX(n), 0) FROM (
                    SELECT COUNT(DISTINCT date) AS n
                    FROM rule_usage_daily JOIN active a USING (device_key, profile_name)
                    WHERE a.n = 1 AND date BETWEEN ? AND ?
                    GROUP BY device_key, profile_name
                )
            """, (device_key, device_key, start, end_iso)).fetchone()
        return int(row[0])

    # ------------------------------------------------------------------
    # Anomalies (unexpected failures/timeouts excluding intentional REJECT)
    # ------------------------------------------------------------------
    def upsert_anomalies(self, rows: Iterable[AnomalyRow], *, mode: str = "increment") -> int:
        items = list(rows)
        if not items:
            return 0
        now = _now_iso()
        sql = """
            INSERT INTO anomaly_hits_daily (
                date, device_key, hostname, process, policy, rule_text,
                fail_count, request_count, last_remark, last_seen
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(date, device_key, hostname, process, policy) DO UPDATE SET
                rule_text = CASE WHEN excluded.last_seen >= last_seen THEN excluded.rule_text ELSE rule_text END,
                fail_count = CASE WHEN ? THEN fail_count + excluded.fail_count ELSE MAX(fail_count, excluded.fail_count) END,
                request_count = CASE WHEN ? THEN request_count + excluded.request_count ELSE MAX(request_count, excluded.request_count) END,
                last_remark = CASE WHEN excluded.last_seen >= last_seen THEN excluded.last_remark ELSE last_remark END,
                last_seen = MAX(last_seen, excluded.last_seen)
        """
        with self._connect() as conn:
            written = 0
            for r in items:
                dev = r.device_key or DEFAULT_DEVICE_KEY
                # Claim the event in the same transaction as the aggregate. Either producer
                # can arrive first, including a watch flush after dump recent.
                if r.request_id > 0:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO anomaly_events VALUES (?, ?, ?, ?)",
                        (r.date, dev, r.engine_start, r.request_id),
                    )
                    if not cur.rowcount:
                        continue
                additive = mode == "increment" or r.request_id > 0
                conn.execute(sql, (
                    r.date, dev, r.hostname, r.process, r.policy, r.rule_text,
                    r.fail_count, r.request_count, r.last_remark, r.last_seen or now, additive, additive,
                ))
                written += 1
        return written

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
                SELECT hostname, process, policy, rule_text, last_remark, last_seen,
                       failures AS fail_count, requests AS request_count
                FROM (
                    SELECT *, SUM(fail_count) OVER grp AS failures, SUM(request_count) OVER grp AS requests,
                           ROW_NUMBER() OVER (PARTITION BY hostname, process, policy
                                              ORDER BY date DESC, last_seen DESC, rowid DESC) AS n
                    FROM anomaly_hits_daily
                    WHERE date >= ? AND date <= ?{dev_sql}
                    WINDOW grp AS (PARTITION BY hostname, process, policy)
                )
                WHERE n = 1 AND failures > 0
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
