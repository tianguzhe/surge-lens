"""End-to-end SurgeLens audit pipeline: snapshot, watch, report (Markdown + static HTML)."""

from __future__ import annotations

import signal
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, ExitStack
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import IO, TextIO

from surgelens.cn_detector.domain_utils import extract_root_domain, normalize_host
from surgelens.reporting import (
    MIN_IDLE_RULE_SAMPLE_DAYS,
    AuditReport,
    format_bytes,
    format_ns,
    generate_report,
    render_full_markdown_report,
)
from surgelens.storage import (
    AnomalyRow,
    FinalHitRow,
    SurgeLensDB,
    index_rules,
    today_str,
)
from surgelens.surge_cli import (
    RequestEvent,
    RuleMatchResult,
    SurgeClient,
    SurgeStatus,
    TrafficStatRecord,
    iter_json_stream,
    parse_request_event,
)

# Keep the existing pipeline API while keeping rendering independent of collection.
__all__ = [
    "MIN_IDLE_RULE_SAMPLE_DAYS", "AuditReport", "SnapshotSummary", "WatchSummary",
    "format_bytes", "format_ns", "generate_report", "render_full_markdown_report", "run_snapshot", "run_watch",
]

_NTP_HOSTS = frozenset(
    {
        "time.apple.com",
        "time.asia.apple.com",
        "time.euro.apple.com",
        "time.windows.com",
        "time.google.com",
        "time.android.com",
        "time.cloudflare.com",
        "time.nist.gov",
    }
)


@dataclass(slots=True)
class SnapshotSummary:
    run_id: int
    period: str
    profile_name: str
    device_name: str
    benchmark_ns: int
    total_hosts_seen: int
    hosts_checked: int
    rule_match_errors: int
    final_hosts_matched: int
    final_rows_written: int
    rules_synced: int
    rule_usage_deltas: int
    anomalies_recorded: int


@dataclass(slots=True)
class WatchSummary:
    events_processed: int = 0
    final_events_matched: int = 0
    flushes_completed: int = 0
    usage_samples: int = 0
    reconnects: int = 0
    rules_resolved: int = 0
    lookup_errors: int = 0

    @property
    def unresolved_events(self) -> int:
        return self.events_processed - self.rules_resolved


def _pretty_process(raw_proc: str) -> str:
    cleaned = raw_proc.strip().rstrip("/\\")
    if not cleaned:
        return "UNKNOWN"
    if cleaned.upper() == "SYSTEM":
        return "SYSTEM"
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", 1)[-1]
    if cleaned.lower().endswith(".app"):
        cleaned = cleaned[:-4]
    return cleaned or "UNKNOWN"


def _simulated_port(host: str) -> int:
    """Traffic stats carry no port: test time servers on 123 so DEST-PORT,123 rules are honoured."""
    is_ntp = host in _NTP_HOSTS or host.startswith("ntp.") or host.endswith(".ntp.org")
    return 123 if is_ntp else 443


def _snapshot_source_tag(period: str, day: str) -> tuple[str, bool]:
    """Return `(source_tag, replace_across_source)` for a snapshot period."""
    if period == "this-month":
        return f"snapshot:this-month:{day[:7]}", True
    if period == "last-month":
        try:
            prev_last = date.fromisoformat(day).replace(day=1) - timedelta(days=1)
            return f"snapshot:last-month:{prev_last.strftime('%Y-%m')}", True
        except ValueError:
            return "snapshot:last-month", True
    return f"snapshot:{period}", False


# ---------------------------------------------------------------------------
# Snapshot Pipeline
# ---------------------------------------------------------------------------
def _group_and_rank_traffic_hosts(
    traffic_records: list[TrafficStatRecord], *, top: int
) -> tuple[dict[str, list[TrafficStatRecord]], list[str]]:
    """Filter non-routable hosts, group records by normalized host, and pick top-N by impact."""
    grouped: dict[str, list[TrafficStatRecord]] = {}
    totals: dict[str, tuple[int, int]] = {}
    for rec in traffic_records:
        norm = normalize_host(rec.host)
        if not norm.is_valid or norm.is_local_domain or norm.is_fake_ip or norm.is_private_or_special_ip:
            continue
        key = norm.normalized
        grouped.setdefault(key, []).append(rec)
        prev_req, prev_bytes = totals.get(key, (0, 0))
        totals[key] = (prev_req + rec.request_count, prev_bytes + rec.up_bytes + rec.down_bytes)

    ranked = sorted(grouped.keys(), key=lambda h: totals[h], reverse=True)
    if traffic_records and not grouped and not any(normalize_host(r.host).is_valid for r in traffic_records):
        raise ValueError("No parseable traffic hosts, refusing to replace snapshot")
    return grouped, ranked[: max(1, top)]


def _match_hosts_against_rules(
    client: SurgeClient,
    hosts: list[str],
    *,
    max_workers: int,
) -> tuple[dict[str, str], set[str]]:
    """Run offline `rule match` with gentle concurrency & retry; return `(final_hosts, failed_hosts)`."""
    if not hosts:
        return {}, set()

    def match_one(host: str) -> RuleMatchResult | None:
        for delay in (0.0, 0.15, 0.30):
            if delay:
                time.sleep(delay)
            try:
                result = client.rule_match(host, _simulated_port(host))
                if result.rule.strip():
                    return result
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                continue
        return None

    final_hosts: dict[str, str] = {}
    failed_hosts: set[str] = set()
    workers = max(1, min(max_workers, len(hosts)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for host, result in zip(hosts, pool.map(match_one, hosts), strict=True):
            if result is None:
                failed_hosts.add(host)
            elif result.is_final:
                final_hosts[host] = result.rule
    return final_hosts, failed_hosts


def _apportion(total: int, weights: list[int]) -> list[int]:
    """Largest-remainder method using integers, preserving each policy total exactly."""
    denominator = sum(weights)
    shares, remainders = zip(*(divmod(total * w, denominator) for w in weights))
    result = list(shares)
    order = sorted(range(len(weights)), key=remainders.__getitem__, reverse=True)
    for i in order[:total - sum(shares)]:
        result[i] += 1
    return result


def _build_snapshot_final_rows(
    final_hosts: dict[str, str],
    grouped_by_host: dict[str, list[TrafficStatRecord]],
    host_proc_breakdown: dict[str, dict[str, int]],
    *,
    day: str,
    source_tag: str,
    device_key: str,
) -> list[FinalHitRow]:
    """Expand matched FINAL hosts into policy x top-process `FinalHitRow` records."""
    now_iso = datetime.now().isoformat(timespec="seconds")
    rows: list[FinalHitRow] = []

    for host, rule_text in final_hosts.items():
        by_policy: dict[str, list[int]] = {}
        for rec in grouped_by_host[host]:
            pol = rec.policy or "UNKNOWN"
            agg = by_policy.setdefault(pol, [0, 0, 0])
            agg[0] += rec.request_count
            agg[1] += rec.up_bytes
            agg[2] += rec.down_bytes

        cleaned_procs: dict[str, int] = {}
        for raw_p, weight in (host_proc_breakdown.get(host) or {}).items():
            pretty = _pretty_process(raw_p)
            cleaned_procs[pretty] = cleaned_procs.get(pretty, 0) + max(1, weight)

        root = extract_root_domain(host) if "." in host else ""
        top_procs = sorted(cleaned_procs.items(), key=lambda kv: kv[1], reverse=True)[:5]
        weights = [w for _, w in top_procs]

        for pol, (reqs, up, down) in by_policy.items():
            if not top_procs:
                rows.append(
                    FinalHitRow(
                        date=day, hostname=host, policy=pol, process="UNKNOWN",
                        source=source_tag, root_domain=root, rule_text=rule_text,
                        request_count=reqs, up_bytes=up, down_bytes=down,
                        first_seen=now_iso, last_seen=now_iso, device_key=device_key,
                    )
                )
                continue

            for (proc_name, _), p_reqs, p_up, p_down in zip(
                top_procs, _apportion(reqs, weights), _apportion(up, weights), _apportion(down, weights),
                strict=True,
            ):
                if p_reqs <= 0 and p_up <= 0 and p_down <= 0:
                    continue
                rows.append(
                    FinalHitRow(
                        date=day, hostname=host, policy=pol, process=proc_name,
                        source=source_tag, root_domain=root, rule_text=rule_text,
                        request_count=p_reqs, up_bytes=p_up, down_bytes=p_down,
                        first_seen=now_iso, last_seen=now_iso, device_key=device_key,
                    )
                )
    return rows


def _sample_rules(
    client: SurgeClient, db: SurgeLensDB, status: SurgeStatus, day: str | None = None,
) -> tuple[int, int]:
    """Collect one consistent inventory and counter sample for either collector."""
    sampled_ns = time.time_ns()
    rules = index_rules(client.dump_rules())
    deltas = db.record_rule_usage_sample(
        client.dump_rule_usage(),
        sampled_ns=sampled_ns,
        profile_name=status.profile or "default",
        device_key=status.device_key,
        engine_start_time=status.start_time,
        engine_uptime=status.uptime,
        profile_rules=rules,
        sync_inventory=True,
        source_file=status.profile_path or status.profile,
        sample_date=day,
    )
    return len(rules), sum(deltas.values())


def run_snapshot(
    client: SurgeClient,
    db: SurgeLensDB,
    *,
    period: str = "today",
    top: int = 300,
    max_workers: int = 2,
    include_benchmark: bool = True,
    include_recent: bool = True,
    snapshot_date: str | None = None,
) -> SnapshotSummary:
    """Zero-daemon snapshot audit (100% offline, zero DNS queries, atomic & idempotent)."""
    started_at = datetime.now().isoformat(timespec="seconds")
    day = snapshot_date or today_str()
    source_tag, replace_across_source = _snapshot_source_tag(period, day)

    status = client.get_status()
    device_key = status.device_key
    traffic_ns = time.time_ns()
    traffic_records = client.dump_traffic_stat_records(period)
    grouped_by_host, selected_hosts = _group_and_rank_traffic_hosts(traffic_records, top=top)
    rules_synced, new_hits = _sample_rules(client, db, status, day)
    benchmark_ns = client.benchmark_rule_matching() if include_benchmark else 0

    try:
        host_proc_breakdown = client.dump_host_process_breakdown(period)
    except Exception:  # noqa: BLE001
        host_proc_breakdown = {}

    final_hosts, failed_hosts = _match_hosts_against_rules(client, selected_hosts, max_workers=max_workers)

    rule_match_errors = len(failed_hosts)
    all_checks_failed = bool(selected_hosts) and rule_match_errors == len(selected_hosts)
    if all_checks_failed:
        rows_written = 0
    else:
        final_rows = _build_snapshot_final_rows(
            final_hosts, grouped_by_host, host_proc_breakdown,
            day=day, source_tag=source_tag, device_key=device_key,
        )
        rows_written = db.replace_snapshot_hits(
            final_rows,
            day=day,
            source=source_tag,
            device_key=device_key,
            preserve_hosts=failed_hosts,
            replace_across_source=replace_across_source,
            sampled_ns=traffic_ns,
        )

    anomalies_recorded = 0
    if include_recent:
        try:
            anomalies_recorded = _ingest_recent_anomalies(
                db, client.dump_recent_requests(), day=day, device_key=device_key, engine_start=status.start_time
            )
        except Exception:  # noqa: BLE001
            anomalies_recorded = 0

    notes = f"checked={len(selected_hosts)},final={len(final_hosts)},errors={rule_match_errors}"
    if all_checks_failed:
        notes += ",preserved_prior_snapshot=1"
    run_id = db.record_run(
        mode="snapshot",
        profile_name=status.profile,
        device_name=status.device_name,
        device_key=device_key,
        engine_start_time=status.start_time,
        engine_uptime=status.uptime,
        benchmark_ns=benchmark_ns,
        period=period,
        notes=notes,
        started_at=started_at,
        finished_at=datetime.now().isoformat(timespec="seconds"),
    )

    return SnapshotSummary(
        run_id=run_id,
        period=period,
        profile_name=status.profile,
        device_name=status.device_name,
        benchmark_ns=benchmark_ns,
        total_hosts_seen=len(grouped_by_host),
        hosts_checked=len(selected_hosts),
        rule_match_errors=rule_match_errors,
        final_hosts_matched=len(final_hosts),
        final_rows_written=rows_written,
        rules_synced=rules_synced,
        rule_usage_deltas=new_hits,
        anomalies_recorded=anomalies_recorded,
    )


def _anomaly(ev: RequestEvent, host: str, day: str, device: str, engine_start: float) -> AnomalyRow:
    timestamp = datetime.fromtimestamp(ev.start_date) if ev.start_date > 0 else datetime.now()
    return AnomalyRow(
        date=timestamp.date().isoformat() if ev.start_date > 0 else day,
        hostname=host, process=_pretty_process(ev.process_name), policy=ev.policy_name or "UNKNOWN",
        rule_text=ev.rule, fail_count=1, request_count=1, last_remark=ev.remark,
        last_seen=timestamp.isoformat(timespec="microseconds"), device_key=device,
        request_id=ev.request_id, engine_start=round(engine_start),
    )


def _ingest_recent_anomalies(
    db: SurgeLensDB,
    events: list[RequestEvent],
    *,
    day: str,
    device_key: str = "local",
    engine_start: float = 0.0,
) -> int:
    identified: list[AnomalyRow] = []
    anonymous: dict[tuple[str, str, str, str], AnomalyRow] = {}
    for ev in events:
        norm = normalize_host(ev.remote_host)
        if (not norm.is_valid or norm.is_local_domain or norm.is_private_or_special_ip
                or not ev.is_unexpected_failure):
            continue
        row = _anomaly(ev, norm.normalized, day, device_key, engine_start)
        if ev.request_id > 0:
            identified.append(row)
            continue
        # Without an ID a rolling buffer supplies only a lower bound for this group.
        key = (row.date, row.hostname, row.process, row.policy)
        if prev := anonymous.get(key):
            row.fail_count += prev.fail_count
            row.request_count += prev.request_count
            if prev.last_seen > row.last_seen:
                row.last_seen, row.last_remark = prev.last_seen, prev.last_remark
        anonymous[key] = row
    return db.upsert_anomalies([*identified, *anonymous.values()], mode="replace")


@dataclass(slots=True)
class _RequestState:
    day: str
    rule_known: bool = False
    misses: int = 0
    failed: bool = False
    counted_final: bool = False
    final_up: int = 0
    final_down: int = 0
    final_failed: bool = False
    completed: bool = False

    def final_delta(self, ev: RequestEvent) -> tuple[int, int, int, int]:
        """Cumulative counters may be repeated or arrive out of order."""
        requests = int(not self.counted_final)
        up = max(0, ev.up_bytes - self.final_up)
        down = max(0, ev.down_bytes - self.final_down)
        failures = int(self.failed and not self.final_failed)
        self.counted_final = True
        self.final_up += up
        self.final_down += down
        self.final_failed = self.failed
        return requests, up, down, failures


_RequestKey = tuple[str, int, float, str]
_MAX_TRACKED_REQUESTS = 20_000
_MAX_MISSING_DUMPS = 6


def _request_key(ev: RequestEvent, host: str) -> _RequestKey:
    return ev.engine_id, ev.request_id, ev.start_date, host


# ---------------------------------------------------------------------------
# Streaming Watch Pipeline
# ---------------------------------------------------------------------------
class _WatchSession:
    """Stateful runner for `surgelens watch` with batch flush rollback & stderr draining."""

    def __init__(
        self,
        client: SurgeClient,
        db: SurgeLensDB,
        *,
        flush_interval: float,
        usage_interval: float,
        max_seconds: float | None,
        log_stream: TextIO | None,
    ) -> None:
        self.client = client
        self.db = db
        self.flush_interval = flush_interval
        self.usage_interval = usage_interval
        self.max_seconds = max_seconds
        self.out = log_stream or sys.stderr

        self.summary = WatchSummary()
        self.stop_event = threading.Event()
        self._proc_lock = threading.RLock()
        self._active_proc: subprocess.Popen[str] | None = None

        self._buf_lock = threading.Lock()
        self._final_buf: dict[tuple[str, str, str, str, str], FinalHitRow] = {}
        self._anomaly_buf: list[AnomalyRow] = []
        self._seen_req_ids: OrderedDict[_RequestKey, _RequestState] = OrderedDict()
        self._pending: dict[_RequestKey, _RequestState] = {}
        self._device_key = "local"
        self._engine_start = 0.0
        self._discarded_lines = 0

    def _log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] [watch] {msg}", file=self.out, flush=True)

    def _requeue_final(self, rows: list[FinalHitRow]) -> None:
        with self._buf_lock:
            for r in rows:
                key = (r.device_key, r.date, r.hostname, r.policy, r.process)
                existing = self._final_buf.get(key)
                if existing is None:
                    self._final_buf[key] = r
                    continue
                existing.request_count += r.request_count
                existing.up_bytes += r.up_bytes
                existing.down_bytes += r.down_bytes
                existing.fail_count += r.fail_count
                if r.first_seen and (not existing.first_seen or r.first_seen < existing.first_seen):
                    existing.first_seen = r.first_seen
                if r.last_seen and r.last_seen > existing.last_seen:
                    existing.last_seen = r.last_seen

    def flush_buffers(self) -> None:
        with self._buf_lock:
            final_rows = list(self._final_buf.values())
            anomaly_rows = list(self._anomaly_buf)
            self._final_buf.clear()
            self._anomaly_buf.clear()

        flushed_final = flushed_anomalies = 0
        if final_rows:
            try:
                self.db.upsert_final_hits(final_rows, mode="increment")
                flushed_final = len(final_rows)
            except Exception as exc:  # noqa: BLE001
                self._requeue_final(final_rows)
                self._log(f"FINAL flush failed (re-queued {len(final_rows)} row(s)): {exc}")
        if anomaly_rows:
            try:
                flushed_anomalies = self.db.upsert_anomalies(anomaly_rows, mode="increment")
            except Exception as exc:  # noqa: BLE001
                with self._buf_lock:
                    self._anomaly_buf[:0] = anomaly_rows
                self._log(f"Anomaly flush failed (re-queued {len(anomaly_rows)} row(s)): {exc}")
        if flushed_final or flushed_anomalies:
            self.summary.flushes_completed += 1
            self._log(f"Flushed {flushed_final} FINAL row(s), {flushed_anomalies} anomaly row(s)")

    def refresh_status(self) -> SurgeStatus:
        """Track the device and forget request ids once a new engine starts numbering again."""
        status = self.client.get_status()
        with self._buf_lock:
            if self._device_key != status.device_key:
                self._seen_req_ids.clear()
                self._pending.clear()
                self._engine_start = 0.0
            self._device_key = status.device_key
            if status.start_time > 0:
                if self._engine_start > 0 and abs(status.start_time - self._engine_start) > 2.0:
                    self._seen_req_ids.clear()
                    self._pending.clear()
                self._engine_start = status.start_time
        return status

    def sample_rule_usage(self) -> SurgeStatus | None:
        status = None
        try:
            status = self.refresh_status()
            _, new_hits = _sample_rules(self.client, self.db, status)
            self.summary.usage_samples += 1
            self._log(f"Sampled rule-usage (profile={status.profile}, +{new_hits} hits)")
        except Exception as exc:  # noqa: BLE001
            self._log(f"Rule-usage sample warning: {exc}")
        return status

    def _log_discarded(self, text: str) -> None:
        self._discarded_lines += 1
        if self._discarded_lines <= 20:
            self._log(f"Discarded unparseable stream text: {text[:120]!r}")

    def reconcile_requests(self) -> None:
        """Resolve only requests observed on this stream, never import unrelated history."""
        with self._buf_lock:
            pending = self._pending.copy()
        if not pending:
            return
        try:
            # Surge 6.13.1 emits creation events only. Its combined dump also covers
            # long-lived connections that have rolled out of the recent buffer.
            lookup = getattr(self.client, "dump_request_updates", None)
            updates = lookup() if lookup else self.client.dump_recent_requests()
        except Exception as exc:  # noqa: BLE001
            self.summary.lookup_errors += 1
            self._log(f"Request lookup failed, will retry: {exc}")
            return

        ids = {key[1] for key in pending}
        present = set()
        for ev in updates:
            if ev.request_id not in ids:
                continue
            host = normalize_host(ev.remote_host).normalized
            key = _request_key(ev, host)
            state = pending.get(key)
            if state is None:
                continue
            # Seeing an active request without a rule is not a missed lookup.
            # A later dump can still supply both its rule and its final byte counts.
            if ev.completed is False or ev.rule:
                present.add(key)
            with self._buf_lock:
                if self._pending.get(key) is state:
                    self._apply_event(ev, key, state)

        self._expire_missing(pending, present)

    def _expire_missing(self, pending: dict[_RequestKey, _RequestState], present: set[_RequestKey]) -> None:
        with self._buf_lock:
            for key, state in pending.items():
                if self._pending.get(key) is not state:
                    continue
                state.misses = 0 if key in present else state.misses + 1
                if state.misses >= _MAX_MISSING_DUMPS:
                    del self._pending[key]

    def handle_event(self, ev: RequestEvent) -> None:
        norm = normalize_host(ev.remote_host)
        if not norm.is_valid or norm.is_local_domain or norm.is_private_or_special_ip:
            return
        key = _request_key(ev, norm.normalized)
        with self._buf_lock:
            state = self._seen_req_ids.get(key)
            if state is None:
                day = date.fromtimestamp(ev.start_date).isoformat() if ev.start_date > 0 else today_str()
                state = _RequestState(day)
                self.summary.events_processed += 1
                if ev.request_id > 0:
                    self._seen_req_ids[key] = state
                    if len(self._seen_req_ids) > _MAX_TRACKED_REQUESTS:
                        oldest, _ = self._seen_req_ids.popitem(last=False)
                        self._pending.pop(oldest, None)
            self._apply_event(ev, key, state)

    def _apply_event(self, ev: RequestEvent, key: _RequestKey, state: _RequestState) -> None:
        """Apply a stream event or a verified dump update while holding the buffer lock."""
        if ev.rule and not state.rule_known:
            state.rule_known = True
            self.summary.rules_resolved += 1
        if ev.request_id > 0:
            self._seen_req_ids.move_to_end(key)
            state.completed |= ev.completed is True
            if not state.rule_known or (not state.completed and ev.completed is False):
                self._pending[key] = state
            else:
                self._pending.pop(key, None)

        host = key[3]
        if ev.is_unexpected_failure and not state.failed:
            self._anomaly_buf.append(_anomaly(ev, host, state.day, self._device_key, self._engine_start))
            state.failed = True
        if ev.is_final:
            self._record_final(ev, host, state)

    def _record_final(self, ev: RequestEvent, host: str, state: _RequestState) -> None:
        requests, up, down, failures = state.final_delta(ev)
        if not (requests or up or down or failures):
            return
        self.summary.final_events_matched += requests
        proc = _pretty_process(ev.process_name)
        pol = ev.policy_name or "UNKNOWN"
        key = (self._device_key, state.day, host, pol, proc)
        now = datetime.now().isoformat(timespec="seconds")
        row = self._final_buf.get(key)
        if row is None:
            row = self._final_buf[key] = FinalHitRow(
                date=state.day, hostname=host, policy=pol, process=proc, source="watch",
                root_domain=extract_root_domain(host), rule_text=ev.rule, request_count=0,
                first_seen=now, device_key=self._device_key,
            )
        row.request_count += requests
        row.up_bytes += up
        row.down_bytes += down
        row.fail_count += failures
        row.last_seen = now

    def _terminate_active_proc(self) -> None:
        with self._proc_lock:
            if self._active_proc is not None:
                try:
                    self._active_proc.terminate()
                except OSError as exc:
                    self._log(f"Could not terminate watch process: {exc}")

    def _drain_stderr(self, stream: TextIO) -> None:
        """Continuously drain watch subprocess stderr so the OS pipe buffer never deadlocks."""
        logged = 0
        try:
            for raw_line in stream:
                line = raw_line.strip()
                if line and logged < 50:
                    self._log(f"surge-cli stderr: {line}")
                    logged += 1
        except (OSError, ValueError) as exc:
            self._log(f"Watch stderr closed: {exc}")

    def _scheduler_loop(self) -> None:
        last_lookup = last_flush = last_usage = start_ts = time.monotonic()
        last_count = 0
        while not self.stop_event.wait(timeout=0.5):
            try:
                now = time.monotonic()
                if self.max_seconds is not None and (now - start_ts) >= self.max_seconds:
                    self.stop_event.set()
                    self._terminate_active_proc()
                    break
                if now - last_lookup >= 2.0 or self.summary.events_processed - last_count >= 64:
                    last_count = self.summary.events_processed
                    self.reconcile_requests()
                    last_lookup = now
                if now - last_flush >= max(1.0, self.flush_interval):
                    self.flush_buffers()
                    last_flush = now
                if now - last_usage >= max(10.0, self.usage_interval):
                    self.sample_rule_usage()
                    last_usage = now
            except Exception as exc:  # noqa: BLE001
                self._log(f"Scheduler warning (continuing): {exc}")

    def _read_stream(self, stream: IO[str]) -> None:
        for obj in iter_json_stream(iter(stream), on_discard=self._log_discarded):
            if self.stop_event.is_set():
                break
            try:
                event = parse_request_event(obj)
            except (TypeError, ValueError, OverflowError) as exc:
                self._log_discarded(str(exc))
                continue
            if event is not None:
                self.handle_event(event)

    def _consume_stream_once(self) -> float:
        with ExitStack() as resources:
            proc = self.client.open_watch_request_process()
            if isinstance(proc, AbstractContextManager):
                resources.enter_context(proc)  # Popen closes its pipes after the reader has stopped.
            return self._consume_process(proc)

    def _consume_process(self, proc: subprocess.Popen[str]) -> float:
        with self._proc_lock:
            self._active_proc = proc
        stderr_thread = None
        started = time.monotonic()
        try:
            if self.stop_event.is_set():
                return 0.0
            if proc.stderr is not None:
                stderr_thread = threading.Thread(target=self._drain_stderr, args=(proc.stderr,), daemon=True)
                stderr_thread.start()
            self._log("Connected to `surge-cli --raw watch request`")
            try:
                self.refresh_status()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                self._log(f"Status check after connect failed: {exc}")
            if proc.stdout is not None and not self.stop_event.is_set():
                self._read_stream(proc.stdout)
        finally:
            self._terminate_active_proc()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if stderr_thread is not None:
                stderr_thread.join(timeout=1.0)
            with self._proc_lock:
                self._active_proc = None
        return time.monotonic() - started

    def _listen(self) -> None:
        backoff = 1.0
        while not self.stop_event.is_set():
            duration = self._consume_stream_once()
            if self.stop_event.is_set():
                return
            if duration > 30.0:
                backoff = 1.0
            self.summary.reconnects += 1
            self._log(f"Watch stream disconnected; reconnecting in {backoff:.0f}s...")
            self.stop_event.wait(timeout=backoff)
            backoff = min(30.0, backoff * 2.0)

    def _drain_pending(self) -> None:
        self.reconcile_requests()
        if any(not state.rule_known for state in self._pending.values()):
            time.sleep(0.25)
            self.reconcile_requests()
        if self.summary.unresolved_events:
            self._log(f"No resolved rule for {self.summary.unresolved_events} request(s)")
        for delay in (0, 0.1, 0.3):
            if delay:
                time.sleep(delay)
            self.flush_buffers()
            if not self._final_buf and not self._anomaly_buf:
                return
        raise RuntimeError(
            f"watch stopped with unsaved data: {len(self._final_buf)} FINAL rows, "
            f"{len(self._anomaly_buf)} anomalies"
        )

    def _record_session(self, started_at: str) -> None:
        status = self.sample_rule_usage()
        self.db.record_run(
            mode="watch",
            profile_name=status.profile if status else "",
            device_name=status.device_name if status else "",
            device_key=status.device_key if status else self._device_key,
            engine_start_time=status.start_time if status else 0.0,
            engine_uptime=status.uptime if status else 0.0,
            notes=(
                f"events={self.summary.events_processed},"
                f"final={self.summary.final_events_matched},"
                f"unresolved={self.summary.unresolved_events},"
                f"lookup_errors={self.summary.lookup_errors},"
                f"flushes={self.summary.flushes_completed}"
            ),
            started_at=started_at,
            finished_at=datetime.now().isoformat(timespec="seconds"),
        )

    def _stop(self, _signum: int, _frame: object) -> None:
        self.stop_event.set()
        self._terminate_active_proc()

    def run(self) -> WatchSummary:
        with ExitStack() as cleanup:
            if threading.current_thread() is threading.main_thread():
                for sig in (signal.SIGINT, signal.SIGTERM):
                    previous = signal.signal(sig, self._stop)
                    cleanup.callback(signal.signal, sig, previous)

            started_at = datetime.now().isoformat(timespec="seconds")
            self.sample_rule_usage()
            scheduler = threading.Thread(target=self._scheduler_loop, daemon=True)
            scheduler.start()
            try:
                self._listen()
            finally:
                self.stop_event.set()
                scheduler.join()  # Wait for any in-flight flush to finish requeueing.
                self._drain_pending()
                self._record_session(started_at)
        return self.summary


def run_watch(
    client: SurgeClient,
    db: SurgeLensDB,
    *,
    flush_interval: float = 30.0,
    usage_interval: float = 1800.0,
    max_seconds: float | None = None,
    log_stream: TextIO | None = None,
) -> WatchSummary:
    """Lightweight real-time request listener with backoff reconnect, batch flush, and graceful exit."""
    return _WatchSession(
        client, db,
        flush_interval=flush_interval,
        usage_interval=usage_interval,
        max_seconds=max_seconds,
        log_stream=log_stream,
    ).run()
