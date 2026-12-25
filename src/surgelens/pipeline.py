"""End-to-end SurgeLens audit pipeline: snapshot, watch, report (Markdown + static HTML)."""

from __future__ import annotations

import signal
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import TextIO

from surgelens.cn_detector.aggregator import CN_CLASSES, aggregate_recommendations, render_surge_rules
from surgelens.cn_detector.classifier import CNClassifier, ClassifierConfig
from surgelens.cn_detector.domain_db import DomainDatabase
from surgelens.cn_detector.domain_utils import extract_root_domain, normalize_host
from surgelens.cn_detector.models import (
    AggregatedRecommendation,
    Classification,
    UserDecision,
    UserDecisionAction,
)
from surgelens.cn_detector.prober import ProbeCache, Prober
from surgelens.html_report import render_static_html_report
from surgelens.storage import (
    AnomalyRow,
    BenchmarkPoint,
    FinalHitRow,
    RuleUsageSummary,
    SurgeLensDB,
    today_str,
)
from surgelens.surge_cli import (
    RequestEvent,
    SurgeClient,
    SurgeStatus,
    TrafficStatRecord,
    canonical_rule_key,
    iter_json_stream,
    parse_request_event,
)

# Surge clears rule counters whenever the app collects them, so a few samples miss most hits.
# Calling a rule idle on less evidence than this would invite deleting rules that are in use.
MIN_IDLE_RULE_SAMPLE_DAYS = 7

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


@dataclass(slots=True)
class AuditReport:
    generated_at: str
    days: int
    min_hits: int
    probe_enabled: bool
    cn_db_entries: int
    recommendations: list[AggregatedRecommendation]
    top_rules: list[RuleUsageSummary]
    zombie_rules: list[RuleUsageSummary]
    benchmarks: list[BenchmarkPoint]
    anomalies: list[AnomalyRow]
    decisions: dict[str, UserDecision]
    markdown: str
    html_content: str = ""
    rule_sample_days: int = 0
    cached_probe_hits: int = 0

    @property
    def idle_rules_reliable(self) -> bool:
        return self.rule_sample_days >= MIN_IDLE_RULE_SAMPLE_DAYS


def format_bytes(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def format_ns(ns: int) -> str:
    if ns <= 0:
        return "-"
    if ns >= 1_000_000:
        return f"{ns / 1_000_000:.2f} ms ({ns:,} ns)"
    if ns >= 1_000:
        return f"{ns / 1_000:.1f} µs ({ns:,} ns)"
    return f"{ns:,} ns"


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

    def _match_one(host: str) -> tuple[str, bool, str]:
        last_err: Exception | None = None
        for attempt in range(3):
            try:
                res = client.rule_match(host, _simulated_port(host))
                if not res.rule:
                    # An empty reply is not "matched another rule"; treating it so would delete stored rows.
                    raise RuntimeError(f"surge-cli returned no rule for {host}")
                return host, res.is_final, res.rule
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                if attempt < 2:
                    time.sleep(0.15 * (attempt + 1))
        raise last_err if last_err is not None else RuntimeError("rule_match failed")

    final_hosts: dict[str, str] = {}
    failed_hosts: set[str] = set()
    workers = max(1, min(max_workers, len(hosts)))

    if workers == 1:
        for host in hosts:
            try:
                _h, is_final, rule_text = _match_one(host)
                if is_final:
                    final_hosts[host] = rule_text
            except Exception:  # noqa: BLE001
                failed_hosts.add(host)
        return final_hosts, failed_hosts

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(_match_one, host): host for host in hosts}
        for fut in as_completed(future_map):
            host = future_map[fut]
            try:
                _h, is_final, rule_text = fut.result()
                if is_final:
                    final_hosts[host] = rule_text
            except Exception:  # noqa: BLE001
                failed_hosts.add(host)
    return final_hosts, failed_hosts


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
        top_sum = sum(w for _, w in top_procs)

        for pol, (reqs, up, down) in by_policy.items():
            if not top_procs or top_sum <= 0:
                rows.append(
                    FinalHitRow(
                        date=day, hostname=host, policy=pol, process="UNKNOWN",
                        source=source_tag, root_domain=root, rule_text=rule_text,
                        request_count=reqs, up_bytes=up, down_bytes=down,
                        first_seen=now_iso, last_seen=now_iso, device_key=device_key,
                    )
                )
                continue

            rem_reqs, rem_up, rem_down = reqs, up, down
            for idx, (proc_name, weight) in enumerate(top_procs):
                if idx == len(top_procs) - 1:
                    p_reqs, p_up, p_down = max(0, rem_reqs), max(0, rem_up), max(0, rem_down)
                else:
                    ratio = weight / top_sum
                    p_reqs = int(round(reqs * ratio))
                    p_up = int(round(up * ratio))
                    p_down = int(round(down * ratio))
                    rem_reqs -= p_reqs
                    rem_up -= p_up
                    rem_down -= p_down
                if p_reqs == 0 and reqs > 0 and idx == 0:
                    p_reqs = 1
                    rem_reqs = max(0, rem_reqs - 1)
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
    rules = client.dump_rules()
    rules_synced = db.sync_profile_rules(status.profile or "default", rules, device_key=device_key)
    rule_map = {canonical_rule_key(r): r for r in rules if canonical_rule_key(r)}

    deltas = db.record_rule_usage_sample(
        client.dump_rule_usage(),
        device_key=device_key,
        engine_start_time=status.start_time,
        engine_uptime=status.uptime,
        profile_rules=rule_map,
        source_file=status.profile_path or status.profile,
        sample_date=day,
    )
    benchmark_ns = client.benchmark_rule_matching() if include_benchmark else 0

    traffic_records = client.dump_traffic_stat_records(period)
    try:
        host_proc_breakdown = client.dump_host_process_breakdown(period)
    except Exception:  # noqa: BLE001
        host_proc_breakdown = {}

    grouped_by_host, selected_hosts = _group_and_rank_traffic_hosts(traffic_records, top=top)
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
        )

    anomalies_recorded = 0
    if include_recent:
        try:
            anomalies_recorded = _ingest_recent_anomalies(
                db, client.dump_recent_requests(), day=day, device_key=device_key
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
        rule_usage_deltas=sum(deltas.values()),
        anomalies_recorded=anomalies_recorded,
    )


def _ingest_recent_anomalies(
    db: SurgeLensDB,
    events: list[RequestEvent],
    *,
    day: str,
    device_key: str = "local",
) -> int:
    agg: dict[tuple[str, str, str, str], AnomalyRow] = {}
    now_iso = datetime.now().isoformat(timespec="seconds")
    for ev in events:
        norm = normalize_host(ev.remote_host)
        if not norm.is_valid or norm.is_local_domain or norm.is_fake_ip or not ev.is_unexpected_failure:
            continue
        host = norm.normalized
        proc = _pretty_process(ev.process_name)
        pol = ev.policy_name or "UNKNOWN"
        # Surge's recent buffer can span midnight; filing by request date keeps repeated
        # snapshots from counting one failure on two days.
        ev_day = date.fromtimestamp(ev.start_date).isoformat() if ev.start_date > 0 else day
        key = (ev_day, host, proc, pol)
        row = agg.get(key)
        if row is None:
            agg[key] = AnomalyRow(
                date=ev_day, hostname=host, process=proc, policy=pol,
                rule_text=ev.rule, fail_count=1, request_count=1,
                last_remark=ev.remark, last_seen=now_iso, device_key=device_key,
            )
        else:
            row.fail_count += 1
            row.request_count += 1
            if ev.remark:
                row.last_remark = ev.remark
    return db.upsert_anomalies(agg.values(), mode="replace")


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
        self._proc_lock = threading.Lock()
        self._active_proc: object | None = None

        self._buf_lock = threading.Lock()
        self._final_buf: dict[tuple[str, str, str, str], FinalHitRow] = {}
        self._anomaly_buf: dict[tuple[str, str, str, str], AnomalyRow] = {}
        self._seen_req_ids: OrderedDict[int, tuple[int, int, bool]] = OrderedDict()
        self._device_key = "local"
        self._engine_start = 0.0
        self._discarded_lines = 0

    def _log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] [watch] {msg}", file=self.out, flush=True)

    def _requeue_final(self, rows: list[FinalHitRow]) -> None:
        with self._buf_lock:
            for r in rows:
                key = (r.date, r.hostname, r.policy, r.process)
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

    def _requeue_anomalies(self, rows: list[AnomalyRow]) -> None:
        with self._buf_lock:
            for r in rows:
                key = (r.date, r.hostname, r.process, r.policy)
                existing = self._anomaly_buf.get(key)
                if existing is None:
                    self._anomaly_buf[key] = r
                    continue
                existing.fail_count += r.fail_count
                existing.request_count += r.request_count
                if r.last_remark and not existing.last_remark:
                    existing.last_remark = r.last_remark
                if r.last_seen and r.last_seen > existing.last_seen:
                    existing.last_seen = r.last_seen

    def flush_buffers(self) -> None:
        with self._buf_lock:
            final_rows = list(self._final_buf.values())
            anomaly_rows = list(self._anomaly_buf.values())
            self._final_buf.clear()
            self._anomaly_buf.clear()

        flushed_any = False
        if final_rows:
            try:
                self.db.upsert_final_hits(final_rows, mode="increment")
                flushed_any = True
            except Exception as exc:  # noqa: BLE001
                self._requeue_final(final_rows)
                self._log(f"FINAL flush failed (re-queued {len(final_rows)} row(s)): {exc}")
        if anomaly_rows:
            try:
                self.db.upsert_anomalies(anomaly_rows, mode="increment")
                flushed_any = True
            except Exception as exc:  # noqa: BLE001
                self._requeue_anomalies(anomaly_rows)
                self._log(f"Anomaly flush failed (re-queued {len(anomaly_rows)} row(s)): {exc}")
        if flushed_any:
            self.summary.flushes_completed += 1
            self._log(f"Flushed {len(final_rows)} FINAL row(s), {len(anomaly_rows)} anomaly row(s)")

    def refresh_status(self) -> SurgeStatus:
        """Track the device and forget request ids once a new engine starts numbering again."""
        status = self.client.get_status()
        with self._buf_lock:
            self._device_key = status.device_key
            if status.start_time > 0:
                if self._engine_start > 0 and abs(status.start_time - self._engine_start) > 2.0:
                    self._seen_req_ids.clear()
                self._engine_start = status.start_time
        return status

    def sample_rule_usage(self) -> None:
        try:
            status = self.refresh_status()
            rules = self.client.dump_rules()
            self.db.sync_profile_rules(status.profile or "default", rules, device_key=status.device_key)
            rule_map = {canonical_rule_key(r): r for r in rules if canonical_rule_key(r)}
            deltas = self.db.record_rule_usage_sample(
                self.client.dump_rule_usage(),
                device_key=status.device_key,
                engine_start_time=status.start_time,
                engine_uptime=status.uptime,
                profile_rules=rule_map,
                source_file=status.profile_path or status.profile,
            )
            self.summary.usage_samples += 1
            self._log(f"Sampled rule-usage (profile={status.profile}, +{sum(deltas.values())} hits)")
        except Exception as exc:  # noqa: BLE001
            self._log(f"Rule-usage sample warning: {exc}")

    def _log_discarded(self, text: str) -> None:
        self._discarded_lines += 1
        if self._discarded_lines <= 20:
            self._log(f"Discarded unparseable stream text: {text[:120]!r}")

    def _compute_request_deltas(self, ev: RequestEvent) -> tuple[bool, int, int, bool]:
        if ev.request_id <= 0:
            return True, ev.up_bytes, ev.down_bytes, ev.is_unexpected_failure

        prev = self._seen_req_ids.get(ev.request_id)
        if prev is not None:
            prev_up, prev_down, prev_failed = prev
            self._seen_req_ids[ev.request_id] = (
                max(prev_up, ev.up_bytes),
                max(prev_down, ev.down_bytes),
                prev_failed or ev.is_unexpected_failure,
            )
            self._seen_req_ids.move_to_end(ev.request_id)
            return (
                False,
                max(0, ev.up_bytes - prev_up),
                max(0, ev.down_bytes - prev_down),
                ev.is_unexpected_failure and not prev_failed,
            )

        self._seen_req_ids[ev.request_id] = (ev.up_bytes, ev.down_bytes, ev.is_unexpected_failure)
        if len(self._seen_req_ids) > 20_000:
            self._seen_req_ids.popitem(last=False)
        return True, ev.up_bytes, ev.down_bytes, ev.is_unexpected_failure

    def handle_event(self, ev: RequestEvent) -> None:
        norm = normalize_host(ev.remote_host)
        if not norm.is_valid or norm.is_local_domain or norm.is_fake_ip or norm.is_private_or_special_ip:
            return
        host = norm.normalized
        proc = _pretty_process(ev.process_name)
        pol = ev.policy_name or "UNKNOWN"
        day = today_str()
        now_iso = datetime.now().isoformat(timespec="seconds")

        with self._buf_lock:
            is_new, d_up, d_down, new_fail = self._compute_request_deltas(ev)
            if is_new:
                self.summary.events_processed += 1

            if ev.is_final:
                if is_new:
                    self.summary.final_events_matched += 1
                key = (day, host, pol, proc)
                row = self._final_buf.get(key)
                if row is None:
                    self._final_buf[key] = FinalHitRow(
                        date=day, hostname=host, policy=pol, process=proc, source="watch",
                        root_domain=extract_root_domain(host) if "." in host else "",
                        rule_text=ev.rule or "FINAL", request_count=1 if is_new else 0,
                        up_bytes=d_up, down_bytes=d_down, fail_count=1 if new_fail else 0,
                        first_seen=now_iso, last_seen=now_iso, device_key=self._device_key,
                    )
                else:
                    row.request_count += 1 if is_new else 0
                    row.up_bytes += d_up
                    row.down_bytes += d_down
                    row.fail_count += 1 if new_fail else 0
                    row.last_seen = now_iso

            if new_fail:
                akey = (day, host, proc, pol)
                arow = self._anomaly_buf.get(akey)
                if arow is None:
                    self._anomaly_buf[akey] = AnomalyRow(
                        date=day, hostname=host, process=proc, policy=pol,
                        rule_text=ev.rule, fail_count=1, request_count=1,
                        last_remark=ev.remark, last_seen=now_iso, device_key=self._device_key,
                    )
                else:
                    arow.fail_count += 1
                    arow.request_count += 1
                    if ev.remark:
                        arow.last_remark = ev.remark
                    arow.last_seen = now_iso

    def _terminate_active_proc(self) -> None:
        with self._proc_lock:
            if self._active_proc is not None:
                try:
                    self._active_proc.terminate()  # type: ignore[attr-defined]
                except Exception:  # noqa: BLE001
                    pass

    def _drain_stderr(self, stream: TextIO) -> None:
        """Continuously drain watch subprocess stderr so the OS pipe buffer never deadlocks."""
        logged = 0
        try:
            for raw_line in stream:
                line = raw_line.strip()
                if line and logged < 50:
                    self._log(f"surge-cli stderr: {line}")
                    logged += 1
        except Exception:  # noqa: BLE001
            pass

    def _scheduler_loop(self) -> None:
        last_flush = last_usage = start_ts = time.monotonic()
        while not self.stop_event.wait(timeout=0.5):
            try:
                now = time.monotonic()
                if self.max_seconds is not None and (now - start_ts) >= self.max_seconds:
                    self.stop_event.set()
                    self._terminate_active_proc()
                    break
                if now - last_flush >= max(1.0, self.flush_interval):
                    self.flush_buffers()
                    last_flush = now
                if now - last_usage >= max(10.0, self.usage_interval):
                    self.sample_rule_usage()
                    last_usage = now
            except Exception as exc:  # noqa: BLE001
                self._log(f"Scheduler warning (continuing): {exc}")

    def _consume_stream_once(self) -> float:
        proc = self.client.open_watch_request_process()
        with self._proc_lock:
            self._active_proc = proc
        stderr_thread: threading.Thread | None = None
        if getattr(proc, "stderr", None) is not None:
            stderr_thread = threading.Thread(target=self._drain_stderr, args=(proc.stderr,), daemon=True)
            stderr_thread.start()

        self._log("Connected to `surge-cli --raw watch request`")
        stream_start = time.monotonic()
        try:
            # Must run before any event is read: a plain disconnect keeps request IDs, whereas an
            # engine restart resets Surge's numbering and clears seen IDs.
            try:
                self.refresh_status()
            except Exception as exc:  # noqa: BLE001
                self._log(f"Status check after connect failed: {exc}")
            if proc.stdout is not None:
                for obj in iter_json_stream(iter(proc.stdout), on_discard=self._log_discarded):
                    if self.stop_event.is_set():
                        break
                    ev = parse_request_event(obj)
                    if ev is not None:
                        self.handle_event(ev)
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=3.0)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            if stderr_thread is not None:
                stderr_thread.join(timeout=1.0)
            with self._proc_lock:
                self._active_proc = None
        return time.monotonic() - stream_start

    def run(self) -> WatchSummary:
        def _signal_handler(signum: int, _frame: object) -> None:
            self._log(f"Received signal {signum}, flushing and shutting down...")
            self.stop_event.set()
            self._terminate_active_proc()

        prev_sigint = prev_sigterm = None
        if threading.current_thread() is threading.main_thread():
            prev_sigint = signal.signal(signal.SIGINT, _signal_handler)
            prev_sigterm = signal.signal(signal.SIGTERM, _signal_handler)

        started_at = datetime.now().isoformat(timespec="seconds")
        self.sample_rule_usage()
        sched_thread = threading.Thread(target=self._scheduler_loop, daemon=True)
        sched_thread.start()

        backoff = 1.0
        try:
            while not self.stop_event.is_set():
                duration = self._consume_stream_once()
                if self.stop_event.is_set():
                    break
                if duration > 30.0:
                    backoff = 1.0
                self.summary.reconnects += 1
                self._log(f"Watch stream disconnected; reconnecting in {backoff:.0f}s...")
                if self.stop_event.wait(timeout=backoff):
                    break
                backoff = min(30.0, backoff * 2.0)
        finally:
            self.stop_event.set()
            sched_thread.join(timeout=2.0)
            self.flush_buffers()
            self.sample_rule_usage()
            try:
                status = self.client.get_status()
            except Exception:  # noqa: BLE001
                status = None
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
                    f"flushes={self.summary.flushes_completed}"
                ),
                started_at=started_at,
                finished_at=datetime.now().isoformat(timespec="seconds"),
            )
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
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


# ---------------------------------------------------------------------------
# Report Generation & Markdown Rendering
# ---------------------------------------------------------------------------
def generate_report(
    db: SurgeLensDB,
    *,
    days: int = 14,
    min_hits: int = 5,
    cn_db_path: str | Path = "data/cn_domains.txt",
    probe_cn: bool = False,
    probe_likely_cn: bool = False,
    top_probe: int = 30,
    prober: Prober | None = None,
    probe_cache_path: str | Path | None = None,
    use_probe_cache: bool = True,
    include_html: bool = False,
    end_date: str | None = None,
    device_key: str | None = None,
) -> AuditReport:
    """Generate full SurgeLens routing & performance audit report (Markdown + optional HTML).

    When `probe_cn=False` (default 100% offline), read-only reuses unexpired results from
    `probe_cache.db` (zero network, zero DNS) if present, unless `use_probe_cache=False`.
    """
    cn_db = DomainDatabase(source_label="cn_domains")
    if Path(cn_db_path).exists():
        cn_db.load_file(cn_db_path)

    decisions = db.list_decisions()
    observations = db.query_final_observations(days=days, end_date=end_date, device_key=device_key)

    offline_probe_cache: ProbeCache | None = None
    if use_probe_cache:
        cache_file = (
            Path(probe_cache_path)
            if probe_cache_path is not None
            else (db.db_path.parent / "probe_cache.db")
        )
        if cache_file.exists():
            offline_probe_cache = ProbeCache(cache_file, read_only=True)

    classifier = CNClassifier(
        domain_db=cn_db,
        prober=prober if probe_cn else None,
        probe_cache=offline_probe_cache,
        decisions=decisions,
        config=ClassifierConfig(
            enable_probe=probe_cn,
            probe_likely_cn=probe_likely_cn,
            max_probes=top_probe,
        ),
    )
    results = classifier.classify_batch(observations, enable_probe=probe_cn, max_probes=top_probe)
    cached_probe_hits = sum(1 for r in results if r.probe_result is not None and r.probe_result.from_cache)

    recommendations = aggregate_recommendations(
        list(zip(observations, results)),
        include_decided=False,
        include_local=False,
        min_hits=min(1, min_hits),
        keep_proxy_domains=[d for d, dec in decisions.items() if dec.action == UserDecisionAction.KEEP_PROXY],
    )
    # A leaked CN site is worth a rule however rarely it is hit; the threshold only trims the rest.
    recommendations = [
        r for r in recommendations if r.request_count >= min_hits or r.classification in CN_CLASSES
    ]

    top_rules, zombie_rules = db.query_rule_usage(days=days, end_date=end_date, device_key=device_key)
    rule_sample_days = db.count_rule_sample_days(days=days, end_date=end_date, device_key=device_key)
    benchmarks = db.get_benchmark_history(limit=10, device_key=device_key)
    anomalies = db.query_top_anomalies(days=days, limit=10, end_date=end_date, device_key=device_key)

    report = AuditReport(
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        days=days,
        min_hits=min_hits,
        probe_enabled=probe_cn,
        cn_db_entries=cn_db.total_entries,
        recommendations=recommendations,
        top_rules=top_rules,
        zombie_rules=zombie_rules,
        benchmarks=benchmarks,
        anomalies=anomalies,
        decisions=decisions,
        markdown="",
        rule_sample_days=rule_sample_days,
        cached_probe_hits=cached_probe_hits,
    )
    report.markdown = render_full_markdown_report(report)
    if include_html:
        report.html_content = render_static_html_report(report)
    return report


def _candidate_table(recommendations: list[AggregatedRecommendation]) -> list[str]:
    lines = [
        "| 根域 / 分组 | 标签 | 置信度 | 子域数 | 请求数 | 流量 | 常见进程 | 判定依据 |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |",
    ]
    for rec in recommendations:
        procs = ", ".join(f"{p}({c})" for p, c in rec.top_processes[:3]) or "-"
        reason = rec.conflict_note if rec.has_conflict else (rec.reasons[0] if rec.reasons else "-")
        lines.append(
            f"| `{rec.group_key}` | `{rec.classification.value}` | {rec.confidence:.2f} "
            f"| {rec.subdomain_count} | {rec.request_count:,} | {format_bytes(rec.total_bytes)} "
            f"| {procs} | {reason} |"
        )
    return lines


def _render_performance_section(report: AuditReport) -> list[str]:
    lines = ["", "---", "", "## 2. 规则命中率与性能体检", ""]
    if report.benchmarks:
        latest = report.benchmarks[0]
        trend = ""
        if len(report.benchmarks) >= 2:
            prev = report.benchmarks[1]
            diff = latest.benchmark_ns - prev.benchmark_ns
            pct = (diff / prev.benchmark_ns * 100.0) if prev.benchmark_ns > 0 else 0.0
            sign = "+" if diff >= 0 else ""
            trend = f"（较上次 {format_ns(prev.benchmark_ns)}：{sign}{diff:,} ns / {sign}{pct:.1f}%）"
        lines.append(f"- **最新规则匹配耗时 (`average-ns`)**：{format_ns(latest.benchmark_ns)} {trend}")
        lines.append(
            f"- **采样配置**：`{latest.profile_name or '-'}` @ `{latest.device_name or '-'}`（{latest.recorded_at}）"
        )
    else:
        lines.append("- **规则匹配耗时**：暂无采样记录（请先运行 `uv run surgelens snapshot`）。")

    lines.extend(["", "### Top 15 高命中规则", ""])
    if report.top_rules:
        lines.extend(["| 排名 | 累计命中 | 规则 |", "| ---: | ---: | :--- |"])
        for idx, item in enumerate(report.top_rules[:15], start=1):
            lines.append(f"| {idx} | {item.total_hits:,} | `{item.rule_text}` |")
    else:
        lines.append("> 暂无规则命中统计记录。")

    lines.extend(["", "### 窗口内 0 命中的僵尸规则", ""])
    if not report.idle_rules_reliable:
        lines.append(
            f"> 只有 {report.rule_sample_days} 天的命中记录，不足 {MIN_IDLE_RULE_SAMPLE_DAYS} 天，暂不列出。"
            "Surge 会定期清空计数器，可持续运行 `uv run surgelens watch` 积累数据。"
        )
    elif report.zombie_rules:
        lines.extend([f"共 {len(report.zombie_rules)} 条，已排除 `FINAL`；采样间隙的命中可能漏记，删除前请核对。", ""])
        lines.extend(f"- `{z.rule_text}`" for z in report.zombie_rules[:30])
        if len(report.zombie_rules) > 30:
            lines.append(f"- *...其余 {len(report.zombie_rules) - 30} 条已省略*")
    else:
        lines.append("> 未发现 0 命中规则（或尚未同步规则清单）。")
    return lines


def _render_anomalies_section(report: AuditReport) -> list[str]:
    lines = ["", "---", "", "## 3. 异常请求观察（高频失败 / 超时 Top 10）", ""]
    if not report.anomalies:
        lines.append("> 统计窗口内无明显异常失败请求（已自动排除 `REJECT` 广告拦截规则）。")
        return lines
    lines.extend(["| 域名 | 进程 | 策略 | 失败次数 | 备注 |", "| :--- | :--- | :--- | ---: | :--- |"])
    for a in report.anomalies:
        lines.append(
            f"| `{a.hostname}` | `{a.process}` | `{a.policy}` | {a.fail_count:,} | {a.last_remark or '-'} |"
        )
    return lines


def render_full_markdown_report(report: AuditReport) -> str:
    """Render all 4 sections defined in `plan.md` Section 5 as Markdown."""
    counts = {c: 0 for c in Classification}
    for rec in report.recommendations:
        counts[rec.classification] += 1

    if report.probe_enabled:
        probe_status = "已启用（按需）"
    elif report.cached_probe_hits:
        probe_status = f"关闭（100% 离线，零 DNS 泄露；已只读复用缓存 {report.cached_probe_hits} 条）"
    else:
        probe_status = "关闭（100% 离线，零 DNS 泄露）"

    lines: list[str] = [
        "# SurgeLens 分流审计与规则优化报告",
        "",
        f"- **生成时间**：{report.generated_at}",
        f"- **统计窗口**：最近 {report.days} 天（最小命中阈值 ≥ {report.min_hits}）",
        f"- **离线 L1 国内库**：{report.cn_db_entries:,} 条"
        + ("（提示：尚未下载，建议先运行 `uv run surgelens update-db`）" if report.cn_db_entries == 0 else ""),
        f"- **L4 主动探测**：{probe_status}",
        f"- **分类统计**：`CONFIRMED_CN` {counts[Classification.CONFIRMED_CN]} ｜ "
        f"`PROBED_CN` {counts[Classification.PROBED_CN]} ｜ "
        f"`LIKELY_CN` {counts[Classification.LIKELY_CN]} ｜ "
        f"`GREY_ZONE` {counts[Classification.GREY_ZONE]} ｜ "
        f"`OVERSEAS` {counts[Classification.OVERSEAS]} ｜ "
        f"`UNKNOWN` {counts[Classification.UNKNOWN]}",
        "",
        "---",
        "",
        "## 1. 漏网国内站候选榜（`FINAL` 命中）",
        "",
    ]

    main = [r for r in report.recommendations if r.request_count >= report.min_hits]
    low_frequency = [r for r in report.recommendations if r.request_count < report.min_hits]
    if main:
        lines.extend(_candidate_table(main))
        lines.extend(["", "> 进程后的次数：`snapshot` 数据按流量比例估算，`watch` 数据为实际请求数。"])
    else:
        lines.append("> 当前统计窗口内暂无达到阈值的 `FINAL` 候选域名。")
    if low_frequency:
        lines.extend(["", f"### 低频国内域名（请求数 < {report.min_hits}）", ""])
        lines.extend(_candidate_table(low_frequency))

    lines.extend(_render_performance_section(report))
    lines.extend(_render_anomalies_section(report))
    lines.extend(["", "---", "", "## 4. 可直接复制的规则建议片段（仅供人工确认后粘贴）", ""])

    rule_snippet = render_surge_rules(report.recommendations, extended_matching=True)
    if rule_snippet:
        lines.extend(["```ini", rule_snippet, "```"])
    else:
        lines.append("> 本次无新增直连规则建议。")

    if report.decisions:
        lines.extend(["", f"> 已自动过滤 {len(report.decisions)} 条人工标记域名（`ignore` / `keep_proxy` / `added_direct`）。"])

    return "\n".join(lines) + "\n"
