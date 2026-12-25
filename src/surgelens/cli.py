"""Command-line interface for SurgeLens.

Subcommands (aligned with `plan.md` Section 5):
  snapshot   Zero-daemon audit: pull traffic stats, offline rule-match FINAL hosts, rule-usage & benchmark
  watch      Lightweight streaming listener (`watch request`) with batch SQLite flush & periodic rule-usage
  update-db  Download and build clean local offline L1 CN domain reference DB
  report     Generate routing & rule-performance optimization report (Markdown + optional static HTML)
  mark       Mark reviewed domains (`keep-proxy`, `added-direct`, `ignore`) to suppress repeated noise
  classify   Direct standalone CN classification on ad-hoc domains or JSONL files
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
from collections.abc import Sequence
from datetime import date, timedelta
from pathlib import Path

from surgelens.cn_detector.aggregator import (
    aggregate_recommendations,
    render_markdown_summary,
    render_surge_rules,
)
from surgelens.cn_detector.classifier import ClassifierConfig, CNClassifier
from surgelens.cn_detector.domain_db import (
    DEFAULT_CN_DOMAIN_SOURCES,
    DomainDatabase,
    download_and_build_cn_db,
)
from surgelens.cn_detector.models import DomainObservation, UserDecisionAction
from surgelens.cn_detector.prober import (
    DEFAULT_SURGE_CLI_PATH,
    DohProber,
    HybridProber,
    ProbeCache,
    Prober,
    SurgeCliProber,
)
from surgelens.cn_detector.rules_data import GREY_ZONE_SUFFIXES, HARD_OVERSEAS_SUFFIXES
from surgelens.files import atomic_write_text
from surgelens.pipeline import run_snapshot, run_watch
from surgelens.reporting import format_ns, generate_report
from surgelens.ruleset_builder import build_all_rulesets
from surgelens.storage import DEFAULT_DB_PATH, SurgeLensDB
from surgelens.surge_cli import SurgeClient


def _read_password(password_stdin: bool) -> str | None:
    if not password_stdin:
        return None
    return sys.stdin.readline().rstrip("\r\n")


def _build_surge_client(args: argparse.Namespace) -> SurgeClient:
    return SurgeClient(
        cli_path=args.surge_cli,
        remote=args.remote,
        password=_read_password(bool(args.password_stdin)),
    )


def _add_surge_remote_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--surge-cli", default=DEFAULT_SURGE_CLI_PATH, help="Path to surge-cli binary")
    parser.add_argument("--remote", help="Remote Surge host:port passed through to surge-cli")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read remote Surge password from first line of stdin",
    )


def _add_probe_args(parser: argparse.ArgumentParser, budget_flag: str) -> None:
    parser.add_argument("--probe-cn", action="store_true", help="Explicitly enable L4 active probe (OFF by default)")
    parser.add_argument("--probe-likely-cn", action="store_true", help="Also probe L2 LIKELY_CN domains")
    parser.add_argument(budget_flag, type=int, default=30, help="Max uncached L4 probes")
    parser.add_argument("--probe-backend", choices=("hybrid", "surge-cli", "doh"), default="hybrid")
    parser.add_argument("--probe-cache", default="data/probe_cache.db", help="L4 SQLite probe cache path")
    parser.add_argument("--no-probe-cache", action="store_true", help="Disable reading and writing the L4 cache")


def _build_prober(args: argparse.Namespace) -> Prober | None:
    if not args.probe_cn:
        return None
    cache = ProbeCache(args.probe_cache) if args.probe_cache and not args.no_probe_cache else None
    password = _read_password(bool(args.password_stdin))
    surge_prober = SurgeCliProber(
        cli_path=args.surge_cli,
        remote=args.remote,
        password=password,
        cache=cache if args.probe_backend == "surge-cli" else None,
    )
    if args.probe_backend == "surge-cli":
        return surge_prober
    if args.probe_backend == "doh":
        return DohProber(cache=cache)
    return HybridProber(surge_cli=surge_prober, cache=cache)


def _cmd_snapshot(args: argparse.Namespace) -> int:
    client = _build_surge_client(args)
    db = SurgeLensDB(args.db)
    summary = run_snapshot(
        client,
        db,
        period=args.period,
        top=args.top,
        include_benchmark=not args.skip_benchmark,
        include_recent=not args.skip_recent,
    )
    err_note = f", match_errors={summary.rule_match_errors}" if summary.rule_match_errors else ""
    print(
        f"[snapshot #{summary.run_id}] profile={summary.profile_name or '-'} "
        f"device={summary.device_name or '-'} period={summary.period}\n"
        f"  hosts: seen={summary.total_hosts_seen}, checked={summary.hosts_checked}, "
        f"FINAL={summary.final_hosts_matched} ({summary.final_rows_written} rows stored{err_note})\n"
        f"  rules: inventory={summary.rules_synced}, new_hits=+{summary.rule_usage_deltas}, "
        f"benchmark={format_ns(summary.benchmark_ns)}, anomalies={summary.anomalies_recorded}"
    )
    if args.period != "today":
        today = date.today()
        first = today.replace(day=1)
        if args.period == "last-month":
            first = (first - timedelta(days=1)).replace(day=1)
        print(f"  note: use `report --days {(today - first).days + 1}` or more to include {args.period}")
    return int(summary.hosts_checked > 0 and summary.rule_match_errors == summary.hosts_checked)


def _cmd_watch(args: argparse.Namespace) -> int:
    client = _build_surge_client(args)
    db = SurgeLensDB(args.db)
    summary = run_watch(
        client,
        db,
        flush_interval=args.flush_interval,
        usage_interval=args.usage_interval,
        max_seconds=args.duration,
    )
    print(
        f"[watch stopped] events={summary.events_processed}, FINAL={summary.final_events_matched}, "
        f"resolved={summary.rules_resolved}, unresolved={summary.unresolved_events}, "
        f"lookup_errors={summary.lookup_errors}, "
        f"flushes={summary.flushes_completed}, usage_samples={summary.usage_samples}, "
        f"reconnects={summary.reconnects}"
    )
    return 0


def _report_paths(args: argparse.Namespace) -> tuple[Path | None, Path | None]:
    markdown = Path(args.out) if args.out else None
    html = None
    if args.html:
        html = markdown.with_suffix(".html") if markdown else Path("reports/latest.html")
        if markdown and markdown.suffix.lower() == ".html":
            html, markdown = markdown, markdown.with_suffix(".md")

    inputs = {Path(args.cn_db).resolve()}
    for name in (args.db, args.probe_cache):
        if name:
            db = Path(name).resolve()
            inputs.update(Path(f"{db}{suffix}") for suffix in ("", "-wal", "-shm", "-journal"))
    for output in (markdown, html):
        if output and output.resolve() in inputs:
            raise ValueError(f"Report path would overwrite an input file: {output}")
    return markdown, html


def _cmd_report(args: argparse.Namespace) -> int:
    out_path, html_path = _report_paths(args)
    db = SurgeLensDB(args.db)
    prober = _build_prober(args)
    report = generate_report(
        db,
        days=args.days,
        min_hits=args.min_hits,
        cn_db_path=args.cn_db,
        probe_cn=bool(args.probe_cn),
        probe_likely_cn=bool(args.probe_likely_cn),
        top_probe=args.top_probe,
        prober=prober,
        probe_cache_path=args.probe_cache,
        use_probe_cache=not args.no_probe_cache,
        include_html=bool(args.html),
        device_key=args.device,
    )

    if out_path:
        atomic_write_text(out_path, report.markdown, default_mode=0o600)
        print(f"Markdown report written to {out_path}")
    else:
        print(report.markdown)
    if html_path:
        atomic_write_text(html_path, report.html_content, default_mode=0o600)
        print(f"HTML report written to {html_path}", file=sys.stdout if out_path else sys.stderr)
    return 0


def _cmd_mark(args: argparse.Namespace) -> int:
    db = SurgeLensDB(args.db)
    if args.list:
        decisions = db.list_decisions()
        if not decisions:
            print("No manual domain decisions recorded.")
            return 0
        for dom, dec in decisions.items():
            note = f" ({dec.note})" if dec.note else ""
            print(f"{dom}\t{dec.action.value}\t{dec.updated_at}{note}")
        return 0

    if not args.domain:
        print("Error: specify <domain> or pass --list.", file=sys.stderr)
        return 2

    if args.remove:
        removed = db.remove_decision(args.domain)
        print(f"{'Removed' if removed else 'Not found'}: {args.domain}")
        return 0

    if not args.action:
        print("Error: specify action (keep-proxy|added-direct|ignore) or --remove.", file=sys.stderr)
        return 2

    action_map = {
        "keep-proxy": UserDecisionAction.KEEP_PROXY,
        "keep_proxy": UserDecisionAction.KEEP_PROXY,
        "added-direct": UserDecisionAction.ADDED_DIRECT,
        "added_direct": UserDecisionAction.ADDED_DIRECT,
        "ignore": UserDecisionAction.IGNORE,
    }
    dec = db.set_decision(args.domain, action_map[args.action], note=args.note or "")
    print(f"Marked {dec.domain} -> {dec.action.value}")
    return 0


def _parse_process_args(values: Sequence[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in values:
        if "=" in item:
            name, raw_cnt = item.rsplit("=", 1)
            try:
                cnt = max(1, int(raw_cnt.strip()))
            except ValueError:
                cnt = 1
            counts[name.strip()] = counts.get(name.strip(), 0) + cnt
        elif item.strip():
            counts[item.strip()] = counts.get(item.strip(), 0) + 1
    return counts


def _load_observations(
    domains: Sequence[str],
    input_path: str | None,
    default_process_counts: dict[str, int],
) -> list[DomainObservation]:
    observations: list[DomainObservation] = []
    for dom in domains:
        if dom.strip():
            observations.append(
                DomainObservation(
                    hostname=dom.strip(),
                    request_count=max(1, sum(default_process_counts.values()) or 1),
                    process_counts=dict(default_process_counts),
                )
            )
    if input_path:
        path = Path(input_path)
        for line in path.read_text(encoding="utf-8").splitlines():
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            if text.startswith("{"):
                obj = json.loads(text)
                observations.append(
                    DomainObservation(
                        hostname=str(obj["hostname"]),
                        request_count=int(obj.get("request_count", 1)),
                        up_bytes=int(obj.get("up_bytes", 0)),
                        down_bytes=int(obj.get("down_bytes", 0)),
                        fail_count=int(obj.get("fail_count", 0)),
                        process_counts={
                            str(k): int(v) for k, v in (obj.get("process_counts") or {}).items()
                        },
                        policy=str(obj.get("policy", "")),
                        rule_text=str(obj.get("rule_text", "FINAL")),
                    )
                )
            else:
                observations.append(
                    DomainObservation(
                        hostname=text,
                        request_count=max(1, sum(default_process_counts.values()) or 1),
                        process_counts=dict(default_process_counts),
                    )
                )
    return observations


def _cmd_classify(args: argparse.Namespace) -> int:
    db = DomainDatabase(source_label="cn_domains")
    db_path = Path(args.cn_db)
    if db_path.exists():
        db.load_file(db_path)

    prober = _build_prober(args)
    offline_cache = None
    if not args.no_probe_cache and args.probe_cache and Path(args.probe_cache).exists():
        offline_cache = ProbeCache(args.probe_cache, read_only=True)
    config = ClassifierConfig(
        enable_probe=bool(args.probe_cn),
        probe_likely_cn=bool(args.probe_likely_cn),
        max_probes=args.max_probes,
    )
    classifier = CNClassifier(
        domain_db=db,
        prober=prober,
        probe_cache=offline_cache,
        config=config,
    )

    proc_counts = _parse_process_args(args.process or ())
    observations = _load_observations(args.domains, args.input, proc_counts)
    if not observations:
        print("No domains provided. Pass domains as arguments or via --input.", file=sys.stderr)
        return 2

    results = classifier.classify_batch(
        observations,
        enable_probe=bool(args.probe_cn),
        max_probes=args.max_probes,
    )

    if args.json:
        print(json.dumps([r.to_dict() for r in results], ensure_ascii=False, indent=2))
        return 0

    recs = aggregate_recommendations(list(zip(observations, results)), min_hits=args.min_hits)
    if args.rules:
        print(render_surge_rules(recs))
        return 0

    print(render_markdown_summary(recs))
    return 0


def _cmd_update_db(args: argparse.Namespace) -> int:
    sources = tuple(args.source) if args.source else DEFAULT_CN_DOMAIN_SOURCES
    excludes = (HARD_OVERSEAS_SUFFIXES | GREY_ZONE_SUFFIXES) if not args.raw_list else ()
    written, errors = download_and_build_cn_db(
        args.out,
        sources=sources,
        exclude_suffixes=excludes,
    )
    for err in errors:
        print(f"[WARN] {err}", file=sys.stderr)
    if written == 0:
        print("Failed to build domain database (0 entries written).", file=sys.stderr)
        return 1
    print(f"Wrote {written} canonical CN domain entries to {args.out}")
    return 0


def _cmd_build_rules(args: argparse.Namespace) -> int:
    results = build_all_rulesets(
        sources_path=args.sources,
        custom_direct_path=args.custom_direct,
        custom_exclude_path=args.custom_exclude,
        out_dir=args.out_dir,
        min_lean_entries=args.min_lean,
        min_full_entries=args.min_full,
    )
    for res in results:
        print(
            f"[build-rules:{res.tier}] final={res.final_total} "
            f"(suffix={res.final_suffix_count}, exact={res.final_exact_count}, "
            f"pruned={res.pruned_redundant}, stripped={res.stripped_pollution}, "
            f"custom_added={res.custom_direct_added})"
        )
        for rejected in res.rejected_custom:
            print(f"[WARN] build-rules:{res.tier}: skipped custom_direct {rejected}", file=sys.stderr)
        if res.dropped_parents:
            print(
                f"[WARN] build-rules:{res.tier}: dropped parent suffix(es) covering custom_exclude entries: "
                f"{', '.join(res.dropped_parents)}",
                file=sys.stderr,
            )
    return 0


def _add_collection_commands(sub: argparse._SubParsersAction) -> None:
    # 1. snapshot
    p_snap = sub.add_parser("snapshot", help="Zero-daemon snapshot audit (offline, zero DNS)")
    p_snap.add_argument("--period", choices=("today", "this-month", "last-month"), default="today")
    p_snap.add_argument("--top", type=int, default=300, help="Top-N hosts to offline rule-match")
    p_snap.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path")
    p_snap.add_argument("--skip-benchmark", action="store_true", help="Skip rule-matching benchmark")
    p_snap.add_argument("--skip-recent", action="store_true", help="Skip dump recent anomaly scan")
    _add_surge_remote_args(p_snap)
    p_snap.set_defaults(func=_cmd_snapshot)

    # 2. watch
    p_watch = sub.add_parser("watch", help="Stream `watch request` and sample rule-usage periodically")
    p_watch.add_argument("--flush-interval", type=float, default=30.0, help="Batch SQLite flush seconds")
    p_watch.add_argument("--usage-interval", type=float, default=1800.0, help="Rule-usage sample seconds")
    p_watch.add_argument("--duration", type=float, default=None, help="Optional max seconds before graceful exit")
    p_watch.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path")
    _add_surge_remote_args(p_watch)
    p_watch.set_defaults(func=_cmd_watch)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="surgelens",
        description="SurgeLens: Surge Mac routing audit, rule-usage analytics & optimized CN classifier.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    _add_collection_commands(sub)

    # 3. update-db
    p_db = sub.add_parser("update-db", help="Download and build clean local L1 CN domain DB")
    p_db.add_argument("--out", default="data/cn_domains.txt", help="Destination path for domain DB")
    p_db.add_argument("--source", action="append", help="Custom upstream URL(s)")
    p_db.add_argument("--raw-list", action="store_true", help="Skip built-in grey-zone/overseas stripping")
    p_db.set_defaults(func=_cmd_update_db)

    # 4. report
    p_rep = sub.add_parser("report", help="Generate Markdown / static HTML audit report")
    p_rep.add_argument("--days", type=int, default=14, help="Lookback window in days")
    p_rep.add_argument("--min-hits", type=int, default=5, help="Minimum FINAL requests to display")
    p_rep.add_argument("--out", help="Output Markdown path (e.g. reports/latest.md)")
    p_rep.add_argument("--html", action="store_true", help="Also emit zero-CDN standalone HTML report")
    p_rep.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path")
    p_rep.add_argument("--cn-db", default="data/cn_domains.txt", help="Local offline L1 CN domain DB")
    _add_probe_args(p_rep, "--top-probe")
    p_rep.add_argument("--device", default=None, help="Optional device_key filter for multi-device DB")
    _add_surge_remote_args(p_rep)
    p_rep.set_defaults(func=_cmd_report)

    # 5. mark
    p_mark = sub.add_parser("mark", help="Mark manually reviewed domains to suppress repeated alerts")
    p_mark.add_argument("domain", nargs="?", help="Domain or root domain to mark")
    p_mark.add_argument(
        "action",
        nargs="?",
        choices=("keep-proxy", "added-direct", "ignore", "keep_proxy", "added_direct"),
        help="Decision action",
    )
    p_mark.add_argument("--note", default="", help="Optional memo")
    p_mark.add_argument("--remove", action="store_true", help="Remove existing mark for domain")
    p_mark.add_argument("--list", action="store_true", help="List all recorded decisions")
    p_mark.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path")
    p_mark.set_defaults(func=_cmd_mark)

    # 6. classify (direct standalone classifier)
    p_cls = sub.add_parser("classify", help="Classify ad-hoc domains directly (offline by default)")
    p_cls.add_argument("domains", nargs="*", help="Hostnames or IPs to classify")
    p_cls.add_argument("--input", help="File with newline-separated domains or JSONL observations")
    p_cls.add_argument("--cn-db", "--db", dest="cn_db", default="data/cn_domains.txt", help="Local L1 CN DB")
    p_cls.add_argument("--process", action="append", help="Process hint, e.g. --process WeChat=5")
    p_cls.add_argument("--min-hits", type=int, default=1)
    p_cls.add_argument("--json", action="store_true")
    p_cls.add_argument("--rules", action="store_true")
    _add_probe_args(p_cls, "--max-probes")
    _add_surge_remote_args(p_cls)
    p_cls.set_defaults(func=_cmd_classify)

    # 7. build-rules (merge upstream lists + custom overrides -> Surge DOMAIN-SET / RULE-SET)
    p_build = sub.add_parser(
        "build-rules",
        help="Build deduplicated, de-polluted Surge DOMAIN-SET & RULE-SET files",
    )
    p_build.add_argument("--sources", default="rules/sources.json", help="Upstream sources JSON config")
    p_build.add_argument("--custom-direct", default="rules/custom_direct.txt", help="Personal direct allowlist")
    p_build.add_argument("--custom-exclude", default="rules/custom_exclude.txt", help="Personal exclude list")
    p_build.add_argument("--out-dir", default="rules", help="Output directory for built rulesets")
    p_build.add_argument("--min-lean", type=int, default=500, help="Safety floor for lean ruleset")
    p_build.add_argument("--min-full", type=int, default=5000, help="Safety floor for full ruleset")
    p_build.set_defaults(func=_cmd_build_rules)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, RuntimeError, ValueError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
