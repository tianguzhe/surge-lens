"""Build an audit report, apply visibility rules and render Markdown or standalone HTML."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from surgelens.cn_detector.aggregator import (
    CN_CLASSES,
    aggregate_recommendations,
    render_surge_rules,
)
from surgelens.cn_detector.classifier import ClassifierConfig, CNClassifier
from surgelens.cn_detector.domain_db import DomainDatabase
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
    RuleUsageSummary,
    SurgeLensDB,
)

# Surge clears rule counters whenever the app collects them, so a few samples miss most hits.
# Calling a rule idle on less evidence than this would invite deleting rules that are in use.
MIN_IDLE_RULE_SAMPLE_DAYS = 7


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
            Path(probe_cache_path) if probe_cache_path is not None else (db.db_path.parent / "probe_cache.db")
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

    top_rules, zombie_rules = db.query_rule_usage(
        days=days,
        end_date=end_date,
        device_key=device_key,
        min_sample_days=MIN_IDLE_RULE_SAMPLE_DAYS,
    )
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
        prev = next((p for p in report.benchmarks[1:] if p.comparable_to(latest)), None)
        if prev:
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
        lines.extend(
            [f"共 {len(report.zombie_rules)} 条，已排除 `FINAL`；采样间隙的命中可能漏记，删除前请核对。", ""]
        )
        lines.extend(f"- `{z.rule_text}`（{z.source_file}）" for z in report.zombie_rules[:30])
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
        + (
            "（提示：尚未下载，建议先运行 `uv run surgelens update-db`）" if report.cn_db_entries == 0 else ""
        ),
        f"- **L4 主动探测**：{probe_status}",
        "- **分类统计**："
        + " ｜ ".join(
            f"`{cls.value}` {counts[cls]}" for cls in Classification if cls != Classification.LOCAL_OR_SPECIAL
        ),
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
        lines.extend(
            [
                "",
                f"> 已自动过滤 {len(report.decisions)} 条人工标记域名（`ignore` / `keep_proxy` / `added_direct`）。",
            ]
        )

    return "\n".join(lines) + "\n"
