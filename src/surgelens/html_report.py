"""Single-file HTML report renderer for SurgeLens (no external assets).

The page is built around one decision: which domains should leave FINAL for DIRECT.
Markup, styles and script live in `report_template.html`; this module only turns an
`AuditReport` into escaped fragments and fills the template.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from surgelens.cn_detector.models import (
    AggregatedRecommendation,
    Classification,
    RuleSuggestionKind,
)

if TYPE_CHECKING:
    from surgelens.pipeline import AuditReport

_TEMPLATE_PATH = Path(__file__).with_name("report_template.html")

_CLASS_LABELS: dict[Classification, str] = {
    Classification.CONFIRMED_CN: "确认国内",
    Classification.PROBED_CN: "探测国内",
    Classification.LIKELY_CN: "疑似国内",
    Classification.GREY_ZONE: "跨国服务",
    Classification.OVERSEAS: "海外站点",
    Classification.UNKNOWN: "尚未判定",
    Classification.LOCAL_OR_SPECIAL: "本地地址",
}
_CN_CLASSES = (Classification.CONFIRMED_CN, Classification.PROBED_CN, Classification.LIKELY_CN)

# Classifier signals are English; unmatched ones are shown verbatim rather than hidden.
_REASON_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"Matched L1 offline DB (?:suffix|exact) rule: (.+)", r"\1 收录在国内域名库"),
    (r"Mainland China institutional TLD: (.+)", r"\1 是国内机构专用后缀"),
    (r"Explicit China Mainland localized service: (.+)", r"\1 是国内本地化服务"),
    (r"Mainland China ccTLD: (.+)", r"使用中国大陆后缀 \1"),
    (r"Non-Mainland ccTLD: (.+)", r"使用非大陆地区后缀 \1"),
    (r"Cross-border / global CDN grey-zone suffix: (.+)", r"\1 在跨国服务名单中，不自动建议直连"),
    (r"Protected overseas domain suffix: (.+)", r"\1 在海外保护名单中"),
    (r"Domestic CDN / infrastructure suffix: (.+)", r"\1 属于国内 CDN 或云设施"),
    (r"Dominated by overseas app processes \((\d+)/(\d+) hits.*", r"主要由海外应用发起（\1/\2 次）"),
    (r"Initiated by dedicated CN app\(s\): (.+) \((\d+)/(\d+) hits.*", r"主要由国产应用 \1 发起（\2/\3 次）"),
    (r"(?:Exclusively|Mainly) hit by CN super-app\(s\):? \(?(.+?)[,(].*", r"主要由国产应用 \1 发起"),
    (r"Public IP literal .*", "直接访问公网 IP，无法生成域名规则"),
    (
        r"Mixed subdomains under (\S+): keep-proxy or non-CN sibling\(s\) (.+) — refused root DOMAIN-SUFFIX",
        r"\1 下有你标记为走代理或未确认为国内的子域（\2），所以不放行整个根域",
    ),
    (
        r"Mixed subdomains under (\S+): non-CN sibling\(s\) (.+) — refused root DOMAIN-SUFFIX",
        r"\1 下还有未确认为国内的子域（\2），所以不放行整个根域",
    ),
)


def _esc(value: object) -> str:
    return html.escape(str(value))


def _fmt_bytes(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{value:.1f} TB"


def _fmt_ns(ns: int) -> str:
    if ns >= 1_000_000:
        return f"{ns / 1_000_000:.2f} ms"
    if ns >= 1_000:
        return f"{ns / 1_000:.1f} µs"
    return f"{ns} ns"


def _localize(raw: str) -> str:
    body = re.sub(r"^\[[A-Z0-9]+\]\s*", "", raw)
    for pattern, replacement in _REASON_PATTERNS:
        match = re.fullmatch(pattern, body)
        if match:
            return match.expand(replacement)
    return body


def _reason(rec: AggregatedRecommendation) -> str:
    if rec.has_conflict:
        return _localize(rec.conflict_note)
    if rec.reasons:
        return _localize(rec.reasons[0])
    return ""  # The list note explains undecided rows once instead of repeating it on every row.


def _display_name(rec: AggregatedRecommendation) -> str:
    return rec.group_key.replace(" (non-CN siblings)", " 的非国内子域").replace(
        " (unverified siblings)", " 的未判定子域"
    )


# Bare values such as "123" or "59930" say nothing without their kind.
_VALUE_PREFIX = {
    "DEST-PORT": "端口 ",
    "SRC-PORT": "来源端口 ",
    "IN-PORT": "入站端口 ",
    "IP-ASN": "ASN ",
    "GEOIP": "GeoIP ",
    "PROCESS-NAME": "进程 ",
    "DOMAIN-SUFFIX": "*.",
}


def _rule_parts(rule_text: str) -> tuple[str, str]:
    """Return (short name, detail) so remote rule sets read as a file name, not a long URL."""
    parts = [p.strip() for p in rule_text.split(",")]
    if parts[0].upper() == "FINAL":
        return "FINAL", "兜底规则"
    if len(parts) < 2 or parts[0].upper() in ("AND", "OR", "NOT"):
        return rule_text, ""
    name = parts[1]
    source = ""
    if name.startswith(("http://", "https://")):
        parsed = urlparse(name)
        source = f"，来自 {parsed.netloc}"
        name = parsed.path.rstrip("/").rsplit("/", 1)[-1] or parsed.netloc
    else:
        name = _VALUE_PREFIX.get(parts[0].upper(), "") + name
    policy = f"，策略 {parts[2].strip(chr(34))}" if len(parts) >= 3 else ""
    return name, f"{parts[0]}{policy}{source}"


def _payload(report: AuditReport) -> str:
    items = []
    for idx, rec in enumerate(report.recommendations):
        selectable = (
            rec.classification in _CN_CLASSES
            and rec.rule_kind != RuleSuggestionKind.NONE
            and bool(rec.rule_target)
        )
        items.append(
            {
                "id": idx,
                "name": _display_name(rec),
                "cls": rec.classification.value,
                "clsLabel": _CLASS_LABELS[rec.classification],
                "hits": rec.request_count,
                "bytes": rec.total_bytes,
                "procs": "、".join(p for p, _ in rec.top_processes[:3]),
                "rule": rec.rule_kind.value if selectable else "",
                "target": rec.rule_target if selectable else "",
                "checked": selectable and rec.auto_direct,
                "conflict": _localize(rec.conflict_note) if rec.has_conflict else "",
            }
        )
    # Hostnames and process names are external input: "<" must not be able to close the script tag.
    return json.dumps(items, ensure_ascii=False).replace("<", "\\u003c")


def _render_rows(report: AuditReport) -> str:
    rows = []
    for idx, rec in enumerate(report.recommendations):
        name = _display_name(rec)
        label = _CLASS_LABELS[rec.classification]
        pick = ""
        if (
            rec.classification in _CN_CLASSES
            and rec.rule_kind != RuleSuggestionKind.NONE
            and rec.rule_target
        ):
            pick = f'<input type="checkbox" class="pick" value="{idx}" aria-label="{_esc(name)} 改走直连">'
        subs = ""
        if rec.subdomain_count > 1:
            hosts = "".join(f"<li>{_esc(h)}</li>" for h in rec.hostnames)
            subs = f"<details><summary>{rec.subdomain_count} 个子域</summary><ul>{hosts}</ul></details>"
        reason = _reason(rec).removeprefix(f"{name} ")  # the row title already says the name
        why = f'<div class="why">{_esc(reason)}</div>' if reason else ""
        # A confidence next to "undecided" would read as a verdict.
        confidence = (
            ""
            if rec.classification == Classification.UNKNOWN
            else f'<div class="quiet">置信度 {rec.confidence:.0%}</div>'
        )
        fails = f'<div class="quiet fault">失败 {rec.fail_count:,} 次</div>' if rec.fail_count else ""
        procs = "、".join(p for p, _ in rec.top_processes[:3]) or "未记录"
        query = " ".join([name, *rec.hostnames, *(p for p, _ in rec.top_processes), label]).lower()
        rows.append(
            f'<tr data-id="{idx}" data-cls="{rec.classification.value}" data-q="{_esc(query)}">'
            f"<td>{pick}</td>"
            f'<td><div class="host">{_esc(name)}</div>{why}{subs}</td>'
            f"<td>{label}{confidence}</td>"
            f'<td class="num r">{rec.request_count:,}{fails}</td>'
            f'<td class="num r">{_fmt_bytes(rec.total_bytes)}</td>'
            f'<td class="procs">{_esc(procs)}</td></tr>'
        )
    return "".join(rows)


def _render_filters(report: AuditReport) -> str:
    buttons = [
        f'<button type="button" data-cls-filter="" aria-pressed="true">全部 {len(report.recommendations)}</button>'
    ]
    for cls, label in _CLASS_LABELS.items():
        count = sum(r.classification == cls for r in report.recommendations)
        if count:
            buttons.append(
                f'<button type="button" data-cls-filter="{cls.value}" aria-pressed="false">{label} {count}</button>'
            )
    return "".join(buttons)


def _render_benchmark(report: AuditReport) -> str:
    if not report.benchmarks:
        return "<p>还没有匹配耗时记录。运行 surgelens snapshot 采集一次。</p>"
    latest = report.benchmarks[0]
    # Timings from another device or profile are not comparable, so they never enter the trend.
    points = [
        p
        for p in report.benchmarks
        if (p.profile_name, p.device_name) == (latest.profile_name, latest.device_name)
    ][::-1]
    note = "规则集最坏情况下的单次匹配耗时"
    if len(points) >= 2:
        pct = (latest.benchmark_ns / points[-2].benchmark_ns - 1) * 100
        note += f"<br>比上次{'慢' if pct >= 0 else '快'} {abs(pct):.1f}%（上次 {_fmt_ns(points[-2].benchmark_ns)}）"
    chart = ""
    if len(points) >= 3:
        # Zero-based so ordinary benchmark jitter is not drawn as a cliff.
        peak = max(p.benchmark_ns for p in points)
        xy = [
            (i * 260 / (len(points) - 1), 60 - p.benchmark_ns / peak * 56) for i, p in enumerate(points)
        ]
        path = " ".join(f"{x:.1f},{y:.1f}" for x, y in xy)
        dots = "".join(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="currentColor">'
            f"<title>{_esc(p.recorded_at)}：{_fmt_ns(p.benchmark_ns)}</title></circle>"
            for (x, y), p in zip(xy, points)
        )
        chart = (
            f'<svg width="260" height="62" role="img" aria-label="最近 {len(points)} 次匹配耗时">'
            f'<polyline points="{path}" fill="none" stroke="currentColor" stroke-width="2"/>{dots}</svg>'
        )
    return f"<b>{_fmt_ns(latest.benchmark_ns)}</b><p>{note}</p>{chart}"


def _render_top_rules(report: AuditReport) -> str:
    if not report.top_rules:
        return '<p class="none">还没有规则命中记录。运行 surgelens snapshot 采集一次。</p>'
    total = sum(r.total_hits for r in report.top_rules) or 1
    peak = report.top_rules[0].total_hits or 1
    items = []
    for rule in report.top_rules[:15]:
        name, detail = _rule_parts(rule.rule_text)
        items.append(
            f'<li class="rule" title="{_esc(rule.rule_text)}"><span class="rname">{_esc(name)}</span>'
            f'<span class="num">{rule.total_hits:,} 次，{rule.total_hits / total:.1%}</span>'
            f'<i style="width:{rule.total_hits / peak * 100:.2f}%"></i>'
            f'<span class="meta">{_esc(detail)}</span></li>'
        )
    return f"<ol>{''.join(items)}</ol>"


def _render_idle_rules(report: AuditReport) -> str:
    if not report.idle_rules_reliable:
        return (
            f'<p class="none">只有 {report.rule_sample_days} 天的命中记录，不足 7 天，暂不列出。'
            "Surge 会定期清空计数器，持续运行 surgelens watch 可以积累数据。</p>"
        )
    if not report.zombie_rules:
        return '<p class="none">没有未命中的规则，或尚未同步规则清单。</p>'
    items = []
    for rule in report.zombie_rules:
        name, detail = _rule_parts(rule.rule_text)
        detail = detail.split("，来自 ")[0]
        items.append(
            f'<li title="{_esc(rule.rule_text)}">{_esc(name)}<span class="quiet">{_esc(detail)}</span></li>'
        )
    return f'<ul class="idle">{"".join(items)}</ul>'


def _render_anomalies(report: AuditReport) -> str:
    if not report.anomalies:
        return '<p class="none">统计窗口内没有记录到失败请求。运行 surgelens watch 可以持续捕捉。</p>'
    rows = "".join(
        f'<tr><td class="host">{_esc(a.hostname)}</td><td class="num r fault">{a.fail_count:,}</td>'
        f"<td>{_esc(a.process)}</td><td>{_esc(a.policy)}</td>"
        f'<td class="quiet">{_esc(a.last_remark or "无")}</td></tr>'
        for a in report.anomalies
    )
    return (
        '<div class="scroll"><table><thead><tr><th>域名</th><th class="r">失败次数</th><th>进程</th>'
        f"<th>策略</th><th>最近一次原因</th></tr></thead><tbody>{rows}</tbody></table></div>"
    )


def _headline(report: AuditReport) -> tuple[str, str]:
    recs = report.recommendations
    if not recs:
        return (
            "FINAL 里没有可审计的域名",
            f"最近 {report.days} 天没有请求数达到 {report.min_hits} 次的记录。"
            "先运行 surgelens snapshot 采集，或调低 --min-hits。",
        )
    confirmed = [r for r in recs if r.classification == Classification.CONFIRMED_CN]
    review = sum(r.classification in _CN_CLASSES for r in recs) - len(confirmed)
    review_note = f"另有 {review} 个疑似国内，需要你来判断。" if review else ""
    if not confirmed:
        return "没有确认的国内站点漏进 FINAL", review_note or "这个窗口内不需要新增直连规则。"
    hits = sum(r.request_count for r in confirmed)
    subject = "、".join(_display_name(r) for r in confirmed) + " " if len(confirmed) <= 3 else "它们"
    size = _fmt_bytes(sum(r.total_bytes for r in confirmed))
    return (
        f"{len(confirmed)} 个国内站点漏进了 FINAL",
        f"{subject}没有命中前面的任何规则，共 {hits:,} 次请求、{size} 流量。{review_note}",
    )


def render_static_html_report(report: AuditReport) -> str:
    """Render the standalone HTML report."""
    headline, lede = _headline(report)
    latest = report.benchmarks[0] if report.benchmarks else None
    context = [f"最近 {report.days} 天", f"生成于 {report.generated_at}"]
    if latest and latest.device_name:
        context.insert(0, latest.device_name)
    context.append("已启用联网核验" if report.probe_enabled else "离线生成，未发起 DNS 查询")

    list_note = f"只列出请求数不少于 {report.min_hits} 次的域名，国内站点不受此限。"
    if report.cn_db_entries:
        list_note += f"比对了 {report.cn_db_entries:,} 条国内域名。"
    else:
        list_note += "国内域名库还没下载，判定会偏少，先运行 surgelens update-db。"
    if any(r.classification == Classification.UNKNOWN for r in report.recommendations):
        list_note += "“尚未判定”表示离线特征不足，可以加 --probe-cn 联网核验。"
    if report.decisions:
        list_note += f"你标记过的 {len(report.decisions)} 个域名不再列出。"

    has_cn_rule = any(
        r.classification in _CN_CLASSES and r.rule_kind != RuleSuggestionKind.NONE and r.rule_target
        for r in report.recommendations
    )
    values = {
        "context": _esc("，".join(context)),
        "headline": _esc(headline),
        "lede": _esc(lede),
        "map_hidden": "" if report.recommendations else "hidden",
        "band_hidden": "" if has_cn_rule else "hidden",
        "list_note": _esc(list_note),
        "filters": _render_filters(report),
        "rows": _render_rows(report),
        "benchmark": _render_benchmark(report),
        "top_rules": _render_top_rules(report),
        "idle_title": f"{len(report.zombie_rules)} 条规则没有命中" if report.idle_rules_reliable else "没有命中的规则",
        "idle_rules": _render_idle_rules(report),
        "anomalies": _render_anomalies(report),
        "data": _payload(report),
    }
    # Single pass, so a "{{...}}" inside report data is never expanded as a placeholder.
    return re.sub(
        r"\{\{(\w+)\}\}",
        lambda m: values[m.group(1)],
        _TEMPLATE_PATH.read_text(encoding="utf-8"),
    )
