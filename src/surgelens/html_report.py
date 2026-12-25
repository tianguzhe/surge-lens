"""Handcrafted single-file HTML report renderer for SurgeLens (zero external CDN).

Design philosophy:
- Native macOS / Surge Mac inspector aesthetic (light-first paper/ink palette + true neutral dark mode).
- High information density with tabular numerals, subtle visual traffic bars, inline SVG benchmark
  sparkline, readable shortened rule labels, and real interactive utility (sortable columns,
  per-row rule selection checkboxes with live Surge config generator, and non-intrusive toast copy).
"""

from __future__ import annotations

import html
import json
import re
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from surgelens.cn_detector.models import (
    AggregatedRecommendation,
    Classification,
    RuleSuggestionKind,
)

if TYPE_CHECKING:
    from surgelens.pipeline import AuditReport

_CLASS_META: dict[Classification, tuple[str, str]] = {
    Classification.CONFIRMED_CN: ("确认国内", "confirmed"),
    Classification.PROBED_CN: ("探测国内", "probed"),
    Classification.LIKELY_CN: ("疑似国内", "likely"),
    Classification.GREY_ZONE: ("灰区保护", "grey"),
    Classification.OVERSEAS: ("海外直判", "overseas"),
    Classification.UNKNOWN: ("待定未知", "unknown"),
    Classification.LOCAL_OR_SPECIAL: ("本地/特殊", "unknown"),
}


def _fmt_bytes(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def _fmt_compact_int(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 10_000:
        return f"{n / 1_000:.1f}k"
    return f"{n:,}"


def _fmt_ns_short(ns: int) -> tuple[str, str]:
    if ns <= 0:
        return "—", ""
    if ns >= 1_000_000:
        return f"{ns / 1_000_000:.2f} ms", f"{ns:,} ns"
    if ns >= 1_000:
        return f"{ns / 1_000:.1f} µs", f"{ns:,} ns"
    return f"{ns:,} ns", ""


def _parse_rule_display(rule_text: str) -> tuple[str, str, str]:
    """Return (rule_type, short_title, full_detail) so long GitHub URLs stay clean and readable."""
    text = rule_text.strip()
    parts = [p.strip() for p in text.split(",")]
    rule_type = parts[0].upper() if parts else "RULE"
    if rule_type == "RULE-SET" and len(parts) >= 2:
        target = parts[1]
        policy = parts[2] if len(parts) >= 3 else ""
        if target.startswith(("http://", "https://")):
            parsed = urlparse(target)
            fname = parsed.path.rstrip("/").rsplit("/", 1)[-1] or parsed.netloc
            return "RULE-SET", fname, f"{target}" + (f" → {policy}" if policy else "")
        return "RULE-SET", target, text
    if rule_type == "FINAL":
        policy = parts[1] if len(parts) >= 2 else ""
        return "FINAL", f"FINAL ({policy})" if policy else "FINAL", text
    if len(parts) >= 2:
        policy = parts[2] if len(parts) >= 3 else ""
        title = parts[1] + (f" → {policy}" if policy else "")
        return rule_type, title, text
    return rule_type, text, text


def _localize_reason(rec: AggregatedRecommendation) -> tuple[str, str]:
    """Return (layer_badge, clean_reason_text)."""
    raw = rec.conflict_note if rec.has_conflict else (rec.reasons[0] if rec.reasons else "")
    if not raw:
        return "—", "暂无静态特征，可按需用 --probe-cn 核验"

    layer = "INFO"
    body = raw
    m = re.match(r"^\[([A-Z0-9]+)\]\s*(.*)$", raw)
    if m:
        layer, body = m.group(1), m.group(2)

    replacements = [
        ("Matched L1 offline DB suffix rule: ", "命中 L1 离线后缀库："),
        ("Matched L1 offline DB exact rule: ", "命中 L1 离线精确库："),
        ("Mainland China institutional TLD: ", "大陆机构顶级域："),
        ("Explicit China Mainland localized service: ", "大陆专属本地化服务："),
        ("Mainland China ccTLD: ", "中国大陆国家顶级域："),
        ("Non-Mainland ccTLD: ", "非大陆地区顶级域："),
        ("Cross-border / global CDN grey-zone suffix: ", "跨国灰区保护名单："),
        ("Protected overseas domain suffix: ", "强海外保护名单："),
        ("Domestic CDN / infrastructure suffix: ", "国内云 / CDN 基础设施："),
        ("Dominated by overseas app processes ", "海外应用进程主导 "),
        ("Initiated by dedicated CN app(s): ", "国产专用应用发起："),
        ("Exclusively hit by CN super-app(s) ", "国产超级应用高纯度独占 "),
        ("Public IP literal ", "公网 IP 直连 "),
        ("; cannot emit DOMAIN-SUFFIX", "（不可生成域名后缀规则）"),
    ]
    for src, dst in replacements:
        body = body.replace(src, dst)
    return layer, body


def _render_benchmark_sparkline(report: AuditReport) -> str:
    points = list(reversed(report.benchmarks[:10]))
    if len(points) < 2:
        return ""
    values = [p.benchmark_ns for p in points if p.benchmark_ns > 0]
    if len(values) < 2:
        return ""

    w, h, pad = 92, 26, 3
    vmin, vmax = min(values), max(values)
    span = max(1, vmax - vmin)
    coords: list[str] = []
    for idx, val in enumerate(values):
        x = pad + (w - 2 * pad) * (idx / (len(values) - 1))
        y = h - pad - (h - 2 * pad) * ((val - vmin) / span)
        coords.append(f"{x:.1f},{y:.1f}")
    last_x, last_y = coords[-1].split(",")
    return (
        f'<svg class="spark" width="{w}" height="{h}" viewBox="0 0 {w} {h}" aria-hidden="true">'
        f'<polyline fill="none" stroke="currentColor" stroke-width="1.5" '
        f'stroke-linecap="round" stroke-linejoin="round" points="{" ".join(coords)}" />'
        f'<circle cx="{last_x}" cy="{last_y}" r="2.2" fill="currentColor" />'
        f"</svg>"
    )


def render_static_html_report(report: AuditReport) -> str:
    """Render a refined, zero-CDN standalone single-file HTML report."""
    counts = {c: 0 for c in Classification}
    traffic_by_cls = {c: 0 for c in Classification}
    for rec in report.recommendations:
        counts[rec.classification] += 1
        traffic_by_cls[rec.classification] += rec.total_bytes

    confirmed_bytes = traffic_by_cls[Classification.CONFIRMED_CN]
    review_count = counts[Classification.PROBED_CN] + counts[Classification.LIKELY_CN]
    review_bytes = (
        traffic_by_cls[Classification.PROBED_CN] + traffic_by_cls[Classification.LIKELY_CN]
    )
    total_final_bytes = max(1, sum(r.total_bytes for r in report.recommendations))
    max_row_bytes = max((r.total_bytes for r in report.recommendations), default=1) or 1

    # Latest benchmark & delta
    latest_profile = ""
    latest_device = ""
    bench_main = "—"
    bench_sub = "暂无采样"
    bench_delta_html = ""
    if report.benchmarks:
        latest = report.benchmarks[0]
        latest_profile = latest.profile_name
        latest_device = latest.device_name
        bench_main, bench_sub = _fmt_ns_short(latest.benchmark_ns)
        if len(report.benchmarks) >= 2:
            prev = report.benchmarks[1]
            diff = latest.benchmark_ns - prev.benchmark_ns
            pct = (diff / prev.benchmark_ns * 100.0) if prev.benchmark_ns > 0 else 0.0
            sign = "+" if diff >= 0 else ""
            delta_cls = "delta-up" if diff > 0 else "delta-down"
            bench_delta_html = f'<span class="delta {delta_cls}">{sign}{pct:.1f}%</span>'
    sparkline_svg = _render_benchmark_sparkline(report)

    # Stacked category proportion bar (by traffic)
    bar_segments_spec = [
        (Classification.CONFIRMED_CN, "confirmed", "确认国内"),
        (Classification.PROBED_CN, "probed", "探测国内"),
        (Classification.LIKELY_CN, "likely", "疑似国内"),
        (Classification.GREY_ZONE, "grey", "灰区保护"),
        (Classification.OVERSEAS, "overseas", "海外"),
        (Classification.UNKNOWN, "unknown", "未知"),
    ]
    bar_segments: list[str] = []
    for cls_enum, slug, label in bar_segments_spec:
        b = traffic_by_cls[cls_enum]
        if b <= 0:
            continue
        pct = b / total_final_bytes * 100.0
        bar_segments.append(
            f'<div class="seg seg-{slug}" style="width:{pct:.2f}%" '
            f'title="{html.escape(label)}: {_fmt_bytes(b)} ({pct:.1f}%)"></div>'
        )

    # Build interactive candidate rows + JSON metadata for live rule generator
    rows_html: list[str] = []
    selectable_rules_payload: list[dict[str, object]] = []
    for idx, rec in enumerate(report.recommendations):
        cls_val = rec.classification.value
        cls_label, cls_slug = _CLASS_META[rec.classification]
        layer, reason_text = _localize_reason(rec)

        can_select = (
            rec.rule_kind != RuleSuggestionKind.NONE
            and bool(rec.rule_target)
            and rec.classification
            in (Classification.CONFIRMED_CN, Classification.PROBED_CN, Classification.LIKELY_CN)
        )
        default_checked = rec.auto_direct

        if can_select:
            selectable_rules_payload.append(
                {
                    "id": idx,
                    "group": rec.group_key,
                    "cls": cls_val,
                    "kind": rec.rule_kind.value,
                    "target": rec.rule_target,
                    "checked": default_checked,
                    "conflict": rec.has_conflict,
                    "conflictNote": rec.conflict_note,
                    "hits": rec.request_count,
                }
            )
            checkbox_cell = (
                f'<label class="chk-wrap" title="勾选以纳入右侧规则片段">'
                f'<input type="checkbox" class="rule-chk" data-id="{idx}" '
                f'{"checked" if default_checked else ""} />'
                f"</label>"
            )
        else:
            checkbox_cell = '<span class="chk-placeholder" aria-hidden="true">·</span>'

        # Process chips (clean compact format)
        if rec.top_processes:
            proc_chips = "".join(
                f'<span class="proc-chip">{html.escape(p)}<span class="proc-n">{_fmt_compact_int(c)}</span></span>'
                for p, c in rec.top_processes[:3]
            )
        else:
            proc_chips = '<span class="muted">—</span>'

        # Subdomain detail toggle when multiple subdomains exist
        sub_badge = ""
        if rec.subdomain_count > 1:
            sub_list = ", ".join(rec.hostnames[:8]) + (
                f" 等 {rec.subdomain_count} 个" if rec.subdomain_count > 8 else ""
            )
            sub_badge = (
                f'<span class="sub-count" title="{html.escape(sub_list)}">'
                f"+{rec.subdomain_count} 子域</span>"
            )

        conflict_badge = (
            '<span class="conflict-tag" title="同根域存在非大陆兄弟子域，已安全降级为子域规则">冲突已隔离</span>'
            if rec.has_conflict
            else ""
        )

        bar_pct = min(100.0, (rec.total_bytes / max_row_bytes) * 100.0)
        search_blob = (
            f"{rec.group_key} {' '.join(rec.hostnames)} "
            f"{' '.join(p for p, _ in rec.top_processes)} {reason_text} {cls_val} {cls_label}"
        ).lower()

        rows_html.append(
            f'<tr class="cand-row" data-cls="{html.escape(cls_val)}" '
            f'data-q="{html.escape(search_blob)}" '
            f'data-hits="{rec.request_count}" data-bytes="{rec.total_bytes}" '
            f'data-conf="{rec.confidence:.4f}" data-host="{html.escape(rec.group_key)}">'
            f'<td class="col-chk">{checkbox_cell}</td>'
            f'<td class="col-host">'
            f'<div class="host-main"><span class="mono host-name">{html.escape(rec.group_key)}</span>'
            f"{sub_badge}{conflict_badge}</div>"
            f'<div class="host-reason"><span class="layer-tag">{html.escape(layer)}</span>'
            f"<span>{html.escape(reason_text)}</span></div>"
            f"</td>"
            f'<td class="col-cls"><span class="tag tag-{cls_slug}">'
            f'<span class="dot dot-{cls_slug}"></span>{html.escape(cls_label)}</span></td>'
            f'<td class="col-num mono">{rec.request_count:,}</td>'
            f'<td class="col-bytes">'
            f'<div class="bytes-val mono">{html.escape(_fmt_bytes(rec.total_bytes))}</div>'
            f'<div class="bytes-track"><div class="bytes-fill fill-{cls_slug}" style="width:{bar_pct:.1f}%"></div></div>'
            f"</td>"
            f'<td class="col-proc"><div class="proc-list">{proc_chips}</div></td>'
            f"</tr>"
        )

    # Top 15 rules with proportion bars
    max_rule_hits = max((r.total_hits for r in report.top_rules[:15]), default=1) or 1
    total_rule_hits = max(1, sum(r.total_hits for r in report.top_rules))
    top_rules_html_list: list[str] = []
    for idx, rule in enumerate(report.top_rules[:15], start=1):
        rtype, short_title, full_detail = _parse_rule_display(rule.rule_text)
        pct_max = min(100.0, rule.total_hits / max_rule_hits * 100.0)
        pct_total = rule.total_hits / total_rule_hits * 100.0
        top_rules_html_list.append(
            f"<tr>"
            f'<td class="col-rank mono muted">{idx:02d}</td>'
            f'<td class="col-rtype"><span class="rtype">{html.escape(rtype)}</span></td>'
            f"<td>"
            f'<div class="rule-title mono" title="{html.escape(full_detail)}">{html.escape(short_title)}</div>'
            f'<div class="rule-sub mono">{html.escape(full_detail)}</div>'
            f"</td>"
            f'<td class="col-rule-bar">'
            f'<div class="rule-stat"><span class="mono">{rule.total_hits:,}</span>'
            f'<span class="muted mono">{pct_total:.1f}%</span></div>'
            f'<div class="bytes-track"><div class="bytes-fill fill-rule" style="width:{pct_max:.1f}%"></div></div>'
            f"</td>"
            f"</tr>"
        )

    # 0-hit zombie rules
    zombie_items_html: list[str] = []
    for z in report.zombie_rules:
        rtype, short_title, full_detail = _parse_rule_display(z.rule_text)
        zombie_items_html.append(
            f'<div class="zombie-item" title="{html.escape(full_detail)}">'
            f'<span class="rtype">{html.escape(rtype)}</span>'
            f'<span class="mono zombie-name">{html.escape(short_title)}</span>'
            f"</div>"
        )

    # Anomalies
    anomalies_html_list: list[str] = []
    for a in report.anomalies:
        anomalies_html_list.append(
            f"<tr>"
            f'<td class="mono">{html.escape(a.hostname)}</td>'
            f'<td><span class="proc-chip">{html.escape(a.process)}</span></td>'
            f'<td class="mono muted">{html.escape(a.policy)}</td>'
            f'<td class="col-num mono fail-num">{a.fail_count:,}</td>'
            f'<td class="muted">{html.escape(a.last_remark or "—")}</td>'
            f"</tr>"
        )

    context_meta = " · ".join(
        part
        for part in [
            f"{latest_profile} @ {latest_device}" if (latest_profile or latest_device) else "",
            f"窗口 {report.days} 天",
            f"L1 库 {report.cn_db_entries:,} 条",
            f"生成于 {report.generated_at}",
        ]
        if part
    )

    rules_json = json.dumps(selectable_rules_payload, ensure_ascii=False)

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SurgeLens · 分流审计报告</title>
<style>
  :root {{
    color-scheme: light dark;
    --bg: #f6f6f4;
    --surface: #ffffff;
    --surface-subtle: #fafaf8;
    --surface-hover: #f3f3ef;
    --border: rgba(24, 24, 27, 0.09);
    --border-strong: rgba(24, 24, 27, 0.16);
    --text: #18181b;
    --text-2: #52525b;
    --text-3: #8c8c96;
    --ink-accent: #18181b;
    --code-bg: #f4f4f1;
    --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.03), 0 1px 1px rgba(0, 0, 0, 0.02);

    --c-confirmed: #15803d; --bg-confirmed: #effaf3; --bd-confirmed: rgba(21, 128, 61, 0.22);
    --c-probed: #0f766e;    --bg-probed: #eefbf9;    --bd-probed: rgba(15, 118, 110, 0.22);
    --c-likely: #b45309;    --bg-likely: #fef9ec;    --bd-likely: rgba(180, 83, 9, 0.24);
    --c-grey: #4338ca;      --bg-grey: #f0f2ff;      --bd-grey: rgba(67, 56, 202, 0.20);
    --c-overseas: #52525b;  --bg-overseas: #f4f4f5;  --bd-overseas: rgba(82, 82, 91, 0.18);
    --c-unknown: #71717a;   --bg-unknown: #f7f7f8;   --bd-unknown: rgba(113, 113, 122, 0.16);
    --c-danger: #be123c;
  }}

  :root[data-theme="dark"] {{
    --bg: #111113;
    --surface: #18181b;
    --surface-subtle: #141417;
    --surface-hover: #1f1f23;
    --border: rgba(255, 255, 255, 0.08);
    --border-strong: rgba(255, 255, 255, 0.15);
    --text: #f4f4f5;
    --text-2: #a1a1aa;
    --text-3: #71717a;
    --ink-accent: #fafafa;
    --code-bg: #111113;
    --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);

    --c-confirmed: #4ade80; --bg-confirmed: rgba(34, 197, 94, 0.11);  --bd-confirmed: rgba(74, 222, 128, 0.22);
    --c-probed: #2dd4bf;    --bg-probed: rgba(45, 212, 191, 0.11);    --bd-probed: rgba(45, 212, 191, 0.22);
    --c-likely: #fbbf24;    --bg-likely: rgba(251, 191, 36, 0.11);    --bd-likely: rgba(251, 191, 36, 0.24);
    --c-grey: #a5b4fc;      --bg-grey: rgba(129, 140, 248, 0.12);     --bd-grey: rgba(165, 180, 252, 0.22);
    --c-overseas: #d4d4d8;  --bg-overseas: rgba(161, 161, 170, 0.11); --bd-overseas: rgba(212, 212, 216, 0.18);
    --c-unknown: #a1a1aa;   --bg-unknown: rgba(113, 113, 122, 0.12);  --bd-unknown: rgba(161, 161, 170, 0.16);
    --c-danger: #fb7185;
  }}

  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme="light"]) {{
      --bg: #111113;
      --surface: #18181b;
      --surface-subtle: #141417;
      --surface-hover: #1f1f23;
      --border: rgba(255, 255, 255, 0.08);
      --border-strong: rgba(255, 255, 255, 0.15);
      --text: #f4f4f5;
      --text-2: #a1a1aa;
      --text-3: #71717a;
      --ink-accent: #fafafa;
      --code-bg: #111113;
      --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);

      --c-confirmed: #4ade80; --bg-confirmed: rgba(34, 197, 94, 0.11);  --bd-confirmed: rgba(74, 222, 128, 0.22);
      --c-probed: #2dd4bf;    --bg-probed: rgba(45, 212, 191, 0.11);    --bd-probed: rgba(45, 212, 191, 0.22);
      --c-likely: #fbbf24;    --bg-likely: rgba(251, 191, 36, 0.11);    --bd-likely: rgba(251, 191, 36, 0.24);
      --c-grey: #a5b4fc;      --bg-grey: rgba(129, 140, 248, 0.12);     --bd-grey: rgba(165, 180, 252, 0.22);
      --c-overseas: #d4d4d8;  --bg-overseas: rgba(161, 161, 170, 0.11); --bd-overseas: rgba(212, 212, 216, 0.18);
      --c-unknown: #a1a1aa;   --bg-unknown: rgba(113, 113, 122, 0.12);  --bd-unknown: rgba(161, 161, 170, 0.16);
      --c-danger: #fb7185;
    }}
  }}

  * {{ box-sizing: border-box; }}
  html {{ scroll-behavior: smooth; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Helvetica Neue", sans-serif;
    font-size: 13px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}

  .mono {{
    font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-variant-numeric: tabular-nums;
  }}
  .muted {{ color: var(--text-3); }}

  /* Top sticky chrome */
  .topbar {{
    position: sticky;
    top: 0;
    z-index: 30;
    backdrop-filter: saturate(180%) blur(14px);
    -webkit-backdrop-filter: saturate(180%) blur(14px);
    background: color-mix(in srgb, var(--bg) 82%, transparent);
    border-bottom: 1px solid var(--border);
  }}
  .topbar-inner {{
    max-width: 1360px;
    margin: 0 auto;
    padding: 12px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }}
  .brand {{
    display: flex;
    align-items: baseline;
    gap: 12px;
    min-width: 0;
  }}
  .brand h1 {{
    margin: 0;
    font-size: 15px;
    font-weight: 650;
    letter-spacing: -0.02em;
    white-space: nowrap;
  }}
  .brand-meta {{
    font-size: 12px;
    color: var(--text-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}
  .top-actions {{
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }}
  .nav-links {{
    display: flex;
    gap: 2px;
    margin-right: 6px;
  }}
  .nav-links a {{
    color: var(--text-2);
    text-decoration: none;
    font-size: 12px;
    padding: 4px 9px;
    border-radius: 6px;
    transition: background 0.12s, color 0.12s;
  }}
  .nav-links a:hover {{
    background: var(--surface-hover);
    color: var(--text);
  }}
  .status-pill {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--text-2);
    background: var(--surface);
    border: 1px solid var(--border);
    padding: 3px 9px;
    border-radius: 999px;
  }}
  .status-dot {{
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--c-confirmed);
  }}
  .icon-btn {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    height: 28px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text-2);
    cursor: pointer;
    font-size: 13px;
    transition: border-color 0.12s, color 0.12s;
  }}
  .icon-btn:hover {{
    border-color: var(--border-strong);
    color: var(--text);
  }}

  /* Main container */
  .page {{
    max-width: 1360px;
    margin: 0 auto;
    padding: 20px 24px 64px;
  }}

  /* Segmented Telemetry Strip */
  .telemetry {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    box-shadow: var(--shadow-sm);
    overflow: hidden;
    margin-bottom: 20px;
  }}
  .telemetry-grid {{
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
  }}
  .metric {{
    padding: 14px 18px;
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }}
  .metric:last-child {{ border-right: none; }}
  .metric-k {{
    font-size: 11px;
    color: var(--text-3);
    font-weight: 500;
    letter-spacing: 0.01em;
  }}
  .metric-v-row {{
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
  }}
  .metric-v {{
    font-size: 21px;
    font-weight: 650;
    letter-spacing: -0.025em;
    line-height: 1.2;
  }}
  .metric-sub {{
    font-size: 11.5px;
    color: var(--text-2);
  }}
  .v-confirmed {{ color: var(--c-confirmed); }}
  .v-likely {{ color: var(--c-likely); }}
  .v-grey {{ color: var(--c-grey); }}
  .delta {{
    font-size: 11px;
    font-weight: 550;
    padding: 1px 5px;
    border-radius: 4px;
  }}
  .delta-up {{ color: var(--c-likely); background: var(--bg-likely); }}
  .delta-down {{ color: var(--c-confirmed); background: var(--bg-confirmed); }}
  .spark {{ color: var(--text-2); flex-shrink: 0; }}

  /* Hairline Traffic Breakdown Strip */
  .dist-bar {{
    display: flex;
    height: 4px;
    width: 100%;
    background: var(--surface-subtle);
    border-top: 1px solid var(--border);
  }}
  .seg {{ height: 100%; transition: opacity 0.15s; }}
  .seg-confirmed {{ background: var(--c-confirmed); }}
  .seg-probed {{ background: var(--c-probed); }}
  .seg-likely {{ background: var(--c-likely); }}
  .seg-grey {{ background: var(--c-grey); }}
  .seg-overseas {{ background: var(--text-3); }}
  .seg-unknown {{ background: var(--border-strong); }}

  /* Primary 2-column workspace: Candidates + Sticky Live Rule Builder */
  .workspace {{
    display: grid;
    grid-template-columns: minmax(0, 1fr) 360px;
    gap: 18px;
    align-items: start;
    margin-bottom: 28px;
  }}

  .panel {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    box-shadow: var(--shadow-sm);
    overflow: hidden;
  }}
  .panel-head {{
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }}
  .panel-title {{
    margin: 0;
    font-size: 13.5px;
    font-weight: 600;
    letter-spacing: -0.01em;
    display: flex;
    align-items: center;
    gap: 8px;
  }}
  .count-pill {{
    font-size: 11px;
    font-weight: 500;
    color: var(--text-3);
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    padding: 0 6px;
    border-radius: 999px;
  }}

  /* Filter toolbar */
  .toolbar {{
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--surface-subtle);
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }}
  .seg-tabs {{
    display: inline-flex;
    flex-wrap: wrap;
    gap: 4px;
  }}
  .tab {{
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-2);
    font-size: 12px;
    font-weight: 500;
    padding: 4px 9px;
    border-radius: 6px;
    cursor: pointer;
    transition: all 0.12s;
  }}
  .tab:hover {{ background: var(--surface-hover); color: var(--text); }}
  .tab.active {{
    background: var(--surface);
    color: var(--text);
    border-color: var(--border-strong);
    box-shadow: 0 1px 1px rgba(0, 0, 0, 0.03);
  }}
  .tab .tn {{
    margin-left: 4px;
    font-size: 11px;
    color: var(--text-3);
  }}
  .search-box {{
    margin-left: auto;
    position: relative;
  }}
  .search-box input {{
    width: 210px;
    padding: 5px 10px;
    font-size: 12px;
    color: var(--text);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    outline: none;
    transition: border-color 0.12s;
  }}
  .search-box input:focus {{ border-color: var(--border-strong); }}
  .search-box input::placeholder {{ color: var(--text-3); }}

  /* Tables */
  .table-scroll {{ overflow-x: auto; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    table-layout: auto;
  }}
  th {{
    font-size: 11px;
    font-weight: 550;
    color: var(--text-3);
    text-align: left;
    padding: 8px 12px;
    border-bottom: 1px solid var(--border);
    background: var(--surface);
    white-space: nowrap;
    user-select: none;
  }}
  th.sortable {{ cursor: pointer; }}
  th.sortable:hover {{ color: var(--text); }}
  th.sort-asc::after {{ content: " ↑"; color: var(--text); }}
  th.sort-desc::after {{ content: " ↓"; color: var(--text); }}
  td {{
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
  }}
  tbody tr:last-child td {{ border-bottom: none; }}
  tbody tr.cand-row:hover {{ background: var(--surface-hover); }}

  .col-chk {{ width: 34px; text-align: center; padding-right: 4px; }}
  .col-num {{ text-align: right; white-space: nowrap; }}
  .col-cls {{ width: 96px; white-space: nowrap; }}
  .col-bytes {{ width: 118px; text-align: right; white-space: nowrap; }}
  .col-proc {{ max-width: 220px; }}
  .col-rank {{ width: 38px; text-align: right; }}
  .col-rtype {{ width: 104px; white-space: nowrap; }}
  .col-rule-bar {{ width: 150px; }}

  .chk-wrap {{ display: inline-flex; cursor: pointer; padding: 2px; }}
  .rule-chk {{
    width: 14px;
    height: 14px;
    accent-color: var(--ink-accent);
    cursor: pointer;
    margin: 0;
  }}
  .chk-placeholder {{ color: var(--text-3); font-size: 14px; }}

  .host-main {{
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }}
  .host-name {{
    font-size: 12.5px;
    font-weight: 550;
    color: var(--text);
  }}
  .host-reason {{
    margin-top: 2px;
    font-size: 11.5px;
    color: var(--text-2);
    display: flex;
    align-items: center;
    gap: 6px;
  }}
  .layer-tag {{
    font-family: "SF Mono", ui-monospace, monospace;
    font-size: 10px;
    font-weight: 600;
    color: var(--text-3);
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 0 4px;
    line-height: 1.5;
    flex-shrink: 0;
  }}
  .sub-count {{
    font-size: 10.5px;
    color: var(--text-2);
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 0 5px;
    cursor: help;
  }}
  .conflict-tag {{
    font-size: 10.5px;
    color: var(--c-likely);
    background: var(--bg-likely);
    border: 1px solid var(--bd-likely);
    border-radius: 4px;
    padding: 0 5px;
  }}

  /* Restrained editorial tags */
  .tag {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 550;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid transparent;
  }}
  .dot {{ width: 5px; height: 5px; border-radius: 50%; }}
  .tag-confirmed {{ color: var(--c-confirmed); background: var(--bg-confirmed); border-color: var(--bd-confirmed); }}
  .dot-confirmed {{ background: var(--c-confirmed); }}
  .tag-probed {{ color: var(--c-probed); background: var(--bg-probed); border-color: var(--bd-probed); }}
  .dot-probed {{ background: var(--c-probed); }}
  .tag-likely {{ color: var(--c-likely); background: var(--bg-likely); border-color: var(--bd-likely); }}
  .dot-likely {{ background: var(--c-likely); }}
  .tag-grey {{ color: var(--c-grey); background: var(--bg-grey); border-color: var(--bd-grey); }}
  .dot-grey {{ background: var(--c-grey); }}
  .tag-overseas {{ color: var(--c-overseas); background: var(--bg-overseas); border-color: var(--bd-overseas); }}
  .dot-overseas {{ background: var(--c-overseas); }}
  .tag-unknown {{ color: var(--c-unknown); background: var(--bg-unknown); border-color: var(--bd-unknown); }}
  .dot-unknown {{ background: var(--c-unknown); }}

  /* Subtle traffic bars */
  .bytes-val {{ font-size: 12px; color: var(--text); }}
  .bytes-track {{
    margin-top: 4px;
    height: 3px;
    width: 100%;
    background: var(--border);
    border-radius: 2px;
    overflow: hidden;
  }}
  .bytes-fill {{ height: 100%; border-radius: 2px; }}
  .fill-confirmed {{ background: var(--c-confirmed); }}
  .fill-probed {{ background: var(--c-probed); }}
  .fill-likely {{ background: var(--c-likely); }}
  .fill-grey {{ background: var(--c-grey); }}
  .fill-overseas {{ background: var(--text-3); }}
  .fill-unknown {{ background: var(--text-3); opacity: 0.55; }}
  .fill-rule {{ background: var(--text-2); }}

  /* Process chips */
  .proc-list {{ display: flex; flex-wrap: wrap; gap: 4px; }}
  .proc-chip {{
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    color: var(--text-2);
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 1px 6px;
    white-space: nowrap;
  }}
  .proc-n {{
    font-family: "SF Mono", ui-monospace, monospace;
    font-size: 10px;
    color: var(--text-3);
  }}

  /* Sticky Right Sidebar: Live Surge Rule Builder */
  .rule-drawer {{
    position: sticky;
    top: 66px;
  }}
  .drawer-controls {{
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--surface-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 11.5px;
    color: var(--text-2);
  }}
  .toggle-label {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
  }}
  .quick-links {{
    display: inline-flex;
    gap: 8px;
  }}
  .link-btn {{
    border: none;
    background: none;
    padding: 0;
    font-size: 11.5px;
    color: var(--text-2);
    cursor: pointer;
    text-decoration: underline;
    text-decoration-color: var(--border-strong);
    text-underline-offset: 2px;
  }}
  .link-btn:hover {{ color: var(--text); }}

  .code-wrap {{
    padding: 12px 14px;
    background: var(--code-bg);
    max-height: 440px;
    overflow: auto;
  }}
  pre.rules-pre {{
    margin: 0;
    font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11.5px;
    line-height: 1.65;
    color: var(--text);
    white-space: pre;
  }}
  .drawer-foot {{
    padding: 12px 14px;
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }}
  .btn-primary {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    background: var(--ink-accent);
    color: var(--bg);
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 12px;
    font-weight: 550;
    cursor: pointer;
    transition: opacity 0.12s;
  }}
  .btn-primary:hover {{ opacity: 0.88; }}
  .btn-primary:disabled {{ opacity: 0.35; cursor: not-allowed; }}
  .copy-hint {{ font-size: 11px; color: var(--text-3); }}

  /* Secondary 2-column grid for Rule Performance & Zombies/Anomalies */
  .secondary-grid {{
    display: grid;
    grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr);
    gap: 18px;
    align-items: start;
  }}
  .stack {{ display: flex; flex-direction: column; gap: 18px; }}

  .rtype {{
    display: inline-block;
    font-family: "SF Mono", ui-monospace, monospace;
    font-size: 10px;
    font-weight: 600;
    color: var(--text-2);
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 1px 6px;
  }}
  .rule-title {{ font-size: 12px; font-weight: 550; color: var(--text); }}
  .rule-sub {{
    font-size: 11px;
    color: var(--text-3);
    max-width: 440px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}
  .rule-stat {{
    display: flex;
    justify-content: space-between;
    font-size: 11.5px;
  }}

  /* Zombie list */
  .zombie-grid {{
    padding: 12px 14px;
    display: grid;
    grid-template-columns: 1fr;
    gap: 6px;
    max-height: 340px;
    overflow-y: auto;
  }}
  .zombie-item {{
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 8px;
    border-radius: 6px;
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    min-width: 0;
  }}
  .zombie-name {{
    font-size: 11.5px;
    color: var(--text);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}
  .fail-num {{ color: var(--c-danger); font-weight: 600; }}

  .empty-state {{
    padding: 28px 16px;
    text-align: center;
    color: var(--text-3);
    font-size: 12px;
  }}

  /* Subtle floating toast */
  .toast {{
    position: fixed;
    right: 24px;
    bottom: 24px;
    background: var(--ink-accent);
    color: var(--bg);
    padding: 8px 14px;
    border-radius: 8px;
    font-size: 12px;
    font-weight: 500;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.18);
    opacity: 0;
    transform: translateY(8px);
    pointer-events: none;
    transition: opacity 0.18s, transform 0.18s;
    z-index: 60;
  }}
  .toast.show {{ opacity: 1; transform: translateY(0); }}

  /* Responsive */
  @media (max-width: 1100px) {{
    .workspace {{ grid-template-columns: 1fr; }}
    .rule-drawer {{ position: static; }}
    .secondary-grid {{ grid-template-columns: 1fr; }}
  }}
  @media (max-width: 780px) {{
    .telemetry-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .metric {{ border-bottom: 1px solid var(--border); }}
    .nav-links {{ display: none; }}
    .topbar-inner, .page {{ padding-left: 14px; padding-right: 14px; }}
  }}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <h1>SurgeLens</h1>
      <span class="brand-meta mono">{html.escape(context_meta)}</span>
    </div>
    <div class="top-actions">
      <nav class="nav-links" aria-label="报告导航">
        <a href="#sec-candidates">漏网候选</a>
        <a href="#sec-rules">规则性能</a>
        <a href="#sec-zombies">僵尸规则</a>
        <a href="#sec-anomalies">异常请求</a>
      </nav>
      <span class="status-pill">
        <span class="status-dot"></span>
        {'L4 按需探测' if report.probe_enabled else '离线 · 0 DNS 泄露'}
      </span>
      <button class="icon-btn" id="theme-btn" title="切换浅色 / 深色主题" aria-label="切换主题">◐</button>
    </div>
  </div>
</header>

<main class="page">
  <section class="telemetry" aria-label="核心指标">
    <div class="telemetry-grid">
      <div class="metric">
        <span class="metric-k">确认漏网国内站</span>
        <div class="metric-v-row">
          <span class="metric-v mono v-confirmed">{counts[Classification.CONFIRMED_CN]}</span>
        </div>
        <span class="metric-sub mono">可收回直连流量 {_fmt_bytes(confirmed_bytes)}</span>
      </div>
      <div class="metric">
        <span class="metric-k">疑似 / 探测待复核</span>
        <div class="metric-v-row">
          <span class="metric-v mono v-likely">{review_count}</span>
        </div>
        <span class="metric-sub mono">涉及流量 {_fmt_bytes(review_bytes)}</span>
      </div>
      <div class="metric">
        <span class="metric-k">跨国灰区已保护</span>
        <div class="metric-v-row">
          <span class="metric-v mono v-grey">{counts[Classification.GREY_ZONE]}</span>
        </div>
        <span class="metric-sub">自动拦截误直连</span>
      </div>
      <div class="metric">
        <span class="metric-k">规则集匹配耗时</span>
        <div class="metric-v-row">
          <span class="metric-v mono">{html.escape(bench_main)}</span>
          {sparkline_svg}
        </div>
        <span class="metric-sub mono">{html.escape(bench_sub)} {bench_delta_html}</span>
      </div>
      <div class="metric">
        <span class="metric-k">窗口内 0 命中规则</span>
        <div class="metric-v-row">
          <span class="metric-v mono">{len(report.zombie_rules)}</span>
        </div>
        <span class="metric-sub">已排除 FINAL · 可评估精简</span>
      </div>
    </div>
    <div class="dist-bar" title="FINAL 流量分类占比">{"".join(bar_segments)}</div>
  </section>

  <section class="workspace" id="sec-candidates">
    <div class="panel">
      <div class="panel-head">
        <h2 class="panel-title">
          FINAL 漏网域名审计
          <span class="count-pill mono" id="visible-count">{len(report.recommendations)}</span>
        </h2>
        <span class="muted" style="font-size:11.5px;">点击表头可排序 · 勾选左侧复选框动态生成直连规则</span>
      </div>
      <div class="toolbar">
        <div class="seg-tabs" role="tablist">
          <button class="tab active" data-filter="ALL">全部<span class="tn mono">{len(report.recommendations)}</span></button>
          <button class="tab" data-filter="CONFIRMED_CN">确认国内<span class="tn mono">{counts[Classification.CONFIRMED_CN]}</span></button>
          <button class="tab" data-filter="LIKELY_CN">疑似<span class="tn mono">{counts[Classification.LIKELY_CN]}</span></button>
          <button class="tab" data-filter="PROBED_CN">探测<span class="tn mono">{counts[Classification.PROBED_CN]}</span></button>
          <button class="tab" data-filter="GREY_ZONE">灰区<span class="tn mono">{counts[Classification.GREY_ZONE]}</span></button>
          <button class="tab" data-filter="OVERSEAS">海外<span class="tn mono">{counts[Classification.OVERSEAS]}</span></button>
          <button class="tab" data-filter="UNKNOWN">未知<span class="tn mono">{counts[Classification.UNKNOWN]}</span></button>
        </div>
        <div class="search-box">
          <input id="search" type="search" placeholder="搜索域名、进程或依据 ( / )..." />
        </div>
      </div>
      <div class="table-scroll">
        <table id="cand-table">
          <thead>
            <tr>
              <th class="col-chk" title="勾选纳入规则建议">选</th>
              <th class="sortable" data-sort="host">根域 / 判定依据</th>
              <th class="col-cls">分类</th>
              <th class="col-num sortable" data-sort="hits">请求数</th>
              <th class="col-bytes sortable" data-sort="bytes">流量</th>
              <th class="col-proc">主要进程</th>
            </tr>
          </thead>
          <tbody>
            {"".join(rows_html) or '<tr><td colspan="6" class="empty-state">当前统计窗口内暂无达到阈值的 FINAL 域名</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <aside class="panel rule-drawer" aria-label="规则建议生成器">
      <div class="panel-head">
        <h2 class="panel-title">
          Surge 规则建议
          <span class="count-pill mono" id="selected-count">0</span>
        </h2>
        <div class="quick-links">
          <button class="link-btn" id="btn-sel-confirmed">仅选确认</button>
          <button class="link-btn" id="btn-sel-all-cn">全选国内</button>
          <button class="link-btn" id="btn-sel-none">清空</button>
        </div>
      </div>
      <div class="drawer-controls">
        <label class="toggle-label">
          <input type="checkbox" id="opt-extended" checked />
          <span class="mono">extended-matching</span>
        </label>
        <span class="muted">仅人工确认后粘贴</span>
      </div>
      <div class="code-wrap">
        <pre class="rules-pre" id="rules-output"></pre>
      </div>
      <div class="drawer-foot">
        <span class="copy-hint">不会修改 surge.conf</span>
        <button class="btn-primary" id="btn-copy">复制规则</button>
      </div>
    </aside>
  </section>

  <section class="secondary-grid">
    <div class="panel" id="sec-rules">
      <div class="panel-head">
        <h2 class="panel-title">
          高频命中规则 Top 15
          <span class="count-pill mono">{len(report.top_rules)}</span>
        </h2>
        <span class="muted" style="font-size:11.5px;">高频规则可考虑前置以降低平均匹配耗时</span>
      </div>
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th class="col-rank">#</th>
              <th class="col-rtype">类型</th>
              <th>规则</th>
              <th class="col-rule-bar">累计命中 / 占比</th>
            </tr>
          </thead>
          <tbody>
            {"".join(top_rules_html_list) or '<tr><td colspan="4" class="empty-state">暂无规则命中统计记录</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    <div class="stack">
      <div class="panel" id="sec-zombies">
        <div class="panel-head">
          <h2 class="panel-title">
            窗口内 0 命中僵尸规则
            <span class="count-pill mono">{len(report.zombie_rules)}</span>
          </h2>
          <span class="muted" style="font-size:11.5px;">已排除 FINAL</span>
        </div>
        {('<div class="zombie-grid">' + "".join(zombie_items_html) + '</div>') if zombie_items_html else '<div class="empty-state">未发现 0 命中规则</div>'}
      </div>

      <div class="panel" id="sec-anomalies">
        <div class="panel-head">
          <h2 class="panel-title">
            异常失败 / 超时请求 Top 10
            <span class="count-pill mono">{len(report.anomalies)}</span>
          </h2>
          <span class="muted" style="font-size:11.5px;">已排除 REJECT 广告拦截</span>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr>
                <th>域名</th>
                <th>进程</th>
                <th>策略</th>
                <th class="col-num">失败</th>
                <th>备注</th>
              </tr>
            </thead>
            <tbody>
              {"".join(anomalies_html_list) or '<tr><td colspan="5" class="empty-state">统计窗口内无明显异常失败请求</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </section>
</main>

<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script>
(() => {{
  // 1. Theme switcher (respects OS preference by default, persists user override)
  const root = document.documentElement;
  const savedTheme = localStorage.getItem("surgelens-theme");
  if (savedTheme === "light" || savedTheme === "dark") {{
    root.setAttribute("data-theme", savedTheme);
  }}
  document.getElementById("theme-btn").addEventListener("click", () => {{
    const current = root.getAttribute("data-theme") ||
      (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next = current === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    localStorage.setItem("surgelens-theme", next);
  }});

  // 2. Toast helper (no ugly native alert)
  let toastTimer = null;
  function showToast(msg) {{
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2000);
  }}

  // 3. Filtering & Sorting
  let activeFilter = "ALL";
  let sortKey = null;
  let sortDir = -1;
  const tbody = document.querySelector("#cand-table tbody");
  const allRows = Array.from(tbody.querySelectorAll("tr.cand-row"));
  const searchEl = document.getElementById("search");
  const visCountEl = document.getElementById("visible-count");

  function applyFilter() {{
    const q = (searchEl.value || "").trim().toLowerCase();
    let visible = 0;
    for (const tr of allRows) {{
      const clsOk = activeFilter === "ALL" || tr.dataset.cls === activeFilter;
      const qOk = !q || (tr.dataset.q || "").includes(q);
      const show = clsOk && qOk;
      tr.style.display = show ? "" : "none";
      if (show) visible++;
    }}
    visCountEl.textContent = String(visible);
  }}

  document.querySelectorAll(".tab").forEach(btn => {{
    btn.addEventListener("click", () => {{
      document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      activeFilter = btn.dataset.filter;
      applyFilter();
    }});
  }});
  searchEl.addEventListener("input", applyFilter);
  document.addEventListener("keydown", e => {{
    if (e.key === "/" && document.activeElement !== searchEl && !e.metaKey && !e.ctrlKey) {{
      e.preventDefault();
      searchEl.focus();
    }} else if (e.key === "Escape" && document.activeElement === searchEl) {{
      searchEl.value = "";
      searchEl.blur();
      applyFilter();
    }}
  }});

  document.querySelectorAll("#cand-table th.sortable").forEach(th => {{
    th.addEventListener("click", () => {{
      const key = th.dataset.sort;
      if (sortKey === key) {{
        sortDir = -sortDir;
      }} else {{
        sortKey = key;
        sortDir = key === "host" ? 1 : -1;
      }}
      document.querySelectorAll("#cand-table th.sortable").forEach(h => {{
        h.classList.remove("sort-asc", "sort-desc");
      }});
      th.classList.add(sortDir === 1 ? "sort-asc" : "sort-desc");

      allRows.sort((a, b) => {{
        if (key === "host") {{
          return a.dataset.host.localeCompare(b.dataset.host) * sortDir;
        }}
        return (Number(a.dataset[key]) - Number(b.dataset[key])) * sortDir;
      }});
      for (const tr of allRows) tbody.appendChild(tr);
    }});
  }});

  // 4. Interactive Live Surge Rule Builder
  const ruleItems = {rules_json};
  const stateById = new Map(ruleItems.map(item => [item.id, item]));
  const rulesOutEl = document.getElementById("rules-output");
  const selCountEl = document.getElementById("selected-count");
  const optExtended = document.getElementById("opt-extended");
  const btnCopy = document.getElementById("btn-copy");

  function renderRulesBox() {{
    const ext = optExtended.checked;
    const confirmed = [];
    const review = [];
    const seen = new Set();

    for (const item of ruleItems) {{
      if (!item.checked) continue;
      let line = "";
      if (item.kind === "DOMAIN-SUFFIX") {{
        line = `DOMAIN-SUFFIX,${{item.target}},DIRECT${{ext ? ",extended-matching" : ""}}`;
      }} else if (item.kind === "DOMAIN") {{
        line = `DOMAIN,${{item.target}},DIRECT`;
      }}
      if (!line || seen.has(line)) continue;
      seen.add(line);
      if (item.conflict && item.conflictNote) {{
        line += `  # ${{item.conflictNote}}`;
      }}
      if (item.cls === "CONFIRMED_CN") {{
        confirmed.push(line);
      }} else {{
        review.push(line);
      }}
    }}

    const total = confirmed.length + review.length;
    selCountEl.textContent = String(total);
    btnCopy.disabled = total === 0;

    if (total === 0) {{
      rulesOutEl.textContent = "# 在左侧勾选要加入直连的域名\\n# 规则将在此实时生成";
      return;
    }}
    const parts = [];
    if (confirmed.length) {{
      parts.push("# 确认国内站 (CONFIRMED_CN)", ...confirmed);
    }}
    if (review.length) {{
      if (parts.length) parts.push("");
      parts.push("# 人工勾选复核项 (PROBED_CN / LIKELY_CN)", ...review);
    }}
    rulesOutEl.textContent = parts.join("\\n");
  }}

  function syncCheckboxesFromState() {{
    document.querySelectorAll(".rule-chk").forEach(cb => {{
      const item = stateById.get(Number(cb.dataset.id));
      if (item) cb.checked = item.checked;
    }});
    renderRulesBox();
  }}

  document.querySelectorAll(".rule-chk").forEach(cb => {{
    cb.addEventListener("change", () => {{
      const item = stateById.get(Number(cb.dataset.id));
      if (item) {{
        item.checked = cb.checked;
        renderRulesBox();
      }}
    }});
  }});

  optExtended.addEventListener("change", renderRulesBox);
  document.getElementById("btn-sel-confirmed").addEventListener("click", () => {{
    ruleItems.forEach(i => {{ i.checked = i.cls === "CONFIRMED_CN"; }});
    syncCheckboxesFromState();
  }});
  document.getElementById("btn-sel-all-cn").addEventListener("click", () => {{
    ruleItems.forEach(i => {{ i.checked = true; }});
    syncCheckboxesFromState();
  }});
  document.getElementById("btn-sel-none").addEventListener("click", () => {{
    ruleItems.forEach(i => {{ i.checked = false; }});
    syncCheckboxesFromState();
  }});

  btnCopy.addEventListener("click", async () => {{
    const text = rulesOutEl.textContent || "";
    try {{
      await navigator.clipboard.writeText(text);
      showToast(`已复制 ${{selCountEl.textContent}} 条 Surge 规则`);
    }} catch {{
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast(`已复制 ${{selCountEl.textContent}} 条 Surge 规则`);
    }}
  }});

  renderRulesBox();
}})();
</script>
</body>
</html>
"""
