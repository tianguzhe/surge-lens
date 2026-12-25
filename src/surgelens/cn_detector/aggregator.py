"""Root-domain aggregation, mixed-subdomain conflict detection, and safe Surge rule rendering."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Sequence

from surgelens.cn_detector.domain_utils import is_shared_multi_tenant_domain, iter_domain_suffixes
from surgelens.cn_detector.models import (
    AggregatedRecommendation,
    Classification,
    ClassificationResult,
    DomainObservation,
    RuleSuggestionKind,
)

_CN_CLASSES: frozenset[Classification] = frozenset(
    {
        Classification.CONFIRMED_CN,
        Classification.PROBED_CN,
        Classification.LIKELY_CN,
    }
)
_NON_CN_PROTECTED_CLASSES: frozenset[Classification] = frozenset(
    {
        Classification.GREY_ZONE,
        Classification.OVERSEAS,
    }
)
_CLASS_PRIORITY: dict[Classification, int] = {
    Classification.CONFIRMED_CN: 5,
    Classification.PROBED_CN: 4,
    Classification.LIKELY_CN: 3,
    Classification.GREY_ZONE: 2,
    Classification.OVERSEAS: 1,
    Classification.UNKNOWN: 0,
    Classification.LOCAL_OR_SPECIAL: -1,
}


def aggregate_recommendations(
    items: Sequence[tuple[DomainObservation, ClassificationResult]],
    *,
    include_decided: bool = False,
    include_local: bool = False,
    min_hits: int = 1,
) -> list[AggregatedRecommendation]:
    """Aggregate host-level classifications into safe, deduplicated Surge rule recommendations.

    Safety guarantees:
    1. Multi-tenant cloud/PaaS hosts (e.g. `*.aliyuncs.com`, `*.github.io`) are never
       collapsed onto their shared parent suffix.
    2. Mixed-subdomain conflicts under the same root domain (e.g. `cn.example.com` is CN
       while `global.example.com` is OVERSEAS/GREY_ZONE) prevent broad
       `DOMAIN-SUFFIX,example.com,DIRECT` suggestions and downgrade CN children to
       subdomain-safe rules with an explicit conflict warning.
    3. Only `CONFIRMED_CN` groups are marked `auto_direct=True` (per `plan.md` Section 5).
    """
    buckets: dict[str, list[tuple[DomainObservation, ClassificationResult]]] = defaultdict(list)

    for obs, res in items:
        if not include_local and res.classification == Classification.LOCAL_OR_SPECIAL:
            continue
        if not include_decided and res.user_decision is not None:
            continue

        if not res.root_domain or is_shared_multi_tenant_domain(res.hostname) is not None:
            bucket_key = res.hostname or res.raw_host
        else:
            bucket_key = res.root_domain
        buckets[bucket_key].append((obs, res))

    recommendations: list[AggregatedRecommendation] = []
    for bucket_key, entries in buckets.items():
        cn_entries = [e for e in entries if e[1].classification in _CN_CLASSES]
        non_cn_entries = [e for e in entries if e[1].classification in _NON_CN_PROTECTED_CLASSES]

        if cn_entries and non_cn_entries:
            # Mixed-subdomain conflict: split safely so we never over-broaden DIRECT
            conflict_hosts = sorted({e[1].hostname for e in non_cn_entries})
            conflict_note = (
                f"Mixed subdomains under {bucket_key}: non-CN sibling(s) "
                f"{', '.join(conflict_hosts[:3])} — refused root DOMAIN-SUFFIX"
            )
            for obs, res in cn_entries:
                if obs.request_count < min_hits:
                    continue
                safe_kind, safe_target = _resolve_conflict_safe_rule(
                    res, non_cn_hosts=conflict_hosts
                )
                recommendations.append(
                    _build_group(
                        group_key=res.hostname,
                        entries=[(obs, res)],
                        classification=res.classification,
                        rule_kind=safe_kind,
                        rule_target=safe_target,
                        has_conflict=True,
                        conflict_note=conflict_note,
                    )
                )
            # Also report the non-CN sibling group for visibility
            non_cn_hits = sum(e[0].request_count for e in non_cn_entries)
            if non_cn_hits >= min_hits:
                top_non_cn_class = max(
                    (e[1].classification for e in non_cn_entries),
                    key=lambda c: _CLASS_PRIORITY[c],
                )
                recommendations.append(
                    _build_group(
                        group_key=f"{bucket_key} (non-CN siblings)",
                        entries=non_cn_entries,
                        classification=top_non_cn_class,
                        rule_kind=RuleSuggestionKind.NONE,
                        rule_target="",
                        has_conflict=True,
                        conflict_note=conflict_note,
                    )
                )
            continue

        total_hits = sum(e[0].request_count for e in entries)
        if total_hits < min_hits:
            continue

        best_class = max(
            (e[1].classification for e in entries),
            key=lambda c: _CLASS_PRIORITY[c],
        )
        rule_kind, rule_target = _choose_group_rule(bucket_key, entries, best_class)
        recommendations.append(
            _build_group(
                group_key=bucket_key,
                entries=entries,
                classification=best_class,
                rule_kind=rule_kind,
                rule_target=rule_target,
            )
        )

    recommendations.sort(
        key=lambda r: (
            _CLASS_PRIORITY[r.classification],
            r.request_count,
            r.total_bytes,
            r.group_key,
        ),
        reverse=True,
    )
    return recommendations


def _resolve_conflict_safe_rule(
    res: ClassificationResult, *, non_cn_hosts: list[str]
) -> tuple[RuleSuggestionKind, str]:
    """Ensure a rule target for a CN subdomain cannot match any non-CN sibling host."""
    if (
        res.recommended_rule_kind == RuleSuggestionKind.DOMAIN_SUFFIX
        and res.recommended_target
        and not any(
            h == res.recommended_target or h.endswith("." + res.recommended_target)
            for h in non_cn_hosts
        )
    ):
        return RuleSuggestionKind.DOMAIN_SUFFIX, res.recommended_target
    return RuleSuggestionKind.DOMAIN, res.hostname


def _choose_group_rule(
    bucket_key: str,
    entries: list[tuple[DomainObservation, ClassificationResult]],
    best_class: Classification,
) -> tuple[RuleSuggestionKind, str]:
    if best_class not in _CN_CLASSES:
        return RuleSuggestionKind.NONE, ""

    # If any entry is a shared multi-tenant domain or IP literal, keep exact DOMAIN (or NONE for IP)
    if is_shared_multi_tenant_domain(bucket_key) is not None:
        host = entries[0][1].hostname
        return (RuleSuggestionKind.DOMAIN, host) if "." in host else (RuleSuggestionKind.NONE, "")

    valid_targets = [
        (res.recommended_rule_kind, res.recommended_target)
        for _obs, res in entries
        if res.recommended_rule_kind != RuleSuggestionKind.NONE and res.recommended_target
    ]
    if not valid_targets:
        return RuleSuggestionKind.NONE, ""

    # If all entries only recommend exact DOMAIN, only promote to DOMAIN-SUFFIX if root was matched
    suffix_targets = {t for k, t in valid_targets if k == RuleSuggestionKind.DOMAIN_SUFFIX}
    if suffix_targets:
        if bucket_key in suffix_targets:
            return RuleSuggestionKind.DOMAIN_SUFFIX, bucket_key
        # If multiple subdomains matched distinct suffixes under the same root, pick the shortest common matched suffix
        if len(suffix_targets) == 1:
            return RuleSuggestionKind.DOMAIN_SUFFIX, next(iter(suffix_targets))
        return RuleSuggestionKind.DOMAIN_SUFFIX, bucket_key

    # Exact-only matches (e.g. `full:` rules in L1 DB)
    if len(entries) == 1:
        return RuleSuggestionKind.DOMAIN, entries[0][1].hostname
    return RuleSuggestionKind.DOMAIN, entries[0][1].hostname


def _build_group(
    *,
    group_key: str,
    entries: list[tuple[DomainObservation, ClassificationResult]],
    classification: Classification,
    rule_kind: RuleSuggestionKind,
    rule_target: str,
    has_conflict: bool = False,
    conflict_note: str = "",
) -> AggregatedRecommendation:
    hostnames = sorted({res.hostname for _obs, res in entries if res.hostname})
    request_count = sum(obs.request_count for obs, _res in entries)
    total_bytes = sum(obs.total_bytes for obs, _res in entries)
    fail_count = sum(obs.fail_count for obs, _res in entries)
    max_conf = max((res.confidence for _obs, res in entries), default=0.0)

    proc_counter: Counter[str] = Counter()
    reason_set: list[str] = []
    for obs, res in entries:
        for proc, cnt in obs.process_counts.items():
            proc_counter[proc] += cnt
        for sig in res.signals:
            msg = f"[{sig.layer}] {sig.detail}"
            if msg not in reason_set:
                reason_set.append(msg)

    auto_direct = (
        classification == Classification.CONFIRMED_CN
        and rule_kind != RuleSuggestionKind.NONE
        and bool(rule_target)
    )
    return AggregatedRecommendation(
        group_key=group_key,
        classification=classification,
        confidence=max_conf,
        rule_kind=rule_kind,
        rule_target=rule_target,
        auto_direct=auto_direct,
        has_conflict=has_conflict,
        conflict_note=conflict_note,
        hostnames=hostnames,
        request_count=request_count,
        total_bytes=total_bytes,
        fail_count=fail_count,
        top_processes=proc_counter.most_common(5),
        reasons=reason_set[:6],
    )


def render_surge_rules(
    recommendations: Sequence[AggregatedRecommendation],
    *,
    extended_matching: bool = True,
    include_review_comments: bool = True,
) -> str:
    """Render deduplicated, conflict-safe Surge rule lines for manual review."""
    confirmed_suffixes: set[str] = set()
    confirmed_rules: list[str] = []
    review_rules: list[str] = []

    # First pass: collect confirmed DOMAIN-SUFFIX rules so narrower rules can be pruned
    for rec in recommendations:
        if rec.auto_direct and rec.rule_kind == RuleSuggestionKind.DOMAIN_SUFFIX and not rec.has_conflict:
            confirmed_suffixes.add(rec.rule_target)

    seen_rules: set[str] = set()
    for rec in recommendations:
        line = rec.to_surge_rule(extended_matching=extended_matching)
        if not line:
            continue

        # Prune redundant narrower rule if a confirmed parent suffix already covers it
        if rec.rule_target and any(
            s != rec.rule_target and s in confirmed_suffixes
            for s in iter_domain_suffixes(rec.rule_target, include_tld=False)
        ):
            continue

        if line in seen_rules:
            continue
        seen_rules.add(line)

        if rec.auto_direct:
            if rec.has_conflict:
                confirmed_rules.append(f"{line}  # {rec.conflict_note}")
            else:
                confirmed_rules.append(line)
        elif include_review_comments and rec.classification in (
            Classification.PROBED_CN,
            Classification.LIKELY_CN,
        ):
            review_rules.append(
                f"# [{rec.classification.value} conf={rec.confidence:.2f} hits={rec.request_count}] {line}"
            )

    sections: list[str] = []
    if confirmed_rules:
        sections.append("# === CONFIRMED_CN (可人工核对后加入 surge.conf) ===")
        sections.extend(confirmed_rules)
    if review_rules:
        if sections:
            sections.append("")
        sections.append("# === PROBED_CN / LIKELY_CN (待人工复核，默认注释) ===")
        sections.extend(review_rules)
    return "\n".join(sections)


def render_markdown_summary(
    recommendations: Sequence[AggregatedRecommendation],
    *,
    extended_matching: bool = True,
) -> str:
    """Render a compact Markdown audit table + Surge rule snippet."""
    lines: list[str] = [
        "# SurgeLens 中国大陆域名判定报告",
        "",
        "| 分组域名 | 分类 | 置信度 | 子域数 | 请求数 | 常见进程 | 判定依据 |",
        "| :--- | :--- | ---: | ---: | ---: | :--- | :--- |",
    ]
    for rec in recommendations:
        procs = ", ".join(f"{p}({c})" for p, c in rec.top_processes[:3]) or "-"
        reason = rec.conflict_note if rec.has_conflict else (rec.reasons[0] if rec.reasons else "-")
        lines.append(
            f"| `{rec.group_key}` | `{rec.classification.value}` | {rec.confidence:.2f} "
            f"| {rec.subdomain_count} | {rec.request_count} | {procs} | {reason} |"
        )

    rule_block = render_surge_rules(recommendations, extended_matching=extended_matching)
    if rule_block:
        lines.extend(["", "## 建议规则片段（人工复核后使用）", "", "```ini", rule_block, "```"])
    return "\n".join(lines)
