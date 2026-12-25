"""Root-domain aggregation, mixed-subdomain conflict detection, and safe Surge rule rendering."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence

from surgelens.cn_detector.domain_utils import (
    is_safe_suffix,
    is_shared_multi_tenant_domain,
    iter_domain_suffixes,
    match_suffix_set,
)
from surgelens.cn_detector.models import (
    AggregatedRecommendation,
    Classification,
    ClassificationResult,
    DomainObservation,
    RuleSuggestionKind,
    UserDecisionAction,
)

CN_CLASSES: frozenset[Classification] = frozenset(
    {
        Classification.CONFIRMED_CN,
        Classification.PROBED_CN,
        Classification.LIKELY_CN,
    }
)
_NON_CN_CLASSES: frozenset[Classification] = frozenset(
    {
        Classification.GREY_ZONE,
        Classification.OVERSEAS,
        Classification.UNKNOWN,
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
    keep_proxy_domains: Iterable[str] = (),
) -> list[AggregatedRecommendation]:
    """Aggregate host-level classifications into safe, deduplicated Surge rule recommendations.

    Safety guarantees:
    1. Multi-tenant cloud/PaaS hosts (e.g. `*.aliyuncs.com`, `*.github.io`) are never
       collapsed onto their shared parent suffix.
    2. Never widens narrower subdomain matches (`a.foo.com`, `b.foo.com`) into a broad
       root `DOMAIN-SUFFIX,foo.com,DIRECT` unless `foo.com` itself was explicitly matched
       as a `DOMAIN-SUFFIX` rule and has no conflicting non-CN / unknown siblings.
    3. Mixed-subdomain conflicts under the same root domain (CN mixed with OVERSEAS,
       GREY_ZONE, or UNKNOWN siblings) keep each non-CN sibling untouched and scope CN
       suggestions strictly to their confirmed subdomain / exact hostname.
    4. Exact (`DOMAIN`) matches are never dropped or widened into `DOMAIN-SUFFIX`.
    5. Only `CONFIRMED_CN` groups are marked `auto_direct=True` (per `plan.md` Section 5).
    6. No suggested suffix ever covers a `keep_proxy_domains` entry, even one without traffic.
    """
    buckets: dict[str, list[tuple[DomainObservation, ClassificationResult]]] = defaultdict(list)
    keep_proxy = set(keep_proxy_domains)
    keep_proxy.update(
        r.user_decision.domain for _, r in items
        if r.user_decision and r.user_decision.action == UserDecisionAction.KEEP_PROXY
    )

    for obs, res in items:
        if not include_local and res.classification == Classification.LOCAL_OR_SPECIAL:
            continue
        if not include_decided and res.user_decision is not None:
            continue
        if match_suffix_set(res.hostname, keep_proxy):
            continue

        if not res.root_domain or is_shared_multi_tenant_domain(res.hostname) is not None:
            bucket_key = res.hostname or res.raw_host
        else:
            bucket_key = res.root_domain
        buckets[bucket_key].append((obs, res))

    recommendations: list[AggregatedRecommendation] = []
    for bucket_key, entries in buckets.items():
        cn_entries = [e for e in entries if e[1].classification in CN_CLASSES]
        protected_non_cn = [e for e in entries if e[1].classification in _NON_CN_PROTECTED_CLASSES]
        unknown_entries = [e for e in entries if e[1].classification == Classification.UNKNOWN]
        all_non_cn = protected_non_cn + unknown_entries

        # Decided hosts are hidden from the report, but DOMAIN-SUFFIX,<parent>,DIRECT would still
        # override a keep-proxy mark, so those marks take part in conflict detection.
        targets = {r.recommended_target for _, r in cn_entries
                   if r.recommended_rule_kind == RuleSuggestionKind.DOMAIN_SUFFIX}
        kept = {d for d in keep_proxy if match_suffix_set(d, targets)}

        if cn_entries and (all_non_cn or kept):
            recommendations.extend(
                _emit_mixed_bucket(
                    bucket_key=bucket_key,
                    cn_entries=cn_entries,
                    protected_non_cn=protected_non_cn,
                    unknown_entries=unknown_entries,
                    kept=kept,
                    min_hits=min_hits,
                )
            )
            continue

        if cn_entries:
            recommendations.extend(
                _emit_cn_subgroups(
                    bucket_key=bucket_key,
                    cn_entries=cn_entries,
                    min_hits=min_hits,
                    non_cn_hosts=[],
                    has_conflict=False,
                    conflict_note="",
                )
            )
            continue

        total_hits = sum(e[0].request_count for e in entries)
        if total_hits < min_hits:
            continue
        best_class = max((e[1].classification for e in entries), key=lambda c: _CLASS_PRIORITY[c])
        recommendations.append(
            _build_group(
                group_key=bucket_key,
                entries=entries,
                classification=best_class,
                rule_kind=RuleSuggestionKind.NONE,
                rule_target="",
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


def _emit_mixed_bucket(
    *,
    bucket_key: str,
    cn_entries: list[tuple[DomainObservation, ClassificationResult]],
    protected_non_cn: list[tuple[DomainObservation, ClassificationResult]],
    unknown_entries: list[tuple[DomainObservation, ClassificationResult]],
    kept: set[str],
    min_hits: int,
) -> list[AggregatedRecommendation]:
    """Handle a root domain containing both CN and non-CN / unknown / keep-proxy siblings."""
    all_non_cn = protected_non_cn + unknown_entries
    conflict_hosts = sorted({e[1].hostname for e in all_non_cn} | kept)
    conflict_note = (
        f"Mixed subdomains under {bucket_key}: {'keep-proxy or ' if kept else ''}non-CN sibling(s) "
        f"{', '.join(conflict_hosts[:3])} — refused root DOMAIN-SUFFIX"
    )
    out = _emit_cn_subgroups(
        bucket_key=bucket_key,
        cn_entries=cn_entries,
        min_hits=min_hits,
        non_cn_hosts=conflict_hosts,
        has_conflict=True,
        conflict_note=conflict_note,
    )
    if protected_non_cn and sum(e[0].request_count for e in protected_non_cn) >= min_hits:
        top_non_cn_class = max(
            (e[1].classification for e in protected_non_cn),
            key=lambda c: _CLASS_PRIORITY[c],
        )
        out.append(
            _build_group(
                group_key=f"{bucket_key} (non-CN siblings)",
                entries=protected_non_cn,
                classification=top_non_cn_class,
                rule_kind=RuleSuggestionKind.NONE,
                rule_target="",
                has_conflict=True,
                conflict_note=conflict_note,
            )
        )
    if unknown_entries and sum(e[0].request_count for e in unknown_entries) >= min_hits:
        out.append(
            _build_group(
                group_key=f"{bucket_key} (unverified siblings)",
                entries=unknown_entries,
                classification=Classification.UNKNOWN,
                rule_kind=RuleSuggestionKind.NONE,
                rule_target="",
                has_conflict=True,
                conflict_note=conflict_note,
            )
        )
    return out


def _emit_cn_subgroups(
    *,
    bucket_key: str,
    cn_entries: list[tuple[DomainObservation, ClassificationResult]],
    min_hits: int,
    non_cn_hosts: list[str],
    has_conflict: bool,
    conflict_note: str,
) -> list[AggregatedRecommendation]:
    """Emit safe CN recommendations without ever widening narrower matches to an unconfirmed root.

    Rules:
    - If `bucket_key` itself was confirmed as a `DOMAIN-SUFFIX` rule (e.g. `bilibili.com` in L1 DB)
      AND there are no non-CN/unknown siblings under `bucket_key` AND it is not a shared multi-tenant
      suffix, all CN entries under `bucket_key` collapse cleanly into one `DOMAIN-SUFFIX,<bucket_key>`.
    - Otherwise, group CN entries strictly by their individual safe `(rule_kind, rule_target)`
      (e.g. `DOMAIN-SUFFIX,a.foo.com` and `DOMAIN-SUFFIX,b.foo.com` stay separate instead of
      widening to `DOMAIN-SUFFIX,foo.com`!).
    """
    # Check if root-level DOMAIN-SUFFIX was genuinely confirmed and is conflict-free
    root_suffix_confirmed = (
        not has_conflict
        and not non_cn_hosts
        and is_safe_suffix(bucket_key)
        and is_shared_multi_tenant_domain(bucket_key) is None
        and any(
            res.classification == Classification.CONFIRMED_CN
            and res.recommended_rule_kind == RuleSuggestionKind.DOMAIN_SUFFIX
            and res.recommended_target == bucket_key
            for _obs, res in cn_entries
        )
    )
    if root_suffix_confirmed:
        total_hits = sum(obs.request_count for obs, _res in cn_entries)
        if total_hits < min_hits:
            return []
        best_class = max(
            (res.classification for _obs, res in cn_entries),
            key=lambda c: _CLASS_PRIORITY[c],
        )
        return [
            _build_group(
                group_key=bucket_key,
                entries=cn_entries,
                classification=best_class,
                rule_kind=RuleSuggestionKind.DOMAIN_SUFFIX,
                rule_target=bucket_key,
                has_conflict=False,
                conflict_note="",
            )
        ]

    # Group strictly by each entry's safe (rule_kind, rule_target) without widening to bucket_key
    subgroups: dict[tuple[RuleSuggestionKind, str], list[tuple[DomainObservation, ClassificationResult]]] = defaultdict(list)
    for obs, res in cn_entries:
        safe_kind, safe_target = _resolve_entry_safe_rule(res, non_cn_hosts=non_cn_hosts)
        subgroups[(safe_kind, safe_target)].append((obs, res))

    out: list[AggregatedRecommendation] = []
    for (rule_kind, rule_target), grp_entries in subgroups.items():
        grp_hits = sum(obs.request_count for obs, _res in grp_entries)
        if grp_hits < min_hits:
            continue
        best_class = max(
            (res.classification for _obs, res in grp_entries),
            key=lambda c: _CLASS_PRIORITY[c],
        )
        group_key = rule_target or grp_entries[0][1].hostname or bucket_key
        out.append(
            _build_group(
                group_key=group_key,
                entries=grp_entries,
                classification=best_class,
                rule_kind=rule_kind,
                rule_target=rule_target,
                has_conflict=has_conflict,
                conflict_note=conflict_note,
            )
        )
    return out


def _resolve_entry_safe_rule(
    res: ClassificationResult, *, non_cn_hosts: list[str]
) -> tuple[RuleSuggestionKind, str]:
    """Ensure a single CN entry's rule target never matches any non-CN sibling or multi-tenant root."""
    if res.recommended_rule_kind == RuleSuggestionKind.NONE or not res.recommended_target:
        return RuleSuggestionKind.NONE, ""

    if is_shared_multi_tenant_domain(res.recommended_target) is not None or is_shared_multi_tenant_domain(res.hostname) is not None:
        return (
            (RuleSuggestionKind.DOMAIN, res.hostname)
            if "." in res.hostname
            else (RuleSuggestionKind.NONE, "")
        )

    if res.recommended_rule_kind == RuleSuggestionKind.DOMAIN_SUFFIX:
        target = res.recommended_target
        # A heuristic or a point probe is evidence about a host, not its descendants.
        if (
            res.classification != Classification.CONFIRMED_CN
            or not is_safe_suffix(target)
            or (target != res.root_domain and not target.endswith("." + res.root_domain))
        ):
            return RuleSuggestionKind.DOMAIN, res.hostname
        if non_cn_hosts and any(h == target or h.endswith("." + target) for h in non_cn_hosts):
            return RuleSuggestionKind.DOMAIN, res.hostname
        return RuleSuggestionKind.DOMAIN_SUFFIX, target

    return RuleSuggestionKind.DOMAIN, res.recommended_target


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
    confirmed_suffixes = {
        rec.rule_target for rec in recommendations
        if rec.auto_direct and rec.rule_kind == RuleSuggestionKind.DOMAIN_SUFFIX and not rec.has_conflict
    }
    confirmed_rules: list[str] = []
    review_rules: list[str] = []

    seen_rules: set[str] = set()
    for rec in recommendations:
        line = rec.to_surge_rule(extended_matching=extended_matching)
        if not line or line in seen_rules:
            continue

        # Prune redundant narrower rule if a confirmed parent suffix already covers it
        if rec.rule_target and any(
            s != rec.rule_target and s in confirmed_suffixes
            for s in iter_domain_suffixes(rec.rule_target, include_tld=False)
        ):
            continue

        seen_rules.add(line)

        if rec.auto_direct:
            if rec.has_conflict:
                confirmed_rules.append(f"# {rec.conflict_note}")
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
