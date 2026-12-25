"""Unified China Mainland Surge ruleset builder (for daily GitHub Actions & local builds).

Merges multiple upstream lists, deduplicates, prunes redundant subdomains, strips
grey-zone / hard-overseas / multi-region-cloud pollution, applies personal
`custom_exclude.txt` and `custom_direct.txt` overrides, and emits deterministic
Surge `DOMAIN-SET` (O(1) fastest) and `RULE-SET` files.
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.error import HTTPError, URLError

from surgelens.cn_detector.domain_db import is_domain_set, parse_domain_rule_line
from surgelens.cn_detector.domain_utils import (
    is_safe_suffix,
    match_suffix_set,
    parent_suffixes,
    prune_redundant_domains,
)
from surgelens.cn_detector.rules_data import (
    CN_EXPLICIT_ALLOWLIST,
    GREY_ZONE_SUFFIXES,
    HARD_OVERSEAS_SUFFIXES,
    MULTI_REGION_CN_CLOUD_SUFFIXES,
)
from surgelens.files import atomic_write_text

# Built-in pollution shield applied to upstream lists (user custom_direct overrides this)
BUILTIN_UPSTREAM_EXCLUDES: frozenset[str] = (
    HARD_OVERSEAS_SUFFIXES | GREY_ZONE_SUFFIXES | MULTI_REGION_CN_CLOUD_SUFFIXES
)

# An explicit routing policy for published lists only. Audit suggestions and L1
# must still respect the registrable-domain boundary for these namespaces.
CN_DIRECT_PUBLIC_SUFFIXES = frozenset({"com.cn", "gov.cn", "edu.cn", "net.cn", "org.cn", "ac.cn"})


def allowed_ruleset_suffix(domain: str) -> bool:
    return domain in CN_DIRECT_PUBLIC_SUFFIXES or is_safe_suffix(domain)


@dataclass(frozen=True, slots=True)
class UpstreamSource:
    name: str
    url: str
    domain_set: bool = False
    min_entries: int = 1


@dataclass(slots=True)
class SourceFetchStat:
    name: str
    url: str
    ok: bool
    raw_entries: int = 0
    error: str = ""


@dataclass(slots=True)
class TierBuildResult:
    tier: str
    raw_total: int
    stripped_pollution: int
    pruned_redundant: int
    custom_direct_added: int
    final_suffix_count: int
    final_exact_count: int
    suffixes: list[str] = field(default_factory=list)
    exacts: list[str] = field(default_factory=list)
    sources: list[SourceFetchStat] = field(default_factory=list)
    dropped_parents: list[str] = field(default_factory=list)
    rejected_custom: list[str] = field(default_factory=list)

    @property
    def final_total(self) -> int:
        return self.final_suffix_count + self.final_exact_count


def load_sources_config(path: str | Path) -> tuple[list[UpstreamSource], list[UpstreamSource]]:
    """Load `lean` and `full_extra` upstream sources from `rules/sources.json`."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    def group(name: str) -> list[UpstreamSource]:
        sources = []
        for x in data.get(name, []):
            url = str(x["url"])
            fmt = x.get("format", "domain-set" if is_domain_set(url) else "auto")
            if fmt not in ("auto", "domain-set"):
                raise ValueError(f"Unsupported format {fmt!r} for {url}")
            sources.append(UpstreamSource(x["name"], url, fmt == "domain-set", max(1, int(x.get("min_entries", 1)))))
        return sources

    return group("lean"), group("full_extra")


def load_rule_entries_from_lines(lines: Iterable[str], *, domain_set: bool = False) -> tuple[set[str], set[str]]:
    """Parse lines into `(suffix_domains, exact_domains)`."""
    suffixes: set[str] = set()
    exacts: set[str] = set()
    for line in lines:
        parsed = parse_domain_rule_line(line, domain_set=domain_set)
        if parsed is None:
            continue
        kind, domain = parsed
        if kind == "exact":
            exacts.add(domain)
        else:
            suffixes.add(domain)
    return suffixes, exacts


def load_rule_entries_from_file(path: str | Path | None) -> tuple[set[str], set[str]]:
    if path is None:
        return set(), set()
    file_path = Path(path)
    if not file_path.exists():
        return set(), set()
    with file_path.open("r", encoding="utf-8", errors="ignore") as f:
        return load_rule_entries_from_lines(f, domain_set=is_domain_set(file_path))


def _should_retry_fetch(error: URLError | TimeoutError) -> bool:
    if isinstance(error, HTTPError):
        return error.code == 429 or 500 <= error.code < 600
    # urllib wraps connection timeouts, but reading the response can time out directly.
    return isinstance(error, TimeoutError) or isinstance(error.reason, TimeoutError)


def fetch_url_text(
    url: str,
    *,
    timeout_seconds: float = 30.0,
    retries: int = 5,
) -> str:
    """Fetch a list with bounded backoff. The initial attempt counts toward retries."""
    if retries < 1:
        raise ValueError("retries must be at least 1")
    attempt = 1
    while True:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "SurgeLens-RuleBuilder/0.1 (+https://github.com)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except (URLError, TimeoutError) as exc:
            if attempt >= retries or not _should_retry_fetch(exc):
                raise
            if isinstance(exc, HTTPError):
                exc.close()
            time.sleep(2**attempt)
            attempt += 1


def _is_blocked_by_set(domain: str, exclude_suffixes: set[str] | frozenset[str], exclude_exacts: set[str]) -> bool:
    if domain in exclude_exacts:
        return True
    return match_suffix_set(domain, exclude_suffixes) is not None


def _filter_upstream_domains(
    domains: set[str],
    *,
    builtin_excludes: frozenset[str],
    custom_exclude_suffixes: set[str],
    custom_exclude_exacts: set[str],
) -> tuple[set[str], int]:
    """Strip polluted upstream entries while exempting explicit CN allowlist."""
    kept: set[str] = set()
    stripped = 0
    for dom in domains:
        if _is_blocked_by_set(dom, custom_exclude_suffixes, custom_exclude_exacts) or (
            match_suffix_set(dom, CN_EXPLICIT_ALLOWLIST) is None
            and _is_blocked_by_set(dom, builtin_excludes, set())
        ):
            stripped += 1
        else:
            kept.add(dom)
    return kept, stripped


def compile_tier_rules(
    *,
    tier: str,
    upstream_suffixes: set[str],
    upstream_exacts: set[str],
    custom_direct_suffixes: set[str],
    custom_direct_exacts: set[str],
    custom_exclude_suffixes: set[str],
    custom_exclude_exacts: set[str],
    source_stats: list[SourceFetchStat] | None = None,
    strip_builtin_pollution: bool = True,
) -> TierBuildResult:
    """Merge, de-pollute, apply custom overrides, and prune redundant subdomains cleanly."""
    raw_total = len(upstream_suffixes) + len(upstream_exacts)
    builtin_excludes = BUILTIN_UPSTREAM_EXCLUDES if strip_builtin_pollution else frozenset()

    clean_suffixes, stripped_suf = _filter_upstream_domains(
        upstream_suffixes,
        builtin_excludes=builtin_excludes,
        custom_exclude_suffixes=custom_exclude_suffixes,
        custom_exclude_exacts=custom_exclude_exacts,
    )
    clean_exacts, stripped_ex = _filter_upstream_domains(
        upstream_exacts,
        builtin_excludes=builtin_excludes,
        custom_exclude_suffixes=custom_exclude_suffixes,
        custom_exclude_exacts=custom_exclude_exacts,
    )

    # DOMAIN-SET / RULE-SET files cannot express "foo.com except keep.foo.com". Shipping foo.com would
    # silently send the excluded host DIRECT, so every parent suffix covering an exclusion is dropped.
    # Its other subdomains stay direct only if they are listed on their own.
    covering_parents = parent_suffixes(custom_exclude_suffixes | custom_exclude_exacts)
    dropped_parents = sorted((clean_suffixes | custom_direct_suffixes) & covering_parents)
    clean_suffixes -= covering_parents

    unsafe = {s for s in clean_suffixes if not allowed_ruleset_suffix(s)}
    clean_suffixes -= unsafe
    stripped_suf += len(unsafe)
    rejected = []
    added_suffixes, added_exacts = set(), set()
    for src_set, dst_set, additions, kind in (
        (custom_direct_suffixes - covering_parents, clean_suffixes, added_suffixes, "DOMAIN-SUFFIX"),
        (custom_direct_exacts, clean_exacts, added_exacts, "DOMAIN"),
    ):
        for dom in src_set:
            if _is_blocked_by_set(dom, custom_exclude_suffixes, custom_exclude_exacts):
                rejected.append(f"{kind},{dom} (custom_exclude)")
                continue
            if kind == "DOMAIN-SUFFIX" and not allowed_ruleset_suffix(dom):
                rejected.append(f"{kind},{dom} (public or shared suffix)")
                continue
            if dom not in dst_set:
                additions.add(dom)
            dst_set.add(dom)

    final_suffixes, final_exacts, pruned_redundant = prune_redundant_domains(
        clean_suffixes, clean_exacts
    )
    custom_added = len(added_suffixes.intersection(final_suffixes)) + len(added_exacts.intersection(final_exacts))

    return TierBuildResult(
        tier=tier,
        raw_total=raw_total,
        stripped_pollution=stripped_suf + stripped_ex,
        pruned_redundant=pruned_redundant,
        custom_direct_added=custom_added,
        final_suffix_count=len(final_suffixes),
        final_exact_count=len(final_exacts),
        suffixes=final_suffixes,
        exacts=final_exacts,
        sources=source_stats or [],
        dropped_parents=dropped_parents,
        rejected_custom=sorted(rejected),
    )


def render_surge_domain_set(result: TierBuildResult) -> str:
    """Render deterministic Surge `DOMAIN-SET` format (O(1) fastest lookup).

    In Surge DOMAIN-SET:
      .example.com       -> matches example.com and *.example.com
      exact.example.com  -> matches only exact.example.com
    """
    lines: list[str] = [
        f"# SurgeLens Auto-Built China Mainland DOMAIN-SET ({result.tier})",
        f"# Total: {result.final_total} ({result.final_suffix_count} suffixes, {result.final_exact_count} exact)",
        f"# Pruned redundant: {result.pruned_redundant} | Stripped grey-zone/overseas: {result.stripped_pollution}",
        "",
    ]
    for dom in result.suffixes:
        lines.append(f".{dom}")
    lines.extend(result.exacts)
    return "\n".join(lines) + "\n"


def render_surge_rule_set(result: TierBuildResult) -> str:
    """Render deterministic Surge `RULE-SET` format (`DOMAIN-SUFFIX` / `DOMAIN`)."""
    lines: list[str] = [
        f"# SurgeLens Auto-Built China Mainland RULE-SET ({result.tier})",
        f"# Total: {result.final_total} ({result.final_suffix_count} suffixes, {result.final_exact_count} exact)",
        f"# Pruned redundant: {result.pruned_redundant} | Stripped grey-zone/overseas: {result.stripped_pollution}",
        "",
    ]
    for dom in result.suffixes:
        lines.append(f"DOMAIN-SUFFIX,{dom}")
    for dom in result.exacts:
        lines.append(f"DOMAIN,{dom}")
    return "\n".join(lines) + "\n"


def render_build_summary_markdown(
    results: list[TierBuildResult],
    *,
    custom_direct_count: int,
    custom_exclude_count: int,
) -> str:
    """Render deterministic build summary Markdown (no timestamp noise so diffs stay clean)."""
    lines: list[str] = [
        "# SurgeLens 自动合并国内规则集构建摘要",
        "",
        f"- 个人自定义直连 (`rules/custom_direct.txt`)：**{custom_direct_count}** 条",
        f"- 个人自定义排除 (`rules/custom_exclude.txt`)：**{custom_exclude_count}** 条",
        "",
        "## 产物统计",
        "",
        "| 版本 | 上游原始去重 | 剔除灰区、海外、多区云及公共后缀 | 剪枝冗余子域 | 最终规则数 | 推荐 Surge 引用方式 |",
        "| :--- | ---: | ---: | ---: | ---: | :--- |",
    ]
    # Actions sets GITHUB_REPOSITORY, so a fork's summary links to the fork's own lists.
    repo = os.environ.get("GITHUB_REPOSITORY", "tianguzhe/surge-lens")
    for res in results:
        tier_cap = res.tier.capitalize()
        lines.append(
            f"| **{res.tier}** | {res.raw_total:,} | {res.stripped_pollution:,} "
            f"| {res.pruned_redundant:,} | **{res.final_total:,}** "
            f"| `DOMAIN-SET,https://raw.githubusercontent.com/{repo}/main/rules/CN_Direct_{tier_cap}_DomainSet.list,DIRECT` |"
        )

    rejected = sorted({line for res in results for line in res.rejected_custom})
    if rejected:
        lines.extend(["", "## 未生效的自定义直连规则", ""])
        lines.extend(f"- `{line}`" for line in rejected)

    dropped = sorted({dom for res in results for dom in res.dropped_parents})
    if dropped:
        lines.extend(["", "## 因排除子域名而移除的上级后缀", ""])
        lines.append("规则集无法表达例外，以下后缀整体不再直连；仍需直连的子域名请写进 `custom_direct.txt`。")
        lines.append("")
        lines.extend(f"- `{dom}`" for dom in dropped)

    lines.extend(["", "## 上游来源健康度", "", "| 来源 | 状态 | 解析条数 | 备注 |", "| :--- | :--- | ---: | :--- |"])
    seen_sources: set[str] = set()
    for res in results:
        for src in res.sources:
            if src.name in seen_sources:
                continue
            seen_sources.add(src.name)
            status = "OK" if src.ok else "FAILED"
            note = src.error or src.url
            lines.append(f"| `{src.name}` | `{status}` | {src.raw_entries:,} | {note} |")

    return "\n".join(lines) + "\n"


def build_all_rulesets(
    *,
    sources_path: str | Path = "rules/sources.json",
    custom_direct_path: str | Path = "rules/custom_direct.txt",
    custom_exclude_path: str | Path = "rules/custom_exclude.txt",
    out_dir: str | Path = "rules",
    min_lean_entries: int = 500,
    min_full_entries: int = 5000,
    fetcher: Mapping[str, str] | None = None,
) -> list[TierBuildResult]:
    """Fetch all configured upstream sources, compile lean & full tiers, and write deterministic lists.

    Abort before publishing on an incomplete source or a tier below its safety floor.
    """
    lean_sources, full_extra_sources = load_sources_config(sources_path)
    cd_suf, cd_ex = load_rule_entries_from_file(custom_direct_path)
    ce_suf, ce_ex = load_rule_entries_from_file(custom_exclude_path)

    def _fetch_group(
        sources: list[UpstreamSource],
    ) -> tuple[set[str], set[str], list[SourceFetchStat]]:
        suf: set[str] = set()
        ex: set[str] = set()
        stats: list[SourceFetchStat] = []
        for src in sources:
            try:
                text = fetcher[src.url] if fetcher is not None else fetch_url_text(src.url)
                s_suf, s_ex = load_rule_entries_from_lines(text.splitlines(), domain_set=src.domain_set)
                if len(s_suf) + len(s_ex) < src.min_entries:
                    raise ValueError(f"parsed {len(s_suf) + len(s_ex)} entries, minimum {src.min_entries}")
                suf |= s_suf
                ex |= s_ex
                stats.append(SourceFetchStat(src.name, src.url, ok=True, raw_entries=len(s_suf) + len(s_ex)))
            except Exception as exc:
                raise RuntimeError(f"Invalid or unavailable source {src.name}: {exc}") from exc
        return suf, ex, stats

    lean_suf, lean_ex, lean_stats = _fetch_group(lean_sources)

    lean_result = compile_tier_rules(
        tier="lean",
        upstream_suffixes=lean_suf,
        upstream_exacts=lean_ex,
        custom_direct_suffixes=cd_suf,
        custom_direct_exacts=cd_ex,
        custom_exclude_suffixes=ce_suf,
        custom_exclude_exacts=ce_ex,
        source_stats=lean_stats,
    )
    if lean_result.final_total < min_lean_entries:
        raise RuntimeError(
            f"Lean ruleset count ({lean_result.final_total}) below safety floor ({min_lean_entries}); aborting."
        )

    extra_suf, extra_ex, extra_stats = _fetch_group(full_extra_sources)
    all_full_stats = lean_stats + extra_stats

    full_result = compile_tier_rules(
        tier="full",
        upstream_suffixes=lean_suf | extra_suf,
        upstream_exacts=lean_ex | extra_ex,
        custom_direct_suffixes=cd_suf,
        custom_direct_exacts=cd_ex,
        custom_exclude_suffixes=ce_suf,
        custom_exclude_exacts=ce_ex,
        source_stats=all_full_stats,
    )
    if full_result.final_total < min_full_entries:
        raise RuntimeError(
            f"Full ruleset count ({full_result.final_total}) below safety floor ({min_full_entries}); aborting."
        )

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for res in (lean_result, full_result):
        cap = res.tier.capitalize()
        atomic_write_text(out / f"CN_Direct_{cap}_DomainSet.list", render_surge_domain_set(res))
        atomic_write_text(out / f"CN_Direct_{cap}_RuleSet.list", render_surge_rule_set(res))

    summary_md = render_build_summary_markdown(
        [lean_result, full_result],
        custom_direct_count=len(cd_suf) + len(cd_ex),
        custom_exclude_count=len(ce_suf) + len(ce_ex),
    )
    atomic_write_text(out / "BUILD_SUMMARY.md", summary_md)
    return [lean_result, full_result]
