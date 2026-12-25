"""Unified China Mainland Surge ruleset builder (for daily GitHub Actions & local builds).

Merges multiple upstream lists, deduplicates, prunes redundant subdomains, strips
grey-zone / hard-overseas / multi-region-cloud pollution, applies personal
`custom_exclude.txt` and `custom_direct.txt` overrides, and emits deterministic
Surge `DOMAIN-SET` (O(1) fastest) and `RULE-SET` files.
"""

from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

from surgelens.cn_detector.domain_db import parse_domain_rule_line
from surgelens.cn_detector.domain_utils import iter_domain_suffixes, match_suffix_set
from surgelens.cn_detector.rules_data import (
    CN_EXPLICIT_ALLOWLIST,
    GREY_ZONE_SUFFIXES,
    HARD_OVERSEAS_SUFFIXES,
    MULTI_REGION_CN_CLOUD_SUFFIXES,
)

# Built-in pollution shield applied to upstream lists (user custom_direct overrides this)
BUILTIN_UPSTREAM_EXCLUDES: frozenset[str] = (
    HARD_OVERSEAS_SUFFIXES | GREY_ZONE_SUFFIXES | MULTI_REGION_CN_CLOUD_SUFFIXES
)


@dataclass(frozen=True, slots=True)
class UpstreamSource:
    name: str
    url: str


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

    @property
    def final_total(self) -> int:
        return self.final_suffix_count + self.final_exact_count


def load_sources_config(path: str | Path) -> tuple[list[UpstreamSource], list[UpstreamSource]]:
    """Load `lean` and `full_extra` upstream sources from `rules/sources.json`."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    lean = [UpstreamSource(name=str(x["name"]), url=str(x["url"])) for x in data.get("lean", [])]
    full_extra = [
        UpstreamSource(name=str(x["name"]), url=str(x["url"])) for x in data.get("full_extra", [])
    ]
    return lean, full_extra


def load_rule_entries_from_lines(lines: Iterable[str]) -> tuple[set[str], set[str]]:
    """Parse lines into `(suffix_domains, exact_domains)`."""
    suffixes: set[str] = set()
    exacts: set[str] = set()
    for line in lines:
        parsed = parse_domain_rule_line(line)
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
        return load_rule_entries_from_lines(f)


def fetch_url_text(
    url: str,
    *,
    timeout_seconds: float = 30.0,
    retries: int = 3,
) -> str:
    """Fetch remote rule list text with exponential backoff retry."""
    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "SurgeLens-RuleBuilder/0.1 (+https://github.com)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            if attempt < retries - 1:
                time.sleep(1.5 * (attempt + 1))
    raise last_err if last_err is not None else RuntimeError(f"Failed to fetch {url}")


def _is_blocked_by_set(domain: str, exclude_suffixes: set[str] | frozenset[str], exclude_exacts: set[str]) -> bool:
    if domain in exclude_exacts:
        return True
    return match_suffix_set(domain, exclude_suffixes) is not None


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

    # 1. Filter upstream entries against built-in shield (exempting explicit CN allowlist) & custom_exclude
    clean_suffixes: set[str] = set()
    clean_exacts: set[str] = set()
    stripped_pollution = 0

    for dom in upstream_suffixes:
        if _is_blocked_by_set(dom, custom_exclude_suffixes, custom_exclude_exacts):
            stripped_pollution += 1
            continue
        if (
            match_suffix_set(dom, CN_EXPLICIT_ALLOWLIST) is None
            and _is_blocked_by_set(dom, builtin_excludes, set())
        ):
            stripped_pollution += 1
            continue
        clean_suffixes.add(dom)

    for dom in upstream_exacts:
        if _is_blocked_by_set(dom, custom_exclude_suffixes, custom_exclude_exacts):
            stripped_pollution += 1
            continue
        if (
            match_suffix_set(dom, CN_EXPLICIT_ALLOWLIST) is None
            and _is_blocked_by_set(dom, builtin_excludes, set())
        ):
            stripped_pollution += 1
            continue
        clean_exacts.add(dom)

    # DOMAIN-SET / RULE-SET files cannot express "foo.com except keep.foo.com". Shipping foo.com would
    # silently send the excluded host DIRECT, so every parent suffix covering an exclusion is dropped.
    # Its other subdomains stay direct only if they are listed on their own.
    covering_parents = {
        parent
        for dom in custom_exclude_suffixes | custom_exclude_exacts
        for parent in iter_domain_suffixes(dom, include_tld=False)
        if parent != dom
    }
    dropped_parents = sorted((clean_suffixes | custom_direct_suffixes) & covering_parents)
    clean_suffixes -= covering_parents

    # 2. Inject personal custom_direct entries (highest priority unless custom_exclude conflicts)
    custom_added = 0
    for dom in custom_direct_suffixes - covering_parents:
        if _is_blocked_by_set(dom, custom_exclude_suffixes, custom_exclude_exacts):
            continue
        if dom not in clean_suffixes:
            custom_added += 1
        clean_suffixes.add(dom)

    for dom in custom_direct_exacts:
        if _is_blocked_by_set(dom, custom_exclude_suffixes, custom_exclude_exacts):
            continue
        if dom not in clean_exacts:
            custom_added += 1
        clean_exacts.add(dom)

    # 3. Prune redundant subdomains already covered by a parent suffix
    pruned_redundant = 0
    final_suffixes: list[str] = []
    for dom in sorted(clean_suffixes, key=lambda d: (d.count("."), d)):
        parts = dom.split(".")
        covered = False
        for idx in range(1, len(parts) - 1):
            parent = ".".join(parts[idx:])
            if parent in clean_suffixes:
                covered = True
                break
        if covered:
            pruned_redundant += 1
        else:
            final_suffixes.append(dom)

    final_suffix_set = set(final_suffixes)
    final_exacts: list[str] = []
    for dom in sorted(clean_exacts):
        if any(s in final_suffix_set for s in iter_domain_suffixes(dom, include_tld=False)):
            pruned_redundant += 1
        else:
            final_exacts.append(dom)

    final_suffixes.sort()
    final_exacts.sort()

    return TierBuildResult(
        tier=tier,
        raw_total=raw_total,
        stripped_pollution=stripped_pollution,
        pruned_redundant=pruned_redundant,
        custom_direct_added=custom_added,
        final_suffix_count=len(final_suffixes),
        final_exact_count=len(final_exacts),
        suffixes=final_suffixes,
        exacts=final_exacts,
        sources=source_stats or [],
        dropped_parents=dropped_parents,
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
    for dom in result.exacts:
        lines.append(dom)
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
        "| 版本 | 上游原始去重 | 剔除灰区/海外/多区云 | 剪枝冗余子域 | 最终规则数 | 推荐 Surge 引用方式 |",
        "| :--- | ---: | ---: | ---: | ---: | :--- |",
    ]
    for res in results:
        tier_cap = res.tier.capitalize()
        lines.append(
            f"| **{res.tier}** | {res.raw_total:,} | {res.stripped_pollution:,} "
            f"| {res.pruned_redundant:,} | **{res.final_total:,}** "
            f"| `DOMAIN-SET,https://raw.githubusercontent.com/<USER>/<REPO>/main/rules/CN_Direct_{tier_cap}_DomainSet.list,DIRECT` |"
        )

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

    Fail-safe: aborts without overwriting output files if >50% of a tier's upstreams fail
    or if the compiled count falls below safety floors (`min_lean_entries` / `min_full_entries`).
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
                s_suf, s_ex = load_rule_entries_from_lines(text.splitlines())
                suf |= s_suf
                ex |= s_ex
                stats.append(SourceFetchStat(src.name, src.url, ok=True, raw_entries=len(s_suf) + len(s_ex)))
            except Exception as exc:  # noqa: BLE001
                stats.append(SourceFetchStat(src.name, src.url, ok=False, error=str(exc)))
        return suf, ex, stats

    lean_suf, lean_ex, lean_stats = _fetch_group(lean_sources)
    lean_ok = sum(1 for s in lean_stats if s.ok)
    if lean_sources and lean_ok * 2 < len(lean_sources):
        raise RuntimeError(f"Too many lean upstream sources failed ({lean_ok}/{len(lean_sources)} OK); aborting write.")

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
    full_ok = sum(1 for s in all_full_stats if s.ok)
    if all_full_stats and full_ok * 2 < len(all_full_stats):
        raise RuntimeError(f"Too many full upstream sources failed ({full_ok}/{len(all_full_stats)} OK); aborting write.")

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
        (out / f"CN_Direct_{cap}_DomainSet.list").write_text(
            render_surge_domain_set(res), encoding="utf-8"
        )
        (out / f"CN_Direct_{cap}_RuleSet.list").write_text(
            render_surge_rule_set(res), encoding="utf-8"
        )

    summary_md = render_build_summary_markdown(
        [lean_result, full_result],
        custom_direct_count=len(cd_suf) + len(cd_ex),
        custom_exclude_count=len(ce_suf) + len(ce_ex),
    )
    (out / "BUILD_SUMMARY.md").write_text(summary_md, encoding="utf-8")
    return [lean_result, full_result]
