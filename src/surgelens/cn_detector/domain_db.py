"""L1 offline China Mainland domain truth database loader and fast matcher.

Supports multiple real-world list formats cleanly with zero external dependencies:
- Plain domain lists (`bilibili.com`, `.bilibili.com`)
- Surge / Clash rule syntax (`DOMAIN-SUFFIX,bilibili.com`, `DOMAIN,api.bilibili.com`, `+.bilibili.com`)
- v2ray/geosite syntax (`domain:bilibili.com`, `full:api.bilibili.com`)
- dnsmasq-china-list syntax (`server=/bilibili.com/114.114.114.114`)
"""

from __future__ import annotations

import re
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from surgelens.cn_detector.domain_utils import (
    iter_domain_suffixes,
    normalize_host,
    parent_suffixes,
    prune_redundant_domains,
    spans_registrations,
)
from surgelens.files import atomic_write_text

DEFAULT_CN_DOMAIN_SOURCES: tuple[str, ...] = (
    # ChinaMax_Domain.list (Blackmatrix7) - broad coverage (~110k domains)
    "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/ChinaMax/ChinaMax_Domain.list",
    # dnsmasq-china-list (felixonmars) - high-precision domestic CDN/domains
    "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf",
)

_DNSMASQ_RE = re.compile(r"^server=/([^/]+)/", re.IGNORECASE)


def is_domain_set(source: str | Path) -> bool:
    """Surge DOMAIN-SET uses bare names for exact matches, unlike plain lists."""
    name = str(source).partition("?")[0].lower()
    return name.endswith(("_domain.list", "_domainset.list", ".domain-set"))


@dataclass(frozen=True, slots=True)
class DomainMatch:
    """Result of querying the L1 offline domain database."""

    matched: bool
    match_type: str = ""  # "exact" | "suffix"
    matched_rule: str = ""  # exact domain or matched suffix
    source_tier: str = "primary"  # "primary" | "secondary"


class DomainDatabase:
    """Offline exact and suffix lookup using sets and label walking."""

    def __init__(
        self,
        *,
        suffix_domains: Iterable[str] = (),
        exact_domains: Iterable[str] = (),
        exclude_suffixes: Iterable[str] = (),
        exclude_exact: Iterable[str] = (),
        source_label: str = "custom",
    ) -> None:
        def cleaned(domains: Iterable[str]) -> set[str]:
            return {name for d in domains if (name := _clean_db_domain(d))}

        self._suffix_domains = {d for d in cleaned(suffix_domains) if not spans_registrations(d)}
        self._exact_domains = cleaned(exact_domains)
        self._exclude_suffixes = cleaned(exclude_suffixes)
        self._exclude_exact = cleaned(exclude_exact)
        self._excluded_parents = parent_suffixes(self._exclude_suffixes | self._exclude_exact)
        self.source_label = source_label

    @property
    def suffix_count(self) -> int:
        return len(self._suffix_domains)

    @property
    def exact_count(self) -> int:
        return len(self._exact_domains)

    @property
    def total_entries(self) -> int:
        return len(self._suffix_domains) + len(self._exact_domains)

    def add_line(self, line: str, *, exclude: bool = False, domain_set: bool = False) -> bool:
        """Parse and ingest a single rule line in any supported format."""
        parsed = parse_domain_rule_line(line, domain_set=domain_set)
        if parsed is None:
            return False
        kind, domain = parsed
        if exclude:
            target = self._exclude_exact if kind == "exact" else self._exclude_suffixes
            self._excluded_parents.update(parent_suffixes([domain]))
        else:
            if kind == "suffix" and spans_registrations(domain):
                return False
            target = self._exact_domains if kind == "exact" else self._suffix_domains
        target.add(domain)
        return True

    def load_lines(self, lines: Iterable[str], *, exclude: bool = False, domain_set: bool = False) -> int:
        """Load rules from an iterable of lines; returns count of ingested entries."""
        count = 0
        for line in lines:
            if self.add_line(line, exclude=exclude, domain_set=domain_set):
                count += 1
        return count

    def load_file(self, path: str | Path, *, exclude: bool = False) -> int:
        """Load rules from a local text file."""
        file_path = Path(path)
        if not file_path.exists():
            return 0
        with file_path.open("r", encoding="utf-8", errors="ignore") as f:
            return self.load_lines(f, exclude=exclude, domain_set=is_domain_set(file_path))

    @classmethod
    def from_files(
        cls,
        paths: Iterable[str | Path],
        *,
        exclude_paths: Iterable[str | Path] = (),
        source_label: str = "file",
    ) -> DomainDatabase:
        db = cls(source_label=source_label)
        for path in paths:
            db.load_file(path, exclude=False)
        for path in exclude_paths:
            db.load_file(path, exclude=True)
        return db

    def is_excluded(self, hostname: str) -> bool:
        """Return True if hostname is explicitly excluded from L1."""
        if hostname in self._exclude_exact:
            return True
        for suffix in iter_domain_suffixes(hostname, include_tld=False):
            if suffix in self._exclude_suffixes:
                return True
        return False

    def covers_exclusion(self, suffix: str) -> bool:
        """A positive hit on a sibling cannot authorize routing an excluded child."""
        return suffix in self._excluded_parents or self.is_excluded(suffix)

    def match(self, hostname: str) -> DomainMatch:
        """Match a normalized hostname against the L1 domain database.

        Order:
        1. Explicit exclusion check (prevents polluted upstream entries from matching).
        2. Exact match (`DOMAIN,` / `full:`) -> returns match_type="exact".
        3. Most-specific-to-least-specific suffix walk -> returns match_type="suffix"
           with the matched suffix rule.
        """
        cleaned = hostname.strip().lower().rstrip(".")
        if not cleaned or self.is_excluded(cleaned):
            return DomainMatch(matched=False)

        if cleaned in self._exact_domains:
            return DomainMatch(
                matched=True,
                match_type="exact",
                matched_rule=cleaned,
                source_tier=self.source_label,
            )

        for suffix in iter_domain_suffixes(cleaned, include_tld=False):
            if suffix in self._suffix_domains:
                return DomainMatch(
                    matched=True,
                    match_type="suffix",
                    matched_rule=suffix,
                    source_tier=self.source_label,
                )

        return DomainMatch(matched=False)

    def dump_normalized_file(self, output_path: str | Path, *, min_entries: int = 0) -> int:
        """Write deduplicated, sorted canonical rules to a local file.

        Redundant subdomains already covered by a parent suffix are pruned to keep
        the local file compact and fast to load.
        """
        # The flat export has no negative rules. Never re-enable an excluded child on reload.
        active_suffixes = {d for d in self._suffix_domains if not self.covers_exclusion(d)}
        active_exacts = {d for d in self._exact_domains if not self.is_excluded(d)}
        pruned_suffixes, pruned_exact, _ = prune_redundant_domains(active_suffixes, active_exacts)

        out = Path(output_path)
        count = len(pruned_suffixes) + len(pruned_exact)
        if count < min_entries:
            return 0
        lines: list[str] = [
            "# SurgeLens canonical offline CN domain reference database",
            f"# Suffix entries: {len(pruned_suffixes)}, Exact entries: {len(pruned_exact)}",
            *pruned_suffixes,
            *(f"full:{d}" for d in pruned_exact),
        ]
        atomic_write_text(out, "\n".join(lines) + "\n")
        return count


def _clean_db_domain(raw: str) -> str:
    """Validate and normalize a single domain string for storage in the L1 DB."""
    text = raw.strip().lower()
    if text.startswith(("+.", "*.")):
        text = text[2:]
    elif text.startswith("."):
        text = text[1:]

    if any(c in text for c in "/:@?#"):
        return ""
    norm = normalize_host(text)
    if not norm.is_valid or norm.is_ip or norm.is_local_domain:
        return ""
    # Never allow single-label TLD entries (like "com" or "cn") into L1 DB by accident
    if "." not in norm.normalized:
        return ""
    return norm.normalized


def parse_domain_rule_line(line: str, *, domain_set: bool = False) -> tuple[str, str] | None:
    """Parse one line from common domain/rule list formats.

    Returns ("suffix" | "exact", normalized_domain) or None if comment/unsupported.
    """
    text = line.strip()
    if not text or text.startswith(("#", "//", ";", "!")):
        return None

    for marker in (" #", "\t#", " //"):
        text = text.partition(marker)[0]
    text = text.strip()
    if text.startswith("- "):
        text = text[2:].strip().strip("'\"")

    parsed = _split_domain_rule(text, domain_set)
    if parsed is None:
        return None
    kind, raw = parsed
    domain = _clean_db_domain(raw)
    return (kind, domain) if domain else None


def _split_domain_rule(text: str, domain_set: bool) -> tuple[str, str] | None:
    dnsmasq = _DNSMASQ_RE.match(text)
    if dnsmasq:
        return "suffix", dnsmasq.group(1)

    if "," in text:
        prefix, raw, *_ = text.split(",", 2)
        kind = {"DOMAIN": "exact", "DOMAIN-SUFFIX": "suffix"}.get(prefix.strip().upper())
        return (kind, raw) if kind else None

    if ":" in text:
        prefix, _, raw = text.partition(":")
        kind = {"full": "exact", "domain": "suffix"}.get(prefix.lower())
        tokens = raw.split()
        return (kind, tokens[0]) if kind and tokens else None

    # Bare names mean exact matches only in Surge DOMAIN-SET files.
    exact = domain_set and not text.startswith((".", "+.", "*."))
    return ("exact" if exact else "suffix"), text


def download_and_build_cn_db(
    output_path: str | Path,
    *,
    sources: Iterable[str] = DEFAULT_CN_DOMAIN_SOURCES,
    exclude_suffixes: Iterable[str] = (),
    timeout_seconds: float = 30.0,
) -> tuple[int, list[str]]:
    """Explicitly fetch upstream CN domain lists and build canonical local DB.

    Only invoked when the user explicitly runs `update-db`.
    Returns (total_written_entries, errors).
    """
    sources = tuple(sources)
    db = DomainDatabase(exclude_suffixes=exclude_suffixes, source_label="downloaded")
    errors: list[str] = []
    for url in sources:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "SurgeLens/0.1 (+https://local)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                raw_text = resp.read().decode("utf-8", errors="ignore")
            count = db.load_lines(raw_text.splitlines(), domain_set=is_domain_set(url))
            minimum = 90_000 if url in DEFAULT_CN_DOMAIN_SOURCES else 1
            if count < minimum:
                errors.append(f"{url}: parsed {count} entries, expected at least {minimum}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {exc}")

    if errors:
        return 0, errors
    minimum = 90_000 if sources == DEFAULT_CN_DOMAIN_SOURCES else 1
    written = db.dump_normalized_file(output_path, min_entries=minimum)
    if not written:
        errors.append(f"Filtered domain count below {minimum}, previous database preserved")
    return written, errors
