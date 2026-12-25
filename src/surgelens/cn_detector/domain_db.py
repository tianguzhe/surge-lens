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
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from surgelens.cn_detector.domain_utils import iter_domain_suffixes, normalize_host

DEFAULT_CN_DOMAIN_SOURCES: tuple[str, ...] = (
    # ChinaMax_Domain.list (Blackmatrix7) - broad coverage (~110k domains)
    "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/ChinaMax/ChinaMax_Domain.list",
    # dnsmasq-china-list (felixonmars) - high-precision domestic CDN/domains
    "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf",
)

_DNSMASQ_RE = re.compile(r"^server=/([^/]+)/", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class DomainMatch:
    """Result of querying the L1 offline domain database."""

    matched: bool
    match_type: str = ""  # "exact" | "suffix"
    matched_rule: str = ""  # exact domain or matched suffix
    source_tier: str = "primary"  # "primary" | "secondary"


class DomainDatabase:
    """Fast, memory-efficient offline domain suffix & exact matcher.

    Uses flat hash sets + label walking (at most ~4-6 hash probes per query),
    giving sub-microsecond lookups and ~4x lower RAM footprint than nested Python
    dict tries for 100k+ domain lists.
    """

    def __init__(
        self,
        *,
        suffix_domains: Iterable[str] = (),
        exact_domains: Iterable[str] = (),
        exclude_suffixes: Iterable[str] = (),
        exclude_exact: Iterable[str] = (),
        source_label: str = "custom",
    ) -> None:
        self._suffix_domains: set[str] = set()
        self._exact_domains: set[str] = set()
        self._exclude_suffixes: set[str] = set()
        self._exclude_exact: set[str] = set()
        self.source_label = source_label

        for d in suffix_domains:
            norm = _clean_db_domain(d)
            if norm:
                self._suffix_domains.add(norm)
        for d in exact_domains:
            norm = _clean_db_domain(d)
            if norm:
                self._exact_domains.add(norm)
        for d in exclude_suffixes:
            norm = _clean_db_domain(d)
            if norm:
                self._exclude_suffixes.add(norm)
        for d in exclude_exact:
            norm = _clean_db_domain(d)
            if norm:
                self._exclude_exact.add(norm)

    @property
    def suffix_count(self) -> int:
        return len(self._suffix_domains)

    @property
    def exact_count(self) -> int:
        return len(self._exact_domains)

    @property
    def total_entries(self) -> int:
        return len(self._suffix_domains) + len(self._exact_domains)

    def add_line(self, line: str, *, exclude: bool = False) -> bool:
        """Parse and ingest a single rule line in any supported format."""
        parsed = parse_domain_rule_line(line)
        if parsed is None:
            return False
        kind, domain = parsed
        if exclude:
            if kind == "exact":
                self._exclude_exact.add(domain)
            else:
                self._exclude_suffixes.add(domain)
        else:
            if kind == "exact":
                self._exact_domains.add(domain)
            else:
                self._suffix_domains.add(domain)
        return True

    def load_lines(self, lines: Iterable[str], *, exclude: bool = False) -> int:
        """Load rules from an iterable of lines; returns count of ingested entries."""
        count = 0
        for line in lines:
            if self.add_line(line, exclude=exclude):
                count += 1
        return count

    def load_file(self, path: str | Path, *, exclude: bool = False) -> int:
        """Load rules from a local text file."""
        file_path = Path(path)
        if not file_path.exists():
            return 0
        with file_path.open("r", encoding="utf-8", errors="ignore") as f:
            return self.load_lines(f, exclude=exclude)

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

    def dump_normalized_file(self, output_path: str | Path) -> int:
        """Write deduplicated, sorted canonical rules to a local file.

        Redundant subdomains already covered by a parent suffix are pruned to keep
        the local file compact and fast to load.
        """
        pruned_suffixes: list[str] = []
        for domain in sorted(self._suffix_domains, key=lambda d: (d.count("."), d)):
            if self.is_excluded(domain):
                continue
            # Check if a shorter parent suffix is already present
            parts = domain.split(".")
            covered = False
            for idx in range(1, len(parts) - 1):
                parent = ".".join(parts[idx:])
                if parent in self._suffix_domains and not self.is_excluded(parent):
                    covered = True
                    break
            if not covered:
                pruned_suffixes.append(domain)

        pruned_exact: list[str] = []
        suffix_set = set(pruned_suffixes)
        for domain in sorted(self._exact_domains):
            if self.is_excluded(domain):
                continue
            if any(s in suffix_set for s in iter_domain_suffixes(domain)):
                continue
            pruned_exact.append(domain)

        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = [
            "# SurgeLens canonical offline CN domain reference database",
            f"# Suffix entries: {len(pruned_suffixes)}, Exact entries: {len(pruned_exact)}",
        ]
        for d in sorted(pruned_suffixes):
            lines.append(d)
        for d in sorted(pruned_exact):
            lines.append(f"full:{d}")

        out.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return len(pruned_suffixes) + len(pruned_exact)


def _clean_db_domain(raw: str) -> str:
    """Validate and normalize a single domain string for storage in the L1 DB."""
    text = raw.strip().lower()
    if text.startswith("+."):
        text = text[2:]
    elif text.startswith("*."):
        text = text[2:]
    elif text.startswith("."):
        text = text[1:]

    norm = normalize_host(text)
    if not norm.is_valid or norm.is_ip or norm.is_local_domain:
        return ""
    # Never allow single-label TLD entries (like "com" or "cn") into L1 DB by accident
    if "." not in norm.normalized:
        return ""
    return norm.normalized


def parse_domain_rule_line(line: str) -> tuple[str, str] | None:
    """Parse one line from common domain/rule list formats.

    Returns ("suffix" | "exact", normalized_domain) or None if comment/unsupported.
    """
    text = line.strip()
    if not text or text.startswith(("#", "//", ";", "!")):
        return None

    # Strip inline comments
    for marker in (" #", "\t#", " //"):
        if marker in text:
            text = text.split(marker, 1)[0].strip()
    if not text:
        return None

    # 1. dnsmasq-china-list: server=/example.com/114.114.114.114
    m = _DNSMASQ_RE.match(text)
    if m:
        domain = _clean_db_domain(m.group(1))
        return ("suffix", domain) if domain else None

    # 2. v2ray / geosite format: full:a.example.com / domain:example.com
    lowered = text.lower()
    if lowered.startswith("full:"):
        domain = _clean_db_domain(text[5:].split()[0])
        return ("exact", domain) if domain else None
    if lowered.startswith("domain:"):
        domain = _clean_db_domain(text[7:].split()[0])
        return ("suffix", domain) if domain else None
    if lowered.startswith(("regexp:", "keyword:", "include:")):
        return None

    # 3. Surge / Clash rule lines: DOMAIN-SUFFIX,example.com[,DIRECT] or DOMAIN,a.example.com
    if "," in text:
        parts = [p.strip() for p in text.split(",")]
        rule_type = parts[0].upper()
        if rule_type == "DOMAIN-SUFFIX" and len(parts) >= 2:
            domain = _clean_db_domain(parts[1])
            return ("suffix", domain) if domain else None
        if rule_type == "DOMAIN" and len(parts) >= 2:
            domain = _clean_db_domain(parts[1])
            return ("exact", domain) if domain else None
        # Ignore IP-CIDR, DOMAIN-KEYWORD, PROCESS-NAME, etc.
        return None

    # 4. Plain domain or wildcard domain list: .example.com, +.example.com, example.com
    # Strip YAML list prefix "- " if someone passes Clash payload lines
    if text.startswith("- "):
        text = text[2:].strip().strip("'\"")
    if " " in text or "\t" in text:
        return None

    domain = _clean_db_domain(text)
    return ("suffix", domain) if domain else None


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
            db.load_lines(raw_text.splitlines())
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {exc}")

    written = 0
    if db.total_entries > 0:
        written = db.dump_normalized_file(output_path)
    return written, errors
