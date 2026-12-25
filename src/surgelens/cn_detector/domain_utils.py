"""Domain normalization, IP/Fake-IP filtering, eTLD+1 extraction, and process normalization."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

# Surge / Clash Fake-IP range (RFC 2544 benchmark network) and CGNAT (RFC 6598).
_FAKE_IP_NETWORK = ipaddress.ip_network("198.18.0.0/15")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

# Local / non-routable / special-use DNS suffixes (RFC 6761, RFC 6762, RFC 8375, Tor/I2P).
LOCAL_SPECIAL_SUFFIXES: frozenset[str] = frozenset(
    {
        "local",
        "lan",
        "home",
        "home.arpa",
        "internal",
        "localdomain",
        "localhost",
        "arpa",
        "invalid",
        "test",
        "example",
        "onion",
        "i2p",
        "corp",
        "intranet",
        "private",
    }
)

# Vendored Public Suffix List (ICANN + PRIVATE). Never fetch it during an audit.
def _load_public_suffixes() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    exact, wildcards, exceptions = set(), set(), set()
    path = Path(__file__).with_name("public_suffix_list.dat")
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("//"):
            continue
        target = exceptions if line.startswith("!") else wildcards if line.startswith("*.") else exact
        target.add(line.removeprefix("!").removeprefix("*.").encode("idna").decode("ascii").lower())
    return frozenset(exact), frozenset(wildcards), frozenset(exceptions)


_PUBLIC_SUFFIXES, _WILDCARDS, _EXCEPTIONS = _load_public_suffixes()
# Retain tenant boundaries from older PRIVATE lists even after a provider delists.
_PUBLIC_SUFFIXES |= {"1kapp.com", "appchizi.com", "applinzi.com", "sinaapp.com", "vipsinaapp.com"}
MULTI_LEVEL_PUBLIC_SUFFIXES = frozenset(s for s in _PUBLIC_SUFFIXES if "." in s)


# Shared multi-tenant hosting/CDN/PaaS suffixes where collapsing to eTLD+1
# (e.g. DOMAIN-SUFFIX,github.io,DIRECT or DOMAIN-SUFFIX,aliyuncs.com,DIRECT)
# would dangerously sweep unrelated tenants or overseas regions.
SHARED_MULTI_TENANT_SUFFIXES: frozenset[str] = frozenset(
    {
        # Global PaaS / Static hosting / Cloud storage / CDNs
        "github.io",
        "githubusercontent.com",
        "gitlab.io",
        "pages.dev",
        "workers.dev",
        "r2.dev",
        "vercel.app",
        "netlify.app",
        "herokuapp.com",
        "fly.dev",
        "onrender.com",
        "railway.app",
        "firebaseapp.com",
        "web.app",
        "appspot.com",
        "run.app",
        "cloudfunctions.net",
        "storage.googleapis.com",
        "amazonaws.com",
        "cloudfront.net",
        "azurewebsites.net",
        "azureedge.net",
        "blob.core.windows.net",
        "msecnd.net",
        "akamaiedge.net",
        "akamaized.net",
        "akamaihd.net",
        "edgesuite.net",
        "edgekey.net",
        "fastly.net",
        "fastlylb.net",
        "cloudflare.net",
        "blogspot.com",
        "wordpress.com",
        "readthedocs.io",
        "ngrok.io",
        "ngrok-free.app",
        "trycloudflare.com",
        "s3.amazonaws.com",
        # Multi-region CN cloud storage / PaaS domains (can host overseas regions too!)
        "aliyuncs.com",
        "myqcloud.com",
        "myhuaweicloud.com",
        "huaweicloud.com",
        "volces.com",
        "baidubce.com",
        "bcebos.com",
        "amazonaws.com.cn",
        "chinacloudapi.cn",
        "chinacloudsites.cn",
    }
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$")
_HELPER_SUFFIX_RE = re.compile(
    r"\s*(?:helper(?:\s*\([^)]*\))?|\([^)]*\)|\.app|\.exe)$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class NormalizedHost:
    """Normalized representation of a raw host string from Surge."""

    raw: str
    normalized: str
    is_valid: bool
    is_ip: bool = False
    is_fake_ip: bool = False
    is_private_or_special_ip: bool = False
    is_local_domain: bool = False
    root_domain: str = ""
    tld: str = ""


def is_special_or_private_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, bool]:
    """Return (is_private_or_special, is_fake_ip) for an IP address."""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _FAKE_IP_NETWORK:
            return True, True
        if ip_obj in _CGNAT_NETWORK:
            return True, False
    elif ip_obj.ipv4_mapped is not None:
        return is_special_or_private_ip(ip_obj.ipv4_mapped)

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True, False
    return False, False


_URL_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _strip_scheme_path_and_port(raw: str) -> str:
    """Extract the authority without following URL-like text in query parameters."""
    text = _URL_SCHEME.sub("", raw.strip(), count=1)
    for sep in ("/", "?", "#"):
        text = text.partition(sep)[0]
    text = text.rsplit("@", 1)[-1].strip()

    # Bracketed IPv6: [2001:db8::1]:443 or [2001:db8::1]
    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket != -1:
            return text[1:end_bracket]
        return text.lstrip("[")

    # Plain IPv6 has multiple colons; host:port has exactly one colon
    if text.count(":") == 1:
        host_part, port_part = text.rsplit(":", 1)
        if port_part.isdigit():
            return host_part

    return text


def normalize_host(raw: str) -> NormalizedHost:
    """Normalize a raw hostname or IP literal and classify structural edge cases."""
    candidate = _strip_scheme_path_and_port(raw).rstrip(".")
    if not candidate:
        return NormalizedHost(raw=raw, normalized="", is_valid=False)

    # Check IP literal first (IPv4 or IPv6)
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        is_special, is_fake = is_special_or_private_ip(ip_obj)
        return NormalizedHost(
            raw=raw,
            normalized=str(ip_obj),
            is_valid=True,
            is_ip=True,
            is_fake_ip=is_fake,
            is_private_or_special_ip=is_special,
        )

    return _normalize_domain(raw, candidate)


def _normalize_domain(raw: str, candidate: str) -> NormalizedHost:
    # Convert Unicode IDN to ASCII punycode safely
    lowered = candidate.lower()
    if not lowered.isascii():
        try:
            lowered = lowered.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return NormalizedHost(raw=raw, normalized=lowered, is_valid=False)

    if len(lowered) > 253 or ".." in lowered:
        return NormalizedHost(raw=raw, normalized=lowered, is_valid=False)

    labels = lowered.split(".")
    if len(labels) == 1:
        # Single-label hostname like "localhost" or "macbook-pro"
        if _LABEL_RE.match(labels[0]):
            return NormalizedHost(
                raw=raw,
                normalized=lowered,
                is_valid=True,
                is_local_domain=True,
                root_domain=lowered,
                tld=lowered,
            )
        return NormalizedHost(raw=raw, normalized=lowered, is_valid=False)

    # Validate each label and TLD
    if not _TLD_RE.match(labels[-1]):
        return NormalizedHost(raw=raw, normalized=lowered, is_valid=False)
    for label in labels[:-1]:
        if not _LABEL_RE.match(label):
            return NormalizedHost(raw=raw, normalized=lowered, is_valid=False)

    # Check local / non-routable suffixes
    is_local = labels[-1] in LOCAL_SPECIAL_SUFFIXES or (
        len(labels) >= 2 and ".".join(labels[-2:]) in LOCAL_SPECIAL_SUFFIXES
    )
    root = extract_root_domain(lowered)
    return NormalizedHost(
        raw=raw,
        normalized=lowered,
        is_valid=True,
        is_local_domain=is_local,
        root_domain=root,
        tld=labels[-1],
    )


def _public_suffix_length(labels: list[str]) -> int:
    # The prevailing PSL rule is the longest match, except for explicit exceptions.
    for i in range(len(labels) - 1):
        suffix = ".".join(labels[i:])
        if suffix in _EXCEPTIONS:
            return len(labels) - i - 1
        if suffix in _PUBLIC_SUFFIXES or ".".join(labels[i+1:]) in _WILDCARDS:
            return len(labels) - i
    return 1


def extract_root_domain(domain: str) -> str:
    """Return eTLD+1 for a normalized hostname, or the input if it is a public suffix."""
    labels = domain.strip().lower().rstrip(".").split(".")
    return ".".join(labels[-(_public_suffix_length(labels) + 1):])


# A parent that spans a delegated suffix would also route unrelated tenants.
_DELEGATED_PARENTS = frozenset(
    ".".join(parts[i:])
    for suffix in MULTI_LEVEL_PUBLIC_SUFFIXES | _WILDCARDS | SHARED_MULTI_TENANT_SUFFIXES
    for parts in [suffix.split(".")]
    for i in range(1, len(parts) - 1)
)


def spans_registrations(domain: str) -> bool:
    """Whether a suffix would route unrelated registrants or delegated namespaces."""
    labels = domain.split(".")
    return (
        len(labels) <= _public_suffix_length(labels)
        or domain in _WILDCARDS
        or domain in _DELEGATED_PARENTS
    )


def is_safe_suffix(domain: str) -> bool:
    return not spans_registrations(domain) and domain not in SHARED_MULTI_TENANT_SUFFIXES


def iter_domain_suffixes(domain: str, *, include_tld: bool = False) -> Iterator[str]:
    """Yield domain suffixes from most specific to least specific.

    Example: 'a.b.example.com' -> 'a.b.example.com', 'b.example.com', 'example.com'
    (and 'com' if include_tld=True).
    """
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned:
        return
    labels = cleaned.split(".")
    min_labels = 1 if include_tld else 2
    if len(labels) < min_labels:
        return
    for idx in range(len(labels) - min_labels + 1):
        yield ".".join(labels[idx:])


def match_suffix_set(domain: str, suffix_set: frozenset[str] | set[str]) -> str | None:
    """Return the most specific suffix of `domain` present in `suffix_set`, or None."""
    for suffix in iter_domain_suffixes(domain, include_tld=False):
        if suffix in suffix_set:
            return suffix
    return None


def is_shared_multi_tenant_domain(domain: str) -> str | None:
    """If domain is under a shared multi-tenant PaaS/CDN/cloud suffix, return that suffix."""
    return match_suffix_set(domain, SHARED_MULTI_TENANT_SUFFIXES)


def parent_suffixes(domains: Iterable[str]) -> set[str]:
    """All proper parent rules capable of covering at least one named host."""
    return {s for domain in domains for s in iter_domain_suffixes(domain) if s != domain}


def prune_redundant_domains(
    suffixes: set[str] | frozenset[str],
    exacts: set[str] | frozenset[str] = frozenset(),
) -> tuple[list[str], list[str], int]:
    """Prune subdomains already covered by a shorter parent suffix.

    Returns `(sorted_suffixes, sorted_exacts, pruned_count)`.
    """
    # Test against the full set: a pruned parent is itself covered by an ancestor.
    kept_suffixes = sorted(d for d in suffixes if not match_suffix_set(d.partition(".")[2], suffixes))
    kept_exacts = sorted(d for d in exacts if not match_suffix_set(d, suffixes))
    pruned = len(suffixes) + len(exacts) - len(kept_suffixes) - len(kept_exacts)
    return kept_suffixes, kept_exacts, pruned


def normalize_process_name(process: str) -> str:
    """Normalize macOS/Surge process names for reliable process affinity matching.

    Examples:
        '/Applications/WeChat.app/Contents/MacOS/WeChat' -> 'wechat'
        '/Applications/Lark.app/' -> 'lark'
        'Feishu Helper (Renderer)' -> 'feishu'
        'NeteaseMusic' -> 'neteasemusic'
        'Google Chrome Helper (GPU)' -> 'google chrome'
    """
    name = process.strip().rstrip("/\\")
    if not name:
        return ""
    # Strip directory path if present
    if "/" in name:
        name = name.rsplit("/", 1)[-1]
    elif "\\" in name:
        name = name.rsplit("\\", 1)[-1]

    # Repeatedly strip trailing Helper / (Renderer) / .app markers
    prev = None
    while prev != name:
        prev = name
        name = _HELPER_SUFFIX_RE.sub("", name).strip()

    # Collapse internal whitespace and lowercase
    return re.sub(r"\s+", " ", name).lower()
