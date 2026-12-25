"""Domain normalization, IP/Fake-IP filtering, eTLD+1 extraction, and process normalization."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterator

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

# Comprehensive multi-level public suffixes (zero external dependency eTLD+1 extraction).
MULTI_LEVEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        # China Mainland functional second-level TLDs
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "ac.cn",
        "mil.cn",
        # China Mainland provincial / municipal second-level TLDs
        "ah.cn",
        "bj.cn",
        "cq.cn",
        "fj.cn",
        "gd.cn",
        "gs.cn",
        "gx.cn",
        "gz.cn",
        "ha.cn",
        "hb.cn",
        "he.cn",
        "hi.cn",
        "hl.cn",
        "hn.cn",
        "jl.cn",
        "js.cn",
        "jx.cn",
        "ln.cn",
        "nm.cn",
        "nx.cn",
        "qh.cn",
        "sc.cn",
        "sd.cn",
        "sh.cn",
        "sn.cn",
        "sx.cn",
        "tj.cn",
        "xj.cn",
        "xz.cn",
        "yn.cn",
        "zj.cn",
        "hk.cn",
        "mo.cn",
        "tw.cn",
        # HK / MO / TW
        "com.hk",
        "net.hk",
        "org.hk",
        "edu.hk",
        "gov.hk",
        "idv.hk",
        "com.mo",
        "net.mo",
        "org.mo",
        "edu.mo",
        "gov.mo",
        "com.tw",
        "net.tw",
        "org.tw",
        "edu.tw",
        "gov.tw",
        "idv.tw",
        "club.tw",
        "ebiz.tw",
        "game.tw",
        # Common international multi-level public suffixes
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "net.uk",
        "ltd.uk",
        "co.jp",
        "ne.jp",
        "or.jp",
        "ac.jp",
        "go.jp",
        "ed.jp",
        "gr.jp",
        "lg.jp",
        "co.kr",
        "or.kr",
        "ne.kr",
        "go.kr",
        "re.kr",
        "pe.kr",
        "ac.kr",
        "com.sg",
        "net.sg",
        "org.sg",
        "edu.sg",
        "gov.sg",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "asn.au",
        "id.au",
        "co.nz",
        "net.nz",
        "org.nz",
        "govt.nz",
        "ac.nz",
        "com.br",
        "net.br",
        "org.br",
        "gov.br",
        "edu.br",
        "com.mx",
        "org.mx",
        "gob.mx",
        "edu.mx",
        "co.in",
        "net.in",
        "org.in",
        "gov.in",
        "ac.in",
        "com.my",
        "net.my",
        "org.my",
        "gov.my",
        "edu.my",
        "com.vn",
        "net.vn",
        "org.vn",
        "gov.vn",
        "edu.vn",
        "co.id",
        "or.id",
        "ac.id",
        "go.id",
        "web.id",
        "com.tr",
        "org.tr",
        "gov.tr",
        "edu.tr",
        "com.ru",
        "net.ru",
        "org.ru",
        "com.ua",
        "org.ua",
        "net.ua",
        "com.ar",
        "org.ar",
        "gov.ar",
        "co.za",
        "org.za",
        "gov.za",
        "co.th",
        "in.th",
        "or.th",
        "go.th",
        "ac.th",
        "com.ph",
        "org.ph",
        "gov.ph",
        "eu.org",
    }
)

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


def _strip_scheme_path_and_port(raw: str) -> str:
    """Extract the bare host portion from host, host:port, [ipv6]:port, or URL-like input."""
    text = raw.strip()
    if not text:
        return ""

    # Strip scheme if caller accidentally passes a URL
    if "://" in text:
        text = text.split("://", 1)[1]
    # Strip path / query / fragment
    for sep in ("/", "?", "#"):
        if sep in text:
            text = text.split(sep, 1)[0]
    # Strip userinfo@
    if "@" in text:
        text = text.rsplit("@", 1)[1]

    text = text.strip()
    if not text:
        return ""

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
    candidate = _strip_scheme_path_and_port(raw)
    if not candidate:
        return NormalizedHost(raw=raw, normalized="", is_valid=False)

    # Remove trailing DNS root dot(s)
    candidate = candidate.rstrip(".")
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


def extract_root_domain(domain: str) -> str:
    """Extract eTLD+1 (registrable root domain) using built-in multi-level public suffixes."""
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned:
        return ""
    labels = cleaned.split(".")
    if len(labels) <= 2:
        return cleaned

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LEVEL_PUBLIC_SUFFIXES:
        if len(labels) >= 3:
            return ".".join(labels[-3:])
        return cleaned
    return last_two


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
    for idx in range(0, len(labels) - min_labels + 1):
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


def prune_redundant_domains(
    suffixes: set[str] | frozenset[str],
    exacts: set[str] | frozenset[str] = frozenset(),
) -> tuple[list[str], list[str], int]:
    """Prune subdomains already covered by a shorter parent suffix.

    Returns `(sorted_suffixes, sorted_exacts, pruned_count)`.
    """
    pruned = 0
    kept_suffixes: list[str] = []
    for domain in sorted(suffixes, key=lambda d: (d.count("."), d)):
        parts = domain.split(".")
        if any(".".join(parts[idx:]) in suffixes for idx in range(1, len(parts) - 1)):
            pruned += 1
        else:
            kept_suffixes.append(domain)

    kept_suffix_set = set(kept_suffixes)
    kept_exacts: list[str] = []
    for domain in sorted(exacts):
        if any(s in kept_suffix_set for s in iter_domain_suffixes(domain, include_tld=False)):
            pruned += 1
        else:
            kept_exacts.append(domain)

    kept_suffixes.sort()
    kept_exacts.sort()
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
