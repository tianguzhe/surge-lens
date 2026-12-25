"""L4 explicit opt-in active probing (DoH CNAME/IP + Surge CLI GeoIP/ASN + SQLite TTL cache).

STRICT GUARDRAIL:
Nothing in this module is ever invoked automatically. It runs ONLY when the user
explicitly passes `--probe-cn` / `enable_probe=True`.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from surgelens.cn_detector.domain_utils import is_special_or_private_ip, normalize_host
from surgelens.cn_detector.models import IPGeoInfo, ProbeResult

DEFAULT_SURGE_CLI_PATH = "/Applications/Surge.app/Contents/Applications/surge-cli"
DEFAULT_CN_DOH_ENDPOINTS: tuple[str, ...] = (
    "https://dns.alidns.com/resolve",
    "https://doh.pub/resolve",
)


class Prober(Protocol):
    """Protocol for L4 active domain/IP probers (easy to mock in unit tests)."""

    def probe(self, hostname: str) -> ProbeResult:
        """Resolve CNAMEs/IPs and GeoIP/ASN metadata for a hostname."""
        ...

    def probe_ip(self, ip: str) -> IPGeoInfo | None:
        """Look up GeoIP and ASN metadata for a single public IP literal."""
        ...


class ProbeCache:
    """SQLite-backed TTL cache for L4 probe results, isolated per probe backend."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        ttl_seconds: int = 7 * 86400,
        read_only: bool = False,
    ) -> None:
        self.db_path = Path(db_path)
        self.ttl_seconds = ttl_seconds
        self.read_only = read_only
        if not self.read_only:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            uri = f"file:{self.db_path.resolve()}?mode=ro"
            return sqlite3.connect(uri, uri=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            info = conn.execute("PRAGMA table_info(probe_cache)").fetchall()
            if not info:
                conn.execute(
                    """
                    CREATE TABLE probe_cache (
                        hostname TEXT NOT NULL,
                        backend TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        probed_at REAL NOT NULL,
                        PRIMARY KEY (hostname, backend)
                    )
                    """
                )
                return

            # Migrate legacy v1 schema (PRIMARY KEY (hostname)) -> PRIMARY KEY (hostname, backend)
            pk_cols = [str(row[1]) for row in info if int(row[5] or 0) > 0]
            if pk_cols == ["hostname"]:
                conn.executescript(
                    """
                    ALTER TABLE probe_cache RENAME TO probe_cache_v1;
                    CREATE TABLE probe_cache (
                        hostname TEXT NOT NULL,
                        backend TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        probed_at REAL NOT NULL,
                        PRIMARY KEY (hostname, backend)
                    );
                    INSERT OR REPLACE INTO probe_cache (hostname, backend, payload_json, probed_at)
                    SELECT hostname, backend, payload_json, probed_at FROM probe_cache_v1;
                    DROP TABLE probe_cache_v1;
                    """
                )

    def get(
        self,
        hostname: str,
        *,
        backend: str | None = None,
        require_geo: bool = False,
        now: float | None = None,
    ) -> ProbeResult | None:
        if self.read_only and not self.db_path.exists():
            return None
        current = time.time() if now is None else now
        try:
            with self._connect() as conn:
                if backend is not None:
                    row = conn.execute(
                        "SELECT backend, payload_json, probed_at FROM probe_cache WHERE hostname = ? AND backend = ?",
                        (hostname, backend),
                    ).fetchone()
                else:
                    row = conn.execute(
                        """
                        SELECT backend, payload_json, probed_at FROM probe_cache
                        WHERE hostname = ?
                        ORDER BY probed_at DESC LIMIT 1
                        """,
                        (hostname,),
                    ).fetchone()
        except sqlite3.OperationalError:
            return None
        if row is None:
            return None
        row_backend, payload_json, probed_at = row
        if current - float(probed_at) > self.ttl_seconds:
            return None
        try:
            data = json.loads(payload_json)
            ips = tuple(str(ip) for ip in data.get("ips", []))
            geo_records = tuple(
                IPGeoInfo(
                    ip=str(g.get("ip", "")),
                    country_code=str(g.get("country_code", "")),
                    asn=int(g["asn"]) if g.get("asn") is not None else None,
                    as_org=str(g.get("as_org", "")),
                )
                for g in data.get("geo_records", [])
            )
            if require_geo and ips and not any(g.country_code for g in geo_records):
                return None
            return ProbeResult(
                hostname=hostname,
                backend=str(row_backend),
                cnames=tuple(str(c) for c in data.get("cnames", [])),
                ips=ips,
                geo_records=geo_records,
                from_cache=True,
                error=str(data.get("error", "")),
                probed_at=float(probed_at),
            )
        except Exception:  # noqa: BLE001
            return None

    def get_offline_geo_result(self, hostname: str, *, now: float | None = None) -> ProbeResult | None:
        """Read-only lookup of a valid geo-verified cached L4 probe (zero network, zero DNS).

        Prefers `hybrid-doh+surge-geoip`, then `surge-cli`. Ignores geo-less `doh` entries.
        """
        for backend in ("hybrid-doh+surge-geoip", "surge-cli"):
            hit = self.get(hostname, backend=backend, require_geo=True, now=now)
            if hit is not None:
                return hit
        return None

    def get_ip_geo(self, ip: str, *, now: float | None = None) -> IPGeoInfo | None:
        """Read-only lookup of a cached GeoIP/ASN record for a public IP literal."""
        hit = self.get(ip, backend="geoip", require_geo=True, now=now)
        if hit is not None and hit.geo_records:
            return hit.geo_records[0]
        return None

    def put_ip_geo(self, info: IPGeoInfo) -> None:
        """Cache a single public IP literal GeoIP/ASN record."""
        if self.read_only or not info.country_code:
            return
        self.put(
            ProbeResult(
                hostname=info.ip,
                backend="geoip",
                ips=(info.ip,),
                geo_records=(info,),
                probed_at=time.time(),
            )
        )

    def put(self, result: ProbeResult) -> None:
        if self.read_only or result.error:
            # Never write in read-only mode or poison cache with transient errors
            return
        if (
            result.backend in ("hybrid-doh+surge-geoip", "surge-cli")
            and result.ips
            and not any(g.country_code for g in result.geo_records)
        ):
            # Never poison geo-capable backend cache when local geoip lookup transiently failed
            return
        payload = {
            "cnames": list(result.cnames),
            "ips": list(result.ips),
            "geo_records": [
                {
                    "ip": g.ip,
                    "country_code": g.country_code,
                    "asn": g.asn,
                    "as_org": g.as_org,
                }
                for g in result.geo_records
            ],
            "error": result.error,
        }
        probed_at = result.probed_at or time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO probe_cache (hostname, backend, payload_json, probed_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(hostname, backend) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    probed_at = excluded.probed_at
                """,
                (result.hostname, result.backend, json.dumps(payload), probed_at),
            )


def _filter_public_ips(raw_ips: list[str]) -> tuple[str, ...]:
    """Keep unique valid public IP addresses, stripping Surge Fake-IP and private/LAN IPs."""
    seen: set[str] = set()
    public_ips: list[str] = []
    for raw in raw_ips:
        try:
            ip_obj = ipaddress.ip_address(raw.strip())
        except ValueError:
            continue
        is_special, _is_fake = is_special_or_private_ip(ip_obj)
        if is_special:
            continue
        ip_str = str(ip_obj)
        if ip_str not in seen:
            seen.add(ip_str)
            public_ips.append(ip_str)
    return tuple(public_ips)


def _extract_geo_from_surge_json(ip: str, payload: Any) -> IPGeoInfo:
    """Parse `surge-cli --raw geoip <ip>` JSON tolerantly across Surge versions."""
    country = ""
    asn: int | None = None
    as_org = ""

    if isinstance(payload, dict):
        # Unwrap common top-level envelopes if present
        data = payload.get("result") if isinstance(payload.get("result"), dict) else payload
        if isinstance(data.get("data"), dict):
            data = data["data"]

        # Country code variants
        for key in ("country", "countryCode", "country_code", "isoCode", "iso_code", "geoip"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                country = val.strip().upper()
                break
            if isinstance(val, dict):
                for subk in ("isoCode", "iso_code", "code", "countryCode"):
                    subv = val.get(subk)
                    if isinstance(subv, str) and subv.strip():
                        country = subv.strip().upper()
                        break
                if country:
                    break

        # ASN variants (int, "AS4134", or nested dict {"number": 4134, "organization": "..."})
        asn_raw = data.get("asn") or data.get("asNumber") or data.get("as_number")
        if isinstance(asn_raw, dict):
            num = asn_raw.get("number") or asn_raw.get("asn") or asn_raw.get("autonomousSystemNumber")
            asn = _parse_asn_int(num)
            org = (
                asn_raw.get("organization")
                or asn_raw.get("org")
                or asn_raw.get("name")
                or asn_raw.get("autonomousSystemOrganization")
            )
            if isinstance(org, str):
                as_org = org.strip()
        else:
            asn = _parse_asn_int(asn_raw)

        if not as_org:
            for key in ("asOrg", "as_org", "asnOrg", "asn_org", "organization", "org", "isp"):
                val = data.get(key)
                if isinstance(val, str) and val.strip():
                    as_org = val.strip()
                    break

    return IPGeoInfo(ip=ip, country_code=country, asn=asn, as_org=as_org)


def _parse_asn_int(value: Any) -> int | None:
    if isinstance(value, int) and value > 0:
        return value
    if isinstance(value, str):
        cleaned = value.strip().upper()
        if cleaned.startswith("AS"):
            cleaned = cleaned[2:].strip()
        if cleaned.isdigit():
            parsed = int(cleaned)
            return parsed if parsed > 0 else None
    return None


def _extract_ips_from_surge_dns_json(payload: Any) -> list[str]:
    """Extract IP address strings from `surge-cli --raw dns lookup <domain>` JSON."""
    ips: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            try:
                ipaddress.ip_address(node.strip())
                ips.append(node.strip())
            except ValueError:
                pass
        elif isinstance(node, list):
            for item in node:
                _walk(item)
        elif isinstance(node, dict):
            # Prioritize known answer fields if present
            for key in ("addresses", "ips", "records", "answers", "result", "data", "ipv4", "ipv6", "address", "ip"):
                if key in node:
                    _walk(node[key])

    _walk(payload)
    return ips


class SurgeCliProber:
    """Prober backed by official `surge-cli --raw` (supports local & `--remote` Surge iOS)."""

    def __init__(
        self,
        *,
        cli_path: str = DEFAULT_SURGE_CLI_PATH,
        remote: str | None = None,
        password: str | None = None,
        interface: str | None = None,
        timeout_seconds: float = 10.0,
        cache: ProbeCache | None = None,
    ) -> None:
        self.cli_path = cli_path
        self.remote = remote
        self.password = password
        self.interface = interface
        self.timeout_seconds = timeout_seconds
        self.cache = cache

    def _run_raw(self, *args: str) -> Any:
        cmd: list[str] = [self.cli_path, "--raw"]
        stdin_data: str | None = None
        if self.remote:
            cmd.extend(["--remote", self.remote])
        if self.password is not None:
            cmd.append("--password-stdin")
            stdin_data = self.password + "\n"
        cmd.extend(args)

        proc = subprocess.run(
            cmd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=self.timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.strip() or proc.stdout.strip()
            raise RuntimeError(f"surge-cli exited with {proc.returncode}: {stderr}")
        output = proc.stdout.strip()
        if not output:
            return {}
        return json.loads(output)

    def probe_ip(self, ip: str) -> IPGeoInfo | None:
        """Query Surge's local GeoIP + ASN database (100% offline, zero DNS traffic)."""
        if self.cache is not None:
            cached = self.cache.get_ip_geo(ip)
            if cached is not None:
                return cached
        try:
            payload = self._run_raw("geoip", ip)
            info = _extract_geo_from_surge_json(ip, payload)
            if self.cache is not None and info.country_code:
                self.cache.put_ip_geo(info)
            return info
        except Exception:  # noqa: BLE001
            return None

    def probe(self, hostname: str) -> ProbeResult:
        if self.cache is not None:
            cached = self.cache.get(hostname, backend="surge-cli", require_geo=True)
            if cached is not None:
                return cached

        try:
            dns_args = ["dns", "lookup", hostname]
            if self.interface:
                dns_args.append(f"interface={self.interface}")
            dns_payload = self._run_raw(*dns_args)
            raw_ips = _extract_ips_from_surge_dns_json(dns_payload)
            public_ips = _filter_public_ips(raw_ips)
            geo_records: list[IPGeoInfo] = []
            for ip in public_ips:
                info = self.probe_ip(ip)
                if info is not None:
                    geo_records.append(info)
            result = ProbeResult(
                hostname=hostname,
                backend="surge-cli",
                cnames=(),
                ips=public_ips,
                geo_records=tuple(geo_records),
                from_cache=False,
                probed_at=time.time(),
            )
            if self.cache is not None:
                self.cache.put(result)
            return result
        except Exception as exc:  # noqa: BLE001
            return ProbeResult(
                hostname=hostname,
                backend="surge-cli",
                error=str(exc),
                probed_at=time.time(),
            )


class DohProber:
    """Domestic encrypted DoH JSON resolver (zero local Surge DNS leak, zero UDP poisoning).

    Extracts both CNAME chain (type 5) and A/AAAA records (types 1 & 28).
    GeoIP/ASN lookup can be paired via `geo_lookup_fn` (e.g. SurgeCliProber.probe_ip).
    """

    def __init__(
        self,
        *,
        endpoints: tuple[str, ...] = DEFAULT_CN_DOH_ENDPOINTS,
        geo_lookup_fn: Any = None,
        timeout_seconds: float = 5.0,
        min_interval_seconds: float = 0.05,
        cache: ProbeCache | None = None,
    ) -> None:
        self.endpoints = endpoints
        self.geo_lookup_fn = geo_lookup_fn
        self.timeout_seconds = timeout_seconds
        self.min_interval_seconds = min_interval_seconds
        self.cache = cache
        self._last_query_ts: float = 0.0

    def _throttle(self) -> None:
        if self.min_interval_seconds <= 0:
            return
        elapsed = time.monotonic() - self._last_query_ts
        if elapsed < self.min_interval_seconds:
            time.sleep(self.min_interval_seconds - elapsed)
        self._last_query_ts = time.monotonic()

    def _query_doh_type(self, hostname: str, rrtype: str) -> tuple[list[str], list[str]]:
        """Query one RR type ('A' or 'AAAA') across configured DoH endpoints."""
        last_err: Exception | None = None
        for base_url in self.endpoints:
            self._throttle()
            query = urllib.parse.urlencode({"name": hostname, "type": rrtype})
            url = f"{base_url}?{query}"
            req = urllib.request.Request(
                url,
                headers={
                    "Accept": "application/dns-json",
                    "User-Agent": "SurgeLens/0.1",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
                cnames: list[str] = []
                ips: list[str] = []
                for ans in payload.get("Answer", []) or []:
                    if not isinstance(ans, dict):
                        continue
                    ans_type = ans.get("type")
                    data = str(ans.get("data", "")).strip()
                    if not data:
                        continue
                    if ans_type == 5:  # CNAME
                        norm = normalize_host(data)
                        if norm.is_valid and not norm.is_ip:
                            cnames.append(norm.normalized)
                    elif ans_type in (1, 28):  # A / AAAA
                        ips.append(data)
                return cnames, ips
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                continue
        if last_err is not None:
            raise last_err
        return [], []

    def probe_ip(self, ip: str) -> IPGeoInfo | None:
        if self.geo_lookup_fn is not None:
            return self.geo_lookup_fn(ip)
        return None

    def probe(self, hostname: str) -> ProbeResult:
        if self.cache is not None:
            cached = self.cache.get(
                hostname,
                backend="doh",
                require_geo=self.geo_lookup_fn is not None,
            )
            if cached is not None:
                return cached

        all_cnames: list[str] = []
        all_ips: list[str] = []
        errors: list[str] = []

        for rrtype in ("A", "AAAA"):
            try:
                cnames, ips = self._query_doh_type(hostname, rrtype)
                for c in cnames:
                    if c not in all_cnames:
                        all_cnames.append(c)
                all_ips.extend(ips)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{rrtype}:{exc}")

        if not all_cnames and not all_ips and errors:
            return ProbeResult(
                hostname=hostname,
                backend="doh",
                error="; ".join(errors),
                probed_at=time.time(),
            )

        public_ips = _filter_public_ips(all_ips)
        geo_records: list[IPGeoInfo] = []
        if self.geo_lookup_fn is not None:
            for ip in public_ips:
                info = self.geo_lookup_fn(ip)
                if info is not None:
                    geo_records.append(info)

        result = ProbeResult(
            hostname=hostname,
            backend="doh",
            cnames=tuple(all_cnames),
            ips=public_ips,
            geo_records=tuple(geo_records),
            from_cache=False,
            probed_at=time.time(),
        )
        if self.cache is not None:
            self.cache.put(result)
        return result


class HybridProber:
    """Recommended L4 prober: domestic encrypted DoH (CNAME + IPs) + Surge local GeoIP/ASN.

    Why Hybrid is superior to plain DNS lookup:
    1. Zero local Surge DNS cache pollution / leak.
    2. Immune to GFW UDP DNS poisoning.
    3. Captures the full CNAME chain (detects both CN CDNs like `cdngslb.com` and
       global CDNs like `cloudfront.net` / `akamaiedge.net`).
    4. Uses Surge's exact local GeoIP + ASN database (`surge-cli --raw geoip`),
       matching Surge's own `GEOIP,CN` and `IP-ASN` rules 1:1.
    """

    def __init__(
        self,
        *,
        surge_cli: SurgeCliProber | None = None,
        doh_endpoints: tuple[str, ...] = DEFAULT_CN_DOH_ENDPOINTS,
        cache: ProbeCache | None = None,
        timeout_seconds: float = 5.0,
        min_interval_seconds: float = 0.05,
    ) -> None:
        self.surge_cli = surge_cli or SurgeCliProber(cache=None)
        self.cache = cache
        # Internal DoH resolver intentionally has cache=None so it never reads or writes
        # under the geo-less "doh" backend namespace; HybridProber owns its own cache slot.
        self.doh = DohProber(
            endpoints=doh_endpoints,
            geo_lookup_fn=lambda ip: self.surge_cli.probe_ip(ip),
            timeout_seconds=timeout_seconds,
            min_interval_seconds=min_interval_seconds,
            cache=None,
        )

    def probe_ip(self, ip: str) -> IPGeoInfo | None:
        if self.cache is not None:
            cached = self.cache.get_ip_geo(ip)
            if cached is not None:
                return cached
        info = self.surge_cli.probe_ip(ip)
        if self.cache is not None and info is not None and info.country_code:
            self.cache.put_ip_geo(info)
        return info

    def probe(self, hostname: str) -> ProbeResult:
        if self.cache is not None:
            cached = self.cache.get(
                hostname,
                backend="hybrid-doh+surge-geoip",
                require_geo=True,
            )
            if cached is not None:
                return cached

        res = self.doh.probe(hostname)
        if not res.error:
            hybrid_res = ProbeResult(
                hostname=res.hostname,
                backend="hybrid-doh+surge-geoip",
                cnames=res.cnames,
                ips=res.ips,
                geo_records=res.geo_records,
                from_cache=False,
                probed_at=res.probed_at,
            )
            if self.cache is not None:
                self.cache.put(hybrid_res)
            return hybrid_res
        # Fallback to surge-cli dns lookup if DoH is unreachable
        fallback = self.surge_cli.probe(hostname)
        if self.cache is not None and not fallback.error:
            self.cache.put(fallback)
        return fallback
