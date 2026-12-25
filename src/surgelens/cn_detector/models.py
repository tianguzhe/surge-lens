"""Core data models for the China Mainland determination engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Classification(StrEnum):
    """Final classification category for a domain/host observed in Surge FINAL."""

    CONFIRMED_CN = "CONFIRMED_CN"
    LIKELY_CN = "LIKELY_CN"
    PROBED_CN = "PROBED_CN"
    GREY_ZONE = "GREY_ZONE"
    OVERSEAS = "OVERSEAS"
    UNKNOWN = "UNKNOWN"
    LOCAL_OR_SPECIAL = "LOCAL_OR_SPECIAL"


class UserDecisionAction(StrEnum):
    """User manual override actions persisted in `domain_decisions`."""

    IGNORE = "ignore"
    KEEP_PROXY = "keep_proxy"
    ADDED_DIRECT = "added_direct"


class RuleSuggestionKind(StrEnum):
    """Safe Surge rule type to emit for a domain or aggregated group."""

    NONE = "NONE"
    DOMAIN = "DOMAIN"
    DOMAIN_SUFFIX = "DOMAIN-SUFFIX"


@dataclass(frozen=True, slots=True)
class UserDecision:
    """Manual override recorded by the user for a domain or root domain."""

    domain: str
    action: UserDecisionAction
    note: str = ""
    updated_at: str = ""


@dataclass(frozen=True, slots=True)
class Signal:
    """A single auditable piece of evidence contributing to a classification."""

    layer: str  # e.g. "L0", "VETO", "L1", "L2", "L4"
    code: str  # machine-readable reason code
    weight: float  # signed contribution in [-1.0, 1.0] (0.0 for informational)
    detail: str  # human-readable explanation

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "code": self.code,
            "weight": round(self.weight, 4),
            "detail": self.detail,
        }


@dataclass(slots=True)
class DomainObservation:
    """Aggregated traffic observation for a single hostname from Surge."""

    hostname: str
    request_count: int = 1
    up_bytes: int = 0
    down_bytes: int = 0
    fail_count: int = 0
    process_counts: dict[str, int] = field(default_factory=dict)
    policy: str = ""
    rule_text: str = "FINAL"

    @property
    def total_bytes(self) -> int:
        return self.up_bytes + self.down_bytes

    @property
    def fail_rate(self) -> float:
        if self.request_count <= 0:
            return 0.0
        return min(1.0, max(0.0, self.fail_count / self.request_count))


@dataclass(frozen=True, slots=True)
class IPGeoInfo:
    """GeoIP and ASN metadata for a single resolved IP address."""

    ip: str
    country_code: str = ""  # ISO 3166-1 alpha-2, e.g. "CN", "HK", "US"
    asn: int | None = None
    as_org: str = ""


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Result from L4 explicit opt-in active DNS / CNAME / GeoIP probe."""

    hostname: str
    backend: str
    cnames: tuple[str, ...] = ()
    ips: tuple[str, ...] = ()
    geo_records: tuple[IPGeoInfo, ...] = ()
    from_cache: bool = False
    error: str = ""
    probed_at: float = 0.0

    @property
    def complete_geo(self) -> bool:
        """Every resolved address must have a country before asserting a unanimous result."""
        located = {g.ip for g in self.geo_records if g.country_code}
        return bool(self.ips) and set(self.ips) == located


@dataclass(slots=True)
class ClassificationResult:
    """Detailed classification outcome for one observed hostname."""

    raw_host: str
    hostname: str
    root_domain: str
    classification: Classification
    confidence: float
    score: float
    matched_layer: str
    signals: list[Signal] = field(default_factory=list)
    recommended_rule_kind: RuleSuggestionKind = RuleSuggestionKind.NONE
    recommended_target: str = ""
    user_decision: UserDecision | None = None
    probe_result: ProbeResult | None = None
    vetoed_l1_match: str = ""

    @property
    def should_recommend_direct(self) -> bool:
        """Whether this result qualifies for direct auto-suggestion."""
        if self.user_decision is not None:
            return False
        return (
            self.classification == Classification.CONFIRMED_CN
            and self.recommended_rule_kind != RuleSuggestionKind.NONE
            and bool(self.recommended_target)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_host": self.raw_host,
            "hostname": self.hostname,
            "root_domain": self.root_domain,
            "classification": self.classification.value,
            "confidence": round(self.confidence, 4),
            "score": round(self.score, 4),
            "matched_layer": self.matched_layer,
            "recommended_rule_kind": self.recommended_rule_kind.value,
            "recommended_target": self.recommended_target,
            "vetoed_l1_match": self.vetoed_l1_match,
            "user_decision": (
                {
                    "domain": self.user_decision.domain,
                    "action": self.user_decision.action.value,
                    "note": self.user_decision.note,
                }
                if self.user_decision
                else None
            ),
            "signals": [s.to_dict() for s in self.signals],
        }


@dataclass(slots=True)
class AggregatedRecommendation:
    """Root-domain or subdomain-safe aggregated classification & rule suggestion."""

    group_key: str  # root domain or safe multi-tenant/subdomain group
    classification: Classification
    confidence: float
    rule_kind: RuleSuggestionKind
    rule_target: str
    auto_direct: bool
    has_conflict: bool = False
    conflict_note: str = ""
    hostnames: list[str] = field(default_factory=list)
    request_count: int = 0
    total_bytes: int = 0
    fail_count: int = 0
    top_processes: list[tuple[str, int]] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def subdomain_count(self) -> int:
        return len(self.hostnames)

    def to_surge_rule(self, *, extended_matching: bool = True) -> str:
        """Render a Surge rule line ready for manual review."""
        if self.rule_kind == RuleSuggestionKind.NONE or not self.rule_target:
            return ""
        if self.rule_kind == RuleSuggestionKind.DOMAIN_SUFFIX:
            suffix = ",extended-matching" if extended_matching else ""
            return f"DOMAIN-SUFFIX,{self.rule_target},DIRECT{suffix}"
        return f"DOMAIN,{self.rule_target},DIRECT"
