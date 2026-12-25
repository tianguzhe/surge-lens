"""Optimized multi-stage China Mainland (CN) domain classification engine.

Pipeline order (fixing precedence & false-positive bugs in naive L1->L2->L3->L4):
  Stage 0 (L0):   Normalization, IDN punycode, Fake-IP/LAN/local pre-filter, User decisions
  Stage 1 (VETO): Protection guards BEFORE L1/L2 (Explicit CN allowlist -> Hard Overseas ->
                  Grey-Zone protection -> Multi-region CN cloud overseas-region veto)
  Stage 2 (L1):   Offline China Mainland domain truth DB (exact + suffix) & CN institutional TLDs
  Stage 3 (L2):   Multi-signal weighted scoring (ccTLD, CN CDN/infra, region-aware CN cloud,
                  purity-weighted process affinity, failure-rate corroboration)
  Stage 4 (L4):   Explicit opt-in active probe (`enable_probe=True` ONLY): CNAME CDN inspection
                  + public IP filtering + GeoIP & Mainland ASN verification + split-IP detection
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Sequence

from surgelens.cn_detector.domain_db import DomainDatabase
from surgelens.cn_detector.domain_utils import (
    NormalizedHost,
    is_shared_multi_tenant_domain,
    iter_domain_suffixes,
    match_suffix_set,
    normalize_host,
    normalize_process_name,
)
from surgelens.cn_detector.models import (
    Classification,
    ClassificationResult,
    DomainObservation,
    IPGeoInfo,
    ProbeResult,
    RuleSuggestionKind,
    Signal,
    UserDecision,
)
from surgelens.cn_detector.prober import Prober
from surgelens.cn_detector.rules_data import (
    CN_ASNS,
    CN_CCTLDS,
    CN_CDN_CNAME_SUFFIXES,
    CN_CDN_INFRA_SUFFIXES,
    CN_EXPLICIT_ALLOWLIST,
    CN_INSTITUTIONAL_SUFFIXES,
    DEDICATED_CN_PROCESSES,
    GLOBAL_CDN_CNAME_SUFFIXES,
    GREY_ZONE_SUFFIXES,
    HARD_OVERSEAS_SUFFIXES,
    MAINLAND_CLOUD_REGION_RE,
    MULTI_REGION_CN_CLOUD_SUFFIXES,
    NEUTRAL_PROCESSES,
    NON_MAINLAND_CCTLDS,
    OVERSEAS_CLOUD_REGION_RE,
    OVERSEAS_PROCESSES,
    SUPERAPP_CN_PROCESSES,
)


@dataclass(slots=True)
class ClassifierConfig:
    """Tuning knobs and user-extensible rule sets for CNClassifier."""

    # User extensions / overrides
    extra_cn_allowlist: frozenset[str] = field(default_factory=frozenset)
    extra_hard_overseas: frozenset[str] = field(default_factory=frozenset)
    extra_grey_zone: frozenset[str] = field(default_factory=frozenset)
    removed_grey_zone: frozenset[str] = field(default_factory=frozenset)
    extra_cn_cdn_infra: frozenset[str] = field(default_factory=frozenset)
    extra_dedicated_cn_processes: frozenset[str] = field(default_factory=frozenset)
    extra_superapp_cn_processes: frozenset[str] = field(default_factory=frozenset)
    extra_overseas_processes: frozenset[str] = field(default_factory=frozenset)
    extra_cn_asns: frozenset[int] = field(default_factory=frozenset)

    # L2 scoring thresholds
    likely_cn_threshold: float = 0.55
    overseas_threshold: float = -0.50
    superapp_min_hits: int = 3
    superapp_exclusive_high_volume_hits: int = 10

    # L4 opt-in probe controls (STRICTLY OFF BY DEFAULT - zero DNS leak)
    enable_probe: bool = False
    probe_likely_cn: bool = False
    max_probes: int = 30


class CNClassifier:
    """High-precision, auditable China Mainland domain classifier."""

    def __init__(
        self,
        *,
        domain_db: DomainDatabase | None = None,
        prober: Prober | None = None,
        decisions: Mapping[str, UserDecision] | None = None,
        config: ClassifierConfig | None = None,
    ) -> None:
        self.domain_db = domain_db or DomainDatabase(source_label="empty")
        self.prober = prober
        self.config = config or ClassifierConfig()

        # Normalize decision keys
        self._decisions: dict[str, UserDecision] = {}
        if decisions:
            for key, dec in decisions.items():
                norm = normalize_host(key)
                norm_key = norm.normalized if norm.is_valid else key.strip().lower().rstrip(".")
                if norm_key:
                    self._decisions[norm_key] = dec

        # Effective merged knowledge sets
        self._cn_allowlist = CN_EXPLICIT_ALLOWLIST | self._norm_set(self.config.extra_cn_allowlist)
        self._hard_overseas = HARD_OVERSEAS_SUFFIXES | self._norm_set(self.config.extra_hard_overseas)
        self._grey_zone = (
            (GREY_ZONE_SUFFIXES | self._norm_set(self.config.extra_grey_zone))
            - self._norm_set(self.config.removed_grey_zone)
        )
        self._cn_cdn_infra = CN_CDN_INFRA_SUFFIXES | self._norm_set(self.config.extra_cn_cdn_infra)
        self._dedicated_cn_procs = DEDICATED_CN_PROCESSES | {
            normalize_process_name(p) for p in self.config.extra_dedicated_cn_processes if p.strip()
        }
        self._superapp_cn_procs = SUPERAPP_CN_PROCESSES | {
            normalize_process_name(p) for p in self.config.extra_superapp_cn_processes if p.strip()
        }
        self._overseas_procs = OVERSEAS_PROCESSES | {
            normalize_process_name(p) for p in self.config.extra_overseas_processes if p.strip()
        }
        self._cn_asns = CN_ASNS | self.config.extra_cn_asns

    @staticmethod
    def _norm_set(items: frozenset[str]) -> frozenset[str]:
        result: set[str] = set()
        for item in items:
            cleaned = item.strip().lower().lstrip(".").rstrip(".")
            if cleaned:
                result.add(cleaned)
        return frozenset(result)

    def _lookup_user_decision(self, hostname: str) -> UserDecision | None:
        if not self._decisions:
            return None
        if hostname in self._decisions:
            return self._decisions[hostname]
        for suffix in iter_domain_suffixes(hostname, include_tld=False):
            if suffix in self._decisions:
                return self._decisions[suffix]
        return None

    def classify(
        self,
        observation: DomainObservation | str,
        *,
        enable_probe: bool | None = None,
    ) -> ClassificationResult:
        """Classify a single hostname or DomainObservation."""
        obs = (
            DomainObservation(hostname=observation)
            if isinstance(observation, str)
            else observation
        )
        allow_probe = self.config.enable_probe if enable_probe is None else enable_probe

        norm = normalize_host(obs.hostname)
        if not norm.is_valid:
            return ClassificationResult(
                raw_host=obs.hostname,
                hostname=norm.normalized,
                root_domain="",
                classification=Classification.LOCAL_OR_SPECIAL,
                confidence=1.0,
                score=0.0,
                matched_layer="L0",
                signals=[Signal("L0", "invalid_host", 0.0, f"Invalid hostname: {obs.hostname!r}")],
            )

        decision = self._lookup_user_decision(norm.normalized)

        # Stage 0: Non-routable / Local / Fake-IP / Private IP / Public IP handling
        if norm.is_local_domain:
            return ClassificationResult(
                raw_host=obs.hostname,
                hostname=norm.normalized,
                root_domain=norm.root_domain,
                classification=Classification.LOCAL_OR_SPECIAL,
                confidence=1.0,
                score=0.0,
                matched_layer="L0",
                user_decision=decision,
                signals=[
                    Signal(
                        "L0",
                        "local_or_special_domain",
                        0.0,
                        f"Local or special-use domain ({norm.normalized})",
                    )
                ],
            )

        if norm.is_ip:
            return self._classify_ip_literal(obs, norm, decision=decision, allow_probe=allow_probe)

        hostname = norm.normalized
        root_domain = norm.root_domain
        signals: list[Signal] = []

        if decision is not None:
            signals.append(
                Signal(
                    "L0",
                    f"user_decision_{decision.action.value}",
                    0.0,
                    f"User marked {decision.domain} as {decision.action.value}"
                    + (f" ({decision.note})" if decision.note else ""),
                )
            )

        # Stage 1: Protection & Veto Guards (MUST run BEFORE L1 & L2!)
        explicit_cn_match = match_suffix_set(hostname, self._cn_allowlist)
        if explicit_cn_match is None:
            overseas_match = match_suffix_set(hostname, self._hard_overseas)
            if overseas_match is not None:
                l1_shadow = self.domain_db.match(hostname)
                vetoed = l1_shadow.matched_rule if l1_shadow.matched else ""
                signals.append(
                    Signal(
                        "VETO",
                        "hard_overseas_guard",
                        -1.0,
                        f"Protected overseas domain suffix: {overseas_match}",
                    )
                )
                if vetoed:
                    signals.append(
                        Signal(
                            "VETO",
                            "vetoed_l1_pollution",
                            0.0,
                            f"Blocked L1 match '{vetoed}' via hard overseas guard",
                        )
                    )
                return ClassificationResult(
                    raw_host=obs.hostname,
                    hostname=hostname,
                    root_domain=root_domain,
                    classification=Classification.OVERSEAS,
                    confidence=0.99,
                    score=-1.0,
                    matched_layer="VETO",
                    signals=signals,
                    user_decision=decision,
                    vetoed_l1_match=vetoed,
                )

            grey_match = match_suffix_set(hostname, self._grey_zone)
            if grey_match is not None:
                l1_shadow = self.domain_db.match(hostname)
                vetoed = l1_shadow.matched_rule if l1_shadow.matched else ""
                signals.append(
                    Signal(
                        "VETO",
                        "grey_zone_protection",
                        0.0,
                        f"Cross-border / global CDN grey-zone suffix: {grey_match}",
                    )
                )
                if vetoed:
                    signals.append(
                        Signal(
                            "VETO",
                            "vetoed_l1_grey_zone",
                            0.0,
                            f"Blocked L1 auto-DIRECT match '{vetoed}' via grey-zone protection",
                        )
                    )
                return ClassificationResult(
                    raw_host=obs.hostname,
                    hostname=hostname,
                    root_domain=root_domain,
                    classification=Classification.GREY_ZONE,
                    confidence=0.92,
                    score=0.0,
                    matched_layer="VETO",
                    signals=signals,
                    user_decision=decision,
                    vetoed_l1_match=vetoed,
                )

        # Multi-region CN cloud overseas-region veto (catches cn-hongkong / ap-singapore / us-west-1)
        multi_region_cloud = match_suffix_set(hostname, MULTI_REGION_CN_CLOUD_SUFFIXES)
        if multi_region_cloud is not None:
            overseas_region = OVERSEAS_CLOUD_REGION_RE.search(hostname)
            if overseas_region is not None:
                l1_shadow = self.domain_db.match(hostname)
                vetoed = l1_shadow.matched_rule if l1_shadow.matched else ""
                signals.append(
                    Signal(
                        "VETO",
                        "cn_cloud_overseas_region",
                        -0.95,
                        f"Multi-region cloud {multi_region_cloud} in non-Mainland region '{overseas_region.group(1)}'",
                    )
                )
                return ClassificationResult(
                    raw_host=obs.hostname,
                    hostname=hostname,
                    root_domain=root_domain,
                    classification=Classification.OVERSEAS,
                    confidence=0.95,
                    score=-0.95,
                    matched_layer="VETO",
                    signals=signals,
                    user_decision=decision,
                    vetoed_l1_match=vetoed,
                )

        # Stage 2: L1 High-Confidence Offline Truth (Institutional TLDs, Explicit CN Allowlist, L1 DB)
        inst_match = match_suffix_set(hostname, CN_INSTITUTIONAL_SUFFIXES)
        if inst_match is not None:
            signals.append(
                Signal(
                    "L1",
                    "cn_institutional_tld",
                    1.0,
                    f"Mainland China institutional TLD: .{inst_match}",
                )
            )
            rule_kind, rule_target = self._safe_rule_suggestion(hostname, root_domain, root_domain)
            return ClassificationResult(
                raw_host=obs.hostname,
                hostname=hostname,
                root_domain=root_domain,
                classification=Classification.CONFIRMED_CN,
                confidence=0.99,
                score=1.0,
                matched_layer="L1",
                signals=signals,
                recommended_rule_kind=rule_kind,
                recommended_target=rule_target,
                user_decision=decision,
            )

        if explicit_cn_match is not None:
            signals.append(
                Signal(
                    "L1",
                    "cn_explicit_localized_entity",
                    0.97,
                    f"Explicit China Mainland localized service: {explicit_cn_match}",
                )
            )
            rule_kind, rule_target = self._safe_rule_suggestion(
                hostname, root_domain, explicit_cn_match
            )
            return ClassificationResult(
                raw_host=obs.hostname,
                hostname=hostname,
                root_domain=root_domain,
                classification=Classification.CONFIRMED_CN,
                confidence=0.97,
                score=0.97,
                matched_layer="L1",
                signals=signals,
                recommended_rule_kind=rule_kind,
                recommended_target=rule_target,
                user_decision=decision,
            )

        l1_match = self.domain_db.match(hostname)
        if l1_match.matched:
            if l1_match.match_type == "exact":
                signals.append(
                    Signal(
                        "L1",
                        "l1_db_exact_match",
                        0.98,
                        f"Matched L1 offline DB exact rule: {l1_match.matched_rule}",
                    )
                )
                return ClassificationResult(
                    raw_host=obs.hostname,
                    hostname=hostname,
                    root_domain=root_domain,
                    classification=Classification.CONFIRMED_CN,
                    confidence=0.98,
                    score=0.98,
                    matched_layer="L1",
                    signals=signals,
                    recommended_rule_kind=RuleSuggestionKind.DOMAIN,
                    recommended_target=hostname,
                    user_decision=decision,
                )

            signals.append(
                Signal(
                    "L1",
                    "l1_db_suffix_match",
                    0.96,
                    f"Matched L1 offline DB suffix rule: {l1_match.matched_rule}",
                )
            )
            if multi_region_cloud is not None:
                mainland_region = MAINLAND_CLOUD_REGION_RE.search(hostname)
                if mainland_region is not None:
                    signals.append(
                        Signal(
                            "L1",
                            "cn_cloud_mainland_region_verified",
                            0.0,
                            f"Confirmed Mainland region '{mainland_region.group(1)}' on {multi_region_cloud}",
                        )
                    )
                # Multi-region cloud: never suggest blanket DOMAIN-SUFFIX on the cloud root
                rule_kind, rule_target = RuleSuggestionKind.DOMAIN, hostname
            else:
                rule_kind, rule_target = self._safe_rule_suggestion(
                    hostname, root_domain, l1_match.matched_rule
                )
            return ClassificationResult(
                raw_host=obs.hostname,
                hostname=hostname,
                root_domain=root_domain,
                classification=Classification.CONFIRMED_CN,
                confidence=0.96,
                score=0.96,
                matched_layer="L1",
                signals=signals,
                recommended_rule_kind=rule_kind,
                recommended_target=rule_target,
                user_decision=decision,
            )

        # Stage 3: L2 Multi-Signal Static + Process Affinity Scoring
        score = 0.0

        # 3a. ccTLD signals
        if norm.tld in CN_CCTLDS:
            score += 0.65
            signals.append(Signal("L2", "cn_cctld", 0.65, f"Mainland China ccTLD: .{norm.tld}"))
        elif norm.tld in NON_MAINLAND_CCTLDS:
            score -= 0.40
            signals.append(
                Signal("L2", "non_mainland_cctld", -0.40, f"Non-Mainland ccTLD: .{norm.tld}")
            )

        # 3b. Multi-region CN cloud (Mainland region or generic)
        if multi_region_cloud is not None:
            mainland_region = MAINLAND_CLOUD_REGION_RE.search(hostname)
            if mainland_region is not None:
                score += 0.80
                signals.append(
                    Signal(
                        "L2",
                        "cn_cloud_mainland_region",
                        0.80,
                        f"CN cloud {multi_region_cloud} in Mainland region '{mainland_region.group(1)}'",
                    )
                )
            else:
                score += 0.55
                signals.append(
                    Signal(
                        "L2",
                        "cn_cloud_generic",
                        0.55,
                        f"CN cloud platform domain: {multi_region_cloud}",
                    )
                )

        # 3c. Pure CN CDN / Infrastructure suffix
        cn_cdn_match = match_suffix_set(hostname, self._cn_cdn_infra)
        if cn_cdn_match is not None:
            score += 0.75
            signals.append(
                Signal(
                    "L2",
                    "cn_cdn_infra_suffix",
                    0.75,
                    f"Domestic CDN / infrastructure suffix: {cn_cdn_match}",
                )
            )

        # 3d. Purity-weighted Process Affinity
        proc_delta, proc_signal = self._score_process_affinity(obs.process_counts)
        if proc_signal is not None:
            score += proc_delta
            signals.append(proc_signal)

        # 3e. Proxy failure-rate corroboration (never standalone; only reinforces positive CN hints)
        if score > 0 and obs.request_count >= 5 and obs.fail_rate >= 0.40:
            score += 0.10
            signals.append(
                Signal(
                    "L2",
                    "high_proxy_failure_rate",
                    0.10,
                    f"High failure rate under proxy ({obs.fail_count}/{obs.request_count}, {obs.fail_rate:.0%})",
                )
            )

        clamped_score = max(-1.0, min(1.0, score))
        if clamped_score >= self.config.likely_cn_threshold:
            classification = Classification.LIKELY_CN
            confidence = min(0.90, 0.50 + 0.40 * min(clamped_score, 1.0))
            matched_layer = "L2"
            # Never widen a process-only subdomain hit to its unverified root domain
            preferred = cn_cdn_match or (root_domain if norm.tld in CN_CCTLDS else hostname)
            rule_kind, rule_target = self._safe_rule_suggestion(hostname, root_domain, preferred)
        elif clamped_score <= self.config.overseas_threshold:
            classification = Classification.OVERSEAS
            confidence = min(0.90, 0.50 + 0.40 * min(abs(clamped_score), 1.0))
            matched_layer = "L2"
            rule_kind, rule_target = RuleSuggestionKind.NONE, ""
        else:
            classification = Classification.UNKNOWN
            confidence = max(0.20, 0.50 - abs(clamped_score) * 0.20)
            matched_layer = "L2" if signals else "NONE"
            rule_kind, rule_target = RuleSuggestionKind.NONE, ""

        result = ClassificationResult(
            raw_host=obs.hostname,
            hostname=hostname,
            root_domain=root_domain,
            classification=classification,
            confidence=confidence,
            score=clamped_score,
            matched_layer=matched_layer,
            signals=signals,
            recommended_rule_kind=rule_kind,
            recommended_target=rule_target,
            user_decision=decision,
        )

        # Stage 4: L4 Explicit Opt-in Active Probe (ONLY when explicitly enabled)
        should_probe = (
            allow_probe
            and self.prober is not None
            and decision is None
            and (
                result.classification == Classification.UNKNOWN
                or (
                    self.config.probe_likely_cn
                    and result.classification == Classification.LIKELY_CN
                )
            )
        )
        if should_probe and self.prober is not None:
            return self._apply_l4_probe(result, self.prober.probe(hostname))

        return result

    def classify_batch(
        self,
        observations: Sequence[DomainObservation],
        *,
        enable_probe: bool | None = None,
        max_probes: int | None = None,
    ) -> list[ClassificationResult]:
        """Classify a batch of observations with traffic-prioritized L4 probe budgeting."""
        allow_probe = self.config.enable_probe if enable_probe is None else enable_probe
        budget = self.config.max_probes if max_probes is None else max_probes

        # First pass: 100% offline classification (L0 -> VETO -> L1 -> L2)
        results = [self.classify(obs, enable_probe=False) for obs in observations]

        if not allow_probe or self.prober is None or budget <= 0:
            return results

        # Select top-N highest-impact probe candidates
        candidate_indices: list[int] = []
        for idx, res in enumerate(results):
            if res.user_decision is not None:
                continue
            if res.classification == Classification.UNKNOWN or (
                self.config.probe_likely_cn and res.classification == Classification.LIKELY_CN
            ):
                candidate_indices.append(idx)

        candidate_indices.sort(
            key=lambda i: (observations[i].request_count, observations[i].total_bytes),
            reverse=True,
        )

        probes_used = 0
        for idx in candidate_indices:
            if probes_used >= budget:
                break
            obs = observations[idx]
            res = results[idx]
            norm = normalize_host(obs.hostname)
            if norm.is_ip and not norm.is_private_or_special_ip:
                geo = self.prober.probe_ip(norm.normalized)
                probes_used += 1
                if geo is not None:
                    results[idx] = self._finalize_ip_probe(res, geo)
            elif not norm.is_ip and norm.is_valid and not norm.is_local_domain:
                probe = self.prober.probe(res.hostname)
                if not probe.from_cache:
                    probes_used += 1
                results[idx] = self._apply_l4_probe(res, probe)

        return results

    def _classify_ip_literal(
        self,
        obs: DomainObservation,
        norm: NormalizedHost,
        *,
        decision: UserDecision | None,
        allow_probe: bool,
    ) -> ClassificationResult:
        if norm.is_fake_ip:
            return ClassificationResult(
                raw_host=obs.hostname,
                hostname=norm.normalized,
                root_domain="",
                classification=Classification.LOCAL_OR_SPECIAL,
                confidence=1.0,
                score=0.0,
                matched_layer="L0",
                user_decision=decision,
                signals=[
                    Signal(
                        "L0",
                        "surge_fake_ip",
                        0.0,
                        f"Surge Fake-IP address ({norm.normalized} in 198.18.0.0/15)",
                    )
                ],
            )
        if norm.is_private_or_special_ip:
            return ClassificationResult(
                raw_host=obs.hostname,
                hostname=norm.normalized,
                root_domain="",
                classification=Classification.LOCAL_OR_SPECIAL,
                confidence=1.0,
                score=0.0,
                matched_layer="L0",
                user_decision=decision,
                signals=[
                    Signal(
                        "L0",
                        "private_or_special_ip",
                        0.0,
                        f"Private / LAN / special-use IP address ({norm.normalized})",
                    )
                ],
            )

        base = ClassificationResult(
            raw_host=obs.hostname,
            hostname=norm.normalized,
            root_domain="",
            classification=Classification.UNKNOWN,
            confidence=0.30,
            score=0.0,
            matched_layer="L0",
            user_decision=decision,
            signals=[
                Signal(
                    "L0",
                    "public_ip_literal",
                    0.0,
                    f"Public IP literal ({norm.normalized}); cannot emit DOMAIN-SUFFIX",
                )
            ],
        )
        if allow_probe and self.prober is not None and decision is None:
            geo = self.prober.probe_ip(norm.normalized)
            if geo is not None:
                return self._finalize_ip_probe(base, geo)
        return base

    def _finalize_ip_probe(
        self, base: ClassificationResult, geo: IPGeoInfo
    ) -> ClassificationResult:
        signals = list(base.signals)
        cc = geo.country_code.upper()
        probe = ProbeResult(
            hostname=base.hostname,
            backend="geoip",
            ips=(base.hostname,),
            geo_records=(geo,),
        )
        if cc == "CN":
            asn_verified = geo.asn is not None and geo.asn in self._cn_asns
            conf = 0.92 if asn_verified else 0.80
            signals.append(
                Signal(
                    "L4",
                    "ip_geoip_cn_asn_verified" if asn_verified else "ip_geoip_cn",
                    0.90 if asn_verified else 0.75,
                    f"GeoIP={cc}, ASN=AS{geo.asn} ({geo.as_org})" if geo.asn else f"GeoIP={cc}",
                )
            )
            return ClassificationResult(
                raw_host=base.raw_host,
                hostname=base.hostname,
                root_domain="",
                classification=Classification.PROBED_CN,
                confidence=conf,
                score=conf,
                matched_layer="L4",
                signals=signals,
                recommended_rule_kind=RuleSuggestionKind.NONE,
                recommended_target="",
                user_decision=base.user_decision,
                probe_result=probe,
            )
        if cc:
            signals.append(
                Signal(
                    "L4",
                    "ip_geoip_overseas",
                    -0.88,
                    f"GeoIP={cc}" + (f", ASN=AS{geo.asn} ({geo.as_org})" if geo.asn else ""),
                )
            )
            return ClassificationResult(
                raw_host=base.raw_host,
                hostname=base.hostname,
                root_domain="",
                classification=Classification.OVERSEAS,
                confidence=0.88,
                score=-0.88,
                matched_layer="L4",
                signals=signals,
                recommended_rule_kind=RuleSuggestionKind.NONE,
                recommended_target="",
                user_decision=base.user_decision,
                probe_result=probe,
            )
        return base

    def _score_process_affinity(
        self, process_counts: Mapping[str, int]
    ) -> tuple[float, Signal | None]:
        if not process_counts:
            return 0.0, None

        dedicated_cn = 0
        superapp_cn = 0
        overseas = 0
        neutral = 0
        other = 0
        top_cn_names: list[str] = []

        for proc, raw_count in process_counts.items():
            count = max(0, int(raw_count))
            if count == 0:
                continue
            norm_proc = normalize_process_name(proc)
            if not norm_proc:
                continue
            if norm_proc in self._overseas_procs:
                overseas += count
            elif norm_proc in self._dedicated_cn_procs:
                dedicated_cn += count
                top_cn_names.append(norm_proc)
            elif norm_proc in self._superapp_cn_procs:
                superapp_cn += count
                top_cn_names.append(norm_proc)
            elif norm_proc in NEUTRAL_PROCESSES:
                neutral += count
            else:
                other += count

        total = dedicated_cn + superapp_cn + overseas + neutral + other
        if total == 0:
            return 0.0, None

        overseas_ratio = overseas / total
        dedicated_ratio = dedicated_cn / total
        cn_total = dedicated_cn + superapp_cn
        cn_ratio = cn_total / total
        proc_summary = ", ".join(sorted(set(top_cn_names))[:3])

        if overseas > 0 and overseas_ratio >= 0.50:
            return (
                -0.55,
                Signal(
                    "L2",
                    "overseas_process_affinity",
                    -0.55,
                    f"Dominated by overseas app processes ({overseas}/{total} hits, {overseas_ratio:.0%})",
                ),
            )

        if dedicated_cn >= 1 and dedicated_ratio >= 0.70 and overseas == 0:
            return (
                0.60,
                Signal(
                    "L2",
                    "dedicated_cn_process_affinity",
                    0.60,
                    f"Initiated by dedicated CN app(s): {proc_summary} ({dedicated_cn}/{total} hits, {dedicated_ratio:.0%})",
                ),
            )

        if cn_total >= self.config.superapp_min_hits and cn_ratio >= 0.80 and overseas == 0:
            if (
                neutral == 0
                and other == 0
                and cn_total >= self.config.superapp_exclusive_high_volume_hits
            ):
                return (
                    0.55,
                    Signal(
                        "L2",
                        "superapp_cn_exclusive_high_volume",
                        0.55,
                        f"Exclusively hit by CN super-app(s) ({proc_summary}, {cn_total} hits, 100% purity)",
                    ),
                )
            return (
                0.38,
                Signal(
                    "L2",
                    "superapp_cn_process_hint",
                    0.38,
                    f"Mainly hit by CN super-app(s): {proc_summary} ({cn_total}/{total} hits; needs corroboration)",
                ),
            )

        return 0.0, None

    def _apply_l4_probe(
        self, base: ClassificationResult, probe: ProbeResult
    ) -> ClassificationResult:
        signals = list(base.signals)
        if probe.error:
            signals.append(
                Signal("L4", "probe_error", 0.0, f"L4 probe ({probe.backend}) failed: {probe.error}")
            )
            return ClassificationResult(
                raw_host=base.raw_host,
                hostname=base.hostname,
                root_domain=base.root_domain,
                classification=base.classification,
                confidence=base.confidence,
                score=base.score,
                matched_layer=base.matched_layer,
                signals=signals,
                recommended_rule_kind=base.recommended_rule_kind,
                recommended_target=base.recommended_target,
                user_decision=base.user_decision,
                probe_result=probe,
            )

        # 1. CNAME Chain Inspection (global CDN veto runs first!)
        global_cdn_cname: str | None = None
        cn_cdn_cname: str | None = None
        for cname in probe.cnames:
            if global_cdn_cname is None:
                hit = match_suffix_set(cname, GLOBAL_CDN_CNAME_SUFFIXES)
                if hit is not None:
                    global_cdn_cname = f"{cname} ({hit})"
            if cn_cdn_cname is None:
                hit = match_suffix_set(cname, CN_CDN_CNAME_SUFFIXES)
                if hit is not None:
                    cn_cdn_cname = f"{cname} ({hit})"

        if global_cdn_cname is not None:
            signals.append(
                Signal(
                    "L4",
                    "probe_cname_global_cdn",
                    0.0,
                    f"CNAME points to global CDN: {global_cdn_cname}",
                )
            )
            return ClassificationResult(
                raw_host=base.raw_host,
                hostname=base.hostname,
                root_domain=base.root_domain,
                classification=Classification.GREY_ZONE,
                confidence=0.88,
                score=0.0,
                matched_layer="L4",
                signals=signals,
                recommended_rule_kind=RuleSuggestionKind.NONE,
                recommended_target="",
                user_decision=base.user_decision,
                probe_result=probe,
            )

        if cn_cdn_cname is not None:
            signals.append(
                Signal(
                    "L4",
                    "probe_cname_cn_cdn",
                    0.85,
                    f"CNAME points to Mainland China CDN: {cn_cdn_cname}",
                )
            )

        # 2. GeoIP + ASN analysis across ALL valid public IPs
        valid_geo = [g for g in probe.geo_records if g.country_code]
        cn_records = [g for g in valid_geo if g.country_code.upper() == "CN"]
        non_cn_records = [g for g in valid_geo if g.country_code.upper() != "CN"]
        cn_asn_records = [
            g for g in cn_records if g.asn is not None and g.asn in self._cn_asns
        ]

        if cn_records and non_cn_records:
            countries = sorted({g.country_code.upper() for g in valid_geo})
            signals.append(
                Signal(
                    "L4",
                    "probe_mixed_cn_overseas_ips",
                    0.0,
                    f"Mixed Mainland and non-Mainland IPs resolved: {', '.join(countries)}",
                )
            )
            return ClassificationResult(
                raw_host=base.raw_host,
                hostname=base.hostname,
                root_domain=base.root_domain,
                classification=Classification.GREY_ZONE,
                confidence=0.82,
                score=0.0,
                matched_layer="L4",
                signals=signals,
                recommended_rule_kind=RuleSuggestionKind.NONE,
                recommended_target="",
                user_decision=base.user_decision,
                probe_result=probe,
            )

        if cn_records and not non_cn_records:
            # L4 only probed `base.hostname`; keep rule scoped to probed host rather than unprobed root
            rule_kind, rule_target = self._safe_rule_suggestion(
                base.hostname, base.root_domain, base.hostname
            )
            if cn_asn_records or cn_cdn_cname is not None:
                asn_desc = (
                    ", ".join(f"AS{g.asn}" for g in cn_asn_records[:3])
                    if cn_asn_records
                    else "CN CDN CNAME"
                )
                signals.append(
                    Signal(
                        "L4",
                        "probe_geoip_cn_asn_verified",
                        0.92,
                        f"All {len(cn_records)} public IP(s) in CN verified via {asn_desc}",
                    )
                )
                return ClassificationResult(
                    raw_host=base.raw_host,
                    hostname=base.hostname,
                    root_domain=base.root_domain,
                    classification=Classification.PROBED_CN,
                    confidence=0.92,
                    score=0.92,
                    matched_layer="L4",
                    signals=signals,
                    recommended_rule_kind=rule_kind,
                    recommended_target=rule_target,
                    user_decision=base.user_decision,
                    probe_result=probe,
                )

            signals.append(
                Signal(
                    "L4",
                    "probe_geoip_cn_unverified_asn",
                    0.80,
                    f"All {len(cn_records)} public IP(s) in CN (ASN not in curated Mainland list)",
                )
            )
            return ClassificationResult(
                raw_host=base.raw_host,
                hostname=base.hostname,
                root_domain=base.root_domain,
                classification=Classification.PROBED_CN,
                confidence=0.80,
                score=0.80,
                matched_layer="L4",
                signals=signals,
                recommended_rule_kind=rule_kind,
                recommended_target=rule_target,
                user_decision=base.user_decision,
                probe_result=probe,
            )

        if non_cn_records and not cn_records:
            countries = sorted({g.country_code.upper() for g in non_cn_records})
            if cn_cdn_cname is not None:
                signals.append(
                    Signal(
                        "L4",
                        "probe_cn_cdn_cname_but_overseas_ip",
                        0.0,
                        f"CN CDN CNAME resolved to non-Mainland IP(s): {', '.join(countries)}",
                    )
                )
                return ClassificationResult(
                    raw_host=base.raw_host,
                    hostname=base.hostname,
                    root_domain=base.root_domain,
                    classification=Classification.GREY_ZONE,
                    confidence=0.75,
                    score=0.0,
                    matched_layer="L4",
                    signals=signals,
                    recommended_rule_kind=RuleSuggestionKind.NONE,
                    recommended_target="",
                    user_decision=base.user_decision,
                    probe_result=probe,
                )

            signals.append(
                Signal(
                    "L4",
                    "probe_geoip_all_overseas",
                    -0.88,
                    f"All {len(non_cn_records)} public IP(s) outside Mainland China: {', '.join(countries)}",
                )
            )
            return ClassificationResult(
                raw_host=base.raw_host,
                hostname=base.hostname,
                root_domain=base.root_domain,
                classification=Classification.OVERSEAS,
                confidence=0.88,
                score=-0.88,
                matched_layer="L4",
                signals=signals,
                recommended_rule_kind=RuleSuggestionKind.NONE,
                recommended_target="",
                user_decision=base.user_decision,
                probe_result=probe,
            )

        # No valid GeoIP records available: fall back to CNAME if it was a Mainland CDN
        if cn_cdn_cname is not None:
            rule_kind, rule_target = self._safe_rule_suggestion(
                base.hostname, base.root_domain, base.hostname
            )
            return ClassificationResult(
                raw_host=base.raw_host,
                hostname=base.hostname,
                root_domain=base.root_domain,
                classification=Classification.PROBED_CN,
                confidence=0.85,
                score=0.85,
                matched_layer="L4",
                signals=signals,
                recommended_rule_kind=rule_kind,
                recommended_target=rule_target,
                user_decision=base.user_decision,
                probe_result=probe,
            )

        signals.append(
            Signal("L4", "probe_no_public_ip_or_geo", 0.0, "L4 probe returned no public IP/GeoIP data")
        )
        return ClassificationResult(
            raw_host=base.raw_host,
            hostname=base.hostname,
            root_domain=base.root_domain,
            classification=base.classification,
            confidence=base.confidence,
            score=base.score,
            matched_layer=base.matched_layer,
            signals=signals,
            recommended_rule_kind=base.recommended_rule_kind,
            recommended_target=base.recommended_target,
            user_decision=base.user_decision,
            probe_result=probe,
        )

    @staticmethod
    def _safe_rule_suggestion(
        hostname: str, root_domain: str, preferred_suffix: str
    ) -> tuple[RuleSuggestionKind, str]:
        """Choose the safest Surge rule type (never widen a shared multi-tenant suffix)."""
        target = preferred_suffix or root_domain or hostname
        if is_shared_multi_tenant_domain(target) is not None or is_shared_multi_tenant_domain(hostname) is not None:
            return RuleSuggestionKind.DOMAIN, hostname
        # Keep specificity: if L1 matched a narrower subdomain suffix than root_domain, keep it
        if target and "." in target:
            return RuleSuggestionKind.DOMAIN_SUFFIX, target
        return RuleSuggestionKind.DOMAIN, hostname
