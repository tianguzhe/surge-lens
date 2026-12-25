"""Optimized multi-stage China Mainland (CN) domain classification engine.

Pipeline order (fixing precedence & false-positive bugs in naive L1->L2->L3->L4):
  Stage 0 (L0):   Normalization, IDN punycode, Fake-IP/LAN/local pre-filter, User decisions
  Stage 1 (VETO): Protection guards BEFORE L1/L2 (Explicit CN allowlist -> Hard Overseas ->
                  Grey-Zone protection -> Multi-region CN cloud overseas-region veto)
  Stage 2 (L1):   Offline China Mainland domain truth DB (exact + suffix) & CN institutional TLDs
  Stage 3 (L2):   Multi-signal weighted scoring (ccTLD, CN CDN/infra, region-aware CN cloud,
                  purity-weighted process affinity, failure-rate corroboration)
  Stage 4 (L4):   Read-only SQLite cache reuse (offline) + explicit opt-in active probe
                  (`enable_probe=True` ONLY): CNAME CDN inspection + GeoIP/ASN verification
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from surgelens.cn_detector.domain_db import DomainDatabase
from surgelens.cn_detector.domain_utils import (
    NormalizedHost,
    is_safe_suffix,
    is_shared_multi_tenant_domain,
    iter_domain_suffixes,
    match_suffix_set,
    normalize_host,
    normalize_process_name,
    parent_suffixes,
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
from surgelens.cn_detector.prober import ProbeCache, Prober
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
    NON_MAINLAND_CCTLDS,
    OVERSEAS_CLOUD_REGION_RE,
    OVERSEAS_PROCESSES,
    SUPERAPP_CN_PROCESSES,
)


@dataclass(slots=True)
class ClassifierConfig:
    """Tuning knobs and user-extensible rule sets for CNClassifier."""

    extra_cn_allowlist: frozenset[str] = field(default_factory=frozenset)
    extra_hard_overseas: frozenset[str] = field(default_factory=frozenset)
    extra_grey_zone: frozenset[str] = field(default_factory=frozenset)
    removed_grey_zone: frozenset[str] = field(default_factory=frozenset)
    extra_cn_cdn_infra: frozenset[str] = field(default_factory=frozenset)
    extra_dedicated_cn_processes: frozenset[str] = field(default_factory=frozenset)
    extra_superapp_cn_processes: frozenset[str] = field(default_factory=frozenset)
    extra_overseas_processes: frozenset[str] = field(default_factory=frozenset)
    extra_cn_asns: frozenset[int] = field(default_factory=frozenset)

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
        probe_cache: ProbeCache | None = None,
        decisions: Mapping[str, UserDecision] | None = None,
        config: ClassifierConfig | None = None,
    ) -> None:
        self.domain_db = domain_db or DomainDatabase(source_label="empty")
        self.prober = prober
        self.probe_cache = probe_cache
        self.config = config or ClassifierConfig()

        self._decisions: dict[str, UserDecision] = {}
        if decisions:
            for key, dec in decisions.items():
                norm = normalize_host(key)
                norm_key = norm.normalized if norm.is_valid else key.strip().lower().rstrip(".")
                if norm_key:
                    self._decisions[norm_key] = dec

        self._cn_allowlist = CN_EXPLICIT_ALLOWLIST | self._norm_set(self.config.extra_cn_allowlist)
        self._hard_overseas = HARD_OVERSEAS_SUFFIXES | self._norm_set(self.config.extra_hard_overseas)
        self._grey_zone = (
            (GREY_ZONE_SUFFIXES | self._norm_set(self.config.extra_grey_zone))
            - self._norm_set(self.config.removed_grey_zone)
        )
        self._cn_cdn_infra = CN_CDN_INFRA_SUFFIXES | self._norm_set(self.config.extra_cn_cdn_infra)
        self._protected_parents = parent_suffixes(self._hard_overseas | self._grey_zone)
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
        return frozenset(cleaned for item in items if (cleaned := item.strip().lower().strip(".")))

    def _lookup_user_decision(self, hostname: str) -> UserDecision | None:
        if not self._decisions:
            return None
        if hostname in self._decisions:
            return self._decisions[hostname]
        for suffix in iter_domain_suffixes(hostname, include_tld=False):
            if suffix in self._decisions:
                return self._decisions[suffix]
        return None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def classify(
        self,
        observation: DomainObservation | str,
        *,
        enable_probe: bool | None = None,
    ) -> ClassificationResult:
        """Classify a single hostname or DomainObservation through stages L0 -> VETO -> L1 -> L2 -> L4."""
        obs = DomainObservation(hostname=observation) if isinstance(observation, str) else observation
        allow_probe = self.config.enable_probe if enable_probe is None else enable_probe

        norm = normalize_host(obs.hostname)
        if not norm.is_valid:
            return self._make_result(
                obs.hostname, norm.normalized, "", Classification.LOCAL_OR_SPECIAL,
                1.0, 0.0, "L0", [Signal("L0", "invalid_host", 0.0, f"Invalid hostname: {obs.hostname!r}")],
            )

        decision = self._lookup_user_decision(norm.normalized)
        if norm.is_local_domain:
            return self._make_result(
                obs.hostname, norm.normalized, norm.root_domain, Classification.LOCAL_OR_SPECIAL,
                1.0, 0.0, "L0",
                [Signal("L0", "local_or_special_domain", 0.0, f"Local or special-use domain ({norm.normalized})")],
                decision=decision,
            )
        if norm.is_ip:
            return self._classify_ip_literal(obs, norm, decision=decision, allow_probe=allow_probe)

        signals: list[Signal] = []
        if decision is not None:
            note = f" ({decision.note})" if decision.note else ""
            signals.append(
                Signal("L0", f"user_decision_{decision.action.value}", 0.0,
                       f"User marked {decision.domain} as {decision.action.value}{note}")
            )

        explicit_cn = match_suffix_set(norm.normalized, self._cn_allowlist)
        multi_region_cloud = match_suffix_set(norm.normalized, MULTI_REGION_CN_CLOUD_SUFFIXES)

        # Stage 1: Protection & Veto Guards (always before L1/L2)
        veto_res = self._check_protection_veto(
            obs, norm, signals, decision=decision, explicit_cn=explicit_cn, multi_region_cloud=multi_region_cloud
        )
        if veto_res is not None:
            return veto_res

        # Stage 2: L1 High-Confidence Offline Truth
        l1_res = self._check_l1_truth(
            obs, norm, signals, decision=decision, explicit_cn=explicit_cn, multi_region_cloud=multi_region_cloud
        )
        if l1_res is not None:
            return l1_res

        # Stage 3: L2 Multi-Signal Static + Process Affinity Scoring
        result = self._score_l2_signals(
            obs, norm, signals, decision=decision, multi_region_cloud=multi_region_cloud
        )

        # Stage 4a: 100% offline read-only cache reuse (zero network, zero DNS)
        eligible_for_l4 = decision is None and (
            result.classification == Classification.UNKNOWN
            or (self.config.probe_likely_cn and result.classification == Classification.LIKELY_CN)
        )
        if eligible_for_l4 and self.probe_cache is not None:
            backend = getattr(self.prober, "backend", None)
            cached = (
                self.probe_cache.get(norm.normalized, backend=backend, require_geo=backend != "doh")
                if backend else self.probe_cache.get_offline_geo_result(norm.normalized)
            )
            if cached is not None:
                return self._apply_l4_probe(result, cached)

        # Stage 4b: L4 Explicit Opt-in Active Probe (ONLY when explicitly enabled)
        if allow_probe and self.prober is not None and eligible_for_l4:
            return self._apply_l4_probe(result, self.prober.probe(norm.normalized))

        return result

    def classify_batch(
        self,
        observations: Sequence[DomainObservation],
        *,
        enable_probe: bool | None = None,
        max_probes: int | None = None,
    ) -> list[ClassificationResult]:
        """Classify a batch of observations with offline cache reuse + traffic-prioritized L4 budget."""
        allow_probe = self.config.enable_probe if enable_probe is None else enable_probe
        budget = self.config.max_probes if max_probes is None else max_probes

        results = [self.classify(obs, enable_probe=False) for obs in observations]
        if not allow_probe or self.prober is None or budget <= 0:
            return results

        candidate_indices = [
            idx
            for idx, res in enumerate(results)
            if res.user_decision is None
            and not (res.probe_result is not None and res.probe_result.from_cache)
            and (
                res.classification == Classification.UNKNOWN
                or (self.config.probe_likely_cn and res.classification == Classification.LIKELY_CN)
            )
        ]
        candidate_indices.sort(
            key=lambda i: (observations[i].request_count, observations[i].total_bytes),
            reverse=True,
        )

        probes_used = 0
        for idx in candidate_indices:
            if probes_used >= budget:
                break
            obs, res = observations[idx], results[idx]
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

    # ------------------------------------------------------------------
    # Stage 1: Protection & Veto Guards
    # ------------------------------------------------------------------
    def _check_protection_veto(
        self,
        obs: DomainObservation,
        norm: NormalizedHost,
        signals: list[Signal],
        *,
        decision: UserDecision | None,
        explicit_cn: str | None,
        multi_region_cloud: str | None,
    ) -> ClassificationResult | None:
        hostname, root_domain = norm.normalized, norm.root_domain

        if explicit_cn is None:
            overseas_match = match_suffix_set(hostname, self._hard_overseas)
            if overseas_match is not None:
                vetoed = self._l1_shadow_match(hostname)
                signals.append(Signal("VETO", "hard_overseas_guard", -1.0,
                                      f"Protected overseas domain suffix: {overseas_match}"))
                if vetoed:
                    signals.append(Signal("VETO", "vetoed_l1_pollution", 0.0,
                                          f"Blocked L1 match '{vetoed}' via hard overseas guard"))
                return self._make_result(
                    obs.hostname, hostname, root_domain, Classification.OVERSEAS,
                    0.99, -1.0, "VETO", signals, decision=decision, vetoed_l1_match=vetoed,
                )

            grey_match = match_suffix_set(hostname, self._grey_zone)
            if grey_match is not None:
                vetoed = self._l1_shadow_match(hostname)
                signals.append(Signal("VETO", "grey_zone_protection", 0.0,
                                      f"Cross-border / global CDN grey-zone suffix: {grey_match}"))
                if vetoed:
                    signals.append(Signal("VETO", "vetoed_l1_grey_zone", 0.0,
                                          f"Blocked L1 auto-DIRECT match '{vetoed}' via grey-zone protection"))
                return self._make_result(
                    obs.hostname, hostname, root_domain, Classification.GREY_ZONE,
                    0.92, 0.0, "VETO", signals, decision=decision, vetoed_l1_match=vetoed,
                )

        if multi_region_cloud is not None:
            overseas_region = OVERSEAS_CLOUD_REGION_RE.search(hostname)
            if overseas_region is not None:
                vetoed = self._l1_shadow_match(hostname)
                signals.append(Signal("VETO", "cn_cloud_overseas_region", -0.95,
                                      f"Multi-region cloud {multi_region_cloud} in non-Mainland region '{overseas_region.group(1)}'"))
                return self._make_result(
                    obs.hostname, hostname, root_domain, Classification.OVERSEAS,
                    0.95, -0.95, "VETO", signals, decision=decision, vetoed_l1_match=vetoed,
                )

        return None

    # ------------------------------------------------------------------
    # Stage 2: L1 Offline Domain Truth
    # ------------------------------------------------------------------
    def _check_l1_truth(
        self,
        obs: DomainObservation,
        norm: NormalizedHost,
        signals: list[Signal],
        *,
        decision: UserDecision | None,
        explicit_cn: str | None,
        multi_region_cloud: str | None,
    ) -> ClassificationResult | None:
        hostname, root_domain = norm.normalized, norm.root_domain

        if self.domain_db.is_excluded(hostname):
            return None

        inst_match = match_suffix_set(hostname, CN_INSTITUTIONAL_SUFFIXES)
        if inst_match is not None:
            signals.append(Signal("L1", "cn_institutional_tld", 1.0,
                                  f"Mainland China institutional TLD: .{inst_match}"))
            kind, target = self._safe_rule_suggestion(hostname, root_domain, root_domain)
            return self._make_result(
                obs.hostname, hostname, root_domain, Classification.CONFIRMED_CN,
                0.99, 1.0, "L1", signals, rule_kind=kind, rule_target=target, decision=decision,
            )

        if explicit_cn is not None:
            signals.append(Signal("L1", "cn_explicit_localized_entity", 0.97,
                                  f"Explicit China Mainland localized service: {explicit_cn}"))
            kind, target = self._safe_rule_suggestion(hostname, root_domain, explicit_cn)
            return self._make_result(
                obs.hostname, hostname, root_domain, Classification.CONFIRMED_CN,
                0.97, 0.97, "L1", signals, rule_kind=kind, rule_target=target, decision=decision,
            )

        l1_match = self.domain_db.match(hostname)
        if not l1_match.matched:
            return None

        if l1_match.match_type == "exact":
            signals.append(Signal("L1", "l1_db_exact_match", 0.98,
                                  f"Matched L1 offline DB exact rule: {l1_match.matched_rule}"))
            return self._make_result(
                obs.hostname, hostname, root_domain, Classification.CONFIRMED_CN,
                0.98, 0.98, "L1", signals,
                rule_kind=RuleSuggestionKind.DOMAIN, rule_target=hostname, decision=decision,
            )

        signals.append(Signal("L1", "l1_db_suffix_match", 0.96,
                              f"Matched L1 offline DB suffix rule: {l1_match.matched_rule}"))
        if multi_region_cloud is not None:
            mainland_region = MAINLAND_CLOUD_REGION_RE.search(hostname)
            if mainland_region is not None:
                signals.append(Signal("L1", "cn_cloud_mainland_region_verified", 0.0,
                                      f"Confirmed Mainland region '{mainland_region.group(1)}' on {multi_region_cloud}"))
            kind, target = RuleSuggestionKind.DOMAIN, hostname
        else:
            kind, target = self._safe_rule_suggestion(hostname, root_domain, l1_match.matched_rule)

        return self._make_result(
            obs.hostname, hostname, root_domain, Classification.CONFIRMED_CN,
            0.96, 0.96, "L1", signals, rule_kind=kind, rule_target=target, decision=decision,
        )

    # ------------------------------------------------------------------
    # Stage 3: L2 Multi-Signal Weighted Scoring
    # ------------------------------------------------------------------
    def _score_l2_signals(
        self,
        obs: DomainObservation,
        norm: NormalizedHost,
        signals: list[Signal],
        *,
        decision: UserDecision | None,
        multi_region_cloud: str | None,
    ) -> ClassificationResult:
        hostname, root_domain = norm.normalized, norm.root_domain
        score = 0.0

        if norm.tld in CN_CCTLDS:
            score += 0.65
            signals.append(Signal("L2", "cn_cctld", 0.65, f"Mainland China ccTLD: .{norm.tld}"))
        elif norm.tld in NON_MAINLAND_CCTLDS:
            score -= 0.40
            signals.append(Signal("L2", "non_mainland_cctld", -0.40, f"Non-Mainland ccTLD: .{norm.tld}"))

        if multi_region_cloud is not None:
            mainland_region = MAINLAND_CLOUD_REGION_RE.search(hostname)
            if mainland_region is not None:
                score += 0.80
                signals.append(Signal("L2", "cn_cloud_mainland_region", 0.80,
                                      f"CN cloud {multi_region_cloud} in Mainland region '{mainland_region.group(1)}'"))
            else:
                score += 0.55
                signals.append(Signal("L2", "cn_cloud_generic", 0.55,
                                      f"CN cloud platform domain: {multi_region_cloud}"))

        cn_cdn_match = match_suffix_set(hostname, self._cn_cdn_infra)
        if cn_cdn_match is not None:
            score += 0.75
            signals.append(Signal("L2", "cn_cdn_infra_suffix", 0.75,
                                  f"Domestic CDN / infrastructure suffix: {cn_cdn_match}"))

        proc_delta, proc_signal = self._score_process_affinity(obs.process_counts)
        if proc_signal is not None:
            score += proc_delta
            signals.append(proc_signal)

        if score > 0 and obs.request_count >= 5 and obs.fail_rate >= 0.40:
            score += 0.10
            signals.append(Signal("L2", "high_proxy_failure_rate", 0.10,
                                  f"High failure rate under proxy ({obs.fail_count}/{obs.request_count}, {obs.fail_rate:.0%})"))

        clamped = max(-1.0, min(1.0, score))
        if clamped >= self.config.likely_cn_threshold:
            return self._make_result(
                obs.hostname, hostname, root_domain, Classification.LIKELY_CN,
                min(0.90, 0.50 + 0.40 * min(clamped, 1.0)), clamped, "L2", signals,
                rule_kind=RuleSuggestionKind.DOMAIN, rule_target=hostname, decision=decision,
            )
        if clamped <= self.config.overseas_threshold:
            return self._make_result(
                obs.hostname, hostname, root_domain, Classification.OVERSEAS,
                min(0.90, 0.50 + 0.40 * min(abs(clamped), 1.0)), clamped, "L2", signals,
                decision=decision,
            )
        return self._make_result(
            obs.hostname, hostname, root_domain, Classification.UNKNOWN,
            max(0.20, 0.50 - abs(clamped) * 0.20), clamped, "L2" if signals else "NONE",
            signals, decision=decision,
        )

    def _process_counts(self, process_counts: Mapping[str, int]) -> tuple[int, int, int, int, str]:
        dedicated_cn = superapp_cn = overseas = total = 0
        cn_names: list[str] = []

        for proc, raw_count in process_counts.items():
            count = max(0, int(raw_count))
            norm_proc = normalize_process_name(proc)
            if count == 0 or not norm_proc:
                continue
            total += count
            if norm_proc in self._overseas_procs:
                overseas += count
            elif norm_proc in self._dedicated_cn_procs:
                dedicated_cn += count
                cn_names.append(norm_proc)
            elif norm_proc in self._superapp_cn_procs:
                superapp_cn += count
                cn_names.append(norm_proc)
        names = ", ".join(sorted(set(cn_names))[:3])
        return dedicated_cn, superapp_cn, overseas, total, names

    def _score_process_affinity(
        self, process_counts: Mapping[str, int]
    ) -> tuple[float, Signal | None]:
        dedicated_cn, superapp_cn, overseas, total, proc_summary = self._process_counts(process_counts)
        if total == 0:
            return 0.0, None
        if overseas > 0 and (overseas / total) >= 0.50:
            return -0.55, Signal("L2", "overseas_process_affinity", -0.55,
                                 f"Dominated by overseas app processes ({overseas}/{total} hits, {overseas / total:.0%})")
        if dedicated_cn >= 1 and (dedicated_cn / total) >= 0.70 and overseas == 0:
            return 0.60, Signal("L2", "dedicated_cn_process_affinity", 0.60,
                                f"Initiated by dedicated CN app(s): {proc_summary} ({dedicated_cn}/{total} hits, {dedicated_cn / total:.0%})")

        cn_total = dedicated_cn + superapp_cn
        if cn_total >= self.config.superapp_min_hits and (cn_total / total) >= 0.80 and overseas == 0:
            if cn_total == total and cn_total >= self.config.superapp_exclusive_high_volume_hits:
                return 0.55, Signal("L2", "superapp_cn_exclusive_high_volume", 0.55,
                                    f"Exclusively hit by CN super-app(s) ({proc_summary}, {cn_total} hits, 100% purity)")
            return 0.38, Signal("L2", "superapp_cn_process_hint", 0.38,
                                f"Mainly hit by CN super-app(s): {proc_summary} ({cn_total}/{total} hits; needs corroboration)")

        return 0.0, None

    # ------------------------------------------------------------------
    # IP literals & Stage 4 (L4 Probe Verdict)
    # ------------------------------------------------------------------
    def _classify_ip_literal(
        self,
        obs: DomainObservation,
        norm: NormalizedHost,
        *,
        decision: UserDecision | None,
        allow_probe: bool,
    ) -> ClassificationResult:
        if norm.is_fake_ip:
            return self._make_result(
                obs.hostname, norm.normalized, "", Classification.LOCAL_OR_SPECIAL, 1.0, 0.0, "L0",
                [Signal("L0", "surge_fake_ip", 0.0, f"Surge Fake-IP address ({norm.normalized} in 198.18.0.0/15)")],
                decision=decision,
            )
        if norm.is_private_or_special_ip:
            return self._make_result(
                obs.hostname, norm.normalized, "", Classification.LOCAL_OR_SPECIAL, 1.0, 0.0, "L0",
                [Signal("L0", "private_or_special_ip", 0.0, f"Private / LAN / special-use IP address ({norm.normalized})")],
                decision=decision,
            )

        base = self._make_result(
            obs.hostname, norm.normalized, "", Classification.UNKNOWN, 0.30, 0.0, "L0",
            [Signal("L0", "public_ip_literal", 0.0, f"Public IP literal ({norm.normalized}); cannot emit DOMAIN-SUFFIX")],
            decision=decision,
        )
        if decision is None and self.probe_cache is not None and getattr(self.prober, "backend", None) != "doh":
            cached_geo = self.probe_cache.get_ip_geo(norm.normalized)
            if cached_geo is not None:
                return self._finalize_ip_probe(base, cached_geo, from_cache=True)
        if allow_probe and self.prober is not None and decision is None:
            geo = self.prober.probe_ip(norm.normalized)
            if geo is not None:
                return self._finalize_ip_probe(base, geo)
        return base

    def _finalize_ip_probe(
        self, base: ClassificationResult, geo: IPGeoInfo, *, from_cache: bool = False
    ) -> ClassificationResult:
        signals = list(base.signals)
        cc = geo.country_code.upper()
        probe = ProbeResult(
            hostname=base.hostname, backend="geoip", ips=(base.hostname,),
            geo_records=(geo,), from_cache=from_cache,
        )
        asn_tail = f", ASN=AS{geo.asn} ({geo.as_org})" if geo.asn else ""
        if cc == "CN":
            asn_verified = geo.asn is not None and geo.asn in self._cn_asns
            conf = 0.92 if asn_verified else 0.80
            signals.append(Signal(
                "L4",
                "ip_geoip_cn_asn_verified" if asn_verified else "ip_geoip_cn",
                0.90 if asn_verified else 0.75,
                f"GeoIP={cc}{asn_tail}",
            ))
            return self._with_probe(base, Classification.PROBED_CN, conf, conf, "L4", signals, probe)
        if cc:
            signals.append(Signal("L4", "ip_geoip_overseas", -0.88, f"GeoIP={cc}{asn_tail}"))
            return self._with_probe(base, Classification.OVERSEAS, 0.88, -0.88, "L4", signals, probe)
        return base

    @staticmethod
    def _inspect_l4_cnames(cnames: tuple[str, ...]) -> tuple[str | None, str | None]:
        global_cdn: str | None = None
        cn_cdn: str | None = None
        for cname in cnames:
            if global_cdn is None and (hit := match_suffix_set(cname, GLOBAL_CDN_CNAME_SUFFIXES)):
                global_cdn = f"{cname} ({hit})"
            if cn_cdn is None and (hit := match_suffix_set(cname, CN_CDN_CNAME_SUFFIXES)):
                cn_cdn = f"{cname} ({hit})"
        return global_cdn, cn_cdn

    def _apply_l4_probe(self, base: ClassificationResult, probe: ProbeResult) -> ClassificationResult:
        signals = list(base.signals)
        if probe.error:
            signals.append(Signal("L4", "probe_error", 0.0, f"L4 probe ({probe.backend}) failed: {probe.error}"))
            return self._with_probe(
                base, base.classification, base.confidence, base.score, base.matched_layer, signals, probe,
                rule_kind=base.recommended_rule_kind, rule_target=base.recommended_target,
            )

        global_cdn, cn_cdn = self._inspect_l4_cnames(probe.cnames)
        if global_cdn is not None:
            signals.append(Signal("L4", "probe_cname_global_cdn", 0.0, f"CNAME points to global CDN: {global_cdn}"))
            return self._with_probe(base, Classification.GREY_ZONE, 0.88, 0.0, "L4", signals, probe)
        if cn_cdn is not None:
            signals.append(Signal("L4", "probe_cname_cn_cdn", 0.85, f"CNAME points to Mainland China CDN: {cn_cdn}"))

        valid_geo = [g for g in probe.geo_records if g.country_code]
        cn_records = [g for g in valid_geo if g.country_code.upper() == "CN"]
        non_cn_records = [g for g in valid_geo if g.country_code.upper() != "CN"]

        if cn_records and non_cn_records:
            countries = ", ".join(sorted({g.country_code.upper() for g in valid_geo}))
            signals.append(Signal("L4", "probe_mixed_cn_overseas_ips", 0.0,
                                  f"Mixed Mainland and non-Mainland IPs resolved: {countries}"))
            return self._with_probe(base, Classification.GREY_ZONE, 0.82, 0.0, "L4", signals, probe)

        if not probe.complete_geo:
            signals.append(Signal("L4", "incomplete_geo", 0.0,
                                  f"GeoIP coverage incomplete ({len(valid_geo)}/{len(probe.ips)} addresses)"))
            return self._with_probe(
                base, base.classification, base.confidence, base.score, base.matched_layer, signals, probe,
                rule_kind=base.recommended_rule_kind, rule_target=base.recommended_target,
            )

        if cn_records:
            kind, target = RuleSuggestionKind.DOMAIN, base.hostname
            cn_asn_records = [g for g in cn_records if g.asn is not None and g.asn in self._cn_asns]
            if cn_asn_records or cn_cdn is not None:
                asn_desc = ", ".join(f"AS{g.asn}" for g in cn_asn_records[:3]) if cn_asn_records else "CN CDN CNAME"
                signals.append(Signal("L4", "probe_geoip_cn_asn_verified", 0.92,
                                      f"All {len(cn_records)} public IP(s) in CN verified via {asn_desc}"))
                return self._with_probe(
                    base, Classification.PROBED_CN, 0.92, 0.92, "L4", signals, probe,
                    rule_kind=kind, rule_target=target,
                )
            signals.append(Signal("L4", "probe_geoip_cn_unverified_asn", 0.80,
                                  f"All {len(cn_records)} public IP(s) in CN (ASN not in curated Mainland list)"))
            return self._with_probe(
                base, Classification.PROBED_CN, 0.80, 0.80, "L4", signals, probe,
                rule_kind=kind, rule_target=target,
            )

        if non_cn_records:
            countries = ", ".join(sorted({g.country_code.upper() for g in non_cn_records}))
            if cn_cdn is not None:
                signals.append(Signal("L4", "probe_cn_cdn_cname_but_overseas_ip", 0.0,
                                      f"CN CDN CNAME resolved to non-Mainland IP(s): {countries}"))
                return self._with_probe(base, Classification.GREY_ZONE, 0.75, 0.0, "L4", signals, probe)
            signals.append(Signal("L4", "probe_geoip_all_overseas", -0.88,
                                  f"All {len(non_cn_records)} public IP(s) outside Mainland China: {countries}"))
            return self._with_probe(base, Classification.OVERSEAS, 0.88, -0.88, "L4", signals, probe)

        raise AssertionError("complete GeoIP response with no country records")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _l1_shadow_match(self, hostname: str) -> str:
        shadow = self.domain_db.match(hostname)
        return shadow.matched_rule if shadow.matched else ""

    @staticmethod
    def _make_result(
        raw_host: str,
        hostname: str,
        root_domain: str,
        classification: Classification,
        confidence: float,
        score: float,
        matched_layer: str,
        signals: list[Signal],
        *,
        rule_kind: RuleSuggestionKind = RuleSuggestionKind.NONE,
        rule_target: str = "",
        decision: UserDecision | None = None,
        vetoed_l1_match: str = "",
    ) -> ClassificationResult:
        return ClassificationResult(
            raw_host=raw_host,
            hostname=hostname,
            root_domain=root_domain,
            classification=classification,
            confidence=confidence,
            score=score,
            matched_layer=matched_layer,
            signals=signals,
            recommended_rule_kind=rule_kind,
            recommended_target=rule_target,
            user_decision=decision,
            vetoed_l1_match=vetoed_l1_match,
        )

    @staticmethod
    def _with_probe(
        base: ClassificationResult,
        classification: Classification,
        confidence: float,
        score: float,
        matched_layer: str,
        signals: list[Signal],
        probe: ProbeResult,
        *,
        rule_kind: RuleSuggestionKind = RuleSuggestionKind.NONE,
        rule_target: str = "",
    ) -> ClassificationResult:
        return ClassificationResult(
            raw_host=base.raw_host,
            hostname=base.hostname,
            root_domain=base.root_domain,
            classification=classification,
            confidence=confidence,
            score=score,
            matched_layer=matched_layer,
            signals=signals,
            recommended_rule_kind=rule_kind,
            recommended_target=rule_target,
            user_decision=base.user_decision,
            probe_result=probe,
        )

    def _safe_rule_suggestion(
        self, hostname: str, root_domain: str, preferred_suffix: str
    ) -> tuple[RuleSuggestionKind, str]:
        """Choose the safest Surge rule type (never widen a shared multi-tenant suffix)."""
        target = preferred_suffix or root_domain or hostname
        if self.domain_db.covers_exclusion(target) or target in self._protected_parents:
            return RuleSuggestionKind.DOMAIN, hostname
        if is_shared_multi_tenant_domain(target) is not None or is_shared_multi_tenant_domain(hostname) is not None:
            return RuleSuggestionKind.DOMAIN, hostname
        if is_safe_suffix(target) and (target == root_domain or target.endswith("." + root_domain)):
            return RuleSuggestionKind.DOMAIN_SUFFIX, target
        return RuleSuggestionKind.DOMAIN, hostname
