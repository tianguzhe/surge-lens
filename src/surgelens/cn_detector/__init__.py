"""Optimized China Mainland (CN) domain classification engine."""

from surgelens.cn_detector.aggregator import (
    aggregate_recommendations,
    render_markdown_summary,
    render_surge_rules,
)
from surgelens.cn_detector.classifier import ClassifierConfig, CNClassifier
from surgelens.cn_detector.domain_db import DomainDatabase, DomainMatch
from surgelens.cn_detector.domain_utils import (
    NormalizedHost,
    extract_root_domain,
    is_shared_multi_tenant_domain,
    iter_domain_suffixes,
    normalize_host,
    normalize_process_name,
)
from surgelens.cn_detector.models import (
    AggregatedRecommendation,
    Classification,
    ClassificationResult,
    DomainObservation,
    ProbeResult,
    RuleSuggestionKind,
    Signal,
    UserDecision,
    UserDecisionAction,
)
from surgelens.cn_detector.prober import (
    DohProber,
    HybridProber,
    ProbeCache,
    Prober,
    SurgeCliProber,
)

__all__ = [
    "AggregatedRecommendation",
    "CNClassifier",
    "Classification",
    "ClassificationResult",
    "ClassifierConfig",
    "DohProber",
    "DomainDatabase",
    "DomainMatch",
    "DomainObservation",
    "HybridProber",
    "NormalizedHost",
    "ProbeCache",
    "ProbeResult",
    "Prober",
    "RuleSuggestionKind",
    "Signal",
    "SurgeCliProber",
    "UserDecision",
    "UserDecisionAction",
    "aggregate_recommendations",
    "extract_root_domain",
    "is_shared_multi_tenant_domain",
    "iter_domain_suffixes",
    "normalize_host",
    "normalize_process_name",
    "render_markdown_summary",
    "render_surge_rules",
]
