"""SurgeLens: Surge Mac routing audit, rule-usage analytics & optimized China Mainland classifier."""

from surgelens.cn_detector import (
    AggregatedRecommendation,
    Classification,
    ClassificationResult,
    ClassifierConfig,
    CNClassifier,
    DomainDatabase,
    DomainObservation,
    Signal,
    UserDecision,
    aggregate_recommendations,
    render_surge_rules,
)
from surgelens.pipeline import (
    AuditReport,
    SnapshotSummary,
    WatchSummary,
    generate_report,
    run_snapshot,
    run_watch,
)
from surgelens.storage import SurgeLensDB
from surgelens.surge_cli import SurgeClient

__all__ = [
    "AggregatedRecommendation",
    "AuditReport",
    "CNClassifier",
    "Classification",
    "ClassificationResult",
    "ClassifierConfig",
    "DomainDatabase",
    "DomainObservation",
    "Signal",
    "SnapshotSummary",
    "SurgeClient",
    "SurgeLensDB",
    "UserDecision",
    "WatchSummary",
    "aggregate_recommendations",
    "generate_report",
    "render_surge_rules",
    "run_snapshot",
    "run_watch",
]
