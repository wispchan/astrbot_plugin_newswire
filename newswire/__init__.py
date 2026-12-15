"""Core business logic for astrbot_plugin_newswire (runtime-independent)."""

from .config import NewswireConfig
from .models import (
    BriefingDocument,
    BriefingRecord,
    BriefingSource,
    BriefItem,
    DeliverySummary,
    FusedCluster,
    HeadlineItem,
    RawArticle,
    SourcePollResult,
    StoredArticle,
    TriageCluster,
    TriageResult,
)
from .sanitizer import (
    DEFAULT_SENSITIVE_WORD_RULES,
    PromptSanitizer,
    SanitizeReport,
    SensitiveWordRule,
)
from .sources import ALL_SOURCE_KEYS, SOURCES, SourceSpec

__all__ = [
    "ALL_SOURCE_KEYS",
    "BriefItem",
    "BriefingDocument",
    "BriefingRecord",
    "BriefingSource",
    "DEFAULT_SENSITIVE_WORD_RULES",
    "DeliverySummary",
    "FusedCluster",
    "HeadlineItem",
    "NewswireConfig",
    "PromptSanitizer",
    "RawArticle",
    "SOURCES",
    "SanitizeReport",
    "SensitiveWordRule",
    "SourcePollResult",
    "SourceSpec",
    "StoredArticle",
    "TriageCluster",
    "TriageResult",
]
