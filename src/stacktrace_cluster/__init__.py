"""Deterministic Python/JS/Java traceback normalizer, fingerprint deduplicator, and clusterer."""

from __future__ import annotations

__version__ = "0.1.0"

from .cluster import ClusterConfig, cluster_events
from .fingerprint import compute_fingerprint, select_fingerprint_frames, select_root_frame
from .formatter import format_json, format_markdown
from .models import ClusterScore, CrashCluster, CrashEvent, Fingerprint, StackFrame, TriageReport
from .normalizer import is_vendor_frame, normalize_message, normalize_path
from .parser import detect_input_format, parse_file, parse_jsonl, parse_logs, parse_raw_text

__all__ = [
    "__version__",
    "ClusterConfig",
    "ClusterScore",
    "CrashCluster",
    "CrashEvent",
    "Fingerprint",
    "StackFrame",
    "TriageReport",
    "cluster_events",
    "compute_fingerprint",
    "detect_input_format",
    "format_json",
    "format_markdown",
    "is_vendor_frame",
    "normalize_message",
    "normalize_path",
    "parse_file",
    "parse_jsonl",
    "parse_logs",
    "parse_raw_text",
    "select_fingerprint_frames",
    "select_root_frame",
]
