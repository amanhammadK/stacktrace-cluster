"""Core data models for stacktrace parsing, fingerprinting, and clustering."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class StackFrame:
    """Single call-stack frame normalized across Python, JavaScript, and Java."""

    file_path: str
    normalized_path: str
    function: str
    line_number: int | None = None
    column_number: int | None = None
    code_line: str | None = None
    module: str | None = None
    is_vendor: bool = False

    def canonical_label(self, *, include_line: bool = False) -> str:
        """Return a stable, human-readable frame identifier."""
        location = self.normalized_path or self.module or "<unknown>"
        func = self.function or "<anonymous>"
        if include_line and self.line_number is not None:
            return f"{location}:{self.line_number}:{func}"
        return f"{location}:{func}"

    def to_dict(self) -> dict[str, Any]:
        """Serialize frame to a JSON-compatible dictionary."""
        return {
            "file_path": self.file_path,
            "normalized_path": self.normalized_path,
            "function": self.function,
            "line_number": self.line_number,
            "column_number": self.column_number,
            "code_line": self.code_line,
            "module": self.module,
            "is_vendor": self.is_vendor,
        }


@dataclass(frozen=True, slots=True)
class CrashEvent:
    """Normalized crash event extracted from raw logs or JSONL records.

    Frames are stored in canonical innermost-first order: index 0 is the
    throwing site (bottom frame in Python tracebacks, top frame in JS/Java).
    """

    language: str
    exception_type: str
    message: str
    normalized_message: str
    frames: tuple[StackFrame, ...]
    timestamp: datetime | None = None
    raw_text: str = ""
    source: str = "<stdin>"
    service: str | None = None
    host: str | None = None
    user_id: str | None = None
    environment: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize event to a JSON-compatible dictionary."""
        return {
            "language": self.language,
            "exception_type": self.exception_type,
            "message": self.message,
            "normalized_message": self.normalized_message,
            "frames": [frame.to_dict() for frame in self.frames],
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source": self.source,
            "service": self.service,
            "host": self.host,
            "user_id": self.user_id,
            "environment": self.environment,
        }


@dataclass(frozen=True, slots=True)
class Fingerprint:
    """Deterministic crash fingerprint derived from exception type and root frames."""

    hash_id: str
    canonical_key: str
    language: str
    exception_type: str
    root_frame: StackFrame | None
    selected_frames: tuple[StackFrame, ...]
    normalized_message: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize fingerprint to a JSON-compatible dictionary."""
        return {
            "hash_id": self.hash_id,
            "canonical_key": self.canonical_key,
            "language": self.language,
            "exception_type": self.exception_type,
            "root_frame": self.root_frame.to_dict() if self.root_frame else None,
            "selected_frames": [frame.to_dict() for frame in self.selected_frames],
            "normalized_message": self.normalized_message,
        }


@dataclass(frozen=True, slots=True)
class ClusterScore:
    """Composite priority score combining frequency, recency, and blast radius."""

    total: float
    frequency: float
    recency: float
    blast_radius: float

    def to_dict(self) -> dict[str, float]:
        """Serialize score components to a JSON-compatible dictionary."""
        return {
            "total": self.total,
            "frequency": self.frequency,
            "recency": self.recency,
            "blast_radius": self.blast_radius,
        }


@dataclass(frozen=True, slots=True)
class CrashCluster:
    """Group of duplicate crash events sharing the same canonical fingerprint."""

    fingerprint: Fingerprint
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    services: tuple[str, ...]
    hosts: tuple[str, ...]
    users: tuple[str, ...]
    environments: tuple[str, ...]
    sources: tuple[str, ...]
    blast_radius: int
    score: ClusterScore
    sample_message: str
    sample_raw: str
    events: tuple[CrashEvent, ...] = field(default_factory=tuple)

    def to_dict(self, *, include_events: bool = False) -> dict[str, Any]:
        """Serialize cluster to a JSON-compatible dictionary."""
        payload: dict[str, Any] = {
            "fingerprint": self.fingerprint.hash_id,
            "canonical_key": self.fingerprint.canonical_key,
            "language": self.fingerprint.language,
            "exception_type": self.fingerprint.exception_type,
            "root_frame": (
                self.fingerprint.root_frame.canonical_label()
                if self.fingerprint.root_frame
                else "<unknown>"
            ),
            "root_frame_detail": (
                self.fingerprint.root_frame.to_dict() if self.fingerprint.root_frame else None
            ),
            "count": self.count,
            "blast_radius": self.blast_radius,
            "score": self.score.to_dict(),
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "services": list(self.services),
            "hosts": list(self.hosts),
            "users": list(self.users),
            "environments": list(self.environments),
            "sources": list(self.sources),
            "normalized_message": self.fingerprint.normalized_message,
            "sample_message": self.sample_message,
        }
        if include_events:
            payload["events"] = [event.to_dict() for event in self.events]
        return payload


@dataclass(frozen=True, slots=True)
class TriageReport:
    """Ranked summary of deduplicated crash clusters."""

    total_events: int
    total_clusters: int
    dedup_ratio: float
    languages: dict[str, int]
    clusters: tuple[CrashCluster, ...]
    reference_time: datetime | None = None

    def to_dict(self, *, include_events: bool = False) -> dict[str, Any]:
        """Serialize report to a JSON-compatible dictionary."""
        return {
            "summary": {
                "total_events": self.total_events,
                "total_clusters": self.total_clusters,
                "dedup_ratio": self.dedup_ratio,
                "languages": dict(self.languages),
                "reference_time": self.reference_time.isoformat() if self.reference_time else None,
            },
            "clusters": [
                cluster.to_dict(include_events=include_events) for cluster in self.clusters
            ],
        }
