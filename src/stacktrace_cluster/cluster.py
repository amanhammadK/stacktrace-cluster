"""Crash event clustering and composite frequency/recency/blast-radius ranking."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from .fingerprint import compute_fingerprint
from .models import ClusterScore, CrashCluster, CrashEvent, Fingerprint, TriageReport

VALID_SORT_KEYS = ("score", "frequency", "recency", "blast-radius")


@dataclass(frozen=True, slots=True)
class ClusterConfig:
    """Configuration controlling fingerprinting, filtering, and cluster ranking."""

    depth: int = 1
    include_lines: bool = False
    include_message: bool = False
    half_life_hours: float = 24.0
    reference_time: datetime | None = None
    weight_frequency: float = 0.45
    weight_recency: float = 0.30
    weight_blast_radius: float = 0.25
    sort_by: str = "score"
    min_count: int = 1
    top: int | None = None
    language: str | None = None

    def validate(self) -> None:
        """Validate configuration bounds."""
        if self.depth < 1:
            raise ValueError("depth must be >= 1")
        if self.half_life_hours <= 0:
            raise ValueError("half_life_hours must be > 0")
        if self.min_count < 1:
            raise ValueError("min_count must be >= 1")
        if self.top is not None and self.top < 1:
            raise ValueError("top must be >= 1")
        if self.sort_by not in VALID_SORT_KEYS:
            raise ValueError(f"sort_by must be one of {VALID_SORT_KEYS}, got {self.sort_by!r}")
        total_w = self.weight_frequency + self.weight_recency + self.weight_blast_radius
        if total_w <= 0:
            raise ValueError("ranking weights must sum to a positive number")


def _compute_blast_radius(
    services: tuple[str, ...],
    hosts: tuple[str, ...],
    users: tuple[str, ...],
    environments: tuple[str, ...],
    sources: tuple[str, ...],
) -> int:
    """Estimate affected surface area from unique services, hosts, users, or sources."""
    entity_spread = len(services) + len(hosts) + len(users)
    if entity_spread > 0:
        return entity_spread
    if environments:
        return len(environments)
    return max(1, len(sources))


def _compute_recency_score(
    last_seen: datetime | None,
    reference_time: datetime | None,
    half_life_hours: float,
) -> float:
    """Compute exponential recency decay in (0, 1], or 0.5 when timestamps are absent."""
    if last_seen is None or reference_time is None:
        return 0.5
    age_seconds = max(0.0, (reference_time - last_seen).total_seconds())
    age_hours = age_seconds / 3600.0
    return float(0.5 ** (age_hours / half_life_hours))


def _normalize_ref_time(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def cluster_events(
    events: Iterable[CrashEvent],
    config: ClusterConfig | None = None,
) -> TriageReport:
    """Group duplicate crash events by canonical fingerprint and rank clusters."""
    cfg = config or ClusterConfig()
    cfg.validate()

    filtered: list[CrashEvent] = list(events)
    if cfg.language:
        target_lang = cfg.language.lower()
        filtered = [ev for ev in filtered if ev.language.lower() == target_lang]

    if not filtered:
        return TriageReport(
            total_events=0,
            total_clusters=0,
            dedup_ratio=0.0,
            languages={},
            clusters=(),
            reference_time=_normalize_ref_time(cfg.reference_time),
        )

    lang_counts = dict(sorted(Counter(ev.language for ev in filtered).items()))

    # Reference timestamp defaults to the latest event timestamp for deterministic scoring
    all_timestamps = [ev.timestamp for ev in filtered if ev.timestamp is not None]
    ref_time = _normalize_ref_time(cfg.reference_time)
    if ref_time is None and all_timestamps:
        ref_time = max(all_timestamps)

    grouped: dict[str, list[CrashEvent]] = defaultdict(list)
    fp_map: dict[str, Fingerprint] = {}

    for ev in filtered:
        fp = compute_fingerprint(
            ev,
            depth=cfg.depth,
            include_lines=cfg.include_lines,
            include_message=cfg.include_message,
        )
        grouped[fp.hash_id].append(ev)
        fp_map.setdefault(fp.hash_id, fp)

    # First pass: collect raw aggregates per cluster (respecting min_count)
    raw_clusters: list[dict[str, object]] = []
    for hash_id, cluster_evs in grouped.items():
        if len(cluster_evs) < cfg.min_count:
            continue
        timestamps = [ev.timestamp for ev in cluster_evs if ev.timestamp is not None]
        first_seen = min(timestamps) if timestamps else None
        last_seen = max(timestamps) if timestamps else None

        services = tuple(sorted({ev.service for ev in cluster_evs if ev.service}))
        hosts = tuple(sorted({ev.host for ev in cluster_evs if ev.host}))
        users = tuple(sorted({ev.user_id for ev in cluster_evs if ev.user_id}))
        environments = tuple(sorted({ev.environment for ev in cluster_evs if ev.environment}))
        sources = tuple(sorted({ev.source for ev in cluster_evs if ev.source}))
        blast = _compute_blast_radius(services, hosts, users, environments, sources)

        # Pick the most recent event (or first event) as sample
        sample_ev = max(
            cluster_evs,
            key=lambda e: e.timestamp.timestamp() if e.timestamp else float("-inf"),
        )
        raw_clusters.append(
            {
                "fp": fp_map[hash_id],
                "events": tuple(cluster_evs),
                "count": len(cluster_evs),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "services": services,
                "hosts": hosts,
                "users": users,
                "environments": environments,
                "sources": sources,
                "blast_radius": blast,
                "sample_message": sample_ev.message,
                "sample_raw": sample_ev.raw_text,
            }
        )

    if not raw_clusters:
        return TriageReport(
            total_events=len(filtered),
            total_clusters=0,
            dedup_ratio=0.0,
            languages=lang_counts,
            clusters=(),
            reference_time=ref_time,
        )

    max_count = max(int(item["count"]) for item in raw_clusters)  # type: ignore[arg-type]
    max_blast = max(int(item["blast_radius"]) for item in raw_clusters)  # type: ignore[arg-type]
    w_sum = cfg.weight_frequency + cfg.weight_recency + cfg.weight_blast_radius
    w_freq = cfg.weight_frequency / w_sum
    w_rec = cfg.weight_recency / w_sum
    w_blast = cfg.weight_blast_radius / w_sum

    scored_clusters: list[CrashCluster] = []
    for item in raw_clusters:
        count = int(item["count"])  # type: ignore[arg-type]
        blast = int(item["blast_radius"])  # type: ignore[arg-type]
        last_seen = item["last_seen"]
        freq_score = math.log1p(count) / math.log1p(max_count) if max_count > 0 else 0.0
        rec_score = _compute_recency_score(
            last_seen,  # type: ignore[arg-type]
            ref_time,
            cfg.half_life_hours,
        )
        blast_score = blast / max_blast if max_blast > 0 else 0.0
        total_score = round(
            100.0 * (w_freq * freq_score + w_rec * rec_score + w_blast * blast_score),
            2,
        )
        score = ClusterScore(
            total=total_score,
            frequency=round(freq_score, 4),
            recency=round(rec_score, 4),
            blast_radius=round(blast_score, 4),
        )
        scored_clusters.append(
            CrashCluster(
                fingerprint=item["fp"],  # type: ignore[arg-type]
                count=count,
                first_seen=item["first_seen"],  # type: ignore[arg-type]
                last_seen=last_seen,  # type: ignore[arg-type]
                services=item["services"],  # type: ignore[arg-type]
                hosts=item["hosts"],  # type: ignore[arg-type]
                users=item["users"],  # type: ignore[arg-type]
                environments=item["environments"],  # type: ignore[arg-type]
                sources=item["sources"],  # type: ignore[arg-type]
                blast_radius=blast,
                score=score,
                sample_message=str(item["sample_message"]),
                sample_raw=str(item["sample_raw"]),
                events=item["events"],  # type: ignore[arg-type]
            )
        )

    # Deterministic sorting with tie-breakers
    if cfg.sort_by == "frequency":
        scored_clusters.sort(
            key=lambda c: (-c.count, -c.score.total, -c.blast_radius, c.fingerprint.hash_id)
        )
    elif cfg.sort_by == "recency":
        scored_clusters.sort(
            key=lambda c: (
                -(c.last_seen.timestamp() if c.last_seen else float("-inf")),
                -c.score.total,
                -c.count,
                c.fingerprint.hash_id,
            )
        )
    elif cfg.sort_by == "blast-radius":
        scored_clusters.sort(
            key=lambda c: (-c.blast_radius, -c.score.total, -c.count, c.fingerprint.hash_id)
        )
    else:
        scored_clusters.sort(
            key=lambda c: (-c.score.total, -c.count, -c.blast_radius, c.fingerprint.hash_id)
        )

    total_clusters = len(scored_clusters)
    if cfg.top is not None:
        scored_clusters = scored_clusters[: cfg.top]

    dedup_ratio = round(1.0 - (total_clusters / len(filtered)), 4) if filtered else 0.0

    return TriageReport(
        total_events=len(filtered),
        total_clusters=total_clusters,
        dedup_ratio=dedup_ratio,
        languages=lang_counts,
        clusters=tuple(scored_clusters),
        reference_time=ref_time,
    )
