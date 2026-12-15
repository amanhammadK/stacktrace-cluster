"""Markdown and JSON output formatters for crash triage reports."""

from __future__ import annotations

import json
from datetime import datetime

from .models import CrashCluster, TriageReport


def _escape_md_cell(value: str, max_len: int | None = None) -> str:
    """Sanitize text for safe rendering inside a Markdown table cell."""
    cleaned = " ".join(value.replace("|", "\\|").splitlines()).strip()
    if max_len is not None and len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _format_ts(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    return dt.strftime("%Y-%m-%d %H:%M:%SZ")


def _format_blast(cluster: CrashCluster) -> str:
    parts: list[str] = []
    if cluster.services:
        parts.append(f"{len(cluster.services)} svc")
    if cluster.hosts:
        parts.append(f"{len(cluster.hosts)} host")
    if cluster.users:
        parts.append(f"{len(cluster.users)} usr")
    if not parts:
        return str(cluster.blast_radius)
    return f"{cluster.blast_radius} ({', '.join(parts)})"


def format_markdown(
    report: TriageReport,
    *,
    include_details: bool = False,
) -> str:
    """Render a TriageReport as a clean Markdown triage summary and table."""
    lines: list[str] = []
    lines.append("# Crash Triage Report")
    lines.append("")

    reduction_pct = report.dedup_ratio * 100.0
    lang_summary = (
        ", ".join(f"{lang}={count}" for lang, count in sorted(report.languages.items()))
        if report.languages
        else "none"
    )
    lines.append(
        f"- **Total crashes:** {report.total_events}"
        f" | **Unique clusters:** {report.total_clusters}"
        f" | **Deduplication:** {reduction_pct:.1f}%"
    )
    lines.append(f"- **Languages:** {lang_summary}")
    if report.reference_time is not None:
        lines.append(f"- **Reference time:** {_format_ts(report.reference_time)}")
    lines.append("")

    if not report.clusters:
        lines.append("_No crash clusters matched the current input and filters._")
        return "\n".join(lines) + "\n"

    lines.append(
        "| Rank | Fingerprint | Score | Count | Lang | Exception | Root Frame "
        "| Blast Radius | Last Seen |"
    )
    lines.append("| ---: | :--- | ---: | ---: | :--- | :--- | :--- | :--- | :--- |")

    for idx, cluster in enumerate(report.clusters, start=1):
        root_label = (
            cluster.fingerprint.root_frame.canonical_label()
            if cluster.fingerprint.root_frame
            else "<unknown>"
        )
        lang = _escape_md_cell(cluster.fingerprint.language)
        exc = _escape_md_cell(cluster.fingerprint.exception_type, max_len=40)
        root = _escape_md_cell(root_label, max_len=56)
        blast = _escape_md_cell(_format_blast(cluster))
        last_seen = _format_ts(cluster.last_seen)
        lines.append(
            f"| {idx} | `{cluster.fingerprint.hash_id}` | {cluster.score.total:.1f} "
            f"| {cluster.count} | {lang} | `{exc}` | `{root}` | {blast} | {last_seen} |"
        )

    if include_details:
        lines.append("")
        lines.append("## Cluster Details")
        for idx, cluster in enumerate(report.clusters, start=1):
            lines.append("")
            lines.append(
                f"### {idx}. `{cluster.fingerprint.hash_id}` - "
                f"{cluster.fingerprint.exception_type} ({cluster.count}x)"
            )
            lines.append(f"- **Canonical key:** `{cluster.fingerprint.canonical_key}`")
            lines.append(
                f"- **Score breakdown:** total={cluster.score.total:.2f} "
                f"(freq={cluster.score.frequency:.2f}, "
                f"recency={cluster.score.recency:.2f}, "
                f"blast={cluster.score.blast_radius:.2f})"
            )
            if cluster.first_seen or cluster.last_seen:
                lines.append(
                    f"- **Window:** {_format_ts(cluster.first_seen)} -> "
                    f"{_format_ts(cluster.last_seen)}"
                )
            if cluster.services:
                lines.append(f"- **Services:** {', '.join(cluster.services)}")
            if cluster.hosts:
                lines.append(f"- **Hosts:** {', '.join(cluster.hosts)}")
            if cluster.users:
                lines.append(f"- **Users:** {', '.join(cluster.users)}")
            if cluster.fingerprint.normalized_message:
                norm_msg = _escape_md_cell(cluster.fingerprint.normalized_message)
                lines.append(f"- **Normalized message:** `{norm_msg}`")
            if cluster.sample_message:
                lines.append(f"- **Sample message:** `{_escape_md_cell(cluster.sample_message)}`")

    return "\n".join(lines) + "\n"


def format_json(
    report: TriageReport,
    *,
    include_events: bool = False,
    indent: int = 2,
) -> str:
    """Render a TriageReport as formatted JSON."""
    payload = report.to_dict(include_events=include_events)
    return json.dumps(payload, indent=indent, ensure_ascii=False) + "\n"
