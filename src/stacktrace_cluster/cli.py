"""Command-line interface for stacktrace-cluster."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from . import __version__
from .cluster import VALID_SORT_KEYS, ClusterConfig, cluster_events
from .fingerprint import compute_fingerprint
from .formatter import format_json, format_markdown
from .models import CrashEvent
from .normalizer import normalize_message
from .parser import parse_file, parse_logs, parse_timestamp


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stacktrace-cluster",
        description=(
            "Deterministic Python/JS/Java traceback normalizer, fingerprint deduplicator, "
            "and crash-log clustering CLI."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # `cluster` subcommand
    cluster_cmd = subparsers.add_parser(
        "cluster",
        help="Parse logs or JSONL crash dumps, deduplicate traces, and rank clusters.",
    )
    cluster_cmd.add_argument(
        "inputs",
        nargs="*",
        default=["-"],
        help="Log or JSONL file paths to process (default: '-' for stdin).",
    )
    cluster_cmd.add_argument(
        "-f",
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    cluster_cmd.add_argument(
        "--input-format",
        choices=("auto", "text", "jsonl"),
        default="auto",
        help="Input log format (default: auto).",
    )
    cluster_cmd.add_argument(
        "--top",
        type=int,
        default=None,
        help="Limit output to the top N ranked clusters.",
    )
    cluster_cmd.add_argument(
        "--min-count",
        type=int,
        default=1,
        help="Exclude clusters with fewer than N occurrences (default: 1).",
    )
    cluster_cmd.add_argument(
        "--language",
        choices=("python", "javascript", "java"),
        default=None,
        help="Filter crash events to a single language.",
    )
    cluster_cmd.add_argument(
        "--sort-by",
        choices=VALID_SORT_KEYS,
        default="score",
        help="Primary sort dimension for clusters (default: score).",
    )
    cluster_cmd.add_argument(
        "--depth",
        type=int,
        default=1,
        help="Number of innermost application frames in the fingerprint (default: 1).",
    )
    cluster_cmd.add_argument(
        "--include-lines",
        action="store_true",
        help="Include line numbers in canonical frame fingerprints.",
    )
    cluster_cmd.add_argument(
        "--include-message",
        action="store_true",
        help="Include normalized exception message in canonical fingerprints.",
    )
    cluster_cmd.add_argument(
        "--strip-prefix",
        action="append",
        default=[],
        metavar="PREFIX",
        help="Additional absolute path prefix to strip during normalization (repeatable).",
    )
    cluster_cmd.add_argument(
        "--half-life-hours",
        type=float,
        default=24.0,
        help="Recency decay half-life in hours (default: 24.0).",
    )
    cluster_cmd.add_argument(
        "--now",
        default=None,
        metavar="ISO_TIMESTAMP",
        help="Override reference timestamp for recency scoring (ISO-8601).",
    )
    cluster_cmd.add_argument(
        "--details",
        action="store_true",
        help="Include expanded per-cluster detail sections in Markdown output.",
    )
    cluster_cmd.add_argument(
        "--include-events",
        action="store_true",
        help="Include individual crash events inside JSON cluster output.",
    )
    cluster_cmd.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="PATH",
        help="Write report to a file instead of stdout.",
    )
    cluster_cmd.add_argument(
        "--fail-on-clusters",
        type=int,
        default=None,
        metavar="N",
        help="Exit with code 1 if unique cluster count is >= N (useful for CI gates).",
    )

    # `fingerprint` subcommand
    fp_cmd = subparsers.add_parser(
        "fingerprint",
        help="Extract canonical fingerprints for each stack trace in the input.",
    )
    fp_cmd.add_argument(
        "inputs",
        nargs="*",
        default=["-"],
        help="Log or JSONL file paths to process (default: '-' for stdin).",
    )
    fp_cmd.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    fp_cmd.add_argument(
        "--input-format",
        choices=("auto", "text", "jsonl"),
        default="auto",
        help="Input log format (default: auto).",
    )
    fp_cmd.add_argument(
        "--depth",
        type=int,
        default=1,
        help="Number of innermost application frames in the fingerprint (default: 1).",
    )
    fp_cmd.add_argument(
        "--include-lines",
        action="store_true",
        help="Include line numbers in canonical frame fingerprints.",
    )
    fp_cmd.add_argument(
        "--include-message",
        action="store_true",
        help="Include normalized exception message in canonical fingerprints.",
    )
    fp_cmd.add_argument(
        "--strip-prefix",
        action="append",
        default=[],
        metavar="PREFIX",
        help="Additional absolute path prefix to strip during normalization (repeatable).",
    )

    # `normalize` subcommand
    norm_cmd = subparsers.add_parser(
        "normalize",
        help="Normalize volatile tokens (addresses, UUIDs, timestamps, IDs, mounts) in text.",
    )
    norm_cmd.add_argument(
        "input",
        nargs="?",
        default="-",
        help="Input file path (default: '-' for stdin).",
    )
    norm_cmd.add_argument(
        "--strip-prefix",
        action="append",
        default=[],
        metavar="PREFIX",
        help="Additional absolute path prefix to strip (repeatable).",
    )

    return parser


def _load_events(
    inputs: Sequence[str],
    *,
    input_format: str,
    strip_prefixes: Sequence[str],
    stdin: TextIO,
) -> list[CrashEvent]:
    events: list[CrashEvent] = []
    for item in inputs:
        if item == "-":
            content = stdin.read()
            events.extend(
                parse_logs(
                    content,
                    input_format=input_format,
                    source="<stdin>",
                    strip_prefixes=strip_prefixes,
                )
            )
        else:
            path = Path(item)
            if not path.exists():
                raise FileNotFoundError(f"Input file not found: {item}")
            if path.is_dir():
                raise IsADirectoryError(f"Input path is a directory, expected a file: {item}")
            events.extend(
                parse_file(
                    path,
                    input_format=input_format,
                    strip_prefixes=strip_prefixes,
                )
            )
    return events


def _cmd_cluster(args: argparse.Namespace, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    ref_time = None
    if args.now:
        ref_time = parse_timestamp(args.now)
        if ref_time is None:
            print(f"error: invalid ISO-8601 timestamp for --now: {args.now!r}", file=stderr)
            return 2

    try:
        config = ClusterConfig(
            depth=args.depth,
            include_lines=args.include_lines,
            include_message=args.include_message,
            half_life_hours=args.half_life_hours,
            reference_time=ref_time,
            sort_by=args.sort_by,
            min_count=args.min_count,
            top=args.top,
            language=args.language,
        )
        config.validate()
        events = _load_events(
            args.inputs,
            input_format=args.input_format,
            strip_prefixes=args.strip_prefix,
            stdin=stdin,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=stderr)
        return 2

    report = cluster_events(events, config=config)
    if args.format == "json":
        rendered = format_json(report, include_events=args.include_events)
    else:
        rendered = format_markdown(report, include_details=args.details)

    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write output file: {exc}", file=stderr)
            return 2
    else:
        stdout.write(rendered)

    if args.fail_on_clusters is not None and report.total_clusters >= args.fail_on_clusters:
        return 1
    return 0


def _cmd_fingerprint(
    args: argparse.Namespace, stdin: TextIO, stdout: TextIO, stderr: TextIO
) -> int:
    try:
        if args.depth < 1:
            raise ValueError("depth must be >= 1")
        events = _load_events(
            args.inputs,
            input_format=args.input_format,
            strip_prefixes=args.strip_prefix,
            stdin=stdin,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=stderr)
        return 2

    fingerprints = [
        compute_fingerprint(
            ev,
            depth=args.depth,
            include_lines=args.include_lines,
            include_message=args.include_message,
        )
        for ev in events
    ]

    if args.format == "json":
        stdout.write(json.dumps([fp.to_dict() for fp in fingerprints], indent=2) + "\n")
    else:
        for fp in fingerprints:
            stdout.write(f"{fp.hash_id}\t{fp.canonical_key}\n")
    return 0


def _cmd_normalize(args: argparse.Namespace, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    try:
        if args.input == "-":
            raw = stdin.read()
        else:
            path = Path(args.input)
            if not path.exists():
                raise FileNotFoundError(f"Input file not found: {args.input}")
            raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=stderr)
        return 2

    out_lines = [
        normalize_message(line, extra_strip_prefixes=args.strip_prefix) for line in raw.splitlines()
    ]
    if out_lines:
        stdout.write("\n".join(out_lines) + "\n")
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entrypoint returning a process exit code."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    if args.command == "cluster":
        return _cmd_cluster(args, in_stream, out_stream, err_stream)
    if args.command == "fingerprint":
        return _cmd_fingerprint(args, in_stream, out_stream, err_stream)
    if args.command == "normalize":
        return _cmd_normalize(args, in_stream, out_stream, err_stream)

    print(f"error: unknown command: {args.command}", file=err_stream)
    return 2
