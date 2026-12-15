"""Tests for CLI subcommands, formatters, and exit codes."""

from __future__ import annotations

import io
import json
from pathlib import Path

from stacktrace_cluster.cli import main

SAMPLE_LOG = """\
2026-04-12T10:00:00Z ERROR [api] host=node-1 user_id=u1
Traceback (most recent call last):
  File "/app/src/orders.py", line 88, in submit
    raise KeyError("item_id=1024")
KeyError: 'item_id=1024'

2026-04-12T10:05:00Z ERROR [api] host=node-2 user_id=u2
Traceback (most recent call last):
  File "/var/task/src/orders.py", line 91, in submit
    raise KeyError("item_id=2048")
KeyError: 'item_id=2048'

2026-04-12T10:06:00Z ERROR [web] host=edge-1 TypeError: Cannot read property 'id' of null
    at renderCard (/app/ui/card.js:17:9)
"""


def test_cli_cluster_markdown_stdin_with_details() -> None:
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = main(
        ["cluster", "--details", "--now", "2026-04-12T10:10:00Z"],
        stdin=io.StringIO(SAMPLE_LOG),
        stdout=stdout,
        stderr=stderr,
    )
    assert code == 0
    assert stderr.getvalue() == ""
    out = stdout.getvalue()
    assert "# Crash Triage Report" in out
    assert "**Total crashes:** 3" in out
    assert "**Unique clusters:** 2" in out
    assert "## Cluster Details" in out
    assert "src/orders.py:submit" in out
    assert "ui/card.js:renderCard" in out


def test_cli_cluster_json_output_and_file_write(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text(SAMPLE_LOG, encoding="utf-8")
    out_file = tmp_path / "report.json"

    stdout = io.StringIO()
    stderr = io.StringIO()
    code = main(
        [
            "cluster",
            str(log_file),
            "--format",
            "json",
            "--include-events",
            "--output",
            str(out_file),
        ],
        stdout=stdout,
        stderr=stderr,
    )
    assert code == 0
    assert stdout.getvalue() == ""
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["summary"]["total_events"] == 3
    assert payload["summary"]["total_clusters"] == 2
    assert len(payload["clusters"]) == 2
    assert len(payload["clusters"][0]["events"]) == 2


def test_cli_fail_on_clusters_exit_code() -> None:
    stdout = io.StringIO()
    stderr = io.StringIO()
    code_fail = main(
        ["cluster", "--fail-on-clusters", "2"],
        stdin=io.StringIO(SAMPLE_LOG),
        stdout=stdout,
        stderr=stderr,
    )
    assert code_fail == 1

    stdout_ok = io.StringIO()
    code_ok = main(
        ["cluster", "--fail-on-clusters", "5"],
        stdin=io.StringIO(SAMPLE_LOG),
        stdout=stdout_ok,
        stderr=stderr,
    )
    assert code_ok == 0


def test_cli_fingerprint_text_and_json() -> None:
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = main(
        ["fingerprint"],
        stdin=io.StringIO(SAMPLE_LOG),
        stdout=stdout,
        stderr=stderr,
    )
    assert code == 0
    lines = stdout.getvalue().strip().splitlines()
    assert len(lines) == 3
    # First two Python crashes share identical fingerprint hash
    assert lines[0].split("\t")[0] == lines[1].split("\t")[0]
    assert lines[0].split("\t")[0] != lines[2].split("\t")[0]

    json_out = io.StringIO()
    code_json = main(
        ["fingerprint", "--format", "json"],
        stdin=io.StringIO(SAMPLE_LOG),
        stdout=json_out,
        stderr=stderr,
    )
    assert code_json == 0
    parsed = json.loads(json_out.getvalue())
    assert len(parsed) == 3
    assert parsed[0]["hash_id"] == parsed[1]["hash_id"]


def test_cli_normalize_subcommand() -> None:
    raw = (
        "2026-04-12T10:00:00Z req=550e8400-e29b-41d4-a716-446655440000 "
        "ptr=0x7f11223344 user_id=42\n"
    )
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = main(
        ["normalize"],
        stdin=io.StringIO(raw),
        stdout=stdout,
        stderr=stderr,
    )
    assert code == 0
    out = stdout.getvalue().strip()
    assert out == "<TIMESTAMP> req=<UUID> ptr=<ADDR> user_id=<ID>"


def test_cli_error_exit_codes(tmp_path: Path) -> None:
    stderr = io.StringIO()
    stdout = io.StringIO()

    # Missing file -> exit code 2
    code_missing = main(
        ["cluster", str(tmp_path / "does_not_exist.log")],
        stdout=stdout,
        stderr=stderr,
    )
    assert code_missing == 2
    assert "not found" in stderr.getvalue().lower()

    # Invalid --now -> exit code 2
    stderr2 = io.StringIO()
    code_bad_ts = main(
        ["cluster", "--now", "not-a-timestamp"],
        stdin=io.StringIO(SAMPLE_LOG),
        stdout=stdout,
        stderr=stderr2,
    )
    assert code_bad_ts == 2
    assert "invalid" in stderr2.getvalue().lower()
