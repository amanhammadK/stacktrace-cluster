"""Tests for canonical fingerprinting, deduplication, and cluster ranking."""

from __future__ import annotations

from datetime import datetime, timezone

from stacktrace_cluster.cluster import ClusterConfig, cluster_events
from stacktrace_cluster.fingerprint import compute_fingerprint
from stacktrace_cluster.parser import parse_raw_text


def test_fingerprint_deduplicates_across_mounts_lines_and_volatile_messages() -> None:
    trace_1 = """\
Traceback (most recent call last):
  File "/app/api/orders.py", line 50, in get_order
    return repo.fetch(order_id)
  File "/usr/local/lib/python3.11/site-packages/sqlalchemy/engine/base.py", line 1900, in execute
    raise OperationalError("timeout for req 550e8400-e29b-41d4-a716-446655440000 at 0x7f100022a0")
OperationalError: timeout for req 550e8400-e29b-41d4-a716-446655440000 at 0x7f100022a0
"""
    trace_2 = """\
Traceback (most recent call last):
  File "/var/task/api/orders.py", line 58, in get_order
    return repo.fetch(order_id)
  File "/opt/venv/lib/python3.12/site-packages/sqlalchemy/engine/base.py", line 1912, in execute
    raise OperationalError("timeout for req 11111111-2222-3333-4444-555555555555 at 0x7f999988c0")
OperationalError: timeout for req 11111111-2222-3333-4444-555555555555 at 0x7f999988c0
"""
    ev1 = parse_raw_text(trace_1)[0]
    ev2 = parse_raw_text(trace_2)[0]

    fp1 = compute_fingerprint(ev1)
    fp2 = compute_fingerprint(ev2)

    # Vendor sqlalchemy frame is skipped so root frame is application code api/orders.py:get_order
    assert fp1.root_frame is not None
    assert fp1.root_frame.normalized_path == "api/orders.py"
    assert fp1.root_frame.function == "get_order"
    assert fp1.hash_id == fp2.hash_id
    assert fp1.canonical_key == fp2.canonical_key

    # Including line numbers distinguishes line 50 from line 58
    fp1_lines = compute_fingerprint(ev1, include_lines=True)
    fp2_lines = compute_fingerprint(ev2, include_lines=True)
    assert fp1_lines.hash_id != fp2_lines.hash_id


def test_fingerprint_falls_back_to_vendor_when_no_app_frames() -> None:
    trace = """\
Error: socket hang up
    at connResetException (node:internal/errors:720:14)
    at Socket.socketOnEnd (/app/node_modules/undici/lib/client.js:411:23)
"""
    ev = parse_raw_text(trace)[0]
    fp = compute_fingerprint(ev)
    assert fp.root_frame is not None
    assert fp.root_frame.normalized_path == "node:internal/errors"


def test_fingerprint_depth_and_include_message() -> None:
    trace_a = """\
Traceback (most recent call last):
  File "/app/web/v1.py", line 10, in route_a
    helper()
  File "/app/core/util.py", line 20, in helper
    raise ValueError("invalid currency USD")
ValueError: invalid currency USD
"""
    trace_b = """\
Traceback (most recent call last):
  File "/app/web/v2.py", line 10, in route_b
    helper()
  File "/app/core/util.py", line 20, in helper
    raise ValueError("invalid currency EUR")
ValueError: invalid currency EUR
"""
    ev_a = parse_raw_text(trace_a)[0]
    ev_b = parse_raw_text(trace_b)[0]

    # Default depth=1 clusters by root frame + exception type
    assert compute_fingerprint(ev_a, depth=1).hash_id == compute_fingerprint(ev_b, depth=1).hash_id
    # depth=2 separates distinct callers
    assert compute_fingerprint(ev_a, depth=2).hash_id != compute_fingerprint(ev_b, depth=2).hash_id
    # include_message=True separates distinct non-volatile messages
    assert (
        compute_fingerprint(ev_a, include_message=True).hash_id
        != compute_fingerprint(ev_b, include_message=True).hash_id
    )


def test_clustering_ranks_by_frequency_recency_and_blast_radius() -> None:
    log_text = """\
2026-04-12T12:00:00Z ERROR [svc-a] host=h1 user_id=u1
Traceback (most recent call last):
  File "/app/checkout/pay.py", line 30, in pay
    raise TimeoutError("gateway timeout")
TimeoutError: gateway timeout

2026-04-12T11:55:00Z ERROR [svc-b] host=h2 user_id=u2
Traceback (most recent call last):
  File "/app/checkout/pay.py", line 30, in pay
    raise TimeoutError("gateway timeout")
TimeoutError: gateway timeout

2026-04-12T11:50:00Z ERROR [svc-c] host=h3 user_id=u3
Traceback (most recent call last):
  File "/app/checkout/pay.py", line 30, in pay
    raise TimeoutError("gateway timeout")
TimeoutError: gateway timeout

2026-04-10T01:00:00Z ERROR [batch] host=h9 user_id=u9
Traceback (most recent call last):
  File "/app/batch/sync.py", line 12, in sync
    raise KeyError("stale")
KeyError: 'stale'
"""
    events = parse_raw_text(log_text)
    report = cluster_events(
        events,
        ClusterConfig(reference_time=datetime(2026, 4, 12, 12, 0, tzinfo=timezone.utc)),
    )
    assert report.total_events == 4
    assert report.total_clusters == 2
    assert report.dedup_ratio == 0.5
    assert report.clusters[0].fingerprint.exception_type == "TimeoutError"
    assert report.clusters[0].count == 3
    assert report.clusters[0].blast_radius == 9  # 3 services + 3 hosts + 3 users
    assert report.clusters[0].score.total > report.clusters[1].score.total
    assert report.clusters[1].score.recency < 0.2


def test_cluster_sorting_and_filters() -> None:
    log_text = """\
2026-04-12T08:00:00Z ERROR [svc-a] host=h1
Traceback (most recent call last):
  File "/app/a.py", line 1, in fa
    raise ValueError("a")
ValueError: a

2026-04-12T08:01:00Z ERROR [svc-a] host=h1
Traceback (most recent call last):
  File "/app/a.py", line 1, in fa
    raise ValueError("a")
ValueError: a

2026-04-12T08:02:00Z ERROR [svc-a] host=h1
Traceback (most recent call last):
  File "/app/a.py", line 1, in fa
    raise ValueError("a")
ValueError: a

2026-04-12T12:00:00Z ERROR [svc-x] host=h2 user_id=u1 TypeError: boom
    at run (/app/b.js:10:2)
"""
    events = parse_raw_text(log_text)

    by_recency = cluster_events(events, ClusterConfig(sort_by="recency"))
    assert by_recency.clusters[0].fingerprint.language == "javascript"

    by_freq = cluster_events(events, ClusterConfig(sort_by="frequency"))
    assert by_freq.clusters[0].fingerprint.language == "python"
    assert by_freq.clusters[0].count == 3

    by_blast = cluster_events(events, ClusterConfig(sort_by="blast-radius"))
    assert by_blast.clusters[0].fingerprint.language == "javascript"
    assert by_blast.clusters[0].blast_radius == 3

    filtered_min = cluster_events(events, ClusterConfig(min_count=2))
    assert filtered_min.total_clusters == 1

    filtered_lang = cluster_events(events, ClusterConfig(language="javascript"))
    assert filtered_lang.total_events == 1
    assert filtered_lang.total_clusters == 1

    top_one = cluster_events(events, ClusterConfig(top=1))
    assert top_one.total_clusters == 2
    assert len(top_one.clusters) == 1


def test_cluster_empty_events() -> None:
    report = cluster_events([])
    assert report.total_events == 0
    assert report.total_clusters == 0
    assert report.dedup_ratio == 0.0
    assert report.clusters == ()
