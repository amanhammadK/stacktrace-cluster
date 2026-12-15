"""Tests for Python, JavaScript, Java, and JSONL crash log parsing."""

from __future__ import annotations

import json

from stacktrace_cluster.parser import detect_input_format, parse_jsonl, parse_logs, parse_raw_text

PYTHON_TRACE_A = """\
2026-04-12T10:15:32Z ERROR [payments-api] host=web-01 user_id=u101
Traceback (most recent call last):
  File "/app/api/routes.py", line 44, in handle_checkout
    return charge_card(order_id)
  File "/app/billing/charge.py", line 118, in charge_card
    amount = payload["total_cents"]
             ~~~~~~~^^^^^^^^^^^^^^^
KeyError: 'total_cents'
"""

PYTHON_CHAINED_TRACE = """\
Traceback (most recent call last):
  File "/app/db/pool.py", line 27, in acquire
    raise TimeoutError("connection pool exhausted after 5000ms")
TimeoutError: connection pool exhausted after 5000ms

The above exception was the direct cause of the following exception:

Traceback (most recent call last):
  File "/app/services/orders.py", line 89, in create_order
    raise RuntimeError("order write failed for order_id=8821") from exc
RuntimeError: order write failed for order_id=8821
"""

JS_TRACE = (
    "2026-04-12T10:16:00Z ERROR [gateway] host=edge-02 "
    "TypeError: Cannot read properties of undefined (reading 'email')\n"
    "    at extractEmail (file:///app/src/auth/session.mjs:42:17)\n"
    "    at async requireAuth (/app/src/middleware/auth.mjs:19:11)\n"
    "    at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)\n"
    "    at node:internal/process/task_queues:95:5\n"
)

JAVA_CAUSED_BY_TRACE = """\
2026-04-12 10:17:45,321 ERROR [inventory-svc] host=jvm-03 com.acme.ApiException: Request failed
\tat com.acme.web.InventoryController.reserve(InventoryController.java:64)
\tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:897)
Caused by: java.lang.IllegalStateException: Negative stock for sku=99120
\tat com.acme.inventory.StockLedger.decrement(StockLedger.java:112)
\tat com.acme.inventory.StockService.reserve(StockService.java:51)
\t... 2 more
"""


def test_parse_python_traceback_innermost_first_and_metadata() -> None:
    events = parse_raw_text(PYTHON_TRACE_A, source="app.log")
    assert len(events) == 1
    ev = events[0]
    assert ev.language == "python"
    assert ev.exception_type == "KeyError"
    assert ev.message == "'total_cents'"
    assert ev.service == "payments-api"
    assert ev.host == "web-01"
    assert ev.user_id == "u101"
    assert ev.timestamp is not None
    # Innermost frame is index 0
    assert len(ev.frames) == 2
    assert ev.frames[0].normalized_path == "billing/charge.py"
    assert ev.frames[0].function == "charge_card"
    assert ev.frames[0].line_number == 118
    assert ev.frames[1].normalized_path == "api/routes.py"


def test_parse_python_chained_exception() -> None:
    events = parse_raw_text(PYTHON_CHAINED_TRACE)
    assert len(events) == 1
    ev = events[0]
    assert ev.language == "python"
    assert ev.exception_type == "RuntimeError"
    assert ev.frames[0].normalized_path == "services/orders.py"
    assert ev.frames[0].function == "create_order"
    assert "order_id=<ID>" in ev.normalized_message


def test_parse_javascript_stacktrace() -> None:
    events = parse_raw_text(JS_TRACE)
    assert len(events) == 1
    ev = events[0]
    assert ev.language == "javascript"
    assert ev.exception_type == "TypeError"
    assert ev.service == "gateway"
    assert ev.host == "edge-02"
    assert len(ev.frames) == 4
    assert ev.frames[0].normalized_path == "src/auth/session.mjs"
    assert ev.frames[0].function == "extractEmail"
    assert ev.frames[0].line_number == 42
    assert ev.frames[0].column_number == 17
    assert ev.frames[0].is_vendor is False
    assert ev.frames[2].is_vendor is True
    assert ev.frames[3].is_vendor is True


def test_parse_java_caused_by_resolves_root_cause() -> None:
    events = parse_raw_text(JAVA_CAUSED_BY_TRACE)
    assert len(events) == 1
    ev = events[0]
    assert ev.language == "java"
    assert ev.exception_type == "java.lang.IllegalStateException"
    assert "sku=<ID>" in ev.normalized_message
    assert ev.service == "inventory-svc"
    assert ev.host == "jvm-03"
    assert ev.frames[0].normalized_path == "com/acme/inventory/StockLedger.java"
    assert ev.frames[0].function == "StockLedger.decrement"
    assert ev.frames[0].line_number == 112


def test_parse_mixed_language_log_with_noise() -> None:
    mixed = "\n".join(
        [
            "2026-04-12T10:15:00Z INFO [router] server listening on :8080",
            PYTHON_TRACE_A,
            "2026-04-12T10:15:55Z WARN [health] retrying probe",
            JS_TRACE,
            JAVA_CAUSED_BY_TRACE,
        ]
    )
    events = parse_logs(mixed, input_format="auto")
    assert [ev.language for ev in events] == ["python", "javascript", "java"]


def test_parse_jsonl_multiple_schemas_and_malformed_lines() -> None:
    records = [
        json.dumps(
            {
                "timestamp": "2026-04-12T11:00:00Z",
                "service": "checkout",
                "host": "pod-a",
                "user_id": "usr-1",
                "traceback": (
                    "Traceback (most recent call last):\n"
                    '  File "/var/task/billing/charge.py", line 120, in charge_card\n'
                    "    return payload['total_cents']\n"
                    "KeyError: 'total_cents'"
                ),
            }
        ),
        "{not valid json at all",
        json.dumps(
            {
                "ts": 1775991900000,
                "app": "api-node",
                "hostname": "node-7",
                "error": {
                    "stack": (
                        "RangeError: Invalid array length\n"
                        "    at buildPage (/app/src/pagination.js:14:9)\n"
                    )
                },
            }
        ),
        json.dumps(
            {
                "@timestamp": "2026-04-12T11:10:00Z",
                "service": "worker",
                "language": "python",
                "error_type": "ValueError",
                "error_message": "bad token 550e8400-e29b-41d4-a716-446655440000",
                "frames": [{"file": "/app/worker/jobs.py", "function": "run_job", "line": 77}],
            }
        ),
    ]
    raw = "\n".join(records)
    assert detect_input_format(raw) == "jsonl"
    events = parse_jsonl(raw, source="crashes.jsonl")
    assert len(events) == 3
    assert events[0].language == "python"
    assert events[0].source == "crashes.jsonl"
    assert events[1].language == "javascript"
    assert events[1].timestamp is not None
    assert events[2].exception_type == "ValueError"
    assert "<UUID>" in events[2].normalized_message
    assert events[2].frames[0].normalized_path == "worker/jobs.py"


def test_parse_empty_and_non_error_logs() -> None:
    assert parse_logs("", input_format="auto") == []
    assert parse_logs("INFO startup complete\nINFO health ok\n", input_format="auto") == []
