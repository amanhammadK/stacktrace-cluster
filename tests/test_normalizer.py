"""Tests for volatile token and path normalization."""

from __future__ import annotations

from stacktrace_cluster.normalizer import (
    is_vendor_frame,
    normalize_java_module,
    normalize_message,
    normalize_path,
)


def test_normalize_message_volatile_tokens() -> None:
    msg = (
        "2026-04-12T14:22:09.123Z Failed request 550e8400-e29b-41d4-a716-446655440000 "
        "for user_id=98421 at <Order object at 0x7f8b9c0012a0> from 10.24.0.15:8080 "
        "trace=abcdef0123456789abcdef01"
    )
    normalized = normalize_message(msg)
    assert "<TIMESTAMP>" in normalized
    assert "<UUID>" in normalized
    assert "user_id=<ID>" in normalized
    assert "<ADDR>" in normalized
    assert "<IP>" in normalized
    assert "<HEX>" in normalized
    assert "550e8400" not in normalized
    assert "98421" not in normalized
    assert "0x7f8b9c0012a0" not in normalized


def test_normalize_message_java_object_identity_and_paths() -> None:
    msg_a = (
        "Cannot invoke method on com.acme.Session@7a81197d reading /var/task/orders/48219/items#92"
    )
    msg_b = "Cannot invoke method on com.acme.Session@1f90c3b2 reading /app/orders/11004/items#17"
    assert normalize_message(msg_a) == normalize_message(msg_b)
    assert "@<ADDR>" in normalize_message(msg_a)
    assert "/<ID>/" in normalize_message(msg_a)


def test_normalize_path_across_environments() -> None:
    paths = [
        "/app/billing/invoices.py",
        "/var/task/billing/invoices.py",
        "/usr/src/app/billing/invoices.py",
        "/home/deploy/billing/invoices.py",
        "/Users/alice/billing/invoices.py",
        r"C:\Users\alice\billing\invoices.py",
        "file:///app/billing/invoices.py",
    ]
    normalized = {normalize_path(p) for p in paths}
    assert normalized == {"billing/invoices.py"}


def test_normalize_path_custom_strip_prefix() -> None:
    p1 = "/opt/custom-release/20260412/api/handler.js"
    p2 = "/opt/custom-release/20260413/api/handler.js"
    prefixes = ["/opt/custom-release/20260412", "/opt/custom-release/20260413"]
    assert normalize_path(p1, strip_prefixes=prefixes) == "api/handler.js"
    assert normalize_path(p2, strip_prefixes=prefixes) == "api/handler.js"


def test_normalize_path_vendor_and_stdlib_detection() -> None:
    py_site = normalize_path("/opt/venv/lib/python3.11/site-packages/urllib3/connection.py")
    assert py_site == "site-packages/urllib3/connection.py"
    assert is_vendor_frame(py_site, "python") is True

    py_app = normalize_path("/app/services/payments.py")
    assert py_app == "services/payments.py"
    assert is_vendor_frame(py_app, "python") is False

    js_vendor = normalize_path("/app/node_modules/express/lib/router/index.js")
    assert js_vendor == "node_modules/express/lib/router/index.js"
    assert is_vendor_frame(js_vendor, "javascript") is True

    js_internal = normalize_path("node:internal/process/task_queues")
    assert is_vendor_frame(js_internal, "javascript") is True

    assert normalize_java_module("java.base/java.util.ArrayList") == "java.util.ArrayList"
    assert is_vendor_frame("java/util/ArrayList.java", "java", module="java.util.ArrayList") is True
    assert (
        is_vendor_frame("com/acme/OrderService.java", "java", module="com.acme.OrderService")
        is False
    )
