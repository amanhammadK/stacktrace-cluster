"""Deterministic normalization for volatile tokens and file paths."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Sequence

# ISO-8601 and common structured log timestamps
_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?"
    r"(?:Z|[+-]\d{2}:?\d{2})?\b"
    r"|\b\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\b"
    r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)

# Standard UUID (v1-v5 / RFC 4122)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

# Memory addresses (C/Python 0x... and Java Object@deadbeef identity hash)
_HEX_ADDR_RE = re.compile(r"\b0[xX][0-9a-fA-F]{4,16}\b")
_JAVA_OBJ_ADDR_RE = re.compile(r"(?<=[A-Za-z0-9_$])@[0-9a-fA-F]{6,16}\b")

# Long opaque hex tokens (request IDs, trace IDs, commit SHAs >= 16 hex chars)
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,64}\b")

# IPv4 addresses (optionally with :port)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d{1,5})?\b"
)

# Mount prefixes embedded inside error messages
_EMBEDDED_MOUNT_RE = re.compile(
    r"(?:file://)?"
    r"(?:"
    r"[A-Za-z]:\\Users\\[^\\\s\"']+\\"
    r"|/(?:home|Users)/[^/\s\"']+/"
    r"|/(?:usr/src/app|var/task|var/www/html|var/www|srv/app|opt/app|workspace|app|code)/"
    r"|/builds/[^/\s\"']+/[^/\s\"']+/"
    r")"
)

# Key=value or path-segment numeric IDs and standalone numbers
_KV_NUM_RE = re.compile(r"(\b[A-Za-z_][A-Za-z0-9_.-]*[=:])(\d+)\b")
_PATH_NUM_RE = re.compile(r"(/)(\d+)(?=/|\b)")
_HASH_NUM_RE = re.compile(r"(#)(\d+)\b")
_STANDALONE_NUM_RE = re.compile(r"(?<![A-Za-z0-9_])\d+(?:\.\d+)?(?![A-Za-z0-9_])")
_WHITESPACE_RE = re.compile(r"\s+")

# Common container, CI, cloud, and workstation mount prefixes for stack frame paths
_STANDARD_MOUNT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/builds/[^/]+/[^/]+/"),
    re.compile(r"^/github/workspace/"),
    re.compile(r"^/home/runner/work/[^/]+/[^/]+/"),
    re.compile(r"^/(?:home|Users)/[^/]+/"),
    re.compile(r"^[A-Za-z]:/Users/[^/]+/", re.IGNORECASE),
    re.compile(r"^/usr/src/app/"),
    re.compile(r"^/var/task/"),
    re.compile(r"^/var/www/html/"),
    re.compile(r"^/var/www/"),
    re.compile(r"^/srv/app/"),
    re.compile(r"^/opt/app/"),
    re.compile(r"^/workspace/"),
    re.compile(r"^/app/"),
    re.compile(r"^/code/"),
    re.compile(r"^/src/"),
)

_SITE_PACKAGES_RE = re.compile(r"^.*/(?:site-packages|dist-packages)/(.+)$")
_PYTHON_STDLIB_RE = re.compile(
    r"^(?:.*/)?(?:usr/)?(?:local/)?lib/python\d+(?:\.\d+)?/(.+)$", re.IGNORECASE
)
_WINDOWS_PYTHON_STDLIB_RE = re.compile(r"^[A-Za-z]:/.*python\d*/lib/(.+)$", re.IGNORECASE)
_NODE_MODULES_RE = re.compile(r"^.*/node_modules/(.+)$")
_JAVA_MODULE_PREFIX_RE = re.compile(r"^[a-zA-Z0-9_.]+/(.+)$")

_PYTHON_VENDOR_PREFIXES = (
    "site-packages/",
    "dist-packages/",
    "python/",
    "<frozen",
    "importlib",
    "asyncio/",
    "concurrent/",
    "threading.py",
    "logging/",
    "unittest/",
    "pytest",
)

_JS_VENDOR_PREFIXES = (
    "node_modules/",
    "node:internal/",
    "internal/",
    "node:",
)

_JAVA_VENDOR_PACKAGES = (
    "java.",
    "javax.",
    "jakarta.",
    "sun.",
    "com.sun.",
    "jdk.",
    "org.apache.",
    "org.springframework.",
    "io.netty.",
    "org.junit.",
    "kotlin.",
    "scala.",
)


def normalize_message(text: str, extra_strip_prefixes: Sequence[str] = ()) -> str:
    """Normalize volatile tokens in an error message or log snippet.

    Replaces timestamps, UUIDs, memory addresses, long hex tokens, IPv4 addresses,
    absolute mount prefixes, and numeric IDs with deterministic placeholders.
    """
    if not text:
        return ""

    out = text
    for prefix in sorted(extra_strip_prefixes, key=len, reverse=True):
        if prefix:
            out = out.replace(prefix, "<MOUNT>/")

    out = _TIMESTAMP_RE.sub("<TIMESTAMP>", out)
    out = _UUID_RE.sub("<UUID>", out)
    out = _HEX_ADDR_RE.sub("<ADDR>", out)
    out = _JAVA_OBJ_ADDR_RE.sub("@<ADDR>", out)
    out = _LONG_HEX_RE.sub("<HEX>", out)
    out = _IPV4_RE.sub("<IP>", out)
    out = _EMBEDDED_MOUNT_RE.sub("<MOUNT>/", out)
    out = _KV_NUM_RE.sub(r"\1<ID>", out)
    out = _PATH_NUM_RE.sub(r"\1<ID>", out)
    out = _HASH_NUM_RE.sub(r"\1<ID>", out)
    out = _STANDALONE_NUM_RE.sub("<NUM>", out)
    out = _WHITESPACE_RE.sub(" ", out).strip()
    return out


def normalize_path(path: str, strip_prefixes: Sequence[str] = ()) -> str:
    """Normalize a stack frame file path across hosts, containers, and OSes."""
    if not path:
        return "<unknown>"

    raw = path.strip()
    if raw.startswith("<") and raw.endswith(">"):
        return raw
    if raw in ("Native Method", "Unknown Source"):
        return raw

    # Strip file:// URL scheme (common in ESM Node.js traces)
    if raw.startswith("file:///"):
        # Handle file:///C:/... vs file:///app/...
        remainder = raw[8:]
        raw = remainder if re.match(r"^[A-Za-z]:/", remainder) else "/" + remainder
    elif raw.startswith("file://"):
        raw = raw[7:]

    # Canonicalize path separators to POSIX style
    canonical = raw.replace("\\", "/")

    # Keep node: built-in specifiers intact
    if canonical.startswith("node:"):
        return canonical

    # Strip explicit user-provided prefixes (longest first)
    normalized_prefixes = [p.replace("\\", "/").rstrip("/") + "/" for p in strip_prefixes if p]
    for prefix in sorted(normalized_prefixes, key=len, reverse=True):
        if canonical.startswith(prefix):
            canonical = canonical[len(prefix) :]
            break

    # Normalize package/runtime roots before stripping generic absolute mounts
    site_match = _SITE_PACKAGES_RE.match(canonical)
    if site_match:
        return f"site-packages/{posixpath.normpath(site_match.group(1))}"

    node_mod_match = _NODE_MODULES_RE.match(canonical)
    if node_mod_match:
        return f"node_modules/{posixpath.normpath(node_mod_match.group(1))}"

    py_std_match = _PYTHON_STDLIB_RE.match(canonical) or _WINDOWS_PYTHON_STDLIB_RE.match(canonical)
    if py_std_match:
        return f"python/{posixpath.normpath(py_std_match.group(1))}"

    # Strip standard container / CI / user home absolute mount prefixes
    for pattern in _STANDARD_MOUNT_PATTERNS:
        updated = pattern.sub("", canonical, count=1)
        if updated != canonical:
            canonical = updated
            break

    # Remove Windows drive prefix if still present (e.g. D:/work/svc/app.py -> work/svc/app.py)
    drive_match = re.match(r"^[A-Za-z]:/(.*)$", canonical)
    if drive_match:
        canonical = drive_match.group(1)

    # Collapse redundant slashes and ./.. segments
    had_leading_slash = canonical.startswith("/")
    norm = posixpath.normpath(canonical)
    if norm == ".":
        return "<unknown>"
    if had_leading_slash and norm.startswith("/"):
        norm = norm.lstrip("/")
    return norm


def normalize_java_module(class_name: str) -> str:
    """Strip Java 9+ module prefixes (e.g. 'java.base/java.util.List' -> 'java.util.List')."""
    match = _JAVA_MODULE_PREFIX_RE.match(class_name.strip())
    if match:
        return match.group(1)
    return class_name.strip()


def is_vendor_frame(normalized_path: str, language: str, module: str | None = None) -> bool:
    """Return True if a frame belongs to language stdlib or third-party dependencies."""
    path_lower = (normalized_path or "").lower()
    if language == "python":
        return any(
            path_lower.startswith(prefix) or f"/{prefix}" in path_lower
            for prefix in _PYTHON_VENDOR_PREFIXES
        )
    if language == "javascript":
        return any(
            path_lower.startswith(prefix) or f"/{prefix}" in path_lower
            for prefix in _JS_VENDOR_PREFIXES
        )
    if language == "java":
        if normalized_path in ("Native Method", "Unknown Source"):
            return True
        mod = normalize_java_module(module or "")
        return any(mod.startswith(pkg) for pkg in _JAVA_VENDOR_PACKAGES)
    return False
