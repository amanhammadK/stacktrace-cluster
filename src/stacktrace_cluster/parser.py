"""Multi-language stack trace and JSONL crash-log parser."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import CrashEvent, StackFrame
from .normalizer import is_vendor_frame, normalize_java_module, normalize_message, normalize_path

# Header/log-line metadata extraction patterns
_LEADING_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_LOG_PREFIX_RE = re.compile(
    r"^(?:"
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r")?"
    r"(?:(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\s+)?"
    r"(?:\[(?P<bracket_svc>[A-Za-z0-9_.:-]+)\]\s+)?"
)
_KV_META_RE = re.compile(
    r"\b(?P<key>service|svc|app|host|hostname|pod|user_id|user|uid|env|environment)"
    r"=(?P<val>[A-Za-z0-9_.:/@-]+)"
)

# Python traceback patterns
_PY_HEADER_RE = re.compile(r"Traceback \(most recent call last\):\s*$")
_PY_FRAME_RE = re.compile(
    r'^\s*File "(?P<path>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>.+))?\s*$'
)
_PY_CHAIN_RE = re.compile(
    r"^(?:During handling of the above exception, another exception occurred:"
    r"|The above exception was the direct cause of the following exception:)\s*$"
)
_PY_CARET_RE = re.compile(r"^\s*[~^]+\s*$")
_PY_REPEAT_RE = re.compile(r"^\s*\[Previous line repeated \d+ more times\]\s*$")
_PY_EXC_RE = re.compile(r"^(?P<exc>[A-Za-z_][A-Za-z0-9_.]*)(?::\s*(?P<msg>.*))?$")

# JavaScript / Node.js stack trace patterns
_JS_FRAME_WITH_FN_RE = re.compile(r"^\s+at\s+(?:async\s+)?(?P<func>.+?)\s+\((?P<loc>.+)\)\s*$")
_JS_FRAME_BARE_RE = re.compile(r"^\s+at\s+(?:async\s+)?(?P<loc>.+?)\s*$")
_JS_LOC_RE = re.compile(r"^(?P<path>.+?):(?P<line>\d+)(?::(?P<col>\d+))?$")
_JS_EXC_RE = re.compile(r"^(?P<exc>[A-Za-z_$][A-Za-z0-9_$.]*)(?::\s*(?P<msg>.*))?$")

# Java stack trace patterns
_JAVA_FRAME_RE = re.compile(
    r"^\s+at\s+"
    r"(?:(?P<module>[A-Za-z0-9_.-]+(?:@[A-Za-z0-9_.-]+)?)/)?"
    r"(?P<class>[A-Za-z0-9_.$<>]+)\.(?P<method>[A-Za-z0-9_$<>-]+)"
    r"\((?P<file>[^:()]+)(?::(?P<line>\d+))?\)\s*$"
)
_JAVA_MORE_RE = re.compile(r"^\s+\.\.\.\s+\d+\s+(?:more|common frames omitted)\s*$")
_JAVA_CAUSED_BY_RE = re.compile(r"^\s*Caused by:\s*(?P<rest>.+)$")
_JAVA_THREAD_PREFIX_RE = re.compile(r'^Exception in thread "[^"]+"\s*')
_JAVA_EXC_RE = re.compile(
    r"^(?P<exc>[A-Za-z_][A-Za-z0-9_$.]*(?:Exception|Error|Throwable|Fault)?)(?::\s*(?P<msg>.*))?$"
)


def parse_timestamp(value: Any) -> datetime | None:
    """Parse ISO-8601 strings or Unix epoch numbers into timezone-aware UTC datetimes."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        ts = float(value)
        # Treat values larger than 1e12 as epoch milliseconds
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        # Normalize comma fractional seconds (Java/Python logging) and trailing Z
        normalized = raw.replace(",", ".")
        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"
        if " " in normalized and "T" not in normalized:
            normalized = normalized.replace(" ", "T", 1)
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return None


def _extract_line_metadata(line: str) -> dict[str, Any]:
    """Extract timestamp, service, host, user_id, and environment hints from a log header line."""
    meta: dict[str, Any] = {}
    ts_match = _LEADING_TS_RE.match(line.strip())
    if ts_match:
        dt = parse_timestamp(ts_match.group("ts"))
        if dt is not None:
            meta["timestamp"] = dt

    prefix_match = _LOG_PREFIX_RE.match(line.strip())
    if prefix_match and prefix_match.group("bracket_svc"):
        meta["service"] = prefix_match.group("bracket_svc")

    for kv in _KV_META_RE.finditer(line):
        key = kv.group("key")
        val = kv.group("val")
        if key in ("service", "svc", "app"):
            meta["service"] = val
        elif key in ("host", "hostname", "pod"):
            meta["host"] = val
        elif key in ("user_id", "user", "uid"):
            meta["user_id"] = val
        elif key in ("env", "environment"):
            meta["environment"] = val
    return meta


def _strip_log_prefix(line: str) -> str:
    """Remove leading timestamp, log level, [service], and key=value tags from a header line."""
    text = line.strip()
    match = _LOG_PREFIX_RE.match(text)
    if match and match.end() > 0:
        text = text[match.end() :].lstrip()
    # Strip leading key=value metadata tokens before exception header
    while True:
        kv = _KV_META_RE.match(text)
        if not kv:
            break
        text = text[kv.end() :].lstrip(" -|:")
    return text


def _build_python_frame(
    file_path: str,
    line_num: int | None,
    func: str,
    code_line: str | None,
    strip_prefixes: Sequence[str],
) -> StackFrame:
    norm_path = normalize_path(file_path, strip_prefixes=strip_prefixes)
    return StackFrame(
        file_path=file_path,
        normalized_path=norm_path,
        function=func.strip() if func else "<module>",
        line_number=line_num,
        code_line=code_line.strip() if code_line else None,
        is_vendor=is_vendor_frame(norm_path, "python"),
    )


def _parse_js_frame(line: str, strip_prefixes: Sequence[str]) -> StackFrame | None:
    """Parse a single Node.js/V8 stack frame line."""
    # Reject lines that match Java's `at com.pkg.Class.method(File.java:10)` syntax
    if _JAVA_FRAME_RE.match(line):
        return None

    fn_match = _JS_FRAME_WITH_FN_RE.match(line)
    if fn_match:
        func = fn_match.group("func").strip()
        loc = fn_match.group("loc").strip()
    else:
        bare_match = _JS_FRAME_BARE_RE.match(line)
        if not bare_match:
            return None
        func = "<anonymous>"
        loc = bare_match.group("loc").strip()

    # Handle nested eval location e.g. `eval at foo (file.js:1:2), <anonymous>:3:4`
    if ", " in loc and "eval at " in loc:
        loc = loc.rsplit(", ", 1)[-1].strip()

    loc_match = _JS_LOC_RE.match(loc)
    if loc_match:
        file_path = loc_match.group("path").strip()
        line_number = int(loc_match.group("line"))
        col_str = loc_match.group("col")
        col_number = int(col_str) if col_str is not None else None
    else:
        if loc in ("native", "<anonymous>"):
            file_path = loc
            line_number = None
            col_number = None
        else:
            # Must look like a file/URL/module location to avoid false positives on prose
            if "/" not in loc and "\\" not in loc and not loc.startswith("node:"):
                return None
            file_path = loc
            line_number = None
            col_number = None

    norm_path = normalize_path(file_path, strip_prefixes=strip_prefixes)
    return StackFrame(
        file_path=file_path,
        normalized_path=norm_path,
        function=func,
        line_number=line_number,
        column_number=col_number,
        is_vendor=is_vendor_frame(norm_path, "javascript"),
    )


def _parse_java_frame(line: str, strip_prefixes: Sequence[str]) -> StackFrame | None:
    """Parse a single Java stack frame line."""
    match = _JAVA_FRAME_RE.match(line)
    if not match:
        return None
    module_prefix = match.group("module")
    fqcn = match.group("class")
    method = match.group("method")
    file_name = match.group("file")
    line_str = match.group("line")
    line_number = int(line_str) if line_str is not None else None

    full_class = normalize_java_module(f"{module_prefix}/{fqcn}" if module_prefix else fqcn)
    package_path = full_class.rsplit(".", 1)[0].replace(".", "/") if "." in full_class else ""
    if file_name in ("Native Method", "Unknown Source"):
        raw_path = file_name
        norm_path = file_name
    else:
        raw_path = f"{package_path}/{file_name}" if package_path else file_name
        norm_path = normalize_path(raw_path, strip_prefixes=strip_prefixes)

    short_class = full_class.rsplit(".", 1)[-1]
    function = f"{short_class}.{method}"
    return StackFrame(
        file_path=raw_path,
        normalized_path=norm_path,
        function=function,
        line_number=line_number,
        module=full_class,
        is_vendor=is_vendor_frame(norm_path, "java", module=full_class),
    )


def _looks_like_java_frame(line: str) -> bool:
    return _JAVA_FRAME_RE.match(line) is not None


def _looks_like_js_frame(line: str) -> bool:
    return _parse_js_frame(line, strip_prefixes=()) is not None


def _split_exception_header(
    header: str,
    language: str,
) -> tuple[str, str]:
    """Split an exception header line into (exception_type, message)."""
    cleaned = _strip_log_prefix(header)
    if language == "java":
        cleaned = _JAVA_THREAD_PREFIX_RE.sub("", cleaned).strip()
        match = _JAVA_EXC_RE.match(cleaned)
    elif language == "javascript":
        cleaned = cleaned.strip("[]")
        match = _JS_EXC_RE.match(cleaned)
    else:
        match = _PY_EXC_RE.match(cleaned)

    if match:
        exc = match.group("exc").strip()
        msg = (match.group("msg") or "").strip()
        return exc, msg
    if ":" in cleaned:
        exc, msg = cleaned.split(":", 1)
        return exc.strip() or "UnknownError", msg.strip()
    return cleaned.strip() or "UnknownError", ""


def _parse_python_block(
    lines: list[str],
    start_idx: int,
    source: str,
    base_meta: dict[str, Any],
    strip_prefixes: Sequence[str],
) -> tuple[CrashEvent | None, int]:
    """Consume a Python traceback block starting at start_idx."""
    n = len(lines)
    meta = dict(base_meta)
    meta.update(_extract_line_metadata(lines[start_idx]))

    raw_lines: list[str] = [lines[start_idx]]
    idx = start_idx + 1

    # Support chained exceptions by keeping segments; final segment is uncaught error
    segments: list[tuple[list[StackFrame], str, str]] = []
    current_frames: list[StackFrame] = []
    exc_type = ""
    exc_msg = ""

    while idx < n:
        line = lines[idx]
        frame_match = _PY_FRAME_RE.match(line)
        if frame_match:
            raw_lines.append(line)
            file_path = frame_match.group("path")
            line_num = int(frame_match.group("line"))
            func = frame_match.group("func") or "<module>"
            code_line: str | None = None
            idx += 1
            # Optional source code line and Python 3.11+ caret indicator lines
            if (
                idx < n
                and lines[idx].startswith("    ")
                and not _PY_FRAME_RE.match(lines[idx])
                and not _PY_REPEAT_RE.match(lines[idx])
            ):
                code_line = lines[idx]
                raw_lines.append(lines[idx])
                idx += 1
                while idx < n and _PY_CARET_RE.match(lines[idx]):
                    raw_lines.append(lines[idx])
                    idx += 1
            current_frames.append(
                _build_python_frame(file_path, line_num, func, code_line, strip_prefixes)
            )
            continue

        if _PY_REPEAT_RE.match(line) or _PY_CARET_RE.match(line):
            raw_lines.append(line)
            idx += 1
            continue

        if not line.strip():
            # Blank line may precede a chained-exception separator
            if idx + 1 < n and _PY_CHAIN_RE.match(lines[idx + 1]):
                raw_lines.append(line)
                idx += 1
                continue
            break

        if _PY_CHAIN_RE.match(line):
            raw_lines.append(line)
            idx += 1
            # Skip blank lines and next Traceback header
            while idx < n and not lines[idx].strip():
                raw_lines.append(lines[idx])
                idx += 1
            if idx < n and _PY_HEADER_RE.search(lines[idx]):
                raw_lines.append(lines[idx])
                idx += 1
            continue

        # Exception header line terminates the current traceback segment
        raw_lines.append(line)
        exc_type, exc_msg = _split_exception_header(line, "python")
        segments.append((current_frames, exc_type, exc_msg))
        current_frames = []
        idx += 1

        # Check if a chained exception follows after optional blank line
        look = idx
        while look < n and not lines[look].strip():
            look += 1
        if look < n and _PY_CHAIN_RE.match(lines[look]):
            while idx < look:
                raw_lines.append(lines[idx])
                idx += 1
            continue
        break

    if not segments and current_frames:
        segments.append((current_frames, "PythonError", ""))

    if not segments:
        return None, idx

    # Use the final uncaught exception segment; if it has no frames, use previous frames
    final_frames, final_exc, final_msg = segments[-1]
    if not final_frames:
        for seg_frames, _, _ in reversed(segments[:-1]):
            if seg_frames:
                final_frames = seg_frames
                break

    # Reverse Python frames so index 0 is the innermost throwing frame
    innermost_first = tuple(reversed(final_frames))
    if not innermost_first:
        return None, idx

    event = CrashEvent(
        language="python",
        exception_type=final_exc or "Exception",
        message=final_msg,
        normalized_message=normalize_message(final_msg, extra_strip_prefixes=strip_prefixes),
        frames=innermost_first,
        timestamp=meta.get("timestamp"),
        raw_text="\n".join(raw_lines),
        source=source,
        service=meta.get("service"),
        host=meta.get("host"),
        user_id=meta.get("user_id"),
        environment=meta.get("environment"),
    )
    return event, idx


def _parse_java_block(
    lines: list[str],
    start_idx: int,
    source: str,
    base_meta: dict[str, Any],
    strip_prefixes: Sequence[str],
) -> tuple[CrashEvent | None, int]:
    """Consume a Java stack trace block (including Caused by chains) starting at start_idx."""
    n = len(lines)
    meta = dict(base_meta)
    meta.update(_extract_line_metadata(lines[start_idx]))

    raw_lines: list[str] = [lines[start_idx]]
    outer_exc, outer_msg = _split_exception_header(lines[start_idx], "java")
    idx = start_idx + 1

    causes: list[tuple[str, str, list[StackFrame]]] = []
    cur_exc, cur_msg = outer_exc, outer_msg
    cur_frames: list[StackFrame] = []

    while idx < n:
        line = lines[idx]
        frame = _parse_java_frame(line, strip_prefixes)
        if frame is not None:
            cur_frames.append(frame)
            raw_lines.append(line)
            idx += 1
            continue

        if _JAVA_MORE_RE.match(line):
            raw_lines.append(line)
            idx += 1
            continue

        caused_match = _JAVA_CAUSED_BY_RE.match(line)
        if caused_match:
            causes.append((cur_exc, cur_msg, cur_frames))
            cur_exc, cur_msg = _split_exception_header(caused_match.group("rest"), "java")
            cur_frames = []
            raw_lines.append(line)
            idx += 1
            continue

        break

    causes.append((cur_exc, cur_msg, cur_frames))

    # Deepest Caused by segment is the root cause in Java
    root_exc, root_msg, root_frames = causes[-1]
    all_frames = list(root_frames)
    if not all_frames:
        for _, _, prev_frames in reversed(causes[:-1]):
            if prev_frames:
                all_frames.extend(prev_frames)
                break

    if not all_frames:
        return None, idx

    event = CrashEvent(
        language="java",
        exception_type=root_exc or "java.lang.Exception",
        message=root_msg,
        normalized_message=normalize_message(root_msg, extra_strip_prefixes=strip_prefixes),
        frames=tuple(all_frames),
        timestamp=meta.get("timestamp"),
        raw_text="\n".join(raw_lines),
        source=source,
        service=meta.get("service"),
        host=meta.get("host"),
        user_id=meta.get("user_id"),
        environment=meta.get("environment"),
    )
    return event, idx


def _parse_js_block(
    lines: list[str],
    start_idx: int,
    source: str,
    base_meta: dict[str, Any],
    strip_prefixes: Sequence[str],
) -> tuple[CrashEvent | None, int]:
    """Consume a Node.js/JavaScript stack trace block starting at start_idx."""
    n = len(lines)
    meta = dict(base_meta)
    meta.update(_extract_line_metadata(lines[start_idx]))

    raw_lines: list[str] = [lines[start_idx]]
    exc_type, exc_msg = _split_exception_header(lines[start_idx], "javascript")
    idx = start_idx + 1
    frames: list[StackFrame] = []

    while idx < n:
        line = lines[idx]
        frame = _parse_js_frame(line, strip_prefixes)
        if frame is not None:
            frames.append(frame)
            raw_lines.append(line)
            idx += 1
            continue
        break

    if not frames:
        return None, idx

    event = CrashEvent(
        language="javascript",
        exception_type=exc_type or "Error",
        message=exc_msg,
        normalized_message=normalize_message(exc_msg, extra_strip_prefixes=strip_prefixes),
        frames=tuple(frames),
        timestamp=meta.get("timestamp"),
        raw_text="\n".join(raw_lines),
        source=source,
        service=meta.get("service"),
        host=meta.get("host"),
        user_id=meta.get("user_id"),
        environment=meta.get("environment"),
    )
    return event, idx


def parse_raw_text(
    text: str,
    *,
    source: str = "<stdin>",
    base_metadata: dict[str, Any] | None = None,
    strip_prefixes: Sequence[str] = (),
) -> list[CrashEvent]:
    """Extract all Python, JavaScript, and Java crash events from raw log text."""
    lines = text.splitlines()
    events: list[CrashEvent] = []
    base_meta = dict(base_metadata or {})
    # Keep rolling metadata from an immediately preceding log line if applicable
    pending_meta: dict[str, Any] = {}
    idx = 0
    n = len(lines)

    while idx < n:
        line = lines[idx]

        # 1. Python traceback start
        if _PY_HEADER_RE.search(line):
            merged_meta = {**base_meta, **pending_meta}
            event, next_idx = _parse_python_block(lines, idx, source, merged_meta, strip_prefixes)
            if event is not None:
                events.append(event)
            pending_meta = {}
            idx = max(next_idx, idx + 1)
            continue

        # 2. Java or JavaScript stack trace header followed immediately by `at ...` frame
        if idx + 1 < n and line.strip():
            next_line = lines[idx + 1]
            if _looks_like_java_frame(next_line):
                merged_meta = {**base_meta, **pending_meta}
                event, next_idx = _parse_java_block(lines, idx, source, merged_meta, strip_prefixes)
                if event is not None:
                    events.append(event)
                pending_meta = {}
                idx = max(next_idx, idx + 1)
                continue

            if _looks_like_js_frame(next_line):
                merged_meta = {**base_meta, **pending_meta}
                event, next_idx = _parse_js_block(lines, idx, source, merged_meta, strip_prefixes)
                if event is not None:
                    events.append(event)
                pending_meta = {}
                idx = max(next_idx, idx + 1)
                continue

        # Capture metadata from normal log lines in case the next line starts a trace
        if line.strip():
            line_meta = _extract_line_metadata(line)
            if line_meta:
                pending_meta = line_meta
        else:
            pending_meta = {}
        idx += 1

    return events


def _first_present(record: dict[str, Any], keys: Sequence[str]) -> Any:
    """Return the first non-empty value found across top-level or nested dotted keys."""
    for key in keys:
        cur: Any = record
        parts = key.split(".")
        found = True
        for part in parts:
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                found = False
                break
        if found and cur not in (None, ""):
            return cur
    return None


def _coerce_str(val: Any) -> str | None:
    if val is None:
        return None
    text = str(val).strip()
    return text or None


def parse_jsonl(
    text: str,
    *,
    source: str = "<stdin>",
    strip_prefixes: Sequence[str] = (),
) -> list[CrashEvent]:
    """Parse JSON Lines crash dumps into normalized CrashEvent records."""
    events: list[CrashEvent] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue

        meta: dict[str, Any] = {
            "timestamp": parse_timestamp(
                _first_present(
                    record,
                    ("timestamp", "@timestamp", "ts", "time", "datetime", "created_at"),
                )
            ),
            "service": _coerce_str(
                _first_present(
                    record,
                    ("service", "service_name", "app", "application", "component", "logger"),
                )
            ),
            "host": _coerce_str(
                _first_present(record, ("host", "hostname", "pod", "instance", "node"))
            ),
            "user_id": _coerce_str(
                _first_present(record, ("user_id", "user", "uid", "account_id", "tenant_id"))
            ),
            "environment": _coerce_str(_first_present(record, ("env", "environment", "stage"))),
        }

        trace_text = _first_present(
            record,
            (
                "stacktrace",
                "stack_trace",
                "traceback",
                "stack",
                "error.stack",
                "err.stack",
                "exception.stacktrace",
                "exception",
                "message",
                "msg",
            ),
        )

        parsed_from_record: list[CrashEvent] = []
        if isinstance(trace_text, str) and trace_text.strip():
            # If exception_type/message are separate from a frame-only stack field, combine them
            candidate_text = trace_text
            exc_hint = _coerce_str(
                _first_present(record, ("exception_type", "error_type", "error.type", "err.name"))
            )
            msg_hint = _coerce_str(
                _first_present(record, ("error_message", "error.message", "err.message", "message"))
            )
            if (
                exc_hint
                and not _PY_HEADER_RE.search(candidate_text)
                and candidate_text.lstrip().startswith("at ")
            ):
                header = f"{exc_hint}: {msg_hint}" if msg_hint else exc_hint
                candidate_text = f"{header}\n{candidate_text}"

            parsed_from_record = parse_raw_text(
                candidate_text,
                source=source,
                base_metadata={**meta, "line": line_no},
                strip_prefixes=strip_prefixes,
            )

        if parsed_from_record:
            events.extend(parsed_from_record)
            continue

        # Fallback: structured JSON error record without raw traceback string
        exc_type = _coerce_str(
            _first_present(record, ("exception_type", "error_type", "error.type", "err.name"))
        )
        msg = _coerce_str(
            _first_present(
                record,
                ("error_message", "error.message", "err.message", "message", "msg"),
            )
        )
        raw_frames = _first_present(record, ("frames", "stack_frames", "error.frames"))
        if exc_type or isinstance(raw_frames, list):
            lang = (
                _coerce_str(_first_present(record, ("language", "runtime", "lang"))) or "unknown"
            ).lower()
            frames: list[StackFrame] = []
            if isinstance(raw_frames, list):
                for item in raw_frames:
                    if not isinstance(item, dict):
                        continue
                    fp = _coerce_str(item.get("file") or item.get("file_path") or item.get("path"))
                    fn = _coerce_str(item.get("function") or item.get("func") or item.get("method"))
                    ln_val = item.get("line") or item.get("line_number")
                    ln = int(ln_val) if isinstance(ln_val, int) else None
                    norm_fp = normalize_path(fp or "<unknown>", strip_prefixes=strip_prefixes)
                    frames.append(
                        StackFrame(
                            file_path=fp or "<unknown>",
                            normalized_path=norm_fp,
                            function=fn or "<anonymous>",
                            line_number=ln,
                            is_vendor=is_vendor_frame(norm_fp, lang),
                        )
                    )
            events.append(
                CrashEvent(
                    language=lang,
                    exception_type=exc_type or "UnknownError",
                    message=msg or "",
                    normalized_message=normalize_message(
                        msg or "", extra_strip_prefixes=strip_prefixes
                    ),
                    frames=tuple(frames),
                    timestamp=meta.get("timestamp"),
                    raw_text=stripped,
                    source=source,
                    service=meta.get("service"),
                    host=meta.get("host"),
                    user_id=meta.get("user_id"),
                    environment=meta.get("environment"),
                    metadata={"line": line_no},
                )
            )

    return events


def detect_input_format(text: str) -> str:
    """Detect whether input text is JSONL or raw multi-line logs."""
    checked = 0
    json_objects = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        checked += 1
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                json_objects += 1
        if checked >= 5:
            break
    if checked > 0 and json_objects == checked:
        return "jsonl"
    if checked >= 2 and json_objects >= max(2, checked // 2 + 1):
        return "jsonl"
    return "text"


def parse_logs(
    text: str,
    *,
    input_format: str = "auto",
    source: str = "<stdin>",
    strip_prefixes: Sequence[str] = (),
) -> list[CrashEvent]:
    """Parse raw logs or JSONL dumps into CrashEvent objects."""
    fmt = detect_input_format(text) if input_format == "auto" else input_format
    if fmt == "jsonl":
        return parse_jsonl(text, source=source, strip_prefixes=strip_prefixes)
    if fmt == "text":
        return parse_raw_text(text, source=source, strip_prefixes=strip_prefixes)
    raise ValueError(f"Unsupported input format: {input_format!r}")


def parse_file(
    path: str | Path,
    *,
    input_format: str = "auto",
    strip_prefixes: Sequence[str] = (),
) -> list[CrashEvent]:
    """Read and parse crash events from a log or JSONL file."""
    file_path = Path(path)
    fmt = input_format
    if fmt == "auto" and file_path.suffix.lower() in (".jsonl", ".ndjson"):
        fmt = "jsonl"
    content = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_logs(
        content,
        input_format=fmt,
        source=str(file_path),
        strip_prefixes=strip_prefixes,
    )
