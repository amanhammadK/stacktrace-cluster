"""Canonical call-frame fingerprinting for crash deduplication."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from .models import CrashEvent, Fingerprint, StackFrame


def select_root_frame(frames: Sequence[StackFrame]) -> StackFrame | None:
    """Return the innermost application (non-vendor) frame, or innermost frame overall."""
    if not frames:
        return None
    for frame in frames:
        if not frame.is_vendor:
            return frame
    return frames[0]


def select_fingerprint_frames(
    frames: Sequence[StackFrame],
    *,
    depth: int = 1,
) -> tuple[StackFrame, ...]:
    """Select up to `depth` canonical frames prioritizing application code over vendor code."""
    if depth < 1:
        raise ValueError("depth must be >= 1")
    if not frames:
        return ()

    app_frames = [frame for frame in frames if not frame.is_vendor]
    chosen = app_frames[:depth] if app_frames else list(frames[:depth])
    return tuple(chosen)


def compute_fingerprint(
    event: CrashEvent,
    *,
    depth: int = 1,
    include_lines: bool = False,
    include_message: bool = False,
) -> Fingerprint:
    """Compute a deterministic SHA-256 fingerprint for a CrashEvent.

    By default, groups crashes by language, exception type, and canonical root
    application frame (normalized file path + function name).
    """
    selected = select_fingerprint_frames(event.frames, depth=depth)
    root_frame = selected[0] if selected else select_root_frame(event.frames)

    if selected:
        frame_sig = " <- ".join(
            frame.canonical_label(include_line=include_lines) for frame in selected
        )
    else:
        frame_sig = "<no-frames>"

    parts = [event.language, event.exception_type, frame_sig]
    if include_message and event.normalized_message:
        parts.append(event.normalized_message)

    canonical_key = " | ".join(parts)
    hash_id = hashlib.sha256(canonical_key.encode("utf-8")).hexdigest()[:12]

    return Fingerprint(
        hash_id=hash_id,
        canonical_key=canonical_key,
        language=event.language,
        exception_type=event.exception_type,
        root_frame=root_frame,
        selected_frames=selected,
        normalized_message=event.normalized_message,
    )
