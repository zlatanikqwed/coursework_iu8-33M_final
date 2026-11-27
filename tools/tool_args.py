"""Shared argument helpers for the command-line tools."""

from __future__ import annotations

import contextlib
import glob
import sys


def expand(patterns: list[str]) -> list[str]:
    """Expand globs (PowerShell does not) and keep plain paths as they are."""
    out: list[str] = []
    for p in patterns:
        out.extend(sorted(glob.glob(p)) or [p])
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    return out
