#!/usr/bin/env python3
"""Rust-backed adherence evaluation runner for `evals/adherence/`.

Delegates to `tools/autoresearcher_rs.py` (native Rust `cdylib` with automatic
pure-Python fallback when `rustc` is absent).
"""
from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from autoresearcher_rs import run_audit_cli  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    return run_audit_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
