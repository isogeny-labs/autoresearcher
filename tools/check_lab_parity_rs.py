#!/usr/bin/env python3
"""Rust-accelerated shared-code lock checker (`lab.shared-code-lock/v1`).

Preserves `tools/check_lab_parity.py` byte-identical for `docs/shared-code.lock.json`
parity while executing SHA-256 verification and `.git/config` origin resolution
in native zero-dependency Rust (with automatic pure-Python fallback).
"""
from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from autoresearcher_rs import run_parity_cli  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    return run_parity_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
