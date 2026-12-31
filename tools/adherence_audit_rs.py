#!/usr/bin/env python3
"""Rust-accelerated adherence and coverage audit entrypoint (`adherence-audit/v1`).

Preserves `tools/adherence_audit.py` byte-identical for `docs/shared-code.lock.json`
parity while executing all adherence audit subcommands through the zero-dependency
native Rust engine (with automatic pure-Python fallback if `rustc` is absent).
"""
from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from autoresearcher_rs import run_audit_cli  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    return run_audit_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
