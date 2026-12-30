#!/usr/bin/env python3
"""Python ctypes bridge to the zero-dependency native Rust `autoresearcher` engine.

Auto-compiles `src/lib.rs` into `<repo>/.rust_cache/` keyed by the SHA-256 of
`src/*.rs` when `rustc` is available, and falls back transparently to the pure
Python implementations (`tools/adherence_audit.py`, `tools/check_lab_parity.py`,
`.github/scripts/check_runner_labels.py`) when `rustc` is absent or
`AUTORESEARCHER_PURE_PYTHON=1` is set.
"""
from __future__ import annotations

import contextlib
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
SCRIPTS_DIR = REPO_ROOT / ".github" / "scripts"


def _find_rustc() -> str | None:
    found = shutil.which("rustc")
    if found:
        return found
    candidate = Path.home() / ".cargo" / "bin" / "rustc"
    return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None


def _shared_lib_suffix() -> str:
    if sys.platform == "darwin":
        return ".dylib"
    if os.name == "nt":
        return ".dll"
    return ".so"


def source_tree_digest(repo_root: Path = REPO_ROOT) -> str | None:
    src_dir = repo_root / "src"
    if not (src_dir / "lib.rs").is_file():
        return None
    hasher = hashlib.sha256()
    for rs_file in sorted(src_dir.glob("*.rs")):
        hasher.update(rs_file.name.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(rs_file.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()


class NativeEngine:
    """Thin, leak-free ctypes wrapper around `libautoresearcher`."""

    def __init__(self, lib: ctypes.CDLL, lib_path: Path) -> None:
        self.lib = lib
        self.lib_path = lib_path

        lib.ar_free_str.argtypes = [ctypes.c_void_p]
        lib.ar_free_str.restype = None

        lib.ar_version.argtypes = []
        lib.ar_version.restype = ctypes.c_void_p

        lib.ar_sha256_bytes.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.ar_sha256_bytes.restype = ctypes.c_void_p

        lib.ar_sha256_file.argtypes = [ctypes.c_char_p]
        lib.ar_sha256_file.restype = ctypes.c_void_p

        lib.ar_redact.argtypes = [ctypes.c_char_p]
        lib.ar_redact.restype = ctypes.c_void_p

        lib.ar_has_secret.argtypes = [ctypes.c_char_p]
        lib.ar_has_secret.restype = ctypes.c_int

        lib.ar_runner_strip_comment.argtypes = [ctypes.c_char_p]
        lib.ar_runner_strip_comment.restype = ctypes.c_void_p

        lib.ar_runner_classify.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        lib.ar_runner_classify.restype = ctypes.c_void_p

        lib.ar_runner_triggers_json.argtypes = [ctypes.c_char_p]
        lib.ar_runner_triggers_json.restype = ctypes.c_void_p

        lib.ar_runner_scan_json.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        lib.ar_runner_scan_json.restype = ctypes.c_void_p

        lib.ar_runner_cli_json.argtypes = [ctypes.c_char_p]
        lib.ar_runner_cli_json.restype = ctypes.c_void_p

        lib.ar_parity_cli_json.argtypes = [ctypes.c_char_p]
        lib.ar_parity_cli_json.restype = ctypes.c_void_p

        lib.ar_audit_cli_json.argtypes = [ctypes.c_char_p]
        lib.ar_audit_cli_json.restype = ctypes.c_void_p

        lib.ar_classify_keywords_batch_json.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        lib.ar_classify_keywords_batch_json.restype = ctypes.c_void_p

    def _take_str(self, ptr: int | None) -> str:
        if not ptr:
            raise RuntimeError("null pointer returned from libautoresearcher")
        try:
            return ctypes.string_at(ptr).decode("utf-8")
        finally:
            self.lib.ar_free_str(ptr)

    def version(self) -> str:
        return self._take_str(self.lib.ar_version())

    def sha256_bytes(self, data: bytes) -> str:
        return self._take_str(self.lib.ar_sha256_bytes(data, len(data)))

    def sha256_file(self, path: Path | str) -> str:
        res = self._take_str(self.lib.ar_sha256_file(str(path).encode("utf-8")))
        if not res:
            raise FileNotFoundError(str(path))
        return res

    def redact(self, text: str) -> str:
        return self._take_str(self.lib.ar_redact(text.encode("utf-8")))

    def has_secret(self, text: str) -> bool:
        return bool(self.lib.ar_has_secret(text.encode("utf-8")) > 0)

    def classify_keywords_batch(
        self, taxonomy_path: Path | str, events: list[dict[str, Any]]
    ) -> list[list[Any]]:
        raw = self._take_str(
            self.lib.ar_classify_keywords_batch_json(
                str(taxonomy_path).encode("utf-8"),
                json.dumps(events, ensure_ascii=False).encode("utf-8"),
            )
        )
        doc = json.loads(raw)
        if not doc.get("ok"):
            raise ValueError(doc.get("error", "classification failed"))
        return doc["labels"]

    def runner_cli(self, argv: list[str]) -> tuple[int, str, str]:
        doc = json.loads(
            self._take_str(
                self.lib.ar_runner_cli_json(json.dumps(argv).encode("utf-8"))
            )
        )
        return int(doc["exit_code"]), doc["stdout"], doc["stderr"]

    def parity_cli(self, argv: list[str]) -> tuple[int, str, str]:
        doc = json.loads(
            self._take_str(
                self.lib.ar_parity_cli_json(json.dumps(argv).encode("utf-8"))
            )
        )
        return int(doc["exit_code"]), doc["stdout"], doc["stderr"]

    def audit_cli(self, argv: list[str]) -> tuple[int, str, str]:
        doc = json.loads(
            self._take_str(
                self.lib.ar_audit_cli_json(json.dumps(argv).encode("utf-8"))
            )
        )
        return int(doc["exit_code"]), doc["stdout"], doc["stderr"]


_ENGINE_CACHE: NativeEngine | None = None
_ENGINE_PROBED = False


def get_native_engine(*, force_reload: bool = False) -> NativeEngine | None:
    """Return the cached native Rust `cdylib` engine, or `None` if unavailable/disabled."""
    global _ENGINE_CACHE, _ENGINE_PROBED
    if os.environ.get("AUTORESEARCHER_PURE_PYTHON") == "1":
        return None
    if _ENGINE_PROBED and not force_reload:
        return _ENGINE_CACHE
    _ENGINE_PROBED = True

    digest = source_tree_digest(REPO_ROOT)
    if not digest:
        _ENGINE_CACHE = None
        return None

    short = digest[:16]
    cache_dir = REPO_ROOT / ".rust_cache"
    lib_path = cache_dir / f"libautoresearcher_{short}{_shared_lib_suffix()}"
    if not lib_path.is_file():
        rustc = _find_rustc()
        if not rustc:
            _ENGINE_CACHE = None
            return None
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
            tmp_path = cache_dir / f".tmp_{os.getpid()}_{lib_path.name}"
            proc = subprocess.run(
                [
                    rustc,
                    "--edition=2021",
                    "--crate-type",
                    "cdylib",
                    "-C",
                    "opt-level=3",
                    "-C",
                    "debuginfo=0",
                    str(REPO_ROOT / "src" / "lib.rs"),
                    "-o",
                    str(tmp_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not tmp_path.is_file():
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                _ENGINE_CACHE = None
                return None
            os.replace(tmp_path, lib_path)
        except OSError:
            _ENGINE_CACHE = None
            return None

    try:
        _ENGINE_CACHE = NativeEngine(ctypes.CDLL(str(lib_path)), lib_path)
    except OSError:
        _ENGINE_CACHE = None
    return _ENGINE_CACHE


def backend_name() -> str:
    return "rust" if get_native_engine() is not None else "python"


# --------------------------------------------------------------------------- #
# High-level dual-backend functions (Rust cdylib with automatic Python fallback)


def _import_adherence_py():
    if str(TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(TOOLS_DIR))
    import adherence_audit as aa  # type: ignore

    return aa


def _import_parity_py():
    if str(TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(TOOLS_DIR))
    import check_lab_parity as clp  # type: ignore

    return clp


def _import_runner_py():
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    import check_runner_labels as crl  # type: ignore

    return crl


def sha256_bytes(data: bytes) -> str:
    eng = get_native_engine()
    if eng is not None:
        return eng.sha256_bytes(data)
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path | str) -> str:
    eng = get_native_engine()
    if eng is not None:
        return eng.sha256_file(path)
    return _import_adherence_py().sha256_file(Path(path))


def redact(text: str) -> str:
    eng = get_native_engine()
    if eng is not None:
        return eng.redact(text)
    return _import_adherence_py().redact(text)


def has_secret(text: str) -> bool:
    eng = get_native_engine()
    if eng is not None:
        return eng.has_secret(text)
    return _import_adherence_py().has_secret(text)


def classify_keywords_batch(
    taxonomy_path: Path | str, events: list[dict[str, Any]]
) -> list[list[Any]]:
    eng = get_native_engine()
    if eng is not None:
        return eng.classify_keywords_batch(taxonomy_path, events)
    aa = _import_adherence_py()
    import re

    tax = aa.load_taxonomy(Path(taxonomy_path))
    compiled = {
        node_id: [
            re.compile(r"(?<![a-z0-9])" + re.escape(aa.kw_norm(k)) + r"(?![a-z0-9])")
            for k in tax.nodes[node_id].get("keywords", [])
        ]
        for node_id in tax.research_ids()
    }
    return [
        [e["i"], aa.keyword_label(e, tax, compiled)]
        for e in aa.labelled_events(events)
    ]


def run_audit_captured(argv: list[str]) -> tuple[int, str, str]:
    eng = get_native_engine()
    if eng is not None:
        return eng.audit_cli(argv)
    aa = _import_adherence_py()
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        try:
            code = int(aa.main(argv))
        except SystemExit as exc:
            code = int(exc.code) if isinstance(exc.code, int) else 1
    return code, out_buf.getvalue(), err_buf.getvalue()


def run_audit_cli(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    code, out, err = run_audit_captured(args)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code


def run_parity_captured(argv: list[str]) -> tuple[int, str, str]:
    eng = get_native_engine()
    if eng is not None:
        return eng.parity_cli(argv)
    clp = _import_parity_py()
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        try:
            code = int(clp.main(argv))
        except SystemExit as exc:
            code = int(exc.code) if isinstance(exc.code, int) else 1
    return code, out_buf.getvalue(), err_buf.getvalue()


def run_parity_cli(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    code, out, err = run_parity_captured(args)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code


def run_runner_labels_captured(argv: list[str]) -> tuple[int, str, str]:
    eng = get_native_engine()
    if eng is not None:
        return eng.runner_cli(argv)
    crl = _import_runner_py()
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        try:
            code = int(crl.main(argv))
        except SystemExit as exc:
            code = int(exc.code) if isinstance(exc.code, int) else 1
    return code, out_buf.getvalue(), err_buf.getvalue()


def run_runner_labels_cli(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    code, out, err = run_runner_labels_captured(args)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code
