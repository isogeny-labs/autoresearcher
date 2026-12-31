#!/usr/bin/env python3
"""Fail if any workflow job can reach a GitHub-hosted runner.

Runner policy (owner decision, 2026-12-20): jobs run on the self-hosted
fleets only -- `wrx90` by default, redirectable with the `RUNS_ON` repository
variable, or an EKS/GKE runner scale set.

Three things are errors:

* a bare hosted label, `runs-on: ubuntu-latest`;
* an expression with no self-hosted branch at all, so its only route is
  hosted, e.g. `${{ ... && 'crypto-eks-linux' || 'ubuntu-latest' }}`, which
  sends the job to GitHub whenever the scale-set condition is false;
* with --require-fork-guard, a self-hosted route in a public repository that
  any pull request from a fork can reach.

An expression that keeps a hosted label only as the fallback of a
self-hosted branch is reported, and is an error under --strict.

A path listed in .github/runner-policy-exemptions.txt (one path per line,
`#` comments allowed) is reported but never fails, so a known gap is visible
instead of silently passing.

Delegates automatically to the native zero-dependency Rust engine (`src/lib.rs`,
cached in `.rust_cache/` by source SHA-256) when present and `rustc` is
available, with automatic pure-Python stdlib fallback in sparse checkouts or
pure-Python containers.
"""
from __future__ import annotations

import argparse
import ctypes
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HOSTED = re.compile(
    r"\b(?:ubuntu|macos|windows)-"
    r"(?:latest|\d+(?:\.\d+)?)"
    r"(?:-arm|-arm64|-intel|-large|-xlarge)?\b"
)
RUNS_ON = re.compile(r"^(?P<indent>[ \t]*)runs-on:(?P<rest>.*)$")
SEQ_ITEM = re.compile(r"^(?P<indent>[ \t]*)-[ \t]+(?P<item>.+?)[ \t]*$")
SELF_HOSTED = re.compile(r"vars\.RUNS_ON|wrx90|MACOS_RUNS_ON|self-hosted")
FORK_GUARD = "head.repo.full_name == github.repository"
EXEMPTIONS = ".github/runner-policy-exemptions.txt"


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


class _RustRunnerBridge:
    def __init__(self, lib: ctypes.CDLL) -> None:
        self._lib = lib
        self._lib.ar_free_str.argtypes = [ctypes.c_void_p]
        self._lib.ar_free_str.restype = None

        self._lib.ar_runner_strip_comment.argtypes = [ctypes.c_char_p]
        self._lib.ar_runner_strip_comment.restype = ctypes.c_void_p

        self._lib.ar_runner_classify.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        self._lib.ar_runner_classify.restype = ctypes.c_void_p

        self._lib.ar_runner_triggers_json.argtypes = [ctypes.c_char_p]
        self._lib.ar_runner_triggers_json.restype = ctypes.c_void_p

        self._lib.ar_runner_scan_json.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_int,
        ]
        self._lib.ar_runner_scan_json.restype = ctypes.c_void_p

        self._lib.ar_runner_cli_json.argtypes = [ctypes.c_char_p]
        self._lib.ar_runner_cli_json.restype = ctypes.c_void_p

    def _take_str(self, ptr: int | None) -> str:
        if not ptr:
            raise RuntimeError("null pointer from native Rust engine")
        try:
            return ctypes.string_at(ptr).decode("utf-8")
        finally:
            self._lib.ar_free_str(ptr)

    def strip_comment(self, value: str) -> str:
        ptr = self._lib.ar_runner_strip_comment(value.encode("utf-8"))
        return self._take_str(ptr)

    def classify(
        self,
        value: str,
        public: bool,
        target_trigger: bool,
        job_if: str,
        untrusted: bool,
    ) -> str:
        ptr = self._lib.ar_runner_classify(
            value.encode("utf-8"),
            int(bool(public)),
            int(bool(target_trigger)),
            job_if.encode("utf-8"),
            int(bool(untrusted)),
        )
        return self._take_str(ptr)

    def workflow_triggers(self, text: str) -> set[str]:
        ptr = self._lib.ar_runner_triggers_json(text.encode("utf-8"))
        return set(json.loads(self._take_str(ptr)))

    def scan(self, paths: list[str], root: str, public: bool) -> dict[str, list[str]]:
        ptr = self._lib.ar_runner_scan_json(
            json.dumps(paths).encode("utf-8"),
            root.encode("utf-8"),
            int(bool(public)),
        )
        return json.loads(self._take_str(ptr))


_BRIDGE_CACHE: _RustRunnerBridge | None = None
_BRIDGE_PROBED = False


def _get_rust_bridge() -> _RustRunnerBridge | None:
    global _BRIDGE_CACHE, _BRIDGE_PROBED
    if os.environ.get("AUTORESEARCHER_PURE_PYTHON") == "1":
        return None
    if _BRIDGE_PROBED:
        return _BRIDGE_CACHE
    _BRIDGE_PROBED = True

    repo_root = Path(__file__).resolve().parents[2]
    src_dir = repo_root / "src"
    lib_rs = src_dir / "lib.rs"
    if not lib_rs.is_file():
        return None

    hasher = hashlib.sha256()
    for rs_file in sorted(src_dir.glob("*.rs")):
        hasher.update(rs_file.name.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(rs_file.read_bytes())
        hasher.update(b"\0")
    digest = hasher.hexdigest()[:16]

    cache_dir = repo_root / ".rust_cache"
    lib_path = cache_dir / f"libautoresearcher_{digest}{_shared_lib_suffix()}"
    if not lib_path.is_file():
        rustc = _find_rustc()
        if not rustc:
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
                    str(lib_rs),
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
                return None
            os.replace(tmp_path, lib_path)
        except OSError:
            return None

    try:
        _BRIDGE_CACHE = _RustRunnerBridge(ctypes.CDLL(str(lib_path)))
    except OSError:
        _BRIDGE_CACHE = None
    return _BRIDGE_CACHE


def _py_strip_comment(value: str) -> str:
    """Drop a trailing YAML comment, keeping `#` inside quotes or ${{ }}."""
    out, quote, depth = [], None, 0
    index = 0
    while index < len(value):
        char = value[index]
        if quote:
            if char == quote:
                quote = None
            out.append(char)
        elif char in "'\"":
            quote = char
            out.append(char)
        elif value.startswith("${{", index):
            depth += 1
            out.append(value[index:index + 3])
            index += 3
            continue
        elif value.startswith("}}", index) and depth:
            depth -= 1
            out.append(value[index:index + 2])
            index += 2
            continue
        elif char == "#" and depth == 0 and (not out or out[-1] in " \t"):
            break
        else:
            out.append(char)
        index += 1
    return "".join(out).strip()


def strip_comment(value: str) -> str:
    """Drop a trailing YAML comment, keeping `#` inside quotes or ${{ }}."""
    bridge = _get_rust_bridge()
    if bridge is not None:
        return bridge.strip_comment(value)
    return _py_strip_comment(value)


def unquote(value: str) -> str:
    if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def flow_items(value: str) -> list[str] | None:
    if not (value.startswith("[") and value.endswith("]")):
        return None
    return [unquote(part.strip()) for part in value[1:-1].split(",") if part.strip()]


def _py_classify(value: str, public: bool = False,
                 target_trigger: bool = False, job_if: str = "",
                 untrusted: bool = True) -> str:
    value = _py_strip_comment(value)
    if not value:
        return "ok"

    items = flow_items(value)
    if items is not None:
        if any(HOSTED.fullmatch(i) for i in items):
            return "bare"
        # A self-hosted label list carries no guard of its own, so in a public
        # repository a fork's pull request reaches it.
        if (public and untrusted and not job_if
                and any(SELF_HOSTED.search(i) for i in items)):
            return "unguarded"
        return "ok"

    if "${{" in value:
        if not HOSTED.search(value):
            return ("unguarded" if public and not _guarded(value, target_trigger, job_if, untrusted)
                    else "ok")
        # A hosted label inside an expression with no conditional at all is
        # just a hosted label spelled the long way.
        if not re.search(r"&&|\|\||\?", value):
            return "bare"
        if not SELF_HOSTED.search(value):
            return "hosted-only"
        return ("unguarded" if public and not _guarded(value, target_trigger, job_if, untrusted)
                else "fallback")

    label = unquote(value)
    if HOSTED.fullmatch(label):
        return "bare"
    return ("unguarded" if public and SELF_HOSTED.search(label)
            else "ok")


def classify(value: str, public: bool = False,
             target_trigger: bool = False, job_if: str = "",
             untrusted: bool = True) -> str:
    """Return bare, hosted-only, unguarded, fallback or ok."""
    bridge = _get_rust_bridge()
    if bridge is not None:
        return bridge.classify(value, public, target_trigger, job_if, untrusted)
    return _py_classify(value, public=public, target_trigger=target_trigger,
                        job_if=job_if, untrusted=untrusted)


# `github.event_name != 'pull_request'` is true for pull_request_target, which
# pairs a fork's code with the base repository's secrets, so a guard written
# that way short-circuits straight past the fork check.
BYPASS = re.compile(r"github\.event_name\s*!=\s*'pull_request'")


def _guarded(value: str, target_trigger: bool = False, job_if: str = "",
             untrusted: bool = True) -> bool:
    if not SELF_HOSTED.search(value):
        return True
    # Nothing untrusted can trigger this workflow, so no guard is needed.
    if not untrusted:
        return True
    # The guard may sit in the job's `if:`, which is where skipping a fork's
    # pull request outright puts it.
    if FORK_GUARD in job_if or "author_association" in job_if:
        return True
    if FORK_GUARD not in value or BYPASS.search(value):
        return False
    if target_trigger and "pull_request_target" not in value:
        return False
    return True


def workflow_files(root: str) -> list[str]:
    base = os.path.join(root, ".github", "workflows")
    return sorted(
        glob.glob(os.path.join(base, "*.yml"))
        + glob.glob(os.path.join(base, "*.yaml"))
    )


def read_exemptions(root: str) -> set[str]:
    path = os.path.join(root, EXEMPTIONS)
    if not os.path.exists(path):
        return set()
    out = set()
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.split("#", 1)[0].strip()
            if line:
                out.add(line)
    return out


def _join(lines: list[str], index: int) -> tuple[str, int]:
    """Return a runs-on value with its continuation lines folded in."""
    match = RUNS_ON.match(lines[index])
    value = match.group("rest").strip()
    used = 1
    if value.count("${{") > value.count("}}"):
        for nxt in lines[index + 1:]:
            value += " " + nxt.strip()
            used += 1
            if value.count("${{") <= value.count("}}"):
                break
    return " ".join(value.split()), used


MATRIX_REF = re.compile(r"^\$\{\{\s*matrix\.(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*\}\}$")


def matrix_values(lines: list[str], start: int, end: int, key: str) -> list[str]:
    """The values a job's `strategy.matrix.<key>` can take.

    `runs-on: ${{ matrix.os }}` hides its labels in the matrix, so a job can
    name ubuntu-latest without the string appearing anywhere near runs-on.
    """
    out: list[str] = []
    for i in range(start, end):
        line = lines[i]
        # os: [a, b]  /  os: a
        flow = re.match(r"^\s*%s:\s*(.+?)\s*$" % re.escape(key), line)
        if flow:
            raw = flow.group(1)
            if raw.startswith("["):
                out += [v.strip().strip("'\"") for v in raw[1:-1].split(",")
                        if v.strip()]
            elif raw and not raw.startswith("#"):
                out.append(raw.strip("'\""))
            continue
        # include entries: - { os: ubuntu-latest, cc: gcc }
        for hit in re.finditer(r"[{,]\s*%s:\s*([A-Za-z0-9._-]+)" % re.escape(key),
                               line):
            out.append(hit.group(1))
    return out


def _job_spans(lines: list[str]) -> list[tuple[int, int, int]]:
    """(start, end, body_indent) for each job under `jobs:`."""
    top = next((i for i, l in enumerate(lines)
                if re.match(r"^jobs:\s*$", l)), None)
    if top is None:
        return []
    depth = next((len(l) - len(l.lstrip()) for l in lines[top + 1:]
                  if l.strip() and not l.lstrip().startswith("#")), 2)
    spans, cur = [], None
    for i in range(top + 1, len(lines)):
        line = lines[i]
        if not line.strip():
            continue
        ind = len(line) - len(line.lstrip())
        if ind == depth and re.match(r"^\s*[A-Za-z0-9_.-]+:", line):
            if cur is not None:
                spans.append((cur, i, depth + 2))
            cur = i
        elif ind < depth:
            break
    if cur is not None:
        spans.append((cur, len(lines), depth + 2))
    return spans


def _job_if(lines: list[str], start: int, end: int, body: int) -> str:
    for i in range(start, end):
        line = lines[i]
        if not line.strip():
            continue
        if len(line) - len(line.lstrip()) != body:
            continue
        if not re.match(r"^\s*if:", line):
            continue
        rest = line.split("if:", 1)[1].strip()
        if rest and rest not in ("|", ">", "|-", ">-", "|+", ">+"):
            return rest
        out = []
        for nxt in lines[i + 1:]:
            if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= body:
                break
            out.append(nxt.strip())
        return " ".join(p for p in out if p)
    return ""


UNTRUSTED_EVENTS = {
    "pull_request", "pull_request_target", "issue_comment", "issues",
    "pull_request_review", "pull_request_review_comment", "workflow_run",
    "repository_dispatch", "discussion", "discussion_comment", "watch", "fork",
}


def _py_workflow_triggers(text: str) -> set[str]:
    match = re.search(r"^on:\s*$", text, re.M)
    if not match:
        inline = re.search(r"^on:\s*(.+)$", text, re.M)
        if not inline:
            return set()
        raw = inline.group(1).strip()
        if raw.startswith("["):
            return {t.strip().strip("'\"") for t in raw[1:-1].split(",")}
        return {raw}
    out = set()
    for line in text[match.end():].splitlines():
        if line.strip() and not line.startswith((" ", "\t")):
            break
        key = re.match(r"^  ([a-z_]+):", line)
        if key:
            out.add(key.group(1))
    return out


def workflow_triggers(text: str) -> set[str]:
    """The event names under `on:`, and nothing else in the file.

    Read the whole file and `issues: write` under `permissions:` looks like
    an `issues:` trigger.
    """
    bridge = _get_rust_bridge()
    if bridge is not None:
        return bridge.workflow_triggers(text)
    return _py_workflow_triggers(text)


def _py_scan(paths: list[str], root: str, public: bool) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        lines = text.splitlines()
        triggers = _py_workflow_triggers(text)
        target_trigger = "pull_request_target" in triggers
        untrusted = bool(triggers & UNTRUSTED_EVENTS)
        spans = _job_spans(lines)
        rel = os.path.relpath(path, root).replace(os.sep, "/")

        def record(verdict, number, value):
            found.setdefault(verdict, []).append(
                "%s:%d: %s" % (rel, number, value[:200]))

        i = 0
        while i < len(lines):
            if not RUNS_ON.match(lines[i]):
                i += 1
                continue
            value, used = _join(lines, i)
            number = i + 1
            i += used
            if not value:
                seq = [SEQ_ITEM.match(n).group("item")
                       for n in lines[number:]
                       if SEQ_ITEM.match(n)]
                if not seq:
                    continue
                value = "[%s]" % ",".join(seq)
            # A guard may live in the job's `if:` instead of in runs-on.
            span = next((s for s in spans if s[0] < number <= s[1]), None)
            cond = _job_if(lines, span[0], span[1], span[2]) if span else ""
            verdict = _py_classify(value, public=public,
                                   target_trigger=target_trigger,
                                   job_if=cond, untrusted=untrusted)
            ref = MATRIX_REF.match(value)
            if verdict == "ok" and ref and span:
                vals = matrix_values(lines, span[0], span[1], ref.group("key"))
                if any(HOSTED.fullmatch(v) for v in vals):
                    verdict = "bare"
                    value = "%s -> matrix %s: %s" % (
                        value, ref.group("key"),
                        ", ".join(sorted(set(vals))))
            if verdict != "ok":
                record(verdict, number, value)
    return found


def scan(paths: list[str], root: str, public: bool) -> dict[str, list[str]]:
    bridge = _get_rust_bridge()
    if bridge is not None:
        return bridge.scan(paths, root, public)
    return _py_scan(paths, root, public)


LABELS = {
    "bare": "target a GitHub-hosted runner directly",
    "hosted-only": "have no self-hosted branch at all, so their only route is hosted",
    "unguarded": "expose a self-hosted runner to pull requests from forks",
    "fallback": "keep a hosted label as the fallback of a self-hosted branch",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--strict", action="store_true",
                        help="also fail on hosted fallback branches")
    parser.add_argument("--require-fork-guard", action="store_true",
                        help="for a public repository: every self-hosted route "
                             "must be unreachable from a fork's pull request")
    parser.add_argument("--allow-empty", action="store_true",
                        help="do not fail when no workflow file is found")
    args = parser.parse_args(argv)

    paths = workflow_files(args.root)
    if not paths:
        print("check_runner_labels: no workflow file under "
              "%s/.github/workflows" % args.root)
        if args.allow_empty:
            return 0
        print("ERROR: nothing was scanned. If that is expected, pass "
              "--allow-empty; otherwise the checkout is incomplete.")
        return 1

    exempt = read_exemptions(args.root)
    found = scan(paths, args.root, public=args.require_fork_guard)
    print("check_runner_labels: %d workflow file(s) scanned" % len(paths))

    failing = {"bare", "hosted-only"}
    if args.require_fork_guard:
        failing.add("unguarded")
    if args.strict:
        failing.add("fallback")

    status = 0
    for verdict in ("bare", "hosted-only", "unguarded", "fallback"):
        items = found.get(verdict, [])
        if not items:
            continue
        live = [i for i in items if i.split(":", 1)[0] not in exempt]
        skipped = len(items) - len(live)
        fatal = verdict in failing and live
        head = "ERROR" if fatal else "note"
        print("\n%s: %d job(s) %s." % (head, len(items), LABELS[verdict]))
        if skipped:
            print("       %d exempt via %s." % (skipped, EXEMPTIONS))
        if fatal or verdict in ("bare", "hosted-only"):
            for item in live[:60]:
                print("  " + item)
            if len(live) > 60:
                print("  ... and %d more" % (len(live) - 60))
        if fatal:
            status = 1

    if not found:
        print("check_runner_labels: no GitHub-hosted runner label found.")
    if status:
        print("\nUse ${{ vars.RUNS_ON || 'wrx90' }} (Linux) or the MACOS_RUNS_ON")
        print("expression (macOS). See .github/actionlint.yaml.")
    return status


if __name__ == "__main__":
    sys.exit(main())
