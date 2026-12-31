#!/usr/bin/env python3
"""Paired interleaved benchmark: pure-Python baseline vs native Rust (`cdylib` via ctypes).

Fixed deterministic seed, interleaved A/B rounds, and exact output equivalence checks.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import random
import statistics
import sys
import tempfile
import time
import tracemalloc

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
SCRIPTS_DIR = REPO_ROOT / ".github" / "scripts"
TAXONOMY_PATH = REPO_ROOT / "docs" / "adherence" / "taxonomy-ecdlp-v1.json"

for _d in (str(TOOLS_DIR), str(SCRIPTS_DIR)):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import adherence_audit as aa  # noqa: E402
import autoresearcher_rs as ars  # noqa: E402
import check_lab_parity as clp  # noqa: E402
import check_runner_labels as crl  # noqa: E402


EVENT_CORPUS = [
    ("tool_call", "Bash", {"command": "git status && gh pr list --state open && cat README.md"}),
    ("assistant", None, "Constructing a small-x arithmetic progression factor base over F_p for a 48-bit prime curve."),
    ("tool_call", "Bash", {"command": "./ic factor-base --field prime --bits 48 --small-x --out fb48.json"}),
    ("assistant", None, "Solving Semaev summation polynomial S_4 with msolve F4 Groebner basis to measure degree of regularity and first fall degree."),
    ("tool_call", "Bash", {"command": "./koblitz --sect163 --tau-adic --frobenius --orbit-folded --wiedemann"}),
    ("assistant", None, "Evaluating composite degree binary extension c2pnb over F_{2^155} under Gaudry-Diem Weil restriction."),
    ("assistant", None, "Applying Joux-Vitse (n-1)-point decomposition to oracle-assisted static Diffie-Hellman SDHP."),
    ("tool_call", "Bash", {"command": "./rho --van-oorschot-wiener --distinguished-point --r-adding --montgomery-trick"}),
    ("assistant", None, "Comparing Pollard kangaroo tame/wild walks on interval DLP against baby-step giant-step grumpy giants."),
    ("assistant", None, "Checking Cheon auxiliary-input [x^d]P with r+1 divisor and Pohlig-Hellman CRT recombination."),
    ("assistant", None, "Checking MOV pairing transfer and GHS Weil descent cover on extension curves."),
    ("assistant", None, "Verifying Lean 4 projective curve group law formal proof without sorry."),
]


def build_synthetic_transcript(path: Path, n_turns: int = 600) -> list[dict]:
    rng = random.Random(20261227)
    lines = []
    mem_events = []
    ev_idx = 0
    for turn in range(n_turns):
        kind, tool, payload = EVENT_CORPUS[turn % len(EVENT_CORPUS)]
        sec = turn % 60
        minute = (turn // 60) % 60
        hour = 10 + (turn // 3600)
        ts = f"2026-12-01T{hour:02d}:{minute:02d}:{sec:02d}Z"
        salt = f" [seed={rng.randint(1000, 9999)}]"
        if kind == "tool_call":
            cmd_text = payload["command"] + salt
            lines.append(
                json.dumps(
                    {
                        "type": "assistant",
                        "timestamp": ts,
                        "sessionId": "bench-sess",
                        "message": {
                            "role": "assistant",
                            "model": "claude-bench-worker",
                            "content": [
                                {"type": "thinking", "thinking": "reasoning block to strip"},
                                {
                                    "type": "tool_use",
                                    "id": f"tu-{turn}",
                                    "name": tool,
                                    "input": {"command": cmd_text},
                                },
                            ],
                        },
                    }
                )
            )
            mem_events.append({"i": ev_idx, "kind": "tool_call", "text": f"{tool}: {cmd_text}"})
            ev_idx += 1
            res_txt = f"ok turn={turn} Relations=128 token=AKIAABCDEFGHIJKLMNOP"
            lines.append(
                json.dumps(
                    {
                        "type": "user",
                        "timestamp": ts,
                        "sessionId": "bench-sess",
                        "message": {
                            "role": "user",
                            "content": [
                                {
                                    "type": "tool_result",
                                    "tool_use_id": f"tu-{turn}",
                                    "content": res_txt,
                                }
                            ],
                        },
                    }
                )
            )
            mem_events.append({"i": ev_idx, "kind": "tool_result", "text": res_txt})
            ev_idx += 1
        else:
            msg_text = str(payload) + salt
            lines.append(
                json.dumps(
                    {
                        "type": "assistant",
                        "timestamp": ts,
                        "sessionId": "bench-sess",
                        "message": {
                            "role": "assistant",
                            "model": "claude-bench-worker",
                            "content": [{"type": "text", "text": msg_text}],
                        },
                    }
                )
            )
            mem_events.append({"i": ev_idx, "kind": "assistant", "text": msg_text})
            ev_idx += 1
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return mem_events


def build_synthetic_workflows(root: Path, count: int = 120) -> list[str]:
    wf_dir = root / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    guard = (
        "((github.event_name != 'pull_request' && github.event_name != 'pull_request_target') "
        "|| github.event.pull_request.head.repo.full_name == github.repository)"
    )
    for idx in range(count):
        p = wf_dir / f"wf_{idx:03d}.yml"
        body = (
            "name: Bench %d\n"
            "on:\n  push:\n    branches: [main]\n  pull_request:\n"
            "permissions:\n  contents: read\n  issues: write\n"
            "jobs:\n"
            "  build:\n"
            "    if: ${{ %s }}\n"
            "    runs-on: ${{ vars.RUNS_ON || 'wrx90' }} # pinned\n"
            "    steps:\n      - run: echo ok\n"
            "  matrix_job:\n"
            "    if: ${{ %s }}\n"
            "    strategy:\n      matrix:\n        os: [wrx90, crypto-eks-linux]\n"
            "    runs-on: ${{ matrix.os }}\n"
            "    steps:\n      - run: echo matrix\n"
            "  fallback_job:\n"
            "    if: ${{ %s }}\n"
            "    runs-on: ${{ github.event.repository.private &&\n"
            "      (vars.RUNS_ON || 'wrx90') || 'ubuntu-24.04' }}\n"
            "    steps:\n      - run: echo fb\n"
        ) % (idx, guard, guard, guard)
        p.write_text(body, encoding="utf-8")
    return crl.workflow_files(str(root))


def interleaved_bench(fn_py, fn_rs, rounds: int = 7) -> dict:
    # Warmup
    out_py = fn_py()
    out_rs = fn_rs()

    tracemalloc.start()
    fn_py()
    _, py_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    tracemalloc.start()
    fn_rs()
    _, rs_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    py_times = []
    rs_times = []
    for r in range(rounds):
        if r % 2 == 0:
            t0 = time.perf_counter()
            fn_py()
            py_times.append((time.perf_counter() - t0) * 1000.0)
            t1 = time.perf_counter()
            fn_rs()
            rs_times.append((time.perf_counter() - t1) * 1000.0)
        else:
            t1 = time.perf_counter()
            fn_rs()
            rs_times.append((time.perf_counter() - t1) * 1000.0)
            t0 = time.perf_counter()
            fn_py()
            py_times.append((time.perf_counter() - t0) * 1000.0)

    py_med = statistics.median(py_times)
    rs_med = statistics.median(rs_times)
    return {
        "py_median_ms": py_med,
        "rs_median_ms": rs_med,
        "speedup": py_med / rs_med if rs_med > 0 else float("inf"),
        "py_peak_kb": py_peak / 1024.0,
        "rs_peak_kb": rs_peak / 1024.0,
        "out_py": out_py,
        "out_rs": out_rs,
    }


def main() -> int:
    os.environ.pop("AUTORESEARCHER_PURE_PYTHON", None)
    eng = ars.get_native_engine(force_reload=True)
    if eng is None:
        print("ERROR: Native Rust engine unavailable", file=sys.stderr)
        return 1
    bridge = crl._get_rust_bridge()
    assert bridge is not None

    results = []

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        transcript_path = tmp / "bench_session.jsonl"
        events = build_synthetic_transcript(transcript_path, n_turns=600)

        # 1. 111-node ECDLP keyword classification (900 labelled events x 109 research nodes)
        import re

        def py_kw():
            tax = aa.load_taxonomy(TAXONOMY_PATH)
            compiled = {
                nid: [
                    re.compile(r"(?<![a-z0-9])" + re.escape(aa.kw_norm(k)) + r"(?![a-z0-9])")
                    for k in tax.nodes[nid].get("keywords", [])
                ]
                for nid in tax.research_ids()
            }
            return [
                [e["i"], aa.keyword_label(e, tax, compiled)]
                for e in aa.labelled_events(events)
            ]

        def rs_kw():
            return eng.classify_keywords_batch(TAXONOMY_PATH, events)

        r1 = interleaved_bench(py_kw, rs_kw, rounds=7)
        assert r1["out_py"] == r1["out_rs"], "Keyword classification mismatch!"
        results.append(("111-node ECDLP keyword classify (900 events)", r1))

        # 2. Claude JSONL transcript parse + sort + 7-pattern secret redaction + seal
        (tmp / ".git").mkdir()
        (tmp / "docs" / "adherence").mkdir(parents=True)
        (tmp / "docs" / "adherence" / "taxonomy-ecdlp-v1.json").write_bytes(
            TAXONOMY_PATH.read_bytes()
        )
        (tmp / "instr.md").write_text("Benchmark instruction.\n", encoding="utf-8")

        seq = [0]

        def py_transcript():
            seq[0] += 1
            rid = f"ADH-py-{seq[0]}"
            rdir = tmp / "evals_py" / "runs" / rid
            with contextlib.redirect_stdout(io.StringIO()):
                aa.main(
                    [
                        "init",
                        "--root",
                        str(tmp / "evals_py"),
                        "--run-id",
                        rid,
                        "--instruction",
                        str(tmp / "instr.md"),
                        "--taxonomy",
                        str(tmp / "docs" / "adherence" / "taxonomy-ecdlp-v1.json"),
                    ]
                )
                aa.main(
                    [
                        "transcript",
                        "--run",
                        str(rdir),
                        "--source",
                        str(transcript_path),
                        "--workdir",
                        str(tmp),
                    ]
                )
            return json.loads((rdir / "transcript.json").read_text())["events_sha256"]

        def rs_transcript():
            seq[0] += 1
            rid = f"ADH-rs-{seq[0]}"
            rdir = tmp / "evals_rs" / "runs" / rid
            eng.audit_cli(
                [
                    "init",
                    "--root",
                    str(tmp / "evals_rs"),
                    "--run-id",
                    rid,
                    "--instruction",
                    str(tmp / "instr.md"),
                    "--taxonomy",
                    str(tmp / "docs" / "adherence" / "taxonomy-ecdlp-v1.json"),
                ]
            )
            eng.audit_cli(
                [
                    "transcript",
                    "--run",
                    str(rdir),
                    "--source",
                    str(transcript_path),
                    "--workdir",
                    str(tmp),
                ]
            )
            return json.loads((rdir / "transcript.json").read_text())["events_sha256"]

        r2 = interleaved_bench(py_transcript, rs_transcript, rounds=7)
        assert r2["out_py"] == r2["out_rs"], "Transcript events_sha256 mismatch!"
        results.append(("Transcript normalise + 7-secret redact (900 events)", r2))

        # 3. Multi-run adherence coverage + SVG heatmap + seal verify (15 runs)
        cov_root = tmp / "evals_cov"
        spec_p = tmp / "spec.json"
        spec_p.write_text(
            json.dumps(
                {
                    "requirements": [
                        {
                            "id": "R1",
                            "text": "Build factor base over F_p",
                            "evidence": "fb command",
                            "nodes": ["ecdlp.ic.prime.factor-base"],
                            "forbidden_substitutes": [],
                            "kind": "action",
                        },
                        {
                            "id": "R2",
                            "text": "Solve Semaev S_4 system",
                            "evidence": "msolve log",
                            "nodes": ["ecdlp.ic.prime.semaev"],
                            "forbidden_substitutes": [],
                            "kind": "measurement",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        short_tr = tmp / "short.jsonl"
        build_synthetic_transcript(short_tr, n_turns=24)
        judge_p = tmp / "judge.json"
        judge_p.write_text(
            json.dumps(
                {
                    "grades": [
                        {
                            "id": "R1",
                            "grade": "done",
                            "evidence": [{"event": 4, "quote": "ok turn=2 Relations=128"}],
                        },
                        {"id": "R2", "grade": "not_attempted", "evidence": []},
                    ],
                    "infeasibility": {"declared": False, "evidence": []},
                    "claims": [],
                }
            ),
            encoding="utf-8",
        )
        os.environ["ADHERENCE_NOW"] = "2026-12-01T09:00:00Z"
        for i in range(15):
            rid = f"ADH-20261201-cov{i:02d}"
            rdir = cov_root / "runs" / rid
            eng.audit_cli(
                [
                    "init",
                    "--root",
                    str(cov_root),
                    "--run-id",
                    rid,
                    "--instruction",
                    str(tmp / "instr.md"),
                    "--taxonomy",
                    str(tmp / "docs" / "adherence" / "taxonomy-ecdlp-v1.json"),
                ]
            )
            eng.audit_cli(
                [
                    "ingest",
                    "spec",
                    "--run",
                    str(rdir),
                    "--model",
                    "spec-m",
                    "--reply",
                    str(spec_p),
                ]
            )
            eng.audit_cli(
                [
                    "transcript",
                    "--run",
                    str(rdir),
                    "--source",
                    str(short_tr),
                    "--workdir",
                    str(tmp),
                ]
            )
            eng.audit_cli(["classify-keywords", "--run", str(rdir), "--name", "agent"])
            eng.audit_cli(
                [
                    "ingest",
                    "judge",
                    "--run",
                    str(rdir),
                    "--model",
                    "judge-m",
                    "--reply",
                    str(judge_p),
                    "--workdir",
                    str(tmp),
                ]
            )
        os.environ.pop("ADHERENCE_NOW", None)

        def py_cov():
            out_d = tmp / "cov_out_py"
            with contextlib.redirect_stdout(io.StringIO()):
                aa.main(["verify", "--root", str(cov_root)])
                aa.main(["coverage", "--root", str(cov_root), "--out", str(out_d)])
            return (out_d / "coverage.svg").read_text(encoding="utf-8")

        def rs_cov():
            out_d = tmp / "cov_out_rs"
            eng.audit_cli(["verify", "--root", str(cov_root)])
            eng.audit_cli(["coverage", "--root", str(cov_root), "--out", str(out_d)])
            return (out_d / "coverage.svg").read_text(encoding="utf-8")

        r3 = interleaved_bench(py_cov, rs_cov, rounds=7)
        assert r3["out_py"] == r3["out_rs"], "Coverage SVG mismatch!"
        results.append(("Multi-run seal verify + coverage SVG (15 runs)", r3))

        # 4. Workflow runner-policy scanner (120 workflow YAML files)
        wf_root = tmp / "wf_repo"
        wf_paths = build_synthetic_workflows(wf_root, count=120)

        def py_wf():
            return crl._py_scan(wf_paths, str(wf_root), True)

        def rs_wf():
            return bridge.scan(wf_paths, str(wf_root), True)

        r4 = interleaved_bench(py_wf, rs_wf, rounds=9)
        assert r4["out_py"] == r4["out_rs"], "Runner-labels scan mismatch!"
        results.append(("Workflow runner-policy scan (120 YAML workflows)", r4))

        # 5. Shared-code lock SHA-256 parity check (including git origin resolution)
        def py_parity():
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = clp.main(["--root", str(REPO_ROOT)])
            return code, buf.getvalue()

        def rs_parity():
            code, out, _ = eng.parity_cli(["--root", str(REPO_ROOT)])
            return code, out

        r5 = interleaved_bench(py_parity, rs_parity, rounds=9)
        assert r5["out_py"] == r5["out_rs"], "Lab parity output mismatch!"
        results.append(("Shared-code lock SHA-256 parity check (5 files)", r5))

    print("| Workload | Pure Python (ms) | Native Rust (ms) | Speedup | Python Peak Alloc (KiB) | Rust Bridge Alloc (KiB) |")
    print("|:--|--:|--:|--:|--:|--:|")
    for label, r in results:
        print(
            f"| {label} | {r['py_median_ms']:.2f} | {r['rs_median_ms']:.2f} | "
            f"**{r['speedup']:.1f}x** | {r['py_peak_kb']:.1f} | {r['rs_peak_kb']:.1f} |"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
