# Autoresearcher

Isogeny Labs workspace.

[Lead priority and Stage 1/2/3 promotion](docs/lead-stages.md) defines the
intake queue and its evidence handoff to Otto.

[OpenResearch setup and agent integration](docs/openresearch.md).

```sh
bash scripts/openresearch.sh setup
bash scripts/openresearch.sh doctor
bash scripts/openresearch.sh up
```

## Adherence and coverage audit of agent runs

[`docs/adherence-audit.md`](docs/adherence-audit.md): agents that are not the
worker freeze a topic taxonomy (cartographer) and a spec of evidence-bearing
sub-requirements (spec agent), tag every message and tool call with a node
(classifier) and grade each requirement done, partial, not attempted or
substituted with verbatim quotes (judge, on another model, calibrated against
hand labels). `tools/adherence_audit.py` verifies the quotes and computes the
per-run report and the coverage heatmap; records go under `evals/adherence/`.
The tool, its tests, the procedure and the frozen taxonomy are byte-identical
with crypto-autoresearcher, which owns them (`docs/shared-code.lock.json`,
`python3 tools/check_lab_parity.py --repo autoresearcher`). Skill:
`adherence-audit` in the workspace trunk.

## Native Rust engine

A zero-dependency (`std`-only) native Rust crate (`Cargo.toml`, `src/`) accelerates
adherence auditing, transcript normalisation, 111-node ECDLP keyword classification,
shared-code lock SHA-256 parity checks, and workflow runner-policy scanning while
preserving the `docs/shared-code.lock.json` reference files byte-identical:

```sh
cargo test --release
python3 tools/adherence_audit_rs.py taxonomy check docs/adherence/taxonomy-ecdlp-v1.json
python3 tools/check_lab_parity_rs.py --repo autoresearcher
```

Python bridges (`tools/autoresearcher_rs.py`, `.github/scripts/check_runner_labels.py`,
`evals/adherence/audit_rs.py`) auto-compile `libautoresearcher` into gitignored
`.rust_cache/` keyed by source SHA-256 when `rustc` is available and fall back
automatically to pure Python otherwise.
