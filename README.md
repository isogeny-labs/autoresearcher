# Autoresearcher

Isogeny Labs workspace.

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
