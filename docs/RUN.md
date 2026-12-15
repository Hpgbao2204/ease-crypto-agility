# Running the full experiment (WSL Ubuntu)

Everything lives in `D:\Dev\EASE 2027 Rank A\crypto-agility\Code`, which WSL sees as
`/mnt/d/Dev/EASE 2027 Rank A/crypto-agility/Code`. The 15 repositories are already cloned in `data/`.

## 1. One-time setup (about 10 to 15 minutes, needs the sudo password once)

```bash
cd "/mnt/d/Dev/EASE 2027 Rank A/crypto-agility/Code"
bash scripts/setup_wsl.sh 2>&1 | tee out-setup.log
```

The script installs build tools, GNU time, Go 1.27, Rust, a Python venv with CAScan, the Go front-end, and the
benchmark binary.

## 2. Optional: a GitHub token

The token raises the API limit used for the number of PRs in the subject table. Without it, that column may stay
empty; nothing else depends on it.

Create `Code/.env` with one line, `GITHUB_TOKEN=<token>`. Git ignores the file and `run_all.sh` loads it.
A fine-grained token with "Public repositories (read-only)" access and no extra permissions is sufficient.

## 3. Full run (about 6 to 10 hours; can run overnight)

```bash
cd "/mnt/d/Dev/EASE 2027 Rank A/crypto-agility/Code"
bash scripts/run_all.sh
```

Keep this terminal open: WSL may shut down when its last session closes, which would stop a background run.

Every step is timed and its peak memory recorded. A failed step is logged and the run continues.
To rerun only some stages or clients:

```bash
STAGES="analyze report" CLIENTS="prysm sui" bash scripts/run_all.sh
```

Stages: `fetch subjects analyze mine bench blocks pre pq validate report`.

## 4. What to send back

1. `out/REPORT.md`: the summary per RQ, with stage status, timing, and peak memory.
2. `out/logs/run-<timestamp>.log`: the full log. If it is large, send the last 300 lines and any line containing
   `FAILED` (`grep -n FAILED out/logs/run-*.log`).

## 5. Expected outputs

| Path | Content | RQ |
|---|---|---|
| `out/subjects.csv` | kLoC, files, commits, PRs per client | setup |
| `out/cg/<client>.edges.jsonl`, `.fn.jsonl` | call graph and function table | RQ1 |
| `out/inventory/<client>.csv` | crypto sites: algorithm, role, module, file:line | RQ1 |
| `out/agility/<client>.sites.csv` | five attributes and level of every site | RQ2 |
| `out/agility/<client>.scores.csv`, `.spread.csv` | A(c, r) for five lambda values; H and Lambda | RQ2 |
| `out/mining/<client>.candidates.csv`, `.events.csv` | migration candidates and events with D, Delta, F, P, B_W, R | RQ3 |
| `out/pre_event/features.csv` | inventory features before each event | RQ3, RQ4 |
| `out/bench/results.csv` | sign and verify times | RQ4 |
| `out/pq/blocks.csv`, `resources.csv`, `effort_model.json`, `delta_pq.csv` | resource and effort models | RQ4 |
| `out/validation/sample_sites.csv`, `sample_files.csv`, `baselines.csv` | material for the two raters, baselines | RQ1, RQ2 |
| `out/REPORT.md` | summary | all |

## 6. After the run: manual labelling, then a short rerun

The two raters fill these columns:
- `r1_*` and `r2_*` in `out/validation/sample_sites.csv`;
- `r1_lines` and `r2_lines` in `sample_files.csv`;
- `label` (`yes` or `no`) in `out/mining/*.events.csv`.

Then rerun the stages that use the labels:

```bash
STAGES="pre pq report" bash scripts/run_all.sh
. .venv/bin/activate && python -m cascan evaluate
```
