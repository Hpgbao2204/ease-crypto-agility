# Running the full experiment (WSL Ubuntu)

The folder `D:\Dev\EASE 2027 Rank A\crypto-agility\Code` is `/mnt/d/Dev/EASE 2027 Rank A/crypto-agility/Code` in WSL.
The 15 repositories are already cloned in `data/`; on a new machine the stage `fetch` clones them (15 to 20 GB).

## 1. One-time setup

```bash
cd "/mnt/d/Dev/EASE 2027 Rank A/crypto-agility/Code"
bash scripts/setup_wsl.sh 2>&1 | tee out-setup.log
```

The script asks for the sudo password once. It installs build tools, GNU time, Go, Rust, a Python environment with
CAScan, the Go front-end, and the benchmark. It must end with `setup done`.

## 2. Optional: a GitHub token

Create `Code/.env` with the single line `GITHUB_TOKEN=<token>`. Git ignores the file. Only the PR column of the subject
table uses the token.

## 3. Full run

```bash
rm -rf out
bash scripts/run_all.sh
```

Delete `out/` only before the first real run. Keep the terminal open, because
WSL stops when its last session closes. Every step is timed; a failed step is logged and the run goes on. `pre` skips
snapshots that are already done, so an interrupted run can be resumed with

```bash
STAGES="pre pq tests sensitivity report" bash scripts/run_all.sh
```

Keep other heavy jobs off the machine during `bench`, and connect the laptop to power.

## 4. What to send back

1. `out/REPORT.md`.
2. `out/logs/run-<timestamp>.log`, or at least `grep -n "FAILED\|WARNING" out/logs/run-*.log`.

## 5. Comparison with compilers

The full run does not repeat this step, because it needs the compilers of five languages and up to 10 GB of memory for the
Rust index. Its result is stored in `results/oracle/` and copied into the report. `docs/VALIDATION.md` explains how to
repeat it.

## 6. Outputs

| Path | Content | RQ |
|---|---|---|
| `out/subjects.csv` | kLoC, files, commits, PRs per client | setup |
| `out/cg/` | call graphs and function tables | RQ1 |
| `out/inventory/<client>.csv` | crypto sites: algorithm, operation, role, module, file:line | RQ1 |
| `out/agility/<client>.sites.csv` | five attributes and level of every site | RQ2 |
| `out/agility/<client>.scores.csv`, `.spread.csv` | A(c, r) for five values of lambda; H and Lambda | RQ1, RQ2 |
| `out/tests.json` | Kruskal-Wallis, Dunn-Holm, Cliff's delta, Kendall's W | RQ1, RQ2 |
| `out/mining/<client>.events.csv` | events with D, Delta, F, P, B_W, R | RQ3 |
| `out/pre_event/features.csv` | structure of the client before each event | RQ3 |
| `out/pq/effort_model.json`, `delta_pq.csv` | association, effort model, predicted churn | RQ3, RQ4 |
| `out/pq/blocks.csv`, `attesters.json`, `resources.csv` | block samples and resource model | RQ4 |
| `out/bench/results.csv` | signing and verification times | RQ4 |
| `results/oracle/` | comparison with compilers, stored in the repository | RQ1 |
| `out/breaktest/` | what the Go type checker rejects without an algorithm | RQ2 |
| `out/sensitivity/` | influence of role anchors and wire identifiers | RQ2 |
| `out/mining/<client>.coverage.csv` | mandatory specifications with and without an event | RQ3 |
| `out/oracle/szz.json` | accuracy of the defect tracing | RQ3 |
