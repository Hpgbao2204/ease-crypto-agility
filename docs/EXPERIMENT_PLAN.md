# Experiment plan

All stages run on one laptop:
- CPU: AMD Ryzen 7 7840HS, 8 cores / 16 threads.
- Memory and disk: 31 GB RAM, about 340 GB free on D:.
- OS and toolchains: Windows 11 with Go 1.27, Rust 1.97, JDK 21, .NET, and Python 3.12.

No GPU and no cloud machine are needed.

## Stages, tools, and outputs

| Stage | What runs | Tools | Output |
|---|---|---|---|
| 1 Subjects | bare mirrors with full history and a worktree at the pinned tag; kLoC, #commits, #PRs | git, Python, GitHub search API | `out/subjects.csv` (Table 2) |
| 2 Inventory | call graph with dispatch edges, catalog matching (FFI included), anchor reachability, role mapping | **Go:** `golang.org/x/tools/go/callgraph` (CHA and VTA), precise. **Rust, Java, C#, C++:** tree-sitter front-end with import and `use` resolution and class-hierarchy dispatch, approximate. | `out/inventory/<client>.parquet`, graph `G_c` |
| 2b Calibration | precision and recall of the tree-sitter front-end against the precise Go front-end on the 5 Go clients; manual labels by two raters on a stratified sample | Python, Cohen's kappa | agreement table, threat discussion |
| 3 Agility | path attributes τ, δ, γ, ι, ω per site, level ℓ(s), score A(c,r), spread H(c,a), leak count Λ(c,a) | Python, networkx | `out/agility.csv`, Fig. agility/spread |
| 4 Migration mining | catalog diff and spec-keyword candidates over `git log`, PR clustering, effort D/Δ/F/P, SZZ defects within W = 180 days, reverts | git log/blame, GitHub REST (PRs linked to commits) | `out/events.csv`, Table 3 |
| 4b Pre-event snapshots | stages 2 and 3 rerun at the parent of the first commit of each event, to obtain the model features | git worktree | `out/features_pre.csv` |
| 5 PQ cost | effort model (OLS on log churn, bootstrap, leave-one-out); size model with sampled blocks; verification benchmark | statsmodels; Rust criterion with the RustCrypto `ml-dsa`, `slh-dsa`, `fn-dsa`, `k256`, `ed25519-dalek` crates and `blst`; public RPC/REST for blocks | `out/pq_cost.csv`, Fig. migrations (d) |

## Data collected

**Subjects:** kLoC, number of source files, #commits reachable from the tag, #merged PRs, and the tag date.

**Inventory:**
- Crypto sites `S_c`, each with its algorithm, role, module, file, and line.
- Unattributed sites.
- FFI sites.
- Graph size `|V_c|`, `|E_call|`, `|E_disp|`.

**Agility:**
- The five attributes and the level of every site.
- `A(c,r)` for λ = 0.5, with sensitivity analysis for λ ∈ {0, 0.25, 0.75, 1}.
- `H(c,a)` and `Λ(c,a)` per client and algorithm.

**Events:**
- The event tuple `(c, a−, a+, r)` and its commits and PRs.
- Effort: duration D in days, churn Δ in LoC, touched files F, PR count P.
- Aftermath: SZZ defects B_W and reverts R.

**PQ:**
- Key and signature sizes from FIPS 204/205 and the Falcon specification (constants).
- From sampled blocks of Bitcoin, Ethereum, Solana, Cosmos Hub, and Aptos/Sui:
  - mean transaction size s̄;
  - authorizations per transaction k̄;
  - transactions per block n_tx;
  - attesters per slot N on the Ethereum consensus layer.
- Δ_tx, θ(Σ), Δ_cons.
- Verification time t_vrfy: median of at least 10,000 runs on one pinned core.

## Resource estimate (sequential, one client at a time)

| Stage | Wall time | Peak RAM | Disk |
|---|---|---|---|
| 1 clone 15 repos | 1–2 h (network) | < 2 GB | 15–20 GB mirrors and 5–8 GB worktrees |
| 2 Go call graphs (VTA) | 5–20 min per client | 4–10 GB (Prysm, go-ethereum largest) | < 1 GB |
| 2 tree-sitter parse and graph | 2–15 min per client, 12 processes | 3–8 GB (polkadot-sdk, sui, aptos-core: 1–2 MLoC Rust each) | 1–3 GB |
| 3 attributes and levels | < 5 min per client | < 4 GB | small |
| 4 history mining | 1–2 h total | < 2 GB | 1 GB |
| 4 SZZ (blame on fix commits in windows) | 1–3 h total | < 2 GB | small |
| 4b pre-event snapshots (about 25) | 2–4 h | as stage 2 | 10–15 GB |
| 5 benchmarks | 30–60 min | < 1 GB | small |
| 5 block sampling | 1–3 h (rate limits) | < 1 GB | < 2 GB |

The laptop is enough for everything; 31 GB RAM leaves headroom for the largest Rust workspaces. Two limits remain.

**GitHub API.**
- Unauthenticated search allows 10 requests per minute, which is enough for PR counts.
- Linking PRs to commits needs a personal access token in `GITHUB_TOKEN` (5,000 requests per hour), which the owner of the account sets.

**Benchmark protocol on a laptop.** Windows does not allow frequency scaling to be disabled. The protocol therefore:
- runs on AC power with the high-performance plan;
- pins one core;
- discards warm-up runs;
- reports the median and the interquartile range.

The setup paragraph of the paper must state this instead of "frequency scaling disabled".
