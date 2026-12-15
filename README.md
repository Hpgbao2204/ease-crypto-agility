# CAScan

Crypto-agility scanner for blockchain clients. It builds a crypto inventory from call graphs, classifies every
cryptographic call site on a five-level agility scale, mines past algorithm migrations from repository history, and
estimates the effort and resource cost of a post-quantum migration.

| Path | Content |
|---|---|
| `config/clients.yaml` | 15 subject repositories pinned to release tags |
| `config/catalog.yaml` | crypto API catalog K (Go, Rust, Java, C#, C++), wrapper rule, role anchors |
| `config/pq.yaml` | key and signature sizes (FIPS 204/205, Falcon), chain parameters, public endpoints |
| `frontends/gocg` | precise Go call graph (VTA) |
| `cascan/tscg.py` | tree-sitter call graph for Rust, Java, C#, C++ |
| `cascan/inventory.py`, `agility.py` | Stage 2 and 3 (RQ1, RQ2) |
| `cascan/mining.py`, `pre.py` | Stage 4 and pre-event snapshots (RQ3) |
| `cascan/pq.py`, `blocks.py`, `bench/pqbench` | Stage 5 (RQ4) |
| `cascan/validate.py` | samples for the two raters, grep baselines, evaluation |
| `scripts/setup_wsl.sh`, `scripts/run_all.sh` | setup and full run |

See `docs/RUN.md` for running and `docs/TONG_QUAN_VA_PHUONG_PHAP.md` for the study design.
Large artefacts go to `data/` and results to `out/`; both are ignored by git.
