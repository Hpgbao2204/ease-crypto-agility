# CAScan

Crypto-agility scanner for blockchain clients. It builds a crypto inventory from call graphs, classifies every
cryptographic call site on a five-level agility scale, mines past algorithm migrations from repository history, and
estimates the effort and resource cost of a post-quantum migration.

| Path | Content |
|---|---|
| `config/clients.yaml` | 15 subject repositories pinned to release tags |
| `config/catalog.yaml` | crypto API catalogue K, provider rule, role anchors |
| `config/wire.yaml` | algorithm identifiers in the format of each client and role, with sources |
| `config/events.yaml` | specifications and libraries that define migration events |
| `config/dev_sites.csv` | lines inspected during development, excluded from validation |
| `config/pq.yaml` | key and signature sizes (FIPS 204/205, Falcon), chain parameters, public endpoints |
| `frontends/gocg` | precise Go call graph (VTA) |
| `cascan/tscg.py` | tree-sitter call graph for Rust, Java, C#, C++ |
| `cascan/inventory.py`, `agility.py`, `tests_rq.py` | crypto sites, attributes, levels, statistical tests (RQ1, RQ2) |
| `cascan/mining.py`, `pre.py` | migration events and pre-event snapshots (RQ3) |
| `cascan/pq.py`, `blocks.py`, `bench/pqbench` | association, effort model, resource model, benchmark (RQ3, RQ4) |
| `cascan/validate.py` | blinded sheets for two raters, grep baselines, evaluation |
| `tests/` | unit tests: `python -m pytest tests` |
| `scripts/setup_wsl.sh`, `scripts/run_all.sh` | setup and full run |

See `docs/RUN.md` for running, `docs/EXPERIMENT_PLAN.md` for the definitions, and `docs/LABELING.md` for the raters.
Large artefacts go to `data/` and results to `out/`; both are ignored by git.
