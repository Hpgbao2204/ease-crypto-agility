# CAScan

Crypto-agility scanner for blockchain clients. It builds a crypto inventory from call graphs, assigns agility levels to cryptographic call sites, mines past algorithm migrations from repository history, and estimates the cost of a post-quantum migration.

```bash
pip install -e .
python -m cascan fetch            # bare mirrors + worktrees at the pinned tags (config/clients.yaml)
python -m cascan subjects         # out/subjects.csv
```

Large artefacts go to `data/` and results to `out/`; both are ignored by git. See `docs/EXPERIMENT_PLAN.md`.
