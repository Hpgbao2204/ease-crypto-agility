"""Stage 1: subject table (Table 2 of the paper): kLoC, #commits, #PRs at the pinned release."""
from __future__ import annotations

import pandas as pd

from . import github, loc, repos
from .config import OUT, Config


def table(cfg: Config, with_prs: bool = True) -> pd.DataFrame:
    rows = []
    for c in cfg.clients:
        wt = repos.checkout(c)
        k, nfiles = loc.kloc(wt, c.lang, cfg.exclude_dirs, cfg.test_file_re, c.exclude)
        date = repos.tag_date(c)
        rows.append({
            "client": c.id, "ecosystem": c.ecosystem, "lang": c.lang, "tag": c.tag, "tag_date": date[:10],
            "kloc": round(k, 1), "files": nfiles, "commits": repos.commit_count(c),
            "prs": github.merged_pr_count(c.repo, date) if with_prs else None,
        })
    df = pd.DataFrame(rows)
    OUT.mkdir(parents=True, exist_ok=True)
    df.to_csv(OUT / "subjects.csv", index=False)
    return df
