"""Small GitHub REST client. A token in GITHUB_TOKEN raises the rate limit; without one the search API allows 10 requests/min."""
from __future__ import annotations

import os
import time

import requests

API = "https://api.github.com"


def _headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "cascan-research"}
    tok = os.environ.get("GITHUB_TOKEN")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def get(path: str, **params):
    for attempt in range(6):
        r = requests.get(API + path, headers=_headers(), params=params, timeout=60)
        if r.status_code in (403, 429) and "rate limit" in r.text.lower():
            reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 60))
            time.sleep(max(5, reset - time.time() + 2))
            continue
        r.raise_for_status()
        return r.json()
    raise RuntimeError(f"rate limited: {path}")


def merged_pr_count(repo: str, until_iso: str) -> int:
    """Merged pull requests up to the release date (search API total_count)."""
    q = f"repo:{repo} is:pr is:merged merged:<={until_iso[:10]}"
    return int(get("/search/issues", q=q, per_page=1)["total_count"])
