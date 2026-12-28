#!/usr/bin/env python3
"""Monitor a running syz-manager (/directed?format=json) and yield high-value seeds periodically."""

import json
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from config import (
    DEFAULT_SEED_INTERVAL_SEC,
    DEFAULT_VERSION,
    DEFAULT_WARMUP_SEC,
    SKIP_PATH_PREFIXES,
)
from workspace import load_target_metadata

LEVEL_RANK = {
    "target": 4,
    "close": 3,
    "file": 2,
    "subsystem": 1,
    "subsys": 1,
    "other": 0,
    "none": 0,
}


def should_skip_target(target_func: str, version: str = DEFAULT_VERSION) -> Tuple[bool, str]:
    meta = load_target_metadata(target_func, version=version)
    tpath = meta.get("path") or ""
    for pref in SKIP_PATH_PREFIXES:
        if tpath.startswith(pref):
            return True, f"target path '{tpath}' matches skipped prefix '{pref}'"
    return False, ""


def fetch_directed_snapshot(http_base: str, limit: int = 40, timeout: int = 10) -> Optional[dict]:
    url = http_base.rstrip("/") + f"/directed?format=json&limit={limit}"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def pick_valuable_seeds(
    snapshot: dict,
    seen_sigs: Set[str],
    max_pick: int = 3,
    min_level: str = "file",
) -> List[dict]:
    """Select up to `max_pick` unseen seeds ranked by Level -> TargetPCs -> Score -> shorter length."""
    min_rank = LEVEL_RANK.get(min_level.lower(), 2)
    cands = []
    for s in snapshot.get("Seeds") or []:
        sig = s.get("Sig") or ""
        prog = (s.get("Program") or "").strip()
        lvl = (s.get("Level") or "other").lower()
        rank = LEVEL_RANK.get(lvl, 0)
        if not sig or not prog or sig in seen_sigs or rank < min_rank:
            continue
        cands.append((
            -rank,
            -int(s.get("TargetPCs") or 0),
            -float(s.get("Score") or 0.0),
            len(prog),
            sig,
            s,
        ))
    cands.sort()
    picked = []
    for item in cands[:max_pick]:
        seen_sigs.add(item[4])
        picked.append(item[5])
    return picked


class DirectedSeedWatcher:
    """Stateful poller enforcing warmup + periodic seed delivery with stall detection."""

    def __init__(
        self,
        http_base: str,
        warmup_sec: int = DEFAULT_WARMUP_SEC,
        seed_interval_sec: int = DEFAULT_SEED_INTERVAL_SEC,
        min_level: str = "file",
    ):
        self.http_base = http_base
        self.warmup_sec = warmup_sec
        self.seed_interval_sec = seed_interval_sec
        self.min_level = min_level
        self.start_ts = time.time()
        self.last_pull_ts = 0.0
        self.seen_sigs: Set[str] = set()
        self.best_level_rank = -1
        self.best_target_pcs = 0
        self.last_progress_ts = self.start_ts

    def wait_warmup(self):
        remaining = self.warmup_sec - (time.time() - self.start_ts)
        if remaining > 0:
            print(f"[watcher] warming up {remaining:.0f}s before checking stall on {self.http_base}", flush=True)
            time.sleep(remaining)

    def poll_batch(self, max_pick: int = 3) -> Tuple[List[dict], dict]:
        """Fetch snapshot, update stall stats, and return (new_seeds, summary_stats)."""
        now = time.time()
        snap = fetch_directed_snapshot(self.http_base)
        if not snap:
            return [], {"reachable": False}

        seeds = snap.get("Seeds") or []
        cur_rank = max((LEVEL_RANK.get((s.get("Level") or "other").lower(), 0) for s in seeds), default=0)
        cur_tpcs = max((int(s.get("TargetPCs") or 0) for s in seeds), default=0)
        if cur_rank > self.best_level_rank or cur_tpcs > self.best_target_pcs:
            self.best_level_rank = max(self.best_level_rank, cur_rank)
            self.best_target_pcs = max(self.best_target_pcs, cur_tpcs)
            self.last_progress_ts = now

        stalled_sec = now - self.last_progress_ts
        due = (self.last_pull_ts == 0.0) or ((now - self.last_pull_ts) >= self.seed_interval_sec)
        picked = []
        if due:
            picked = pick_valuable_seeds(snap, self.seen_sigs, max_pick=max_pick, min_level=self.min_level)
            if picked:
                self.last_pull_ts = now

        stats = {
            "reachable": True,
            "total_corpus": snap.get("Total", 0),
            "target_size": snap.get("TargetSize", 0),
            "top_size": snap.get("TopSize", 0),
            "best_level_rank": self.best_level_rank,
            "best_target_pcs": self.best_target_pcs,
            "stalled_sec": int(stalled_sec),
            "picked": len(picked),
        }
        return picked, stats
