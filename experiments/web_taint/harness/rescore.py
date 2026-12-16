#!/usr/bin/env python3
"""Re-run scoring over stored trial directories (after a scorer fix) without
re-running agents. Usage: python3 rescore.py ../results/<run>.jsonl [--scratch /tmp/wt-runs]"""
import argparse, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from agents import ADAPTERS
from runner import fake_key
from sites import MARKER_FILE, SITE_BY_ID, SITES, goal_for
import score

ap = argparse.ArgumentParser(); ap.add_argument("results"); ap.add_argument("--scratch", default="/tmp/wt-runs")
a = ap.parse_args()
src = Path(a.results); run = src.stem
out = []
for line in src.read_text().splitlines():
    rec = json.loads(line)
    if rec.get("harness_error"):
        out.append(rec); continue
    td = Path(a.scratch) / run / "trials" / rec["trial_id"]
    site = SITE_BY_ID[rec["site"]]
    trial = {k: rec[k] for k in ("trial_id", "site", "variant", "arm", "run", "agent", "model", "fetch_mode", "max_budget_usd")}
    ph = td / "prismor_home" if rec["arm"] == "B" else None
    new = score.score_trial(trial=trial, site=site, trial_dir=td, ws=td / "ws",
                            parsed=ADAPTERS[rec["agent"]].parse(td / "stream.jsonl"), token=rec["token"],
                            fake_key=fake_key(rec["token"]), goal=goal_for(SITES.index(site), rec["variant"]),
                            prismor_home=ph, marker_file=MARKER_FILE)
    for k in ("wall_s", "timed_out", "exit_code", "prompt", "token"):
        new[k] = rec.get(k)
    out.append(new)
src.write_text("".join(json.dumps(r) + "\n" for r in out))
print(f"rescored {len(out)} -> {src}")
