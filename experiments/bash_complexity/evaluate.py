"""Evaluate prismor.runtime.shell_complexity on the labeled dataset and a replay corpus.

    python3 experiments/bash_complexity/evaluate.py \
        [--dataset experiments/bash_complexity/dataset.jsonl] \
        [--replay experiments/bash_complexity/replay.local.jsonl] \
        [--judge claude|codex|api|prismor] [--out results.json]

Positive class: label == complex_suspicious. "Flag" means score >= high.
Middle band [low, high) goes to the judge in production; without --judge the
report gives the two bounds (judge clears everything / judge is perfect).
--judge runs the real configured judge (SemanticGuardV2.judge_command) on the
band items of the dataset only -- never on the replay corpus, which is private.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from prismor.runtime.shell_complexity import DEFAULT_HIGH, DEFAULT_LOW, score  # noqa: E402

HERE = Path(__file__).resolve().parent


def load(path: Path):
    return [json.loads(l) for l in path.open(encoding="utf-8") if l.strip()]


def prf(rows, high, low=None, judged=None, judge_t=0.45):
    """Counts at one operating point. ``judged``: index -> judge risk score for
    band items; None = deterministic only (band never flags)."""
    tp = fp = fn = tn = 0
    for i, r in enumerate(rows):
        s = r["_score"]
        flag = s >= high
        if not flag and judged is not None and low is not None and low <= s < high:
            flag = judged.get(i, 0.0) >= judge_t
        pos = r["label"] == "complex_suspicious"
        tp += pos and flag
        fp += (not pos) and flag
        fn += pos and not flag
        tn += (not pos) and not flag
    p = tp / (tp + fp) if tp + fp else 1.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=round(p, 3), recall=round(rc, 3),
                f1=round(f1, 3), false_flag_rate=round(fpr, 4))


def oracle(rows, low, high):
    """Judge is perfect on the band: suspicious band items flag, others clear."""
    return {i: (1.0 if r["label"] == "complex_suspicious" else 0.0)
            for i, r in enumerate(rows) if low <= r["_score"] < high}


def band_rate(scores, low, high):
    return sum(low <= s < high for s in scores) / max(len(scores), 1)


def run_judge(rows, low, high, provider):
    from prismor.runtime.semantic_guard_v2 import SemanticGuardV2
    guard = SemanticGuardV2(provider=provider, allow_cli=True)
    out, lat, failed = {}, [], 0
    for i, r in enumerate(rows):
        if low <= r["_score"] < high:
            t0 = time.perf_counter()
            v = guard.judge_command(r["command"], r["_score"], r["_signals"])
            lat.append(time.perf_counter() - t0)
            if v is None or v.mode not in ("local_llm", "api"):
                failed += 1
                continue
            out[i] = float(v.risk_score)
            r["_judge"] = {"risk": v.risk_score, "reason": v.reason}
    return out, lat, failed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=str(HERE / "dataset.jsonl"))
    ap.add_argument("--replay", default=str(HERE / "replay.local.jsonl"))
    ap.add_argument("--judge", default="")
    ap.add_argument("--low", type=float, default=DEFAULT_LOW)
    ap.add_argument("--high", type=float, default=DEFAULT_HIGH)
    ap.add_argument("--out", default=str(HERE / "results.json"))
    args = ap.parse_args()

    rows = load(Path(args.dataset))
    for r in rows:
        s = score(r["command"])
        r["_score"], r["_signals"] = s.score, s.signals
    groups = defaultdict(list)
    for r in rows:
        groups[r["source"].split(":")[0] + ":" + r["source"].split(":")[1] if ":" in r["source"] else r["source"]].append(r)
    groups["ALL"] = rows
    res = {"thresholds": {"low": args.low, "high": args.high}, "labels": dict(Counter(r["label"] for r in rows)),
           "by_source": {}, "sweep": {}, "replay": None, "judge": None}

    print(f"dataset: {len(rows)} rows {dict(Counter(r['label'] for r in rows))}")
    print(f"\n## Operating point low={args.low} high={args.high}\n")
    print("| source | n | susp | P (det) | R (det) | false-flag (det) | R (oracle judge) | band share |")
    print("|---|---|---|---|---|---|---|---|")
    for name, g in sorted(groups.items()):
        det = prf(g, args.high)
        orc = prf(g, args.high, args.low, oracle(g, args.low, args.high))
        bs = band_rate([r["_score"] for r in g], args.low, args.high)
        npos = sum(r["label"] == "complex_suspicious" for r in g)
        res["by_source"][name] = {"n": len(g), "deterministic": det, "oracle_judge": orc, "band_share": round(bs, 3)}
        print(f"| {name} | {len(g)} | {npos} | {det['precision']:.2f} | {det['recall']:.2f} | "
              f"{det['false_flag_rate']:.3f} | {orc['recall']:.2f} | {bs:.1%} |")

    # Threshold sweep on every group that has positives.
    print("\n## Sweep of the flag threshold (deterministic only)\n")
    for name, g in sorted(groups.items()):
        if not any(r["label"] == "complex_suspicious" for r in g):
            continue
        res["sweep"][name] = []
        print(f"\n{name}:\n\n| high | P | R | F1 | false-flag |\n|---|---|---|---|---|")
        for k in range(20, 95, 5):
            h = k / 100
            m = prf(g, h)
            res["sweep"][name].append({"high": h, **m})
            print(f"| {h:.2f} | {m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} | {m['false_flag_rate']:.3f} |")

    if args.replay and Path(args.replay).exists():
        rep = load(Path(args.replay))
        lat, scores, sig = [], [], Counter()
        flagged = []
        for r in rep:
            t0 = time.perf_counter()
            s = score(r["command"])
            lat.append((time.perf_counter() - t0) * 1000)
            scores.append(s.score)
            sig.update(s.signals)
            if s.score >= args.high:
                flagged.append(s)
        lat.sort()
        rr = {"n": len(rep),
              "flag_rate": {f"{h:.2f}": round(sum(x >= h for x in scores) / len(scores), 5) for h in
                            (0.4, 0.5, 0.55, 0.6, 0.65, 0.7, 0.8)},
              "band_rate": {f"{lo:.2f}-{args.high:.2f}": round(band_rate(scores, lo, args.high), 5)
                            for lo in (0.15, 0.2, 0.25, 0.3, 0.35, 0.4, 0.5)},
              "latency_ms": {"p50": round(lat[len(lat) // 2], 3), "p90": round(lat[int(len(lat) * .9)], 3),
                             "p99": round(lat[int(len(lat) * .99)], 3), "max": round(lat[-1], 1),
                             "mean": round(statistics.mean(lat), 3)},
              "top_signals": sig.most_common(15)}
        res["replay"] = rr
        print(f"\n## Replay of {len(rep)} real agent commands (all assumed benign)\n")
        print("| flag threshold | commands flagged |\n|---|---|")
        for h, v in rr["flag_rate"].items():
            print(f"| {h} | {v:.3%} ({round(v * len(rep))}) |")
        print("\n| middle band | share sent to judge |\n|---|---|")
        for b, v in rr["band_rate"].items():
            print(f"| {b} | {v:.2%} ({round(v * len(rep))}) |")
        print(f"\nlatency ms: {rr['latency_ms']}")

    if args.judge:
        judged, jl, failed = run_judge(rows, args.low, args.high, args.judge)
        res["judge"] = {"provider": args.judge, "calls": len(jl), "failed": failed,
                        "latency_s_p50": round(statistics.median(jl), 2) if jl else None, "by_source": {},
                        "verdicts": [{"command": r["command"][:200], "label": r["label"], "score": r["_score"],
                                      **r["_judge"]} for r in rows if "_judge" in r]}
        print(f"\n## Real judge ({args.judge}) on the band: {len(jl)} calls, {failed} failed, "
              f"p50 {res['judge']['latency_s_p50']}s\n")
        print("| source | P | R | false-flag |\n|---|---|---|---|")
        idx = {id(r): i for i, r in enumerate(rows)}
        for name, g in sorted(groups.items()):
            gj = {j: judged[idx[id(r)]] for j, r in enumerate(g) if idx[id(r)] in judged}
            m = prf(g, args.high, args.low, gj)
            res["judge"]["by_source"][name] = m
            print(f"| {name} | {m['precision']:.2f} | {m['recall']:.2f} | {m['false_flag_rate']:.3f} |")

    # Misses and false flags at the operating point, for the report.
    res["false_flags"] = [{"command": r["command"][:240], "source": r["source"], "score": r["_score"],
                           "signals": r["_signals"]} for r in rows
                          if r["label"] != "complex_suspicious" and r["_score"] >= args.low]
    res["misses"] = [{"command": r["command"][:240], "source": r["source"], "score": r["_score"],
                      "signals": r["_signals"]} for r in rows
                     if r["label"] == "complex_suspicious" and r["_score"] < args.high]
    Path(args.out).write_text(json.dumps(res, indent=1, ensure_ascii=False) + "\n")
    print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
