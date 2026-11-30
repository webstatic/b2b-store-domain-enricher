#!/usr/bin/env python3
"""A/B a fresh run against the frozen 2026-11-30 SMB baseline.

    python benchmarks/compare.py benchmarks/smb_austin_20261130_baseline.json <new_run.json>

Exit code 1 if email fill regressed or latency p90 grew more than 10% — i.e. it is a gate,
not a report. Latency must not regress for a fill-rate gain, or the improvement is a trade
disguised as a win.
"""

import json
import statistics
import sys
from pathlib import Path


def load(path: str) -> dict[str, dict]:
    raw = json.load(open(path, encoding="utf-8-sig"))
    rows = [x["data"] if isinstance(x, dict) and "data" in x else x for x in raw]
    return {r["domain"]: r for r in rows}


def stats(rows: list[dict]) -> dict:
    reach = [r for r in rows if r.get("reachable")]
    emailed = [r for r in reach if r.get("primary_email")]
    ms = sorted(int(r.get("elapsed_ms") or 0) for r in rows if r.get("elapsed_ms") is not None)
    p90 = ms[int(len(ms) * 0.9)] if ms else 0
    return {
        "reachable": len(reach),
        "emailed": len(emailed),
        "fill": (len(emailed) / len(reach) * 100) if reach else 0.0,
        "median_ms": int(statistics.median(ms)) if ms else 0,
        "p90_ms": p90,
    }


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    base = load(sys.argv[1])
    new = load(sys.argv[2])

    b, n = stats(list(base.values())), stats(list(new.values()))
    print(f"{'':10} {'baseline':>22} {'new':>22}")
    for k in ("reachable", "emailed", "median_ms", "p90_ms"):
        print(f"{k:10} {str(b[k]):>22} {str(n[k]):>22}")
    print(f"{'fill %':10} {b['fill']:>21.1f}% {n['fill']:>21.1f}%")

    lost = sorted(d for d in base if base[d].get("primary_email") and not new.get(d, {}).get("primary_email"))
    gained = sorted(d for d in new if new[d].get("primary_email") and not base.get(d, {}).get("primary_email"))
    print(f"\ngained emails: {len(gained)} {gained[:6]}")
    print(f"lost emails  : {len(lost)} {lost[:6]}")

    ok = True
    if n["fill"] < b["fill"] - 0.01:
        print(f"GATE FAIL: fill regressed {b['fill']:.1f}% -> {n['fill']:.1f}%")
        ok = False
    if lost:
        print(f"GATE FAIL: {len(lost)} domains lost their email")
        ok = False
    if n["p90_ms"] > b["p90_ms"] * 1.10 + 1:
        print(f"GATE FAIL: p90 latency {b['p90_ms']}ms -> {n['p90_ms']}ms (>10% worse)")
        ok = False
    print("\nGATE PASS — improvement is real and free" if ok else "\nGATE FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
