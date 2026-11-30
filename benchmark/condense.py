#!/usr/bin/env python3
"""Freeze the 2026-11-30 SMB benchmark so any future change can be A/B'd against it.

Baseline is slimmed to the fields that decide the outcome — full rows would be 3 MB of noise.

Regenerate a fresh run and diff with:
    python benchmarks/compare.py <new_results.json>
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# The exact fields that make or break the product. Anything else is noise for A/B purposes.
KEEP = (
    "domain",
    "reachable",
    "blocked_by_waf",
    "error",
    "primary_email",
    "emails",
    "email_details",
    "has_valid_mx",
    "mx_provider",
    "phones",
    "socials",
    "pixels_and_crm",
    "platform",
    "lead_spend_score",
    "elapsed_ms",
    "pages_scanned",
)


def slim(row: dict) -> dict:
    return {k: row.get(k) for k in KEEP}


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: python benchmarks/condense.py <raw_dataset.json> <out_slim.json>")
        return 1
    raw = json.load(open(sys.argv[1], encoding="utf-8-sig"))
    rows = [x["data"] if isinstance(x, dict) and "data" in x else x for x in raw]
    out = [slim(r) for r in rows]
    Path(sys.argv[2]).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    reach = [r for r in out if r["reachable"]]
    with_email = [r for r in reach if r["primary_email"]]
    print(f"rows={len(out)} reachable={len(reach)} with_email={len(with_email)}")
    if reach:
        print(f"email_fill={len(with_email) / len(reach):.1%} of reachable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
