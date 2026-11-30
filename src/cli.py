"""Zero-dependency local CLI runner (v0.3 — UTF-8 console safe & file-first write)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .enricher import enrich_batch

DEMO_DOMAINS = [
    "https://allbirds.com",
    "https://gymshark.com",
    "https://apify.com",
]


def configure_utf8_streams() -> None:
    """Prevent Windows cp1252 UnicodeEncodeError on sites containing emojis/symbols (Finding N2)."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def run_cli(argv: list[str] | None = None) -> int:
    configure_utf8_streams()
    parser = argparse.ArgumentParser(
        description="Mycelia Actor #1 Local CLI (v0.3) — B2B Domain & Shopify Store Enricher"
    )
    parser.add_argument("urls", nargs="*", help="Domains or URLs to enrich")
    parser.add_argument("--demo", action="store_true", help="Run against built-in demo domains")
    parser.add_argument("--out", type=str, default="", help="Optional path to save JSON output")
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args(argv)

    targets = list(args.urls) if args.urls else (DEMO_DOMAINS if args.demo else [])
    if not targets:
        parser.print_help()
        return 1

    results = asyncio.run(
        enrich_batch(
            targets,
            max_concurrency=args.concurrency,
            timeout_secs=args.timeout,
        )
    )
    rendered = json.dumps(results, indent=2, ensure_ascii=False)

    # Always persist --out BEFORE stdout print so console encoding can never lose batch output
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")

    try:
        print(rendered)
    except UnicodeEncodeError:
        print(json.dumps(results, indent=2, ensure_ascii=True))

    if args.out:
        print(f"\nSaved {len(results)} enriched records to {args.out}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
