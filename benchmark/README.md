# Austin SMB benchmark

A **frozen, reproducible corpus** used to A/B every change to the enrichment engine. It is real
output from real small-business websites, not hand-picked enterprise brands.

## How the corpus was built

| Step | Detail |
|---|---|
| Source | `compass/crawler-google-places` (Apify Store) |
| Search terms | `auto repair shop`, `yoga studio`, `plumber`, `bakery` |
| Location | Austin, Texas, USA |
| Listings scraped | 100 |
| Businesses with a website | 66 → `smb_austin_20261130_input.json` |
| Unique domains enriched | 61 |

## Files

| File | Purpose |
|---|---|
| `smb_austin_20261130_input.json` | The exact Actor input used |
| `smb_austin_20261130_baseline.json` | Frozen baseline results (build `0.8.4`) |
| `austin_smb_20261130_summary.json` | Aggregate stats: fill rate, latency, score, roles, error taxonomy |
| `condense.py` | Slims a raw dataset export to the fields that decide the outcome |
| `compare.py` | A/B gate — exits `1` on regression |

## Headline numbers (baseline)

```
reachable                51 / 61
email fill (reachable)   90.2%   (46 / 51)
valid MX                 88.2%
latency median / p90     844 ms / 3,724 ms
lead_spend_score median  72      (41 of 51 scored >= 60)
unique emails harvested  77
```

## Re-running

```bash
apify actors call WioGhOVHtNaeymApn -f smb_austin_20261130_input.json
# fetch the run dataset to raw.json, then:
python condense.py raw.json slim.json
python compare.py smb_austin_20261130_baseline.json slim.json
```

## What the gate enforces

1. **Email fill must not drop** below baseline.
2. **No domain may lose its email** — a single regression is a failure, not a rounding error.
3. **p90 latency may not grow more than 10%.** Fill-rate gains bought with latency are a trade
   disguised as a win, and that rule caught exactly that during development.

## Known honest findings from this corpus

- `decision_maker` matched **0 of 46** emailed domains: SMB sites publish `info@`, not `ceo@`.
- **16.4% of Google Maps URLs are dead** (404, expired, bot-walled) — real data decay, correctly
  returned as rows with `error` set and never billed.
