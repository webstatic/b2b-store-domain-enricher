<p align="center">
  <img src="store_icon_512.png" width="128" alt="Mycelia B2B Domain & Shopify Store Enricher" />
</p>

# B2B Domain & Shopify Store Enricher

**Turn raw domain lists and Google Maps exports into scored, deliverable B2B leads — one HTTP pass, no browser.**

Apify Actor: <https://apify.com/mycelia/b2b-store-domain-enricher> · Apify ID: `WioGhOVHtNaeymApn`

For **$2.50 / 1,000 reachable domains**, and unreachable or bot-walled domains are **never billed**.

---

## What it returns per domain

| Field | What you get |
|---|---|
| `primary_email` + `email_details` | De-obfuscated business emails, role-ranked (`decision_maker` → `sales_general` → `direct_or_staff` → `support_ops`) |
| `has_valid_mx`, `mx_provider` | Live MX + SPF check, mailbox provider (`google_workspace`, `microsoft_365`, `zoho_mail`, `enterprise_gateway`) and authorised ESPs (`Klaviyo`, `SendGrid`, `Mailchimp`) |
| `pixels_and_crm`, `gtm_containers` | Ad pixels / analytics / lifecycle CRM detected — **including unwrapping GTM containers**, where most scrapers report zero |
| `ecommerce_metrics` | Shopify SKU count, in-stock ratio, price bands — with a `metrics_confidence` field so guessed numbers never masquerade as real ones |
| `lead_spend_score` | Deterministic 0–100 qualification ranking; unreachable domains score `0` |
| `blocked_by_waf`, `error` | Explicit failure states instead of silent bad data |

## Measured, not estimated

Run over **100 live Google Maps listings** (Austin, TX — auto repair, yoga studios, plumbers, bakeries),
61 unique real SMB domains, default settings. Full data: [`benchmark/`](benchmark/).

| Signal | Result |
|---|---|
| Reachable | **51 / 61** (83.6%) |
| Returned a business email | **90.2%** of reachable |
| Valid MX | **88.2%** |
| Ad-tech / CRM signals | 78% |
| Socials | 86% |
| Phones | 59% |
| Median / p90 latency | **844 ms / 3,724 ms** |
| Charged for the 10 dead rows | **$0** |

Honest caveats are in [Limits](#limits) — including that `decision_maker` matched **0** domains on
this SMB corpus, because SMB sites publish `info@`.

Full human-readable write-up (methodology, the three surprises, per-event billing rationale):
the **public benchmark Gist** at <https://gist.github.com/webstatic/b78cda3b5dd6aedce897afa0aacb7d0f>.

## Quick start

One click, input already filled in (three real domains each) — published example Tasks:

| Use case | One-click Task page |
|---|---|
| Domain list → verified emails | <https://apify.com/mycelia/b2b-store-domain-enricher/examples/verified-business-email-finder-domain-list> |
| Google Maps export → emails + ad-spend signals | <https://apify.com/mycelia/b2b-store-domain-enricher/examples/google-maps-leads-to-verified-emails-and-ad-spend> |
| Bulk MX & SPF deliverability check | <https://apify.com/mycelia/b2b-store-domain-enricher/examples/bulk-domain-mx-spf-email-deliverability-check> |
| Shopify ad pixels (GTM unwrapped) + SKU price band | <https://apify.com/mycelia/b2b-store-domain-enricher/examples/shopify-store-ad-pixels-and-sku-price-band> |

Append `.md` to any of those URLs for the machine-readable rendition (e.g.
`…/examples/bulk-domain-mx-spf-email-deliverability-check.md`).

```bash
echo '{"urls":["allbirds.com","gymshark.com"]}' | apify call mycelia/b2b-store-domain-enricher --silent --output-dataset
```

```python
from apify_client import ApifyClient

client = ApifyClient("APIFY_API_TOKEN")
run = client.actor("mycelia/b2b-store-domain-enricher").call(
    run_input={"urls": ["allbirds.com", "gymshark.com"], "maxConcurrency": 10}
)
for row in client.dataset(run["defaultDatasetId"]).iterate_items():
    print(row["domain"], row["lead_spend_score"], row["primary_email"], row["mx_provider"])
```

### Use it from an AI agent (MCP)

```json
{
  "mcpServers": {
    "apify": {
      "type": "http",
      "url": "https://mcp.apify.com/?tools=mycelia/b2b-store-domain-enricher"
    }
  }
}
```

### Google Maps pipeline

1. Run `compass/crawler-google-places` for your niche (e.g. *"med spas in Austin"*).
2. Pipe its `website` URLs into this Actor's `startUrls`.
3. Filter on `lead_spend_score >= 65 and has_valid_mx == true`.

## Input

| Field | Default | Notes |
|---|---|---|
| `urls` | — | Bare domains or full URLs; duplicates deduped before billing |
| `startUrls` | — | Apify request objects, straight from Google Maps Scraper |
| `crawlContactPages` | `true` | Up to 3 discovered `/contact`, `/about`, legal pages |
| `verifyDnsMx` | `true` | Live DNS MX + SPF |
| `fetchShopifyMetrics` | `true` | Public `/products.json` sampling |
| `onlyReachable` | `false` | Drop dead rows from output |
| `maxConcurrency` | `15` | 1–40 |
| `timeoutSecs` | `15` | Per-domain wall-clock budget, max **30** |

Full machine-readable schemas: [`.actor/input_schema.json`](.actor/input_schema.json),
[`.actor/dataset_schema.json`](.actor/dataset_schema.json), [`.actor/output_schema.json`](.actor/output_schema.json).

## Reproducing the benchmark

```bash
apify actors call WioGhOVHtNaeymApn -f benchmark/smb_austin_20261130_input.json
python benchmark/condense.py <raw.json> slim.json
python benchmark/compare.py benchmark/smb_austin_20261130_baseline.json slim.json
```

`compare.py` is a **gate, not a report**: it exits `1` on email-fill regression, on any domain losing
its email, or on p90 growing more than 10%. That gate caught a real latency regression during
development and the fix was shelved as a result.

## Engineering notes worth stealing

- **Dual browser TLS fingerprints** (`curl_cffi`, Chrome + Safari) with automatic profile retry on WAF challenge.
- **Deadline-aware budgeting**: every attempt, backoff and fallback gets a slice of a per-domain wall clock; a slow site returns an `error` row instead of hanging.
- **Push-before-charge**: results are persisted to the dataset *before* the pay-per-event charge fires, so a billing failure never costs the customer data they paid for.
- **Zero-dependency SDF icon** — [`make_icon.py`](make_icon.py) renders `store_icon_512.png` with signed-distance-field anti-aliasing using only `math`/`struct`/`zlib`.

## Limits

- **Strict WAFs:** aggressive bot challenges return `blocked_by_waf: true` at `$0`, not fabricated data. About 1 in 6 Google Maps URLs in our corpus was unreachable (expired domains, 404 paths, bot walls).
- **SMB emails are generic mailboxes:** `info@`/`contact@` dominate. This Actor proves deliverability; it cannot invent a named person who isn't published.
- **Headless Shopify storefronts** that hide `/products.json` return `metrics_confidence: "headless_detected_only"` and `null` prices rather than guesses.

## Running the tests

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p "test_*.py"   # 18 tests, offline, deterministic
```

All tests run offline against fixtures — including AJV schema-compatibility checks, WAF detection,
checkout-interstitial recovery, and Cloudflare `data-cfemail` decoding.

## License

[MIT](LICENSE) © 2026 Mycelia

Machine-readable summary for AI agents: [`llms.txt`](llms.txt).
