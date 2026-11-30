"""Apify Actor entrypoint (Cloud-Ready) — push-before-charge PPE safety & dual URL inputs."""

from __future__ import annotations

import asyncio
from typing import Any

from apify import Actor  # type: ignore

from . import ACTOR_VERSION
from .enricher import HttpTransport, enrich_single_domain, normalize_target_input

PPE_EVENT_NAME = "domain-enriched"


async def main() -> None:
    async with Actor:
        actor_input: dict[str, Any] = await Actor.get_input() or {}
        raw_urls: list[Any] = list(actor_input.get("urls") or []) + list(
            actor_input.get("startUrls") or []
        )
        if not raw_urls:
            Actor.log.warning("No 'urls' or 'startUrls' provided in Actor input. Exiting cleanly.")
            await Actor.set_value("SUMMARY", {"processed": 0, "reachable": 0, "charged_events": 0})
            return

        crawl_contacts = bool(actor_input.get("crawlContactPages", True))
        verify_mx = bool(actor_input.get("verifyDnsMx", True))
        fetch_shopify = bool(actor_input.get("fetchShopifyMetrics", True))
        only_reachable = bool(actor_input.get("onlyReachable", False))
        max_concurrency = int(actor_input.get("maxConcurrency", 15))
        timeout_secs = int(actor_input.get("timeoutSecs", 15))

        targets: list[str | dict[str, Any]] = []
        seen: set[str] = set()
        for item in raw_urls:
            norm = normalize_target_input(item)
            if norm and norm[0] not in seen:
                seen.add(norm[0])
                targets.append(item)

        Actor.log.info(
            f"Starting Mycelia B2B Enricher v{ACTOR_VERSION} across {len(targets)} unique domains "
            f"(concurrency={max_concurrency}, wall_budget={timeout_secs}s)"
        )

        sem = asyncio.Semaphore(max(1, min(max_concurrency, 40)))
        req_timeout = max(3.0, min(float(timeout_secs) * 0.48, 6.0))
        budget_exhausted = False
        stats = {
            "unique_domains_requested": len(targets),
            "processed": 0,
            "reachable": 0,
            "blocked_by_waf": 0,
            "with_email": 0,
            "with_valid_mx": 0,
            "with_pixels": 0,
            "shopify_stores": 0,
            "charged_events": 0,
        }

        async with HttpTransport(req_timeout_secs=req_timeout) as transport:
            async def _process_one(target: str | dict[str, Any]) -> None:
                nonlocal budget_exhausted
                if budget_exhausted:
                    return
                async with sem:
                    if budget_exhausted:
                        return
                    row = await enrich_single_domain(
                        target,
                        transport,
                        crawl_contact_pages=crawl_contacts,
                        verify_dns_mx=verify_mx,
                        fetch_shopify_metrics=fetch_shopify,
                        wall_budget_secs=float(timeout_secs),
                    )
                    if row is None or budget_exhausted:
                        return

                    stats["processed"] += 1
                    if row["reachable"]:
                        stats["reachable"] += 1
                    if row.get("blocked_by_waf"):
                        stats["blocked_by_waf"] += 1
                    if row["primary_email"]:
                        stats["with_email"] += 1
                    if row["has_valid_mx"]:
                        stats["with_valid_mx"] += 1
                    if row["pixels_and_crm"]:
                        stats["with_pixels"] += 1
                    if row["platform"] == "Shopify":
                        stats["shopify_stores"] += 1

                    if only_reachable and not row["reachable"]:
                        return

                    # C2 Fix: Always persist row to dataset BEFORE firing PPE charge
                    await Actor.push_data(row)

                    if row["reachable"]:
                        try:
                            charge_res = await Actor.charge(event_name=PPE_EVENT_NAME, count=1)
                            charged_now = getattr(charge_res, "charged_count", 1)
                            stats["charged_events"] += int(charged_now or 0)
                            if getattr(charge_res, "event_charge_limit_reached", False):
                                Actor.log.info("User max charge limit reached; stopping cleanly.")
                                budget_exhausted = True
                        except Exception as exc:
                            Actor.log.debug(f"PPE charge skipped/local mode: {exc}")

            await asyncio.gather(*(_process_one(t) for t in targets))

        await Actor.set_value("SUMMARY", stats)
        Actor.log.info(f"Completed v{ACTOR_VERSION} enrichment run: {stats}")
