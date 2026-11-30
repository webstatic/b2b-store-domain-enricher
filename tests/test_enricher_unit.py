"""Deterministic offline unit & Apify Cloud schema tests for Mycelia Actor #1 v0.5 (16 tests)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from src import cli
from src.enricher import (
    HttpResp,
    HttpTransport,
    classify_email_role,
    classify_mx_and_spf,
    compute_lead_spend_score,
    decode_cfemail,
    detect_tech_stack,
    discover_contact_urls,
    enrich_single_domain,
    extract_emails_from_html,
    extract_gtm_container_ids,
    extract_phones_from_html,
    extract_socials,
    is_interstitial_checkout_shell,
    is_waf_challenge_response,
    normalize_target_input,
    parse_shopify_products_json,
)

ACTOR_ROOT = Path(__file__).resolve().parents[1]


class EnricherUnitTests(unittest.TestCase):
    def test_decode_cloudflare_email(self) -> None:
        self.assertEqual(decode_cfemail("543d3a323b14312c35392438317a373b39"), "info@example.com")

    def test_extract_emails_filters_junk_decodes_cf_and_unicode_at(self) -> None:
        raw_target = "founder@acmewidgets.io"
        cf_hex = "2a" + "".join(f"{ord(c) ^ 0x2A:02x}" for c in raw_target)
        sample_html = f"""
        <html><body>
          <img src="hero-banner@2x.png" />
          <script>const dsn = '9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c@o123.ingest.sentry.io';</script>
          <script>window.__DATA__ = {{"contactEmail": "press\\u0040acmewidgets.io"}};</script>
          <a class="__cf_email__" data-cfemail="{cf_hex}">[email&#160;protected]</a>
          <a href="mailto:Sales@AcmeWidgets.io?subject=Wholesale">Wholesale</a>
        </body></html>
        """
        emails = extract_emails_from_html(sample_html)
        self.assertEqual(emails, {"founder@acmewidgets.io", "sales@acmewidgets.io", "press@acmewidgets.io"})

    def test_email_role_ranking(self) -> None:
        role_ceo, rank_ceo = classify_email_role("ceo@brand.co", "brand.co")
        role_sup, rank_sup = classify_email_role("support@brand.co", "brand.co")
        role_ext, rank_ext = classify_email_role("ceo@agency.com", "brand.co")
        self.assertEqual(role_ceo, "decision_maker")
        self.assertEqual(role_sup, "support_ops")
        self.assertLess(rank_ceo, rank_sup)
        self.assertLess(rank_ceo, rank_ext)

    def test_normalize_maps_object_and_bare_domain(self) -> None:
        self.assertEqual(
            normalize_target_input({"website": "https://www.GymShark.com/collections/all"}),
            ("gymshark.com", "https://www.GymShark.com/collections/all"),
        )
        self.assertEqual(
            normalize_target_input({"url": "https://allbirds.com"}),
            ("allbirds.com", "https://allbirds.com/"),
        )

    def test_jsonld_phone_array_strips_brackets_finding4(self) -> None:
        html_doc = """
        <script type="application/ld+json">
          {"@type": "Organization", "telephone": ["(818) 347-6500", "+1-800-555-0199"]}
        </script>
        <a href="tel:[(818) 347-6500]">Call</a>
        """
        phones = extract_phones_from_html(html_doc)
        self.assertEqual(phones, ["(818) 347-6500", "+1-800-555-0199"])

    def test_gtm_container_unwrapping_finding6(self) -> None:
        raw_html = '<script src="https://www.googletagmanager.com/gtm.js?id=GTM-AB12CD3"></script>'
        gtm_ids = extract_gtm_container_ids(raw_html)
        self.assertEqual(gtm_ids, ["GTM-AB12CD3"])
        simulated_gtm_js = """
        var a = "https://connect.facebook.net/en_US/fbevents.js";
        var b = "https://static.klaviyo.com/onsite/js/klaviyo.js";
        var c = "https://analytics.tiktok.com/i18n/pixel/events.js";
        """
        _, stack = detect_tech_stack(raw_html, {}, extra_script_bundles=[simulated_gtm_js])
        self.assertIn("Meta Pixel", stack)
        self.assertIn("Klaviyo", stack)
        self.assertIn("TikTok Pixel", stack)

    def test_checkout_interstitial_shell_detection_finding5(self) -> None:
        shell_resp = HttpResp(
            url="https://us.checkout.gymshark.com/",
            status=200,
            body="<html><head><title></title></head><body>Redirecting...</body></html>",
            headers={},
        )
        normal_resp = HttpResp(
            url="https://www.gymshark.com/",
            status=200,
            body="<html><head><title>Gymshark Official Store</title></head><body>Shop</body></html>",
            headers={},
        )
        self.assertTrue(is_interstitial_checkout_shell(shell_resp, "gymshark.com"))
        self.assertFalse(is_interstitial_checkout_shell(normal_resp, "gymshark.com"))

    def test_shopify_policy_fallback_contact_urls_finding3(self) -> None:
        html_doc = '<a href="/collections/mens">Mens</a>'
        urls = discover_contact_urls(
            "https://www.brandstore.com/", "brandstore.com", html_doc, is_shopify=True, max_links=3
        )
        self.assertIn("https://www.brandstore.com/policies/contact-information", urls)
        self.assertIn("https://www.brandstore.com/policies/privacy-policy", urls)

    def test_shopify_products_metrics(self) -> None:
        payload = json.dumps(
            {
                "products": [
                    {
                        "vendor": "Acme",
                        "product_type": "Shoes",
                        "published_at": "2026-10-01T10:00:00Z",
                        "variants": [
                            {"price": "50.00", "available": True},
                            {"price": "70.00", "available": False},
                        ],
                    },
                    {
                        "vendor": "Acme",
                        "product_type": "Socks",
                        "published_at": "2026-11-15T12:00:00Z",
                        "variants": [{"price": "20.00", "available": True}],
                    },
                ]
            }
        )
        metrics = parse_shopify_products_json(payload)
        assert metrics is not None
        self.assertEqual(metrics["product_count_sampled"], 2)
        self.assertEqual(metrics["price_median"], 50.0)
        self.assertAlmostEqual(metrics["in_stock_ratio"], 0.667, places=3)

    def test_mx_and_spf_classification_and_deterministic_score_finding8(self) -> None:
        has_mx, prov, esps = classify_mx_and_spf(
            ["aspmx.l.google.com."],
            ["v=spf1 include:_spf.google.com include:klaviyo.com include:sendgrid.net ~all"],
        )
        self.assertTrue(has_mx)
        self.assertEqual(prov, "google_workspace")
        self.assertEqual(esps, ["Klaviyo", "SendGrid"])
        s1 = compute_lead_spend_score(
            True, ["hi@brand.com"], True, [], {"instagram": "x"}, "Shopify", ["Klaviyo", "Meta Pixel"], None
        )
        s2 = compute_lead_spend_score(
            True, ["hi@brand.com"], True, [], {"instagram": "x"}, "Shopify", ["Klaviyo", "Meta Pixel"], None
        )
        self.assertEqual(s1, s2)

    def test_waf_challenge_detection_and_title_sanitization_new1(self) -> None:
        cf_403 = HttpResp(
            url="https://www.wolfandbadger.com/",
            status=403,
            body="<html><head><title>Just a moment...</title></head><body><script src='/cdn-cgi/challenge-platform/h/b'></script></body></html>",
            headers={"cf-mitigated": "challenge"},
        )
        self.assertTrue(is_waf_challenge_response(cf_403))

        class DummyBlockedTransport(HttpTransport):
            async def fetch(self, url: str, **kwargs: object) -> HttpResp:  # type: ignore[override]
                return cf_403

        with mock.patch("src.enricher.resolve_ipv4_cached", new=mock.AsyncMock(return_value="1.2.3.4")):
            row = asyncio.run(
                enrich_single_domain(
                    "wolfandbadger.com",
                    DummyBlockedTransport(),
                    verify_dns_mx=False,
                    wall_budget_secs=5.0,
                )
            )
        assert row is not None
        self.assertFalse(row["reachable"])
        self.assertTrue(row["blocked_by_waf"])
        self.assertEqual(row["company_title"], "")
        self.assertEqual(row["lead_spend_score"], 0)

    def test_checkout_recovery_probes_www_first_and_blocks_unrecovered_shells_n5_n7(self) -> None:
        called_urls: list[str] = []

        class CanonicalFirstGymsharkTransport(HttpTransport):
            async def fetch(self, url: str, **kwargs: object) -> HttpResp:  # type: ignore[override]
                called_urls.append(url)
                if "www.gymshark.com" in url:
                    return HttpResp(
                        url="https://www.gymshark.com/?no_redirect=true",
                        status=200,
                        body="<html><head><title>Gymshark Official Store</title></head><body><a href='mailto:press@gymshark.com'>Press</a><script>fbq('init','1');</script></body></html>",
                        headers={},
                    )
                return HttpResp(
                    url="https://us.checkout.gymshark.com/",
                    status=200,
                    body="<html><head><title></title></head><body></body></html>",
                    headers={},
                )

        class StuckShellTransport(HttpTransport):
            async def fetch(self, url: str, **kwargs: object) -> HttpResp:  # type: ignore[override]
                return HttpResp(
                    url="https://us.checkout.gymshark.com/",
                    status=200,
                    body="<html><head><title></title></head><body></body></html>",
                    headers={},
                )

        with mock.patch("src.enricher.resolve_ipv4_cached", new=mock.AsyncMock(return_value="1.2.3.4")):
            row = asyncio.run(
                enrich_single_domain(
                    "gymshark.com",
                    CanonicalFirstGymsharkTransport(),
                    crawl_contact_pages=False,
                    verify_dns_mx=False,
                    fetch_shopify_metrics=False,
                    wall_budget_secs=6.0,
                )
            )
            stuck_row = asyncio.run(
                enrich_single_domain(
                    "gymshark.com",
                    StuckShellTransport(),
                    crawl_contact_pages=False,
                    verify_dns_mx=False,
                    fetch_shopify_metrics=False,
                    wall_budget_secs=6.0,
                )
            )
        assert row is not None and stuck_row is not None
        self.assertEqual(row["final_url"], "https://www.gymshark.com/?no_redirect=true")
        self.assertEqual(row["company_title"], "Gymshark Official Store")
        self.assertIn("press@gymshark.com", row["emails"])
        # Verify row.gymshark.com was not even needed when www succeeded
        self.assertFalse(any("row.gymshark.com" in u for u in called_urls))
        # Verify unrecovered checkout shells are marked unreachable ($0 PPE charge)
        self.assertFalse(stuck_row["reachable"])
        self.assertEqual(stuck_row["error"], "unrecovered_checkout_shell")

    def test_transport_respects_expired_deadline_finding1(self) -> None:
        transport = HttpTransport(req_timeout_secs=5.0)
        expired_deadline = time.perf_counter() + 0.05
        resp = asyncio.run(transport.fetch("https://example.com", deadline=expired_deadline))
        self.assertEqual(resp.status, 0)
        self.assertEqual(resp.error, "wall_budget_exceeded")

    def test_cli_utf8_emoji_and_file_first_write_new2(self) -> None:
        fake_rows = [{"domain": "lingscars.com", "company_title": "LINGsCARS \U0001f697\u26a1\u2122", "reachable": True}]
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "unicode_out.json"
            with mock.patch("src.cli.enrich_batch", new=mock.AsyncMock(return_value=fake_rows)):
                rc = cli.run_cli(["lingscars.com", "--out", str(out_file)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.exists())
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertIn("\U0001f697", loaded[0]["company_title"])

    def test_apify_manifests_and_ajv_dataset_schema_null_safety_c1_c3(self) -> None:
        actor_dir = ACTOR_ROOT / ".actor"
        actor_json = json.loads((actor_dir / "actor.json").read_text(encoding="utf-8"))
        self.assertEqual(actor_json["version"], "0.8")
        self.assertLessEqual(len(actor_json["title"]), 63, "Apify CLI rejects Actor titles > 63 chars")
        for rel_key in ("dockerfile", "readme", "input", "output"):
            target_p = (actor_dir / actor_json[rel_key]).resolve()
            self.assertTrue(target_p.exists(), f"Missing manifest path for {rel_key}: {target_p}")

        input_schema = json.loads((actor_dir / "input_schema.json").read_text(encoding="utf-8"))
        self.assertIn("urls", input_schema["properties"])
        self.assertIn("startUrls", input_schema["properties"])

        ds_schema = json.loads((actor_dir / "dataset_schema.json").read_text(encoding="utf-8"))
        prop_specs: dict[str, Any] = ds_schema["fields"]["properties"]

        def _assert_ajv_compatible(row: dict[str, Any]) -> None:
            self.assertEqual(set(row.keys()), set(prop_specs.keys()))
            py_type_map = {
                "string": str,
                "boolean": bool,
                "integer": int,
                "array": list,
                "object": dict,
                "null": type(None),
            }
            for key, val in row.items():
                allowed = prop_specs[key]["type"]
                allowed_list = [allowed] if isinstance(allowed, str) else list(allowed)
                # Note: bool is a subclass of int in Python, guard explicitly
                if isinstance(val, bool):
                    self.assertIn("boolean", allowed_list, f"Field {key} got bool, allowed {allowed_list}")
                else:
                    matched = any(
                        t != "boolean" and isinstance(val, py_type_map[t]) for t in allowed_list
                    )
                    self.assertTrue(matched, f"AJV type mismatch on '{key}': value={val!r} vs schema={allowed_list}")

        class OkNoEmailTransport(HttpTransport):
            async def fetch(self, url: str, **kwargs: object) -> HttpResp:  # type: ignore[override]
                return HttpResp(url="https://acme.org/", status=200, body="<title>Acme</title>", headers={})

        class WafTransport(HttpTransport):
            async def fetch(self, url: str, **kwargs: object) -> HttpResp:  # type: ignore[override]
                return HttpResp(
                    url="https://blocked.org/",
                    status=403,
                    body="<title>Just a moment...</title>",
                    headers={"cf-mitigated": "challenge"},
                )

        with mock.patch("src.enricher.resolve_ipv4_cached", new=mock.AsyncMock(return_value="1.2.3.4")):
            row_no_email = asyncio.run(
                enrich_single_domain("acme.org", OkNoEmailTransport(), verify_dns_mx=False, wall_budget_secs=4.0)
            )
            row_waf = asyncio.run(
                enrich_single_domain("blocked.org", WafTransport(), verify_dns_mx=False, wall_budget_secs=4.0)
            )
        assert row_no_email is not None and row_waf is not None
        _assert_ajv_compatible(row_no_email)
        _assert_ajv_compatible(row_waf)

        row_with_ecom = dict(row_no_email)
        row_with_ecom["primary_email"] = "hello@acme.org"
        row_with_ecom["ecommerce_metrics"] = {"product_count_sampled": 10}
        _assert_ajv_compatible(row_with_ecom)

    def test_push_before_charge_and_synced_version_in_main_c2_s6_3(self) -> None:
        main_src = (ACTOR_ROOT / "src" / "main.py").read_text(encoding="utf-8")
        push_idx = main_src.index("await Actor.push_data(row)")
        charge_idx = main_src.index("await Actor.charge(")
        self.assertLess(push_idx, charge_idx, "Actor.push_data must execute BEFORE Actor.charge")
        self.assertNotIn("v0.5", main_src)
        self.assertNotIn("v0.6", main_src)
        self.assertEqual(main_src.count("{ACTOR_VERSION}"), 2)

    def test_bathfitter_escaped_gt_email_bug_s6_1(self) -> None:
        # Real bathfitter.com escaped HTML pattern where \u003e preceded privacy@bathfitter.com
        bathfitter_html = (
            r'{"content":"Contact us at \u003ca href=\u0022mailto:privacy@bathfitter.com\u0022'
            r'\u003eprivacy@bathfitter.com\u003c/a\u003e or bare u003eprivacy@bathfitter.com"}'
        )
        emails = extract_emails_from_html(bathfitter_html)
        self.assertEqual(emails, {"privacy@bathfitter.com"})
        self.assertNotIn("u003eprivacy@bathfitter.com", emails)

    def test_headless_shopify_confidence_gated_metrics_s6_2_and_s7_1(self) -> None:
        from src.enricher import compute_lead_spend_score, extract_headless_shopify_metrics

        # Case 1 (S7-1): Generic Next.js promo/shipping JSON amounts ($5/$10/$15) MUST NOT leak or inflate score
        gymshark_nextjs_only_html = """
        <a href="/products/gymshark-crest-hoodie-black">Hoodie</a>
        <a href="/products/gymshark-vital-seamless-leggings">Leggings</a>
        <script id="__NEXT_DATA__" type="application/json">
          {"props":{"shippingThresholds":[{"amount":5},{"amount":10},{"amount":15}]}}
        </script>
        """
        ecom_unverified = extract_headless_shopify_metrics(gymshark_nextjs_only_html)
        self.assertFalse(ecom_unverified["is_shopify_catalog_public"])
        self.assertEqual(ecom_unverified["storefront_architecture"], "headless_or_custom")
        self.assertEqual(ecom_unverified["metrics_confidence"], "headless_detected_only")
        self.assertEqual(ecom_unverified["product_count_sampled"], 0)
        self.assertEqual(ecom_unverified["storefront_product_links_seen"], 2)
        self.assertIsNone(ecom_unverified["price_median"])

        base_score = compute_lead_spend_score(
            reachable=True, has_valid_mx=True, emails=["press@gymshark.com"], phones=[],
            socials={"instagram": "x"}, platform="Shopify", pixels_and_crm=["Meta Pixel"], ecom=None,
        )
        headless_score = compute_lead_spend_score(
            reachable=True, has_valid_mx=True, emails=["press@gymshark.com"], phones=[],
            socials={"instagram": "x"}, platform="Shopify", pixels_and_crm=["Meta Pixel"], ecom=ecom_unverified,
        )
        self.assertEqual(base_score, headless_score, "Unverified headless links must not inflate lead_spend_score")

        # Case 2: Authoritative Schema.org Product JSON-LD offers ARE captured cleanly
        headless_with_jsonld = """
        <script type="application/ld+json">
          {"@context":"https://schema.org","@type":"Product","name":"Crest Hoodie",
           "offers":[{"@type":"Offer","price":"38.00"},{"@type":"Offer","price":46.00},{"@type":"Offer","price":54.00}]}
        </script>
        """
        ecom_ld = extract_headless_shopify_metrics(headless_with_jsonld)
        self.assertEqual(ecom_ld["metrics_confidence"], "verified_json_ld")
        self.assertEqual(ecom_ld["product_count_sampled"], 3)
        self.assertEqual(ecom_ld["price_min"], 38.0)
        self.assertEqual(ecom_ld["price_median"], 46.0)
        self.assertEqual(ecom_ld["price_max"], 54.0)


if __name__ == "__main__":
    unittest.main()
