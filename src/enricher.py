"""Core 'Annoyance Moat' enrichment engine for Mycelia Actor #1 (v0.3 Release Candidate).

v0.3 Upgrades (Closing OpenCode Session 2 Findings #1, #5, #7, N1, N2):
- Deadline-aware HttpTransport.fetch(..., deadline=...): Carves every attempt, backoff, and
  OS-socket fallback strictly out of the remaining wall_budget_secs; caps initial homepage
  hop at 45% of budget so *.checkout.* shell recovery (#5) always has time to run inside 12s.
- First-class WAF / Cloudflare challenge handling (N1): Detects 'Just a moment...',
  'Attention Required!', cf-mitigated headers, and captcha shells; retries once with an
  alternate Safari TLS fingerprint, and if still blocked sets blocked_by_waf=True,
  reachable=False ($0 PPE charge), and blanks challenge titles so junk never leaks to buyers.
"""

from __future__ import annotations

import asyncio
import html
import json
import random
import re
import socket
import ssl
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

MAX_HTML_BYTES = 1_500_000
MAX_JSON_BYTES = 2_500_000
MAX_GTM_BYTES = 650_000
PUBLIC_DNS_SERVERS = ["1.1.1.1", "8.8.8.8", "1.0.0.1", "8.8.4.4"]

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/128.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

SAFARI_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/17.4 Safari/605.1.15"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

try:
    from curl_cffi.requests import AsyncSession as CurlAsyncSession  # type: ignore

    HAS_CURL_CFFI = True
except ImportError:
    CurlAsyncSession = None
    HAS_CURL_CFFI = False

try:
    from curl_cffi import CurlOpt  # type: ignore
except ImportError:
    CurlOpt = None

try:
    import dns.asyncresolver  # type: ignore

    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


_DNS_A_CACHE: dict[str, str] = {}
_DNS_SEM = asyncio.Semaphore(8)

EMAIL_RE = re.compile(
    r"\b([a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,18})\b"
)
CF_EMAIL_ATTR_RE = re.compile(r'data-cfemail=["\']([0-9a-fA-F]{6,200})["\']')
CF_EMAIL_HREF_RE = re.compile(
    r"/cdn-cgi/l/email-protection#([0-9a-fA-F]{6,200})"
)
UNICODE_AT_RE = re.compile(r"\\u0040|&#64;|&#x40;", re.IGNORECASE)
MAILTO_RE = re.compile(r'href=["\']mailto:([^"\'?#>]+)', re.IGNORECASE)
TEL_RE = re.compile(r'href=["\']tel:([^"\'?#>]+)', re.IGNORECASE)
JSONLD_TEL_ARRAY_RE = re.compile(r'"telephone"\s*:\s*\[([^\]]{4,240})\]', re.IGNORECASE)
JSONLD_TEL_STR_RE = re.compile(r'"telephone"\s*:\s*"([^"\[\]]{6,35})"', re.IGNORECASE)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
META_DESC_RE = re.compile(
    r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
HREF_RE = re.compile(r'href=["\']([^"\'#]+)["\']', re.IGNORECASE)
GTM_ID_RE = re.compile(r"\b(GTM-[A-Z0-9]{5,12})\b")

WAF_CHALLENGE_TITLES = (
    "just a moment",
    "attention required",
    "verify you are human",
    "checking your browser",
    "security check",
    "ddos-guard",
    "pardon our interruption",
    "access denied",
    "bot verification",
    "one more step",
    "are you a human",
)

WAF_CHALLENGE_BODY_MARKERS = (
    "cdn-cgi/challenge-platform",
    "_cf_chl_opt",
    "cf-browser-verification",
    "px-captcha",
    "geo.captcha-delivery.com",
)

JUNK_EMAIL_DOMAINS = {
    "sentry.io",
    "sentry-next.wixpress.com",
    "sentry.wixpress.com",
    "wixpress.com",
    "wix.com",
    "example.com",
    "domain.com",
    "email.com",
    "yoursite.com",
    "yourdomain.com",
    "company.com",
    "shopify.com",
    "myshopify.com",
    "godaddy.com",
    "cloudflare.com",
    "wordpress.org",
    "w3.org",
    "schema.org",
    "googletagmanager.com",
    "google.com",
}

JUNK_EMAIL_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".avif",
    ".ico",
    ".css",
    ".js",
    ".map",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".pdf",
)

DECISION_PREFIXES = {
    "founder",
    "cofounder",
    "ceo",
    "owner",
    "president",
    "director",
    "managing",
    "partner",
    "principal",
}
SALES_PREFIXES = {
    "sales",
    "hello",
    "hi",
    "contact",
    "info",
    "inquiries",
    "enquiries",
    "wholesale",
    "b2b",
    "partnerships",
    "marketing",
    "press",
    "media",
    "office",
    "team",
    "concierge",
}
SUPPORT_PREFIXES = {
    "support",
    "help",
    "care",
    "customercare",
    "customerservice",
    "service",
    "orders",
    "billing",
    "accounts",
    "privacy",
    "legal",
    "returns",
    "noreply",
    "no-reply",
}

SOCIAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "linkedin": re.compile(
        r"https?://(?:[a-z]{2,3}\.)?linkedin\.com/(?:company|in)/[a-zA-Z0-9_.\-%]+/?",
        re.IGNORECASE,
    ),
    "instagram": re.compile(
        r"https?://(?:www\.)?instagram\.com/(?!p/|reel/|explore/|stories/)([a-zA-Z0-9_.]{2,40})/?",
        re.IGNORECASE,
    ),
    "facebook": re.compile(
        r"https?://(?:www\.|m\.)?facebook\.com/(?!sharer|share|dialog|tr\?|plugins)([a-zA-Z0-9_.\-]{2,80})/?",
        re.IGNORECASE,
    ),
    "x": re.compile(
        r"https?://(?:www\.)?(?:x\.com|twitter\.com)/(?!intent/|share|home)([a-zA-Z0-9_]{2,30})/?",
        re.IGNORECASE,
    ),
    "tiktok": re.compile(
        r"https?://(?:www\.)?tiktok\.com/@[a-zA-Z0-9_.]{2,40}/?",
        re.IGNORECASE,
    ),
    "youtube": re.compile(
        r"https?://(?:www\.)?youtube\.com/(?:@[a-zA-Z0-9_.\-]+|channel/[a-zA-Z0-9_\-]+|c/[a-zA-Z0-9_\-]+)/?",
        re.IGNORECASE,
    ),
    "line": re.compile(
        r"https?://(?:lin\.ee/[a-zA-Z0-9]+|line\.me/R/ti/p/[^\"'\s<>]+)",
        re.IGNORECASE,
    ),
}

PLATFORM_SIGNATURES: list[tuple[str, tuple[str, ...]]] = [
    (
        "Shopify",
        (
            "cdn.shopify.com",
            "Shopify.theme",
            "myshopify.com",
            "shopify-payment-button",
            "shopify-section",
            "x-shopid:",
        ),
    ),
    ("WooCommerce", ("wp-content/plugins/woocommerce", "woocommerce-params", "wc-cart-fragments")),
    ("Webflow", ("data-wf-site", "website-files.com", "webflow.js")),
    ("Wix", ("static.wixstatic.com", "wix-bolt", "x-wix-")),
    ("Squarespace", ("static1.squarespace.com", "squarespace-cdn.com", "Static.SQUARESPACE_CONTEXT")),
    ("BigCommerce", ("cdn11.bigcommerce.com", "bigcommerce.com/s-")),
    ("Salesforce Commerce Cloud", ("demandware.static", "dwanalytics", "sfcc-")),
    ("Magento", ("mage/cookies", "Magento_Ui", "static/version")),
    ("WordPress", ("wp-content/", "wp-includes/")),
]

TECH_SIGNATURES: list[tuple[str, tuple[str, ...]]] = [
    (
        "Meta Pixel",
        (
            "connect.facebook.net",
            "fbevents.js",
            "fbq(",
            "facebook.com/tr",
            "b.facebook.com",
        ),
    ),
    ("Google Tag Manager", ("googletagmanager.com/gtm.js", "GTM-")),
    ("Google Analytics 4", ("googletagmanager.com/gtag/js", "google-analytics.com/g/collect", "G-")),
    (
        "Google Ads",
        (
            "googleadservices.com/pagead",
            "googleads.g.doubleclick.net",
            "AW-",
        ),
    ),
    ("TikTok Pixel", ("analytics.tiktok.com", "ttq.load", "tiktok-pixel")),
    ("LinkedIn Insight", ("snap.licdn.com", "px.ads.linkedin.com", "_linkedin_partner_id")),
    ("Pinterest Tag", ("s.pinimg.com/ct", "ct.pinterest.com", "pintrk")),
    ("Microsoft Ads (UET)", ("bat.bing.com", "uetq")),
    ("Reddit Pixel", ("alb.reddit.com", "rdt(")),
    ("Snap Pixel", ("sc-static.net/scevent", "snaptr(")),
    ("Criteo Retargeting", ("static.criteo.net", "criteo.com/js", "criteo_q")),
    ("Microsoft Clarity", ("clarity.ms/tag/", "www.clarity.ms")),
    ("Hotjar", ("static.hotjar.com", "hjSiteSettings")),
    ("Klaviyo", ("static.klaviyo.com", "klaviyo.com/onsite", "a.klaviyo.com", "klaviyo.js", "_learnq")),
    ("Omnisend", ("omnisnippet1.com", "omnisend.com")),
    ("Attentive", ("cdn.attn.tv", "attn.tv")),
    ("Mailchimp", ("chimpstatic.com", "list-manage.com")),
    ("HubSpot", ("js.hs-scripts.com", "js.hsforms.net", "hs-analytics", "_hsq")),
    ("Intercom", ("widget.intercom.io", "intercomSettings")),
    ("Gorgias", ("config.gorgias.chat", "gorgias-chat", "gorgias.io")),
    ("Zendesk", ("static.zdassets.com", "zE(")),
    ("Tidio", ("code.tidio.co",)),
    ("Crisp Chat", ("client.crisp.chat",)),
    ("Stripe", ("js.stripe.com",)),
    ("Shop Pay", ("shopify-payment-button", "shop.app/pay")),
    ("Klarna", ("klarnaservices.com", "klarna-placement")),
    ("Afterpay", ("afterpay.com", "squarecdn.com/afterpay")),
    ("Recharge Subscriptions", ("rechargeassets.com", "rechargecdn.com")),
    ("Judge.me Reviews", ("cdn.judge.me", "jdgm-")),
    ("Yotpo Reviews", ("staticw2.yotpo.com", "yotpo-widget", "yotpo.com")),
    ("Loox Reviews", ("loox.io/widget",)),
    ("Impact Affiliate", ("impactcdn.com", "ire.js")),
    ("Calendly", ("assets.calendly.com", "calendly.com/")),
]

CONTACT_PATH_HINTS = (
    "/policies/contact-information",
    "/contact",
    "/contact-us",
    "/contactus",
    "/pages/contact",
    "/pages/contact-us",
    "/pages/customer-service",
    "/customer-service",
    "/help",
    "/support",
    "/about",
    "/about-us",
    "/pages/about",
    "/pages/about-us",
    "/policies/privacy-policy",
    "/privacy-policy",
    "/impressum",
)

SHOPIFY_FALLBACK_CONTACT_PATHS = (
    "/policies/contact-information",
    "/pages/contact",
    "/policies/privacy-policy",
)


@dataclass
class HttpResp:
    url: str
    status: int
    body: str
    headers: dict[str, str]
    error: str | None = None
    via: str = "curl_cffi"


def extract_clean_title(raw_html: str) -> str:
    title_m = TITLE_RE.search(raw_html)
    if not title_m:
        return ""
    return re.sub(r"\s+", " ", html.unescape(title_m.group(1))).strip()[:160]


def is_waf_challenge_response(resp: HttpResp) -> bool:
    """Detect Cloudflare, DataDome, PerimeterX, or Akamai bot-challenge / block shells."""
    if resp.headers.get("cf-mitigated", "").lower() == "challenge":
        return True
    title_lower = extract_clean_title(resp.body).lower()
    if title_lower and any(marker in title_lower for marker in WAF_CHALLENGE_TITLES):
        return True
    if resp.status in (403, 429, 503) or len(resp.body) < 35_000:
        body_sample = resp.body[:25_000].lower()
        if any(bm in body_sample for bm in WAF_CHALLENGE_BODY_MARKERS):
            return True
    return False


def decode_cfemail(hex_str: str) -> str | None:
    """Decode Cloudflare's XOR-obfuscated hex email strings."""
    try:
        clean = hex_str.strip()
        if len(clean) < 6 or len(clean) % 2 != 0:
            return None
        key = int(clean[:2], 16)
        chars = [chr(int(clean[i : i + 2], 16) ^ key) for i in range(2, len(clean), 2)]
        decoded = "".join(chars).strip().lower()
        return decoded if "@" in decoded and "." in decoded.split("@")[-1] else None
    except ValueError:
        return None


def normalize_target_input(raw_item: str | dict[str, Any]) -> tuple[str, str] | None:
    """Normalize bare domains, full URLs, or Google Maps Scraper dicts into (domain, start_url)."""
    raw_str = ""
    if isinstance(raw_item, str):
        raw_str = raw_item.strip()
    elif isinstance(raw_item, dict):
        for k in ("website", "url", "domain", "companyWebsite", "site"):
            val = raw_item.get(k)
            if isinstance(val, str) and val.strip():
                raw_str = val.strip()
                break
    if not raw_str:
        return None

    if not raw_str.startswith(("http://", "https://")):
        raw_str = "https://" + raw_str

    parsed = urllib.parse.urlsplit(raw_str)
    host = (parsed.hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or "." not in host:
        return None

    clean_start = f"{parsed.scheme or 'https'}://{parsed.netloc or host}{parsed.path or '/'}"
    return host, clean_start


def is_interstitial_checkout_shell(resp: HttpResp, target_domain: str) -> bool:
    """Detect empty geo-checkout shells like gymshark.com -> us.checkout.gymshark.com."""
    if resp.status < 200 or resp.status >= 400:
        return False
    final_host = (urllib.parse.urlsplit(resp.url).hostname or "").lower()
    final_path = (urllib.parse.urlsplit(resp.url).path or "").lower()
    if final_host.startswith(("checkout.", "pay.", "cart.")) or ".checkout." in final_host:
        return True
    if "/checkouts/" in final_path:
        return True
    title_txt = extract_clean_title(resp.body)
    if not title_txt and len(resp.body) < 12_000 and final_host != target_domain:
        return True
    return False


HEX_ESCAPE_RE = re.compile(r"\\+(?:u00([0-9a-fA-F]{2})|x([0-9a-fA-F]{2}))")
URL_DELIM_ESCAPE_RE = re.compile(r"%(?:20|22|27|28|29|2c|3a|3b|3c|3e|0a|0d)", re.IGNORECASE)
LEADING_ESCAPE_ARTIFACT_RE = re.compile(r"^(?:u00[0-9a-f]{2}|x[0-9a-f]{2}|%[0-9a-f]{2})+")


def _decode_inline_escapes(text: str) -> str:
    r"""Decode JSON/JS \u00XX, \xXX, \n/\t, and URL %XX delimiter escapes before regex scanning (S6-1)."""
    def _hex_repl(m: re.Match[str]) -> str:
        hx = m.group(1) or m.group(2)
        code = int(hx, 16)
        return chr(code) if (code in (9, 10, 13) or 32 <= code <= 126) else " "

    out = UNICODE_AT_RE.sub("@", html.unescape(text))
    out = HEX_ESCAPE_RE.sub(_hex_repl, out)
    out = out.replace("\\/", "/").replace("\\n", " ").replace("\\r", " ").replace("\\t", " ")
    out = URL_DELIM_ESCAPE_RE.sub(" ", out)
    return out


def sanitize_email_candidate(raw_email: str) -> str:
    """Normalize email and strip residual leading u00XX / %XX escape prefixes (S6-1)."""
    e = raw_email.strip().lower().strip(".,;:()[]<>\"'/\\ ")
    if "@" not in e:
        return ""
    local, _, dom = e.partition("@")
    local = LEADING_ESCAPE_ARTIFACT_RE.sub("", local).strip("._+- ")
    dom = dom.strip(". ")
    return f"{local}@{dom}" if (local and dom) else ""


def is_clean_business_email(email: str) -> bool:
    """Reject image filenames, escape artifacts, bundler hashes, and tracker placeholder emails."""
    e = sanitize_email_candidate(email)
    if not e or "@" not in e or len(e) > 120 or "%" in e or "\\" in e:
        return False
    if e.endswith(JUNK_EMAIL_EXTENSIONS):
        return False
    local, _, dom = e.partition("@")
    if not local or not dom or "." not in dom:
        return False
    if re.match(r"^u00[0-9a-f]{2}", local):
        return False
    if dom in JUNK_EMAIL_DOMAINS or any(dom.endswith("." + jd) for jd in JUNK_EMAIL_DOMAINS):
        return False
    if len(local) >= 28 and re.fullmatch(r"[0-9a-f]+(\.[0-9a-f]+)?", local):
        return False
    if re.fullmatch(r"\d+x", dom.split(".")[0]):
        return False
    return True


def classify_email_role(email: str, target_domain: str) -> tuple[str, int]:
    """Classify email role and return (role, priority_rank_lower_is_better)."""
    local, _, dom = email.lower().partition("@")
    same_domain_bonus = 0 if (dom == target_domain or dom.endswith("." + target_domain)) else 10
    prefix = re.split(r"[._+\-]", local)[0]
    if local in SUPPORT_PREFIXES or prefix in SUPPORT_PREFIXES:
        return "support_ops", 4 + same_domain_bonus
    if local in DECISION_PREFIXES or prefix in DECISION_PREFIXES:
        return "decision_maker", 1 + same_domain_bonus
    if local in SALES_PREFIXES or prefix in SALES_PREFIXES:
        return "sales_general", 2 + same_domain_bonus
    return "direct_or_staff", 3 + same_domain_bonus


def extract_emails_from_html(raw_html: str) -> set[str]:
    """Extract & deduplicate clean emails after full Unicode/JS/URL escape normalization (S6-1)."""
    found: set[str] = set()
    normalized = _decode_inline_escapes(raw_html)

    for hex_code in CF_EMAIL_ATTR_RE.findall(normalized):
        dec = decode_cfemail(hex_code)
        if dec:
            clean_dec = sanitize_email_candidate(dec)
            if is_clean_business_email(clean_dec):
                found.add(clean_dec)

    for hex_code in CF_EMAIL_HREF_RE.findall(normalized):
        dec = decode_cfemail(hex_code)
        if dec:
            clean_dec = sanitize_email_candidate(dec)
            if is_clean_business_email(clean_dec):
                found.add(clean_dec)

    for m_raw in MAILTO_RE.findall(normalized):
        decoded_mailto = _decode_inline_escapes(urllib.parse.unquote(m_raw)).strip().lower()
        for sub in EMAIL_RE.findall(decoded_mailto):
            clean_sub = sanitize_email_candidate(sub)
            if is_clean_business_email(clean_sub):
                found.add(clean_sub)

    for match in EMAIL_RE.findall(normalized):
        clean_cand = sanitize_email_candidate(match)
        if is_clean_business_email(clean_cand):
            found.add(clean_cand)

    return found


def sanitize_phone_string(raw_phone: str) -> str | None:
    """Strip JSON-LD brackets/quotes cleanly while validating 8-15 digits."""
    cleaned = urllib.parse.unquote(raw_phone)
    cleaned = re.sub(r"[\[\]\"'{}<>]", "", cleaned).strip(" ,;:\t\r\n")
    cleaned = re.sub(r"\s+", " ", cleaned)
    digits = re.sub(r"\D", "", cleaned)
    if 8 <= len(digits) <= 15:
        return cleaned
    return None


def extract_phones_from_html(raw_html: str) -> list[str]:
    """Extract clean phone numbers from tel: links and JSON-LD string/array properties."""
    phones: list[str] = []
    seen_digits: set[str] = set()
    unescaped = html.unescape(raw_html)

    raw_candidates: list[str] = list(TEL_RE.findall(unescaped))
    raw_candidates.extend(JSONLD_TEL_STR_RE.findall(unescaped))
    for arr_blob in JSONLD_TEL_ARRAY_RE.findall(unescaped):
        for item in re.findall(r'"([^"]{6,35})"', arr_blob):
            raw_candidates.append(item)

    for raw_p in raw_candidates:
        clean_p = sanitize_phone_string(raw_p)
        if clean_p is None:
            continue
        digits = re.sub(r"\D", "", clean_p)
        if digits not in seen_digits:
            seen_digits.add(digits)
            phones.append(clean_p)
    return phones[:8]


def extract_socials(raw_html: str) -> dict[str, str]:
    socials: dict[str, str] = {}
    for net, pat in SOCIAL_PATTERNS.items():
        m = pat.search(raw_html)
        if m:
            socials[net] = m.group(0).rstrip("/")
    return socials


def extract_gtm_container_ids(raw_html: str, max_containers: int = 2) -> list[str]:
    """Find unique Google Tag Manager container IDs (GTM-XXXX) for deep pixel unwrapping."""
    seen: list[str] = []
    for gid in GTM_ID_RE.findall(raw_html):
        if gid not in seen:
            seen.append(gid)
            if len(seen) >= max_containers:
                break
    return seen


def detect_tech_stack(
    raw_html: str,
    headers: dict[str, str],
    extra_script_bundles: list[str] | None = None,
) -> tuple[str, list[str]]:
    header_blob = " ".join(f"{k.lower()}:{v}" for k, v in headers.items())
    parts = [raw_html, header_blob]
    if extra_script_bundles:
        parts.extend(extra_script_bundles)
    combined = "\n".join(parts)

    platform = "Custom / Other"
    for plat_name, needles in PLATFORM_SIGNATURES:
        if any(n in combined for n in needles):
            platform = plat_name
            break

    detected_tools: set[str] = set()
    for tool_name, needles in TECH_SIGNATURES:
        if any(n in combined for n in needles):
            detected_tools.add(tool_name)

    return platform, sorted(detected_tools)


def discover_contact_urls(
    base_url: str,
    domain: str,
    raw_html: str,
    *,
    is_shopify: bool = False,
    max_links: int = 3,
) -> list[str]:
    """Discover high-yield internal /contact, /about, and Shopify legal contact URLs."""
    candidates: list[tuple[int, str]] = []
    seen: set[str] = set()

    for href in HREF_RE.findall(raw_html):
        href_clean = html.unescape(href.strip())
        if not href_clean or href_clean.startswith(("javascript:", "mailto:", "tel:")):
            continue
        full = urllib.parse.urljoin(base_url, href_clean)
        parsed = urllib.parse.urlsplit(full)
        host = (parsed.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        if host != domain:
            continue
        path_lower = (parsed.path or "").rstrip("/").lower()
        if not path_lower or full in seen:
            continue
        for idx, hint in enumerate(CONTACT_PATH_HINTS):
            if path_lower == hint or path_lower.endswith(hint):
                seen.add(full)
                candidates.append((idx, full))
                break

    candidates.sort(key=lambda x: x[0])
    ordered = [u for _, u in candidates]

    if is_shopify and len(ordered) < max_links:
        origin_split = urllib.parse.urlsplit(base_url)
        origin = f"{origin_split.scheme or 'https'}://{origin_split.netloc or ('www.' + domain)}"
        for sp_path in SHOPIFY_FALLBACK_CONTACT_PATHS:
            cand_url = origin + sp_path
            if cand_url not in seen:
                seen.add(cand_url)
                ordered.append(cand_url)
                if len(ordered) >= max_links:
                    break

    return ordered[:max_links]


def parse_shopify_products_json(raw_json_str: str) -> dict[str, Any] | None:
    """Compute store SKU, stock ratio, and price distribution from public Shopify /products.json."""
    try:
        payload = json.loads(raw_json_str)
    except json.JSONDecodeError:
        return None

    if not isinstance(payload, dict) or not isinstance(payload.get("products"), list):
        return None

    products = payload["products"]
    if not products:
        return {
            "is_shopify_catalog_public": True,
            "product_count_sampled": 0,
            "in_stock_ratio": 0.0,
            "price_min": None,
            "price_median": None,
            "price_max": None,
            "vendors_count": 0,
            "top_product_types": [],
            "latest_product_published_at": None,
        }

    prices: list[float] = []
    avail_flags: list[bool] = []
    vendors: set[str] = set()
    product_types: dict[str, int] = {}
    published_dates: list[str] = []

    for p in products:
        if not isinstance(p, dict):
            continue
        v_name = str(p.get("vendor") or "").strip()
        if v_name:
            vendors.add(v_name)
        p_type = str(p.get("product_type") or "").strip()
        if p_type:
            product_types[p_type] = product_types.get(p_type, 0) + 1
        pub = str(p.get("published_at") or "").strip()
        if pub:
            published_dates.append(pub)

        for var in p.get("variants") or []:
            if not isinstance(var, dict):
                continue
            if "available" in var:
                avail_flags.append(bool(var.get("available")))
            try:
                pr = float(var.get("price") or 0)
                if pr > 0:
                    prices.append(pr)
            except (TypeError, ValueError):
                pass

    top_types = [
        k for k, _ in sorted(product_types.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    ]
    in_stock_ratio = (
        round(sum(1 for a in avail_flags if a) / len(avail_flags), 3)
        if avail_flags
        else None
    )

    return {
        "is_shopify_catalog_public": True,
        "storefront_architecture": "liquid_products_json",
        "metrics_confidence": "verified_catalog",
        "product_count_sampled": len(products),
        "in_stock_ratio": in_stock_ratio,
        "price_min": round(min(prices), 2) if prices else None,
        "price_median": round(statistics.median(prices), 2) if prices else None,
        "price_max": round(max(prices), 2) if prices else None,
        "vendors_count": len(vendors),
        "top_product_types": top_types,
        "latest_product_published_at": max(published_dates) if published_dates else None,
    }


PRODUCT_HANDLE_RE = re.compile(r"/products/([a-zA-Z0-9][a-zA-Z0-9\-]{2,120})(?:[/?\"'\s<]|$)")
JSONLD_BLOCK_RE = re.compile(
    r"<script[^>]+type=[\"']application/ld\+json[\"'][^>]*>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)


def _collect_jsonld_product_prices(node: Any, out: list[float]) -> None:
    """Walk parsed Schema.org JSON-LD nodes and collect prices strictly from Product/Offer objects."""
    if isinstance(node, list):
        for item in node:
            _collect_jsonld_product_prices(item, out)
        return
    if not isinstance(node, dict):
        return
    raw_type = node.get("@type")
    type_str = " ".join(raw_type) if isinstance(raw_type, list) else str(raw_type or "")
    if any(t in type_str for t in ("Product", "Offer", "AggregateOffer")):
        for key in ("price", "lowPrice", "highPrice"):
            val = node.get(key)
            if val is not None and val != "":
                try:
                    fval = float(str(val).strip())
                    if 1.0 <= fval <= 25000.0:
                        out.append(fval)
                except ValueError:
                    pass
        if "offers" in node:
            _collect_jsonld_product_prices(node["offers"], out)
    if "@graph" in node:
        _collect_jsonld_product_prices(node["@graph"], out)


def extract_headless_shopify_metrics(merged_html: str) -> dict[str, Any]:
    """Confidence-gated headless Shopify metadata: never guess prices from generic JSON keys (S7-1)."""
    handles = {h.lower() for h in PRODUCT_HANDLE_RE.findall(merged_html) if h.lower() != "json"}
    ld_prices: list[float] = []
    for raw_block in JSONLD_BLOCK_RE.findall(merged_html):
        try:
            parsed = json.loads(raw_block.strip())
            _collect_jsonld_product_prices(parsed, ld_prices)
        except Exception:
            continue

    has_verified_ld = len(ld_prices) > 0
    return {
        "is_shopify_catalog_public": False,
        "storefront_architecture": "headless_or_custom",
        "metrics_confidence": "verified_json_ld" if has_verified_ld else "headless_detected_only",
        "product_count_sampled": len(ld_prices) if has_verified_ld else 0,
        "storefront_product_links_seen": len(handles),
        "in_stock_ratio": None,
        "price_min": round(min(ld_prices), 2) if has_verified_ld else None,
        "price_median": round(statistics.median(ld_prices), 2) if has_verified_ld else None,
        "price_max": round(max(ld_prices), 2) if has_verified_ld else None,
        "vendors_count": 1 if (has_verified_ld or handles) else 0,
        "top_product_types": [],
        "latest_product_published_at": None,
    }


def classify_mx_and_spf(mx_hosts: list[str], txt_records: list[str]) -> tuple[bool, str, list[str]]:
    """Identify business email host (MX) and marketing ESPs authorized in SPF."""
    clean_mx = [h.strip().lower().rstrip(".") for h in mx_hosts if h and h.strip() != "."]
    if not clean_mx:
        mx_provider = "none"
        has_mx = False
    else:
        has_mx = True
        joined_mx = " ".join(clean_mx)
        if "google.com" in joined_mx or "googlemail.com" in joined_mx:
            mx_provider = "google_workspace"
        elif "outlook.com" in joined_mx or "protection.outlook.com" in joined_mx:
            mx_provider = "microsoft_365"
        elif "zoho." in joined_mx:
            mx_provider = "zoho_mail"
        elif "protonmail." in joined_mx or "proton.ch" in joined_mx:
            mx_provider = "proton_business"
        elif "icloud.com" in joined_mx:
            mx_provider = "apple_icloud"
        elif "route" in joined_mx and "cloudflare.net" in joined_mx:
            mx_provider = "cloudflare_email_routing"
        elif "pphosted.com" in joined_mx or "mimecast.com" in joined_mx:
            mx_provider = "enterprise_gateway"
        else:
            mx_provider = "custom_smtp"

    spf_esps: list[str] = []
    spf_blob = " ".join(txt_records).lower()
    esp_map = [
        ("Klaviyo", "klaviyo"),
        ("SendGrid", "sendgrid.net"),
        ("Mailchimp", "mcsv.net"),
        ("HubSpot", "hubspotemail.net"),
        ("Amazon SES", "amazonses.com"),
        ("Postmark", "spf.mtasv.net"),
        ("Zendesk", "mail.zendesk.com"),
        ("Shopify Mail", "shops.shopify.com"),
    ]
    for label, token in esp_map:
        if token in spf_blob:
            spf_esps.append(label)

    return has_mx, mx_provider, spf_esps


async def resolve_ipv4_cached(host: str, timeout_secs: float = 2.5) -> str | None:
    """Resolve hostname to IPv4 via 1.1.1.1/8.8.8.8 dnspython or OS getaddrinfo with caching."""
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    if h in _DNS_A_CACHE:
        return _DNS_A_CACHE[h]

    async with _DNS_SEM:
        if h in _DNS_A_CACHE:
            return _DNS_A_CACHE[h]

        ip: str | None = None
        if HAS_DNSPYTHON:
            resolver = dns.asyncresolver.Resolver(configure=False)
            resolver.nameservers = PUBLIC_DNS_SERVERS
            resolver.timeout = min(timeout_secs, 1.5)
            resolver.lifetime = timeout_secs
            try:
                ans = await resolver.resolve(h, "A")
                for rr in ans:
                    ip = str(rr.address)
                    break
            except Exception:
                ip = None

        if not ip:
            try:
                infos = await asyncio.to_thread(
                    socket.getaddrinfo, h, 443, socket.AF_INET, socket.SOCK_STREAM
                )
                if infos:
                    ip = str(infos[0][4][0])
            except Exception:
                ip = None

        if ip:
            _DNS_A_CACHE[h] = ip
        return ip


async def resolve_dns_mx_spf(domain: str, timeout_secs: float = 4.0) -> tuple[bool, str, list[str]]:
    """Query live MX and TXT records against 1.1.1.1/8.8.8.8 with 1 retry for determinism."""
    mx_hosts: list[str] = []
    txt_records: list[str] = []

    if HAS_DNSPYTHON:
        async with _DNS_SEM:
            resolver = dns.asyncresolver.Resolver(configure=False)
            resolver.nameservers = PUBLIC_DNS_SERVERS
            resolver.timeout = 1.8
            resolver.lifetime = timeout_secs
            for attempt in range(2):
                if not mx_hosts:
                    try:
                        mx_ans = await resolver.resolve(domain, "MX")
                        mx_hosts = [str(r.exchange) for r in mx_ans]
                    except Exception:
                        if attempt == 0:
                            await asyncio.sleep(0.12)
                if not txt_records:
                    try:
                        txt_ans = await resolver.resolve(domain, "TXT")
                        txt_records = [
                            b"".join(r.strings).decode("utf-8", "ignore") for r in txt_ans
                        ]
                    except Exception:
                        if attempt == 0:
                            await asyncio.sleep(0.12)
                if mx_hosts and txt_records:
                    break
        return classify_mx_and_spf(mx_hosts, txt_records)

    def _doh_query(qtype: str) -> list[str]:
        url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={qtype}"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
                data = json.loads(resp.read(65536).decode("utf-8", "ignore"))
                out: list[str] = []
                for ans in data.get("Answer") or []:
                    val = str(ans.get("data") or "").strip('"')
                    if qtype == "MX" and " " in val:
                        val = val.split(" ", 1)[1]
                    out.append(val)
                return out
        except Exception:
            return []

    mx_hosts, txt_records = await asyncio.gather(
        asyncio.to_thread(_doh_query, "MX"),
        asyncio.to_thread(_doh_query, "TXT"),
    )
    return classify_mx_and_spf(mx_hosts, txt_records)


class HttpTransport:
    """Deadline-enforced async HTTP transport with DNS pinning, Safari WAF retry, and OS fallback."""

    def __init__(self, req_timeout_secs: float = 5.5) -> None:
        self.req_timeout_secs = req_timeout_secs
        self._curl_session: Any = None
        self._safari_session: Any = None
        self._supports_curl_options: bool = CurlOpt is not None

    def _make_curl_session(self, impersonate: str) -> Any:
        base_kwargs: dict[str, Any] = {
            "impersonate": impersonate,
            "timeout": self.req_timeout_secs,
            "allow_redirects": True,
            "max_redirects": 5,
            "verify": False,
        }
        if CurlOpt is not None and hasattr(CurlOpt, "DNS_SERVERS"):
            try:
                return CurlAsyncSession(
                    **base_kwargs,
                    curl_options={CurlOpt.DNS_SERVERS: "1.1.1.1,8.8.8.8"},
                )
            except Exception:
                pass
        return CurlAsyncSession(**base_kwargs)

    async def __aenter__(self) -> "HttpTransport":
        if HAS_CURL_CFFI and CurlAsyncSession is not None:
            self._curl_session = self._make_curl_session("chrome124")
            for safari_prof in ("safari17_0", "safari15_5"):
                try:
                    self._safari_session = self._make_curl_session(safari_prof)
                    break
                except Exception:
                    self._safari_session = None
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._curl_session is not None:
            await self._curl_session.close()
        if self._safari_session is not None:
            await self._safari_session.close()

    async def _stdlib_get(self, url: str, max_bytes: int, call_timeout: float) -> HttpResp:
        def _sync_get() -> HttpResp:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(url, headers=DEFAULT_HEADERS)
            try:
                with urllib.request.urlopen(req, timeout=call_timeout, context=ctx) as r:
                    raw = r.read(max_bytes)
                    hdrs = {k.lower(): v for k, v in r.headers.items()}
                    return HttpResp(
                        url=r.geturl(),
                        status=getattr(r, "status", 200),
                        body=raw.decode("utf-8", errors="replace"),
                        headers=hdrs,
                        via="stdlib_urllib",
                    )
            except urllib.error.HTTPError as he:
                body = ""
                try:
                    body = he.read(65536).decode("utf-8", errors="replace")
                except Exception:
                    pass
                hdrs = {k.lower(): v for k, v in he.headers.items()} if he.headers else {}
                return HttpResp(
                    url=url,
                    status=he.code,
                    body=body,
                    headers=hdrs,
                    error=f"HTTP {he.code}",
                    via="stdlib_urllib",
                )
            except Exception as exc:
                return HttpResp(
                    url=url,
                    status=0,
                    body="",
                    headers={},
                    error=str(exc)[:180],
                    via="stdlib_urllib",
                )

        try:
            return await asyncio.wait_for(
                asyncio.to_thread(_sync_get), timeout=call_timeout + 0.4
            )
        except asyncio.TimeoutError:
            return HttpResp(
                url=url,
                status=0,
                body="",
                headers={},
                error="stdlib_timeout",
                via="stdlib_urllib",
            )

    async def _build_resolve_list(self, url: str, max_wait: float) -> list[str]:
        if max_wait <= 0.4:
            return []
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not host:
            return []
        base = host[4:] if host.startswith("www.") else host
        hosts_to_pin = [base, f"www.{base}"] if host != "www.googletagmanager.com" else [host]
        try:
            ips = await asyncio.wait_for(
                asyncio.gather(*(resolve_ipv4_cached(h, timeout_secs=min(1.8, max_wait)) for h in hosts_to_pin)),
                timeout=min(2.0, max_wait),
            )
        except Exception:
            return []
        entries: list[str] = []
        for h, ip in zip(hosts_to_pin, ips):
            if ip:
                entries.append(f"{h}:443:{ip}")
                entries.append(f"{h}:80:{ip}")
        return entries

    async def _curl_once(
        self,
        session: Any,
        url: str,
        headers: dict[str, str],
        resolve_entries: list[str],
        max_bytes: int,
        call_timeout: float,
        via_label: str,
    ) -> HttpResp:
        kwargs: dict[str, Any] = {"headers": headers, "timeout": call_timeout}
        if self._supports_curl_options and resolve_entries and CurlOpt is not None:
            kwargs["curl_options"] = {CurlOpt.RESOLVE: resolve_entries}
        try:
            resp = await asyncio.wait_for(session.get(url, **kwargs), timeout=call_timeout + 0.35)
        except TypeError:
            self._supports_curl_options = False
            kwargs.pop("curl_options", None)
            resp = await asyncio.wait_for(session.get(url, **kwargs), timeout=call_timeout + 0.35)

        raw_bytes = resp.content[:max_bytes]
        text = raw_bytes.decode(resp.encoding or "utf-8", errors="replace")
        hdrs = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        return HttpResp(
            url=str(resp.url),
            status=int(resp.status_code),
            body=text,
            headers=hdrs,
            via=via_label,
        )

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int = MAX_HTML_BYTES,
        extra_headers: dict[str, str] | None = None,
        deadline: float | None = None,
        allow_waf_retry: bool = True,
    ) -> HttpResp:
        def _rem() -> float:
            return (deadline - time.perf_counter()) if deadline is not None else self.req_timeout_secs

        rem = _rem()
        if rem <= 0.35:
            return HttpResp(url=url, status=0, body="", headers={}, error="wall_budget_exceeded")

        if self._curl_session is None:
            return await self._stdlib_get(url, max_bytes, min(self.req_timeout_secs, rem - 0.05))

        merged_headers = dict(DEFAULT_HEADERS)
        if extra_headers:
            merged_headers.update(extra_headers)

        resolve_entries = (
            await self._build_resolve_list(url, max_wait=min(1.2, _rem() * 0.22))
            if self._supports_curl_options
            else []
        )
        last_err = ""
        primary_resp: HttpResp | None = None

        fallback_reserve = 2.5 if (deadline is not None and rem > 3.2) else 0.0
        for attempt in range(2):
            rem = _rem()
            usable = rem - fallback_reserve
            if usable <= 0.45:
                break
            # v0.6 (Finding N7): Honor fallback_reserve on EVERY curl attempt so _stdlib_get is never starved
            call_timeout = max(0.45, min(self.req_timeout_secs, usable - 0.05))
            try:
                primary_resp = await self._curl_once(
                    self._curl_session,
                    url,
                    merged_headers,
                    resolve_entries,
                    max_bytes,
                    call_timeout,
                    "curl_cffi_chrome",
                )
                break
            except Exception as exc:
                last_err = (str(exc) or exc.__class__.__name__)[:180]
                err_l = last_err.lower()
                # Fast-fail straight to OS-socket _stdlib_get on DNS or Attempt-0 timeout
                if isinstance(exc, asyncio.TimeoutError) or any(
                    t in err_l for t in ("(6)", "(28)", "resolving timed out", "could not resolve", "timeout")
                ):
                    break
                if attempt == 0 and (_rem() - fallback_reserve) > 1.2:
                    await asyncio.sleep(
                        min(0.22 + random.uniform(0.03, 0.10), (_rem() - fallback_reserve) * 0.2)
                    )

        # Alternate Safari TLS retry when Cloudflare/WAF challenges Chrome TLS profile (Finding N1)
        if (
            primary_resp is not None
            and allow_waf_retry
            and is_waf_challenge_response(primary_resp)
            and self._safari_session is not None
            and _rem() >= 1.6
        ):
            safari_hdrs = dict(SAFARI_HEADERS)
            if extra_headers:
                safari_hdrs.update(extra_headers)
            try:
                safari_resp = await self._curl_once(
                    self._safari_session,
                    url,
                    safari_hdrs,
                    resolve_entries,
                    max_bytes,
                    max(0.5, min(self.req_timeout_secs, _rem() - 0.15)),
                    "curl_cffi_safari",
                )
                if not is_waf_challenge_response(safari_resp) and 200 <= safari_resp.status < 400:
                    return safari_resp
            except Exception:
                pass
            return primary_resp

        if primary_resp is not None:
            return primary_resp

        # OS socket fallback if curl_cffi failed on c-ares DNS/timeout and time remains
        rem = _rem()
        lower_err = last_err.lower()
        if rem >= 0.8 and (
            not last_err
            or any(tok in lower_err for tok in ("(6)", "(28)", "resolve", "timed out", "timeout"))
        ):
            fallback_resp = await self._stdlib_get(
                url, max_bytes, max(0.5, min(self.req_timeout_secs, rem - 0.1))
            )
            if fallback_resp.status > 0:
                return fallback_resp

        return HttpResp(
            url=url,
            status=0,
            body="",
            headers={},
            error=last_err or "wall_budget_exceeded",
            via="curl_cffi_chrome",
        )


def compute_lead_spend_score(
    reachable: bool,
    emails: list[str],
    has_valid_mx: bool,
    phones: list[str],
    socials: dict[str, str],
    platform: str,
    pixels_and_crm: list[str],
    ecom: dict[str, Any] | None,
) -> int:
    """Compute a deterministic 0-100 B2B buyer-quality score."""
    if not reachable:
        return 0
    score = 15
    if emails:
        score += 20
    if has_valid_mx:
        score += 10
    if phones:
        score += 8
    score += min(len(socials) * 4, 12)
    if platform != "Custom / Other":
        score += 10
    score += min(len(pixels_and_crm) * 5, 20)
    if ecom and (ecom.get("product_count_sampled") or 0) > 0:
        score += 5
    return min(score, 100)


async def _recover_from_checkout_shell(
    domain: str, transport: HttpTransport, deadline: float
) -> tuple[HttpResp | None, list[str]]:
    """v0.6: Probe canonical www.{domain} FIRST sequentially so regional mirrors never starve it (N5)."""
    rem = deadline - time.perf_counter()
    if rem <= 1.0:
        return None, []
    us_cookies = {"Cookie": "localization=US; cart_currency=USD; country=US"}
    canonical_url = f"https://www.{domain}/?no_redirect=true"

    # Step 1: Dedicated head-start for canonical www.{domain} with zero competing requests
    canon_deadline = time.perf_counter() + min(4.5, max(1.2, rem * 0.65))
    canon_resp = await transport.fetch(
        canonical_url, extra_headers=us_cookies, deadline=canon_deadline, allow_waf_retry=False
    )
    if (
        200 <= canon_resp.status < 400
        and not is_interstitial_checkout_shell(canon_resp, domain)
        and not is_waf_challenge_response(canon_resp)
    ):
        return canon_resp, []

    # Step 2: Only probe regional storefronts if canonical www failed or stayed on checkout shell
    rem_after = deadline - time.perf_counter()
    if rem_after <= 0.9:
        return None, []
    alt_deadline = time.perf_counter() + min(3.2, max(0.8, rem_after * 0.75))
    alt_urls = [f"https://row.{domain}/", f"https://uk.{domain}/"]
    tasks = [
        asyncio.create_task(
            transport.fetch(u, extra_headers=us_cookies, deadline=alt_deadline, allow_waf_retry=False)
        )
        for u in alt_urls
    ]
    done, pending = await asyncio.wait(tasks, timeout=max(0.4, alt_deadline - time.perf_counter()))
    for p in pending:
        p.cancel()

    valid_resps: list[HttpResp] = []
    for t in done:
        try:
            r = t.result()
        except Exception:
            continue
        if (
            200 <= r.status < 400
            and not is_interstitial_checkout_shell(r, domain)
            and not is_waf_challenge_response(r)
        ):
            valid_resps.append(r)

    if not valid_resps:
        return None, []
    valid_resps.sort(key=lambda r_item: (-len(r_item.body), r_item.url))
    return valid_resps[0], [r.body for r in valid_resps[1:] if r.body]


async def enrich_single_domain(
    raw_target: str | dict[str, Any],
    transport: HttpTransport,
    *,
    crawl_contact_pages: bool = True,
    verify_dns_mx: bool = True,
    fetch_shopify_metrics: bool = True,
    wall_budget_secs: float = 15.0,
) -> dict[str, Any] | None:
    norm = normalize_target_input(raw_target)
    if norm is None:
        return None
    domain, start_url = norm
    t0 = time.perf_counter()
    budget = max(4.0, float(wall_budget_secs))
    deadline = t0 + budget

    dns_task = (
        asyncio.create_task(
            resolve_dns_mx_spf(domain, timeout_secs=min(3.8, max(1.5, budget * 0.35)))
        )
        if verify_dns_mx
        else None
    )

    # Pre-warm root & www DNS outside home_deadline so slow geo-redirects keep full fallback headroom (N4)
    await asyncio.gather(
        resolve_ipv4_cached(domain, timeout_secs=1.5),
        resolve_ipv4_cached(f"www.{domain}", timeout_secs=1.5),
    )
    # v0.6: Reserve >= 3.2s for www-first checkout recovery + Phase 2 while giving homepage+fallback 60% budget
    home_deadline = min(deadline - 2.2, time.perf_counter() + max(4.5, budget * 0.60))
    home_resp = await transport.fetch(start_url, deadline=home_deadline)

    if (
        home_resp.status == 0
        and start_url.startswith("https://")
        and (time.perf_counter() - t0) < 2.0
        and (deadline - time.perf_counter()) > 2.2
    ):
        http_deadline = min(deadline, time.perf_counter() + max(1.8, (deadline - time.perf_counter()) * 0.45))
        home_resp = await transport.fetch("http://" + domain + "/", deadline=http_deadline)

    extra_recovery_blobs: list[str] = []
    if is_interstitial_checkout_shell(home_resp, domain) and (deadline - time.perf_counter()) > 1.2:
        recovered, extra_recovery_blobs = await _recover_from_checkout_shell(domain, transport, deadline)
        if recovered is not None:
            home_resp = recovered

    still_checkout_shell = is_interstitial_checkout_shell(home_resp, domain)
    blocked_by_waf = is_waf_challenge_response(home_resp)
    reachable = (
        (200 <= home_resp.status < 400)
        and bool(home_resp.body)
        and not blocked_by_waf
        and not still_checkout_shell
    )
    html_blobs = ([home_resp.body] + extra_recovery_blobs) if reachable else []

    company_title = extract_clean_title(home_resp.body) if reachable else ""
    desc_m = META_DESC_RE.search(home_resp.body) if reachable else None
    meta_description = (
        re.sub(r"\s+", " ", html.unescape(desc_m.group(1))).strip()[:280]
        if desc_m
        else ""
    )

    initial_platform, _ = (
        detect_tech_stack(home_resp.body, home_resp.headers) if reachable else ("Custom / Other", [])
    )
    gtm_ids = extract_gtm_container_ids(home_resp.body, max_containers=2) if reachable else []

    remaining = deadline - time.perf_counter()
    gtm_bundles: list[str] = []
    ecom_metrics: dict[str, Any] | None = None

    if reachable and remaining > 0.7:
        phase2_deadline = deadline - 0.15
        tagged_tasks: dict[asyncio.Task[HttpResp], str] = {}

        if crawl_contact_pages:
            sub_urls = discover_contact_urls(
                home_resp.url or start_url,
                domain,
                home_resp.body,
                is_shopify=(initial_platform == "Shopify"),
                max_links=3,
            )
            for su in sub_urls:
                tagged_tasks[
                    asyncio.create_task(
                        transport.fetch(su, deadline=phase2_deadline, allow_waf_retry=False)
                    )
                ] = "subpage"

        for gid in gtm_ids:
            gtm_url = f"https://www.googletagmanager.com/gtm.js?id={gid}"
            tagged_tasks[
                asyncio.create_task(
                    transport.fetch(
                        gtm_url, max_bytes=MAX_GTM_BYTES, deadline=phase2_deadline, allow_waf_retry=False
                    )
                )
            ] = "gtm"

        if fetch_shopify_metrics and initial_platform == "Shopify":
            parsed_final = urllib.parse.urlsplit(home_resp.url or start_url)
            f_host = (parsed_final.hostname or domain).lower()
            shop_host = f"www.{domain}" if "checkout." in f_host else f_host
            prod_url = f"https://{shop_host}/products.json?limit=250"
            tagged_tasks[
                asyncio.create_task(
                    transport.fetch(
                        prod_url, max_bytes=MAX_JSON_BYTES, deadline=phase2_deadline, allow_waf_retry=False
                    )
                )
            ] = "shopify"

        if tagged_tasks:
            wait_window = max(0.3, phase2_deadline - time.perf_counter())
            done_set, pending_set = await asyncio.wait(tagged_tasks.keys(), timeout=wait_window)
            for pend in pending_set:
                pend.cancel()
            for d_task in done_set:
                kind = tagged_tasks[d_task]
                try:
                    r_obj = d_task.result()
                except Exception:
                    continue
                if (
                    kind == "subpage"
                    and 200 <= r_obj.status < 400
                    and r_obj.body
                    and not is_waf_challenge_response(r_obj)
                ):
                    html_blobs.append(r_obj.body)
                elif kind == "gtm" and r_obj.status == 200 and r_obj.body:
                    gtm_bundles.append(r_obj.body)
                elif kind == "shopify" and r_obj.status == 200 and r_obj.body:
                    ecom_metrics = parse_shopify_products_json(r_obj.body)

    if reachable:
        merged_html = "\n".join(html_blobs)
        platform, pixels_and_crm_list = detect_tech_stack(
            merged_html, home_resp.headers, extra_script_bundles=gtm_bundles
        )
        pixels_set = set(pixels_and_crm_list)
        if fetch_shopify_metrics and platform == "Shopify" and ecom_metrics is None:
            ecom_metrics = extract_headless_shopify_metrics(merged_html)
    else:
        merged_html = ""
        platform = "Custom / Other"
        pixels_set = set()

    has_valid_mx, mx_provider, spf_esps = (False, "unchecked", [])
    if dns_task is not None:
        dns_wait = max(0.15, deadline - time.perf_counter())
        try:
            has_valid_mx, mx_provider, spf_esps = await asyncio.wait_for(dns_task, timeout=dns_wait)
            if reachable:
                for esp in spf_esps:
                    pixels_set.add(esp)
        except Exception:
            dns_task.cancel()

    pixels_and_crm = sorted(pixels_set)
    raw_emails = extract_emails_from_html(merged_html) if reachable else set()
    ranked_emails = sorted(
        raw_emails,
        key=lambda em: (classify_email_role(em, domain)[1], len(em), em),
    )
    email_details = [
        {"email": em, "role": classify_email_role(em, domain)[0]}
        for em in ranked_emails[:15]
    ]
    phones = extract_phones_from_html(merged_html) if reachable else []
    socials = extract_socials(merged_html) if reachable else {}

    lead_score = compute_lead_spend_score(
        reachable=reachable,
        emails=ranked_emails,
        has_valid_mx=has_valid_mx,
        phones=phones,
        socials=socials,
        platform=platform,
        pixels_and_crm=pixels_and_crm,
        ecom=ecom_metrics,
    )

    if blocked_by_waf:
        err_msg: str | None = f"blocked_by_waf (HTTP {home_resp.status})"
    elif still_checkout_shell:
        err_msg = "unrecovered_checkout_shell"
    elif not reachable:
        err_msg = home_resp.error or f"HTTP {home_resp.status}"
    else:
        err_msg = None

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return {
        "domain": domain,
        "input_url": start_url,
        "final_url": home_resp.url or start_url,
        "reachable": reachable,
        "blocked_by_waf": blocked_by_waf,
        "http_status": home_resp.status,
        "company_title": company_title,
        "meta_description": meta_description,
        "lead_spend_score": lead_score,
        "primary_email": ranked_emails[0] if ranked_emails else None,
        "emails": ranked_emails[:15],
        "email_details": email_details,
        "has_valid_mx": has_valid_mx,
        "mx_provider": mx_provider,
        "phones": phones,
        "socials": socials,
        "platform": platform,
        "gtm_containers": gtm_ids,
        "pixels_and_crm": pixels_and_crm,
        "ecommerce_metrics": ecom_metrics,
        "pages_scanned": len(html_blobs),
        "tls_engine": home_resp.via,
        "elapsed_ms": elapsed_ms,
        "error": err_msg,
    }


async def enrich_batch(
    urls: list[str | dict[str, Any]],
    *,
    crawl_contact_pages: bool = True,
    verify_dns_mx: bool = True,
    fetch_shopify_metrics: bool = True,
    max_concurrency: int = 15,
    timeout_secs: int = 15,
) -> list[dict[str, Any]]:
    """Deduplicate domains and enrich a batch concurrently inside strict per-domain time budgets."""
    deduped: list[str | dict[str, Any]] = []
    seen_domains: set[str] = set()
    for item in urls:
        norm = normalize_target_input(item)
        if norm is None or norm[0] in seen_domains:
            continue
        seen_domains.add(norm[0])
        deduped.append(item)

    sem = asyncio.Semaphore(max(1, min(max_concurrency, 40)))
    req_timeout = max(3.0, min(float(timeout_secs) * 0.48, 6.0))
    results: list[dict[str, Any]] = []

    async with HttpTransport(req_timeout_secs=req_timeout) as transport:
        async def _worker(target: str | dict[str, Any]) -> dict[str, Any] | None:
            async with sem:
                return await enrich_single_domain(
                    target,
                    transport,
                    crawl_contact_pages=crawl_contact_pages,
                    verify_dns_mx=verify_dns_mx,
                    fetch_shopify_metrics=fetch_shopify_metrics,
                    wall_budget_secs=float(timeout_secs),
                )

        raw_out = await asyncio.gather(*(_worker(t) for t in deduped))
        for row in raw_out:
            if row is not None:
                results.append(row)

    return results
