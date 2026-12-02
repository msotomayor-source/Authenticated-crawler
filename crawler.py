#!/usr/bin/env python3
"""
Authenticated Web Crawler & Broken Link Auditor
===============================================
A robust, asynchronous crawler designed for modern single-page applications (SPAs)
and web platforms requiring interactive Multi-Factor Authentication (MFA/SSO).

Key Features:
- Interactive Login / MFA Mode: Captures and saves session state (cookies, local storage).
- State Persistence: Re-uses `auth_state.json` without repeated logins.
- Memory-Safe Concurrency: Recycles Chromium contexts per-worker to prevent memory bloat.
- Route Interception: Blocks heavy binary assets and analytics trackers to speed up crawls.
- Queue Deduplication: Prevents circular link explosions.
- Multi-Format Reporting: Clean Markdown, machine-readable JSON, and spreadsheet CSV.
"""

import argparse
import asyncio
import csv
import html
import json
import logging
import os
import re
import sys
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlencode, urldefrag, urljoin, urlparse

# Playwright async API
from playwright.async_api import Browser, BrowserContext, Page, async_playwright

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("auth_crawler")

# Resource types to abort to save CPU, RAM, and bandwidth
BLOCKED_RESOURCE_TYPES = {"image", "media", "font", "stylesheet"}
BLOCKED_URL_PATTERNS = [
    r"google-analytics\.com",
    r"googletagmanager\.com",
    r"analytics\.js",
    r"facebook\.net",
    r"hotjar\.com",
    r"intercom\.io",
    r"segment\.io",
    r"clarity\.ms",
]
BLOCKED_RE = re.compile("|".join(BLOCKED_URL_PATTERNS), re.IGNORECASE)

# Prevent crawler from triggering logouts or destructive actions
LOGOUT_PATTERNS = re.compile(
    r"/(log[_-]?(out|off)|sign[_-]?(out|off)|exit|auth/logout|session/destroy|deauth|disconnect)",
    re.IGNORECASE,
)


@dataclass
class LinkResult:
    url: str
    status: Optional[int]
    is_broken: bool
    source_url: str
    tag_name: str
    error_message: Optional[str] = None
    response_time_ms: float = 0.0


@dataclass
class CrawlReport:
    start_time: str
    end_time: str = ""
    target_origin: str = ""
    pages_crawled_count: int = 0
    unique_links_checked: int = 0
    broken_links_count: int = 0
    broken_links: List[LinkResult] = field(default_factory=list)
    status_distribution: Dict[str, int] = field(default_factory=lambda: defaultdict(int))


class AuthenticatedCrawler:
    """
    Crawls authenticated web applications and inspects all discovered links.
    Includes memory recycling, route blocking, and live console progress.
    """

    def __init__(
        self,
        start_url: str,
        state_file: str = "auth_state.json",
        max_depth: int = 3,
        concurrency: int = 4,
        timeout_ms: int = 12000,
        verify_external: bool = False,
        rate_limit_delay: float = 0.05,
        max_pages: int = 500,
        recycle_interval: int = 30,
    ):
        self.start_url = start_url
        self.parsed_start = urlparse(start_url)
        self.target_origin = f"{self.parsed_start.scheme}://{self.parsed_start.netloc}"
        self.state_file = Path(state_file)
        self.max_depth = max_depth
        self.concurrency = concurrency
        self.timeout_ms = timeout_ms
        self.verify_external = verify_external
        self.rate_limit_delay = rate_limit_delay
        self.max_pages = max_pages
        self.recycle_interval = recycle_interval

        # Tracking structures
        self.visited_pages: Set[str] = set()
        self.queued_pages: Set[str] = set()
        self.checked_urls: Dict[str, Tuple[Optional[int], bool, Optional[str]]] = {}
        self.broken_links: List[LinkResult] = []
        self.status_distribution: Dict[str, int] = defaultdict(int)

        # Queue contains tuples of (url, depth)
        self.queue: asyncio.Queue = asyncio.Queue()
        self.link_check_semaphore = asyncio.Semaphore(10)
        self.pages_processed_count = 0
        self.start_timestamp = time.time()

    @staticmethod
    async def interactive_login(login_url: str, output_state: str = "auth_state.json") -> None:
        """
        Launches a visible browser window allowing the user to handle arbitrary
        login screens, SSO, Captchas, or MFA/Authenticator app prompts.
        Saves storage and cookie state to disk upon completion.
        """
        print("\n" + "=" * 70)
        print("  INTERACTIVE AUTHENTICATION MODE")
        print("=" * 70)
        print(f"Launching headed browser to: {login_url}")
        print("1. Complete your login and any MFA/2FA challenges.")
        print("2. Ensure you have reached the main/dashboard page.")
        print("3. Return to this terminal and press ENTER to save session state.\n")

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=False)
            context = await browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent=(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                ),
            )
            page = await context.new_page()
            await page.goto(login_url, wait_until="domcontentloaded")

            # Wait for user input in console
            await asyncio.to_thread(input, "Press ENTER here when authentication is complete... ")

            # Save state
            await context.storage_state(path=output_state)
            print(f"\n[SUCCESS] Authentication state saved to '{output_state}'.")
            await browser.close()

    def is_same_origin(self, url: str) -> bool:
        """Checks if a URL belongs to the target crawl domain."""
        parsed = urlparse(url)
        return (parsed.scheme, parsed.netloc) == (self.parsed_start.scheme, self.parsed_start.netloc)

    def is_logout_url(self, url: str) -> bool:
        """Detects logout/signout URLs to prevent destroying authenticated sessions."""
        path = urlparse(url).path
        return bool(LOGOUT_PATTERNS.search(path))

    def normalize_url(self, raw_url: str, base_url: str) -> Optional[str]:
        """
        Resolves relative URLs, ignores unsupported protocols, and strips
        marketing query tokens to prevent crawler traps.
        """
        if not raw_url:
            return None

        clean_url = raw_url.strip()
        if clean_url.startswith(("javascript:", "mailto:", "tel:", "data:", "blob:", "#")):
            return None

        full_url = urljoin(base_url, clean_url)
        parsed = urlparse(full_url)

        if parsed.scheme not in ("http", "https"):
            return None

        # Strip standard marketing tracking parameters
        if parsed.query:
            query_dict = parse_qs(parsed.query)
            filtered_query = {
                k: v for k, v in query_dict.items()
                if not k.lower().startswith(("utm_", "fbclid", "gclid", "ref", "session_id"))
            }
            clean_query = urlencode(filtered_query, doseq=True)
            full_url = parsed._replace(query=clean_query).geturl()

        clean_no_frag, _ = urldefrag(full_url)
        if clean_no_frag.endswith("/") and len(urlparse(clean_no_frag).path) > 1:
            clean_no_frag = clean_no_frag[:-1]

        return clean_no_frag

    async def _setup_page_routes(self, page: Page) -> None:
        """Aborts images, fonts, styles, and analytics to preserve bandwidth and RAM."""
        async def route_interceptor(route):
            request = route.request
            resource_type = request.resource_type
            url = request.url

            if resource_type in BLOCKED_RESOURCE_TYPES or BLOCKED_RE.search(url):
                await route.abort()
            else:
                await route.continue_()

        await page.route("**/*", route_interceptor)

    async def test_resource_status(self, context: BrowserContext, target_url: str) -> Tuple[Optional[int], bool, Optional[str]]:
        """
        Uses HTTP HEAD or GET with bounded timeouts to verify reachability.
        """
        if target_url in self.checked_urls:
            return self.checked_urls[target_url]

        clean_no_fragment, _ = urldefrag(target_url)

        async with self.link_check_semaphore:
            if self.rate_limit_delay > 0:
                await asyncio.sleep(self.rate_limit_delay)

            try:
                response = await context.request.head(clean_no_fragment, timeout=self.timeout_ms)
                status = response.status

                if status in (405, 403, 400):
                    response = await context.request.get(clean_no_fragment, timeout=self.timeout_ms)
                    status = response.status

                is_broken = status >= 400
                err_msg = f"HTTP {status}" if is_broken else None
                self.checked_urls[target_url] = (status, is_broken, err_msg)
                return status, is_broken, err_msg

            except Exception as e:
                err_msg = type(e).__name__
                self.checked_urls[target_url] = (None, True, err_msg)
                return None, True, err_msg

    async def verify_page_fragment(self, page: Page, fragment_id: str) -> bool:
        """Checks if a DOM element with id or name exists on the page."""
        if not fragment_id:
            return True
        selector = f"#{re.escape(fragment_id)}, a[name='{re.escape(fragment_id)}']"
        try:
            return (await page.locator(selector).count()) > 0
        except Exception:
            return False

    async def _check_single_link(
        self,
        context: BrowserContext,
        page: Page,
        clean_page_url: str,
        tag: str,
        resolved: str,
    ) -> None:
        """Helper to verify reachability and anchors for an individual link."""
        # Never test logout URLs with GET/HEAD requests
        if self.is_logout_url(resolved):
            return

        defragged_target, fragment = urldefrag(resolved)
        status, is_broken, err_msg = await self.test_resource_status(context, resolved)

        # On-page anchor check if status is otherwise healthy
        if not is_broken and fragment and defragged_target == clean_page_url:
            exists = await self.verify_page_fragment(page, fragment)
            if not exists:
                is_broken = True
                err_msg = f"Anchor fragment '#{fragment}' not found in DOM"

        status_key = str(status) if status else "ERR"
        self.status_distribution[status_key] += 1

        if is_broken:
            self.broken_links.append(
                LinkResult(
                    url=resolved,
                    status=status,
                    is_broken=True,
                    source_url=clean_page_url,
                    tag_name=tag,
                    error_message=err_msg,
                )
            )

    async def process_page(self, context: BrowserContext, page_url: str, current_depth: int) -> None:
        """Renders an internal page in a browser tab and inspects all links."""
        clean_url, _ = urldefrag(page_url)
        if clean_url in self.visited_pages:
            return

        # Do not navigate into logout endpoints
        if self.is_logout_url(clean_url):
            logger.info(f"[SKIP LOGOUT ROUTE] {clean_url}")
            return

        self.visited_pages.add(clean_url)
        self.pages_processed_count += 1

        elapsed = time.time() - self.start_timestamp
        rate = round(self.pages_processed_count / (elapsed / 60), 1) if elapsed > 0 else 0
        print(
            f"[{self.pages_processed_count}/{self.max_pages}] "
            f"Queue: {self.queue.qsize()} | Depth: {current_depth} | {rate} p/min -> {clean_url}"
        )

        page = await context.new_page()
        try:
            await self._setup_page_routes(page)

            # Navigate with strict timeout to prevent hung tabs
            response = await page.goto(clean_url, wait_until="domcontentloaded", timeout=self.timeout_ms)
            if not response or response.status >= 400:
                status_code = response.status if response else 0
                self.broken_links.append(
                    LinkResult(
                        url=clean_url,
                        status=status_code,
                        is_broken=True,
                        source_url="[Crawled Entry]",
                        tag_name="nav",
                        error_message=f"Failed to load page: HTTP {status_code}",
                    )
                )
                return

            # Allow SPAs to complete client-side routing
            await page.wait_for_timeout(350)

            # Extract link tags and images
            extracted_elements = await page.evaluate(
                """() => {
                    const results = [];
                    document.querySelectorAll('a[href]').forEach(a => {
                        results.push({ tag: 'a', url: a.getAttribute('href') });
                    });
                    document.querySelectorAll('img[src]').forEach(img => {
                        results.push({ tag: 'img', url: img.getAttribute('src') });
                    });
                    return results;
                }"""
            )

            links_to_verify: List[Tuple[str, str]] = []

            for item in extracted_elements:
                raw_href = item["url"]
                tag = item["tag"]
                resolved = self.normalize_url(raw_href, clean_url)

                if not resolved:
                    continue

                is_internal = self.is_same_origin(resolved)
                defragged_target, _ = urldefrag(resolved)

                # Skip enqueuing logout routes
                if self.is_logout_url(defragged_target):
                    continue

                # Safe deduplicated enqueueing
                if (
                    is_internal
                    and current_depth < self.max_depth
                    and defragged_target not in self.visited_pages
                    and defragged_target not in self.queued_pages
                    and len(self.visited_pages) + self.queue.qsize() < self.max_pages
                ):
                    self.queued_pages.add(defragged_target)
                    await self.queue.put((defragged_target, current_depth + 1))

                # Enqueue for reachability verification
                if is_internal or self.verify_external:
                    links_to_verify.append((tag, resolved))

            # Concurrently verify all links on this page with a 25-second safeguard
            if links_to_verify:
                print(f"   ↳ Checking {len(links_to_verify)} links on page (concurrently)...")
                tasks = [
                    self._check_single_link(context, page, clean_url, tag, url)
                    for tag, url in links_to_verify
                ]
                try:
                    await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=25.0)
                except asyncio.TimeoutError:
                    logger.warning(f"   ↳ Link audit timed out (>25s) on {clean_url}; continuing.")

        except Exception as e:
            logger.warning(f"Error crawling {clean_url}: {type(e).__name__} - {e}")
        finally:
            await page.close()

    async def worker(self, browser: Browser) -> None:
        """
        Worker loop with per-worker context lifecycle management.
        Recycles its own context every `recycle_interval` pages to avoid memory bloat.
        """
        context = await browser.new_context(
            storage_state=str(self.state_file),
            viewport={"width": 1280, "height": 800},
        )
        worker_pages_count = 0

        try:
            while True:
                page_url, depth = await self.queue.get()
                try:
                    await self.process_page(context, page_url, depth)
                    worker_pages_count += 1

                    # Clean context recycling per worker
                    if worker_pages_count >= self.recycle_interval:
                        await context.close()
                        context = await browser.new_context(
                            storage_state=str(self.state_file),
                            viewport={"width": 1280, "height": 800},
                        )
                        worker_pages_count = 0
                except Exception as e:
                    logger.error(f"Worker exception processing {page_url}: {e}")
                finally:
                    self.queue.task_done()
        except asyncio.CancelledError:
            pass
        finally:
            await context.close()

    async def run(self) -> CrawlReport:
        """Executes the asynchronous crawling process."""
        start_time_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        print(f"\n[STARTING AUDIT] Initial URL: {self.start_url}")
        print(f"Max Pages: {self.max_pages} | Max Depth: {self.max_depth} | Workers: {self.concurrency}")
        print(f"Recycling context every {self.recycle_interval} pages | Resource blocking: ON\n")

        if not self.state_file.exists():
            raise FileNotFoundError(
                f"State file '{self.state_file}' does not exist. "
                "Run with --login first to authenticate."
            )

        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=[
                    "--disable-dev-shm-usage",
                    "--disable-extensions",
                    "--no-sandbox",
                    "--js-flags=--max-old-space-size=512",
                ],
            )

            # Put entry URL in queue
            self.queued_pages.add(self.start_url)
            await self.queue.put((self.start_url, 0))

            # Spin up worker pool
            workers = [
                asyncio.create_task(self.worker(browser))
                for _ in range(self.concurrency)
            ]

            # Wait until queue is completely exhausted
            await self.queue.join()

            # Cancel workers
            for w in workers:
                w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

            await browser.close()

        end_time_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        return CrawlReport(
            start_time=start_time_iso,
            end_time=end_time_iso,
            target_origin=self.target_origin,
            pages_crawled_count=len(self.visited_pages),
            unique_links_checked=len(self.checked_urls),
            broken_links_count=len(self.broken_links),
            broken_links=self.broken_links,
            status_distribution=dict(self.status_distribution),
        )


def _shorten_url(url: str, max_len: int = 65) -> str:
    """Shortens URLs for display in Markdown tables to keep columns readable."""
    if len(url) <= max_len:
        return url
    return url[:max_len - 3] + "..."


def _categorize_error(status: Optional[int], error_msg: Optional[str]) -> str:
    """Helper to classify errors into clean labels for spreadsheet filtering."""
    if error_msg and "Anchor fragment" in error_msg:
        return "Invalid Fragment (#)"
    if status is None:
        return "Network / Timeout / SSL"
    if status == 404:
        return "Not Found (404)"
    if status == 403:
        return "Forbidden (403)"
    if status == 401:
        return "Unauthorized (401)"
    if 400 <= status < 500:
        return f"Client Error ({status})"
    if 500 <= status < 600:
        return f"Server Error ({status})"
    return f"HTTP {status}"


def export_csv(report: CrawlReport, csv_path: str = "crawl_report.csv") -> None:
    """
    Exports broken links to a collaborative, spreadsheet-friendly CSV format
    ready to import into Google Sheets, Excel, Airtable, or Notion.
    """
    headers = [
        "Issue #",
        "Status Code",
        "Error Category",
        "Error Details",
        "HTML Tag",
        "Broken Target URL",
        "Source Page URL",
        "Triage Status",
        "Assigned To",
        "Resolution Notes",
        "Discovered At",
    ]

    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(headers)

        for idx, item in enumerate(report.broken_links, start=1):
            category = _categorize_error(item.status, item.error_message)
            writer.writerow([
                idx,
                item.status if item.status else "ERR",
                category,
                item.error_message or f"HTTP {item.status}",
                item.tag_name,
                item.url,
                item.source_url,
                "Open",
                "",
                "",
                report.end_time or report.start_time,
            ])


def export_reports(
    report: CrawlReport,
    json_path: str = "crawl_report.json",
    md_path: str = "crawl_report.md",
    csv_path: str = "crawl_report.csv",
) -> None:
    """Exports findings into structured JSON, clean Markdown, and collaborative CSV."""
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(asdict(report), f, indent=2)

    export_csv(report, csv_path=csv_path)

    error_rate = (
        round((report.broken_links_count / report.unique_links_checked * 100), 2)
        if report.unique_links_checked > 0
        else 0.0
    )
    health_status = "✅ PASSING" if report.broken_links_count == 0 else f"⚠️ {report.broken_links_count} ISSUES FOUND"

    md = [
        f"# 🔎 Web Audit & Broken Link Report",
        f"",
        f"> **Target Domain:** `{report.target_origin}`  ",
        f"> **Audit Window:** `{report.start_time}` → `{report.end_time}`  ",
        f"> **Overall Health:** **{health_status}**",
        f"",
        f"---",
        f"",
        f"## 📊 Executive Summary",
        f"",
        f"| Metric | Count | Details |",
        f"| :--- | :--- | :--- |",
        f"| **Pages Crawled** | `{report.pages_crawled_count}` | Internal routes fully rendered |",
        f"| **Links Inspected** | `{report.unique_links_checked}` | Distinct anchor/image endpoints tested |",
        f"| **Broken Resources** | **`{report.broken_links_count}`** | Links returning 4xx, 5xx, or network errors |",
        f"| **Failure Rate** | `{error_rate}%` | Percent of checked links that failed |",
        f"",
        f"### HTTP Status Code Breakdown",
        f"",
        f"| Status | Type | Count |",
        f"| :--- | :--- | :--- |",
    ]

    for status, count in sorted(report.status_distribution.items()):
        category = "Success / Healthy"
        if status.startswith("4"):
            category = "Client Error (Broken / Missing)"
        elif status.startswith("5"):
            category = "Server Error"
        elif status.startswith("3"):
            category = "Redirect"
        elif status == "ERR":
            category = "Network / DNS / Timeout"
        md.append(f"| `{status}` | {category} | {count} |")

    md.append(f"\n---")
    md.append(f"\n## ❌ Identified Broken Links")

    if not report.broken_links:
        md.append("\n🎉 **No broken links or invalid anchor tags detected during this crawl!**\n")
    else:
        sources_map: Dict[str, List[LinkResult]] = defaultdict(list)
        for link in report.broken_links:
            sources_map[link.source_url].append(link)

        md.append(f"\n### 📍 Issues Grouped by Source Page\n")
        md.append(f"*Review each page below to locate and replace the broken references:*\n")

        for source_page, issues in sources_map.items():
            source_display = f"[{_shorten_url(source_page, 70)}]({source_page})" if source_page.startswith("http") else f"`{source_page}`"
            md.append(f"#### 📄 Source: {source_display}")
            md.append(f"Found **{len(issues)}** broken resource(s) on this page:")
            md.append("")
            md.append("| Tag | Reason | Broken Target URL |")
            md.append("| :---: | :--- | :--- |")
            for item in issues:
                tag_icon = "🔗 `<a>`" if item.tag_name == "a" else f"🖼️ `<{item.tag_name}>`"
                error_label = f"**{item.error_message}**" if item.error_message else f"HTTP {item.status}"
                target_display = f"[{_shorten_url(item.url, 60)}]({item.url})"
                md.append(f"| {tag_icon} | {error_label} | {target_display} |")
            md.append("")

        md.append(f"### 📋 Actionable Checklist\n")
        for idx, item in enumerate(report.broken_links, start=1):
            reason = item.error_message or f"HTTP {item.status}"
            md.append(f"- [ ] **#{idx}** [{item.tag_name.upper()}] `{reason}`: [{_shorten_url(item.url, 80)}]({item.url})  ")
            md.append(f"  *Found on:* [{_shorten_url(item.source_url, 70)}]({item.source_url})")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md))

    print(f"\n[REPORTS SAVED]")
    print(f" - CSV Team Spreadsheet: {Path(csv_path).resolve()}")
    print(f" - Clean Markdown report: {Path(md_path).resolve()}")
    print(f" - JSON raw data:        {Path(json_path).resolve()}")


def main():
    parser = argparse.ArgumentParser(
        description="Authenticated web crawler and broken link reporter with MFA support."
    )
    subparsers = parser.add_subparsers(dest="command", required=False)

    # Login Command
    login_parser = subparsers.add_parser("login", help="Open a browser to manually authenticate and save session.")
    login_parser.add_argument("--url", required=True, help="URL to begin login (e.g. https://app.example.com/login)")
    login_parser.add_argument("--state", default="auth_state.json", help="Path to save authenticated session state")

    # Crawl Command
    crawl_parser = subparsers.add_parser("crawl", help="Crawl website using saved authentication state.")
    crawl_parser.add_argument("--url", required=True, help="Entry page to start crawl (e.g. https://app.example.com/dashboard)")
    crawl_parser.add_argument("--state", default="auth_state.json", help="Path to loaded session state")
    crawl_parser.add_argument("--depth", type=int, default=3, help="Maximum link traversal depth (default: 3)")
    crawl_parser.add_argument("--max-pages", type=int, default=500, help="Maximum total pages to crawl (default: 500)")
    crawl_parser.add_argument("--concurrency", type=int, default=4, help="Concurrent page tabs (default: 4)")
    crawl_parser.add_argument("--timeout", type=int, default=12000, help="Page/Request timeout in milliseconds")
    crawl_parser.add_argument("--check-external", action="store_true", help="Also check status of external outbound links")
    crawl_parser.add_argument("--csv", default="crawl_report.csv", help="Path for CSV output")
    crawl_parser.add_argument("--json", default="crawl_report.json", help="Path for JSON output")
    crawl_parser.add_argument("--md", default="crawl_report.md", help="Path for Markdown output")

    args = parser.parse_args()

    # App Mode (No CLI flags passed)
    if not args.command:
        print("=" * 65)
        print("   AUTHENTICATED LINK AUDITOR & BROKEN LINK CHECKER")
        print("=" * 65)
        print("1. Login & Save MFA Session")
        print("2. Run Broken Link Audit")
        print("3. Exit")
        choice = input("\nSelect an option [1/2/3]: ").strip()

        if choice == "1":
            login_url = input("Enter Login URL: ").strip()
            state_file = input("Session filename [default: auth_state.json]: ").strip() or "auth_state.json"
            asyncio.run(AuthenticatedCrawler.interactive_login(login_url=login_url, output_state=state_file))
            input("\nProcess finished. Press ENTER to close...")
            return
        elif choice == "2":
            target_url = input("Enter Target/Dashboard URL: ").strip()
            state_file = input("Session filename [default: auth_state.json]: ").strip() or "auth_state.json"
            depth_str = input("Max depth (recommended 4-5 for deeper trees) [default: 4]: ").strip() or "4"
            max_pages_str = input("Max pages limit [default: 500]: ").strip() or "500"
            crawler = AuthenticatedCrawler(
                start_url=target_url,
                state_file=state_file,
                max_depth=int(depth_str),
                max_pages=int(max_pages_str),
                concurrency=4,
            )
            report = asyncio.run(crawler.run())
            export_reports(report)
            input("\nCrawl complete. Reports saved! Press ENTER to close...")
            return
        else:
            return

    if args.command == "login":
        asyncio.run(AuthenticatedCrawler.interactive_login(login_url=args.url, output_state=args.state))
    elif args.command == "crawl":
        crawler = AuthenticatedCrawler(
            start_url=args.url,
            state_file=args.state,
            max_depth=args.depth,
            max_pages=args.max_pages,
            concurrency=args.concurrency,
            timeout_ms=args.timeout,
            verify_external=args.check_external,
        )
        report = asyncio.run(crawler.run())
        export_reports(report, json_path=args.json, md_path=args.md, csv_path=args.csv)


if __name__ == "__main__":
    main()
