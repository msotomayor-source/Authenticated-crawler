# 🔎 Authenticated Link Crawler with MFA Support

A modern, asynchronous web crawler and broken-link auditor built with **Python** and **Playwright**. Designed specifically to inspect Single-Page Applications (SPAs) and platforms protected behind enterprise Single Sign-On (SSO), Captchas, and Multi-Factor Authentication (MFA).

---

## 🌟 Key Features

- **Interactive MFA Handover:** Launches a headed browser for manual SSO/2FA login, then saves session storage and cookies to a reusable state file.
- **Asynchronous Crawl Engine:** Crawls authenticated internal pages with configurable concurrency and traversal depth.
- **Single-Page Application (SPA) Aware:** Fully renders JavaScript to uncover dynamically injected links (`<a href>` and `<img src>`).
- **Anchor Fragment Validation:** Checks same-page hash fragments (`#target-section`) against the DOM to catch broken in-page anchors.
- **Executive Markdown Reports:** Generates clean, grouped summaries ready to paste directly into GitHub Issues, PRs, or documentation.

---

## 🚀 Quick Start

### 1. Installation

```bash
git clone https://github.com/your-username/authenticated-link-crawler.git
cd authenticated-link-crawler

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies and Playwright browser
pip install playwright
playwright install chromium
```

---

### 2. Usage Workflow

#### Step 1: Authenticate & Capture MFA State
Launch the browser to authenticate through your identity provider (e.g., Oracle Cloud, Okta, Google Workspace):

```bash
python3 crawler.py login \
  --url "https://app.example.com/login" \
  --state auth_state.json
```
1. Complete your login and MFA prompts in the browser window.
2. Once you reach the dashboard, return to the terminal and press **Enter**.
3. Your tokens and cookies are saved locally to `auth_state.json` (this file is ignored by `.gitignore`).

#### Step 2: Run the Crawl
Run the audit using your saved session:

```bash
python3 crawler.py crawl \
  --url "https://app.example.com/dashboard" \
  --state auth_state.json \
  --depth 3 \
  --concurrency 4 \
  --check-external
```

---

## 🛠️ CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--url` | *Required* | Starting entry point for login or crawling |
| `--state` | `auth_state.json` | Path to the serialized browser state |
| `--depth` | `3` | Maximum internal link traversal depth |
| `--concurrency` | `4` | Number of simultaneous page worker tabs |
| `--timeout` | `15000` | Request timeout in milliseconds |
| `--check-external` | `False` | Whether to test external outbound links |
| `--md` | `crawl_report.md` | Path to save the Markdown report |
| `--json` | `crawl_report.json` | Path to save the raw JSON output |

---

## 📦 Packaging as a macOS `.app`

To generate a standalone macOS application:

```bash
pip install pyinstaller
python3 build_app.py
```
Your application bundle will be created at `dist/AuthenticatedLinkCrawler.app`.

---

## 📄 License
MIT