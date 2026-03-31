# 🔍 Web Vulnerability Scanner — Python-Based Web Security Testing Tool

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![stdlib](https://img.shields.io/badge/Dependencies-stdlib%20only-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Cybersecurity-red?style=flat-square)

> A lightweight, single-file Python web vulnerability scanner that crawls a target website and tests for SQL Injection, Cross-Site Scripting (XSS), Directory Traversal, and Open Redirects — generating a dark-themed HTML report with colour-coded findings.

---

## Screenshot

![Web Vulnerability Scanner Report](report_screenshot.png)

---

## 📌 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [How It Works](#how-it-works)
- [Vulnerabilities Detected](#vulnerabilities-detected)
- [Installation](#installation)
- [Usage](#usage)
- [Sample Output](#sample-output)
- [HTML Report](#html-report)
- [Project Structure](#project-structure)
- [Legal Disclaimer](#legal-disclaimer)
- [Skills Demonstrated](#skills-demonstrated)
- [Future Improvements](#future-improvements)
- [Author](#author)

---

## Overview

Web Vulnerability Scanner is a Python-based security tool inspired by industry scanners like Burp Suite and OWASP ZAP. It operates in two phases:

1. **Crawl** — automatically discovers all pages on the target site up to a configurable depth
2. **Scan** — injects payloads into URL parameters and HTML forms to detect common vulnerabilities

All findings are printed to the terminal in real time and saved to a styled HTML report.

---

## Features

| Feature | Detail |
|---|---|
| 🕷️ Auto-Crawler | Discovers URLs automatically by following links up to a set depth |
| 💉 SQL Injection | Tests URL parameters and forms against 8 SQLi payloads |
| 🔴 XSS Detection | Reflects 4 XSS payloads into parameters and forms |
| 📂 Directory Traversal | Tests file path payloads against URL parameters |
| 🔀 Open Redirect | Detects redirect parameters vulnerable to external hijacking |
| 📊 HTML Report | Dark-themed, colour-coded report with severity badges |
| ⏱️ Rate Limiting | Configurable delay between requests to avoid overloading targets |
| 🔧 Custom User-Agent | Set a custom HTTP User-Agent string |
| 🔒 SSL Support | Handles both HTTP and HTTPS targets |
| 📦 Zero Dependencies | Built entirely on the Python standard library |

---

## How It Works

```
┌─────────────────┐
│   Target URL     │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│    Crawler       │  Follows links → builds list of URLs to test
└────────┬────────┘
         │ URL list
         ▼
┌─────────────────┐
│  VulnScanner     │  For each URL:
│                  │  ├── test_sqli()          → SQL Injection
│                  │  ├── test_xss()           → Cross-Site Scripting
│                  │  ├── test_traversal()     → Directory Traversal
│                  │  └── test_open_redirect() → Open Redirect
└────────┬────────┘
         │ findings
         ▼
┌─────────────────┐
│ ReportGenerator  │  Saves dark-themed HTML report
└─────────────────┘
```

### Components

| Class | Responsibility |
|---|---|
| `Requester` | Handles all HTTP requests with rate limiting and SSL support |
| `Crawler` | Crawls the target site and collects unique URLs |
| `LinkExtractor` | Parses HTML to extract all internal links |
| `FormExtractor` | Parses HTML forms to extract action URLs and input field names |
| `VulnScanner` | Applies all detection tests to each discovered URL |
| `Finding` | Represents a single vulnerability with severity, payload, and evidence |
| `ReportGenerator` | Generates a styled HTML vulnerability report |

---

## Vulnerabilities Detected

### 💉 SQL Injection (SQLi)
Tests URL parameters and form inputs with SQLi payloads and checks responses
for database error signatures.

**Sample payloads:** `'`, `' OR 1=1--`, `1 UNION SELECT NULL--`, `admin'--`

**Detection signatures:** `you have an error in your sql`, `warning: mysql`,
`syntax error`, `unclosed quotation`

**Severity: HIGH**

---

### 🔴 Cross-Site Scripting (XSS)
Injects script payloads into URL parameters and forms, then checks if the
payload is reflected back in the response.

**Sample payloads:** `<script>alert('XSS')</script>`,
`<img src=x onerror=alert('XSS')>`, `<svg onload=alert('XSS')>`

**Severity: HIGH**

---

### 📂 Directory Traversal
Tests file-related URL parameters with path traversal sequences to check
if sensitive system files are exposed.

**Sample payloads:** `../../etc/passwd`, `....//....//etc/passwd`,
`%2e%2e%2fetc%2fpasswd`

**Detection signatures:** `root:x:0:0`, `daemon:x:`, `/bin/bash`

**Severity: CRITICAL**

---

### 🔀 Open Redirect
Identifies redirect-style parameters (`url`, `next`, `goto`, `redirect`,
`dest`, etc.) and tests whether they can be hijacked to redirect users to
external domains.

**Sample payloads:** `https://evil.com`, `//evil.com`

**Severity: MEDIUM**

---

## Installation

No third-party packages required. Runs on the **Python standard library only**.

```bash
# 1. Clone the repository
git clone https://github.com/Don-cybertech/06_web_vuln_scanner.git
cd 06_web_vuln_scanner

# 2. Confirm Python version (3.8+ required)
python3 --version

# 3. Run directly — no pip install needed
python3 web_vuln_scanner.py --help
```

---

## Usage

### Basic scan

```bash
python3 web_vuln_scanner.py --url http://demo.testfire.net
```

### Scan and save an HTML report

```bash
python3 web_vuln_scanner.py --url http://demo.testfire.net --report report.html
```

### Deeper crawl with slower request rate

```bash
python3 web_vuln_scanner.py --url http://demo.testfire.net --depth 3 --delay 1.0 --report report.html
```

### Custom User-Agent

```bash
python3 web_vuln_scanner.py --url http://demo.testfire.net --agent "Mozilla/5.0" --report report.html
```

### CLI Reference

| Argument | Description | Default |
|---|---|---|
| `--url URL` | Target URL to scan (required) | — |
| `--depth N` | Crawl depth | 2 |
| `--delay N` | Seconds between requests | 0.5 |
| `--report HTML` | Output path for HTML report | None |
| `--agent STRING` | Custom HTTP User-Agent | `WebVulnScanner/1.0` |

---

## Sample Output

```
╔══════════════════════════════════════════════╗
║        Web Vulnerability Scanner v1.0        ║
║        Author: Egwu Donatus Achema           ║
╚══════════════════════════════════════════════╝

[*] Crawling http://demo.testfire.net (depth=2)...
  Found: http://demo.testfire.net
  Found: http://demo.testfire.net/search.jsp
  Found: http://demo.testfire.net/login.jsp
[+] Found 60 URL(s) to test.

[*] Starting scan on 60 URL(s)...

[1/60] Testing: http://demo.testfire.net

[HIGH] Cross-Site Scripting (XSS)
   URL       : http://demo.testfire.net/search.jsp
   Parameter : ['query']
   Payload   : <script>alert('XSS')</script>
   Evidence  : <script>alert('XSS')</script>

[HIGH] SQL Injection
   URL       : http://demo.testfire.net/login.jsp
   Parameter : ['uid']
   Payload   : ' OR 1=1--
   Evidence  : you have an error in your sql

[Done] 8 finding(s) | 312 requests sent.

[+] Report saved -> report.html
```

---

## HTML Report

When `--report` is specified, the scanner generates a dark-themed HTML report:

- Severity badge summary (CRITICAL / HIGH / MEDIUM / LOW)
- Colour-coded findings table (purple → red → orange → green)
- Full details: timestamp, severity, vulnerability type, URL, parameter, payload, and evidence
- Scan metadata: target, duration, total requests, and total findings

---

## Project Structure

```
06_web_vuln_scanner/
├── web_vuln_scanner.py    # Entire scanner (single file)
├── report.html            # HTML report (generated on demand)
├── report_screenshot.png  # Screenshot of the HTML report
└── README.md
```

---

## Legal Disclaimer

> WARNING: This tool is for educational and authorised testing purposes only.
> Only scan websites you own or have explicit written permission to test.
> Unauthorised scanning of websites is illegal and unethical.
>
> The targets used during development (demo.testfire.net,
> zero.webappsecurity.com) are deliberately vulnerable applications
> provided legally for security testing practice.

---

## Skills Demonstrated

- **Web Security** — Hands-on implementation of OWASP Top 10 vulnerability detection
- **HTTP Internals** — Raw HTTP requests, headers, form submission, and redirect handling using `urllib`
- **HTML Parsing** — Extracting links and forms from live HTML using `HTMLParser`
- **Crawling Logic** — BFS-based web crawler with depth control and deduplication
- **Payload Testing** — Injection-based detection using real-world attack payloads
- **Report Generation** — Programmatic HTML generation with inline CSS theming
- **OOP Design** — Seven clean classes with clear separation of responsibilities
- **Standard Library Mastery** — `urllib`, `ssl`, `html.parser`, `argparse`, `pathlib`

---

## Future Improvements

- [ ] CSRF token detection
- [ ] Cookie and session-based authentication support
- [ ] JSON API endpoint scanning
- [ ] CVE-based vulnerability matching
- [ ] Multithreaded scanning for faster results
- [ ] Export report to PDF
- [ ] YAML-based payload configuration

---

## Author

**Egwu Donatus Achema** 

Cybersecurity Analyst | Python Developer

- GitHub: [@Don-cybertech](https://github.com/Don-cybertech)
  
- LinkedIn: (www.linkedin.com/in/egwu-donatus-achema-8a9251378)
  
- Gmail: (donatusachema@gmail.com)

> *"The quieter you become, the more you are able to hear." — Kali Linux*

---

## License

This project is licensed under the **MIT License** — free to use, modify, and share with attribution.
