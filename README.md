<div align="center">

# SUDARSHAN v3.5

### Enterprise DAST Engine for Modern Web Applications

**Scan. Detect. Validate. Prove. Report. Secure.**

[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge\&logo=python\&logoColor=white)](https://python.org)
[![DAST](https://img.shields.io/badge/Type-DAST-DC2626?style=for-the-badge)](https://github.com/CalculusGuy/SUDARSHAN)
[![Rules](https://img.shields.io/badge/Rules-22-7C3AED?style=for-the-badge)](https://github.com/CalculusGuy/SUDARSHAN/blob/main/rules/dast_rules.json)
[![License](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-059669?style=for-the-badge)](https://github.com/CalculusGuy/SUDARSHAN)

[![Live Demo](https://img.shields.io/badge/Live-Demo-00D4FF?style=for-the-badge\&logo=render\&logoColor=white)](https://sudarshan-api-z66i.onrender.com/)
[![GitHub](https://img.shields.io/badge/GitHub-Repository-181717?style=for-the-badge\&logo=github\&logoColor=white)](https://github.com/CalculusGuy/SUDARSHAN)

**Created by [Nilanjan Chowdhury](https://github.com/CalculusGuy)**

</div>

---

## Overview

**SUDARSHAN** is a Python-based **Dynamic Application Security Testing (DAST)** engine for discovering, validating, and reporting web application vulnerabilities.

Instead of reporting every payload match as a vulnerability, SUDARSHAN uses a validation pipeline:

```text
Target
  ↓
Crawl
  ↓
Discover
  ↓
Detect
  ↓
Validate
  ↓
Prove
  ↓
Report
```

Every finding is evaluated using **baseline + control + differential validation**, and for six high-risk rule classes a fully independent second-pass re-confirmation, before being reported.

---

## Why SUDARSHAN?

| Traditional Scanner           | SUDARSHAN                                 |
| ------------------------------ | ------------------------------------------ |
| Reports indicator matches      | Requires validation before reporting       |
| High false-positive potential  | Weighted confidence scoring (0–100)        |
| Raw vulnerability findings     | Evidence + runnable PoC                    |
| Opaque detection logic         | Documented rule validation                 |
| Limited confirmation           | Baseline + control + differential + independent re-check |

### Test Results

Against a 22-vulnerability-class test target (self-hosted, intentionally vulnerable):

* **13 findings detected** across engine Phase 2 detection
* **8 confirmed** after independent Phase 3 re-validation
* **5 downgraded to unverified** by the independent second-pass check — including a genuine IDOR false positive the engine's own differential check alone would have reported as confirmed
* Confidence scores are weighted (body/status/size/timing/header diff), not flat high/medium/low buckets

SUDARSHAN's validation layer is designed to catch its own false positives, not just the target's — the numbers above reflect that it does.

---

## Features

* Automated web crawling
* Page, form and input discovery
* **Query parameter discovery** — tests real parameters found on crawled URLs, not just a fixed guessed list
* **22 vulnerability classes**
* Concurrent scanning with `ThreadPoolExecutor`
* Differential validation with weighted confidence scoring
* **Independent second-pass re-confirmation** for SQLi, XSS, SSRF, CMDi, IDOR, and SSTI
* Runnable PoC generation
* JSON + HTML reporting
* Modular vulnerability rule engine
* CLI + API interfaces
* GitHub Actions CI/CD support

---

## Supported Vulnerabilities

|  # | Vulnerability                           | Severity |
| -: | ---------------------------------------- | -------- |
| 01 | SQL Injection                            | Critical |
| 02 | Cross-Site Scripting (XSS)               | High     |
| 03 | Server-Side Request Forgery (SSRF)       | High     |
| 04 | Path Traversal                           | High     |
| 05 | Command Injection                        | Critical |
| 06 | XML External Entity (XXE)                | Critical |
| 07 | Cross-Site Request Forgery (CSRF)        | High     |
| 08 | JWT Weakness                             | High     |
| 09 | Open Redirect                            | Medium   |
| 10 | Insecure Direct Object Reference (IDOR)  | High     |
| 11 | LDAP Injection                           | Critical |
| 12 | XPath Injection                          | High     |
| 13 | Host Header Injection                    | Medium   |
| 14 | NoSQL Injection                          | Critical |
| 15 | Unrestricted File Upload                 | High     |
| 16 | Server-Side Template Injection (SSTI)    | Critical |
| 17 | HTTP Request Smuggling                   | High     |
| 18 | CORS Misconfiguration                    | Medium   |
| 19 | Race Condition                           | High     |
| 20 | GraphQL Injection                        | Critical |
| 21 | Log4Shell (CVE-2021-44228)               | Critical |
| 22 | Sensitive Data Exposure                  | Medium   |

---

## Validation Engine

SUDARSHAN validates every finding in two layers before it's reported.

**Layer 1 — Engine differential (Phase 2, `engine.py`).** A finding is not reported simply because an indicator matched. Each rule defines validation requirements in `rules/dast_rules.json`:

```json
"validation": {
  "confirmation_mode": "differential",
  "require_baseline_request": true,
  "require_control_request": true,
  "control_payload_template": "ZZZCTRL_DAST-001_ZZZ",
  "min_confidence_to_report": "medium"
}
```

Confidence is a weighted 0–100 score computed by `utils/diff_analyzer.py` from body similarity, status-code shift, response size delta, timing delta, and header changes between the baseline and attack responses — not a flat high/medium/low label.

**Layer 2 — Independent second-pass re-confirmation (Phase 3, `validator/validator.py`).** For six rule classes, SUDARSHAN doesn't just trust its own Phase 2 verdict — it re-fetches the target independently, through separate logic in `validator/checks/`, and only reports `CONFIRMED` if both layers agree:

| Rule class | Independent check |
| --- | --- |
| SQL Injection | `validator/checks/sqli.py` |
| XSS | `validator/checks/xss.py` |
| SSRF | `validator/checks/ssrf.py` |
| Command Injection | `validator/checks/cmdi.py` — OS-agnostic unique echo marker, works on both Windows and Unix shells |
| IDOR | `validator/checks/idor.py` |
| SSTI | `validator/checks/ssti.py` |

If Phase 2 confirms but the independent check can't reproduce it, the finding is downgraded to `UNVERIFIED` rather than silently kept — this is what actually filters false positives, rather than just relabeling Phase 2's own decision. Rule classes without a dedicated independent check yet (Path Traversal, NoSQL, LDAP, Log4j, etc.) fall back to Phase 2's own differential verdict.

### Validation Flow

| Stage            | Purpose                                     |
| ---------------- | -------------------------------------------- |
| **Baseline**     | Send a benign request                        |
| **Control**      | Send a unique control marker                 |
| **Attack**       | Send the vulnerability payload                |
| **Differential** | Compare responses, score confidence 0–100     |
| **Re-confirm**   | Independently re-test (6 rule classes) before trusting the verdict |

### Rule-Specific Validation

* **SQLi / XPath / NoSQL** — Boolean differential testing
* **XSS** — Unescaped reflection detection
* **CMDi** — Unique marker execution, OS-agnostic
* **SSTI** — Mathematical expression differential
* **IDOR** — Object ID differential (significant response-size divergence required, not any difference)
* **CORS** — Reflected `Access-Control-Allow-Origin` header

---

## Workflow

```text
Target
  │
  ▼
Crawler
  │
  ├── Pages
  ├── Forms
  └── Inputs
  │
  ▼
Attack Surface
  │
  └── Parameter Mapping (guessed + discovered)
  │
  ▼
Detection Engine
  │
  └── 22 Rules + DiffAnalyzer confidence scoring
  │
  ▼
Validation Engine
  │
  ├── Baseline
  ├── Control
  ├── Differential
  └── Independent re-confirmation (6 rule classes)
  │
  ▼
Confirmed Finding
  │
  ├── Evidence
  └── PoC
  │
  ▼
Reports
  ├── JSON
  └── HTML
```

---

## Architecture

```text
SUDARSHAN/
│
├── crawler/                 # Web crawling & discovery
│   └── crawler.py
│
├── engine/                  # Detection engine
│   └── engine.py
│
├── rules/                   # Vulnerability rules
│   └── dast_rules.json
│
├── validator/               # Second-pass validation
│   ├── checks/
│   │   ├── cmdi.py
│   │   ├── idor.py
│   │   ├── sqli.py
│   │   ├── ssrf.py
│   │   ├── ssti.py
│   │   └── xss.py
│   ├── http_client.py
│   ├── result.py
│   └── validator.py
│
├── reporter/                # Reports & PoC generation
│   ├── poc_generator.py
│   └── reporter.py
│
├── utils/                   # Supporting analysis
│   └── diff_analyzer.py
│
├── tests/                   # Automated tests
│   └── test_scanner.py
│
├── main.py                  # CLI entry point
├── app.py                   # API interface
├── index.html               # Web interface
├── requirements.txt
├── render.yaml
└── Procfile
```

---

## Installation

```bash
git clone https://github.com/CalculusGuy/SUDARSHAN.git
cd SUDARSHAN/DAST_Engine

python3 -m venv venv
source venv/bin/activate

# Windows:
# venv\Scripts\activate

pip install -r requirements.txt

python main.py --help
```

---

## Usage

### Basic Scan

```bash
python main.py --target https://example.com
```

### Full Scan

```bash
python main.py \
    --target https://example.com \
    --threads 20 \
    --max-pages 50 \
    --report both \
    --poc \
    --insecure \
    --timeout 15
```

### Options

| Flag                | Description               | Default   |
| -------------------- | -------------------------- | --------- |
| `--target`, `-t`    | Target URL                | Required  |
| `--threads`, `-th`  | Concurrent workers        | `10`      |
| `--report`, `-r`    | `json`, `html`, or `both` | `both`    |
| `--report-dir`      | Report output directory   | `reports` |
| `--max-pages`, `-m` | Maximum crawl depth       | `10`      |
| `--poc`, `-p`       | Generate PoC scripts      | Off       |
| `--poc-dir`         | PoC output directory      | `pocs`    |
| `--insecure`, `-k`  | Disable TLS verification  | Off       |
| `--timeout`         | Per-request timeout       | `10s`     |
| `--no-validate`     | Skip validation           | Off       |

---

## Sample Output

```text
[+] Found 20 pages, 13 forms
[*] Loaded 22 rules from rules/dast_rules.json

[*] Phase 2: Testing 20 URLs and 13 forms with 5 threads...

[*] Phase 3: Validating 13 findings...
  ✅ CONFIRMED: Path Traversal Detection (Confidence: 50%)
  ✅ CONFIRMED: NoSQL Injection Detection (Confidence: 70%)
  ✅ CONFIRMED: LDAP Injection Detection (Confidence: 70%)
  ✅ CONFIRMED: Log4j (CVE-2021-44228) Detection (Confidence: 50%)
  ⚠️ UNVERIFIED: IDOR (Insecure Direct Object Reference) Detection (Confidence: 1%)
  ...

[+] Validation complete: 8 confirmed, 5 unverified

[*] Phase 4: Generating reports...
[+] JSON report saved to reports/scan_report.json
[+] HTML report saved to reports/scan_report.html

[+] PoC scripts generated: 8

[+] Scan complete!
    - Total findings: 13
    - Confirmed: 8
    - Unverified: 5
```

---

## Testing

```bash
pytest
```

Verbose mode:

```bash
pytest -v
```

---

## Roadmap

### Phase 1 — Core DAST

* [x] 22 vulnerability classes
* [x] Modular rule engine
* [x] Web crawling
* [x] Discovered-parameter testing (not just guessed names)
* [x] Concurrent scanning
* [x] JSON + HTML reporting
* [x] PoC generation
* [x] Differential validation with weighted confidence scoring
* [x] Independent second-pass re-confirmation (6 rule classes)
* [x] GitHub Actions CI/CD

### Phase 2 — Advanced Testing

* [ ] Independent re-checks for remaining 16 rule classes
* [ ] Authentication-aware scanning
* [ ] REST API testing
* [ ] GraphQL security testing
* [ ] Finding deduplication
* [ ] CVSS-based scoring

### Phase 3 — DevSecOps

* [ ] SARIF output
* [ ] GitHub Security integration
* [ ] Docker image
* [ ] Scheduled scans
* [ ] Scan history with PostgreSQL

### Phase 4 — Scale

* [ ] C++ core rewrite
* [ ] Distributed scanning
* [ ] Web dashboard

---

## Responsible Use

**SUDARSHAN is intended for authorized security testing only.**

Use it only against systems you own or have explicit written authorization to test.

Do not use SUDARSHAN to:

* Scan unauthorized systems
* Disrupt production services
* Access unauthorized data
* Bypass security controls
* Perform destructive testing

The author assumes no responsibility for misuse.

---

## Author

### Nilanjan Chowdhury

**VAPT & Dark Web Monitoring Intern @ ISOAH Data Securities**
**Cybersecurity Researcher · AI/LLM Red Teamer**

* GitHub — https://github.com/CalculusGuy
* LinkedIn — https://linkedin.com/in/mr-nilanjan-chowdhury-a36787359/
* Medium — https://medium.com/@nilanjan.calculus
* Portfolio — https://calculusguy.github.io/nilanjanchowdhury.github.io/

---

## License

MIT License — see [LICENSE](LICENSE)

---

<div align="center">

### SUDARSHAN

**Automated Web Security. Engineered for Scale.**

`Scan. Detect. Validate. Prove. Report. Secure.`

**If SUDARSHAN is useful, consider starring the repository.**

</div>
