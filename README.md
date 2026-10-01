<div align="center">

# SUDARSHAN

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

Every finding is evaluated using **baseline + control + differential validation** before being reported.

---

## Why SUDARSHAN?

| Traditional Scanner           | SUDARSHAN                                |
| ----------------------------- | ---------------------------------------- |
| Reports indicator matches     | Requires validation before reporting     |
| High false-positive potential | Confidence-scored findings               |
| Raw vulnerability findings    | Evidence + runnable PoC                  |
| Opaque detection logic        | Documented rule validation               |
| Limited confirmation          | Baseline + control + attack differential |

### Test Results

Against a 22-vulnerability test target:

* **14 confirmed vulnerabilities**
* **0 false positives**
* **14 PoC scripts generated**

---

## Features

* Automated web crawling
* Page, form and input discovery
* **22 vulnerability classes**
* Concurrent scanning with `ThreadPoolExecutor`
* Differential validation
* Confidence scoring
* Runnable PoC generation
* JSON + HTML reporting
* Modular vulnerability rule engine
* CLI + API interfaces
* GitHub Actions CI/CD support

---

## Supported Vulnerabilities

|  # | Vulnerability                           | Severity |
| -: | --------------------------------------- | -------- |
| 01 | SQL Injection                           | Critical |
| 02 | Cross-Site Scripting (XSS)              | High     |
| 03 | Server-Side Request Forgery (SSRF)      | High     |
| 04 | Path Traversal                          | High     |
| 05 | Command Injection                       | Critical |
| 06 | XML External Entity (XXE)               | Critical |
| 07 | Cross-Site Request Forgery (CSRF)       | High     |
| 08 | JWT Weakness                            | High     |
| 09 | Open Redirect                           | Medium   |
| 10 | Insecure Direct Object Reference (IDOR) | High     |
| 11 | LDAP Injection                          | Critical |
| 12 | XPath Injection                         | High     |
| 13 | Host Header Injection                   | Medium   |
| 14 | NoSQL Injection                         | Critical |
| 15 | Unrestricted File Upload                | High     |
| 16 | Server-Side Template Injection (SSTI)   | Critical |
| 17 | HTTP Request Smuggling                  | High     |
| 18 | CORS Misconfiguration                   | Medium   |
| 19 | Race Condition                          | High     |
| 20 | GraphQL Injection                       | Critical |
| 21 | Log4Shell (CVE-2021-44228)              | Critical |
| 22 | Sensitive Data Exposure                 | Medium   |

---

## Validation Engine

The core of SUDARSHAN is its **second-pass validation engine**.

A finding is not reported simply because an indicator matched. Each rule can define validation requirements in `rules/dast_rules.json`.

```json
"validation": {
  "confirmation_mode": "differential",
  "require_baseline_request": true,
  "require_control_request": true,
  "control_payload_template": "ZZZCTRL_DAST-001_ZZZ",
  "min_confidence_to_report": "medium"
}
```

### Validation Flow

| Stage            | Purpose                                     |
| ---------------- | ------------------------------------------- |
| **Baseline**     | Send a benign request                       |
| **Control**      | Send a unique control marker                |
| **Attack**       | Send the vulnerability payload              |
| **Differential** | Compare responses and confirm the indicator |

### Rule-Specific Validation

* **SQLi / XPath / NoSQL** — Boolean differential testing
* **XSS** — Unescaped reflection detection
* **CMDi** — Unique marker execution
* **SSTI** — Mathematical expression differential
* **IDOR** — Object ID differential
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
  └── Parameter Mapping
  │
  ▼
Detection Engine
  │
  └── 22 Rules
  │
  ▼
Validation Engine
  │
  ├── Baseline
  ├── Control
  └── Differential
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
| ------------------- | ------------------------- | --------- |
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
[+] Found 24 pages, 13 forms
[*] Loaded 22 rules from rules/dast_rules.json

[*] Phase 2: Testing 24 URLs and 13 forms with 15 threads...

[*] Phase 3: Validating 14 findings...
  [+] CONFIRMED: Path Traversal Detection
  [+] CONFIRMED: Command Injection Detection
  [+] CONFIRMED: IDOR Detection
  [+] CONFIRMED: LDAP Injection Detection
  [+] CONFIRMED: Log4j Detection
  [+] CONFIRMED: NoSQL Injection Detection
  ...

[+] Validation complete: 14 confirmed, 0 unverified

[*] Phase 4: Generating reports...
[+] JSON report saved to reports/scan_report.json
[+] HTML report saved to reports/scan_report.html

[+] PoC scripts generated: 14

[+] Scan complete!
    - Total findings: 14
    - Confirmed: 14
    - Unverified: 0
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
* [x] Concurrent scanning
* [x] JSON + HTML reporting
* [x] PoC generation
* [x] Differential validation
* [x] GitHub Actions CI/CD

### Phase 2 — Advanced Testing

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

**VAPT & Dark Web Monitoring & Report Audit Intern @ ISOAH Data Securities**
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
