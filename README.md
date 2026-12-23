# SecHeader-Audit
Lightweight, multi-threaded Python CLI tool for rapid HTTP security headers auditing, SSL/TLS inspection, and service banner grabbing.
# SecHeader-Audit

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Category](https://img.shields.io/badge/Category-Security%20Auditing-red)

**SecHeader-Audit** is a lightweight, multi-threaded Python CLI tool for rapid HTTP security headers auditing, SSL/TLS inspection, and service banner grabbing. Built for SOC analysts, penetration testers, and web administrators, it provides quick, actionable visibility into web posture without the overhead of heavy enterprise scanners.

---

## Features

- **Multi-Threaded Scanning:** Concurrently audits multiple domains or URLs from a target list with configurable worker threads.
- **Security Headers Analysis:** Checks for the presence and basic configuration of critical HTTP security headers:
  - `Content-Security-Policy` (CSP)
  - `Strict-Transport-Security` (HSTS)
  - `X-Frame-Options`
  - `X-Content-Type-Options`
  - `Referrer-Policy`
  - `Permissions-Policy`
- **Banner Grabbing:** Captures exposed `Server` and `X-Powered-By` headers to help identify software versions and information disclosure risks.
- **SSL/TLS Inspection:** Verifies certificate validity, expiration dates, and issuer details.
- **Flexible Reporting:** Exports structured results cleanly to the terminal, **JSON**, or **Markdown** for easy integration into reports and pipelines.

---

## Installation

### Prerequisites
- Python 3.8 or higher
- `pip`

### Setup

```bash
# Clone the repository
git clone [https://github.com/](https://github.com/)<your-username>/SecHeader-Audit.git
cd SecHeader-Audit

# Install dependencies
pip install -r requirements.txt
```

*(Note: Core dependencies include `requests` and `urllib3`.)*

---

## Usage

### Single Target Scan
```bash
python secheader_audit.py -u [https://example.com](https://example.com)
```

### Batch Scan from File
Create a `targets.txt` file with one URL per line, then run:
```bash
python secheader_audit.py -f targets.txt -t 10
```

### Export Results to JSON or Markdown
```bash
# Export to JSON
python secheader_audit.py -u [https://example.com](https://example.com) -o report.json --format json

# Export to Markdown
python secheader_audit.py -f targets.txt -t 15 -o audit_report.md --format md
```

### Command-Line Arguments

| Flag | Description | Default |
|---|---|---|
| `-u, --url` | Single target URL to audit | `None` |
| `-f, --file` | Path to a text file containing target URLs (one per line) | `None` |
| `-t, --threads` | Number of concurrent worker threads | `5` |
| `--timeout` | Request timeout in seconds | `10` |
| `-o, --output` | Output file path for saving the report | `None` |
| `--format` | Output format (`json` or `md`) | `json` |

---

## Example Output

```text
[+] Auditing: [https://example.com](https://example.com)
    Status Code : 200 OK
    Server      : cloudflare (Banner exposed)
    SSL/TLS     : Valid (Expires: 2027-06-15)

    [✓] Strict-Transport-Security : max-age=31536000; includeSubDomains
    [✓] X-Content-Type-Options    : nosniff
    [✗] Content-Security-Policy   : MISSING
    [✗] X-Frame-Options           : MISSING
    [✗] Referrer-Policy           : MISSING
    [✗] Permissions-Policy        : MISSING

    Summary: 2/6 recommended headers present.
```

---

## Roadmap

- [ ] Offline/local CVE correlation engine based on detected service banners
- [ ] Docker container support for isolated deployment
- [ ] Automated unit testing suite with `pytest`
- [ ] Custom header rule definitions via YAML config

---

## Contributing

Contributions, issues, and feature requests are welcome! Feel free to open an issue or submit a pull request to help improve **SecHeader-Audit**.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## Disclaimer

This tool is intended strictly for **authorized security auditing, educational purposes, and defensive testing**. Do not scan targets without explicit prior permission.

## License

Distributed under the **MIT License**. See `LICENSE` for more information.
