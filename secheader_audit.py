#!/usr/bin/env python3
"""
SecHeader-Audit: Lightweight multi-threaded CLI tool for HTTP security headers
auditing, SSL/TLS inspection, and service banner grabbing.
"""

import argparse
import concurrent.futures
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

RECOMMENDED_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

BANNER_HEADERS = ["Server", "X-Powered-By"]


def normalize_url(target: str) -> str:
    target = target.strip()
    if not target:
        return ""
    if not target.startswith(("http://", "https://")):
        return f"https://{target}"
    return target


def inspect_ssl(hostname: str, port: int = 443, timeout: int = 10) -> Dict:
    result = {"valid": False, "expires": None, "issuer": None, "error": None}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not_after:
                    exp_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    result["expires"] = exp_date.strftime("%Y-%m-%d")
                    result["valid"] = exp_date > datetime.now(timezone.utc)
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                result["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get(
                    "commonName"
                )
    except Exception as exc:
        result["error"] = str(exc)
    return result


def audit_target(url: str, timeout: int = 10) -> Dict:
    url = normalize_url(url)
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    report = {
        "url": url,
        "status_code": None,
        "status_text": None,
        "banners": {},
        "ssl": None,
        "headers": {},
        "present_count": 0,
        "total_recommended": len(RECOMMENDED_HEADERS),
        "error": None,
    }

    try:
        response = requests.get(
            url,
            timeout=timeout,
            verify=False,
            allow_redirects=True,
            headers={"User-Agent": "SecHeader-Audit/1.0"},
        )
        report["status_code"] = response.status_code
        report["status_text"] = response.reason

        # Case-insensitive header lookup
        lower_headers = {k.lower(): v for k, v in response.headers.items()}

        for banner in BANNER_HEADERS:
            val = lower_headers.get(banner.lower())
            if val:
                report["banners"][banner] = val

        for header in RECOMMENDED_HEADERS:
            val = lower_headers.get(header.lower())
            if val:
                report["headers"][header] = val
                report["present_count"] += 1
            else:
                report["headers"][header] = None

    except requests.RequestException as exc:
        report["error"] = str(exc)

    if parsed.scheme == "https" and hostname:
        report["ssl"] = inspect_ssl(hostname, port=port, timeout=timeout)

    return report


def print_terminal_report(result: Dict) -> None:
    print(f"\n[+] Auditing: {result['url']}")
    if result["error"]:
        print(f"    [!] Error: {result['error']}")
        return

    print(f"    Status Code : {result['status_code']} {result['status_text']}")

    if result["banners"]:
        for k, v in result["banners"].items():
            print(f"    {k:<12}: {v} (Banner exposed)")
    else:
        print("    Banners     : None exposed")

    if result["ssl"]:
        ssl_info = result["ssl"]
        if ssl_info["valid"]:
            print(f"    SSL/TLS     : Valid (Expires: {ssl_info['expires']})")
        elif ssl_info["error"]:
            print(f"    SSL/TLS     : Error ({ssl_info['error']})")
        else:
            print(f"    SSL/TLS     : Invalid/Expired (Expires: {ssl_info['expires']})")

    print()
    for header, value in result["headers"].items():
        if value:
            print(f"    [✓] {header:<26}: {value}")
        else:
            print(f"    [✗] {header:<26}: MISSING")

    print(
        f"\n    Summary: {result['present_count']}/{result['total_recommended']} "
        "recommended headers present."
    )


def format_markdown(results: List[Dict]) -> str:
    lines = [
        "# SecHeader-Audit Report",
        f"_Generated on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}_",
        "",
    ]
    for r in results:
        lines.append(f"## {r['url']}")
        if r["error"]:
            lines.append(f"- **Error:** `{r['error']}`\n")
            continue

        lines.append(f"- **Status:** `{r['status_code']} {r['status_text']}`")
        if r["banners"]:
            banners_str = ", ".join(f"`{k}: {v}`" for k, v in r["banners"].items())
            lines.append(f"- **Exposed Banners:** {banners_str}")
        else:
            lines.append("- **Exposed Banners:** None")

        if r["ssl"]:
            s = r["ssl"]
            ssl_state = "Valid" if s["valid"] else f"Invalid ({s['error'] or 'Expired'})"
            lines.append(f"- **SSL/TLS:** {ssl_state} (Expires: `{s['expires']}`)")

        lines.append(
            f"- **Score:** {r['present_count']}/{r['total_recommended']} recommended headers present\n"
        )
        lines.append("| Header | Status | Value |")
        lines.append("|---|---|---|")
        for h, v in r["headers"].items():
            status = "Present" if v else "MISSING"
            safe_val = v.replace("|", "\\|") if v else "-"
            lines.append(f"| `{h}` | {status} | `{safe_val}` |")
        lines.append("")
    return "\n".join(lines)


def load_targets(url: Optional[str], file_path: Optional[str]) -> List[str]:
    targets = []
    if url:
        targets.append(url)
    if file_path:
        try:
            with open(file_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    cleaned = line.strip()
                    if cleaned and not cleaned.startswith("#"):
                        targets.append(cleaned)
        except OSError as exc:
            print(f"[!] Failed to read target file: {exc}", file=sys.stderr)
            sys.exit(1)
    return list(dict.fromkeys(targets))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Lightweight multi-threaded HTTP security headers, banner, and SSL/TLS auditor."
    )
    parser.add_argument("-u", "--url", help="Single target URL to audit")
    parser.add_argument("-f", "--file", help="Path to a text file containing target URLs")
    parser.add_argument(
        "-t", "--threads", type=int, default=5, help="Number of concurrent worker threads (default: 5)"
    )
    parser.add_argument(
        "--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)"
    )
    parser.add_argument("-o", "--output", help="Output file path for saving the report")
    parser.add_argument(
        "--format",
        choices=["json", "md"],
        default="json",
        help="Output format (default: json)",
    )
    args = parser.parse_args()

    targets = load_targets(args.url, args.file)
    if not targets:
        parser.error("Provide at least one target using -u/--url or -f/--file.")

    results: List[Dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as executor:
        future_map = {
            executor.submit(audit_target, target, args.timeout): target for target in targets
        }
        for future in concurrent.futures.as_completed(future_map):
            res = future.result()
            results.append(res)
            print_terminal_report(res)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                if args.format == "json":
                    json.dump(results, fh, indent=2)
                else:
                    fh.write(format_markdown(results))
            print(f"\n[+] Report saved to {args.output} ({args.format})")
        except OSError as exc:
            print(f"\n[!] Failed to save report: {exc}", file=sys.stderr)


if __name__ == "__main__":
    main()
