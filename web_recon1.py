
#!/usr/bin/env python3
import argparse
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
import dns.resolver
import phonenumbers
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; WebRecon/3.0)"
}
TIMEOUT = 12

CLOUDFLARE_NETS = [
    "173.245.", "103.21.", "103.22.", "103.31.",
    "141.101.", "108.162.", "190.93.",
    "188.114.", "197.234.", "198.41.",
    "162.158.", "104.16.", "104.17.",
    "104.18.", "104.19.", "104.20.",
    "104.21.", "104.22.", "104.23.",
    "104.24.", "104.25.", "104.26.",
    "104.27.", "172.64.", "172.65.",
    "172.66.", "172.67.", "131.0.72."
]


def now():
    return datetime.now(timezone.utc).isoformat()


def valid_domain(domain):
    domain = domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0].split(":")[0]

    if len(domain) > 253 or "." not in domain:
        raise ValueError("Invalid domain")

    if not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
        domain
    ):
        raise ValueError("Invalid domain")

    return domain


def get_dns(domain):
    records = {}

    for record_type in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        try:
            answers = dns.resolver.resolve(
                domain, record_type, lifetime=5
            )
            records[record_type] = [
                str(item).strip('"') for item in answers
            ]
        except Exception:
            records[record_type] = []

    return records


def discover_subdomains(domain):
    found = set()

    try:
        url = "https://crt.sh/"
        response = requests.get(
            url,
            params={"q": f"%.{domain}", "output": "json"},
            headers=HEADERS,
            timeout=TIMEOUT
        )

        if response.ok:
            for item in response.json():
                name = item.get("name_value", "")
                for sub in name.splitlines():
                    sub = sub.strip().lower().lstrip("*.")
                    if sub == domain or sub.endswith("." + domain):
                        found.add(sub)
    except Exception:
        pass

    try:
        response = requests.get(
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            headers=HEADERS,
            timeout=TIMEOUT
        )

        if response.ok and "error" not in response.text.lower():
            for line in response.text.splitlines():
                sub = line.split(",")[0].strip().lower()
                if sub == domain or sub.endswith("." + domain):
                    found.add(sub)
    except Exception:
        pass

    found.add(domain)
    return sorted(found)


def resolve_ips(host):
    ips = set()

    try:
        for item in socket.getaddrinfo(host, None):
            ips.add(item[4][0])
    except Exception:
        pass

    return sorted(ips)


def is_cloudflare(ip):
    return any(ip.startswith(prefix) for prefix in CLOUDFLARE_NETS)


def get_ssl(host):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                cert = secure.getpeercert()
                return {
                    "valid": True,
                    "expires": cert.get("notAfter")
                }
    except Exception:
        return {"valid": False, "expires": None}


def extract_phones(text):
    results = set()

    for match in phonenumbers.PhoneNumberMatcher(text, None):
        number = match.number
        if phonenumbers.is_possible_number(number):
            results.add(
                phonenumbers.format_number(
                    number,
                    phonenumbers.PhoneNumberFormat.E164
                )
            )

    return sorted(results)


def inspect_website(domain):
    result = {
        "domain": domain,
        "url": None,
        "status": None,
        "title": None,
        "server": None,
        "technologies": [],
        "ips": [],
        "phones": [],
        "emails": [],
        "social": [],
        "javascript": [],
        "security_headers_missing": [],
        "ssl_valid": False,
        "cloudflare": False,
        "error": None
    }

    result["ips"] = resolve_ips(domain)
    result["cloudflare"] = any(
        is_cloudflare(ip) for ip in result["ips"]
    )

    url = "https://" + domain

    try:
        response = requests.get(
            url,
            headers=HEADERS,
            timeout=TIMEOUT,
            allow_redirects=True
        )
    except requests.RequestException:
        url = "http://" + domain
        try:
            response = requests.get(
                url,
                headers=HEADERS,
                timeout=TIMEOUT,
                allow_redirects=True
            )
        except requests.RequestException as exc:
            result["error"] = str(exc)
            return result

    result["url"] = response.url
    result["status"] = response.status_code
    result["server"] = response.headers.get("Server")

    result["ssl_valid"] = (
        get_ssl(domain)["valid"]
        if response.url.startswith("https://")
        else False
    )

    soup = BeautifulSoup(response.text, "html.parser")

    if soup.title:
        result["title"] = soup.title.get_text(" ", strip=True)

    text = soup.get_text(" ", strip=True)

    result["phones"] = extract_phones(text)

    result["emails"] = sorted(set(re.findall(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        response.text
    )))

    social_domains = [
        "facebook.com", "instagram.com", "twitter.com",
        "x.com", "linkedin.com", "youtube.com",
        "tiktok.com", "github.com"
    ]

    for link in soup.find_all("a", href=True):
        href = link["href"]
        for social in social_domains:
            if social in href.lower():
                result["social"].append(href)
                break

    result["social"] = sorted(set(result["social"]))

    for script in soup.find_all("script", src=True):
        result["javascript"].append(
            urljoin(response.url, script["src"])
        )

    result["javascript"] = sorted(set(result["javascript"]))

    tech_checks = {
        "WordPress": ["wp-content", "wp-includes"],
        "Drupal": ["drupal"],
        "Joomla": ["joomla"],
        "React": ["react"],
        "Vue": ["vue"],
        "Angular": ["ng-version"],
        "jQuery": ["jquery"]
    }

    page_lower = response.text.lower()

    for tech, signatures in tech_checks.items():
        if any(signature in page_lower for signature in signatures):
            result["technologies"].append(tech)

    security_headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy"
    ]

    result["security_headers_missing"] = [
        header for header in security_headers
        if header not in response.headers
    ]

    return result


def get_historical_ips(domain):
    candidates = set()

    try:
        response = requests.get(
            "https://otx.alienvault.com/api/v1/indicators/domain/"
            + domain + "/passive_dns",
            headers=HEADERS,
            timeout=TIMEOUT
        )

        if response.ok:
            for item in response.json().get("passive_dns", []):
                ip = item.get("address")
                if ip:
                    candidates.add(ip)
    except Exception:
        pass

    return sorted(candidates)


def main():
    parser = argparse.ArgumentParser(
        description="Passive Web Reconnaissance Tool"
    )
    parser.add_argument("domain", help="Target domain")
    parser.add_argument(
        "-o", "--output",
        default="web_recon_report.json",
        help="JSON output file"
    )
    args = parser.parse_args()

    try:
        domain = valid_domain(args.domain)
    except ValueError as exc:
        print(f"[!] {exc}")
        return

    print(f"\n[+] Target: {domain}")
    print("[+] Discovering subdomains...")

    subdomains = discover_subdomains(domain)

    print("[+] Enumerating DNS...")
    dns_data = get_dns(domain)

    print("[+] Inspecting website...")
    website = inspect_website(domain)

    print("[+] Checking historical DNS...")
    historical_ips = get_historical_ips(domain)

    all_ips = set(website["ips"])
    all_ips.update(historical_ips)

    candidate_ips = sorted(
        ip for ip in all_ips if not is_cloudflare(ip)
    )

    cloudflare_detected = (
        website["cloudflare"]
        or any(is_cloudflare(ip) for ip in dns_data.get("A", []))
    )

    report = {
        "target": domain,
        "date": now(),
        "subdomains": subdomains,
        "dns": dns_data,
        "cloudflare": {
            "detected": cloudflare_detected,
            "candidate_ips": candidate_ips
        },
        "website": website
    }

    with open(args.output, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)

    print("\n[+] Recon completed")
    print(f"[+] Subdomains: {len(subdomains)}")
    print(f"[+] Candidate IPs: {len(candidate_ips)}")
    print(f"[+] Cloudflare: {cloudflare_detected}")
    print(f"[+] Report saved: {args.output}")


if __name__ == "__main__":
    main()
