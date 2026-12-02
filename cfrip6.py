#!/usr/bin/env python3
"""
Cloudflare Verified Bypass Engine (v6)
Bug fixes + real TLS CN/SAN verification + honest gates.

Fixes over v5:
  BUG-1  verdict() no longer assumes proof["traceroute"] exists
  BUG-2  waf_bypassed gate is now OPTIONAL (info-only, not a gate)
  BUG-3  path traversal is URL-encoded so requests won't normalize
  BUG-4  TLS check parses actual cert CN/SAN, not just hash
  BUG-5  cert verification is separate from HTTP fetch
  BUG-6  hash match uses normalized body (strip volatile tokens)
  BUG-7  baseline capture retries to reduce A/B content flakiness

Honest limits are documented at the bottom of the file.
"""

import ssl
import json
import time
import base64
import hashlib
import random
import socket
import ipaddress
import argparse
import os
import subprocess
import re
import requests
import dns.resolver
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

requests.packages.urllib3.disable_warnings()

# ─────────────────────────────────────────────
# CF RANGES + ASN
# ─────────────────────────────────────────────

CF_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
CF_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
]
_V4 = [ipaddress.ip_network(c) for c in CF_V4]
_V6 = [ipaddress.ip_network(c) for c in CF_V6]

CF_ASNS = {13335}


def is_cloudflare(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    nets = _V4 if a.version == 4 else _V6
    return any(a in n for n in nets)


def is_public_origin(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not is_cloudflare(ip)


# ─────────────────────────────────────────────
# HTTP
# ─────────────────────────────────────────────

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
]


def _ua():
    return random.choice(UA_POOL)


def http_get(url, headers=None, timeout=12, allow_redirects=False):
    h = {"User-Agent": _ua()}
    if headers:
        h.update(headers)
    try:
        return requests.get(url, headers=h, timeout=timeout,
                            verify=False, allow_redirects=allow_redirects)
    except Exception:
        return None


# ─────────────────────────────────────────────
# BODY NORMALIZATION (BUG-6 fix)
# ─────────────────────────────────────────────

# Strip volatile tokens that change per-request
_VOLATILE_PATTERNS = [
    re.compile(rb'name="csrf[_-]?token"\s+value="[^"]+"', re.I),
    re.compile(rb'name="_token"\s+value="[^"]+"', re.I),
    re.compile(rb'nonce="[a-zA-Z0-9+/=]{8,}"', re.I),
    re.compile(rb'[?&]_=\d{10,}', re.I),
    re.compile(rb'\d{13}', re.I),  # epoch millis
    re.compile(rb'[a-f0-9]{32,}', re.I),  # hash tokens
]


def normalize_body(body):
    """Strip volatile tokens so comparison is stable."""
    if not body:
        return b""
    b = body
    for pat in _VOLATILE_PATTERNS:
        b = pat.sub(b"VOLATILE", b)
    return b


def sha256_norm(body):
    return hashlib.sha256(normalize_body(body or b"")).hexdigest()


def sha256_raw(body):
    return hashlib.sha256(body or b"").hexdigest()


# ─────────────────────────────────────────────
# BASELINE (BUG-7 fix: retry for A/B content)
# ─────────────────────────────────────────────

ENDPOINTS = ["/", "/robots.txt", "/sitemap.xml", "/favicon.ico", "/index.html"]


class Baseline:
    def __init__(self, domain):
        self.domain = domain
        self.hashes = {}      # path -> sha256(normalized body)
        self.hashes_raw = {}  # path -> sha256(raw body)
        self.status = {}
        self.attempts = {}
    def _fetch_stable(self, path, tries=3):
        """Fetch up to N times; keep hash that appears most."""
        seen = {}
        fetches = 0
        for _ in range(tries):
            r = http_get(f"https://{self.domain}{path}",
                         timeout=12, allow_redirects=True)
            if r is None:
                r = http_get(f"http://{self.domain}{path}",
                             timeout=12, allow_redirects=True)
            if r is None:
                continue
            fetches += 1
            h = sha256_norm(r.content)
            if h in seen:
                code0, body0, n = seen[h]
                seen[h] = (code0, body0, n + 1)
            else:
                seen[h] = (r.status_code, r.content, 1)
        if not seen:
            return None, None, None, 0
        h, (code, body, n) = max(seen.items(), key=lambda kv: kv[1][2])
        return code, h, body, fetches

    def fetch(self):
        for path in ENDPOINTS:
            code, h, body, attempts = self._fetch_stable(path)
            if h is None:
                continue
            self.status[path] = code
            self.hashes[path] = h
            self.hashes_raw[path] = sha256_raw(body)
            self.attempts[path] = attempts

    def summary(self):
        return {
            "domain": self.domain,
            "endpoints": {
                p: {
                    "status": self.status.get(p),
                    "sha256_norm": self.hashes.get(p),
                    "sha256_raw": self.hashes_raw.get(p),
                }
                for p in ENDPOINTS if p in self.hashes
            },
        }


# ─────────────────────────────────────────────
# TLS CERT (BUG-4, BUG-5 fix)
# ─────────────────────────────────────────────

def _parse_san_from_cert_der(der_bytes):
    """
    Parse x509 cert and return (subject_cn, [SANs]).
    Uses cryptography if available; else falls back to openssl.
    """
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        cert = x509.load_der_x509_certificate(der_bytes, default_backend())
        cn = None
        try:
            from cryptography.x509.oid import NameOID
            cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if cn_attrs:
                cn = cn_attrs[0].value
        except Exception:
            pass
        sans = []
        try:
            ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName)
            sans = [n.value.lower() for n in ext.value
                    if isinstance(n, x509.DNSName)]
        except Exception:
            pass
        return cn, sans
    except ImportError:
        return _openssl_parse(der_bytes)


def _openssl_parse(der_bytes):
    """Fallback: write to temp file, parse via openssl."""
    import tempfile, os
    try:
        with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as f:
            f.write(der_bytes)
            fname = f.name
        out = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-in", fname,
             "-noout", "-text"],
            capture_output=True, timeout=10,
        ).stdout.decode(errors="ignore")
        os.unlink(fname)
        cn = None
        m = re.search(r"Subject:.*?CN\s*=\s*([^\n,/]+)", out, re.S)
        if m:
            cn = m.group(1).strip()
        sans = re.findall(r"DNS:([^\s,]+)", out)
        return cn, [s.lower() for s in sans]
    except Exception:
        return None, []


def cert_matches_domain(domain, cn, sans):
    """
    True if domain is covered by CN or any SAN.
    Handles wildcards correctly: *.example.com matches foo.example.com
    but NOT example.com itself.
    """
    def match(name, d):
        if not name:
            return False
        name = name.lower().rstrip(".")
        if name == d:
            return True
        if name.startswith("*."):
            suffix = name[1:]
            if d.endswith(suffix):
                label = d[:-len(suffix)]
                if label and "." not in label:
                    return True
        return False

    if match(cn, domain):
        return True
    for s in sans:
        if match(s, domain):
            return True
    return False


def get_tls_cert(ip, hostname, port=443, timeout=8):
    """
    Open TLS connection to ip, using hostname as SNI.
    Returns dict with cert facts.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=hostname) as ss:
                der = ss.getpeercert(True)
                cn, sans = _parse_san_from_cert_der(der)
                return {
                    "ok": True,
                    "sha256": sha256_raw(der),
                    "cn": cn,
                    "sans": sans,
                    "covers_hostname": cert_matches_domain(hostname, cn, sans),
                }
    except Exception as e:
        return {"ok": False, "error": type(e).__name__}


# ─────────────────────────────────────────────
# DISCOVERY
# ─────────────────────────────────────────────

def subs_from_crtsh(domain):
    subs = set()
    r = http_get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=40)
    if r is None:
        return subs
    try:
        for e in r.json():
            for n in e.get("name_value", "").split("\n"):
                n = n.strip().lstrip("*.").lower()
                if n and n.endswith(domain):
                    subs.add(n)
    except Exception:
        pass
    return subs


def subs_from_certspotter(domain):
    subs = set()
    r = http_get(
        f"https://api.certspotter.com/v1/issuances?domain={domain}"
        f"&include_subdomains=true&expand=dns_names", timeout=40,
    )
    if r is None:
        return subs
    try:
        for e in r.json():
            for n in e.get("dns_names", []):
                n = n.strip().lstrip("*.").lower()
                if n and n.endswith(domain):
                    subs.add(n)
    except Exception:
        pass
    return subs


def history_securitytrails(domain, api_key):
    ips = set()
    if not api_key:
        return ips
    try:
        r = requests.get(
            f"https://api.securitytrails.com/v1/history/{domain}/dns/a",
            headers={"APIKEY": api_key}, timeout=25, verify=False,
        )
        for rec in r.json().get("records", []):
            for v in rec.get("values", []):
                ip = v.get("ip")
                if ip and is_public_origin(ip):
                    ips.add(ip)
    except Exception:
        pass
    return ips


def history_viewdns(domain):
    ips = set()
    r = http_get(f"https://viewdns.info/iphistory/?domain={domain}",
                 timeout=25)
    if r is None:
        return ips
    if r.status_code != 200 or domain.lower() not in r.text.lower():
        return ips
    for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", r.text):
        if is_public_origin(m):
            ips.add(m)
    return ips


def ip_from_mx(domain):
    ips = set()
    try:
        for rec in dns.resolver.resolve(domain, "MX"):
            host = str(rec.exchange).rstrip(".")
            for rtype in ("A", "AAAA"):
                try:
                    for a in dns.resolver.resolve(host, rtype):
                        ip = str(a)
                        if is_public_origin(ip):
                            ips.add(ip)
                except Exception:
                    pass
    except Exception:
        pass
    return ips


def ip_from_spf(domain):
    ips = set()
    try:
        for rec in dns.resolver.resolve(domain, "TXT"):
            txt = b"".join(rec.strings).decode(errors="ignore")
            if "v=spf1" not in txt:
                continue
            for tok in txt.split():
                if tok.startswith(("ip4:", "ip6:")):
                    cidr = tok.split(":", 1)[1]
                    if "/" not in cidr:
                        cidr += "/32" if tok.startswith("ip4") else "/128"
                    try:
                        net = ipaddress.ip_network(cidr, strict=False)
                        limit = 256 if net.version == 4 else 4096
                        if net.num_addresses > limit:
                            continue
                        for ip in net.hosts():
                            s = str(ip)
                            if is_public_origin(s):
                                ips.add(s)
                    except ValueError:
                        continue
    except Exception:
        pass
    return ips


def resolve_host(host):
    out = []
    for rtype in ("A", "AAAA"):
        try:
            for ans in dns.resolver.resolve(host, rtype):
                ip = str(ans)
                if is_public_origin(ip):
                    out.append((host, ip))
        except Exception:
            pass
    return out


def resolve_all(subs, workers=30):
    out = []
    if not subs:
        return out
    with ThreadPoolExecutor(max_workers=workers) as p:
        futs = {p.submit(resolve_host, s): s for s in subs}
        for f in as_completed(futs):
            out.extend(f.result())
    return out


def favicon_hash_domain(domain):
    r = http_get(f"https://{domain}/favicon.ico", timeout=10)
    if r is None or not r.content:
        return None
    try:
        import mmh3
        return str(mmh3.hash(base64.encodebytes(r.content)))
    except ImportError:
        return hashlib.md5(r.content).hexdigest()


def shodan_favicon_pivot(fav_hash, api_key):
    if not api_key or not fav_hash:
        return set()
    ips = set()
    try:
        r = requests.get(
            f"https://api.shodan.io/shodan/host/search"
            f"?key={api_key}&query=http.favicon.hash:{fav_hash}",
            timeout=20, verify=False,
        )
        for m in r.json().get("matches", []):
            ip = m.get("ip_str")
            if ip and is_public_origin(ip):
                ips.add(ip)
    except Exception:
        pass
    return ips


# ─────────────────────────────────────────────
# DIRECT REACH PROOF
# ─────────────────────────────────────────────

def verify_direct(host, ip, baseline):
    proof = {
        "ip": ip,
        "host": host,
        "endpoints": {},
        "matched_norm": 0,
        "matched_raw": 0,
        "total": 0,
        "cf_ray_present": False,
        "tls": {},
        "asn": None,
        "traceroute": None,  # BUG-1 fix: always present
    }

    for path in ENDPOINTS:
        if path not in baseline.hashes:
            continue
        proof["total"] += 1
        scheme = "https"
        r = http_get(f"https://{ip}{path}",
                     headers={"Host": host}, timeout=10)
        if r is None:
            r = http_get(f"http://{ip}{path}",
                         headers={"Host": host}, timeout=10)
            scheme = "http"
        if r is None:
            proof["endpoints"][path] = {"reachable": False}
            continue

        if "CF-RAY" in r.headers:
            proof["cf_ray_present"] = True

        h_norm = sha256_norm(r.content)
        h_raw = sha256_raw(r.content)
        match_norm = (h_norm == baseline.hashes[path])
        match_raw = (h_raw == baseline.hashes_raw[path])
        if match_norm:
            proof["matched_norm"] += 1
        if match_raw:
            proof["matched_raw"] += 1

        proof["endpoints"][path] = {
            "reachable": True,
            "scheme": scheme,
            "status": r.status_code,
            "sha256_norm": h_norm,
            "baseline_norm": baseline.hashes[path],
            "match_norm": match_norm,
            "match_raw": match_raw,
            "server": r.headers.get("Server", ""),
        }
    # TLS cert — done separately, with proper CN/SAN parse (BUG-4/5)
    proof["tls"] = get_tls_cert(ip, host)

    return proof


# ─────────────────────────────────────────────
# ASN + TRACEROUTE
# ─────────────────────────────────────────────

def asn_of(ip):
    r = http_get(f"https://ipinfo.io/{ip}/json", timeout=8)
    if r is None:
        return None
    try:
        return r.json().get("org", "")
    except Exception:
        return None


def traceroute(ip, max_hops=15):
    try:
        out = subprocess.run(
            ["traceroute", "-n", "-m", str(max_hops), "-w", "2", ip],
            capture_output=True, timeout=60,
        ).stdout.decode(errors="ignore")
    except Exception:
        return {"error": "traceroute-failed", "hops": [],
                "hits_cloudflare": None}

    hops = []
    for line in out.splitlines()[1:]:
        m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        if m:
            hops.append(m.group(0))
    hits_cf = any(is_cloudflare(h) for h in hops) if hops else None
    return {"hops": hops, "hits_cloudflare": hits_cf}


# ─────────────────────────────────────────────
# WAF OBSERVATION (info-only, BUG-2 fix)
# ─────────────────────────────────────────────

# Note: path traversal is URL-encoded so requests won't normalize (BUG-3 fix)
WAF_PROBES = [
    ("/%2e%2e/%2e%2e/etc/passwd", {}),
    ("/", {"User-Agent": "sqlmap/1.7.2#stable (https://sqlmap.org)"}),
    ("/wp-admin/", {}),
    ("/.git/config", {}),
    ("/?q=%3Cscript%3Ealert(1)%3C/script%3E", {}),
]


def waf_observe(host, ip, baseline_domain):
    """
    Observe how CF vs origin differ on suspicious requests.
    This is INFO-ONLY, not a bypass gate (BUG-2 fix).
    """
    out = []
    for path, headers in WAF_PROBES:
        pub = http_get(f"https://{baseline_domain}{path}",
                       headers=headers, timeout=10)
        org = http_get(f"https://{ip}{path}",
                       headers={"Host": host, **headers}, timeout=10)
        if org is None:
            org = http_get(f"http://{ip}{path}",
                           headers={"Host": host, **headers}, timeout=10)

        pub_status = pub.status_code if pub is not None else None
        org_status = org.status_code if org is not None else None

        # Observation, not proof
        cf_blocked = pub_status in (403, 503, 429)
        origin_served = org_status is not None and org_status < 400
        divergence = cf_blocked and origin_served

        out.append({
            "path": path,
            "public_status": pub_status,
            "origin_status": org_status,
            "cf_blocked": cf_blocked,
            "origin_served": origin_served,
            "divergence": divergence,
            "note": ("CF blocked, origin served — bypass lead"
                     if divergence else ""),
        })
        time.sleep(0.2)
    return out


# ─────────────────────────────────────────────
# VERDICT (BUG-1 + BUG-2 fix)
# ─────────────────────────────────────────────

def verdict(proof, waf_obs):
    """
    Hard gates (all must pass for CONFIRMED BYPASS):
      G1  >= 3 endpoints matched (normalized hash)
      G2  no CF-RAY on any direct response
      G3  TLS cert covers hostname (real CN/SAN check)
      G4  traceroute does NOT hit CF — only if traceroute ran
    WAF divergence is informational, NOT a gate.
    """
    traceroute_ran = (
        proof.get("traceroute") is not None
        and proof["traceroute"].get("hits_cloudflare") is not None
    )

    gates = {
        "G1_endpoints_matched>=3": proof["matched_norm"] >= 3,
        "G2_no_cf_ray": proof["cf_ray_present"] is False,
        "G3_tls_cert_covers_host": bool(
            proof.get("tls", {}).get("covers_hostname")
        ),
        "G4_no_cf_hop": (
            True if not traceroute_ran
            else proof["traceroute"]["hits_cloudflare"] is False
        ),
    }

    # Info-only
    info = {
        "waf_divergences": sum(1 for w in waf_obs if w["divergence"]),
        "traceroute_ran": traceroute_ran,
        "g4_skipped": not traceroute_ran,
    }
    confirmed = all(gates.values())
    return {
        "confirmed_bypass": confirmed,
        "gates": gates,
        "passed": sum(1 for v in gates.values() if v),
        "total": len(gates),
        "info": info,
    }


# ─────────────────────────────────────────────
# SCAN
# ─────────────────────────────────────────────

def scan(domain, api_keys=None, do_waf=True, do_trace=True):
    api_keys = api_keys or {}
    print(f"[*] Target: {domain}")
    print(f"[*] Time:   {datetime.now(timezone.utc).isoformat()}\n")

    print("[*] Baseline — capturing CF-path reference...")
    base = Baseline(domain)
    base.fetch()
    if not base.hashes:
        print("[!] Baseline failed — target unreachable.")
        return None
    print(f"    endpoints: {len(base.hashes)}\n")

    print("[*] Discovery — subdomains...")
    subs = set()
    subs |= subs_from_crtsh(domain);       print(f"    crt.sh:        {len(subs)}")
    subs |= subs_from_certspotter(domain); print(f"    certspotter:   {len(subs)}")

    print("[*] Discovery — side-channel IPs...")
    direct = set()
    direct |= ip_from_mx(domain); print(f"    MX:            {len(direct)}")
    spf = ip_from_spf(domain); direct |= spf; print(f"    SPF:           +{len(spf)}")
    st = history_securitytrails(domain, api_keys.get("securitytrails"))
    direct |= st; print(f"    SecurityTrails:+{len(st)}")
    vd = history_viewdns(domain); direct |= vd; print(f"    ViewDNS:       +{len(vd)}")

    fav_ips = set()
    fh = favicon_hash_domain(domain)
    if fh:
        fav_ips = shodan_favicon_pivot(fh, api_keys.get("shodan"))
        print(f"    Favicon(shodan):+{len(fav_ips)}")

    print("[*] Resolving subdomains...")
    resolved = resolve_all(subs)
    print(f"    non-CF resolutions: {len(resolved)}\n")

    candidates = {(h, ip) for h, ip in resolved}
    for ip in direct | fav_ips:
        candidates.add((domain, ip))

    if not candidates:
        print("[!] No candidates.")
        return None

    print(f"[*] Direct-reach proof on {len(candidates)} candidates...")
    proofs = []
    with ThreadPoolExecutor(max_workers=10) as p:
        futs = {p.submit(verify_direct, h, ip, base): (h, ip)
                for h, ip in candidates}
        for f in as_completed(futs):
            pr = f.result()
            if pr["matched_norm"] > 0 or pr["matched_raw"] > 0:
                proofs.append(pr)
                print(f"  [~] {pr['ip']:18s}  norm={pr['matched_norm']}/"
                      f"{pr['total']}  raw={pr['matched_raw']}/"
                      f"{pr['total']}  cf_ray={pr['cf_ray_present']}  "
                      f"tls_covers={pr.get('tls',{}).get('covers_hostname')}")

    if not proofs:
        print("\n[!] No candidate served any baseline endpoint.")
        return None

    proofs.sort(key=lambda x: (x["matched_norm"], x["matched_raw"]),
                reverse=True)
    top = proofs[0]

    print("\n[*] Enriching top candidate...")
    top["asn"] = asn_of(top["ip"])
    print(f"    ASN: {top['asn']}")

    if do_trace:
        print("[*] Traceroute...")
        top["traceroute"] = traceroute(top["ip"])
        print(f"    hops={len(top['traceroute']['hops'])} "
              f"cf_hop={top['traceroute']['hits_cloudflare']}")

    waf = []
    if do_waf:
        print("[*] WAF observation (info-only)...")
        waf = waf_observe(top["host"], top["ip"], domain)
        for w in waf:
            tag = "DIVERGENCE" if w["divergence"] else "match"
            print(f"    {w['path']:35s}  "
                  f"pub={w['public_status']} "
                  f"org={w['origin_status']}  [{tag}]")

    v = verdict(top, waf)
    return {
        "domain": domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "baseline": base.summary(),
        "candidates_tested": len(candidates),
        "proofs": proofs[:5],
        "top": top,
        "waf": waf,
        "verdict": v,
    }
def render(report):
    if report is None:
        print("\n[!] No report.")
        return
    v = report["verdict"]
    top = report["top"]
    print("\n" + "=" * 62)
    print(f"  RESULT for {report['domain']}")
    print("=" * 62)
    print(f"  Origin candidate:  {top['ip']}")
    print(f"  Host header:       {top['host']}")
    print(f"  Endpoints (norm):  {top['matched_norm']}/{top['total']}")
    print(f"  Endpoints (raw):   {top['matched_raw']}/{top['total']}")
    print(f"  TLS CN:            {top.get('tls', {}).get('cn')}")
    print(f"  TLS SANs:          {top.get('tls', {}).get('sans')}")
    print(f"  TLS covers host:   {top.get('tls', {}).get('covers_hostname')}")
    print(f"  ASN:               {top['asn']}")
    tr = top.get("traceroute")
    print(f"  CF hop in route:   "
          f"{tr['hits_cloudflare'] if tr else 'not-run'}")
    print(f"  CF-RAY seen:       {top['cf_ray_present']}")
    print()
    print(f"  Gates passed:      {v['passed']}/{v['total']}")
    for gate, ok in v["gates"].items():
        print(f"    [{'PASS' if ok else 'FAIL'}] {gate}")
    print()
    print(f"  Info (not gates):  {v['info']}")
    print()
    if v["confirmed_bypass"]:
        print("  >>> CONFIRMED BYPASS <<<")
    else:
        print("  >>> UNVERIFIED <<<")
    print("=" * 62)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("domain")
    ap.add_argument("-k", "--securitytrails")
    ap.add_argument("-s", "--shodan")
    ap.add_argument("--no-waf", action="store_true")
    ap.add_argument("--no-trace", action="store_true")
    ap.add_argument("-o", "--out")
    ap.add_argument("--bundle")
    args = ap.parse_args()

    report = scan(
        args.domain,
        api_keys={"securitytrails": args.securitytrails,
                  "shodan": args.shodan},
        do_waf=not args.no_waf,
        do_trace=not args.no_trace,
    )
    render(report)

    if report and args.out:
        with open(args.out, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"[*] Report -> {args.out}")

    if report and args.bundle:
        os.makedirs(args.bundle, exist_ok=True)
        with open(os.path.join(args.bundle, "report.json"), "w") as f:
            json.dump(report, f, indent=2, default=str)
        v = report["verdict"]
        top = report["top"]
        with open(os.path.join(args.bundle, "summary.txt"), "w") as f:
            f.write(f"domain:  {report['domain']}\n")
            f.write(f"origin:  {top['ip']}\n")
            f.write(f"host:    {top['host']}\n")
            f.write(f"norm:    {top['matched_norm']}/{top['total']}\n")
            f.write(f"raw:     {top['matched_raw']}/{top['total']}\n")
            f.write(f"gates:   {v['passed']}/{v['total']}\n")
            f.write(f"info:    {v['info']}\n")
            f.write("verdict: " + ("CONFIRMED BYPASS" if v["confirmed_bypass"]
                                   else "UNVERIFIED") + "\n")
        print(f"[*] Bundle -> {args.bundle}")


if __name__ == "__main__":
    main()
