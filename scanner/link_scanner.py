"""
scanner/link_scanner.py
Scans URLs using VirusTotal API + local heuristics.
Falls back gracefully if no API key or rate limit hit.
"""

import re
import time
import hashlib

import config

try:
    import vt
    VT_AVAILABLE = True
except ImportError:
    VT_AVAILABLE = False
    print("[LinkScanner] vt-py not installed. Run: pip install vt-py")


SUSPICIOUS_TLD = {".xyz", ".top", ".click", ".work", ".loan",
                  ".win", ".gq", ".cf", ".tk", ".ml"}

KNOWN_BAD_KEYWORDS = [
    "secure-login", "account-verify", "bank-update",
    "paypa1", "g00gle", "arnazon", "micros0ft", "apple-id-verify",
    "password-reset-secure",
]


# ── heuristic check (no API needed) ──────────────────────────────────────────

def heuristic_check(url: str) -> dict:
    """Quick local check without any API call."""
    flags = []
    url_lower = url.lower()

    # Typosquatting keywords
    for kw in KNOWN_BAD_KEYWORDS:
        if kw in url_lower:
            flags.append(f"Typosquatting keyword: '{kw}'")

    # Suspicious TLD
    try:
        domain = re.sub(r'https?://', '', url).split('/')[0]
        for tld in SUSPICIOUS_TLD:
            if domain.endswith(tld):
                flags.append(f"Suspicious TLD: {tld}")
    except Exception:
        pass

    # IP address instead of domain
    if re.search(r'https?://\d{1,3}(\.\d{1,3}){3}', url):
        flags.append("IP address used instead of domain name")

    # Excessive subdomains
    try:
        domain_part = re.sub(r'https?://', '', url).split('/')[0]
        if domain_part.count('.') > 3:
            flags.append("Excessive subdomains (possible deception)")
    except Exception:
        pass

    # Very long URL
    if len(url) > 200:
        flags.append("Unusually long URL")

    risk = "SAFE"
    if len(flags) >= 2:
        risk = "DANGEROUS"
    elif len(flags) == 1:
        risk = "SUSPICIOUS"

    return {
        "url":       url,
        "source":    "heuristic",
        "risk":      risk,
        "flags":     flags,
        "malicious": 0,
        "suspicious": len(flags),
    }


# ── VirusTotal scan ───────────────────────────────────────────────────────────

def vt_scan_url(client, url: str) -> dict:
    """Scan a URL via VirusTotal API v3."""
    try:
        url_id  = vt.url_id(url)
        url_obj = client.get_object(f"/urls/{url_id}")
        stats   = url_obj.last_analysis_stats

        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())

        if malicious > 0:
            risk = "DANGEROUS"
        elif suspicious > 0:
            risk = "SUSPICIOUS"
        else:
            risk = "SAFE"

        return {
            "url":        url,
            "source":     "virustotal",
            "risk":       risk,
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total,
            "flags":      [f"Detected by {malicious} engine(s)"] if malicious else [],
        }

    except Exception as e:
        err = str(e)
        if "NotFoundError" in err:
            # Submit for first-time scan
            try:
                client.scan_url(url)
                return {
                    "url": url, "source": "virustotal",
                    "risk": "UNKNOWN", "malicious": 0,
                    "suspicious": 0, "flags": ["Submitted for scan — check later"],
                }
            except Exception:
                pass
        return {
            "url": url, "source": "virustotal_error",
            "risk": "UNKNOWN", "malicious": 0,
            "suspicious": 0, "flags": [f"VT error: {err[:80]}"],
        }


# ── main scan function ────────────────────────────────────────────────────────

def scan_links(urls: list) -> list:
    """
    Scan a list of URLs.
    Uses VirusTotal if API key is configured, plus heuristics always.
    Returns list of result dicts.
    """
    if not urls:
        return []

    results     = []
    use_vt      = VT_AVAILABLE and bool(config.VIRUSTOTAL_API_KEY)
    vt_client   = vt.Client(config.VIRUSTOTAL_API_KEY) if use_vt else None

    print(f"[LinkScanner] Scanning {len(urls)} URL(s). VT API: {'yes' if use_vt else 'no (heuristics only)'}")

    for i, url in enumerate(urls):
        # Always run heuristics
        h_result = heuristic_check(url)

        if use_vt:
            vt_result = vt_scan_url(vt_client, url)
            # Merge — take worst risk level
            order = {"DANGEROUS": 3, "SUSPICIOUS": 2, "UNKNOWN": 1, "SAFE": 0}
            if order.get(vt_result["risk"], 0) >= order.get(h_result["risk"], 0):
                combined = vt_result
                combined["flags"] = list(set(vt_result["flags"] + h_result["flags"]))
            else:
                combined = h_result
                combined["flags"] = list(set(h_result["flags"] + vt_result["flags"]))
                combined["malicious"] = vt_result["malicious"]
            results.append(combined)

            if i < len(urls) - 1:
                time.sleep(config.VT_SLEEP_SECONDS)
        else:
            results.append(h_result)

    if vt_client:
        vt_client.close()

    dangerous  = sum(1 for r in results if r["risk"] == "DANGEROUS")
    suspicious = sum(1 for r in results if r["risk"] == "SUSPICIOUS")
    print(f"[LinkScanner] Done. Dangerous: {dangerous}, Suspicious: {suspicious}")
    return results
