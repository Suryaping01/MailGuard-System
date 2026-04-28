"""
scanner/content_analyzer.py
Analyses email body text for phishing keywords and suspicious patterns.
"""

import re
import config


SHORTENED_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co",
    "buff.ly", "is.gd", "cli.gs", "yfrog.com", "migre.me",
    "ff.im", "tiny.cc", "url4.eu", "twit.ac", "su.pr",
    "cutt.ly", "rb.gy", "short.io",
}


def analyze_content(email_data: dict) -> dict:
    """
    Scan email text content for suspicious patterns.

    Returns:
    {
        "keyword_hits":    [str, ...],
        "score":           int,          # 0-100
        "risk_level":      str,          # SAFE / SUSPICIOUS / DANGEROUS
        "shortened_urls":  [str, ...],
        "has_html_hidden": bool,
        "notes":           [str, ...],
    }
    """
    text    = (email_data.get("body_plain") or "").lower()
    html    = (email_data.get("body_html")  or "").lower()
    urls    = email_data.get("urls", [])
    subject = (email_data.get("subject") or "").lower()

    keyword_hits  = []
    notes         = []
    score         = 0

    # ── keyword scan ────────────────────────────────────────────────────
    for kw in config.PHISHING_KEYWORDS:
        if kw.lower() in text or kw.lower() in subject:
            keyword_hits.append(kw)

    if keyword_hits:
        score += min(40, len(keyword_hits) * 8)
        notes.append(f"Phishing keywords found: {', '.join(keyword_hits[:5])}")

    # ── ALL CAPS subject ─────────────────────────────────────────────────
    subj_raw = email_data.get("subject", "")
    if subj_raw and subj_raw == subj_raw.upper() and len(subj_raw) > 5:
        score += 10
        notes.append("Subject is ALL CAPS (common spam pattern).")

    # ── shortened URLs ───────────────────────────────────────────────────
    shortened = []
    for url in urls:
        try:
            domain = re.sub(r'https?://', '', url).split('/')[0].lower()
            if domain in SHORTENED_DOMAINS:
                shortened.append(url)
        except Exception:
            pass

    if shortened:
        score += min(20, len(shortened) * 10)
        notes.append(f"Shortened/redirect URL(s) detected: {len(shortened)}")

    # ── hidden/invisible text in HTML ───────────────────────────────────
    hidden_patterns = [
        r'display\s*:\s*none',
        r'visibility\s*:\s*hidden',
        r'font-size\s*:\s*0',
        r'opacity\s*:\s*0',
        r'color\s*:\s*#fff',
        r'color\s*:\s*white',
    ]
    has_html_hidden = any(re.search(p, html) for p in hidden_patterns)
    if has_html_hidden:
        score += 15
        notes.append("Hidden/invisible HTML text detected (common spam trick).")

    # ── mismatched link text ──────────────────────────────────────────────
    link_text_pattern = re.compile(r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>([^<]+)<', re.I)
    for href, label in link_text_pattern.findall(html):
        label_clean = label.strip().lower()
        if label_clean.startswith("http") and label_clean not in href.lower():
            score += 10
            notes.append("Mismatched link display vs actual URL detected.")
            break

    # ── risk level ───────────────────────────────────────────────────────
    score = min(100, score)
    if score >= 60:
        risk_level = "DANGEROUS"
    elif score >= 30:
        risk_level = "SUSPICIOUS"
    else:
        risk_level = "SAFE"

    return {
        "keyword_hits":    keyword_hits,
        "score":           score,
        "risk_level":      risk_level,
        "shortened_urls":  shortened,
        "has_html_hidden": has_html_hidden,
        "notes":           notes,
    }
