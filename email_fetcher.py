"""
email_fetcher.py
Connects to Gmail (or any IMAP server) and fetches emails with
full content, links, and attachments.
"""

import imaplib
import email
import os
import re
from email.header import decode_header
from email.utils import parseaddr
from datetime import datetime

import config


# ── helpers ──────────────────────────────────────────────────────────────────

def _decode_str(value):
    """Decode an encoded email header string."""
    if value is None:
        return ""
    parts = decode_header(value)
    decoded = []
    for part, charset in parts:
        if isinstance(part, bytes):
            decoded.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            decoded.append(str(part))
    return " ".join(decoded)


def _extract_urls(text):
    """Extract all URLs from plain text."""
    url_pattern = re.compile(
        r'https?://[^\s<>"\')\]]+', re.IGNORECASE
    )
    return list(set(url_pattern.findall(text or "")))


def _extract_urls_from_html(html):
    """Extract href URLs from HTML body."""
    pattern = re.compile(r'href=["\']?(https?://[^\s"\'<>]+)', re.IGNORECASE)
    return list(set(pattern.findall(html or "")))


def _get_body(msg):
    """Return (plain_text, html_text) tuple from an email message."""
    plain, html = "", ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype   = part.get_content_type()
            dispose = str(part.get("Content-Disposition", ""))
            if "attachment" in dispose:
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            text    = payload.decode(charset, errors="replace")
            if ctype == "text/plain":
                plain += text
            elif ctype == "text/html":
                html += text
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            plain   = payload.decode(charset, errors="replace")
    return plain, html


def _save_attachments(msg, save_dir):
    """Download attachments to save_dir, return list of saved paths."""
    saved = []
    for part in msg.walk():
        dispose = str(part.get("Content-Disposition", ""))
        if "attachment" not in dispose:
            continue
        filename = part.get_filename()
        if not filename:
            continue
        filename = _decode_str(filename)
        safe_name = re.sub(r'[^\w\.\-]', '_', filename)
        filepath  = os.path.join(save_dir, safe_name)
        payload   = part.get_payload(decode=True)
        if payload:
            with open(filepath, "wb") as f:
                f.write(payload)
            saved.append(filepath)
    return saved


# ── main fetch function ───────────────────────────────────────────────────────

def fetch_emails(max_count=None, unread_only=True):
    """
    Connect to IMAP and fetch emails.

    Returns a list of dicts:
    {
        "uid":          str,
        "date":         str,
        "from_name":    str,
        "from_email":   str,
        "subject":      str,
        "body_plain":   str,
        "body_html":    str,
        "urls":         [str, ...],
        "attachments":  [str, ...],   # local file paths
    }
    """
    max_count = max_count or config.MAX_EMAILS
    results   = []

    print(f"[Fetcher] Connecting to {config.IMAP_SERVER}...")
    try:
        mail = imaplib.IMAP4_SSL(config.IMAP_SERVER, config.IMAP_PORT)
        mail.login(config.EMAIL_ADDRESS, config.EMAIL_PASSWORD)
        mail.select(config.SCAN_FOLDER)
        print(f"[Fetcher] Connected. Scanning folder: {config.SCAN_FOLDER}")
    except imaplib.IMAP4.error as e:
        print(f"[Fetcher] Login failed: {e}")
        return []

    search_criteria = 'UNSEEN' if unread_only else 'ALL'
    status, uids    = mail.search(None, search_criteria)
    if status != "OK":
        print("[Fetcher] Search failed.")
        mail.logout()
        return []

    uid_list = uids[0].split()
    uid_list = uid_list[-max_count:]   # latest N emails
    print(f"[Fetcher] Found {len(uid_list)} email(s) to scan.")

    for uid in uid_list:
        _, data = mail.fetch(uid, "(RFC822)")
        for response in data:
            if not isinstance(response, tuple):
                continue
            msg = email.message_from_bytes(response[1])

            subject  = _decode_str(msg.get("Subject", "(no subject)"))
            from_raw = msg.get("From", "")
            from_name, from_email = parseaddr(from_raw)
            date_raw = msg.get("Date", "")
            try:
                date_str = str(datetime.strptime(
                    date_raw[:25].strip(), "%a, %d %b %Y %H:%M:%S"
                ))
            except Exception:
                date_str = date_raw[:30]

            plain, html = _get_body(msg)

            # Collect URLs from both body and HTML
            urls = list(set(
                _extract_urls(plain) + _extract_urls_from_html(html)
            ))

            # Save attachments locally
            attachments = _save_attachments(msg, config.TEMP_ATTACHMENTS_DIR)

            email_data = {
                "uid":         uid.decode(),
                "date":        date_str,
                "from_name":   from_name,
                "from_email":  from_email,
                "subject":     subject,
                "body_plain":  plain[:3000],   # limit for display
                "body_html":   html[:3000],
                "urls":        urls,
                "attachments": attachments,
            }
            results.append(email_data)
            print(f"  [+] {from_email}: {subject} ({len(urls)} URLs, {len(attachments)} attachments)")

    mail.logout()
    print(f"[Fetcher] Done. {len(results)} email(s) fetched.")
    return results


# ── quick test ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    emails = fetch_emails(max_count=5)
    for e in emails:
        print(f"\nFrom: {e['from_email']}")
        print(f"Subject: {e['subject']}")
        print(f"URLs found: {len(e['urls'])}")
        print(f"Attachments: {e['attachments']}")
