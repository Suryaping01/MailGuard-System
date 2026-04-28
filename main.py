"""
main.py
MailGuard Scanner — main entry point.
Runs the full pipeline: fetch → scan → report.
"""

import os
import sys
import argparse
from datetime import datetime

import config
from email_fetcher import fetch_emails
from scanner.content_analyzer import analyze_content
from scanner.link_scanner import scan_links
from scanner.attachment_scanner import scan_attachments
from report_generator import generate_pdf_report


def compute_overall_risk(content_res, link_results, attach_results):
    """Determine the worst risk level across all scan components."""
    order  = {"DANGEROUS": 3, "SUSPICIOUS": 2, "UNKNOWN": 1, "SAFE": 0}
    levels = []

    levels.append(content_res.get("risk_level", "SAFE"))
    for lr in link_results:
        levels.append(lr.get("risk", "SAFE"))
    for ar in attach_results:
        levels.append(ar.get("risk", "SAFE"))

    return max(levels, key=lambda r: order.get(r, 0)) if levels else "SAFE"


def run_scan(max_emails=None, unread_only=True, output_path=None):
    print("\n" + "="*55)
    print("  MailGuard Scanner — Starting scan")
    print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*55 + "\n")

    # Step 1: Fetch emails
    emails = fetch_emails(max_count=max_emails, unread_only=unread_only)
    if not emails:
        print("[Main] No emails fetched. Check credentials in .env")
        return

    # Step 2: Scan each email
    all_results = []
    for idx, email_data in enumerate(emails):
        print(f"\n[Main] Scanning email {idx+1}/{len(emails)}: {email_data['subject'][:50]}")

        content_res    = analyze_content(email_data)
        link_results   = scan_links(email_data.get("urls", []))
        attach_results = scan_attachments(email_data.get("attachments", []))
        overall        = compute_overall_risk(content_res, link_results, attach_results)

        all_results.append({
            "email":        email_data,
            "content":      content_res,
            "links":        link_results,
            "attachments":  attach_results,
            "overall_risk": overall,
        })

        print(f"  → Overall risk: {overall}")

    # Step 3: Generate report
    print(f"\n[Main] Generating PDF report for {len(all_results)} email(s)...")
    report_path = generate_pdf_report(all_results, output_path)
    print(f"\n{'='*55}")
    print(f"  Scan complete! Report saved to:")
    print(f"  {report_path}")
    print("="*55 + "\n")
    return report_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MailGuard Email Scanner")
    parser.add_argument("--max",    type=int, default=20,   help="Max emails to scan (default 20)")
    parser.add_argument("--all",    action="store_true",    help="Scan all emails (not just unread)")
    parser.add_argument("--output", type=str, default=None, help="Custom output PDF path")
    args = parser.parse_args()

    run_scan(
        max_emails  = args.max,
        unread_only = not args.all,
        output_path = args.output,
    )
