"""
dashboard.py — MailGuard Streamlit Dashboard
Termux la run pannu:
  pip install streamlit
  streamlit run dashboard.py
Browser: http://localhost:8501
"""

import os
import sys
import json
import time
from datetime import datetime

import streamlit as st

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="MailGuard Scanner",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
/* Main background */
.main { background-color: #0f1117; }

/* Metric cards */
[data-testid="metric-container"] {
    background: #1a1d27;
    border: 1px solid #2a2d3a;
    border-radius: 10px;
    padding: 16px;
}

/* Risk badge styles */
.badge-danger  { background:#A32D2D; color:white; padding:4px 12px; border-radius:20px; font-size:13px; font-weight:600; }
.badge-suspect { background:#854F0B; color:white; padding:4px 12px; border-radius:20px; font-size:13px; font-weight:600; }
.badge-safe    { background:#3B6D11; color:white; padding:4px 12px; border-radius:20px; font-size:13px; font-weight:600; }
.badge-unknown { background:#444;    color:white; padding:4px 12px; border-radius:20px; font-size:13px; font-weight:600; }

/* Email card */
.email-card {
    background: #1a1d27;
    border: 1px solid #2a2d3a;
    border-radius: 10px;
    padding: 16px 20px;
    margin-bottom: 10px;
}
.email-card.danger  { border-left: 4px solid #A32D2D; }
.email-card.suspect { border-left: 4px solid #BA7517; }
.email-card.safe    { border-left: 4px solid #3B6D11; }

/* Section header */
.section-hdr {
    font-size: 14px;
    font-weight: 600;
    color: #7c8db5;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    margin: 20px 0 8px;
}

/* URL chip */
.url-chip {
    display: inline-block;
    background: #1e2130;
    border: 1px solid #2a2d3a;
    border-radius: 6px;
    padding: 4px 10px;
    font-size: 12px;
    font-family: monospace;
    margin: 3px 3px 3px 0;
    color: #aab4d4;
}
.url-chip.danger  { border-color: #A32D2D; color: #F7C1C1; }
.url-chip.suspect { border-color: #BA7517; color: #FAC775; }

/* Keyword pill */
.kw-pill {
    display: inline-block;
    background: #2a1a1a;
    border: 1px solid #A32D2D55;
    color: #F7C1C1;
    border-radius: 20px;
    padding: 2px 10px;
    font-size: 12px;
    margin: 2px;
}

/* Sidebar */
section[data-testid="stSidebar"] {
    background: #13151f;
    border-right: 1px solid #2a2d3a;
}

/* Progress bar color override */
.stProgress > div > div > div > div { background: #185FA5; }
</style>
""", unsafe_allow_html=True)


# ── Import project modules (graceful fallback) ────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))

try:
    import config
    from email_fetcher import fetch_emails
    from scanner.content_analyzer import analyze_content
    from scanner.link_scanner import scan_links
    from scanner.attachment_scanner import scan_attachments
    from report_generator import generate_pdf_report
    MODULES_LOADED = True
except ImportError as e:
    MODULES_LOADED = False
    MODULE_ERROR = str(e)


# ── Helpers ───────────────────────────────────────────────────────────────────

def badge_html(risk):
    cls = {"DANGEROUS": "danger", "SUSPICIOUS": "suspect",
           "SAFE": "safe"}.get(risk, "unknown")
    return f'<span class="badge-{cls}">{risk}</span>'


def risk_color(risk):
    return {"DANGEROUS": "#E24B4A", "SUSPICIOUS": "#EF9F27",
            "SAFE": "#97C459"}.get(risk, "#888")


def overall_risk(results):
    order = {"DANGEROUS": 3, "SUSPICIOUS": 2, "UNKNOWN": 1, "SAFE": 0}
    levels = [r.get("overall_risk", "SAFE") for r in results]
    return max(levels, key=lambda r: order.get(r, 0)) if levels else "SAFE"


def compute_overall(content, links, attachments):
    order  = {"DANGEROUS": 3, "SUSPICIOUS": 2, "UNKNOWN": 1, "SAFE": 0}
    levels = [content.get("risk_level", "SAFE")]
    levels += [l.get("risk", "SAFE") for l in links]
    levels += [a.get("risk", "SAFE") for a in attachments]
    return max(levels, key=lambda r: order.get(r, 0))


# ── Demo data (when no real email scan yet) ────────────────────────────────────

DEMO_RESULTS = [
    {
        "email": {
            "from_email": "ph1sh1ng@secure-bank.ru",
            "from_name":  "Security Alert",
            "subject":    "URGENT: Verify Your Account Now",
            "date":       "2026-04-27 10:42",
            "urls":       ["https://bit.ly/3xFake", "http://g00gle-login.xyz/verify"],
            "attachments":["invoice.exe"],
        },
        "content": {
            "score": 75, "risk_level": "DANGEROUS",
            "keyword_hits": ["urgent", "verify your account", "bank account"],
            "has_html_hidden": True, "shortened_urls": ["https://bit.ly/3xFake"],
            "notes": ["Phishing keywords found", "Hidden HTML text detected"],
        },
        "links": [
            {"url": "https://bit.ly/3xFake", "risk": "DANGEROUS",
             "malicious": 28, "suspicious": 5, "total": 72,
             "source": "virustotal", "flags": ["Detected by 28/72 engines"]},
            {"url": "http://g00gle-login.xyz/verify", "risk": "DANGEROUS",
             "malicious": 0, "suspicious": 1, "total": 0,
             "source": "heuristic", "flags": ["Typosquatting: g00gle", "Suspicious TLD: .xyz"]},
        ],
        "attachments": [
            {"file": "invoice.exe", "size_kb": 142.5,
             "sha256": "a3f5b2c1d4e6f7a8b9c0d1e2f3a4b5c6",
             "risk": "DANGEROUS", "malicious": 34, "suspicious": 3,
             "total": 40, "flags": ["Dangerous extension: .exe", "34/40 engines"]},
        ],
        "overall_risk": "DANGEROUS",
    },
    {
        "email": {
            "from_email": "promo@deals.biz",
            "from_name":  "Deals Team",
            "subject":    "Exclusive offer — claim your prize!",
            "date":       "2026-04-27 09:15",
            "urls":       ["https://deals.biz/claim"],
            "attachments": [],
        },
        "content": {
            "score": 38, "risk_level": "SUSPICIOUS",
            "keyword_hits": ["limited time offer", "free gift"],
            "has_html_hidden": False, "shortened_urls": [],
            "notes": ["Phishing keywords found"],
        },
        "links": [
            {"url": "https://deals.biz/claim", "risk": "SUSPICIOUS",
             "malicious": 0, "suspicious": 3, "total": 60,
             "source": "virustotal", "flags": ["Flagged by 3 engines"]},
        ],
        "attachments": [],
        "overall_risk": "SUSPICIOUS",
    },
    {
        "email": {
            "from_email": "notifications@github.com",
            "from_name":  "GitHub",
            "subject":    "Your pull request was merged",
            "date":       "2026-04-27 08:30",
            "urls":       ["https://github.com/user/repo/pull/42"],
            "attachments": [],
        },
        "content": {
            "score": 0, "risk_level": "SAFE",
            "keyword_hits": [], "has_html_hidden": False,
            "shortened_urls": [], "notes": [],
        },
        "links": [
            {"url": "https://github.com/user/repo/pull/42", "risk": "SAFE",
             "malicious": 0, "suspicious": 0, "total": 72,
             "source": "virustotal", "flags": []},
        ],
        "attachments": [],
        "overall_risk": "SAFE",
    },
]


# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 🛡️ MailGuard")
    st.markdown("*Email Security Scanner*")
    st.divider()

    page = st.radio(
        "Navigation",
        ["📊 Dashboard", "📧 Scan Emails", "📋 Reports", "⚙️ Settings"],
        label_visibility="collapsed",
    )

    st.divider()

    if MODULES_LOADED:
        try:
            email_cfg = config.EMAIL_ADDRESS
            st.success(f"✅ Account configured")
            st.caption(email_cfg)
        except Exception:
            st.warning("⚠️ .env not found")

        vt_key = getattr(config, "VIRUSTOTAL_API_KEY", "")
        if vt_key and vt_key != "your_vt_api_key_here":
            st.success("✅ VT API connected")
        else:
            st.warning("⚠️ No VT API key")
    else:
        st.warning("⚠️ Modules not loaded")
        st.caption(MODULE_ERROR if not MODULES_LOADED else "")

    st.divider()
    st.caption(f"Last run: {datetime.now().strftime('%H:%M %p')}")


# ── Session state ─────────────────────────────────────────────────────────────
if "scan_results" not in st.session_state:
    st.session_state.scan_results = []
if "use_demo" not in st.session_state:
    st.session_state.use_demo = True


# ═══════════════════════════════════════════════════════════════
# PAGE: DASHBOARD
# ═══════════════════════════════════════════════════════════════

if page == "📊 Dashboard":
    st.title("📊 Dashboard")

    results = DEMO_RESULTS if st.session_state.use_demo else st.session_state.scan_results

    if st.session_state.use_demo:
        st.info("🔵 Demo mode — sample data showing. Go to **Scan Emails** to run a real scan.")

    if not results:
        st.warning("No scan results yet. Go to **Scan Emails** to start.")
        st.stop()

    total     = len(results)
    danger    = sum(1 for r in results if r["overall_risk"] == "DANGEROUS")
    susp      = sum(1 for r in results if r["overall_risk"] == "SUSPICIOUS")
    safe      = total - danger - susp
    all_links = sum(len(r.get("links", [])) for r in results)
    all_files = sum(len(r.get("attachments", [])) for r in results)
    ovr       = overall_risk(results)

    # Overall risk banner
    ovr_color = risk_color(ovr)
    st.markdown(
        f"""<div style="background:{ovr_color}22; border:1px solid {ovr_color}; 
        border-radius:10px; padding:14px 20px; margin-bottom:20px;">
        <span style="font-size:18px; font-weight:700; color:{ovr_color};">
        Overall Risk: {ovr}</span>
        <span style="color:#aaa; font-size:13px; margin-left:16px;">
        {total} emails scanned · {datetime.now().strftime('%Y-%m-%d %H:%M')}</span>
        </div>""",
        unsafe_allow_html=True,
    )

    # Metric row
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("📧 Emails", total)
    c2.metric("🔴 Dangerous", danger, delta=f"-{danger} flagged", delta_color="inverse")
    c3.metric("🟡 Suspicious", susp)
    c4.metric("🟢 Safe", safe)
    c5.metric("🔗 Links Checked", all_links)

    st.divider()

    # Risk distribution bar
    st.markdown('<div class="section-hdr">Risk Distribution</div>', unsafe_allow_html=True)
    col_d, col_s, col_sf = st.columns(3)
    with col_d:
        st.markdown("🔴 Dangerous")
        st.progress(danger / total if total else 0)
        st.caption(f"{danger}/{total} emails")
    with col_s:
        st.markdown("🟡 Suspicious")
        st.progress(susp / total if total else 0)
        st.caption(f"{susp}/{total} emails")
    with col_sf:
        st.markdown("🟢 Safe")
        st.progress(safe / total if total else 0)
        st.caption(f"{safe}/{total} emails")

    st.divider()

    # Email list
    st.markdown('<div class="section-hdr">Scanned Emails</div>', unsafe_allow_html=True)

    for r in results:
        em    = r["email"]
        risk  = r["overall_risk"]
        cls   = {"DANGEROUS": "danger", "SUSPICIOUS": "suspect"}.get(risk, "safe")
        links = r.get("links", [])
        atts  = r.get("attachments", [])

        with st.expander(
            f"{badge_html(risk)} &nbsp; **{em.get('from_email','')}** — {em.get('subject','')}",
            expanded=(risk == "DANGEROUS"),
        ):
            col1, col2 = st.columns([3, 1])
            with col1:
                st.markdown(f"**From:** {em.get('from_email','—')}")
                st.markdown(f"**Subject:** {em.get('subject','—')}")
                st.markdown(f"**Date:** {em.get('date','—')}")

            with col2:
                content = r.get("content", {})
                score   = content.get("score", 0)
                st.metric("Risk Score", f"{score}/100")

            # Keywords
            kws = r["content"].get("keyword_hits", [])
            if kws:
                st.markdown("**⚠️ Phishing Keywords:**")
                pills = " ".join([f'<span class="kw-pill">{k}</span>' for k in kws])
                st.markdown(pills, unsafe_allow_html=True)

            # Notes
            notes = r["content"].get("notes", [])
            for note in notes:
                st.warning(f"🔍 {note}")

            # Links
            if links:
                st.markdown(f"**🔗 Links ({len(links)} found):**")
                for lnk in links:
                    lr    = lnk.get("risk", "SAFE")
                    lcls  = {"DANGEROUS": "danger", "SUSPICIOUS": "suspect"}.get(lr, "")
                    url   = lnk.get("url", "")[:70]
                    flags = " | ".join(lnk.get("flags", []))
                    st.markdown(
                        f'<span class="url-chip {lcls}">{url}</span> '
                        f'<span style="font-size:11px;color:#888;">{lr} — {flags}</span>',
                        unsafe_allow_html=True,
                    )

            # Attachments
            if atts:
                st.markdown(f"**📎 Attachments ({len(atts)}):**")
                for att in atts:
                    ar = att.get("risk", "SAFE")
                    st.markdown(
                        f"- `{att['file']}` ({att.get('size_kb','?')} KB) "
                        f"— {badge_html(ar)} "
                        f"Detections: {att.get('malicious',0)}/{att.get('total',0)}",
                        unsafe_allow_html=True,
                    )

            # Recommendation
            rec = {
                "DANGEROUS":  "🚨 **Delete immediately.** Do NOT click links or open attachments.",
                "SUSPICIOUS": "⚠️ **Be careful.** Verify sender before interacting.",
                "SAFE":       "✅ **Email appears safe.** Standard caution advised.",
            }.get(risk, "")
            if rec:
                if risk == "DANGEROUS":
                    st.error(rec)
                elif risk == "SUSPICIOUS":
                    st.warning(rec)
                else:
                    st.success(rec)


# ═══════════════════════════════════════════════════════════════
# PAGE: SCAN EMAILS
# ═══════════════════════════════════════════════════════════════

elif page == "📧 Scan Emails":
    st.title("📧 Scan Emails")

    if not MODULES_LOADED:
        st.error(f"❌ Could not load modules: {MODULE_ERROR}")
        st.info("Make sure you are running from inside the MailGuard folder.")
        st.stop()

    st.markdown("Configure scan settings and start scanning your inbox.")

    with st.form("scan_form"):
        col1, col2 = st.columns(2)
        with col1:
            max_emails  = st.slider("Max emails to scan", 1, 50, 10)
            unread_only = st.checkbox("Unread emails only", value=True)
        with col2:
            st.markdown("**Current settings:**")
            st.code(f"Account: {getattr(config, 'EMAIL_ADDRESS', 'not set')}\n"
                    f"Server:  {getattr(config, 'IMAP_SERVER', 'imap.gmail.com')}\n"
                    f"VT API:  {'configured' if getattr(config,'VIRUSTOTAL_API_KEY','') else 'not set'}")

        submitted = st.form_submit_button("🚀 Start Scan", type="primary", use_container_width=True)

    if submitted:
        progress = st.progress(0, text="Connecting to email...")
        status   = st.empty()

        try:
            status.info("📥 Fetching emails...")
            progress.progress(10, "Fetching emails...")
            emails = fetch_emails(max_count=max_emails, unread_only=unread_only)

            if not emails:
                st.warning("No emails found. Check your credentials in .env")
                st.stop()

            all_results = []
            for i, email_data in enumerate(emails):
                pct = 10 + int(80 * (i / len(emails)))
                status.info(f"🔍 Scanning {i+1}/{len(emails)}: {email_data['subject'][:40]}...")
                progress.progress(pct, f"Scanning email {i+1}/{len(emails)}")

                content = analyze_content(email_data)
                links   = scan_links(email_data.get("urls", []))
                attaches= scan_attachments(email_data.get("attachments", []))
                ovr     = compute_overall(content, links, attaches)

                all_results.append({
                    "email": email_data, "content": content,
                    "links": links, "attachments": attaches,
                    "overall_risk": ovr,
                })

            st.session_state.scan_results = all_results
            st.session_state.use_demo = False
            progress.progress(100, "Done!")
            status.success(f"✅ Scanned {len(all_results)} emails. Go to **Dashboard** to view results.")

        except Exception as e:
            st.error(f"❌ Scan failed: {e}")
            st.info("Check your .env credentials and try again.")

    st.divider()
    if st.button("👁️ Use Demo Data (no email needed)"):
        st.session_state.use_demo = True
        st.session_state.scan_results = []
        st.success("Demo mode ON. Check Dashboard.")


# ═══════════════════════════════════════════════════════════════
# PAGE: REPORTS
# ═══════════════════════════════════════════════════════════════

elif page == "📋 Reports":
    st.title("📋 Reports")

    results = DEMO_RESULTS if st.session_state.use_demo else st.session_state.scan_results

    if not results:
        st.warning("No scan results. Run a scan first.")
        st.stop()

    st.markdown(f"**{len(results)} email(s)** ready to export.")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("### 📄 PDF Report")
        st.markdown("Full scan results with risk scores, link analysis, and recommendations.")

        if st.button("Generate PDF", type="primary", use_container_width=True):
            with st.spinner("Generating PDF..."):
                try:
                    path = generate_pdf_report(results)
                    with open(path, "rb") as f:
                        pdf_bytes = f.read()
                    fname = os.path.basename(path)
                    st.download_button(
                        label=f"⬇️ Download {fname}",
                        data=pdf_bytes,
                        file_name=fname,
                        mime="application/pdf",
                        use_container_width=True,
                    )
                    st.success(f"✅ Saved to: {path}")
                    st.info("📱 Termux: `cp reports/*.pdf /sdcard/Download/`")
                except Exception as e:
                    st.error(f"PDF generation failed: {e}")

    with col2:
        st.markdown("### 📊 JSON Export")
        st.markdown("Raw scan data — useful for further analysis or logging.")

        if st.button("Export JSON", use_container_width=True):
            export = []
            for r in results:
                export.append({
                    "from":         r["email"].get("from_email"),
                    "subject":      r["email"].get("subject"),
                    "date":         r["email"].get("date"),
                    "overall_risk": r["overall_risk"],
                    "content_score":r["content"].get("score"),
                    "links_count":  len(r.get("links", [])),
                    "dangerous_links": sum(1 for l in r.get("links",[]) if l["risk"]=="DANGEROUS"),
                    "attachments":  len(r.get("attachments", [])),
                })
            json_str = json.dumps(export, indent=2)
            st.download_button(
                label="⬇️ Download JSON",
                data=json_str,
                file_name=f"mailguard_scan_{datetime.now().strftime('%Y%m%d_%H%M')}.json",
                mime="application/json",
                use_container_width=True,
            )

    st.divider()
    st.markdown("### 📁 Saved Reports")
    reports_dir = getattr(config, "REPORTS_DIR", "reports")
    if os.path.exists(reports_dir):
        files = sorted(
            [f for f in os.listdir(reports_dir) if f.endswith(".pdf")],
            reverse=True,
        )
        if files:
            for f in files[:10]:
                fpath = os.path.join(reports_dir, f)
                fsize = round(os.path.getsize(fpath) / 1024, 1)
                c1, c2 = st.columns([4, 1])
                c1.markdown(f"📄 `{f}` ({fsize} KB)")
                with open(fpath, "rb") as fh:
                    c2.download_button("⬇️", fh.read(), file_name=f,
                                       mime="application/pdf", key=f)
        else:
            st.caption("No reports generated yet.")
    else:
        st.caption("Reports folder not found.")


# ═══════════════════════════════════════════════════════════════
# PAGE: SETTINGS
# ═══════════════════════════════════════════════════════════════

elif page == "⚙️ Settings":
    st.title("⚙️ Settings")

    st.markdown("### 📧 Email Configuration")
    st.info("Edit the `.env` file in your MailGuard folder to update these settings.")

    st.code("""
# .env file — MailGuard folder la create pannu
EMAIL_ADDRESS=your_email@gmail.com
EMAIL_PASSWORD=your_16_char_app_password

IMAP_SERVER=imap.gmail.com
IMAP_PORT=993
SCAN_FOLDER=INBOX
MAX_EMAILS=20

VIRUSTOTAL_API_KEY=your_vt_api_key_here
""", language="bash")

    st.markdown("### 🔑 Gmail App Password Steps")
    st.markdown("""
1. **myaccount.google.com** → Security
2. **2-Step Verification** → Turn ON
3. **App Passwords** → Select "Mail" → Generate
4. 16-character password copy panni `.env` la paste pannu
""")

    st.markdown("### 🦠 VirusTotal API")
    st.markdown("""
1. **virustotal.com** → Sign up (free)
2. Profile → **My API Key** → Copy
3. `.env` la `VIRUSTOTAL_API_KEY=` la paste pannu
- Free tier: **500 requests/day**, 4/minute
""")

    st.markdown("### 📱 Termux Tips")
    st.code("""
# Install
pkg install python git
pip install streamlit reportlab python-dotenv requests beautifulsoup4

# Run dashboard
cd MailGuard
streamlit run dashboard.py

# Copy PDF to phone Downloads
cp reports/*.pdf /sdcard/Download/

# Background la run pannu
termux-wake-lock
nohup streamlit run dashboard.py &
""", language="bash")

    st.divider()
    st.markdown("### ℹ️ About")
    st.markdown("""
**MailGuard Scanner v1.0**
Email security scanner with VirusTotal integration.
Modules: `email_fetcher` · `content_analyzer` · `link_scanner` · `attachment_scanner` · `report_generator`
""")
