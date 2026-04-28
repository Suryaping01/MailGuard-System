import os
from dotenv import load_dotenv

load_dotenv()

# Email Settings
EMAIL_ADDRESS   = os.getenv("EMAIL_ADDRESS", "your_email@gmail.com")
EMAIL_PASSWORD  = os.getenv("EMAIL_PASSWORD", "your_app_password")
IMAP_SERVER     = os.getenv("IMAP_SERVER", "imap.gmail.com")
IMAP_PORT       = int(os.getenv("IMAP_PORT", 993))
SCAN_FOLDER     = os.getenv("SCAN_FOLDER", "INBOX")
MAX_EMAILS      = int(os.getenv("MAX_EMAILS", 20))

# VirusTotal
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# Paths
REPORTS_DIR            = os.path.join(os.path.dirname(__file__), "reports")
TEMP_ATTACHMENTS_DIR   = os.path.join(os.path.dirname(__file__), "temp_attachments")

os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(TEMP_ATTACHMENTS_DIR, exist_ok=True)

# Phishing keywords (expand as needed)
PHISHING_KEYWORDS = [
    "urgent", "verify your account", "click here immediately",
    "password reset", "bank account", "suspended", "unusual activity",
    "confirm your identity", "free gift", "you have won", "act now",
    "limited time offer", "login immediately", "your account will be closed",
    "security alert", "update your payment", "otp", "one time password",
]

# Suspicious file extensions
DANGEROUS_EXTENSIONS = [
    ".exe", ".bat", ".cmd", ".vbs", ".js", ".jar", ".scr",
    ".pif", ".reg", ".com", ".msi", ".ps1", ".hta",
]

# Rate limits (VirusTotal free tier)
VT_REQUESTS_PER_MINUTE = 4
VT_SLEEP_SECONDS       = 16   # safe delay between requests
