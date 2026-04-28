# MailGuard-System 🛡️

Email Security Scanner for PC / Linux / VPS

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![License](https://img.shields.io/badge/License-MIT-green)

## Features
- 📧 Gmail IMAP email scanning
- 🔗 Link & phishing detection
- 📎 Attachment malware scanning
- 🦠 VirusTotal API integration
- 📊 Streamlit web dashboard
- 📄 PDF report generation

## Setup

### 1. Clone repo
```bash
git clone https://github.com/suryaping01/MailGuard-System.git
cd MailGuard-System
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure .env
```bash
cp .env.example .env
nano .env
```

### 4. Run Streamlit Dashboard
```bash
streamlit run dashboard.py
```

### 5. Or CLI scan
```bash
python main.py --max 20
```

## Project Structure
```
MailGuard-System/
├── main.py                  # Entry point
├── config.py                # Settings
├── email_fetcher.py         # IMAP email fetch
├── report_generator.py      # PDF report
├── dashboard.py             # Streamlit dashboard
├── scanner/
│   ├── content_analyzer.py  # Phishing keywords
│   ├── link_scanner.py      # URL scanning
│   └── attachment_scanner.py
├── requirements.txt
└── .env.example
```

## Tech Stack
- Python 3.10+
- Streamlit (dashboard)
- ReportLab (PDF)
- VirusTotal API
- IMAP / Gmail

## Author
**Suriya Prakash**
GitHub: [@suryaping01](https://github.com/suryaping01)
