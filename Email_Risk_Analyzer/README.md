# 🛡️ Email Risk Analyzer

**A full-stack cybersecurity web application that analyzes email content and instantly tells you whether it's Safe, Suspicious, or High Risk — and explains exactly why.**

Built with Python, Flask, and a rule-based phishing detection engine covering 25+ real-world social-engineering and scam patterns.

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-black?logo=flask)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

---

## 📖 Project Overview

Phishing remains the #1 initial-access vector in cyberattacks. Email Risk Analyzer is an
educational, production-quality tool that lets anyone paste raw email content and receive an
instant, **explainable** security analysis — no black-box machine learning, just transparent,
auditable detection rules that mirror the tactics real analysts look for.

The app is a complete web application (not a CLI tool) with a polished dashboard, interactive
Plotly charts, a searchable report history, CSV/PDF exports, and a dark/light themed UI.

---

## ✨ Features

### 🔍 Detection Engine
- Urgency & pressure-tactic language ("act now", "final notice")
- Account suspension / verification threats
- Lottery, prize, and gift-card scams
- Credential & OTP theft attempts
- Financial / payment scams (wire transfer, bitcoin, fake invoices)
- CEO Fraud / Business Email Compromise (BEC)
- Suspicious attachment prompts
- Generic-greeting / poor-grammar indicators
- Excessive capitalization & punctuation
- Suspicious long numeric reference codes
- Multiple / shortened / obfuscated links
- Brand impersonation & typosquatting (including leetspeak tricks like `paypa1`)
- Sender-domain mismatch (free email claiming to be "official")

### 🖥️ Web Application
- **Home** — animated hero, live stats, feature grid, recent analyses
- **Analyzer** — paste-and-scan interface with character counter, sample email, loading animation
- **Results Dashboard** — risk gauge, severity pie chart, category bar chart, word cloud, detected threats, highlighted terms, recommendations
- **Reports** — searchable/filterable history, risk-score timeline, CSV export, per-report PDF export, delete/clear
- **About** — project overview, features, tech stack

### 🎨 UI/UX
- Dark mode (default) + light mode toggle
- Fully responsive (Bootstrap 5)
- Toast notifications, hover animations, gradient accents
- Interactive Plotly visualizations

---

## 🧰 Technology Stack

| Layer      | Technology |
|------------|------------|
| Backend    | Python 3.12, Flask |
| Frontend   | HTML5, CSS3, Bootstrap 5, JavaScript |
| Charts     | Plotly |
| Data       | Pandas, SQLite |
| Parsing    | BeautifulSoup4, tldextract, validators, email-validator |
| Reports    | Matplotlib (PDF), WordCloud, Pandas (CSV) |
| Testing    | pytest |

---

## 📦 Installation

### Prerequisites
- Python 3.10+
- pip

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/your-username/email-risk-analyzer.git
cd Email_Risk_Analyzer

# 2. Create and activate a virtual environment
python -m venv venv

# Windows
venv\Scripts\activate
# Linux / macOS
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python app.py
```

The app will automatically open **http://127.0.0.1:5000** in your default browser.
If it doesn't open automatically, just navigate there manually.

---

## 🗂️ Project Structure

```
Email_Risk_Analyzer/
├── app.py                  # Flask application entry point & routes
├── config.py                # Centralized configuration
├── analysis.py               # Email parsing & orchestration layer
├── risk_engine.py            # Core rule-based threat detection engine
├── database.py                # SQLite persistence layer
├── report_generator.py        # CSV / PDF report generation
├── utils.py                    # Logging & formatting helpers
├── requirements.txt
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── .gitignore
├── templates/
│   ├── layout.html            # Base layout (navbar, footer, theme)
│   ├── index.html              # Home page
│   ├── analyzer.html            # Email analyzer page
│   ├── results.html              # Results dashboard
│   ├── reports.html                # Reports / history page
│   └── about.html                   # About page
├── static/
│   ├── css/style.css
│   ├── js/script.js
│   └── images/
├── reports/                    # Generated CSV/PDF exports (gitignored)
├── history/                     # SQLite database (gitignored)
├── logs/                          # Application logs (gitignored)
└── tests/
    ├── test_analysis.py
    ├── test_risk_engine.py
    └── test_routes.py
```

---

## 🚀 Usage

1. Launch the app with `python app.py`.
2. Click **Start Analysis** or navigate to the **Analyzer** page.
3. Paste the full raw content of a suspicious email (headers + body).
4. Click **Analyze Email** and review your risk score, detected threats, charts, and recommendations.
5. Visit **Reports** to search, filter, export, or delete past analyses.

### Risk Scoring

| Score Range | Verdict     | Badge |
|-------------|-------------|-------|
| 0 – 30      | ✅ Safe      | Green |
| 31 – 60     | ⚠️ Suspicious | Yellow |
| 61 – 100    | 🚨 High Risk | Red |

---

## 🧪 Running Tests

```bash
pytest tests/ -v
```

Tests cover the detection engine, the analysis orchestration layer, and all Flask routes.

---

## 🔮 Future Improvements

- Optional ML-based scoring layer to complement the rule-based engine
- Browser extension for real-time inbox scanning
- User accounts with per-user report history
- Multi-language phishing pattern support
- Integration with threat-intel feeds (VirusTotal, PhishTank) for live URL reputation checks

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).

## ⚠️ Disclaimer

Email Risk Analyzer is an educational, heuristic-based tool and is **not** a substitute for
enterprise-grade email security software. Always verify suspicious emails through your
organization's official IT/security channels before taking action.

## 👤 Author

Built as a cybersecurity / full-stack engineering portfolio project demonstrating secure
software design, threat modeling, and modern web development practices.

---

*If you find this project useful, consider giving it a ⭐ on GitHub!*
