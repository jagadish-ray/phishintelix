# PhishIntelix — AI-Powered Phishing Detection

**Live demo:** https://phishintelix.com

PhishIntelix is a Flask web application that detects phishing URLs and phishing emails. It combines a machine learning classifier with rule-based (heuristic) checks and live threat-intelligence APIs.

## Features

### URL Scanner
- Decision Tree classifier on 7 URL features (length, dots, https, has_ip, has_at, subdomains, suspicious_word)
- Six algorithms were compared: Decision Tree, Random Forest, Gradient Boosting, KNN, SVM, Logistic Regression
- Five detection layers:
  1. URL parameter analysis (open redirects, base64 / percent / double encoding)
  2. Hidden link detection (shorteners, `@` cloaking, invisible Unicode)
  3. SSL certificate and domain checks (WHOIS domain age, homograph and typosquatting detection)
  4. Reputation (VirusTotal, 70+ engines)
  5. Whitelist of known-safe domains
- Hybrid score = ML probability + heuristic findings
- Verdicts: Likely Safe / Suspicious / Likely Phishing
- Downloadable PDF report

### Email Scanner
- Paste email text or upload `.eml`, `.msg`, `.txt`, `.html` files
- Checks: urgency language, social-engineering patterns, spelling and grammar, shortened links, hidden button links, masked HTML links, suspicious attachments, sender verification, VirusTotal, Google Safe Browsing
- SPF / DKIM / DMARC header analysis, From vs Return-Path and Reply-To mismatch detection
- Downloadable PDF report
- Email content is not stored

### Other
- Educational blog articles on phishing
- Mobile-responsive interface
- Contact form

## Tech Stack
Python, Flask, scikit-learn, pandas, ReportLab, pyspellchecker, python-whois, VirusTotal API, Google Safe Browsing API, HTML/CSS/JavaScript, deployed on Render.

## Run Locally

```bash
git clone https://github.com/jagadish-ray/phishintelix.git
cd phishintelix
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000

The trained model (`model.pkl`) and dataset (`dataset.csv`) are included.

### Environment variables (optional)
API keys are read from environment variables and are never stored in this repository.

| Variable | Purpose |
|---|---|
| `VT_API_KEY` | VirusTotal URL reputation lookups |
| `GSB_API_KEY` | Google Safe Browsing lookups |
| `GMAIL_APP_PASSWORD` | Contact form email sending |
| `JSONBIN_BIN_ID`, `JSONBIN_API_KEY` | Persistent usage counters |

Without the API keys the app still runs. The VirusTotal and Safe Browsing checks are skipped.

## Model Performance and Limitations
The Decision Tree reaches about 99.8% accuracy on the held-out test split. The training set (20,918 rows) combines about 920 original labelled URLs with about 20,000 synthetically generated URLs, so this figure is optimistic. Real-world accuracy on unseen phishing URLs will be lower. This is why the project adds heuristic and API layers on top of the ML model.

Other limitations:
- The model uses only 7 lexical URL features
- The email scanner is rule-based, not a trained model
- Zero-day phishing sites may not yet be flagged by VirusTotal

## Disclaimer
PhishIntelix is an educational project. Treat its results as guidance, not a guarantee. Do not rely on it as your only protection.

## Contact
- Email: phishintelix@gmail.com
- LinkedIn: https://www.linkedin.com/in/jagadish-ray-6536a5290/
