<div align="center">

<table align="center">
  <tr>
    <td><img src="static/logo.png" alt="PhishIntelix logo" width="80"></td>
    <td><h1>PhishIntelix</h1></td>
  </tr>
</table>

**Detect · Analyze · Protect**

AI-powered phishing detection for **URLs and emails**. Machine learning plus multi-layer threat analysis, live in your browser.

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Flask](https://img.shields.io/badge/Flask-web%20app-lightgrey)
![scikit-learn](https://img.shields.io/badge/scikit--learn-ML-orange)
![License](https://img.shields.io/badge/License-Source--available-red)

### 🌐 Live: [phishintelix.com](https://phishintelix.com)

</div>

---

## A URL scanner and an email scanner in one
Looking for a free phishing checker that goes beyond a blacklist? PhishIntelix scans URLs with a trained ML model and checks emails across 10 layers, including SPF / DKIM / DMARC header analysis. It works in the browser with no signup.

## What is PhishIntelix?
PhishIntelix helps users decide whether a link or an email is safe. Every result comes with a risk score and a plain-language list of findings, so you can see **why** something was flagged.

### 🔗 URL Scanner
- **ML classifier**: Decision Tree on 7 URL features (length, dots, https, has_ip, has_at, subdomains, suspicious_word). Six algorithms were compared before choosing the best.
- **5 detection layers**
  1. URL parameter analysis: open redirects, base64 / percent / double encoding
  2. Hidden link detection: shorteners, `@` cloaking, invisible Unicode
  3. SSL and domain checks: certificate validity, WHOIS domain age, homograph and typosquatting detection
  4. Reputation: VirusTotal (70+ engines)
  5. Whitelist of known-safe domains
- **Hybrid score** combining the ML probability with heuristic findings
- Verdicts: *Likely Safe*, *Suspicious*, *Likely Phishing*
- Downloadable **PDF report**

### 📧 Email Scanner
- Paste the email text or upload `.eml`, `.msg`, `.txt`, `.html` files
- **10 detection layers**: urgency language, social-engineering patterns, spelling and grammar, shortened links, hidden button links, masked HTML links, suspicious attachments, sender verification, VirusTotal, Google Safe Browsing
- **SPF / DKIM / DMARC** header analysis, plus From / Return-Path / Reply-To mismatch detection
- Downloadable **PDF report**
- Email content is **not stored**

### 📚 Also included
- Educational blog articles on phishing
- Mobile-friendly interface
- Contact form

---

## Two ways to use it

### 🌐 Online (easiest)
Open **https://phishintelix.com** and paste a URL or email. Nothing to install.

### 💻 Run it on your own computer
Requires **Python 3.11 or 3.12**.

**Windows**
```bat
git clone https://github.com/jagadish-ray/phishintelix.git
cd phishintelix
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

**Linux / Kali**
```bash
git clone https://github.com/jagadish-ray/phishintelix.git
cd phishintelix
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000**. The trained model (`model.pkl`) and dataset (`dataset.csv`) are included, so no training step is needed.

### 🔑 Optional API keys
Keys are read from environment variables and are never stored in this repository.

| Variable | Used for |
|---|---|
| `VT_API_KEY` | VirusTotal reputation checks |
| `GSB_API_KEY` | Google Safe Browsing checks |
| `GMAIL_APP_PASSWORD` | Contact form email |
| `JSONBIN_BIN_ID`, `JSONBIN_API_KEY` | Persistent usage counters |

Without keys the app still runs. The VirusTotal and Safe Browsing checks are skipped.

---

## Repository layout

| Path | Contents |
|---|---|
| `app.py` | Flask app, routes, scoring, PDF reports |
| `advanced_checks.py` | URL and email detection layers, header analysis |
| `feature_extractor.py` | Converts a URL into ML features and heuristic flags |
| `config.py` | Settings; secrets come from environment variables |
| `model.pkl` | Trained Decision Tree model |
| `dataset.csv` | Training dataset (20,918 rows) |
| `model_comparison_results.csv` | Metrics for the six compared models |
| `templates/` | HTML pages and blog articles |
| `static/` | Logo and images |
| `requirements.txt`, `Procfile`, `render.yaml` | Dependencies and deployment config |

---

## Model performance and limitations
The Decision Tree reaches about **99.8% accuracy** on the held-out test split. The training data combines roughly 920 original labelled URLs with about 20,000 synthetically generated ones, so this figure is **optimistic**. Accuracy on real, unseen phishing URLs will be lower, which is why the project adds heuristic and API layers on top of the model.

Known limitations:
- The model uses only 7 lexical URL features
- The email scanner is rule-based, not a trained model
- Brand-new (zero-day) phishing sites may not yet be flagged by VirusTotal
- A "Likely Safe" result is not a guarantee

## Common questions

**Is PhishIntelix free?** Yes. The website is free to use.

**Does it store my emails?** No. Email content is analysed in memory and is not saved.

**Why does the site take a few seconds to load sometimes?** It runs on a free hosting plan that sleeps when idle. The first visit after a quiet period takes a few seconds.

**How is this different from a blacklist checker?** A blacklist only knows URLs that were already reported. PhishIntelix also inspects the URL structure, SSL certificate, domain age, redirects, and email headers, so it can flag suspicious links nobody has reported yet.

## ⚠️ Disclaimer
PhishIntelix is an educational and awareness project. Results are guidance, not a guarantee. Do not rely on it as your only protection, and report real phishing to your email provider or IT team.

## License
Source-available for review and learning. See [LICENSE](LICENSE). This is not an open-source license. Redistribution and commercial use require written permission.

## Contact
- 📧 phishintelix@gmail.com
- 💼 [LinkedIn](https://www.linkedin.com/in/jagadish-ray-6536a5290/)
- 🐙 [GitHub](https://github.com/jagadish-ray)

<div align="center">

**PhishIntelix: Detect · Analyze · Protect**

*Keywords: phishing detection · phishing URL checker · email phishing scanner · SPF DKIM DMARC analyzer · cybersecurity awareness · machine learning security · typosquatting detection*

</div>
