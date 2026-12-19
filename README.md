# PhishGuard — Complete Phishing Detection Project

A Flask web application combining the supplied PhishGuard single-page interface, a trained URL phishing classifier, explainable email heuristics, and SQLite scan history.

## Features
- URL scanner powered by the supplied Random Forest + Gradient Boosting model and 20 lexical URL features.
- Email scanner using explainable rules for urgency, credential requests, account threats, payment requests, prize lures, and links.
- Detailed threat report with risk score, risk category, signals, and safety recommendations.
- Dashboard, scan history, analytics, and browser-side engine self-test.
- SQLite persistence for URL and email scans.
- API endpoints for scanning, history, statistics, and health checks.
- URL analysis is static: the application does not visit the submitted URL.

## Requirements
- Python 3.10+ recommended
- VS Code
- Internet connection for the Bootstrap / Chart.js / Google Fonts CDN assets in the supplied interface

## Setup in VS Code (Windows)
1. Extract the project ZIP.
2. Open the `PhishGuard_Complete` folder in VS Code.
3. Open Terminal → New Terminal.
4. Create a virtual environment:
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate again.
5. Install packages:
   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```
6. Start the server:
   ```powershell
   python app.py
   ```
7. Open **http://127.0.0.1:5000** in your browser.

## API endpoints
| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Main application |
| GET | `/health` | Server health |
| POST | `/api/scan/url` | URL phishing analysis |
| POST | `/api/scan/email` | Email phishing analysis |
| GET | `/api/stats` | Aggregate scan statistics |
| GET | `/api/history` | Recent scan history |
| GET | `/api/history/<id>` | Full scan record |

Example URL request:
```json
{"url":"http://paypal-security-update.xyz/login.php"}
```
Example email request:
```json
{"text":"Urgent: verify your account password immediately at http://example.test"}
```

## Project structure
```text
PhishGuard_Complete/
├── app.py
├── database.py
├── url_features.py
├── train_url_model.py
├── models/
│   └── url_model.pkl
├── templates/
│   └── index.html
├── static/
│   └── js/
│       └── main.js
├── requirements.txt
├── README.md
└── CyberGuard_URL_Documentation.pdf
```

## Important limitations
- This is an educational prototype, not a production security gateway.
- URL model training material is a small curated dataset; its reported metrics must not be interpreted as real-world detection guarantees.
- The email module is a rule-based heuristic, not a trained email ML model.
- A low score does not prove a URL or email is safe. Always verify unexpected requests independently.
- Do not paste real passwords, OTPs, private keys, or confidential emails into the demo.
- The app never fetches or opens scanned URLs.

## Email detection improvements

The email scanner uses a multi-signal, explainable rules engine. It checks urgency/account-threat wording, requests for credentials or sensitive data, links paired with credential requests, reserved `.test` domains, sender/destination and Reply-To mismatches, URL shorteners, raw-IP links, punycode/encoded URLs, possible brand-lookalike hostnames, payment requests, and prize/refund lures. It returns a risk score and individual reasons. A password mention by itself receives only a small score; the engine looks for context and combinations.

**Limitations:** this is still a heuristic detector, not a trained email-classification model. It does not authenticate SPF/DKIM/DMARC, inspect attachments, resolve redirects, browse links, or query live threat-intelligence feeds. It never opens submitted links. Results are triage guidance, not a guarantee that an email is safe or malicious.

## Email machine-learning model (new)

Email scans now use a **hybrid engine**:

- **TF-IDF + Logistic Regression** text classifier (`models/email_model.joblib`)
- Explainable forensic rules for urgency, credential requests, links, suspicious domains, sender/link mismatch, and related signals
- A combined score that gives forensic rules 65% weight and the ML probability 35% weight

The included starter file is `dataset/email_training_data.csv` (480 generated rows: 240 legitimate and 240 phishing; exact duplicate removal leaves 188 unique texts for this training run). It is a **synthetic educational starter dataset**, not a real-world email corpus. The saved model is a genuine scikit-learn model trained from this CSV, but its training/evaluation results must not be presented as real-world accuracy. Similar template patterns can make a random holdout split look unrealistically good.

To retrain after adding a properly licensed, reviewed dataset with `text,label` columns (`0 = legitimate`, `1 = phishing`):

```bash
python train_email_model.py
```

To train from another CSV:

```bash
python train_email_model.py --data dataset/your_email_corpus.csv
```

The script saves `models/email_model.joblib` and `models/email_training_metrics.json`. Keep sender addresses and personal data out of public datasets; redact them where appropriate. Do not use this educational prototype as the only protection for real accounts.
