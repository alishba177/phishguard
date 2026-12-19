# 🛡️ CyberGuard: URL Phishing & Threat Intelligence Dashboard

**CyberGuard** is a dedicated URL Threat Intelligence platform designed to inspect links in real-time for credential harvesting, brand impersonation, obfuscation, and malicious domain reputation.

---

## 🚀 Key Features

* **Single-Focus URL Scanner**: No clutter, no unnecessary tabs. Clean search bar with instant lexical breakdown.
* **20 Lexical Features Matrix**: Evaluates Shannon entropy, URL length, hostname length, IP address presence, punycode/homograph detection (`xn--`), suspicious TLDs, and credential confusion (`@`, hyphens).
* **Ensemble ML Classifier**: Trained Soft Voting Ensemble (`RandomForestClassifier` + `GradientBoostingClassifier`) on 191 URLs with 5-Fold Stratified Cross-Validation (94.69% CV accuracy, 100% holdout accuracy, 95.0% unseen benchmark).
* **Explainable AI Flags**: Clear security explanations for why a URL was flagged or verified.
* **Analytics Dashboard**: Real-time KPI counters, Threat Severity Doughnut, and Protocol Security breakdown (HTTPS vs HTTP).
* **Audit Logs**: Filterable inspection records with complete forensic JSON modals.

---

## 🏃 Quick Start Guide

### 1. Requirements
```bash
pip install flask scikit-learn pandas numpy joblib
```

### 2. Run Verification Test
```bash
python test_all_modules.py
```

### 3. Launch Web Server
```bash
python app.py
```
Open your browser at:
👉 **[http://127.0.0.1:5050](http://127.0.0.1:5050)** (or **http://127.0.0.1:5000**)

---

## 🧪 Tested URL Scenarios

* **`https://cnic.sims.pk/`** ➔ Flags: Sensitive Identity / SIM Tracking Lure, Security Keywords
* **`http://paypal-security-update.xyz/login.php`** ➔ **100% High Risk** (Brand Impersonation & Insecure HTTP)
* **`http://192.168.1.100/chase-online/banking`** ➔ **88% High Risk** (Raw IP Hostname Lure)
* **`https://github.com/torvalds/linux`** ➔ **2% Safe** (Globally Verified Domain)
* **`https://www.google.com`** ➔ **2% Safe** (Globally Verified Domain)
