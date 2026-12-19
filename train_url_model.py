import os
import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

from url_features import extract_features, FEATURE_NAMES, get_url_reasons

# 1. Dataset Load Karna (CSV ho to wahan se, warna built-in dataset se)
DATASET_PATH = os.path.join("datasets", "phishing_urls.csv")

def load_data():
    if os.path.exists(DATASET_PATH):
        print(f"Loading dataset from {DATASET_PATH}...")
        df = pd.read_csv(DATASET_PATH)
        df.dropna(inplace=True)
        df.drop_duplicates(subset=['url'], inplace=True)
        return df
    else:
        print("CSV not found. Using built-in starter dataset for training...")
        data = {
            "url": [
                # Safe URLs (label = 0)
                "https://www.google.com", "https://github.com/decodlab", "https://www.microsoft.com/en-us",
                "https://stackoverflow.com/questions", "https://www.wikipedia.org/wiki/Python",
                "https://www.youtube.com/watch?v=dQw4w9WgXcQ", "https://www.linkedin.com/in/profile",
                "https://www.amazon.com/dp/B08N5WRWNW", "https://docs.python.org/3/library/",
                "https://www.bbc.com/news/technology", "https://www.coursera.org/learn/machine-learning",
                "https://www.kaggle.com/datasets", "https://www.apple.com/iphone/",
                "https://www.netflix.com/browse", "https://www.reddit.com/r/MachineLearning/",
                "https://www.nytimes.com/section/world", "https://www.adobe.com/products/photoshop.html",
                "https://www.dropbox.com/home", "https://www.zoom.us/join", "https://www.canva.com/templates/",
                "https://www.oracle.com/database/", "https://www.ibm.com/cloud", "https://www.intel.com/content/www/us/en/homepage.html",
                "https://www.spotify.com/us/", "https://www.whatsapp.com/",
                # Phishing URLs (label = 1)
                "http://192.168.1.45/paypal-login-verify/account.html", "http://secure-banking-update-login.xyz/signin",
                "http://www.ebayisapi-webscr-verify.com/login.php", "http://paypal.com.verify-user-account.info/update",
                "http://bit.ly/3xFakeBankBonusLogin", "http://account-security-confirm@malicious-site.net/auth",
                "http://free-gift-bonus-claim-now-2026.com/win?id=99812", "http://login-microsoft-office365-update.tk/verify",
                "http://10.0.0.12/admin/banking/confirm-password.php", "http://tinyurl.com/verify-your-bank-account-now",
                "http://amazon-security-alert-update-billing.com/signin", "http://netflix-account-suspended-verify-payment.org/login",
                "http://secure-login.apple-id.confirm-device.xyz/auth", "http://www.google-drive-shared-doc-login.info/verify?user=123",
                "http://whatsapp-web-verify-code-free-bonus.net/login", "http://172.16.254.1/webscr/cmd=_login-run",
                "http://update-your-kyc-banking-details-immediately.com/form", "http://signin-paypal-secure-verification-center.co/index.html",
                "http://bonus-crypto-airdrop-claim-account.xyz/connect", "http://verify-instagram-badge-support-login.info/appeal",
                "http://hsbc-online-banking-secure-login-update.com/auth", "http://fedex-package-delivery-confirm-address-fee.net/track",
                "http://irs-tax-refund-claim-verify-ssn.org/submit", "http://binance-wallet-security-update-confirm.tk/login",
                "http://free-iphone-winner-confirm-bank-account.xyz/claim"
            ],
            "label": [0]*25 + [1]*25
        }
        return pd.DataFrame(data)

def train_and_evaluate():
    df = load_data()
    print(f"Total Samples: {len(df)} (Safe: {sum(df['label']==0)}, Phishing: {sum(df['label']==1)})\n")

    # 2. Feature Extraction
    X = pd.DataFrame([extract_features(u) for u in df['url']], columns=FEATURE_NAMES)
    y = df['label']

    # 3. Train-Test Split (80% Train, 20% Test)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # 4. Compare 3 ML Models (Viva ke liye best comparison)
    models = {
        "Logistic Regression": LogisticRegression(max_iter=1000),
        "Decision Tree": DecisionTreeClassifier(random_state=42),
        "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42)
    }

    best_model = None
    best_acc = 0.0
    best_name = ""

    print("--- Model Comparison Results ---")
    for name, model in models.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        acc = accuracy_score(y_test, preds)
        print(f"{name} Accuracy: {acc * 100:.2f}%")

        if acc >= best_acc:
            best_acc = acc
            best_model = model
            best_name = name

    print(f"\nBest Selected Model: {best_name} ({best_acc * 100:.2f}%)")
    print("\nClassification Report (Best Model):")
    print(classification_report(y_test, best_model.predict(X_test), target_names=["Safe", "Phishing"]))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, best_model.predict(X_test)))

    # 5. Save Best Model to models/url_model.pkl
    os.makedirs("models", exist_ok=True)
    model_path = os.path.join("models", "url_model.pkl")
    joblib.dump(best_model, model_path)
    print(f"\nModel successfully saved at: {model_path}")

def predict_url(url: str, model_path: str = None) -> dict:
    """
    Compatible with PhishGuard app.py (/api/scan/url).
    Uses your trained Random Forest model and 14 lexical features.
    """
    if model_path is None:
        model_path = os.path.join("models", "url_model.pkl")

    model = joblib.load(model_path)

    raw_features = extract_features(url)
    features_df = pd.DataFrame([raw_features], columns=FEATURE_NAMES)

    prediction = int(model.predict(features_df)[0])
    probabilities = model.predict_proba(features_df)[0]

    # Phishing probability as a 0-100 risk score
    phishing_prob = float(probabilities[1]) if len(probabilities) > 1 else float(prediction)
    risk_score = round(phishing_prob * 100)

    if risk_score >= 65:
        risk_level = "High Risk"
    elif risk_score >= 35:
        risk_level = "Suspicious"
    else:
        risk_level = "Safe"

    reasons = get_url_reasons(url)
    flags = []
    for reason in reasons:
        if "No obvious" in reason:
            continue
        severity = "high" if any(k in reason.lower() for k in ["ip address", "@", "keywords"]) else "medium"
        flags.append({
            "rule": reason,
            "severity": severity,
            "description": reason
        })

    features_dict = dict(zip(FEATURE_NAMES, raw_features))

    return {
        "url": url,
        "status": "Phishing" if prediction == 1 else "Safe",
        "confidence": float(round(max(probabilities) * 100, 2)),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "flags": flags,
        "features": features_dict,
        "reasons": reasons
    }

if __name__ == "__main__":
    train_and_evaluate()

    # Live Test on new unseen URLs
    print("\n--- Live Prediction Test ---")
    print(predict_url("https://www.github.com"))
    print(predict_url("http://secure-bank-login-verify-account.xyz/update"))