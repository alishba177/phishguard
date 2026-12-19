import re
from urllib.parse import urlparse

# Suspicious keywords jo phishing links mein aksar aate hain
SUSPICIOUS_WORDS = [
    'login', 'verify', 'update', 'secure', 'account', 'banking',
    'confirm', 'signin', 'ebayisapi', 'webscr', 'paypal', 'free', 'bonus'
]

# URL shortener domains
SHORTENERS = [
    'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 't.co', 'is.gd', 'buff.ly'
]

def extract_features(url: str) -> list:
    """
    Ek URL string se 14 numerical features extract karta hai
    taake ML model usay predict kar sake.
    """
    url = str(url).strip()
    if not url.startswith(('http://', 'https://')):
        parsed_url = urlparse('http://' + url)
    else:
        parsed_url = urlparse(url)

    hostname = parsed_url.netloc.lower()
    path = parsed_url.path.lower()

    # 1. Length-based features
    url_length = len(url)
    hostname_length = len(hostname)
    path_length = len(path)

    # 2. Special character counts
    count_dots = url.count('.')
    count_hyphen = url.count('-')
    count_at = url.count('@')
    count_question = url.count('?')
    count_equal = url.count('=')
    count_slash = url.count('/')
    count_digits = sum(c.isdigit() for c in url)

    # 3. Security & structural flags (0 ya 1)
    has_https = 1 if url.lower().startswith('https://') else 0

    # Check agar domain ki jagah direct IP address use hua hai (e.g., 192.168.1.1)
    ip_pattern = r'(([0-9]{1,3}\.){3}[0-9]{1,3})'
    has_ip = 1 if re.search(ip_pattern, hostname) else 0

    # Check URL shortener
    is_shortened = 1 if any(short in hostname for short in SHORTENERS) else 0

    # Count suspicious keywords
    suspicious_word_count = sum(1 for word in SUSPICIOUS_WORDS if word in url.lower())

    return [
        url_length,
        hostname_length,
        path_length,
        count_dots,
        count_hyphen,
        count_at,
        count_question,
        count_equal,
        count_slash,
        count_digits,
        has_https,
        has_ip,
        is_shortened,
        suspicious_word_count
    ]

FEATURE_NAMES = [
    'url_length', 'hostname_length', 'path_length',
    'count_dots', 'count_hyphen', 'count_at',
    'count_question', 'count_equal', 'count_slash',
    'count_digits', 'has_https', 'has_ip',
    'is_shortened', 'suspicious_word_count'
]

def get_url_reasons(url: str) -> list:
    """
    Frontend aur Member 3 ke liye readable reasons generate karta hai.
    """
    reasons = []
    if not url.lower().startswith('https://'):
        reasons.append("Insecure connection (HTTPS missing)")
    if re.search(r'(([0-9]{1,3}\.){3}[0-9]{1,3})', url):
        reasons.append("Uses raw IP address instead of domain name")
    if '@' in url:
        reasons.append("Contains '@' symbol to obscure actual destination")
    if url.count('-') >= 3:
        reasons.append("Excessive hyphens in URL")
    if len(url) > 75:
        reasons.append("Unusually long URL length")
    
    found_words = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if found_words:
        reasons.append(f"Contains suspicious keywords: {', '.join(found_words[:3])}")

    return reasons if reasons else ["No obvious structural red flags detected"]

# Quick local test
if __name__ == "__main__":
    test_safe = "https://www.github.com/decodlab"
    test_phish = "http://192.168.0.1/secure-paypal-login-verify@update.com"

    print("Safe URL Features:", extract_features(test_safe))
    print("Phishing URL Features:", extract_features(test_phish))
    print("Phishing Reasons:", get_url_reasons(test_phish))