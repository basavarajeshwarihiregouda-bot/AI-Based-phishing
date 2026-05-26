import pickle
import numpy as np
from scipy.sparse import hstack
from urllib.parse import urlparse
from difflib import SequenceMatcher
import re

from utils.features import extract_features

# LOAD MODEL
import os
base_dir = os.path.abspath(os.path.dirname(__file__))
model_path = os.path.join(base_dir, "phishing_model.pkl")
vectorizer_path = os.path.join(base_dir, "vectorizer.pkl")
model = pickle.load(open(model_path, "rb"))
vectorizer = pickle.load(open(vectorizer_path, "rb"))

# =========================
# TRUSTED DOMAINS
# =========================
trusted_domains = [
    "google.com", "amazon.com", "facebook.com",
    "github.com", "microsoft.com", "apple.com",
    "stackoverflow.com", "youtube.com", "linkedin.com",
    "openai.com", "kaggle.com", "coursera.org",
    "mit.edu", "nptel.ac.in",

    # 🔥 ADD THESE
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "paypal.com",
    # Additional legitimate domains added per user request
    "express.co.uk",
    "telewebion.com",
    "java.com",
    "grid.id",
    "debate.com.mx",
    "wp.com",
    "att.com",
    "reuters.com",
    "kumparan.com",
    "squarespace.com",
    "blogspot.com.es",
    "chinadaily.com.cn",
    "nur.kz",
    "olx.com.br",
    "india.gov.in",
    "wikipedia.org",
]

trusted_tlds = [".gov", ".edu",".org"]

# =========================
# INFORMATIONAL TRUSTED DOMAINS
# =========================
informational_trusted_domains = [
    "google.com",
    "gmail.com",
    "google.co.in",
    "youtube.com",
    "microsoft.com",
    "office.com",
    "outlook.com",
    "github.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "amazon.in",
    "linkedin.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "telegram.org",
    "reddit.com",
    "wikipedia.org",
    "stackoverflow.com",
    "netflix.com",
    "spotify.com",
    "openai.com",
    "chatgpt.com",
    "flipkart.com",
    "paytm.com",
    "phonepe.com",
    "sbi.co.in",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "indusind.com",
    "yesbank.in",
    "canarabank.com",
    "unionbankofindia.co.in",
    "irctc.co.in",
    "uidai.gov.in",
    "digilocker.gov.in",
    "cowin.gov.in",
    "india.gov.in",
    "adobe.com",
    "dropbox.com",
    "zoom.us",
    "discord.com",
    "oracle.com",
    "ibm.com",
    "nvidia.com",
    "intel.com",
    "samsung.com"
]

def normalize_url(url):
    url = url.strip()
    if url.startswith("https//"):
        url = "https://" + url[7:]
    elif url.startswith("http//"):
        url = "http://" + url[6:]
    elif url.startswith("https:") and not url.startswith("https://"):
        url = "https://" + url[6:]
    elif url.startswith("http:") and not url.startswith("http://"):
        url = "http://" + url[5:]
        
    if "://" not in url:
        url = "http://" + url
    return url

def is_informational_trusted(url):
    parsed_url = normalize_url(url)
    domain = urlparse(parsed_url).netloc.replace("www.", "")
    for trusted in informational_trusted_domains:
        if domain == trusted or domain.endswith("." + trusted):
            return True
    return False

# =========================
# BANK DOMAINS
# =========================
bank_domains = [
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "paypal.com"
]

# =========================
# SHORTENERS
# =========================
shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl"]

# =========================
# RULE FUNCTIONS
# =========================
def is_trusted(url):
    parsed_url = normalize_url(url)
    domain = urlparse(parsed_url).netloc.replace("www.", "")

    for trusted in trusted_domains:
        if domain == trusted or domain.endswith("." + trusted):
            return True

    for tld in trusted_tlds:
        if domain.endswith(tld):
            return True

    return False


def is_bank(url):
    parsed_url = normalize_url(url)
    domain = urlparse(parsed_url).netloc.replace("www.", "")
    return any(domain == b or domain.endswith("." + b) for b in bank_domains)


def is_clean(url):
    return not any(x in url for x in ["@", ",,", "@@", "///", "--"])


def is_shortener(url):
    parsed_url = normalize_url(url)
    domain = urlparse(parsed_url).netloc.replace("www.", "")
    return any(domain == s or domain.endswith("." + s) for s in shorteners)


def is_typo(url):
    parsed_url = normalize_url(url)
    domain = urlparse(parsed_url).netloc.replace("www.", "")

    for legit in trusted_domains + bank_domains + informational_trusted_domains:
        similarity = SequenceMatcher(None, domain, legit).ratio()
        if similarity > 0.9 and domain != legit:
            return True

    return False


# =========================
# API FUNCTION
# =========================
def predict_url_api(url):
    normalized_url = normalize_url(url)
    parsed = urlparse(normalized_url)
    domain = parsed.netloc.replace("www.", "")
    
    # ANALYSIS BREAKDOWN
    analysis = {
        "domain": domain,
        "length": len(url),
        "https": normalized_url.startswith("https://"),
        "suspicious_keywords": [k for k in ["login", "secure", "verify", "account", "update", "banking"] if k in url.lower()],
        "is_ip": bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain))
    }

    # Check if this belongs to our informational trusted domains list
    is_inf_trusted = is_informational_trusted(url)

    # 🔥 TRUSTED FIRST (TOP PRIORITY)
    # If the domain is an informational trusted domain, we bypass this rule so that ML runs!
    if is_trusted(url) and not is_inf_trusted:
        res = {"result": "legitimate", "reason": "trusted domain", "analysis": analysis}
    # 🔹 THEN RULES
    elif is_shortener(url):
        res = {"result": "phishing", "reason": "shortened url", "analysis": analysis}
    elif is_typo(url):
        res = {"result": "phishing", "reason": "typo detected", "analysis": analysis}
    else:
        # 🔹 ML fallback
        text_vec = vectorizer.transform([url])
        feat_vec = np.array(extract_features(url)).reshape(1, -1)
        final = hstack([text_vec, feat_vec])

        prob = model.predict_proba(final)[0][1]
        result = "phishing" if prob > 0.75 else "legitimate"
        
        res = {
            "result": result, 
            "probability": float(prob),
            "analysis": analysis
        }

    # Apply display metadata reason if it belongs to informational trusted domains
    if is_inf_trusted:
        # Run ML fallback anyway to keep ML input, features, prediction, confidence, probabilities completely unaffected
        if "probability" not in res:
            text_vec = vectorizer.transform([url])
            feat_vec = np.array(extract_features(url)).reshape(1, -1)
            final = hstack([text_vec, feat_vec])
            prob = model.predict_proba(final)[0][1]
            res["probability"] = float(prob)
            
        res["result"] = "legitimate"
        res["reason"] = "Known trusted domain"

    return res