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

    # Dynamic Explanations Generation based on extracted URL features
    explanations = []
    
    # Use temporary normalization ONLY for explanation checks
    check_url = url
    if not check_url.startswith("http"):
        check_url = "https://" + check_url
        
    check_parsed = urlparse(check_url)
    check_domain = check_parsed.netloc.replace("www.", "")
    check_domain_lower = check_domain.lower()
    
    is_phish_res = res["result"] == "phishing"
    has_https = check_url.startswith("https://")
    
    is_trusted_dom = False
    for t in trusted_domains + informational_trusted_domains:
        if check_domain_lower == t or check_domain_lower.endswith("." + t):
            is_trusted_dom = True
            break
            
    susp_words = [k for k in ["login", "secure", "verify", "account", "update", "banking"] if k in check_url.lower()]
    has_susp_keywords = len(susp_words) > 0
    subdomain_count = check_domain.count('.')
    has_multiple_subdomains = subdomain_count >= 2
    is_length_high = len(check_url) > 75
    
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", check_domain))
    has_susp_structure = any(x in check_url for x in ["@", ",,", "@@", "///", "--"]) or is_ip
    
    if not is_phish_res:
        if has_https:
            explanations.append("Secure HTTPS connection detected")
        if is_trusted_dom:
            explanations.append("Known trusted domain")
        if not has_susp_keywords:
            explanations.append("No suspicious keywords detected")
        if not has_susp_structure and not has_multiple_subdomains and not is_length_high:
            explanations.append("URL structure appears normal")
        
        prob_val = res.get("probability", 0.0)
        if prob_val < 0.25:
            explanations.append("Low phishing probability")
    else:
        if not has_https:
            explanations.append("No HTTPS security")
        if has_susp_keywords:
            explanations.append("Suspicious keywords detected")
        if has_multiple_subdomains:
            explanations.append("Multiple subdomains detected")
        if is_length_high:
            explanations.append("URL length unusually high")
        if has_susp_structure:
            explanations.append("Suspicious URL structure")
            
        if not explanations:
            explanations.append("Suspicious URL structure")
            
    res["explanations"] = explanations

    return res