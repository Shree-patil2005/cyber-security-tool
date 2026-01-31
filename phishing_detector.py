import requests
import tldextract
import whois
from bs4 import BeautifulSoup
from datetime import datetime
from urllib.parse import urlparse

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Referrer-Policy"
]

def is_valid_url(url):
    parsed = urlparse(url)
    return parsed.scheme and parsed.netloc

def detect_phishing(url):
    score = 0
    reasons = []
    report = {}

    
    if not url.startswith("http"):
        url = "https://" + url

    if not is_valid_url(url):
        return "❌ Invalid URL", 100, ["Invalid URL format"], {}

    
    report["https"] = url.startswith("https")
    if not report["https"]:
        score += 15
        reasons.append("No HTTPS detected")

    
    if len(url) > 75:
        score += 10
        reasons.append("Long URL length")

    
    if "@" in url:
        score += 20
        reasons.append("Suspicious '@' symbol")

    
    ext = tldextract.extract(url)
    domain = f"{ext.domain}.{ext.suffix}"
    report["domain"] = domain

    
    try:
        info = whois.whois(domain)
        creation = info.creation_date
        if isinstance(creation, list):
            creation = creation[0]

        if creation:
            age = (datetime.now() - creation).days
            report["domain_age"] = age
            if age < 180:
                score += 15
                reasons.append("Recently registered domain")
        else:
            report["domain_age"] = "Unknown"
            score += 10
            reasons.append("Domain age unknown")
    except:
        report["domain_age"] = "Unknown"
        score += 10
        reasons.append("WHOIS lookup failed")

    
    try:
        response = requests.get(url, timeout=6)
        headers = response.headers

        missing = [h for h in SECURITY_HEADERS if h not in headers]
        report["missing_headers"] = missing

        if len(missing) >= 3:
            score += 15
            reasons.append("Multiple security headers missing")

        
        soup = BeautifulSoup(response.text, "html.parser")
        report["login_form"] = False
        for form in soup.find_all("form"):
            if form.find("input", {"type": "password"}):
                score += 15
                report["login_form"] = True
                reasons.append("Login form detected")
                break

    except:
        score += 25
        reasons.append("Website not reachable")
        report["missing_headers"] = []
        report["login_form"] = False

    
    if score >= 60:
        status = "🚨 Malicious Website"
    elif score >= 30:
        status = "⚠️ Suspicious Website"
    else:
        status = "✅ Legitimate Website"

    report["risk"] = score
    return status, score, reasons, report
