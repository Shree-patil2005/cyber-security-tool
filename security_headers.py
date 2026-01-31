import requests

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Strict-Transport-Security"
]

def analyze_headers(url):
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers

        missing = []
        for h in SECURITY_HEADERS:
            if h not in headers:
                missing.append(h)

        risk = "LOW"
        if len(missing) >= 3:
            risk = "HIGH"
        elif len(missing) == 2:
            risk = "MEDIUM"

        return risk, missing

    except:
        return "HIGH", ["Unable to fetch headers"]
