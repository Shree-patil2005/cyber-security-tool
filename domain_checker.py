import whois
from datetime import datetime

def domain_age_check(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date

        if isinstance(creation, list):
            creation = creation[0]

        age_days = (datetime.now() - creation).days

        if age_days < 30:
            return "HIGH", age_days
        elif age_days < 180:
            return "MEDIUM", age_days
        else:
            return "LOW", age_days

    except:
        return "HIGH", 0
