import re
import requests
from urllib.parse import urlparse

# configuration
PH_TRUSTED_DOMAINS = {
    "gcash.com", "globe.com.ph", "maya.ph", "paymaya.com",
    "bpi.com.ph", "bdo.com.ph", "unionbankph.com", "metrobank.com.ph", "landbank.com",
    "lazada.com.ph", "shopee.ph",
}

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update",
    "confirm", "suspend", "locked", "urgent", "click",
    "free", "prize", "winner", "claim"
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "short.link",
    "me-qr.com", "q.me-qr.com", "qr.link",
    "rb.gy", "cutt.ly", "shorturl.at"
}

# functions

def extract_domain(url):
    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        if domain.startswith("www."):
            domain = domain[4:]
        return domain.lower()
    except:
        return None

def follow_redirects(url, max_redirects=5):
    hops = [url]
    current_url = url

    try:
        for _ in range(max_redirects):
            response = requests.head(current_url, allow_redirects=False, timeout=5)

            if response.status_code in (301, 302, 307, 308):
                next_url = response.headers.get('location')
                if next_url:
                    if next_url.startswith('/'):
                        parsed = urlparse(current_url)
                        next_url = f"{parsed.scheme}://{parsed.netloc}{next_url}"

                    hops.append(next_url)
                    current_url = next_url
                else:
                    break
            else:
                break
    except requests.RequestException as e:
        print(f"Could not follow redirect: {e}")

    return current_url, hops

def is_url_shortener(url):
    domain = extract_domain(url)
    if not domain:
        return False
    
    for shortener in URL_SHORTENERS:
        if domain == shortener or domain.endswith("." + shortener):
            return True
    return False    

def check_trusted_domain(url):
    domain = extract_domain(url)
    if not domain:
        return False, None

    for trusted in PH_TRUSTED_DOMAINS:
        if domain == trusted or domain.endswith("." + trusted):
            return True, trusted

    return False, domain

def count_suspicious_features(url):
    url_lower = url.lower()
    score = 0
    reasons = []

    if len(url) > 75:
        score += 1
        reasons.append(f"Long URL ({len(url)} characters)")

    domain = extract_domain(url)
    if domain and domain.count('.') > 2:
        score += 1
        reasons.append("Multiple domain levels")

    ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    if re.search(ip_pattern, url):
        score += 2
        reasons.append("Contains IP address (very suspicious!)")

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url_lower:
            score += 1
            reasons.append(f"Suspicious keyword: {keyword}")
            break
    domain = extract_domain(url)
    if domain:
        for trusted in PH_TRUSTED_DOMAINS:
            brand_name = trusted.split('.')[0]

            if brand_name in domain and domain != trusted and not domain.endswith("." + trusted):
                score += 3
                reasons.append(f"Potential brand impersonation  {brand_name}")

    if '@' in url:
        score += 2
        reasons.append("Contains @ symbol")

    return score, reasons

def analyze_url(url):
    print(f"\n{'=' * 50}")
    print(f" Analyzing URL: {url}")
    print('=' * 50)
    
    # 1. Handle Shorteners
    if is_url_shortener(url):
        print(" Detected URL shortener! Following redirects...")
        final_url, hops = follow_redirects(url)

        if len(hops) > 1:
            print(f"Redirect Chain:")
            for i, hop in enumerate(hops):
                prefix = "   └─>" if i == len(hops)-1 else "   ├─>"
                print(f"{prefix} {hop}")

        url = final_url
        print(f"\n Analyzing destination: {url}")

    #check Trusted
    is_trusted, trusted_name = check_trusted_domain(url)

    if is_trusted:
        print(f" Trust Verified: {trusted_name}")
        return "Safe", 0, []

    #check Suspicious
    score, reasons = count_suspicious_features(url)
        
    if score == 0:
        verdict = "Safe"
    elif score <= 2:
        verdict = "Suspicious"
    else:
        verdict = "Malicious"

    print(f" Suspicion Score: {score}")
    if reasons:
        print(" Reasons:")
        for reason in reasons:
            print(f"   - {reason}")
    print(f"\n VERDICT: {verdict}")
    
    return verdict, score, reasons

if __name__ == "__main__":
    # test
    analyze_url("https://www.gcash.com/send-money")