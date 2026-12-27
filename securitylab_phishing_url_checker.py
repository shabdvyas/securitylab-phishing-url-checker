"""Phishing URL Checker - defensive heuristic awareness tool (not a guarantee)."""
import re
from urllib.parse import urlparse

BRANDS = ["paypal","google","amazon","microsoft","apple","netflix","instagram","facebook","hdfc","sbi","icici"]
SUSPICIOUS_TLDS = {".zip",".mov",".xyz",".top",".click",".gq",".tk",".ml",".work",".support"}
KEYWORDS = ["login","verify","secure","update","confirm","account","banking","free","prize","urgent"]

def check_url(url: str):
    flags, score = [], 0
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    full = url.lower()
    if parsed.scheme != "https":
        score += 15; flags.append("Not HTTPS (+15)")
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host):
        score += 30; flags.append("Host is a raw IP address (+30)")
    if "@" in url.split("://",1)[-1].split("/")[0]:
        score += 30; flags.append("Contains '@' - real destination hides after it (+30)")
    if "xn--" in host:
        score += 20; flags.append("Punycode host - possible lookalike letters (+20)")
    if host.count(".") >= 3:
        score += 10; flags.append("Many subdomains (+10)")
    if host.count("-") >= 2:
        score += 10; flags.append("Many hyphens in host (+10)")
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 15; flags.append(f"Suspicious TLD {tld} (+15)"); break
    for brand in BRANDS:
        if brand in host and not host.endswith(brand + ".com") and brand + "." not in host.split(".")[0] + ".":
            score += 25; flags.append(f"Brand '{brand}' in host but not its real domain (+25)"); break
        if brand in full.split(host,1)[-1] if host else False:
            score += 10; flags.append(f"Brand '{brand}' only in path (+10)"); break
    hits = [k for k in KEYWORDS if k in full]
    if len(hits) >= 2:
        score += 10; flags.append(f"Pressure keywords {hits} (+10)")
    if len(url) > 75:
        score += 10; flags.append("Unusually long URL (+10)")
    score = min(100, score)
    verdict = "HIGH RISK" if score >= 50 else "SUSPICIOUS" if score >= 25 else "Looks OK (still verify)"
    return score, verdict, flags

def main():
    print("=== Phishing URL Checker (heuristic) ===\n")
    urls = ["https://www.google.com/search?q=python",
            "https://shabdvyas.in",
            "http://paypal-secure-login.verify-account.xyz/login",
            "http://192.168.10.5@evil-example.com/banking/confirm",
            "https://xn--gogle-2ya.com/account/update"]
    for url in urls:
        score, verdict, flags = check_url(url)
        print(f"[{score:3}/100] {verdict:<24} {url}")
        for f in flags: print(f"           - {f}")
    print("\nLesson: heuristics catch common tricks, but always check the real domain before entering credentials.")

if __name__ == "__main__":
    main()
