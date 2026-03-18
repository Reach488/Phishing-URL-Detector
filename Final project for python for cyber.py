import tkinter as tk
from tkinter import messagebox
import re
import tldextract
import whois
from urllib.parse import urlparse
from datetime import datetime

# Phishing Keywords and Shorteners
PHISHING_KEYWORDS = r"login|verify|account|secure|bank|signin|update|alert|password|suspicious"

PHISHING_URLS = ["examplephishing.com", "malicioussite.com", "phishingsite.com"]

URL_SHORTENERS = [
    "bit.ly", "goo.gl", "t.co", "tinyurl.com", "ow.ly", "is.gd", "adf.ly",
    "shorte.st", "mcaf.ee", "linkbucks.com", "buff.ly", "v.gd", "lnkd.in",
    "qik.com", "amzn.to", "fb.me", "tr.im", "clik.im", "dropboxurl.com",
    "rocketlink.io", "shorturl.at", "po.st", "yadi.sk", "cut.ly", "x.co",
    "smsh.me", "u.to", "j.mp", "rb.gy", "fastly.cc", "vrlps.com", "dai.ly",
    "mylinkvault.com", "zmurl.com", "t1p.co"
]

def is_valid_url(url):
    parsed = urlparse(url)
    return all([parsed.scheme, parsed.netloc])

def is_suspicious_url(url):
    suspicious_signs = 0
    reasons = []

    ext = tldextract.extract(url)
    domain = ext.domain
    full_domain = f"{ext.subdomain}.{ext.domain}.{ext.suffix}"
    root_domain = f"{ext.domain}.{ext.suffix}"

    # Rule 1: IP address used instead of domain
    if re.match(r"http[s]?://\d{1,3}(\.\d{1,3}){3}", url):
        suspicious_signs += 1
        reasons.append("Uses IP address instead of domain")

    # Rule 2: Too many subdomains
    subdomain_count = len(ext.subdomain.split(".")) if ext.subdomain else 0
    if subdomain_count > 2:
        suspicious_signs += 1
        reasons.append("Unusually many subdomains")

    # Rule 3: Contains '@' or hyphen
    if "@" in url or "-" in url:
        suspicious_signs += 1
        reasons.append("Contains '@' or hyphen (-)")

    # Rule 4: Not HTTPS
    if not url.startswith("https://"):
        suspicious_signs += 1
        reasons.append("Does not use HTTPS")

    # Rule 5: Digits in domain
    if any(char.isdigit() for char in domain):
        suspicious_signs += 1
        reasons.append("Domain contains digits")

    # Rule 6: Suspicious TLD
    if ext.suffix in ['tk', 'ml', 'ga', 'cf', 'gq']:
        suspicious_signs += 1
        reasons.append("Uses suspicious TLD (.tk, .ml, etc.)")

    # Rule 7: Phishing keywords
    if re.search(PHISHING_KEYWORDS, url.lower()):
        suspicious_signs += 1
        reasons.append("Contains phishing-related keywords")

    # Rule 8: Non-ASCII characters
    if any(ord(char) > 127 for char in full_domain):
        suspicious_signs += 1
        reasons.append("Uses non-ASCII characters (possible IDN homograph)")

    # Rule 9: Double letters
    if any(domain[i] == domain[i + 1] for i in range(len(domain) - 1)):
        suspicious_signs += 1
        reasons.append("Contains repeated letters (e.g. gmaill, paypaal)")

    # Rule 10: Blacklist
    if any(phish in url for phish in PHISHING_URLS):
        suspicious_signs += 1
        reasons.append("URL found in known phishing blacklist")

    # Rule 11: URL Shortener
    if any(shortener in url for shortener in URL_SHORTENERS):
        suspicious_signs += 1
        reasons.append("Uses URL shortener (e.g. bit.ly, tinyurl)")

    # Rule 12: WHOIS domain age check
    try:
        domain_info = whois.whois(root_domain)
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            age_days = (datetime.now() - creation_date).days
            if age_days < 180:
                suspicious_signs += 1
                reasons.append("Domain is newly registered (< 6 months)")
        else:
            suspicious_signs += 1
            reasons.append("Domain creation date not available")
    except Exception:
        reasons.append("WHOIS lookup failed")

    return suspicious_signs, reasons

# --------------------- GUI ------------------------

def check_url(event=None):
    url = url_entry.get().strip()
    if not url:
        messagebox.showerror("Error", "Please enter a URL.")
        return

    if not is_valid_url(url):
        messagebox.showerror("Error", "Invalid URL format.")
        return

    try:
        score, reasons = is_suspicious_url(url)
        if score >= 3:
            result = "High chance of phishing!"
        elif score == 2:
            result = "Medium risk. Be cautious."
        else:
            result = "Low risk of phishing!"

        message = f"Suspicious patterns found: {score}/5\n"
        if reasons:
            message += "\nReasons:\n- " + "\n- ".join(reasons)

        result_label.config(text=f"{result}\n\n{message}")
    except Exception as e:
        messagebox.showerror("Error", str(e))

def clear_fields():
    url_entry.delete(0, tk.END)
    result_label.config(text="")

# -------------------- GUI Design --------------------

root = tk.Tk()
root.title("Phishing URL Detector")
root.geometry("520x520")

# Title
title_label = tk.Label(root, text="Simple Phishing URL Detector", font=("Arial", 18, "bold"))
title_label.pack(pady=20)

# URL Entry
url_entry = tk.Entry(root, width=45, font=("Arial", 12))
url_entry.pack(pady=15)
url_entry.bind("<Return>", check_url)

# Buttons Frame
button_frame = tk.Frame(root)
button_frame.pack(pady=10)

check_button = tk.Button(button_frame, text="Check URL", command=check_url, fg="green", font=("Arial", 12))
check_button.grid(row=0, column=0, padx=10)

clear_button = tk.Button(button_frame, text="Clear", command=clear_fields, fg="red", font=("Arial", 12))
clear_button.grid(row=0, column=1, padx=10)

# Result Label
result_label = tk.Label(root, text="", font=("Arial", 12), justify=tk.LEFT, wraplength=460)
result_label.pack(pady=20)

# Run the GUI
root.mainloop()
