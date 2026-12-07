#!/usr/bin/env python3
"""
ml/make_sample_data.py — generates a SYNTHETIC url,label CSV for smoke-testing the pipeline only.

!! Do NOT report metrics from a model trained on this file. The patterns are invented by the
!! generator, so any classifier will score ~100%. Use a real dataset for your project report.
"""
import csv, random, sys

random.seed(7)
LEGIT_HOSTS = ["github.com", "wikipedia.org", "stackoverflow.com", "bbc.co.uk", "nytimes.com", "python.org",
               "mozilla.org", "gov.in", "ncert.nic.in", "iitk.ac.in", "medium.com", "reddit.com", "paypal.com",
               "microsoft.com", "google.com", "amazon.in", "apple.com", "linkedin.com", "flipkart.com", "zomato.com"]
LEGIT_PATHS = ["", "/", "/docs/getting-started", "/wiki/Phishing", "/questions/12345/how-to-parse-json",
               "/news/technology-1234567", "/pricing", "/about/team", "/products/laptops?page=2", "/blog/2024/05/release-notes",
               "/signin", "/account/settings", "/help/contact-us"]
BRANDS = ["paypal", "microsoft", "google", "amazon", "netflix", "sbi", "hdfc", "icici", "paytm", "dhl", "apple", "facebook"]
WORDS = ["login", "verify", "secure", "update", "account", "confirm", "billing", "wallet", "unlock", "support"]
TLDS = ["xyz", "top", "click", "icu", "buzz", "info", "online", "site", "co", "net"]


def rand_token(n):
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def phish():
    kind = random.random()
    b, w, t = random.choice(BRANDS), random.choice(WORDS), random.choice(TLDS)
    if kind < 0.35:
        host = f"{b}-{w}.{t}"
    elif kind < 0.6:
        host = f"{w}.{b}.{rand_token(random.randint(5, 9))}.{t}"
    elif kind < 0.75:
        host = ".".join(str(random.randint(1, 254)) for _ in range(4))
    elif kind < 0.9:
        host = f"{rand_token(random.randint(8, 16))}.{t}"
    else:
        host = f"xn--{rand_token(8)}.{t}"
    path = random.choice(["/" + w + "/" + rand_token(6), "/" + b + "/" + w + ".php?id=" + rand_token(10),
                          "/wp-includes/" + rand_token(5) + "/" + w, "/" + rand_token(20)])
    scheme = random.choice(["http", "http", "https"])
    return f"{scheme}://{host}{path}"


def legit():
    host = random.choice(LEGIT_HOSTS)
    sub = random.choice(["", "www.", "www.", "docs.", "mail.", "en."])
    return f"https://{sub}{host}{random.choice(LEGIT_PATHS)}"


rows = [(phish(), 1) for _ in range(1500)] + [(legit() + ("?r=" + rand_token(4) if random.random() < 0.3 else ""), 0) for _ in range(1500)]
random.shuffle(rows)
out = sys.argv[1] if len(sys.argv) > 1 else "ml/out/synthetic_sample.csv"
import os
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["url", "label"])
    w.writerows(rows)
print("wrote", out, len(rows), "rows (SYNTHETIC - pipeline test only)")
