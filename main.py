import pandas as pd
import numpy as np
from dataset_split import NEITHER, split_dataset
from sklearn.ensemble import RandomForestClassifier
import matplotlib.pyplot as plt
import re
from urllib.parse import urlparse
import tldextract
from sklearn.metrics import classification_report
import math
from collections import Counter
import requests
import joblib


#feature list for model
FEATURE_COLS = [
    "url_length", "domain_length", "num_dots", "num_hyphens", "num_digits",
    "num_special_chars", "has_ip", "has_at_symbol", "is_https",
    "num_subdomains", "path_depth", "has_shortener", "has_suspicious_word",
    "has_wp_path", "brand_edit_dist",
]


LEGIT_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "amazon.com", "wikipedia.org",
    "twitter.com", "instagram.com", "linkedin.com", "reddit.com", "netflix.com",
    "microsoft.com", "apple.com", "github.com", "stackoverflow.com", "yahoo.com",
    "bing.com", "twitch.tv", "spotify.com", "zoom.us", "dropbox.com",
    "adobe.com", "salesforce.com", "paypal.com", "ebay.com", "airbnb.com",
    "uber.com", "pinterest.com", "wordpress.com", "shopify.com", "cnn.com",
    "bbc.com", "nytimes.com", "espn.com", "imdb.com", "walmart.com",
]

SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update", "confirm", "bank", "signin"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"]
WP_PATHS = ["wp-content", "wp-admin", "wp-includes"]
#prob lots of false positives

#typosquat list
BRANDS = ["paypal", "amazon", "apple", "google", "microsoft", "facebook",
          "netflix", "bankofamerica", "wellsfargo", "chase", "instagram"]

#since www exists

def get_domain_label(domain):
    extracted = tldextract.extract(domain)
    return extracted.domain if extracted.domain else domain

#amount of change needed to get to a diff string, for typosquat.
def levenshtein(a, b):
    if len(a) < len(b):
        return levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    previous_row = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        current_row = [i + 1]
        for j, cb in enumerate(b):
            current_row.append(min(
                previous_row[j + 1] + 1,        # deletion
                current_row[j] + 1,             # insertion
                previous_row[j] + (ca != cb),   # substitution
            ))
        previous_row = current_row
    return previous_row[-1]




def extract(url):
    if not isinstance(url, str):
        url = ""

    if url and "://" not in url:
        url = "http://" + url

    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        path = parsed.path
    except ValueError:
        domain = ""
        path = ""

    domain_label = get_domain_label(domain)
    brand_dist = min((levenshtein(domain_label, b) for b in BRANDS), default=99)


    return {
        "url_length": len(url),
        "domain_length": len(domain),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_special_chars": sum(url.count(c) for c in "@%=&?"),
        "has_ip": bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain)),
        "has_at_symbol": "@" in url,
        "is_https": url.startswith("https://"),
        "num_subdomains": max(domain.count(".") - 1, 0),
        "path_depth": path.count("/"),
        "has_shortener": any(s in domain for s in SHORTENERS),
        "has_suspicious_word": any(w in url.lower() for w in SUSPICIOUS_WORDS),
        "has_wp_path": any(p in path.lower() for p in WP_PATHS),
        "brand_edit_dist": brand_dist,
    }

def fetch_openphish():
    resp = requests.get("https://openphish.com/feed.txt")
    resp.raise_for_status()
    return [line.strip() for line in resp.text.splitlines() if line.strip()]


def has_lang_subdomain(url):
    try:
        domain = urlparse(url if "://" in url else "http://" + url).netloc
    except ValueError:
        return False
    labels = domain.split(".")
    lang_codes = {"en", "de", "fr", "es", "it", "pt", "ja", "zh"}
    return len(labels) > 2 and any(label in lang_codes for label in labels[:-2])


def main():
    df = pd.read_csv("data/malicious_phish.csv")

    train_rows, test_rows = split_dataset(df, LEGIT_DOMAINS)
    print(f"Raw rows: {len(df)}; training rows: {len(train_rows)}; test rows: {len(test_rows)}")
    print("Domain-disjoint class counts:")
    print(pd.concat({"train": train_rows["label"].value_counts(),
                     "test": test_rows["label"].value_counts()}, axis=1).fillna(0))
    # Save membership so reported results can be audited and reproduced.
    train_rows.to_csv("data/train_split.csv", index=False)
    test_rows.to_csv("data/test_split.csv", index=False)
    df = pd.concat([train_rows, test_rows], ignore_index=True)

    print(df.columns)
    print(df.head())
    print(df["type"].value_counts())

    feature_df = df["url"].apply(extract).apply(pd.Series)
    df = pd.concat([df, feature_df], axis = 1)

    print(df.head())

    #sub check
    lang_mask = df["url"].apply(has_lang_subdomain)
    print(df[lang_mask]["label"].value_counts())

    # explore whtv
    print(df["label"].value_counts())
    print(df.isna().sum())

    feature_cols = ["url_length", "num_dots", "num_hyphens", "has_ip",
                    "has_suspicious_word", "num_subdomains"]

    class_means = df.groupby("label")[feature_cols].mean()
    print(class_means.to_string())


    #actual classifying

    X = df[FEATURE_COLS].astype(float)
    y= df["label"]

    X_train, X_test = X.iloc[:len(train_rows)], X.iloc[len(train_rows):]
    y_train, y_test = y.iloc[:len(train_rows)], y.iloc[len(train_rows):]


    model = RandomForestClassifier(random_state=42, n_jobs=-1,
                                   class_weight={NEITHER: 1, "phishing": 3, "malware": 1},

                                   )

    model.fit(X_train, y_train)
    importances = pd.Series(model.feature_importances_, index=FEATURE_COLS)
    print(f"feature importances")
    print(importances.sort_values(ascending=False).to_string())
    predictions = model.predict(X_test)


    #report = classification_report(y_test, predictions, output_dict=True)
    print(f"start of report")
    print(classification_report(y_test, predictions))

    from sklearn.metrics import ConfusionMatrixDisplay

    fig, ax = plt.subplots(figsize=(8, 6))

    ConfusionMatrixDisplay.from_predictions(
        y_test,
        predictions,
        labels=["malware", NEITHER, "phishing"],
        display_labels=["malware", "neither", "phishing"],
        cmap="viridis",
        values_format="d",
        xticks_rotation="horizontal",
        colorbar=True,
        ax=ax
    )

    ax.set_title("Random Forest Confusion Matrix")
    ax.set_xlabel("Predicted label")
    ax.set_ylabel("True label")

    plt.tight_layout()
    plt.savefig("confusion_matrix.png", dpi=300, bbox_inches="tight")
    plt.show()

    # opehphish check
    live_urls = fetch_openphish()
    live_features = pd.DataFrame([extract(u) for u in live_urls])
    X_live = live_features[FEATURE_COLS].astype(float)


    live_predictions = model.predict(X_live)
    caught = (live_predictions == "phishing").sum()
    print(f"live OpenPhish recall: {caught}/{len(live_predictions)} = {caught / len(live_predictions):.3f}")

    pt = pd.read_csv("./data/verified_online.csv")
    pt_urls = pt["url"].dropna().to_list()
    pt_features = pd.DataFrame([extract(u) for u in pt_urls])
    X_pt = pt_features[FEATURE_COLS].astype(float)
    live_predictions = model.predict(X_pt)
    caught = (live_predictions == "phishing").sum()
    print(f"live PT recall: {caught}/{len(live_predictions)} = {caught / len(live_predictions):.3f}")

   # end of check

    joblib.dump(model, "models/phishing_rf_model.joblib", compress=3)
    print("random forest model exported successfully")

    print("fin")

if __name__ == "__main__":
    main()


