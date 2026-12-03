"""Deterministic URL deduplication and domain-disjoint evaluation split."""

from functools import lru_cache
from ipaddress import ip_address
from urllib.parse import urlsplit, urlunsplit

import pandas as pd
import tldextract
from sklearn.model_selection import StratifiedGroupKFold

NEITHER = "neither phishing nor malware"
LABEL_MAP = {"benign": NEITHER, "defacement": NEITHER,
             "phishing": "phishing", "malware": "malware"}
# Use the installed package's suffix snapshot, without a network refresh.
_suffixes = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def normalize_url(url):
    """Normalize host/scheme/default ports; preserve path and query semantics."""
    if not isinstance(url, str) or not url.strip():
        return None
    url = url.strip()
    try:
        parsed = urlsplit(url if "://" in url else "http://" + url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        if ":" in host:
            host = f"[{host}]"
        port = parsed.port
        if port is not None and (parsed.scheme.lower(), port) not in {
            ("http", 80), ("https", 443)
        }:
            host += f":{port}"
        # Preserve userinfo: it can change URL interpretation and model features.
        if "@" in parsed.netloc:
            host = parsed.netloc.rsplit("@", 1)[0] + "@" + host
        return urlunsplit((parsed.scheme.lower(), host, parsed.path or "/",
                           parsed.query, ""))
    except (ValueError, UnicodeError):
        return None


@lru_cache(maxsize=100_000)
def registered_domain(url):
    host = urlsplit(url).hostname
    try:
        return str(ip_address(host))
    except ValueError:
        result = _suffixes(host)
        return ".".join(part for part in (result.domain, result.suffix) if part) if result.suffix else host


def prepare_rows(raw):
    rows = raw[["url", "type"]].copy()
    rows["label"] = rows["type"].map(LABEL_MAP)
    if rows["label"].isna().any():
        raise ValueError("Dataset contains missing or unrecognized URL labels")
    rows["normalized_url"] = rows["url"].map(normalize_url)
    rows = rows.dropna(subset=["normalized_url"])
    # Do not arbitrarily pick a class for conflicting annotations.
    conflicts = rows.groupby("normalized_url")["label"].transform("nunique") > 1
    rows = rows.loc[~conflicts].drop_duplicates("normalized_url").copy()
    rows["domain_group"] = rows["normalized_url"].map(registered_domain)
    return rows.reset_index(drop=True)


def split_dataset(raw, legit_domains=()):
    rows = prepare_rows(raw)
    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    train_idx, test_idx = next(splitter.split(rows, rows["label"], rows["domain_group"]))
    train, test = rows.iloc[train_idx].copy(), rows.iloc[test_idx].copy()
    if set(train["label"]) != set(LABEL_MAP.values()) or set(test["label"]) != set(LABEL_MAP.values()):
        raise ValueError("Domain split must contain every class in both partitions")

    if legit_domains:
        synthetic = prepare_rows(pd.DataFrame({
            "url": [f"{scheme}://{domain}" for domain in legit_domains
                    for scheme in ("http", "https")], "type": "benign",
        }))
        # Never introduce held-out domains, duplicate URLs, or conflicting labels.
        synthetic = synthetic.loc[
            ~synthetic["domain_group"].isin(test["domain_group"])
            & ~synthetic["normalized_url"].isin(rows["normalized_url"])
        ]
        train = pd.concat([train, synthetic], ignore_index=True)
    assert set(train["domain_group"]).isdisjoint(test["domain_group"])
    assert set(train["normalized_url"]).isdisjoint(test["normalized_url"])
    return train.reset_index(drop=True), test.reset_index(drop=True)
