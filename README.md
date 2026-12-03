# Phishing Detector (STILL WIP!) LOTS OF BUGS

A ml project that classifies URLs as **phishing**, **malware**, or **normal** based on structural and lexical features extracted directly from the URL string. no live requests to url to fetch n stuff

## Overview

- Trained on ~651k labeled URLs from the [Malicious URLs Dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) (Kaggle).
- Model: Random Forest classifier (scikit-learn), with class weighting to increase phishing recall since that was an issue
- Tested against a live OpenPhish feed for out-of-training testing with more recent links, as the kaggle database IS dated from around 2016.
- VERY MUCH IN PROGRESS. false positives WILL happen



## some issues
- Training data is a few years old, live validation currently checks phishing recall only against live known phishing links
- no homograph attack stuff since false positives and too little appeared in databases to be worth it for now
- maybe a whois lookup after everything is wrapped up into a nice frontend webapp, not really useful for now though would greately increase detection rates of homograph and phishing links i believe


## Setup

### 1. Clone the repository

```bash
git clone https://github.com/BoooTao/phishing-detector.git
cd phishing-detector
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install pandas numpy scikit-learn matplotlib tldextract requests joblib fastapi uvicorn pydantic
```

### 4. Prepare datasets

```bash
mkdir -p data models
```

Download the following datasets:

- [Kaggle Malicious URLs Dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) — save as `data/malicious_phish.csv`.
- [PhishTank Verified URLs](https://data.phishtank.com/data/online-valid.csv) — save as `data/verified_online.csv`.

The OpenPhish feed is fetched automatically during evaluation.

### 5. Train and evaluate the model

```bash
python main.py
```

The trained model is saved to `models/phishing_rf_model.joblib`.

### 6. Classify URLs

```bash
python predict.py "https://example.com"
```

### 7. Run the API (optional)

```bash
uvicorn api:app --reload
```

API documentation is available at http://127.0.0.1:8000/docs.


## Results

Random Forest classifier with 15 URL-based features, evaluated using an 80/20 domain-disjoint train-test split.

- Original dataset: 651,191 URLs
- Training samples: 506,358
- Testing samples: 126,579
- Overall accuracy: **85%**

| Class | Precision | Recall | F1 Score |
|---|---:|---:|---:|
| Neither phishing nor malware | 94% | 91% | 92% |
| Phishing | 50% | 68% | 58% |
| Malware | 86% | 28% | 42% |

### External Validation (2026)

| Dataset | Detected | Total | Recall |
|---|---:|---:|---:|
| OpenPhish | 168 | 300 | 56.0% |
| PhishTank | 72,243 | 75,467 | 95.7% |

### Top 5 Features

| Feature | Importance |
|---|---:|
| Path depth | 19.79% |
| URL length | 17.09% |
| Number of subdomains | 12.31% |
| Domain length | 11.11% |
| Brand edit distance | 7.95% |

### Confusion Matrix

![Confusion Matrix](random_images/matrix.png)
