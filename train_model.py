from pathlib import Path
import random
import string

import pandas as pd
from joblib import dump
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, classification_report

from src.features import FEATURE_NAMES, extract_features

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "phishing_model.joblib"
DATA_PATH = BASE_DIR / "data" / "urls.csv"


LEGIT_DOMAINS = [
    "google.com", "microsoft.com", "github.com", "python.org",
    "wikipedia.org", "openai.com", "mozilla.org", "ubuntu.com",
    "amazon.com", "apple.com", "linkedin.com", "stackoverflow.com"
]

SUSPICIOUS_DOMAINS = [
    "secure-portal.example", "account-check.example",
    "verify-user.example", "support-login.example",
    "update-account.example", "customer-security.example"
]

PHISHING_DOMAINS = [
    "google-login.example", "microsoft-verify.example",
    "paypal-security.example", "amazon-account.example",
    "appleid-confirm.example", "bank-login.example",
    "secure-wallet.example", "account-verification.example"
]

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "secure", "update", "confirm",
    "password", "signin", "authentication", "wallet"
]


def random_token(length=8):
    chars = string.ascii_lowercase + string.digits
    return "".join(random.choice(chars) for _ in range(length))


def build_dataset(samples_per_class=400):
    rows = []

    # Legitimate URLs
    for _ in range(samples_per_class):
        domain = random.choice(LEGIT_DOMAINS)
        path = random.choice([
            "",
            "/about",
            "/contact",
            "/products",
            "/docs",
            "/help",
            "/news",
            "/search?q=python",
            "/users/profile",
        ])
        url = f"https://www.{domain}{path}"
        rows.append({"url": url, "label": "Legitimate"})

    # Suspicious URLs
    for _ in range(samples_per_class):
        domain = random.choice(SUSPICIOUS_DOMAINS)
        word1 = random.choice(SUSPICIOUS_WORDS)
        word2 = random.choice(SUSPICIOUS_WORDS)
        token = random_token(random.randint(4, 10))
        scheme = random.choice(["http", "https"])
        path = f"/{word1}/{word2}-{token}"
        query = random.choice([
            "",
            f"?session={token}",
            f"?id={random.randint(1000, 99999)}",
        ])
        url = f"{scheme}://{domain}{path}{query}"
        rows.append({"url": url, "label": "Suspicious"})

    # Phishing URLs: deliberately unusual structure and phishing indicators.
    for _ in range(samples_per_class):
        domain = random.choice(PHISHING_DOMAINS)
        prefix = random.choice([
            "login", "verify", "secure", "account", "signin",
            "confirm", "update", "password"
        ])
        token = random_token(random.randint(8, 18))
        hyphens = random.choice([
            "-secure-login-", "-verify-account-", "-security-check-",
            "-customer-login-", "-account-confirm-"
        ])
        scheme = random.choice(["http", "https"])
        subdomain = random.choice([
            "",
            "login.",
            "secure.",
            "verify.",
            "account.",
            "web."
        ])
        path = f"/{prefix}{hyphens}{token}/index.php"
        query = random.choice([
            f"?id={random.randint(100000, 999999)}&session={random_token(10)}",
            f"?redirect=https://{random.choice(LEGIT_DOMAINS)}/login",
            f"?verify={random_token(16)}",
        ])
        url = f"{scheme}://{subdomain}{domain}{path}{query}"
        rows.append({"url": url, "label": "Phishing"})

    random.shuffle(rows)
    return pd.DataFrame(rows)


def train_and_save():
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)

    df = build_dataset()

    # Save the generated training data so the project is reproducible.
    df.to_csv(DATA_PATH, index=False)

    X = df["url"].apply(extract_features)
    X = pd.DataFrame(X.tolist(), columns=FEATURE_NAMES)
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y,
    )

    model = Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(
            max_iter=3000,
            multi_class="auto",
            random_state=42
        )),
    ])

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    accuracy = accuracy_score(y_test, predictions)

    print(f"Model accuracy on generated test data: {accuracy:.2%}")
    print(classification_report(y_test, predictions))

    dump(
        {
            "model": model,
            "feature_names": FEATURE_NAMES,
            "classes": list(model.classes_),
        },
        MODEL_PATH,
    )

    print(f"Model saved to: {MODEL_PATH}")
    print(f"Dataset saved to: {DATA_PATH}")


if __name__ == "__main__":
    train_and_save()
