from pathlib import Path
from joblib import load
import pandas as pd

from .features import FEATURE_NAMES, extract_features


DISPLAY_NAMES = {
    "Legitimate": "Legitimate",
    "Suspicious": "Suspicious",
    "Phishing": "Phishing",
}


def _risk_from_probabilities(probabilities, classes):
    """
    Convert model probabilities into a simple user-facing risk score.
    Phishing contributes 100% of its probability and Suspicious contributes 60%.
    """
    probability_map = dict(zip(classes, probabilities))
    phishing = probability_map.get("Phishing", 0.0)
    suspicious = probability_map.get("Suspicious", 0.0)

    risk = (phishing * 100.0) + (suspicious * 60.0)
    return max(0.0, min(100.0, risk))


def _risk_level(score):
    if score < 30:
        return "Low"
    if score < 70:
        return "Medium"
    return "High"


def _build_reasons(url, features, prediction):
    reasons = []

    if features["uses_https"] == 0:
        reasons.append("The URL does not use HTTPS.")

    if features["has_ip"]:
        reasons.append("The hostname is an IP address instead of a normal domain.")

    if features["suspicious_word_count"] > 0:
        reasons.append(
            "The URL contains security-sensitive words such as login, verify, "
            "account, secure, or password."
        )

    if features["subdomain_count"] >= 2:
        reasons.append("The URL contains multiple subdomains.")

    if features["at_count"] > 0:
        reasons.append("The URL contains an @ symbol.")

    if features["url_length"] > 100:
        reasons.append("The URL is unusually long.")

    if features["hyphen_count"] >= 4:
        reasons.append("The URL contains many hyphens.")

    if features["is_shortened"]:
        reasons.append("The URL uses a known URL-shortening service.")

    if features["query_length"] > 60:
        reasons.append("The URL contains a long query string.")

    if not reasons:
        reasons.append("No strong suspicious URL indicators were detected.")

    if prediction == "Legitimate":
        # Keep the explanation conservative: URL analysis is not a guarantee.
        reasons.append(
            "The URL structure looks comparatively normal based on the trained model."
        )

    return reasons[:6]


def predict_url(url, model_path):
    model_path = Path(model_path)

    if not model_path.exists():
        raise FileNotFoundError("The ML model has not been trained yet.")

    bundle = load(model_path)
    model = bundle["model"]

    features = extract_features(url)
    X = pd.DataFrame([[features[name] for name in FEATURE_NAMES]],
                     columns=FEATURE_NAMES)

    prediction = str(model.predict(X)[0])
    probabilities = model.predict_proba(X)[0]
    classes = [str(item) for item in model.classes_]

    risk_score = _risk_from_probabilities(probabilities, classes)

    # Make the displayed class and risk level consistent.
    if prediction == "Phishing":
        risk_score = max(risk_score, 70.0)
    elif prediction == "Suspicious":
        risk_score = min(max(risk_score, 30.0), 69.9)
    else:
        risk_score = min(risk_score, 29.9)

    return {
        "prediction": DISPLAY_NAMES.get(prediction, prediction),
        "risk_score": round(risk_score, 2),
        "risk_level": _risk_level(risk_score),
        "features": features,
        "reasons": _build_reasons(url, features, prediction),
    }
