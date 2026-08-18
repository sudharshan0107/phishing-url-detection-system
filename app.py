from pathlib import Path
from datetime import datetime
import sqlite3
import os

from flask import Flask, render_template, request

from src.predictor import predict_url

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "phishing_model.joblib"
DB_PATH = BASE_DIR / "data" / "scans.db"

app = Flask(__name__)


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                prediction TEXT NOT NULL,
                risk_score REAL NOT NULL,
                scanned_at TEXT NOT NULL
            )
        """)
        conn.commit()


def ensure_model():
    if not MODEL_PATH.exists():
        from train_model import train_and_save
        train_and_save()


def save_scan(url, prediction, risk_score):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scans (url, prediction, risk_score, scanned_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                url,
                prediction,
                float(risk_score),
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
        conn.commit()


def get_recent_scans(limit=10):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute(
            """
            SELECT id, url, prediction, risk_score, scanned_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return rows


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None
    url = ""

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if not url:
            error = "Please enter a URL."

        else:
            try:
                result = predict_url(url, MODEL_PATH)

                save_scan(
                    url,
                    result["prediction"],
                    result["risk_score"]
                )

            except ValueError as exc:
                error = str(exc)

            except Exception as exc:
                error = f"Unable to analyze the URL: {exc}"

    return render_template(
        "index.html",
        result=result,
        error=error,
        url=url,
    )


@app.route("/history")
def history():
    return render_template(
        "history.html",
        scans=get_recent_scans(50)
    )


@app.route("/health")
def health():
    return {
        "status": "ok",
        "model_exists": MODEL_PATH.exists()
    }


if __name__ == "__main__":
    init_db()
    ensure_model()

    port = int(os.environ.get("PORT", 5000))

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )
    