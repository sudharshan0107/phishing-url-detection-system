# Phishing URL Detection System Using Machine Learning

A beginner-friendly Cyber Security project built with Python, Flask, Scikit-learn and SQLite.

## Features

- URL input and validation
- Static URL feature extraction
- Three-class ML prediction:
  - Legitimate
  - Suspicious
  - Phishing
- Risk score
- Explanation of detected URL indicators
- Scan history stored in SQLite
- Responsive web interface
- Does not open or execute the submitted URL

## Technology Stack

- Python
- Flask
- Scikit-learn
- Pandas
- Joblib
- SQLite
- HTML
- CSS

## Project Structure

```text
phishing_url_detection_system/
│
├── app.py
├── train_model.py
├── requirements.txt
├── README.md
│
├── data/
│   ├── urls.csv              # generated automatically
│   └── scans.db              # generated automatically
│
├── models/
│   └── phishing_model.joblib # generated automatically
│
├── src/
│   ├── __init__.py
│   ├── features.py
│   └── predictor.py
│
├── templates/
│   ├── base.html
│   ├── index.html
│   └── history.html
│
└── static/
    └── css/
        └── style.css
```

## Run in VS Code

### 1. Install Python

Install Python 3.10+ and make sure Python is available in the terminal.

Check:

```bash
python --version
```

### 2. Open the project

Open this folder in VS Code.

### 3. Create a virtual environment

Windows:

```bash
python -m venv venv
venv\Scripts\activate
```

If PowerShell blocks activation, use Command Prompt or run:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

Then activate again.

### 4. Install packages

```bash
python -m pip install -r requirements.txt
```

### 5. Train the model

You can train it manually:

```bash
python train_model.py
```

This creates:

- `data/urls.csv`
- `models/phishing_model.joblib`

The Flask application also trains the model automatically if it is missing.

### 6. Start the application

```bash
python app.py
```

Open the address shown in the terminal, normally:

```text
http://127.0.0.1:5000
```

## Example URLs

Try:

```text
https://google.com
https://github.com
https://python.org
```

For testing the suspicious/phishing class, use URLs containing indicators such as:

```text
http://secure-login-example.com/verify-account
http://account-verification.example/login/password
```

These example domains are intended for testing the application's URL analysis only. Do not visit suspicious URLs.

## Important Project Note

The included training dataset is generated locally from URL patterns so the project works without downloading an external dataset. For a research-grade system, replace it with a properly labeled real-world phishing/legitimate dataset and evaluate the model using a separate unseen test set.

This project performs static URL analysis. It does not guarantee that a real website is safe or malicious.

## Troubleshooting

### `python` is not recognized

Install Python and enable "Add Python to PATH" during installation.

### ModuleNotFoundError

Run:

```bash
python -m pip install -r requirements.txt
```

### Port 5000 is already in use

Change this line in `app.py`:

```python
app.run(host="127.0.0.1", port=5000, debug=True)
```

For example:

```python
app.run(host="127.0.0.1", port=5001, debug=True)
```
