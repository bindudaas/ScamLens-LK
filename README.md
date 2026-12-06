# ScamLens LK – Version 1.0 (Prototype)

**Think Before You Click.**

ScamLens LK is a Python-based, rule-driven digital scam detection prototype focused on suspicious messages and URLs relevant to Sri Lankan users.

## Features

- Suspicious message analysis
- URL risk assessment
- Banking impersonation detection
- Credential and OTP request indicators
- Parcel and delivery scam indicators
- Fake job and prize scam indicators
- Sinhala and Tamil language context detection
- Basic Singlish and Tanglish recognition
- Explainable rule-based risk scoring

## Technology Stack

- Python
- Flask
- HTML, CSS and JavaScript
- Pytest

## Installation

1. Clone the repository:

   `git clone https://github.com/YOUR-USERNAME/ScamLens-LK.git`

2. Open the project folder:

   `cd ScamLens-LK`

3. Create a virtual environment:

   `python -m venv .venv`

4. Activate it on Windows:

   `.\.venv\Scripts\Activate.ps1`

5. Install dependencies:

   `pip install -r requirements.txt`

6. Run the application:

   `python run.py`

7. Open `http://127.0.0.1:5000` in your browser.

## Run Tests

`python -m pytest -v`

## Project Status

**Version 1.0 – Experimental Prototype**

This release demonstrates selected detection functions and is intended for learning, research and further development.

The system uses heuristic, rule-based scoring. Its risk score is not a calibrated probability of fraud. A low-risk result does not guarantee that a message or URL is safe.

## Future Development – Version 2.0

The planned Version 2.0 aims to introduce:

- A publicly accessible web platform
- Expanded multilingual scam detection
- Improved detection techniques
- Enhanced URL and threat intelligence analysis
- Additional Sri Lankan scam indicators
- Improved user experience and reporting features

## Disclaimer

ScamLens LK is an experimental cybersecurity awareness and research project. It should not be used as the sole basis for financial or security decisions. Verify suspicious requests through official channels.

**ScamLens LK – Think Before You Click.**
