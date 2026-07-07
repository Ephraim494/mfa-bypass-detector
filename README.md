# Multi-Factor Authentication Bypass Detection System

**Author:** Adjei Ephraim Nhyira — FCM.41.018.011.23
**Course:** CY376 — Network Monitoring, Security and Auditing
**Track:** Blue Team
**Topic:** Building a Multi-Factor Authentication Bypass Detection System

## Summary

This project implements a working system for detecting Multi-Factor
Authentication (MFA) bypass attempts through behavioral analysis of
authentication event logs. Rather than simply verifying that MFA is
technically present at login, the system analyzes authentication activity
for patterns consistent with known real-world MFA bypass techniques.

The project consists of three components:

1. A web application LOGIN PORTAL implementing
   password-and-OTP-based MFA login.
2. Five attack simulation scripts, each reproducing a documented MFA
   bypass technique (push bombing, OTP brute-forcing, legacy protocol
   bypass, missing MFA challenge, and impossible travel) against the
   live application.
3. A rule-based detection engine and live dashboard that analyze the
   resulting authentication logs and surface severity-rated alerts in
   real time.

All testing was performed against simulated, self-generated traffic
within a self-contained local lab environment. No real, third-party, or
production systems were involved.

## Tools Used

- Python 3
- Flask (web framework, used for both the target application and the dashboard)
- `requests` library (used by attack scripts to generate HTTP traffic)

## Project Structure
mfa-bypass-detection-system/
├── app/ # Target application (MFA-protected login system)
│ ├── server.py
│ └── templates/
│ └── login.html
├── attacks/ # Attack simulation scripts
│ ├── config.py
│ ├── normal_traffic.py
│ ├── push_bombing_attack.py
│ ├── otp_bruteforce_attack.py
│ ├── legacy_bypass_attack.py
│ ├── missing_mfa_attack.py
│ └── impossible_travel_attack.py
├── detector/ # Detection engine
│ └── engine.py
├── dashboard/ # Live alert dashboard
│ ├── app.py
│ └── templates/
│ └── dashboard.html
├── docs/
│ └── report.pdf # Final project report (PDF)
├── evidence/ # Screenshots referenced in the report
├── .gitignore
└── README.md
## How to Run

Requires two terminals running simultaneously.

**Terminal 1 — start the target application:**
pip install flask requests
python app/server.py
Runs at `http://localhost:5001`

**Terminal 2 — start the detection dashboard:**
python dashboard/app.py
Runs at `http://localhost:5000`, auto-refreshes every 4 seconds

**Terminal 3 — generate traffic:**
cd attacks
python normal_traffic.py
python push_bombing_attack.py
python otp_bruteforce_attack.py
python legacy_bypass_attack.py
python missing_mfa_attack.py
python impossible_travel_attack.py

Watch the dashboard update live as each attack script runs.

## Detection Rules

| Rule | Technique Detected | Severity |
|---|---|---|
| MFA_PUSH_BOMBING | Repeated MFA push requests in a short window | HIGH |
| OTP_BRUTEFORCE | Multiple failed OTP attempts followed by success | CRITICAL |
| LEGACY_PROTOCOL_BYPASS | Authentication via an endpoint that skips MFA | HIGH |
| MISSING_MFA_CHALLENGE | Session created with no MFA event recorded | CRITICAL |
| IMPOSSIBLE_TRAVEL | Login from two locations faster than physically possible | CRITICAL |
| SESSION_DEVICE_MISMATCH | Session used from a different device than the one that completed MFA | MEDIUM |

## Key Screenshots

See the `evidence/` folder for individual screenshots, or the full report
at `docs/report.pdf`, Section 5 (Results and Findings), for captioned and
explained results.

## Report

The full project report, including literature review, methodology,
implementation details, results, and analysis, is available at
`docs/report.pdf`.

## Notes

- All authentication credentials used in this project (e.g., `alice` /
  `password123`) are demo/lab data only, not real credentials.
- The Target Application intentionally includes two vulnerable endpoints
  (a legacy authentication route and a debug session-creation route) to
  represent realistic, documented MFA bypass surfaces for testing
  purposes. These are not production-safe and exist solely to
  demonstrate detection capability within this lab environment.
