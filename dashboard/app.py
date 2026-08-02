"""
MFA Bypass Detection Dashboard (LIVE version)
------------------------------------------------
Runs the detection engine against the LIVE authentication log written by
app/server.py, and displays alerts in a web dashboard that auto-refreshes
every few seconds, so alerts appear as attack scripts run in real time.

Run with:  python dashboard/app.py
Then open: http://localhost:5000
"""

import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from flask import Flask, render_template
from detector.engine import MFABypassDetector, load_events

app = Flask(__name__, template_folder="templates")

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "live_auth_logs.json")

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@app.route("/")
def dashboard():
    if not os.path.exists(LOG_PATH):
        events = []
    else:
        events = load_events(LOG_PATH)

    detector = MFABypassDetector(events)
    alerts = detector.run_all()

    alerts_sorted = sorted(alerts, key=lambda a: SEVERITY_ORDER.get(a.severity, 99))

    stats = {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "critical": sum(1 for a in alerts if a.severity == "CRITICAL"),
        "high": sum(1 for a in alerts if a.severity == "HIGH"),
        "medium": sum(1 for a in alerts if a.severity == "MEDIUM"),
        "low": sum(1 for a in alerts if a.severity == "LOW"),
        "users_affected": len(set(a.user for a in alerts)),
    }

    return render_template("dashboard.html", alerts=alerts_sorted, stats=stats)


if __name__ == "__main__":
    print(f"Reading live events from: {LOG_PATH}")
    app.run(host="0.0.0.0", port=5000, debug=False)
