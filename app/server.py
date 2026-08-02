"""
Live MFA Target Application
-----------------------------
A small, real, working authentication system: username/password login,
followed by a one-time-password (OTP) verification step, then session
creation. This is the "victim" system that the attack scripts in
../attacks/ will attempt to bypass, and that the detection engine will
monitor.

Every authentication action is written to a shared log file
(live_auth_logs.json) in the same event format used by the detector,
so real, live-generated traffic can be analyzed instead of synthetic data.

Run with:  python app/server.py
Then open: http://localhost:5001
"""

import json
import os
import random
import string
import threading
import time
import uuid
from datetime import datetime

from flask import Flask, request, jsonify, render_template

app = Flask(__name__)

# ---------------------------------------------------------------------------
# "Database" - just an in-memory dict for this demo target app
# ---------------------------------------------------------------------------
USERS = {
    "alice": "password123",
    "bob": "hunter2",
    "carol": "letmein",
}

# username -> pending OTP info while waiting for MFA step
pending_otp = {}

# active session tokens -> username
active_sessions = {}

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "live_auth_logs.json")
_log_lock = threading.Lock()


def log_event(event_type, user, **kwargs):
    """Append one authentication event to the shared live log file.
    Uses a lock + read-modify-write so concurrent requests from attack
    scripts don't corrupt the JSON file."""
    event = {
        "event_id": str(uuid.uuid4())[:8],
        "event_type": event_type,
        "user": user,
        "timestamp": datetime.utcnow().isoformat(),
    }
    event.update(kwargs)

    with _log_lock:
        if os.path.exists(LOG_PATH):
            with open(LOG_PATH, "r") as f:
                try:
                    events = json.load(f)
                except json.JSONDecodeError:
                    events = []
        else:
            events = []
        events.append(event)
        with open(LOG_PATH, "w") as f:
            json.dump(events, f, indent=2)

    return event


def gen_otp():
    return "".join(random.choices(string.digits, k=6))


def client_meta(payload):
    """Pulls simulated network metadata from the request. In a real system
    this would come from the actual TCP connection / IP geolocation
    service; here, since all traffic is local (127.0.0.1), the attack
    scripts pass simulated ip/city/lat/lon/device_id values as parameters
    so we can demonstrate location- and device-based detection rules
    against locally generated traffic."""
    return {
        "ip": payload.get("sim_ip", request.remote_addr),
        "city": payload.get("sim_city", "Unknown"),
        "lat": payload.get("sim_lat", 0),
        "lon": payload.get("sim_lon", 0),
        "device_id": payload.get("device_id", "unknown-device"),
    }




# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("login.html")


# ---------------------------------------------------------------------------
# Step 1: password login
# ---------------------------------------------------------------------------
@app.route("/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    password = payload.get("password", "")
    meta = client_meta(payload)

    if USERS.get(username) == password:
        otp = gen_otp()
        pending_otp[username] = {"otp": otp, "created": time.time(), "meta": meta}
        log_event("LOGIN_ATTEMPT", username, result="password_ok", **meta)
        # In a real system the OTP would be sent via SMS/email/authenticator app.
        # Here we return it directly in the response ONLY for demo purposes,
        # so you can see it and type it into the OTP step without needing a
        # real phone/email integration.
        return jsonify({"status": "otp_required", "demo_otp": otp})
    else:
        log_event("LOGIN_ATTEMPT", username, result="password_fail", **meta)
        return jsonify({"status": "invalid_credentials"}), 401


# ---------------------------------------------------------------------------
# OTP verification 
# ---------------------------------------------------------------------------
@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    otp = payload.get("otp", "")
    meta = client_meta(payload)

    pending = pending_otp.get(username)

    if pending and pending["otp"] == otp:
        log_event("OTP_ATTEMPT", username, result="success", **meta)
        log_event("MFA_APPROVED", username, **meta)
        token = str(uuid.uuid4())
        active_sessions[token] = username
        log_event("SESSION_USE", username, session_id=token, **meta)
        del pending_otp[username]
        return jsonify({"status": "authenticated", "session_token": token})
    else:
        log_event("OTP_ATTEMPT", username, result="fail", **meta)
        return jsonify({"status": "invalid_otp"}), 401


# ---------------------------------------------------------------------------
# MFA push simulation (for push-bombing / MFA fatigue attack demo)
# ---------------------------------------------------------------------------
@app.route("/push/trigger", methods=["POST"])
def push_trigger():
    """Simulates a push-based MFA prompt being sent to the user's device."""
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    meta = client_meta(payload)
    log_event("MFA_PUSH_SENT", username, **meta)
    return jsonify({"status": "push_sent"})


@app.route("/push/approve", methods=["POST"])
def push_approve():
    """Simulates the victim finally tapping 'Approve' on one of many push
    notifications (the goal of a push-bombing attack)."""
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    meta = client_meta(payload)
    log_event("MFA_APPROVED", username, **meta)
    token = str(uuid.uuid4())
    active_sessions[token] = username
    log_event("SESSION_USE", username, session_id=token, **meta)
    return jsonify({"status": "approved", "session_token": token})


@app.route("/push/deny", methods=["POST"])
def push_deny():
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    meta = client_meta(payload)
    log_event("MFA_DENIED", username, **meta)
    return jsonify({"status": "denied"})


# ---------------------------------------------------------------------------
# Legacy protocol endpoint - INTENTIONALLY does not enforce MFA, simulating
# a real-world legacy auth endpoint (e.g. IMAP/POP3/SMTP-AUTH) that many
# organizations forget to lock down when they roll out MFA on the main login.
# ---------------------------------------------------------------------------
@app.route("/legacy/imap-login", methods=["POST"])
def legacy_login():
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    password = payload.get("password", "")
    meta = client_meta(payload)

    if USERS.get(username) == password:
        log_event("LEGACY_AUTH", username, protocol="IMAP", result="password_ok", **meta)
        token = str(uuid.uuid4())
        active_sessions[token] = username
        log_event("SESSION_USE", username, session_id=token, **meta)
        return jsonify({"status": "authenticated_no_mfa", "session_token": token})
    else:
        log_event("LEGACY_AUTH", username, protocol="IMAP", result="password_fail", **meta)
        return jsonify({"status": "invalid_credentials"}), 401


# ---------------------------------------------------------------------------
# Misconfigured debug endpoint - simulates a real-world MFA bypass bug where
# a leftover/forgotten endpoint creates a full session without ANY MFA
# challenge at all. This is intentionally included as a vulnerability to
# detect, not a feature - real MFA bypass CVEs have looked exactly like this.
# ---------------------------------------------------------------------------
@app.route("/debug/create-session", methods=["POST"])
def debug_create_session():
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    meta = client_meta(payload)

    log_event("LOGIN_ATTEMPT", username, result="password_ok", **meta)
    token = str(uuid.uuid4())
    active_sessions[token] = username
    log_event("SESSION_USE", username, session_id=token, **meta)
    return jsonify({"status": "session_created_no_mfa", "session_token": token})


# ---------------------------------------------------------------------------
# Reset endpoint - clears logs and sessions so you can run a clean demo
# ---------------------------------------------------------------------------
@app.route("/reset", methods=["POST"])
def reset():
    with _log_lock:
        if os.path.exists(LOG_PATH):
            os.remove(LOG_PATH)
    pending_otp.clear()
    active_sessions.clear()
    return jsonify({"status": "reset_ok"})


if __name__ == "__main__":
    print(f"Live auth log file: {LOG_PATH}")
    app.run(host="0.0.0.0", port=5001, debug=False)
