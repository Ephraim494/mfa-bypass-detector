"""
MFA Bypass Detection Engine
----------------------------
Reads authentication events and applies a set of rule-based detectors,
each targeting a known real-world MFA bypass technique. Every detector
outputs an Alert with a risk score and human-readable reason.

Detectors implemented:
  1. MFA fatigue / push bombing
  2. Impossible travel
  3. Legacy protocol bypass
  4. OTP brute force
  5. New device / session with no MFA challenge at all
  6. Session anomaly (session used from a different IP/device than the
     one that completed MFA)
"""

import json
import math
import os
from collections import defaultdict
from datetime import datetime


def parse_ts(ts_str):
    return datetime.fromisoformat(ts_str)


def haversine_km(lat1, lon1, lat2, lon2):
    R = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * R * math.asin(math.sqrt(a))


class Alert:
    def __init__(self, rule, user, severity, reason, evidence, timestamp):
        self.rule = rule
        self.user = user
        self.severity = severity
        self.reason = reason
        self.evidence = evidence
        self.timestamp = timestamp

    def to_dict(self):
        return {
            "rule": self.rule,
            "user": self.user,
            "severity": self.severity,
            "reason": self.reason,
            "evidence": self.evidence,
            "timestamp": self.timestamp,
        }


class MFABypassDetector:

    def __init__(self, events):
        self.events = sorted(events, key=lambda e: e["timestamp"])
        self.alerts = []

    def run_all(self):
        self.detect_push_bombing()
        self.detect_impossible_travel()
        self.detect_legacy_bypass()
        self.detect_otp_bruteforce()
        self.detect_missing_mfa_challenge()
        self.detect_session_hijack_anomaly()
        self.alerts.sort(key=lambda a: a.timestamp)
        return self.alerts

    def detect_push_bombing(self, window_minutes=10, threshold=5):
        by_user = defaultdict(list)
        for e in self.events:
            if e["event_type"] == "MFA_PUSH_SENT":
                by_user[e["user"]].append(e)

        for user, pushes in by_user.items():
            pushes.sort(key=lambda e: e["timestamp"])
            i = 0
            while i < len(pushes):
                window_start = parse_ts(pushes[i]["timestamp"])
                cluster = [pushes[i]]
                j = i + 1
                while j < len(pushes) and (parse_ts(pushes[j]["timestamp"]) - window_start).total_seconds() <= window_minutes * 60:
                    cluster.append(pushes[j])
                    j += 1
                if len(cluster) >= threshold:
                    self.alerts.append(Alert(
                        rule="MFA_PUSH_BOMBING",
                        user=user,
                        severity="HIGH",
                        reason=(f"{len(cluster)} MFA push notifications sent to {user} "
                                f"within {window_minutes} minutes - classic 'MFA fatigue' "
                                f"attack pattern where an attacker spams approval requests "
                                f"hoping the victim accidentally approves one."),
                        evidence=[c["event_id"] for c in cluster],
                        timestamp=cluster[-1]["timestamp"],
                    ))
                i = j if j > i else i + 1

    def detect_impossible_travel(self, max_speed_kmh=900):
        by_user = defaultdict(list)
        for e in self.events:
            if e.get("lat") not in (None, 0) and e.get("lon") not in (None, 0):
                by_user[e["user"]].append(e)

        for user, evs in by_user.items():
            evs.sort(key=lambda e: e["timestamp"])
            for a, b in zip(evs, evs[1:]):
                t1, t2 = parse_ts(a["timestamp"]), parse_ts(b["timestamp"])
                hours = max((t2 - t1).total_seconds() / 3600, 1e-6)
                dist = haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
                speed = dist / hours
                if speed > max_speed_kmh and dist > 300:
                    self.alerts.append(Alert(
                        rule="IMPOSSIBLE_TRAVEL",
                        user=user,
                        severity="CRITICAL",
                        reason=(f"{user} authenticated from {a['city']} then from {b['city']} "
                                f"({dist:.0f} km apart) only {hours*60:.1f} minutes later - "
                                f"implies a travel speed of {speed:.0f} km/h, which is "
                                f"physically implausible. Strong indicator of a stolen "
                                f"session/credential being used from a different location."),
                        evidence=[a["event_id"], b["event_id"]],
                        timestamp=b["timestamp"],
                    ))

    def detect_legacy_bypass(self):
        for e in self.events:
            if e["event_type"] == "LEGACY_AUTH":
                self.alerts.append(Alert(
                    rule="LEGACY_PROTOCOL_BYPASS",
                    user=e["user"],
                    severity="HIGH",
                    reason=(f"{e['user']} authenticated via legacy protocol "
                            f"({e.get('protocol', 'unknown')}) from {e['ip']}. Legacy "
                            f"protocols (IMAP/POP3/SMTP-AUTH) often do not enforce MFA, "
                            f"allowing attackers with just a password to bypass MFA "
                            f"entirely via this endpoint."),
                    evidence=[e["event_id"]],
                    timestamp=e["timestamp"],
                ))

    def detect_otp_bruteforce(self, fail_threshold=5, window_minutes=5):
        by_user = defaultdict(list)
        for e in self.events:
            if e["event_type"] == "OTP_ATTEMPT":
                by_user[e["user"]].append(e)

        for user, attempts in by_user.items():
            attempts.sort(key=lambda e: e["timestamp"])
            fails = []
            for e in attempts:
                if e["result"] == "fail":
                    fails.append(e)
                elif e["result"] == "success" and fails:
                    window_start = parse_ts(fails[0]["timestamp"])
                    window_end = parse_ts(e["timestamp"])
                    if len(fails) >= fail_threshold and \
                       (window_end - window_start).total_seconds() <= window_minutes * 60:
                        self.alerts.append(Alert(
                            rule="OTP_BRUTEFORCE",
                            user=user,
                            severity="CRITICAL",
                            reason=(f"{user} had {len(fails)} failed OTP attempts followed "
                                    f"by a success, all within {window_minutes} minutes - "
                                    f"consistent with an automated brute-force attempt "
                                    f"against the OTP code."),
                            evidence=[f["event_id"] for f in fails] + [e["event_id"]],
                            timestamp=e["timestamp"],
                        ))
                    fails = []
                else:
                    fails = []

    def detect_missing_mfa_challenge(self, lookback_seconds=120):
        """For each LOGIN_ATTEMPT, find the very next SESSION_USE event by
        the same user (their actual resulting session), then check whether
        an MFA event occurred strictly between the login and that specific
        session - rather than just checking for 'any MFA event nearby in
        time', which can be fooled when multiple logins/attacks happen
        close together for the same user."""
        logins = [e for e in self.events if e["event_type"] == "LOGIN_ATTEMPT"
                  and e.get("result") == "password_ok"]
        sessions = [e for e in self.events if e["event_type"] == "SESSION_USE"]
        mfa_events = [e for e in self.events if e["event_type"] in ("MFA_PUSH_SENT", "MFA_APPROVED")]

        for login in logins:
            login_time = parse_ts(login["timestamp"])

            # find the nearest SESSION_USE for this user that happens after
            # this login (and within a reasonable lookback window)
            candidate_sessions = [
                s for s in sessions
                if s["user"] == login["user"] and
                0 <= (parse_ts(s["timestamp"]) - login_time).total_seconds() <= lookback_seconds
            ]
            if not candidate_sessions:
                continue

            session = min(candidate_sessions, key=lambda s: parse_ts(s["timestamp"]))
            session_time = parse_ts(session["timestamp"])

            has_mfa_between = any(
                m["user"] == login["user"] and
                login_time <= parse_ts(m["timestamp"]) <= session_time
                for m in mfa_events
            )

            if not has_mfa_between:
                self.alerts.append(Alert(
                    rule="MISSING_MFA_CHALLENGE",
                    user=login["user"],
                    severity="CRITICAL",
                    reason=(f"{login['user']} established an active session after "
                            f"password login with NO MFA challenge event recorded "
                            f"between the login and session creation. This suggests "
                            f"MFA enforcement was skipped, misconfigured, or "
                            f"actively bypassed for this specific login."),
                    evidence=[login["event_id"], session["event_id"]],
                    timestamp=login["timestamp"],
                ))

    def detect_session_hijack_anomaly(self):
        approvals = {}
        for e in self.events:
            if e["event_type"] == "MFA_APPROVED":
                approvals[e["user"]] = e

        for e in self.events:
            if e["event_type"] == "SESSION_USE" and e["user"] in approvals:
                approved = approvals[e["user"]]
                if e.get("device_id") != approved.get("device_id") or e.get("ip") != approved.get("ip"):
                    t1 = parse_ts(approved["timestamp"])
                    t2 = parse_ts(e["timestamp"])
                    if 0 <= (t2 - t1).total_seconds() <= 300:
                        self.alerts.append(Alert(
                            rule="SESSION_DEVICE_MISMATCH",
                            user=e["user"],
                            severity="MEDIUM",
                            reason=(f"Session for {e['user']} was used from device/IP "
                                    f"'{e.get('device_id')}'/{e.get('ip')} which differs "
                                    f"from the device/IP that completed MFA approval "
                                    f"('{approved.get('device_id')}'/{approved.get('ip')}). "
                                    f"May indicate session token theft or replay."),
                            evidence=[approved["event_id"], e["event_id"]],
                            timestamp=e["timestamp"],
                        ))


def load_events(path):
    with open(path) as f:
        return json.load(f)


if __name__ == "__main__":
    # Path relative to this script's location, works on any OS.
    # Points at the LIVE log file written by app/server.py as real
    # attack/normal traffic happens, not a synthetic pre-made file.
    DEFAULT_LOG_PATH = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "live_auth_logs.json"
    )
    events = load_events(DEFAULT_LOG_PATH)
    detector = MFABypassDetector(events)
    alerts = detector.run_all()

    print(f"Loaded {len(events)} events, generated {len(alerts)} alerts\n")
    for a in alerts:
        print(f"[{a.severity:8}] {a.rule:25} user={a.user:20} {a.reason}")
