"""
Normal Traffic Generator
---------------------------
Simulates a handful of everyday, legitimate logins (correct password,
correct OTP, consistent location/device) so the dashboard shows a
realistic mix of normal activity alongside the attack alerts, instead of
only attacks. Run this BEFORE the attack scripts for the most realistic
demo.

Run the target app first (python app/server.py), then run this:
    python attacks/normal_traffic.py
"""

import requests
from config import TARGET_URL

NORMAL_USERS = [
    {"username": "alice", "password": "password123", "city": "Accra", "lat": 5.6037, "lon": -0.1870, "ip": "41.66.12.5"},
    {"username": "bob",   "password": "hunter2",      "city": "London", "lat": 51.5074, "lon": -0.1278, "ip": "82.14.9.3"},
    {"username": "carol", "password": "letmein",      "city": "Accra",  "lat": 5.6037,  "lon": -0.1870, "ip": "41.66.20.9"},
]


def run():
    print("[*] Generating normal, legitimate login traffic...\n")
    for u in NORMAL_USERS:
        login = requests.post(f"{TARGET_URL}/login", json={
            "username": u["username"],
            "password": u["password"],
            "sim_ip": u["ip"], "sim_city": u["city"],
            "sim_lat": u["lat"], "sim_lon": u["lon"],
            "device_id": f"device-{u['username']}-home",
        }).json()

        if login.get("status") != "otp_required":
            print(f"  {u['username']}: login failed - {login}")
            continue

        result = requests.post(f"{TARGET_URL}/verify-otp", json={
            "username": u["username"], "otp": login["demo_otp"],
            "sim_ip": u["ip"], "sim_city": u["city"],
            "sim_lat": u["lat"], "sim_lon": u["lon"],
            "device_id": f"device-{u['username']}-home",
        }).json()
        print(f"  {u['username']} ({u['city']}) -> {result['status']}")

    print("\n[+] Normal traffic generated.")


if __name__ == "__main__":
    run()
