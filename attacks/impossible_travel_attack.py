"""
Attack Simulation: Impossible Travel
----------------------------------------
Simulates a stolen credential being used to log in from a genuine location
(the real user, in Accra), and then again from a location 5,000+ km away
just minutes later (the attacker, in Moscow) - a physically impossible
amount of travel in that time window.

Run the target app first (python app/server.py), then run this:
    python attacks/impossible_travel_attack.py
"""

import time
import requests
from config import TARGET_URL, VICTIM_USER, VICTIM_PASSWORD

LOCATIONS = {
    "legit":    {"sim_ip": "41.66.12.5",   "sim_city": "Accra",  "sim_lat": 5.6037,  "sim_lon": -0.1870},
    "attacker": {"sim_ip": "5.188.10.44",  "sim_city": "Moscow", "sim_lat": 55.7558, "sim_lon": 37.6173},
}


def login_and_verify(location_key, device_id):
    loc = LOCATIONS[location_key]
    login = requests.post(f"{TARGET_URL}/login", json={
        "username": VICTIM_USER,
        "password": VICTIM_PASSWORD,
        "device_id": device_id,
        **loc,
    }).json()

    if login.get("status") != "otp_required":
        print(f"  login failed: {login}")
        return

    otp = login["demo_otp"]  # demo-only convenience; a real attacker wouldn't have this
    result = requests.post(f"{TARGET_URL}/verify-otp", json={
        "username": VICTIM_USER,
        "otp": otp,
        "device_id": device_id,
        **loc,
    }).json()
    print(f"  {location_key} ({loc['sim_city']}) login -> {result}")


def run():
    print(f"[*] Step 1: legitimate login for '{VICTIM_USER}' from Accra...")
    login_and_verify("legit", "phone-home")

    print("\n[*] Step 2: same account used from Moscow only 3 minutes later "
          "(simulated - script skips the real wait for demo purposes)...")
    time.sleep(2)
    login_and_verify("attacker", "unknown-laptop")

    print("\n[+] Attack complete. Check the dashboard for an IMPOSSIBLE_TRAVEL alert.")
    print("    Note: the detector compares real event TIMESTAMPS, so this works "
          "correctly even though we only waited a couple of seconds in the demo.")


if __name__ == "__main__":
    run()
