"""
Attack Simulation: OTP Brute Force
------------------------------------
Simulates an attacker who has a valid password and repeatedly guesses
OTP codes, trying to land on the correct 6-digit code before it expires.

Run the target app first (python app/server.py), then run this:
    python attacks/otp_bruteforce_attack.py
"""

import random
import time
import requests
from config import TARGET_URL, VICTIM_USER, VICTIM_PASSWORD

ATTACKER_IP = "198.51.100.23"
ATTACKER_DEVICE = "attacker-script"

MAX_GUESSES = 8
DELAY_SECONDS = 0.8


def run():
    print(f"[*] Logging in as '{VICTIM_USER}' to trigger an OTP challenge...")
    login = requests.post(f"{TARGET_URL}/login", json={
        "username": VICTIM_USER,
        "password": VICTIM_PASSWORD,
        "sim_ip": ATTACKER_IP,
        "device_id": ATTACKER_DEVICE,
    }).json()

    real_otp = login["demo_otp"]  # only visible because this is our own demo app
    print(f"[*] (Demo only - in real life the attacker would NOT know this) real OTP is {real_otp}")
    print(f"[*] Attacker now brute-forces guesses without knowing it...\n")

    for i in range(MAX_GUESSES):
        # Last guess "gets lucky" to demonstrate the successful-bypass alert
        if i == MAX_GUESSES - 1:
            guess = real_otp
        else:
            guess = f"{random.randint(0, 999999):06d}"
            if guess == real_otp:
                guess = f"{(int(guess) + 1) % 1000000:06d}"  # ensure it's still wrong

        r = requests.post(f"{TARGET_URL}/verify-otp", json={
            "username": VICTIM_USER,
            "otp": guess,
            "sim_ip": ATTACKER_IP,
            "device_id": ATTACKER_DEVICE,
        })
        print(f"  guess {i+1}/{MAX_GUESSES}: {guess} -> {r.json()}")
        time.sleep(DELAY_SECONDS)

    print("\n[+] Attack complete. Check the dashboard for an OTP_BRUTEFORCE alert.")


if __name__ == "__main__":
    run()
