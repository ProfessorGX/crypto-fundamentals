"""
Cryptography and Blockchain Fundamentals
=========================================
Menu-driven console app covering:
  1. SHA-256 Hashing
  2. Digital Signature (RSA – generate, sign, verify)
  3. Vehicle Registration System (store / retrieve)
"""

import hashlib
import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature


# ─────────────────────────── 1. SHA-256 Hashing ──────────────────────────────

def sha256_hash() -> None:
    print("\n── SHA-256 Hash ────────────────────")
    message = input("  Enter message : ").strip()
    if not message:
        print("  [!] Message cannot be empty.")
        return
    digest = hashlib.sha256(message.encode()).hexdigest()
    print(f"\n  Message : {message}")
    print(f"  SHA-256 : {digest}")


# ─────────────────────────── 2. Digital Signature ────────────────────────────

class SignatureSession:
    """Holds a single RSA key-pair + the last signature for in-session verification."""

    def __init__(self):
        self.private_key  = None
        self.public_key   = None
        self.last_sig     = None   # bytes
        self.last_message = None   # str

    def generate_keys(self) -> None:
        print("\n── Generate Key Pair ───────────────")
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend(),
        )
        self.public_key   = self.private_key.public_key()
        self.last_sig     = None
        self.last_message = None

        # Show PEM so the user can see something concrete
        pub_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        print("  ✓ RSA-2048 key pair generated.")
        print(f"\n  Public Key (PEM):\n{pub_pem}")

    def sign_message(self) -> None:
        print("\n── Sign Message ────────────────────")
        if self.private_key is None:
            print("  [!] No key pair found. Generate keys first (option 2a).")
            return
        message = input("  Enter message to sign : ").strip()
        if not message:
            print("  [!] Message cannot be empty.")
            return

        self.last_message = message
        self.last_sig = self.private_key.sign(
            message.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        print(f"  ✓ Message signed.")
        print(f"  Signature (hex, first 40 chars): {self.last_sig.hex()[:40]}…")

    def verify_signature(self) -> None:
        print("\n── Verify Signature ────────────────")
        if self.public_key is None:
            print("  [!] No key pair found. Generate keys first (option 2a).")
            return
        if self.last_sig is None or self.last_message is None:
            print("  [!] No signature on record. Sign a message first (option 2b).")
            return

        print(f"  Verifying against last signed message: \"{self.last_message}\"")
        choice = input("  Use same message? (y/n): ").strip().lower()
        if choice == "n":
            message = input("  Enter message to verify against : ").strip()
        else:
            message = self.last_message

        try:
            self.public_key.verify(
                self.last_sig,
                message.encode(),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            print("  ✓ Signature is VALID. Message is authentic.")
        except InvalidSignature:
            print("  ✗ Signature is INVALID. Message has been tampered with.")


# ─────────────────────────── 3. Vehicle Registration ─────────────────────────

class VehicleRegistry:
    def __init__(self):
        # number_plate (uppercase) → {"owner": str, "model": str}
        self._db: dict[str, dict] = {}

    def register(self) -> None:
        print("\n── Register Vehicle ────────────────")
        plate = input("  Number Plate : ").strip().upper()
        if not plate:
            print("  [!] Number plate cannot be empty.")
            return
        if plate in self._db:
            print(f"  [!] Plate '{plate}' is already registered. Duplicate plates are not allowed.")
            return

        owner = input("  Owner Name   : ").strip()
        if not owner:
            print("  [!] Owner name cannot be empty.")
            return

        model = input("  Vehicle Model: ").strip()
        if not model:
            print("  [!] Vehicle model cannot be empty.")
            return

        self._db[plate] = {"owner": owner, "model": model}
        print(f"  ✓ Vehicle registered: [{plate}] {model} — Owner: {owner}")

    def retrieve(self) -> None:
        print("\n── Retrieve Vehicle ────────────────")
        plate = input("  Number Plate : ").strip().upper()
        if not plate:
            print("  [!] Number plate cannot be empty.")
            return
        record = self._db.get(plate)
        if record is None:
            print(f"  [!] No vehicle found with plate '{plate}'.")
            return
        print(f"\n  Plate  : {plate}")
        print(f"  Owner  : {record['owner']}")
        print(f"  Model  : {record['model']}")

    def list_all(self) -> None:
        print("\n── All Registered Vehicles ─────────")
        if not self._db:
            print("  (no vehicles registered yet)")
            return
        for plate, rec in self._db.items():
            print(f"  {plate:12}  {rec['model']:20}  {rec['owner']}")


# ─────────────────────────── Menu ────────────────────────────────────────────

MENU = """
╔════════════════════════════════════════════╗
║   CRYPTOGRAPHY & BLOCKCHAIN FUNDAMENTALS   ║
╠════════════════════════════════════════════╣
║  ── SHA-256 ──────────────────────────     ║
║   1. Hash a Message                        ║
║                                            ║
║  ── Digital Signature ────────────────     ║
║   2. Generate Key Pair                     ║
║   3. Sign a Message                        ║
║   4. Verify Signature                      ║
║                                            ║
║  ── Vehicle Registration ─────────────     ║
║   5. Register Vehicle                      ║
║   6. Retrieve Vehicle                      ║
║   7. List All Vehicles                     ║
║                                            ║
║   8. Exit                                  ║
╚════════════════════════════════════════════╝"""


def run() -> None:
    sig_session = SignatureSession()
    registry    = VehicleRegistry()

    actions = {
        "1": sha256_hash,
        "2": sig_session.generate_keys,
        "3": sig_session.sign_message,
        "4": sig_session.verify_signature,
        "5": registry.register,
        "6": registry.retrieve,
        "7": registry.list_all,
    }

    while True:
        print(MENU)
        choice = input("  Select option (1-8): ").strip()

        if choice == "8":
            print("\n  Goodbye.\n")
            break

        action = actions.get(choice)
        if action is None:
            print("  [!] Invalid choice. Enter a number between 1 and 8.")
            continue

        action()


if __name__ == "__main__":
    run()
