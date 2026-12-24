"""
key_manager.py - RSA key management for the receiver.

Key life cycle:
  1. GENERATE  the receiver creates an RSA-2048 key pair (crypto_core).
  2. STORE     the PRIVATE key is saved to a .pem file ENCRYPTED with a password,
               so a stolen file is useless without the password.
               The PUBLIC key is saved to a normal .pem file (it is not secret).
  3. SHARE     the receiver gives the public key file to the sender.
               Both compare its SHA-256 FINGERPRINT (e.g. by phone / in person)
               to make sure an attacker did not swap it (man-in-the-middle).
  4. LOAD      keys are read back from files when needed.

Files go in the keys/ folder, which is listed in .gitignore and never uploaded.
"""

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from crypto_core import RSA_KEY_BITS, generate_rsa_keypair

# Default folder for key files: <project>/keys  (ignored by Git)
KEYS_DIR = Path(__file__).resolve().parent.parent / "keys"

MIN_PASSWORD_LENGTH = 8


class KeyError_(Exception):
    """Raised when a key cannot be saved or loaded (wrong password, bad file...)."""


# =====================================================================
# Private key (secret) - always stored encrypted with a password
# =====================================================================

def save_private_key(private_key: rsa.RSAPrivateKey, path: Path, password: str) -> None:
    """Save the private key as an ENCRYPTED PEM file (PKCS#8).

    The library uses PBES2: it derives a key from the password with
    PBKDF2-HMAC-SHA256 (random 16-byte salt, 2048 iterations) and encrypts the
    key with AES-256-CBC, so the private key is never stored in plain text.
    (2048 iterations is low by today's standards -> a strong password is
    required; see "limitations" in the report.)
    """
    if len(password) < MIN_PASSWORD_LENGTH:
        raise KeyError_(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pem)


def load_private_key(path: Path, password: str) -> rsa.RSAPrivateKey:
    """Load and decrypt the private key. Fails if the password is wrong."""
    try:
        key = serialization.load_pem_private_key(
            Path(path).read_bytes(), password=password.encode("utf-8")
        )
    except FileNotFoundError:
        raise KeyError_(f"Private key file not found: {path}")
    except (ValueError, TypeError):
        raise KeyError_("Could not open the private key: wrong password or damaged file.")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise KeyError_("This file does not contain an RSA private key.")
    return key


# =====================================================================
# Public key (not secret) - shared with the sender
# =====================================================================

def save_public_key(public_key: rsa.RSAPublicKey, path: Path) -> None:
    """Save the public key as a normal PEM file (SubjectPublicKeyInfo format)."""
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pem)


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    """Load a public key and check it is RSA with at least 2048 bits."""
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except FileNotFoundError:
        raise KeyError_(f"Public key file not found: {path}")
    except ValueError:
        raise KeyError_("This file is not a valid PEM public key.")
    if not isinstance(key, rsa.RSAPublicKey):
        raise KeyError_("This file does not contain an RSA public key.")
    if key.key_size < RSA_KEY_BITS:
        raise KeyError_(f"RSA key too small ({key.key_size} bits); {RSA_KEY_BITS} required.")
    return key


def public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """Return the SHA-256 fingerprint of a public key, e.g. 'AB:12:...'.

    Sender and receiver compare this short value over a trusted channel to
    confirm the public key really belongs to the receiver.
    """
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


# =====================================================================
# Convenience: create and save a full key pair in one step
# =====================================================================

def create_and_save_keypair(name: str, password: str, folder: Path = KEYS_DIR) -> tuple[Path, Path]:
    """Generate an RSA-2048 key pair and save it as <name>_private.pem / <name>_public.pem.

    Returns (private_key_path, public_key_path).
    """
    private_key = generate_rsa_keypair()
    private_path = Path(folder) / f"{name}_private.pem"
    public_path = Path(folder) / f"{name}_public.pem"
    save_private_key(private_key, private_path, password)
    save_public_key(private_key.public_key(), public_path)
    return private_path, public_path


# =====================================================================
# Quick demo: run  python src/key_manager.py
# (uses a temporary folder, so no real key files are left behind)
# =====================================================================
if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        print("1) Receiver creates and saves a key pair (password protected)...")
        priv_path, pub_path = create_and_save_keypair("receiver", "Strong#Pass123", Path(tmp))
        print("   private key file starts with:", priv_path.read_text().splitlines()[0])
        print("   public key file starts with: ", pub_path.read_text().splitlines()[0])

        print("2) Sender loads the public key and shows its fingerprint...")
        pub = load_public_key(pub_path)
        print("   fingerprint:", public_key_fingerprint(pub)[:47], "...")

        print("3) Receiver loads the private key with the CORRECT password...")
        priv = load_private_key(priv_path, "Strong#Pass123")
        same = public_key_fingerprint(priv.public_key()) == public_key_fingerprint(pub)
        print("   loaded OK, matches public key:", same)

        print("4) Someone tries the WRONG password...")
        try:
            load_private_key(priv_path, "wrongpassword")
            print("   !! wrong password NOT detected")
        except KeyError_ as e:
            print("   -> REJECTED:", e)

        print("5) Someone tries a password that is too short...")
        try:
            create_and_save_keypair("weak", "123", Path(tmp))
            print("   !! short password NOT rejected")
        except KeyError_ as e:
            print("   -> REJECTED:", e)
