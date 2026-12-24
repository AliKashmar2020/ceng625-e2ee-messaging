"""
message_format.py - the encrypted message "package".

hybrid_encrypt() (crypto_core) returns raw bytes. To send them we put them in
one JSON text, with every binary field written in Base64:

    {
      "version": 1,
      "scheme": "RSA-2048-OAEP-SHA256 + AES-256-GCM",
      "encrypted_key": "<Base64>",   AES key encrypted with receiver's RSA public key
      "nonce":         "<Base64>",   12-byte AES-GCM nonce (not secret)
      "ciphertext":    "<Base64>"    encrypted message + 16-byte GCM tag
    }

The package can be saved as a .json file or copied as text, then sent over any
channel (email, USB, chat). It contains NO secret in readable form: without the
receiver's private key it cannot be opened, and any change is detected.

unpack() checks the structure BEFORE any decryption, so broken or malicious
input is rejected early with a clear error.
"""

import base64
import binascii
import json
from pathlib import Path

FORMAT_VERSION = 1
SCHEME = "RSA-2048-OAEP-SHA256 + AES-256-GCM"

NONCE_BYTES = 12        # AES-GCM nonce size
GCM_TAG_BYTES = 16      # GCM tag is appended to the ciphertext
MIN_RSA_BYTES = 256     # RSA-2048 output = 256 bytes
MAX_PACKAGE_BYTES = 50 * 1024 * 1024  # refuse files over 50 MB (resource safety)

BINARY_FIELDS = ("encrypted_key", "nonce", "ciphertext")


class FormatError(Exception):
    """Raised when a package is not valid (bad JSON, missing field, bad Base64...)."""


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str, field: str) -> bytes:
    if not isinstance(text, str):
        raise FormatError(f"Field '{field}' must be a Base64 text.")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise FormatError(f"Field '{field}' is not valid Base64.")


# =====================================================================
# Pack / unpack  (dict of bytes  <->  JSON text)
# =====================================================================

def pack(package: dict) -> str:
    """Turn the output of hybrid_encrypt() into a JSON text."""
    data = {"version": FORMAT_VERSION, "scheme": SCHEME}
    for field in BINARY_FIELDS:
        data[field] = _b64e(package[field])
    return json.dumps(data, indent=2)


def unpack(text: str) -> dict:
    """Read a JSON package, validate it, and return a dict of bytes for hybrid_decrypt()."""
    if len(text) > MAX_PACKAGE_BYTES:
        raise FormatError("Package is too large.")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        raise FormatError("Package is not valid JSON.")
    if not isinstance(data, dict):
        raise FormatError("Package must be a JSON object.")

    if data.get("version") != FORMAT_VERSION:
        raise FormatError(f"Unsupported package version: {data.get('version')!r}.")
    if data.get("scheme") != SCHEME:
        raise FormatError(f"Unsupported encryption scheme: {data.get('scheme')!r}.")

    missing = [f for f in BINARY_FIELDS if f not in data]
    if missing:
        raise FormatError(f"Missing field(s): {', '.join(missing)}.")

    package = {f: _b64d(data[f], f) for f in BINARY_FIELDS}

    if len(package["nonce"]) != NONCE_BYTES:
        raise FormatError(f"Nonce must be {NONCE_BYTES} bytes.")
    if len(package["encrypted_key"]) < MIN_RSA_BYTES:
        raise FormatError("Encrypted key is too short for RSA-2048.")
    if len(package["ciphertext"]) < GCM_TAG_BYTES:
        raise FormatError("Ciphertext is too short to contain a GCM tag.")
    return package


# =====================================================================
# Files
# =====================================================================

def save_package(package: dict, path: Path) -> None:
    """Save an encrypted package to a .json file."""
    Path(path).write_text(pack(package), encoding="utf-8")


def load_package(path: Path) -> dict:
    """Load and validate an encrypted package from a .json file."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_PACKAGE_BYTES:
            raise FormatError("Package file is too large.")
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise FormatError(f"Package file not found: {path}")
    except UnicodeDecodeError:
        raise FormatError("Package file is not a text file.")
    return unpack(text)


# =====================================================================
# Quick demo: run  python src/message_format.py
# =====================================================================
if __name__ == "__main__":
    from crypto_core import generate_rsa_keypair, hybrid_decrypt, hybrid_encrypt

    receiver = generate_rsa_keypair()

    print("1) Sender encrypts and packs a message as JSON:")
    text = pack(hybrid_encrypt(receiver.public_key(), "Meet me at 5 PM."))
    for line in text.splitlines():
        print("   ", line[:70] + ("..." if len(line) > 70 else ""))

    print("2) Receiver unpacks and decrypts:")
    print("   ->", hybrid_decrypt(receiver, unpack(text)))

    print("3) Broken packages are rejected before decryption:")
    good = json.loads(text)
    broken_cases = {
        "not JSON at all": "hello",
        "missing nonce": json.dumps({k: v for k, v in good.items() if k != "nonce"}),
        "invalid Base64": json.dumps({**good, "ciphertext": "@@not-base64@@"}),
        "wrong nonce size": json.dumps({**good, "nonce": _b64e(b"short")}),
        "unknown version": json.dumps({**good, "version": 99}),
    }
    for name, bad in broken_cases.items():
        try:
            unpack(bad)
            print(f"   !! {name}: NOT rejected")
        except FormatError as e:
            print(f"   -> {name}: REJECTED ({e})")
