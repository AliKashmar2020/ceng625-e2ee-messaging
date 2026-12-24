"""
crypto_core.py - the hybrid encryption engine.

Hybrid encryption = symmetric + asymmetric working together:
  - AES-256-GCM (symmetric) encrypts the MESSAGE.
      Fast, and GCM also produces an authentication tag that detects tampering
      (confidentiality + integrity).
  - RSA-2048-OAEP with SHA-256 (asymmetric) encrypts the AES KEY.
      Only the receiver's private key can recover it, which solves the
      "how do we share the secret key?" problem (secure key transport).

Flow:
  Sender:   new random AES key -> AES-GCM encrypt message
            -> RSA-OAEP encrypt AES key with receiver's PUBLIC key
  Receiver: RSA-OAEP decrypt AES key with own PRIVATE key
            -> AES-GCM decrypt message (fails if anything was modified)
"""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---- Security parameters (justified in the report) ----
AES_KEY_BITS = 256   # AES-256: 2^256 possible keys, brute force is infeasible
NONCE_BYTES = 12     # 96-bit nonce: the size recommended for GCM (NIST SP 800-38D)
RSA_KEY_BITS = 2048  # RSA-2048: ~112-bit security, NIST-approved minimum


class DecryptionError(Exception):
    """Raised when a message cannot be decrypted (wrong key or tampered data)."""


# =====================================================================
# 1) AES-256-GCM  (symmetric part: protects the message)
# =====================================================================

def generate_aes_key() -> bytes:
    """Create a fresh random 32-byte (256-bit) AES key.

    A new key is made for EVERY message, so one leaked key exposes one message only.
    """
    return AESGCM.generate_key(bit_length=AES_KEY_BITS)


def aes_encrypt(aes_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM.

    Returns (nonce, ciphertext). The 16-byte GCM authentication tag is
    attached to the end of the ciphertext by the library.
    """
    nonce = os.urandom(NONCE_BYTES)  # random, never reused with the same key
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def aes_decrypt(aes_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-256-GCM ciphertext and check its tag.

    If even one bit of the ciphertext, nonce or tag was changed,
    the tag check fails and DecryptionError is raised (no partial output).
    """
    try:
        return AESGCM(aes_key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise DecryptionError("Message integrity check failed: data was modified or key is wrong.")


# =====================================================================
# 2) RSA-2048-OAEP  (asymmetric part: protects the AES key)
# =====================================================================

# OAEP padding with SHA-256. OAEP adds randomness, so encrypting the same
# key twice gives different results, and it prevents attacks on plain RSA.
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def generate_rsa_keypair() -> rsa.RSAPrivateKey:
    """Create a new RSA-2048 private key (its public key is inside it).

    public_exponent=65537 is the standard, safe and fast choice.
    """
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)


def rsa_encrypt_key(public_key: rsa.RSAPublicKey, aes_key: bytes) -> bytes:
    """Encrypt (wrap) the AES key with the receiver's RSA PUBLIC key."""
    return public_key.encrypt(aes_key, OAEP)


def rsa_decrypt_key(private_key: rsa.RSAPrivateKey, encrypted_key: bytes) -> bytes:
    """Decrypt (unwrap) the AES key with the receiver's RSA PRIVATE key."""
    try:
        return private_key.decrypt(encrypted_key, OAEP)
    except ValueError:
        raise DecryptionError("Could not recover the AES key: wrong private key or modified data.")


# =====================================================================
# 3) Hybrid encryption  (both parts together)
# =====================================================================

def hybrid_encrypt(receiver_public_key: rsa.RSAPublicKey, message: str) -> dict:
    """Sender side: encrypt a text message for the receiver.

    Returns a dict with everything the receiver needs:
      encrypted_key - the AES key, encrypted with RSA-OAEP
      nonce         - the AES-GCM nonce (not secret)
      ciphertext    - the encrypted message + GCM tag
    """
    aes_key = generate_aes_key()
    nonce, ciphertext = aes_encrypt(aes_key, message.encode("utf-8"))
    encrypted_key = rsa_encrypt_key(receiver_public_key, aes_key)
    return {"encrypted_key": encrypted_key, "nonce": nonce, "ciphertext": ciphertext}


def hybrid_decrypt(receiver_private_key: rsa.RSAPrivateKey, package: dict) -> str:
    """Receiver side: recover the original text message.

    Raises DecryptionError if the key is wrong or anything was tampered with.
    """
    aes_key = rsa_decrypt_key(receiver_private_key, package["encrypted_key"])
    plaintext = aes_decrypt(aes_key, package["nonce"], package["ciphertext"])
    return plaintext.decode("utf-8")


# =====================================================================
# Quick demo: run  python src/crypto_core.py
# =====================================================================
if __name__ == "__main__":
    print("1) Receiver generates an RSA-2048 key pair...")
    receiver_private = generate_rsa_keypair()
    receiver_public = receiver_private.public_key()

    print("2) Sender encrypts a message with the receiver's public key...")
    pkg = hybrid_encrypt(receiver_public, "Hello Ali, this message is secret!")
    print("   encrypted AES key:", len(pkg["encrypted_key"]), "bytes")
    print("   nonce:            ", pkg["nonce"].hex())
    print("   ciphertext (hex): ", pkg["ciphertext"].hex()[:48], "...")

    print("3) Receiver decrypts with the private key...")
    print("   ->", hybrid_decrypt(receiver_private, pkg))

    print("4) Attacker changes one byte of the ciphertext...")
    tampered = dict(pkg)
    tampered["ciphertext"] = bytes([pkg["ciphertext"][0] ^ 0x01]) + pkg["ciphertext"][1:]
    try:
        hybrid_decrypt(receiver_private, tampered)
        print("   !! tampering NOT detected")
    except DecryptionError as e:
        print("   -> REJECTED:", e)

    print("5) Someone tries with the WRONG private key...")
    try:
        hybrid_decrypt(generate_rsa_keypair(), pkg)
        print("   !! wrong key NOT detected")
    except DecryptionError as e:
        print("   -> REJECTED:", e)
