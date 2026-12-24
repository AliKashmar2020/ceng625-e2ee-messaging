"""
test_crypto.py - automated tests (normal, invalid and adversarial cases).

Run from the project folder with:
    python -m unittest discover tests -v

Each test name says what is checked; the expected result is in the assert.
"""

import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402

import crypto_core as cc  # noqa: E402
import key_manager as km  # noqa: E402
import message_format as mf  # noqa: E402


def flip_byte(data: bytes, index: int) -> bytes:
    """Return a copy of data with one bit changed at position index (attacker simulation)."""
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


class Keys:
    """RSA keys are slow to generate, so tests share a few."""
    receiver = cc.generate_rsa_keypair()
    attacker = cc.generate_rsa_keypair()


# =====================================================================
# 1) AES-256-GCM
# =====================================================================
class TestAESGCM(unittest.TestCase):

    def setUp(self):
        self.key = cc.generate_aes_key()

    def test_key_is_256_bits(self):
        self.assertEqual(len(self.key), 32)

    def test_keys_are_random(self):
        self.assertNotEqual(cc.generate_aes_key(), cc.generate_aes_key())

    def test_encrypt_decrypt_roundtrip(self):
        nonce, ct = cc.aes_encrypt(self.key, b"hello")
        self.assertEqual(cc.aes_decrypt(self.key, nonce, ct), b"hello")

    def test_empty_message(self):
        nonce, ct = cc.aes_encrypt(self.key, b"")
        self.assertEqual(len(ct), 16)  # only the GCM tag
        self.assertEqual(cc.aes_decrypt(self.key, nonce, ct), b"")

    def test_large_message_1mb(self):
        data = os.urandom(1024 * 1024)
        nonce, ct = cc.aes_encrypt(self.key, data)
        self.assertEqual(cc.aes_decrypt(self.key, nonce, ct), data)

    def test_ciphertext_hides_plaintext(self):
        _, ct = cc.aes_encrypt(self.key, b"secret password 123")
        self.assertNotIn(b"secret", ct)

    def test_nonce_is_12_bytes_and_unique(self):
        nonces = {cc.aes_encrypt(self.key, b"x")[0] for _ in range(1000)}
        self.assertEqual(len(nonces), 1000)
        self.assertTrue(all(len(n) == 12 for n in nonces))

    def test_tampered_ciphertext_rejected(self):
        nonce, ct = cc.aes_encrypt(self.key, b"pay 100 USD")
        with self.assertRaises(cc.DecryptionError):
            cc.aes_decrypt(self.key, nonce, flip_byte(ct, 0))

    def test_tampered_tag_rejected(self):
        nonce, ct = cc.aes_encrypt(self.key, b"pay 100 USD")
        with self.assertRaises(cc.DecryptionError):
            cc.aes_decrypt(self.key, nonce, flip_byte(ct, len(ct) - 1))

    def test_tampered_nonce_rejected(self):
        nonce, ct = cc.aes_encrypt(self.key, b"pay 100 USD")
        with self.assertRaises(cc.DecryptionError):
            cc.aes_decrypt(self.key, flip_byte(nonce, 0), ct)

    def test_truncated_ciphertext_rejected(self):
        nonce, ct = cc.aes_encrypt(self.key, b"pay 100 USD")
        with self.assertRaises(cc.DecryptionError):
            cc.aes_decrypt(self.key, nonce, ct[:-1])

    def test_wrong_key_rejected(self):
        nonce, ct = cc.aes_encrypt(self.key, b"hello")
        with self.assertRaises(cc.DecryptionError):
            cc.aes_decrypt(cc.generate_aes_key(), nonce, ct)


# =====================================================================
# 2) RSA-2048-OAEP
# =====================================================================
class TestRSAOAEP(unittest.TestCase):

    def test_key_size_is_2048(self):
        self.assertEqual(Keys.receiver.key_size, 2048)

    def test_wrap_unwrap_aes_key(self):
        aes_key = cc.generate_aes_key()
        wrapped = cc.rsa_encrypt_key(Keys.receiver.public_key(), aes_key)
        self.assertEqual(len(wrapped), 256)
        self.assertEqual(cc.rsa_decrypt_key(Keys.receiver, wrapped), aes_key)

    def test_oaep_is_randomized(self):
        aes_key = cc.generate_aes_key()
        pub = Keys.receiver.public_key()
        self.assertNotEqual(cc.rsa_encrypt_key(pub, aes_key), cc.rsa_encrypt_key(pub, aes_key))

    def test_wrong_private_key_rejected(self):
        wrapped = cc.rsa_encrypt_key(Keys.receiver.public_key(), cc.generate_aes_key())
        with self.assertRaises(cc.DecryptionError):
            cc.rsa_decrypt_key(Keys.attacker, wrapped)

    def test_tampered_encrypted_key_rejected(self):
        wrapped = cc.rsa_encrypt_key(Keys.receiver.public_key(), cc.generate_aes_key())
        with self.assertRaises(cc.DecryptionError):
            cc.rsa_decrypt_key(Keys.receiver, flip_byte(wrapped, 100))


# =====================================================================
# 3) Hybrid encryption (full sender -> receiver flow)
# =====================================================================
class TestHybrid(unittest.TestCase):

    def setUp(self):
        self.pub = Keys.receiver.public_key()

    def test_roundtrip(self):
        pkg = cc.hybrid_encrypt(self.pub, "Meet me at 5 PM")
        self.assertEqual(cc.hybrid_decrypt(Keys.receiver, pkg), "Meet me at 5 PM")

    def test_unicode_message(self):
        msg = "مرحبا - Hello - 你好 - 🔐"
        self.assertEqual(cc.hybrid_decrypt(Keys.receiver, cc.hybrid_encrypt(self.pub, msg)), msg)

    def test_empty_message(self):
        self.assertEqual(cc.hybrid_decrypt(Keys.receiver, cc.hybrid_encrypt(self.pub, "")), "")

    def test_same_message_gives_different_packages(self):
        a = cc.hybrid_encrypt(self.pub, "same")
        b = cc.hybrid_encrypt(self.pub, "same")
        for field in ("encrypted_key", "nonce", "ciphertext"):
            self.assertNotEqual(a[field], b[field])

    def test_each_tampered_field_rejected(self):
        pkg = cc.hybrid_encrypt(self.pub, "transfer 500 USD to Bob")
        for field in ("encrypted_key", "nonce", "ciphertext"):
            with self.subTest(field=field):
                bad = dict(pkg)
                bad[field] = flip_byte(pkg[field], 0)
                with self.assertRaises(cc.DecryptionError):
                    cc.hybrid_decrypt(Keys.receiver, bad)

    def test_wrong_receiver_rejected(self):
        pkg = cc.hybrid_encrypt(self.pub, "only for the receiver")
        with self.assertRaises(cc.DecryptionError):
            cc.hybrid_decrypt(Keys.attacker, pkg)

    def test_key_swap_between_messages_rejected(self):
        """Attacker combines the encrypted key of message A with the ciphertext of message B."""
        a = cc.hybrid_encrypt(self.pub, "message A")
        b = cc.hybrid_encrypt(self.pub, "message B")
        mixed = {"encrypted_key": a["encrypted_key"], "nonce": b["nonce"], "ciphertext": b["ciphertext"]}
        with self.assertRaises(cc.DecryptionError):
            cc.hybrid_decrypt(Keys.receiver, mixed)


# =====================================================================
# 4) Key management
# =====================================================================
class TestKeyManager(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.password = "Strong#Pass123"

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_and_load_keypair(self):
        priv_path, pub_path = km.create_and_save_keypair("alice", self.password, self.dir)
        priv = km.load_private_key(priv_path, self.password)
        pub = km.load_public_key(pub_path)
        self.assertEqual(km.public_key_fingerprint(priv.public_key()), km.public_key_fingerprint(pub))

    def test_private_key_file_is_encrypted(self):
        priv_path, _ = km.create_and_save_keypair("alice", self.password, self.dir)
        text = priv_path.read_text()
        self.assertTrue(text.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        with self.assertRaises(TypeError):  # cannot be loaded without a password
            serialization.load_pem_private_key(text.encode(), password=None)

    def test_wrong_password_rejected(self):
        priv_path, _ = km.create_and_save_keypair("alice", self.password, self.dir)
        with self.assertRaises(km.KeyError_):
            km.load_private_key(priv_path, "WrongPassword1")

    def test_short_password_rejected(self):
        with self.assertRaises(km.KeyError_):
            km.create_and_save_keypair("alice", "1234567", self.dir)

    def test_missing_file_rejected(self):
        with self.assertRaises(km.KeyError_):
            km.load_public_key(self.dir / "does_not_exist.pem")
        with self.assertRaises(km.KeyError_):
            km.load_private_key(self.dir / "does_not_exist.pem", self.password)

    def test_garbage_public_key_rejected(self):
        path = self.dir / "bad.pem"
        path.write_text("this is not a key")
        with self.assertRaises(km.KeyError_):
            km.load_public_key(path)

    def test_weak_1024_bit_key_rejected(self):
        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        path = self.dir / "weak_public.pem"
        km.save_public_key(weak.public_key(), path)
        with self.assertRaises(km.KeyError_):
            km.load_public_key(path)

    def test_non_rsa_key_rejected(self):
        ec_key = ec.generate_private_key(ec.SECP256R1())
        path = self.dir / "ec_public.pem"
        path.write_bytes(ec_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        with self.assertRaises(km.KeyError_):
            km.load_public_key(path)

    def test_fingerprint_is_stable_and_unique(self):
        pub = Keys.receiver.public_key()
        fp = km.public_key_fingerprint(pub)
        self.assertEqual(fp, km.public_key_fingerprint(pub))
        self.assertNotEqual(fp, km.public_key_fingerprint(Keys.attacker.public_key()))
        self.assertEqual(len(fp.split(":")), 32)  # SHA-256 = 32 bytes


# =====================================================================
# 5) Message package format
# =====================================================================
class TestMessageFormat(unittest.TestCase):

    def setUp(self):
        self.pkg = cc.hybrid_encrypt(Keys.receiver.public_key(), "format test")
        self.good = json.loads(mf.pack(self.pkg))

    def assert_rejected(self, text):
        with self.assertRaises(mf.FormatError):
            mf.unpack(text)

    def test_pack_unpack_roundtrip(self):
        self.assertEqual(mf.unpack(mf.pack(self.pkg)), self.pkg)

    def test_full_flow_through_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "message.json"
            mf.save_package(self.pkg, path)
            self.assertEqual(cc.hybrid_decrypt(Keys.receiver, mf.load_package(path)), "format test")

    def test_not_json_rejected(self):
        self.assert_rejected("hello")

    def test_json_array_rejected(self):
        self.assert_rejected("[1, 2, 3]")

    def test_missing_field_rejected(self):
        for field in mf.BINARY_FIELDS:
            with self.subTest(field=field):
                self.assert_rejected(json.dumps({k: v for k, v in self.good.items() if k != field}))

    def test_invalid_base64_rejected(self):
        self.assert_rejected(json.dumps({**self.good, "ciphertext": "@@not-base64@@"}))

    def test_wrong_nonce_size_rejected(self):
        self.assert_rejected(json.dumps({**self.good, "nonce": base64.b64encode(b"short").decode()}))

    def test_short_encrypted_key_rejected(self):
        self.assert_rejected(json.dumps({**self.good, "encrypted_key": base64.b64encode(b"x" * 10).decode()}))

    def test_unknown_version_rejected(self):
        self.assert_rejected(json.dumps({**self.good, "version": 99}))

    def test_unknown_scheme_rejected(self):
        self.assert_rejected(json.dumps({**self.good, "scheme": "DES"}))

    def test_tampered_base64_ciphertext_detected_at_decryption(self):
        ct = base64.b64decode(self.good["ciphertext"])
        bad = {**self.good, "ciphertext": base64.b64encode(flip_byte(ct, 0)).decode()}
        with self.assertRaises(cc.DecryptionError):
            cc.hybrid_decrypt(Keys.receiver, mf.unpack(json.dumps(bad)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
