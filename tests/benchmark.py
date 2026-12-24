"""
benchmark.py - performance evaluation of the hybrid scheme.

Run from the project folder with:
    python tests/benchmark.py

Measures (median of several runs):
  - RSA-2048 key pair generation
  - AES-256-GCM encryption / decryption for different message sizes
  - RSA-2048-OAEP wrap / unwrap of the 32-byte AES key
  - full hybrid encrypt / decrypt
This shows WHY hybrid encryption is used: AES handles large data quickly,
while the slow RSA operation is done only once, on a tiny 32-byte key.
"""

import os
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import crypto_core as cc  # noqa: E402


def median_ms(func, runs: int) -> float:
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        func()
        times.append((time.perf_counter() - start) * 1000)
    return statistics.median(times)


def main() -> None:
    print(f"Python {sys.version.split()[0]} | cryptography library benchmark\n")

    keygen = median_ms(cc.generate_rsa_keypair, runs=5)
    print(f"RSA-2048 key pair generation: {keygen:8.2f} ms (median of 5)\n")

    private_key = cc.generate_rsa_keypair()
    public_key = private_key.public_key()
    aes_key = cc.generate_aes_key()

    wrapped = cc.rsa_encrypt_key(public_key, aes_key)
    wrap = median_ms(lambda: cc.rsa_encrypt_key(public_key, aes_key), runs=50)
    unwrap = median_ms(lambda: cc.rsa_decrypt_key(private_key, wrapped), runs=50)
    print("RSA-2048-OAEP on the 32-byte AES key (median of 50):")
    print(f"  encrypt (public key):  {wrap:8.3f} ms")
    print(f"  decrypt (private key): {unwrap:8.3f} ms\n")

    sizes = [("1 KB", 1024), ("100 KB", 100 * 1024), ("1 MB", 1024 ** 2), ("10 MB", 10 * 1024 ** 2)]
    header = f"{'Size':>7} | {'AES enc':>9} | {'AES dec':>9} | {'Hybrid enc':>10} | {'Hybrid dec':>10} | {'AES speed':>10}"
    print("AES-256-GCM vs full hybrid (ms, median of 10):")
    print(header)
    print("-" * len(header))
    for label, size in sizes:
        data = os.urandom(size)
        text = data.hex()[:size]  # text message of the same length for the hybrid API
        nonce, ct = cc.aes_encrypt(aes_key, data)
        aes_enc = median_ms(lambda: cc.aes_encrypt(aes_key, data), runs=10)
        aes_dec = median_ms(lambda: cc.aes_decrypt(aes_key, nonce, ct), runs=10)
        pkg = cc.hybrid_encrypt(public_key, text)
        hyb_enc = median_ms(lambda: cc.hybrid_encrypt(public_key, text), runs=10)
        hyb_dec = median_ms(lambda: cc.hybrid_decrypt(private_key, pkg), runs=10)
        speed = size / (1024 ** 2) / (aes_enc / 1000) if aes_enc > 0 else float("inf")
        print(f"{label:>7} | {aes_enc:9.3f} | {aes_dec:9.3f} | {hyb_enc:10.3f} | {hyb_dec:10.3f} | {speed:7.0f} MB/s")

    print("\nNote: RSA-2048-OAEP can encrypt at most 190 bytes per operation,")
    print("so it cannot encrypt the message directly; it only protects the AES key.")


if __name__ == "__main__":
    main()
