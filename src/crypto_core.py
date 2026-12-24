"""
crypto_core.py - the hybrid encryption engine.

Will contain:
  - AES-256-GCM: encrypt / decrypt the message (confidentiality + integrity)
  - RSA-2048-OAEP (SHA-256): encrypt / decrypt the AES key (key transport)
"""
