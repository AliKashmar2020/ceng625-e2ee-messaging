"""
message_format.py - the encrypted message "package".

Will contain:
  - pack encrypted_key, nonce and ciphertext (with GCM tag) into JSON (Base64)
  - unpack and validate a received package
"""
