# ceng625-e2ee-messaging
CENG625 - End-to-End Encrypted Messaging using AES-256-GCM and RSA-2048-OAEP

A secure messaging prototype for two users using hybrid cryptography:
- **AES-256-GCM** encrypts the message (confidentiality + integrity).
- **RSA-2048-OAEP** encrypts the random AES key (secure key transport).

## Project structure
```
src/
  crypto_core.py     AES-GCM + RSA-OAEP functions
  key_manager.py     generate, save and load RSA keys
  message_format.py  encrypted message package (JSON)
  gui.py             Tkinter interface
tests/
  test_crypto.py     automated tests
requirements.txt     Python dependencies
```

## Requirements
- Python 3.12+
- `pip install -r requirements.txt`

_Installation, usage and security notes will be completed as the project is built._
