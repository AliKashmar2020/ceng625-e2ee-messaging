# ceng625-e2ee-messaging
**CENG625 – Cryptography and Advanced Computer Security · Fall 2026–2027**
End-to-End Encrypted Messaging using **AES-256-GCM** and **RSA-2048-OAEP**

Author: Ali Kashmar

---

## 1. Overview
A secure messaging prototype for two users (a **sender** and a **receiver**) based on **hybrid cryptography**:

| Mechanism | Type | Role |
|---|---|---|
| **AES-256-GCM** | Symmetric | Encrypts the message → confidentiality + integrity (GCM tag) |
| **RSA-2048-OAEP (SHA-256)** | Asymmetric | Encrypts the random AES key → secure key transport |
| **PBKDF2-HMAC-SHA256 + AES-256-CBC** | Password-based | Protects the receiver's private key file on disk |
| **SHA-256 fingerprint** | Hash | Lets users verify a public key out of band (MITM protection) |

All cryptographic operations run locally on the endpoints. There is **no server**.

### How it works
```
RECEIVER                                   SENDER
1. Generate RSA-2048 key pair
   private key -> keys/*_private.pem (password-encrypted)
   public key  -> keys/*_public.pem  ---->  2. Load receiver's public key
                                               (compare SHA-256 fingerprint)
                                            3. New random AES-256 key + 12-byte nonce
                                            4. AES-256-GCM encrypt message (+16-byte tag)
                                            5. RSA-OAEP encrypt AES key with public key
6. Receive JSON package          <-------   {encrypted_key, nonce, ciphertext}
7. RSA-OAEP decrypt AES key with private key
8. AES-GCM decrypt + verify tag
   -> any modification is REJECTED
```

## 2. Project structure
```
src/
  crypto_core.py     AES-256-GCM + RSA-2048-OAEP + hybrid encrypt/decrypt
  key_manager.py     generate, save (password-protected), load and fingerprint RSA keys
  message_format.py  JSON package format (Base64) with input validation
  gui.py             Tkinter interface (Receiver tab + Sender tab)
tests/
  test_crypto.py     44 automated tests (normal, invalid and adversarial cases)
  benchmark.py       performance measurements
keys/                created at runtime - ignored by Git, never uploaded
run_app.bat          Windows: double-click to start the app
run_tests.bat        Windows: double-click to run tests + benchmark
requirements.txt     Python dependencies
```

## 3. Requirements
- **Python 3.10 or newer** (developed and tested with Python 3.12.10 on Windows 11)
  - Tkinter is included with the standard Python installer for Windows and macOS.
    On Linux install it with `sudo apt install python3-tk`.
- Python library: [`cryptography`](https://cryptography.io/) (tested with 51.0.1)

## 4. Installation
```bash
# 1. Download the project
git clone https://github.com/AliKashmar2020/ceng625-e2ee-messaging.git
cd ceng625-e2ee-messaging

# 2. (optional) create a virtual environment
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS / Linux

# 3. Install the dependency
pip install -r requirements.txt
```

## 5. Configuration
No configuration file is needed. Defaults are defined in the code:

| Setting | Value | Where |
|---|---|---|
| AES key size | 256 bits | `crypto_core.AES_KEY_BITS` |
| GCM nonce size | 96 bits (12 bytes) | `crypto_core.NONCE_BYTES` |
| RSA key size | 2048 bits, e = 65537 | `crypto_core.RSA_KEY_BITS` |
| Key folder | `keys/` in the project folder | `key_manager.KEYS_DIR` |
| Minimum private-key password length | 8 characters | `key_manager.MIN_PASSWORD_LENGTH` |
| Maximum package size | 50 MB | `message_format.MAX_PACKAGE_BYTES` |

## 6. Running the application
**Windows (easiest):** double-click **`run_app.bat`** in the project folder.

**Any system (terminal):**
```bash
python src/gui.py
```

### Demo walkthrough
**Receiver tab – create keys**
1. Enter a name (default `receiver`) and a password (at least 8 characters) twice.
2. Click **Generate key pair**. Two files are created in `keys/`:
   `receiver_private.pem` (encrypted) and `receiver_public.pem`. The fingerprint is displayed.

**Sender tab – encrypt**

3. Click **Load public key...** and select `receiver_public.pem`.
   Compare the fingerprint with the receiver.
4. Type a message and click **Encrypt**.
5. Click **Save package...** (creates a `.json` file) or **Copy to clipboard**.

**Receiver tab – decrypt**

6. If needed, click **Load private key...** and enter the password.
7. Click **Open package file...** or paste the package into the box.
8. Click **Decrypt**. The message appears with *"Decrypted and verified"*.

**Tampering demo**

9. Click **Tamper (demo: change 1 byte)**, then **Decrypt** again.
   The message is **REJECTED** because the GCM authentication tag no longer matches.

### Command-line demos of each module
```bash
python src/crypto_core.py      # hybrid encryption, tampering and wrong-key tests
python src/key_manager.py      # key files, fingerprint, wrong/short password
python src/message_format.py   # JSON package and invalid-package rejection
```

## 7. Testing
**Windows (easiest):** double-click **`run_tests.bat`** (runs the tests, then the benchmark).

**Any system (terminal):**
```bash
python -m unittest discover tests -v   # 44 automated tests
python tests/benchmark.py              # performance measurements
```
The tests cover:
- **Normal operation:** round trips, empty, large (1 MB) and Unicode messages, random keys and nonces
- **Invalid input:** malformed JSON, missing fields, bad Base64, wrong sizes, unknown version, garbage key files
- **Adversarial cases:** modified ciphertext / tag / nonce / encrypted key, truncated data, wrong private key,
  mixing parts of two messages, wrong password, weak 1024-bit or non-RSA public keys

## 8. Security notes and limitations
- **Never share or upload private keys or passwords.** The `keys/` folder and `*.pem` files are in `.gitignore`.
- **No sender authentication:** anyone who has the receiver's public key can send a message.
  Digital signatures (e.g. RSA-PSS) would add authentication and non-repudiation.
- **No forward secrecy:** if the receiver's private key is stolen later, past messages can be decrypted.
  An ephemeral key exchange (e.g. ECDH) would solve this.
- **Manual public key exchange:** users must compare the SHA-256 fingerprint to prevent man-in-the-middle attacks.
- **Key file protection:** the PKCS#8 file uses PBKDF2 with 2048 iterations (library default), which is low
  by today's standards, so a strong password is essential.
- **No replay protection:** the same package can be decrypted again if it is resent.
- Prototype for educational purposes. It is not audited for production use.

## 9. References
- `cryptography` library documentation – https://cryptography.io/
- NIST SP 800-38D – Recommendation for GCM mode
- RFC 8017 – PKCS #1: RSA Cryptography Specifications (OAEP)
- NIST SP 800-57 Part 1 – Recommendation for Key Management (key sizes)
- RFC 8018 – PKCS #5: Password-Based Cryptography (PBKDF2)
