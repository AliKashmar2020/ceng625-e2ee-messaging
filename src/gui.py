"""
gui.py - Tkinter graphical interface for the E2EE messaging prototype.

Run with:  python src/gui.py

Two tabs, one for each endpoint:
  RECEIVER  1. create a key pair (private key protected by a password)
            2. load the private key
            3. open a package and decrypt it  (+ a "tamper" button for the demo)
  SENDER    1. load the receiver's public key (check its fingerprint)
            2. type a message
            3. encrypt -> save / copy the JSON package and send it

All cryptography happens locally (no server). The GUI only calls the
functions in crypto_core, key_manager and message_format.
"""

import base64
import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText

from crypto_core import DecryptionError, hybrid_decrypt, hybrid_encrypt
from key_manager import (
    KEYS_DIR,
    MIN_PASSWORD_LENGTH,
    KeyError_,
    create_and_save_keypair,
    load_private_key,
    load_public_key,
    public_key_fingerprint,
)
from message_format import FormatError, pack, unpack

OK_COLOR = "#1b7f3b"
ERR_COLOR = "#b00020"
PAD = {"padx": 8, "pady": 4}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CENG625 - End-to-End Encrypted Messaging (AES-256-GCM + RSA-2048-OAEP)")
        self.geometry("920x700")
        self.minsize(760, 600)

        self.private_key = None  # receiver's loaded private key
        self.public_key = None   # receiver's public key, loaded by the sender

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=8, pady=8)
        self.receiver_tab = ttk.Frame(notebook)
        self.sender_tab = ttk.Frame(notebook)
        notebook.add(self.receiver_tab, text="  Receiver  ")
        notebook.add(self.sender_tab, text="  Sender  ")

        self._build_receiver_tab()
        self._build_sender_tab()

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _set_status(label: ttk.Label, text: str, ok: bool = True) -> None:
        label.config(text=text, foreground=OK_COLOR if ok else ERR_COLOR)

    @staticmethod
    def _set_text(widget: ScrolledText, text: str) -> None:
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)

    # ------------------------------------------------------------------
    # RECEIVER TAB
    # ------------------------------------------------------------------
    def _build_receiver_tab(self) -> None:
        tab = self.receiver_tab

        # 1. create key pair
        box1 = ttk.LabelFrame(tab, text="1. Create my RSA-2048 key pair")
        box1.pack(fill="x", **PAD)
        ttk.Label(box1, text="Name:").grid(row=0, column=0, sticky="w", **PAD)
        self.name_entry = ttk.Entry(box1, width=20)
        self.name_entry.insert(0, "receiver")
        self.name_entry.grid(row=0, column=1, sticky="w", **PAD)
        ttk.Label(box1, text="Password:").grid(row=0, column=2, sticky="w", **PAD)
        self.pw_entry = ttk.Entry(box1, show="*", width=18)
        self.pw_entry.grid(row=0, column=3, sticky="w", **PAD)
        ttk.Label(box1, text="Confirm:").grid(row=0, column=4, sticky="w", **PAD)
        self.pw2_entry = ttk.Entry(box1, show="*", width=18)
        self.pw2_entry.grid(row=0, column=5, sticky="w", **PAD)
        ttk.Button(box1, text="Generate key pair", command=self.on_generate_keys).grid(
            row=0, column=6, **PAD)

        # 2. load private key
        box2 = ttk.LabelFrame(tab, text="2. My private key")
        box2.pack(fill="x", **PAD)
        ttk.Button(box2, text="Load private key...", command=self.on_load_private_key).pack(
            side="left", **PAD)
        self.priv_label = ttk.Label(box2, text="No private key loaded.", wraplength=650)
        self.priv_label.pack(side="left", **PAD)

        # 3. decrypt
        box3 = ttk.LabelFrame(tab, text="3. Decrypt a received package")
        box3.pack(fill="both", expand=True, **PAD)
        buttons = ttk.Frame(box3)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Open package file...", command=self.on_open_package).pack(
            side="left", **PAD)
        ttk.Button(buttons, text="Decrypt", command=self.on_decrypt).pack(side="left", **PAD)
        ttk.Button(buttons, text="Tamper (demo: change 1 byte)", command=self.on_tamper).pack(
            side="right", **PAD)
        ttk.Label(box3, text="Package (JSON) - open a file or paste it here:").pack(anchor="w", **PAD)
        self.package_in = ScrolledText(box3, height=10, font=("Consolas", 9))
        self.package_in.pack(fill="both", expand=True, **PAD)
        ttk.Label(box3, text="Decrypted message:").pack(anchor="w", **PAD)
        self.plain_out = ScrolledText(box3, height=5, font=("Segoe UI", 11), state="disabled")
        self.plain_out.pack(fill="both", expand=True, **PAD)

        self.recv_status = ttk.Label(tab, text="", font=("Segoe UI", 10, "bold"))
        self.recv_status.pack(anchor="w", **PAD)

    def on_generate_keys(self) -> None:
        name = self.name_entry.get().strip()
        pw, pw2 = self.pw_entry.get(), self.pw2_entry.get()
        # do not keep the password on screen / in the widgets
        self.pw_entry.delete(0, "end")
        self.pw2_entry.delete(0, "end")
        if not name.replace("_", "").replace("-", "").isalnum():
            self._set_status(self.recv_status, "Name may contain only letters, digits, - and _.", False)
            return
        if pw != pw2:
            self._set_status(self.recv_status, "Passwords do not match.", False)
            return
        try:
            priv_path, pub_path = create_and_save_keypair(name, pw, KEYS_DIR)
            self.private_key = load_private_key(priv_path, pw)
        except KeyError_ as e:
            self._set_status(self.recv_status, str(e), False)
            return
        fp = public_key_fingerprint(self.private_key.public_key())
        self.priv_label.config(text=f"Loaded: {priv_path.name}\nFingerprint: {fp}")
        self._set_status(self.recv_status, "Key pair created and private key loaded.")
        messagebox.showinfo(
            "Key pair created",
            f"Private key (password protected):\n{priv_path}\n\n"
            f"Public key - give this file to the sender:\n{pub_path}\n\n"
            f"Fingerprint (compare with the sender):\n{fp}",
        )

    def on_load_private_key(self) -> None:
        path = filedialog.askopenfilename(
            title="Select your PRIVATE key", initialdir=KEYS_DIR,
            filetypes=[("PEM key", "*.pem"), ("All files", "*.*")])
        if not path:
            return
        pw = simpledialog.askstring("Password", "Password for this private key:", show="*", parent=self)
        if pw is None:
            return
        try:
            self.private_key = load_private_key(Path(path), pw)
        except KeyError_ as e:
            self._set_status(self.recv_status, str(e), False)
            return
        fp = public_key_fingerprint(self.private_key.public_key())
        self.priv_label.config(text=f"Loaded: {Path(path).name}\nFingerprint: {fp}")
        self._set_status(self.recv_status, "Private key loaded.")

    def on_open_package(self) -> None:
        path = filedialog.askopenfilename(
            title="Select an encrypted package",
            filetypes=[("Encrypted package", "*.json"), ("All files", "*.*")])
        if not path:
            return
        try:
            self._set_text(self.package_in, Path(path).read_text(encoding="utf-8"))
            self._set_status(self.recv_status, f"Package opened: {Path(path).name}")
        except (OSError, UnicodeDecodeError) as e:
            self._set_status(self.recv_status, f"Could not read file: {e}", False)

    def on_decrypt(self) -> None:
        self._set_text(self.plain_out, "")
        self.plain_out.config(state="disabled")
        if self.private_key is None:
            self._set_status(self.recv_status, "Load your private key first (step 2).", False)
            return
        try:
            package = unpack(self.package_in.get("1.0", "end").strip())
            message = hybrid_decrypt(self.private_key, package)
        except FormatError as e:
            self._set_status(self.recv_status, f"INVALID PACKAGE: {e}", False)
            return
        except DecryptionError as e:
            self._set_status(self.recv_status, f"REJECTED: {e}", False)
            return
        self._set_text(self.plain_out, message)
        self.plain_out.config(state="disabled")
        self._set_status(self.recv_status, "Decrypted and verified: message is authentic and unmodified (GCM tag OK).")

    def on_tamper(self) -> None:
        """Demo only: flip one bit of the ciphertext to show that GCM detects it."""
        try:
            data = json.loads(self.package_in.get("1.0", "end"))
            ct = bytearray(base64.b64decode(data["ciphertext"]))
            ct[len(ct) // 2] ^= 0x01
            data["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")
        except (ValueError, KeyError, TypeError):
            self._set_status(self.recv_status, "Open or paste a valid package first.", False)
            return
        self._set_text(self.package_in, json.dumps(data, indent=2))
        self._set_status(self.recv_status, "Attacker changed 1 byte of the ciphertext. Now click Decrypt.", False)

    # ------------------------------------------------------------------
    # SENDER TAB
    # ------------------------------------------------------------------
    def _build_sender_tab(self) -> None:
        tab = self.sender_tab

        box1 = ttk.LabelFrame(tab, text="1. Receiver's public key")
        box1.pack(fill="x", **PAD)
        ttk.Button(box1, text="Load public key...", command=self.on_load_public_key).pack(
            side="left", **PAD)
        self.pub_label = ttk.Label(box1, text="No public key loaded.", wraplength=650)
        self.pub_label.pack(side="left", **PAD)

        box2 = ttk.LabelFrame(tab, text="2. Message")
        box2.pack(fill="both", expand=True, **PAD)
        self.message_in = ScrolledText(box2, height=6, font=("Segoe UI", 11))
        self.message_in.pack(fill="both", expand=True, **PAD)

        box3 = ttk.LabelFrame(tab, text="3. Encrypted package")
        box3.pack(fill="both", expand=True, **PAD)
        buttons = ttk.Frame(box3)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Encrypt", command=self.on_encrypt).pack(side="left", **PAD)
        ttk.Button(buttons, text="Save package...", command=self.on_save_package).pack(side="left", **PAD)
        ttk.Button(buttons, text="Copy to clipboard", command=self.on_copy_package).pack(side="left", **PAD)
        self.package_out = ScrolledText(box3, height=10, font=("Consolas", 9), state="disabled")
        self.package_out.pack(fill="both", expand=True, **PAD)

        self.send_status = ttk.Label(tab, text="", font=("Segoe UI", 10, "bold"))
        self.send_status.pack(anchor="w", **PAD)

    def on_load_public_key(self) -> None:
        path = filedialog.askopenfilename(
            title="Select the receiver's PUBLIC key", initialdir=KEYS_DIR,
            filetypes=[("PEM key", "*.pem"), ("All files", "*.*")])
        if not path:
            return
        try:
            self.public_key = load_public_key(Path(path))
        except KeyError_ as e:
            self._set_status(self.send_status, str(e), False)
            return
        fp = public_key_fingerprint(self.public_key)
        self.pub_label.config(text=f"Loaded: {Path(path).name}\nFingerprint: {fp}")
        self._set_status(self.send_status,
                         "Public key loaded. Compare the fingerprint with the receiver before sending!")

    def on_encrypt(self) -> None:
        if self.public_key is None:
            self._set_status(self.send_status, "Load the receiver's public key first (step 1).", False)
            return
        message = self.message_in.get("1.0", "end").rstrip("\n")
        if not message.strip():
            self._set_status(self.send_status, "Type a message first.", False)
            return
        text = pack(hybrid_encrypt(self.public_key, message))
        self._set_text(self.package_out, text)
        self.package_out.config(state="disabled")
        self._set_status(self.send_status, "Message encrypted. Save or copy the package and send it to the receiver.")

    def _package_text(self) -> str:
        return self.package_out.get("1.0", "end").strip()

    def on_save_package(self) -> None:
        text = self._package_text()
        if not text:
            self._set_status(self.send_status, "Encrypt a message first.", False)
            return
        path = filedialog.asksaveasfilename(
            title="Save encrypted package", defaultextension=".json",
            initialfile="message.json", filetypes=[("Encrypted package", "*.json")])
        if path:
            Path(path).write_text(text, encoding="utf-8")
            self._set_status(self.send_status, f"Package saved: {path}")

    def on_copy_package(self) -> None:
        text = self._package_text()
        if not text:
            self._set_status(self.send_status, "Encrypt a message first.", False)
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self._set_status(self.send_status, "Package copied. Paste it in the Receiver tab (or send it).")


if __name__ == "__main__":
    App().mainloop()
