# Strong Password Generator (with Python Tkinter Desktop)

A sleek desktop password generator with **cryptographically secure** randomness and a built‑in **encrypted vault** (AES‑GCM) to save generated passwords locally.

## Features

- Python `secrets` based generation (CSPRNG).
- Length 12–128, include/exclude lowercase, uppercase, digits, symbols.
- Options: *Exclude ambiguous* (O/0, l/1) and *No adjacent repeats*.
- Live **entropy** estimate and strength meter.
- One‑click **Copy**, **Reveal/Hide**.
- **Encrypt & Save Vault (.spg)** using AES‑GCM (256‑bit) with a key from PBKDF2‑HMAC‑SHA256 (310k iterations, per‑file salt/IV).
- **Open & Decrypt** an existing `.spg` to view entries (local only).

## Requirements

- Python 3.9+
- pip packages:
  - `cryptography`

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Run (PyCharm)

1. **Open** this folder in PyCharm (`File → Open… → StrongPasswordGenerator-Tk`).
2. Ensure the interpreter is Python 3.9+ and install requirements when prompted (or run the command above).
3. Run **`main.py`** (green ▶ button).

## Usage Tips

- Use **length 24+** for normal accounts, **48–128** for ultra‑sensitive secrets.
- Choose a **long master passphrase** (12+ characters, ideally a multi‑word phrase) when saving the vault.
- The `.spg` file is **encrypted JSON**. Keep it backed up; without the master password it cannot be recovered.

## Security Notes

- Password generation uses `secrets.SystemRandom` under the hood via `secrets.choice`.
- Vault encryption uses **AES‑GCM (256‑bit)** with **PBKDF2‑HMAC‑SHA256** (310,000 iterations) and unique salt/IV per file.
- All operations happen locally on your machine. No data is sent anywhere.

## File Structure

```
StrongPasswordGenerator-Tk/
├─ main.py
├─ requirements.txt
└─ README.md
```

## Decrypting programmatically (optional)

If you ever need to read a `.spg` vault in code, reuse the `decrypt_vault` function from `main.py` with your master passphrase.

---

Made for local, private use. Keep your vault and master password safe.
