#!/usr/bin/env python3
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText
import secrets
import string
import math
import json
from dataclasses import dataclass
from typing import Set, List

# --- Crypto (AES-GCM via cryptography) ---
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import os as _os
import base64

AMBIG = set("O0oIl1|`'\"{}[]()<>;:,.·")
LOWER = set(string.ascii_lowercase)
UPPER = set(string.ascii_uppercase)
DIGIT = set(string.digits)
SYMBOLS = set("!@#$%^&*()-_=+[]{};:,.?/\\|~`<>")

def derive_key(master: str, salt: bytes, iterations: int = 310_000) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    return kdf.derive(master.encode("utf-8"))

def encrypt_vault(master: str, payload: dict) -> dict:
    salt = _os.urandom(16)
    iv = _os.urandom(12)
    key = derive_key(master, salt)
    aesgcm = AESGCM(key)
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ct = aesgcm.encrypt(iv, plaintext, None)
    return {
        "version": 1,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": 310000,
        "salt": base64.b64encode(salt).decode(),
        "iv": base64.b64encode(iv).decode(),
        "ct": base64.b64encode(ct).decode(),
    }

def decrypt_vault(master: str, obj: dict) -> dict:
    salt = base64.b64decode(obj["salt"])
    iv = base64.b64decode(obj["iv"])
    ct = base64.b64decode(obj["ct"])
    key = derive_key(master, salt, iterations=int(obj.get("iterations", 310000)))
    aesgcm = AESGCM(key)
    pt = aesgcm.decrypt(iv, ct, None)
    return json.loads(pt.decode("utf-8"))

@dataclass
class GenConfig:
    length: int = 32
    lower: bool = True
    upper: bool = True
    digits: bool = True
    symbols: bool = True
    exclude_ambig: bool = False
    no_adjacent_repeat: bool = False

def effective_pool(cfg: GenConfig) -> str:
    pool: Set[str] = set()
    if cfg.lower: pool |= LOWER
    if cfg.upper: pool |= UPPER
    if cfg.digits: pool |= DIGIT
    if cfg.symbols: pool |= SYMBOLS
    if cfg.exclude_ambig:
        pool = {c for c in pool if c not in AMBIG}
    return "".join(sorted(pool))

def group_chars(group: Set[str], cfg: GenConfig) -> str:
    if cfg.exclude_ambig:
        group = {c for c in group if c not in AMBIG}
    return "".join(sorted(group))

def generate(cfg: GenConfig) -> str:
    if not any([cfg.lower, cfg.upper, cfg.digits, cfg.symbols]):
        raise ValueError("Enable at least one character set.")
    pool = effective_pool(cfg)
    groups: List[str] = []
    if cfg.lower: groups.append(group_chars(LOWER, cfg))
    if cfg.upper: groups.append(group_chars(UPPER, cfg))
    if cfg.digits: groups.append(group_chars(DIGIT, cfg))
    if cfg.symbols: groups.append(group_chars(SYMBOLS, cfg))

    chars = [secrets.choice(g) for g in groups if g]
    while len(chars) < cfg.length:
        c = secrets.choice(pool)
        if cfg.no_adjacent_repeat and chars and c == chars[-1]:
            continue
        chars.append(c)

    # Fisher–Yates with CSPRNG
    for i in range(len(chars)-1, 0, -1):
        j = secrets.randbelow(i+1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars[:cfg.length])

def entropy_bits(length: int, pool_size: int) -> float:
    if pool_size <= 1:
        return 0.0
    return length * math.log2(pool_size)

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Strong Password Generator")
        self.geometry("860x560")
        self.minsize(820, 520)
        self._setup_style()
        self._build_ui()
        self._generate()

    def _setup_style(self):
        # Dark-ish ttk theme
        style = ttk.Style(self)
        # Use "clam" then override colors
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        bg = "#0f172a"   # slate-900
        card = "#111827" # gray-900
        fg = "#e5e7eb"   # gray-200
        acc = "#34d399"  # emerald-400
        self.configure(bg=bg)
        style.configure(".", background=bg, foreground=fg, fieldbackground=card)
        style.configure("TFrame", background=bg)
        style.configure("Card.TFrame", background=card)
        style.configure("TLabel", background=bg, foreground=fg)
        style.configure("Card.TLabel", background=card, foreground=fg)
        style.configure("TButton", background="#1f2937", foreground=fg, padding=8, relief="flat")
        style.map("TButton", background=[("active", "#374151")])
        style.configure("Accent.TButton", background=acc, foreground="#0b1020")
        style.map("Accent.TButton", background=[("active", "#6ee7b7")])
        style.configure("TCheckbutton", background=bg, foreground=fg)
        style.configure("TScale", background=bg)

    def _build_ui(self):
        outer = ttk.Frame(self)
        outer.pack(fill="both", expand=True, padx=16, pady=16)

        # Header
        header = ttk.Frame(outer)
        header.pack(fill="x", pady=(0,10))
        ttk.Label(header, text="🔐 Strong Password Generator", font=("SF Pro Display", 18, "bold")).pack(side="left")

        # Main
        main = ttk.Frame(outer, style="Card.TFrame")
        main.pack(fill="both", expand=True, padx=2, pady=2)

        left = ttk.Frame(main, style="Card.TFrame")
        left.pack(side="left", fill="both", expand=True, padx=16, pady=16)

        right = ttk.Frame(main, style="Card.TFrame")
        right.pack(side="right", fill="y", padx=16, pady=16)

        # ===== Left controls =====
        # Length
        lx = ttk.Frame(left, style="Card.TFrame")
        lx.pack(fill="x", pady=(0,8))
        ttk.Label(lx, text="Length:", style="Card.TLabel").pack(side="left")
        self.len_var = tk.IntVar(value=32)
        self.len_label = ttk.Label(lx, text=str(self.len_var.get()), style="Card.TLabel")
        self.len_label.pack(side="right")
        self.scale = ttk.Scale(left, from_=12, to=128, orient="horizontal", command=self._on_length, length=300)
        self.scale.set(self.len_var.get())
        self.scale.pack(fill="x")

        # Options grid
        opts = ttk.Frame(left, style="Card.TFrame")
        opts.pack(fill="x", pady=10)
        self.var_lower = tk.BooleanVar(value=True)
        self.var_upper = tk.BooleanVar(value=True)
        self.var_digits = tk.BooleanVar(value=True)
        self.var_symbols = tk.BooleanVar(value=True)
        self.var_ambig = tk.BooleanVar(value=False)
        self.var_norepeat = tk.BooleanVar(value=False)

        def add_check(text, var, row, col):
            cb = ttk.Checkbutton(opts, text=text, variable=var)
            cb.grid(row=row, column=col, sticky="w", padx=6, pady=6)

        add_check("Lowercase (a–z)", self.var_lower, 0, 0)
        add_check("Uppercase (A–Z)", self.var_upper, 0, 1)
        add_check("Digits (0–9)", self.var_digits, 1, 0)
        add_check("Symbols (!@#$…)", self.var_symbols, 1, 1)
        add_check("Exclude ambiguous (O/0, l/1)", self.var_ambig, 2, 0)
        add_check("No adjacent repeats", self.var_norepeat, 2, 1)

        # Buttons
        btns = ttk.Frame(left, style="Card.TFrame")
        btns.pack(fill="x", pady=(2,10))
        ttk.Button(btns, text="Generate", style="Accent.TButton", command=self._generate).pack(side="left", padx=(0,8))
        ttk.Button(btns, text="Copy", command=self._copy).pack(side="left", padx=4)
        self._revealed = False
        self.reveal_btn = ttk.Button(btns, text="Reveal", command=self._toggle_reveal)
        self.reveal_btn.pack(side="left", padx=4)

        # Password display
        pwf = ttk.Frame(left, style="Card.TFrame")
        pwf.pack(fill="x", pady=(8,6))
        ttk.Label(pwf, text="Password", style="Card.TLabel").pack(anchor="w")
        self.pw_var = tk.StringVar(value="")
        self.pw_entry = ttk.Entry(pwf, textvariable=self.pw_var, show="•", font=("Courier New", 12))
        self.pw_entry.pack(fill="x", pady=4)

        # Entropy bar
        ef = ttk.Frame(left, style="Card.TFrame")
        ef.pack(fill="x", pady=(4,0))
        top = ttk.Frame(ef, style="Card.TFrame")
        top.pack(fill="x")
        ttk.Label(top, text="Entropy", style="Card.TLabel").pack(side="left")
        self.entropy_label = ttk.Label(top, text="0 bits", style="Card.TLabel")
        self.entropy_label.pack(side="right")

        self.entropy_canvas = tk.Canvas(ef, height=10, bd=0, highlightthickness=0, relief="flat", bg="#1f2937")
        self.entropy_canvas.pack(fill="x", pady=6)
        self.entropy_rect = self.entropy_canvas.create_rectangle(0,0,0,10, fill="#ef4444", width=0)
        self.strength_text = ttk.Label(ef, text="—", style="Card.TLabel")
        self.strength_text.pack(anchor="w")

        # ===== Right: Save/Load vault =====
        box = ttk.LabelFrame(right, text="Save securely", padding=10)
        box.pack(fill="y")
        ttk.Label(box, text="Label").pack(anchor="w")
        self.label_entry = ttk.Entry(box)
        self.label_entry.pack(fill="x", pady=(2,8))

        ttk.Label(box, text="Master password (for encryption)").pack(anchor="w")
        self.master_entry = ttk.Entry(box, show="•")
        self.master_entry.pack(fill="x", pady=(2,8))

        ttk.Button(box, text="Encrypt & Save Vault (.spg)", style="Accent.TButton", command=self._save_vault).pack(fill="x", pady=(4,8))

        self.load_box = ttk.LabelFrame(right, text="Import vault", padding=10)
        self.load_box.pack(fill="both", expand=True, pady=(12,0))
        ttk.Button(self.load_box, text="Open .spg and Decrypt", command=self._open_vault).pack(fill="x")
        self.vault_out = ScrolledText(self.load_box, height=12)
        self.vault_out.pack(fill="both", expand=True, pady=8)

    def _on_length(self, val):
        v = int(float(val))
        self.len_var.set(v)
        self.len_label.configure(text=str(v))

    def _cfg(self) -> GenConfig:
        return GenConfig(
            length=int(self.len_var.get()),
            lower=self.var_lower.get(),
            upper=self.var_upper.get(),
            digits=self.var_digits.get(),
            symbols=self.var_symbols.get(),
            exclude_ambig=self.var_ambig.get(),
            no_adjacent_repeat=self.var_norepeat.get(),
        )

    def _generate(self):
        cfg = self._cfg()
        try:
            pwd = generate(cfg)
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return
        self.pw_var.set(pwd)
        self._update_entropy()

    def _update_entropy(self):
        cfg = self._cfg()
        pool = effective_pool(cfg)
        ent = entropy_bits(len(self.pw_var.get()), len(pool))
        self.entropy_label.configure(text=f"{ent:.1f} bits")
        # map to bar
        if ent < 60:
            pct, color, txt = 0.20, "#ef4444", "Weak — increase length or sets."
        elif ent < 80:
            pct, color, txt = 0.45, "#f59e0b", "Fair — consider 24+ length."
        elif ent < 100:
            pct, color, txt = 0.70, "#84cc16", "Strong — good for most accounts."
        else:
            pct, color, txt = 1.0, "#10b981", "Excellent — extremely resilient."
        w = self.entropy_canvas.winfo_width() or self.entropy_canvas.winfo_reqwidth()
        self.entropy_canvas.coords(self.entropy_rect, 0, 0, int(w * pct), 10)
        self.entropy_canvas.itemconfig(self.entropy_rect, fill=color)
        self.strength_text.configure(text=txt)

    def _copy(self):
        val = self.pw_var.get()
        if not val:
            return
        self.clipboard_clear()
        self.clipboard_append(val)
        self._toast("Copied to clipboard")

    def _toggle_reveal(self):
        self._revealed = not self._revealed
        if self._revealed:
            self.pw_entry.configure(show="")
            self.reveal_btn.configure(text="Hide")
        else:
            self.pw_entry.configure(show="•")
            self.reveal_btn.configure(text="Reveal")

    def _save_vault(self):
        pwd = self.pw_var.get()
        if not pwd:
            messagebox.showwarning("No password", "Generate a password first.")
            return
        label = self.label_entry.get().strip() or "Unnamed"
        master = self.master_entry.get()
        if len(master) < 12:
            messagebox.showwarning("Weak master password", "Use a long master passphrase (12+ chars).")
            return
        payload = {
            "createdAt": __import__("datetime").datetime.utcnow().isoformat() + "Z",
            "entries": [{"label": label, "password": pwd}],
        }
        try:
            sealed = encrypt_vault(master, payload)
        except Exception as e:
            messagebox.showerror("Encryption failed", str(e))
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".spg",
            filetypes=[("Secure Password Vault", "*.spg"), ("JSON", "*.json"), ("All files", "*.*")],
            initialfile=f"vault-{''.join(c if c.isalnum() or c in ('-','_') else '_' for c in label)}.spg",
            title="Save encrypted vault"
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(sealed, f, indent=2)
            self._toast("Encrypted vault saved")
        except Exception as e:
            messagebox.showerror("Save failed", str(e))

    def _open_vault(self):
        path = filedialog.askopenfilename(
            filetypes=[("Secure Password Vault", "*.spg"), ("JSON", "*.json"), ("All files", "*.*")],
            title="Open encrypted vault"
        )
        if not path:
            return
        master = self._prompt("Enter master password")
        if master is None:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                obj = json.load(f)
            payload = decrypt_vault(master, obj)
            self.vault_out.delete("1.0", "end")
            self.vault_out.insert("1.0", json.dumps(payload, indent=2))
            self._toast("Vault decrypted")
        except Exception as e:
            messagebox.showerror("Decryption failed", str(e))

    def _prompt(self, title: str):
        win = tk.Toplevel(self)
        win.title(title)
        win.transient(self)
        win.grab_set()
        ttk.Label(win, text=title).pack(padx=12, pady=(12,6))
        var = tk.StringVar()
        e = ttk.Entry(win, textvariable=var, show="•")
        e.pack(padx=12, pady=6, fill="x")
        e.focus_set()
        ok = {"pressed": False}
        def on_ok():
            ok["pressed"] = True
            win.destroy()
        ttk.Button(win, text="OK", command=on_ok).pack(pady=(4,12))
        self.wait_window(win)
        return var.get() if ok["pressed"] else None

    def _toast(self, msg: str):
        t = tk.Toplevel(self)
        t.overrideredirect(True)
        t.attributes("-topmost", True)
        t.configure(bg="#111827")
        ttk.Label(t, text=msg).pack(ipadx=12, ipady=8)
        x = self.winfo_rootx() + self.winfo_width()//2 - 100
        y = self.winfo_rooty() + self.winfo_height() - 80
        t.geometry(f"200x40+{x}+{y}")
        self.after(1500, t.destroy)

if __name__ == "__main__":
    app = App()
    # Update entropy bar width on resize
    def on_resize(event):
        app._update_entropy()
    app.entropy_canvas.bind("<Configure>", on_resize)
    app.mainloop()
