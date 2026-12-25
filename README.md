# WoW_Wallet_Recover

**[English](README.md)** | **[简体中文](README.zh-CN.md)**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![Network](https://img.shields.io/badge/network-none%20(offline)-informational)
![License](https://img.shields.io/badge/license-MIT-green)

An offline, zero-dependency, source-auditable recovery tool for **browser-extension crypto wallets**. It helps you regain access to **your own** wallet when you have forgotten both the extension unlock password and the seed phrase — the encrypted vault is still sitting in your browser profile, and this tool tries a **list of your candidate passwords** against it, entirely on your own machine.

> **Think of it as a password-list trial, not a brute-forcer.** If the correct password is not in your candidate list, the vault cannot be recovered — the tool has no unlimited brute-force capability by design.

---

## Supported wallets & browsers

| Wallet | Storage format | Confidence |
|---|---|---|
| MetaMask, Ronin, TokenPocket, Binance Chain Wallet (legacy) | `browser-passworder` (AES-256-GCM, KDF declared in `keyMetadata`) | Verified |
| Phantom | Two-layer NaCl SecretBox (XSalsa20-Poly1305) + base58 | Verified |
| Trust Wallet (current) | V3 keystore: scrypt/PBKDF2 + AES-128-CTR + keccak-mac (unlock-key pre-derivation) | Verified |
| OKX, Bitget (BitKeep), Binance Wallet, Coinbase Wallet | ethers-family V3 keystore (scrypt + AES-128-CTR + keccak-mac) | Verified against official extension source |
| Trust legacy `trust:vault`, Solflare (legacy CTR + current walletdata/Argon2id), CryptoJS-salted (`U2FsdGVkX1…`) records | various | Best effort |

**Browsers:** Chrome, Edge, Brave, Chromium, Vivaldi, Opera (Local/Sync Extension Settings LevelDB + IndexedDB + localStorage), and Firefox (`browser-extension-data/storage.js`, basic support).

## How it works

1. **Locate** the encrypted vault records in local browser-extension storage (a pure-Python LevelDB log/SSTable reader — including Snappy decompression — plus IndexedDB and localStorage scanning).
2. **Extract** each wallet's specific vault format (per-wallet extractors, verified against public samples and official extension source code).
3. **Try each of your candidate passwords**: derive the key (PBKDF2 / scrypt / EVP_BytesToKey / …), decrypt, and verify.
4. **Verify honestly**: GCM / SecretBox / keccak-mac hits are *cryptographically confirmed*; unauthenticated formats (CBC/CTR) are validated structurally and are always labeled as such in the output.
5. **Write results** to `./recovered_vaults/` with `0600` permissions. Mnemonics and private keys are never printed to the terminal — they only appear in the result files.

Chained derivation is supported: when one record (e.g. a Ronin internal passcode record) decrypts to the key that protects another vault, that key is automatically retried against the unresolved records.

## Requirements

- **Python 3.8 or newer.** Check what you have:
  - macOS / Linux: `python3 --version`
  - Windows: `py --version` (or `python --version`)
- If it is missing or older than 3.8: install it from [python.org](https://www.python.org/downloads/). On Windows, **make sure the "Add python.exe to PATH" checkbox is ticked** during installation.
- No other packages are needed — two libraries are *optional accelerators* (`cryptography` for faster AES-GCM, `argon2-cffi` for Solflare's Argon2id envelope); the tool works fully without them.
- **Close your browser before scanning** — a running browser keeps rewriting its storage files and can make results incomplete. For maximum safety, run the tool on an offline (air-gapped) machine or on a *copied* browser profile.

## Step-by-step usage (beginner friendly)

### Where your files go — read this first

Both files are ordinary files and live **in the same folder**:

| File | Where | What it is |
|---|---|---|
| `WoW_Wallet_Recover.py` | your working folder | the tool itself (download it from this repo) |
| `candidates.txt` | **the same folder** (name it anything you like) | your password candidates, one per line |

> The tool **never moves or modifies** these two files. It creates a `recovered_vaults/` folder **in the folder you run the command from** — so always `cd` into your working folder first, and the results will appear right next to your script.

A typical layout:

```text
macOS / Linux:  ~/Desktop/wow-recover/
                ├── WoW_Wallet_Recover.py
                ├── candidates.txt
                └── recovered_vaults/        (created by the tool when it runs)

Windows:        C:\Users\<you>\Desktop\wow-recover\
                (exactly the same structure)
```

### Step 1 — Prepare the password list

Create `candidates.txt` as a **plain-text** file with **one password candidate per line**, saved as **UTF-8**:

- **macOS:** TextEdit → menu *Format → Make Plain Text* before typing → save as `candidates.txt` into your working folder.
- **Windows:** Notepad → *File → Save As* → file name `candidates.txt`, encoding **UTF-8** → save into your working folder.
- Every password you have ever used with this wallet: old passwords, password + year, password + `!`, phone numbers, pet names, old email passwords you reused… typos and capitalization variants included. 10–50 good candidates are usually enough.
- Alternative: skip the file and pass guesses on the command line with `--password "guess1" --password "guess2"` (repeatable), or paste them into the `PASSWORDS_MANUAL` list at the top of `WoW_Wallet_Recover.py`.

### Step 2 — macOS / Linux: run the tool

1. Open **Terminal** (macOS: Applications → Utilities → Terminal, or search "Terminal" with Spotlight).
2. Go to your working folder:

   ```bash
   cd ~/Desktop/wow-recover
   ```

3. Run the tool:

   ```bash
   python3 WoW_Wallet_Recover.py --passwords candidates.txt
   ```

That's it. The first run starts with a cryptographic self-test (a few seconds), then scans, then tries your passwords.

### Step 3 — Windows: run the tool

1. If you have not installed Python yet: install from [python.org](https://www.python.org/downloads/) and **tick "Add python.exe to PATH"**. Close and reopen any terminal afterwards.
2. Open **PowerShell**: press `Win`, type `powershell`, press Enter. (Or open your working folder in Explorer, click the address bar, type `powershell`, press Enter — it opens right in that folder.)
3. Go to your working folder:

   ```powershell
   cd C:\Users\<you>\Desktop\wow-recover
   ```

4. Run the tool (note: on Windows the launcher is `py` or `python`, not `python3`):

   ```powershell
   py WoW_Wallet_Recover.py --passwords candidates.txt
   ```

   - If `py` is not recognized, try `python WoW_Wallet_Recover.py --passwords candidates.txt`.
   - If typing `python` opens the Microsoft Store: use `py` instead (or disable it in Settings → Apps → Advanced app settings → App execution aliases).
5. If antivirus warns about the script: it is a plain readable Python file — open it and look, or run it once with the network disconnected (it never uses the network anyway).

### Step 4 — Read the output

- `[OK] HIT!` = a password worked. The full plaintext (mnemonic / private key / vault JSON) is in `recovered_vaults/recovered_NN_<wallet>.txt`, with a **Key materials** block at the end. The terminal itself never shows the mnemonic.
- `[..] no hit` = that record was not cracked; its (still encrypted) record is exported to `recovered_vaults/vault_NN_*.json` for later analysis.
- `exported` lines during `--find-only` = vaults were located; re-run without `--find-only` to actually try passwords.

### Useful variations

```bash
# Limit to one wallet (name contains it, e.g. MetaMask / Phantom / Trust)
python3 WoW_Wallet_Recover.py --passwords candidates.txt --wallet MetaMask

# Single guesses without a file
python3 WoW_Wallet_Recover.py --password "MyOldPassword2019" --password "pw2020!"

# Just locate and export the vaults, without trying any password
python3 WoW_Wallet_Recover.py --find-only

# Export the raw storage records (for a format-support request)
python3 WoW_Wallet_Recover.py --dump

# Search the scheme space (encodings x KDFs x cipher variants) for a vault
# whose password you are sure about — for odd/legacy formats
python3 WoW_Wallet_Recover.py --probe

# Analyze a single file / a browser profile in a non-standard location
python3 WoW_Wallet_Recover.py --file path\to\000003.log
python3 WoW_Wallet_Recover.py --path "C:\Users\<you>\AppData\Local\Google\Chrome\User Data"
```

On Windows use `py` (or `python`) instead of `python3` in all of the above; on macOS/Linux use `python3`.

## All command-line options

| Option | Meaning |
|---|---|
| `--passwords FILE` | password candidates file (UTF-8, one per line) |
| `--password VALUE` | single candidate, repeatable |
| `--wallet NAME` | only process wallets whose name contains NAME |
| `--find-only` | locate and export vaults only, no password attempts |
| `--dump` | export raw storage records as JSON (for format-support requests) |
| `--file PATH` | analyze a single file (`.log/.ldb/.sst` parsed automatically) |
| `--path DIR` | browser User Data directory in a non-standard location |
| `--jobs N` | parallel processes (default = CPU count) |
| `--deep` | add slow schemes such as scrypt |
| `--thorough` | try more field-encoding combinations when ambiguous |
| `--probe` | search the scheme space for missed vaults (≤200 passwords) |

## After a successful recovery — act immediately

As soon as the tool recovers your unlock password, seed phrase, or private key:

1. **Log in to the wallet immediately** and confirm the balance.
2. **Move all assets to a secure wallet** — a freshly generated one (ideally hardware-backed) with a seed phrase you keep offline. Treat the recovered credentials as *compromised*: the password has been circulating in plaintext files, and the vault itself may have been exposed.
3. **Delete the working files** when you are done: `recovered_vaults/`, your candidate password list, and the terminal history of this session.

## Security & privacy

- **Source auditable** — the whole tool is a single readable Python file (~4,700 lines, no obfuscation, no build step). It ships with a comprehensive self-test that runs at startup and verifies every primitive against official test vectors (AES, GCM, CBC, Salsa20, Poly1305/SecretBox, base58, BIP39, Keccak-256) plus end-to-end synthetic vault samples.
- **Zero third-party dependencies** — Python 3.8+ standard library only (see *Requirements* for the optional accelerators).
- **100% offline** — there is no network code at all. Verify it yourself: the imports are `argparse, base64, hashlib, json, os, re, struct, sys, time, zlib, concurrent.futures` (+ the two optional packages). The only external processes ever invoked are local CPU-info queries (`sysctl` / `reg query` / `/proc/cpuinfo`) used to rebuild the OKX device fingerprint on the same machine.
- **Read-only on browser data** — nothing in your browser profile is ever modified. Output goes only to `./recovered_vaults/`.
- **No telemetry** — no analytics, no crash reporting, no phone-home. Ever.

## Compatibility & updates

This tool works by parsing the **on-disk storage format of specific wallet-extension versions**. Wallet vendors and browser vendors ship updates frequently, and an update can change storage keys, envelope formats, KDF parameters or the way records are serialized — **after a browser update or a wallet-extension update, this tool may need to be updated too in order to keep working**, and brand-new wallet versions may not be supported yet at all.

If a wallet that used to be detected suddenly is not: run the tool with `--dump`, and open a GitHub issue with the export. Keeping the parsers in sync with the extensions is part of the tool's maintenance — always use the latest release from this repository.

## Honest limitations

- If the correct password is not in your candidate list, recovery is impossible — this tool does not do unlimited brute force.
- Authenticated formats (GCM / SecretBox / keccak-mac) give cryptographic certainty of a hit. Unauthenticated formats (CBC / CTR) rely on structural validation (valid padding + JSON structure + wallet keywords), which is a strong heuristic — the output always tells you which one you got.
- Some formats (Solflare legacy, Argon2id envelopes, CryptoJS-salted records) are handled on a best-effort basis; `--dump` exports the raw records so a custom decryptor can be requested.

## Feature sponsorship

Some recovery cases need support for a wallet, storage layout, or KDF variant that this tool does not cover **yet**. You can sponsor the development of a specific feature:

- **Standard rate: USD 500 per feature, prepaid.**
- Typical scope: support for a new wallet extension, a new vault/KDF format, or a new browser-storage layout.
- Process: contact first — the target format is normally verified from a `--dump` export **before** any payment, so you never pay for something that turns out to be impossible.
- Deliverable: the feature lands in this open-source tool, so the community benefits too.

Contact via [@Kate_lua](https://t.me/Kate_lua) on Telegram to discuss your case.

## Contact

- **Telegram: @Kate_lua**
- **GitHub Issues:** bug reports, format-support requests (attach a `--dump` export), and feature discussions are all welcome here.

## Legal notice

This tool is provided **for recovering wallets that belong to you, on your own computer, only**. Using it against a wallet you do not own — or without the owner's explicit authorization — is illegal in most jurisdictions (unauthorized access to computer systems, theft). By using this software you confirm that you are the rightful owner of the wallets being processed, and you assume full responsibility for complying with the laws that apply to you.

The authors accept no liability for any loss of funds or data. Cryptocurrency recovery is unforgiving: **always** verify what you recover on a small test transaction before moving significant amounts.

## License

[MIT](LICENSE)
