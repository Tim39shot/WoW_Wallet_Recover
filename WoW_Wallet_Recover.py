#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
 WoW_Wallet_Recover - browser wallet vault recovery (single-file edition)
--------------------------------------------------------------------------------
 What it does: reads a list of YOUR candidate passwords, derives the key for
 each encrypted vault found in local browser-extension storage, attempts to
 decrypt, and outputs the plaintext only when authentication succeeds.
 If the correct password is not in your list, the vault cannot be recovered;
 this tool has no unlimited brute-force capability.

 Verified support (public samples / official extension source code):
   MetaMask / Ronin / Binance Chain Wallet (legacy)
                          -- browser-passworder format (AES-256-GCM, KDF from
                             keyMetadata)
   Phantom                 -- two-layer NaCl SecretBox (XSalsa20-Poly1305) +
                              base58
   Trust Wallet (current)  -- V3 keystore: scrypt/PBKDF2 + AES-128-CTR +
                              keccak-mac (unlock-key pre-derivation, 512 bytes)
   OKX / Bitget (BitKeep) / Binance Wallet / Coinbase
                          -- ethers-family V3 keystore (scrypt + AES-128-CTR +
                              keccak-mac), checked line by line against the
                              official CRX source: cipherparams/kdfparams/mac
                              are the same family as Trust; dklen candidates
                              include 64 (OKX/Coinbase call scrypt with 64
                              while the JSON declares 32 -- both are tried,
                              the mac decides)
 Covers Chromium browsers (Chrome/Edge/Brave/Chromium/Vivaldi/Opera):
   Local/Sync Extension Settings (.log/.ldb) and IndexedDB (chrome-extension_*),
   plus Firefox browser-extension-data/storage.js.
 Best effort (no sample-verified guarantee; pair with --dump to export raw
 records and request format support):
   Trust legacy trust:vault / Solflare (legacy Crypto/CTR + current Argon2id
   envelope) / CryptoJS-salted ("U2FsdGVkX1") single-field records / bare
   IndexedDB records (structured clone)

 Safety:
   1) Read-only on browser data; output is written only to ./recovered_vaults/
   2) No network code at all (check the imports below)
   3) Use only to recover wallets that belong to you
================================================================================
"""
import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys
import time
import zlib
from concurrent.futures import ProcessPoolExecutor, as_completed

try:                                   # optional accelerator (not required): AES-GCM
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAVE_CRYPTOGRAPHY = True
except Exception:
    HAVE_CRYPTOGRAPHY = False

try:                                   # optional accelerator (not required): Solflare Argon2id envelope
    from argon2.low_level import hash_secret_raw as _argon2_raw
    from argon2.low_level import Type as _Argon2Type
    HAVE_ARGON2 = True
except Exception:
    HAVE_ARGON2 = False


# ==============================================================================
# [PLACEHOLDER] Paste your candidate passwords here (one per line). You can
# also leave this empty and use a --passwords file or repeated --password args.
# ==============================================================================
PASSWORDS_MANUAL = [
]

# ==============================================================================
# Wallet extension ID -> (display name, handler style). All IDs verified
# against the Chrome Web Store:
#   MetaMask    nkbihfbeogaeaoehlefnkodbefgpgknn
#   Ronin       fnjhmkhhmkbjkkabndcnnogagogbneec
#   Phantom     bfnaelmomeimhlpmgjnjophhpkkoljpa
#   Trust Wallet egjidjbpglichdcondbcbdnbeeppgdph   (official ID)
#   Coinbase    hnfanknocfeofbddgcijnmhnfnkdnaad
#   Solflare    bhhhlbepdkbapadjdnnojkbgioiodbic
#   OKX         mcohilncbfahbmgdjkbpemcciiolgcge
#   Bitget      jiidiaalihmmhddjgbnbgdfflelocpak
#   Binance     cadiboklkpojfamcoggejbbdjcoiljjk (current, MPC/Keyless)
#   Binance legacy fhbohimaelbohpjbbldcngcnapndodjp (delisted from the store)
# ==============================================================================
WALLETS = {
    'nkbihfbeogaeaoehlefnkodbefgpgknn': ('MetaMask',        'metamask'),
    'fnjhmkhhmkbjkkabndcnnogagogbneec': ('Ronin',           'metamask'),
    'bfnaelmomeimhlpmgjnjophhpkkoljpa': ('Phantom',         'phantom'),
    'egjidjbpglichdcondbcbdnbeeppgdph': ('Trust Wallet',    'generic'),
    'hnfanknocfeofbddgcijnmhnfnkdnaad': ('Coinbase Wallet', 'generic'),
    'bhhhlbepdkbapadjdnnojkbgioiodbic': ('Solflare',        'generic'),
    'mcohilncbfahbmgdjkbpemcciiolgcge': ('OKX Wallet',      'generic'),
    'jiidiaalihmmhddjgbnbgdfflelocpak': ('Bitget Wallet',   'generic'),
    'cadiboklkpojfamcoggejbbdjcoiljjk': ('Binance Wallet',  'generic'),
    'fhbohimaelbohpjbbldcngcnapndodjp': ('Binance Chain Wallet (legacy)', 'metamask'),
    'mfgccjchihfkkindfppnaooecgfneiii': ('TokenPocket',       'metamask'),
}

# Handler style -> confidence note (reported honestly, never overstated)
WALLET_CONFIDENCE = {
    'metamask': 'verified (official open-source browser-passworder format)',
    'phantom':  'verified (publicly documented structure: two-layer SecretBox + base58)',
    'generic':  'best effort (no sample verification; common KDF parameters tried)',
}

DATA_KEYS = ('data', 'cipherText', 'ciphertext', 'cipher_text',
             'encryptedData', 'encrypted', 'cipher')

# ==============================================================================
# Part 1: Pure-Python AES (forward) + GCM/CBC - self-test vectors are kept below
# ==============================================================================
def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a

_EXP = [0] * 256
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x ^= _xtime(_x)

def _rotl8(v, n):
    return ((v << n) & 0xFF) | (v >> (8 - n))

SBOX = [0] * 256
for _a in range(1, 256):
    _inv = _EXP[(255 - _LOG[_a]) % 255]
    SBOX[_a] = (_inv ^ _rotl8(_inv, 1) ^ _rotl8(_inv, 2)
                ^ _rotl8(_inv, 3) ^ _rotl8(_inv, 4) ^ 0x63)
SBOX[0] = 0x63
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)

def _expand_key(key):
    nk = len(key) // 4
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    total = 4 * (nk + 7)
    for i in range(nk, total):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    rks = []
    for r in range(total // 4):
        rk = []
        for w in words[4 * r:4 * r + 4]:
            rk.extend(w)
        rks.append(rk)
    return rks

def _add_rk(s, rk):
    for i in range(16):
        s[i] ^= rk[i]

def _sub_shift(s):
    for i in range(16):
        s[i] = SBOX[s[i]]
    t = list(s)
    for c in range(4):
        for r in range(4):
            s[4 * c + r] = t[4 * ((c + r) % 4) + r]

def _mix_cols(s):
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        d2 = _xtime
        s[i]     = d2(a0) ^ (d2(a1) ^ a1) ^ a2 ^ a3
        s[i + 1] = a0 ^ d2(a1) ^ (d2(a2) ^ a2) ^ a3
        s[i + 2] = a0 ^ a1 ^ d2(a2) ^ (d2(a3) ^ a3)
        s[i + 3] = (d2(a0) ^ a0) ^ a1 ^ a2 ^ d2(a3)

def _enc_block(rks, block):
    s = list(block)
    _add_rk(s, rks[0])
    for rnd in range(1, len(rks) - 1):
        _sub_shift(s); _mix_cols(s); _add_rk(s, rks[rnd])
    _sub_shift(s); _add_rk(s, rks[-1])
    return bytes(s)

def _dec_block(rks, block):
    s = list(block)
    _add_rk(s, rks[-1])
    for rnd in range(len(rks) - 2, 0, -1):
        t = list(s)
        for c in range(4):
            for r in range(4):
                s[4 * c + r] = t[4 * ((c - r) % 4) + r]
        for i in range(16):
            s[i] = INV_SBOX[s[i]]
        _add_rk(s, rks[rnd])
        _inv_mix(s)
    t = list(s)
    for c in range(4):
        for r in range(4):
            s[4 * c + r] = t[4 * ((c - r) % 4) + r]
    for i in range(16):
        s[i] = INV_SBOX[s[i]]
    _add_rk(s, rks[0])
    return bytes(s)

def _gmul_n(a, n):
    if a == 0 or n == 0:
        return 0
    return _EXP[(_LOG[a] + _LOG[n]) % 255]

def _inv_mix(s):
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        s[i]     = _gmul_n(a0, 14) ^ _gmul_n(a1, 11) ^ _gmul_n(a2, 13) ^ _gmul_n(a3, 9)
        s[i + 1] = _gmul_n(a0, 9)  ^ _gmul_n(a1, 14) ^ _gmul_n(a2, 11) ^ _gmul_n(a3, 13)
        s[i + 2] = _gmul_n(a0, 13) ^ _gmul_n(a1, 9)  ^ _gmul_n(a2, 14) ^ _gmul_n(a3, 11)
        s[i + 3] = _gmul_n(a0, 11) ^ _gmul_n(a1, 13) ^ _gmul_n(a2, 9)  ^ _gmul_n(a3, 14)

_GCM_R = 0xE1 << 120

def _gf_mult(x, y):
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _GCM_R
        else:
            v >>= 1
    return z

def _ghash_int(h, aad, ct):
    y = 0
    padded = aad + b'\x00' * (-len(aad) % 16) + ct + b'\x00' * (-len(ct) % 16)
    for i in range(0, len(padded), 16):
        y = _gf_mult(y ^ int.from_bytes(padded[i:i + 16], 'big'), h)
    lens = ((len(aad) * 8) << 64) | (len(ct) * 8)
    return _gf_mult(y ^ lens, h)

def _gcm_j0(h, iv):
    if len(iv) == 12:
        return iv + b'\x00\x00\x00\x01'
    padded = iv + b'\x00' * (-len(iv) % 16)
    y = 0
    for i in range(0, len(padded), 16):
        y = _gf_mult(y ^ int.from_bytes(padded[i:i + 16], 'big'), h)
    y = _gf_mult(y ^ (len(iv) * 8), h)
    return y.to_bytes(16, 'big')

def _inc32(b16):
    n = (int.from_bytes(b16[12:], 'big') + 1) & 0xFFFFFFFF
    return b16[:12] + n.to_bytes(4, 'big')

def _gcm_encrypt(key, iv, pt):
    rks = _expand_key(key)
    h = int.from_bytes(_enc_block(rks, b'\x00' * 16), 'big')
    j0 = _gcm_j0(h, iv)
    ct = bytearray()
    cb = _inc32(j0)
    for i in range(0, len(pt), 16):
        ks = _enc_block(rks, cb)
        ct.extend(c ^ k for c, k in zip(pt[i:i + 16], ks))
        cb = _inc32(cb)
    g = _ghash_int(h, b'', bytes(ct))
    tag = bytes(a ^ b for a, b in zip(_enc_block(rks, j0), g.to_bytes(16, 'big')))
    return bytes(ct), tag

def _gcm_decrypt_pure(key, iv, data):
    if len(data) < 16:
        return None
    ct, tag = data[:-16], data[-16:]
    rks = _expand_key(key)
    h = int.from_bytes(_enc_block(rks, b'\x00' * 16), 'big')
    j0 = _gcm_j0(h, iv)
    expect = _enc_block(rks, j0)
    g = _ghash_int(h, b'', ct)
    expect = bytes(a ^ b for a, b in zip(expect, g.to_bytes(16, 'big')))
    if expect != tag:
        return None
    out = bytearray()
    cb = _inc32(j0)
    for i in range(0, len(ct), 16):
        ks = _enc_block(rks, cb)
        out.extend(c ^ k for c, k in zip(ct[i:i + 16], ks))
        cb = _inc32(cb)
    return bytes(out)

def _gcm_decrypt_crypto(key, iv, data):
    try:
        return AESGCM(key).decrypt(iv, data, None)
    except InvalidTag:
        return None

def _gcm_decrypt(key, iv, data):
    if HAVE_CRYPTOGRAPHY:
        return _gcm_decrypt_crypto(key, iv, data)
    return _gcm_decrypt_pure(key, iv, data)

def _cbc_decrypt(key, iv, ct):
    if len(ct) == 0 or len(ct) % 16 or len(iv) != 16:
        return None
    rks = _expand_key(key)
    out = bytearray(); prev = iv
    for i in range(0, len(ct), 16):
        blk = ct[i:i + 16]
        dec = _dec_block(rks, blk)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = blk
    pad = out[-1]
    if not (1 <= pad <= 16) or out[-pad:] != bytes([pad]) * pad:
        return None
    return bytes(out[:-pad])

# ==============================================================================
# Part 2: NaCl SecretBox (XSalsa20-Poly1305), pure Python
#   Phantom encrypts with it; layout = tag (16 bytes) || ciphertext, nonce 24 bytes.
#   Vector sources: deterministic samples generated with libsodium (PyNaCl)
#   + RFC 8439 Poly1305 2.5.2.
# ==============================================================================
def _rotl32(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))

def _salsa_qr(x, a, b, c, d):           # Salsa20 quarter-round (spec definition)
    x[b] ^= _rotl32((x[a] + x[d]) & 0xFFFFFFFF, 7)
    x[c] ^= _rotl32((x[b] + x[a]) & 0xFFFFFFFF, 9)
    x[d] ^= _rotl32((x[c] + x[b]) & 0xFFFFFFFF, 13)
    x[a] ^= _rotl32((x[d] + x[c]) & 0xFFFFFFFF, 18)

def _salsa20_core(state):               # 20 rounds = 10 double-rounds; returns a 64-byte block
    x = list(state)
    for _ in range(10):
        _salsa_qr(x, 0, 4, 8, 12)     # column 1
        _salsa_qr(x, 5, 9, 13, 1)    # column 2
        _salsa_qr(x, 10, 14, 2, 6)   # column 3
        _salsa_qr(x, 15, 3, 7, 11)   # column 4
        _salsa_qr(x, 0, 1, 2, 3)     # row 1
        _salsa_qr(x, 5, 6, 7, 4)     # row 2
        _salsa_qr(x, 10, 11, 8, 9)   # row 3
        _salsa_qr(x, 15, 12, 13, 14) # row 4
    return b''.join(((x[i] + state[i]) & 0xFFFFFFFF).to_bytes(4, 'little')
                    for i in range(16))

def _salsa20_words(key8, n16):          # assemble the 16-word state: sigma + key + nonce + counter
    SIGMA = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)
    k = [int.from_bytes(key8[4 * i:4 * i + 4], 'little') for i in range(8)]
    n = [int.from_bytes(n16[4 * i:4 * i + 4], 'little') for i in range(4)]
    return [SIGMA[0], k[0], k[1], k[2], k[3], SIGMA[1],
            n[0], n[1], n[2], n[3],
            SIGMA[2], k[4], k[5], k[6], k[7], SIGMA[3]]

def _salsa20_xor(key, nonce8, data, ctr0=0):
    out = bytearray()
    ctr = ctr0
    for i in range(0, len(data), 64):
        n16 = nonce8 + ctr.to_bytes(8, 'little')
        st = _salsa20_words(key, n16)
        ks = _salsa20_core(st)
        out.extend(b ^ k for b, k in zip(data[i:i + 64], ks))
        ctr += 1
    return bytes(out)

def _hsalsa20(key, nonce16):            # XSalsa20 first half: 16-byte nonce -> 32-byte subkey
    SIGMA = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)
    k = [int.from_bytes(key[4 * i:4 * i + 4], 'little') for i in range(8)]
    n = [int.from_bytes(nonce16[4 * i:4 * i + 4], 'little') for i in range(4)]
    st = [SIGMA[0], k[0], k[1], k[2], k[3], SIGMA[1],
          n[0], n[1], n[2], n[3],
          SIGMA[2], k[4], k[5], k[6], k[7], SIGMA[3]]
    x = list(st)
    for _ in range(10):
        _salsa_qr(x, 0, 4, 8, 12)     # column 1
        _salsa_qr(x, 5, 9, 13, 1)    # column 2
        _salsa_qr(x, 10, 14, 2, 6)   # column 3
        _salsa_qr(x, 15, 3, 7, 11)   # column 4
        _salsa_qr(x, 0, 1, 2, 3)     # row 1
        _salsa_qr(x, 5, 6, 7, 4)     # row 2
        _salsa_qr(x, 10, 11, 8, 9)   # row 3
        _salsa_qr(x, 15, 12, 13, 14) # row 4
    return b''.join(x[i].to_bytes(4, 'little') for i in (0, 5, 10, 15, 6, 7, 8, 9))

def _poly1305(msg, key32):              # RFC 8439; key32 = r(16)||s(16)
    P = (1 << 130) - 5
    r = int.from_bytes(key32[:16], 'little')
    s = int.from_bytes(key32[16:], 'little')
    r &= 0x0ffffffc0ffffffc0ffffffc0fffffff      # clamp
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16]
        n = int.from_bytes(blk + b'\x01', 'little')
        acc = (acc + n) * r % P
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, 'little')

def _secretbox_decrypt(key, nonce24, boxed):     # returns None on failure (tag authentication)
    if len(boxed) < 16 or len(nonce24) != 24:
        return None
    subkey = _hsalsa20(key, nonce24[:16])
    tag, ct = boxed[:16], boxed[16:]
    ks = _salsa20_xor(subkey, nonce24[16:], bytes(32 + len(ct)), ctr0=0)
    expect = _poly1305(ct, ks[:32])              # Poly1305 key = first 32 bytes of the keystream block
    if expect != tag:
        return None
    return bytes(c ^ k for c, k in zip(ct, ks[32:]))   # plaintext is aligned from offset 32

# ==============================================================================
# Part 3: base58 codec (Phantom/Solana ecosystems encode ciphertext and salt
# with it) + BIP39 wordlist
# ==============================================================================
_B58_AL = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_IDX = {c: i for i, c in enumerate(_B58_AL)}

def b58decode(s):
    if not isinstance(s, str):
        try:
            s = s.decode('ascii')
        except Exception:
            return None
    s = s.strip()
    if not s:
        return b''
    pad = 0
    for ch in s:
        if ch == '1':
            pad += 1
        else:
            break
    try:
        n = 0
        for ch in s:
            n = n * 58 + _B58_IDX[ch]
    except KeyError:                     # contains illegal characters
        return None
    body = n.to_bytes(max(1, (n.bit_length() + 7) // 8), 'big') if n else b''
    return b'\x00' * pad + body

def b58encode(b):
    n = int.from_bytes(b, 'big') if b else 0
    out = ''
    while n:
        n, r = divmod(n, 58)
        out = _B58_AL[r] + out
    pad = 0
    for byte in b:
        if byte == 0:
            pad += 1
        else:
            break
    return '1' * pad + out

# BIP39 English wordlist (zlib-compressed, embedded; decompressed SHA-256 == 187db04a869dd9bc7be80d21a86497d692c0db6abd3aa8cb6be5d618ff757fae)
_B39_BLOB = (
    "eNotm9mWrCoQRN/rLx1Q6VLwMpRd/fU3dnBWr4pERYQkyQl6mqe05vSa5njG9hU9gyD3Bn4o15C4qLnMkFamxde9rCK9qs6y"
    "hFohcXXlZcl90PH4iIGm9FiQe21xUeG/Hgt3S/bL1G+RviwtF7CMVlufzte0TrdqrCu/uLg4nq8/alDkimA/wc+UlgCNkFDy"
    "zBe3bYoFkun6Vib6s09Rn9wDP/q8l6DyESY9i9fLb8Ry56JnscKdcyq6f84dXPKR1bsz8PyMQW2dXJ/hC+ZHeGU6eObEy/cx"
    "CYvap0LNghb0jfOZvhrNNbXQC/Qvpl00DzQ/L7FT3UrT+aXFtBwwKi3RPU877aSdPqa9qPkUL1iX3r6V1Mjighmacjv8Qn1M"
    "Wkhpgsb/OrV+Y0Agkn73xOjufOadqztMBUKr910sJneJarMsB+D51RAB2iw7LcK1cjGActHvcqmxok5xp9B9aGBkpcSPr+Af"
    "3y4tbBaR0qIrtCeX92uq/O7Ak1onT36tweh6tfZLDdV2XOpHO87QdNmyutLatLwhgQ60FltfefZPwPs/YewrctV3C5lnoTez"
    "vbcM9EuVPqFYhD55mdYMRbSe6R3AYtRgn1Az3Xm2LmY9bz1Std9YX/M0fwXLEU61rYI+PU+r2pynXb/TAj0jb4mKkrF5uuac"
    "RZL+ICnwpn/hpFKxbM8wleqVBqqmRvgWj2aNVVM4B30WTEDXnM9hmVi4onR3DmETaNVQ3mkyHBoyJIp3czi9vkU1XUI1HZLb"
    "TGGLXFVAjKXthriLPCHQ0jfTRFy+C32JlN8UfHdI3BwLF6WpyTheP5k7oWZMeBmTB3VOfOwME89REPPpts6cjVVTAPUAz26g"
    "wV7VemZChGoha33OWUI952sWaPEKutrL+Q3wGSkSepMLa1UEeZ1RZ3NuCNk8ltycf/VTexItd7J4YiTzK0j9YoaiFsDwx0Vk"
    "jCVaCkpkEkrcD17350qsPM/Stmek8IahJSe/nPl8GWtc9OGRx9hndPzcVwbY1bga7FKNp2Spx1Pf7+cMvIHTj9PqV8RhNSbF"
    "z4d62ccVjIAvvcZkhvdKy2Oi+tf49/dapnlmkYhq8IstzYJ2ryK+/wYk2YJLcGlRQW4BL0jtgUswUe8XdJqfZN5Mn4mm0tf3"
    "7n8fuGPze3eb/NnCb3YVzbVgz+CtcYoUWi0UKy+LX4KYqFKb26vdzVFFDecdulCthT379TYqdqZqLCShlcnCJC9Bplbzp3EE"
    "6ocL7b2EVOGEyt13JQonZHT7wA4JNSnC63Zrh3WmSK7gDcNFy7hZjWpZtuwGF94NwfclTAIP92B1ykQviA+mmkfIgfBKgRoZ"
    "MyqS/a4kTEpkOfqCXRFNNNyL3o47/I0yJBcdjIVFvcQW/2gbB2OJH62p5cS2Cm+gxO0LfQBK6CKhFLzww6hO1sJy2tCJbBuo"
    "dSl0Z85IS9mVmJPTXT0l/mBfwYdGO+90ZEor3gw7u+cvTwNhRpaW7VCplyVvW4DQ7cxcZC2KhaeoaiEWQIpSUk21y7DhL4jS"
    "t3yZGfm6MaZqmlmFrt3NpC3KNIrudmhUSKP9VCPqRYVWMl9Pn4g6WdBAAm7JGFPjpuGCxKClBXxQet/teEjSR9zrHqXsGFOf"
    "OzZcpFST6uGZ4fmbZSkXFBbI+hfZGngByTdYIGUyH8v0nOCfGpbwUilgO0UCbQRNLyqNhVYibJICu0HcBXmBlNGdQvdSSkvz"
    "VvoSGVfpwRjpaumXV3fpyTW7+8GH5RhRu896Knegw41+8xvKfeklZhZaF3cQpv5vhfXC2lRDXlqSDenPpcMDW6ZVinmVV7ZT"
    "lPisNsjrcLrWyRp5hR2rF75vSuBWyfPKSl6DzG2AaNQiC6ZLJFwzdQOuM+REikRzGdVhZaXgWpu0BBfbqLXRuB3WNZz+0hk/"
    "rnhhWkSiq6foHiT7TqLUtE8nElzxzjX6UgtGiBcg0cMJW0PVFM0uBL9S454gb+BGMYlKQnlFvORLDcFbtXRPzaoo+kMEkVqj"
    "XGxJx+o+RRTFCtXsra4W9R2eSE5WLXSGE3crcdGEDlnjGS75c2u0zyOS5ftRsMCLAHW48ioMkVZhsDIyS7GKNxU6bLgKt1ko"
    "Fo2phZO08/HMxE8uvvsn+V6zQxSRbuW9SuWsUgvALZ9I9JpMkmcxy3DyVvJLBjqSO0K84j+vXlvCXdInwui0ulgZoo+AFTUi"
    "nlX6krqRD0rw3uANuCE4rvUh0CelowVSlGtHYvqQU3zZ1Wpv9UzLD91e61daW98LEyItVN/k6MuTFCZAsiEORt9RCwKVZBYE"
    "w1ETTVlefcBl8eIP6gEsCJs1Ytj3V7APE6I9k3DOcpnCubqs2Sv04Ay74hCo2SuqqGkUPhOcl5zT6CkuagFNMhQieGwiUlnc"
    "DZjBcGUb3nDdZ+bpnQl2RDVshSbwX0RCwzIIuDlisGhGI8p9ZTCSMcaWNktASDtKQIQ1GNJhaQnph/bTyQoLirR28SppMCaI"
    "Bva9UBHdwFIcF4W3vE50eUsaJWzhP3wMoWYVH0g/elP8TCrSI5KvqXZKV1SsFTrxuiKgLxjcI8kxPNLncJxCk4XX0JBmP8YM"
    "a0W+KeZTkhN+zYdfaTe48uuYXmR4GSqY5b+yl6spjk34DdaRomWJvnFMSJdonJn/3+jGzJZf38gIdfi90VAiwR+9zY5fLUEt"
    "G9Hstu4y+uAQTQRefAM/PNrXNuEji2g8Aqn7r+jKRZS0CCWxGx6loHL7MiDBGzF1FUn8Fm6khkBvxKnbNOzANtEMukeIvIpE"
    "gtnNseamQK/Ali1MNjWbOtZRZVuQRPNa4KZiXgFXise5wQxsmqH4cR1W4mZHZ5OV3CImYYsjAN2iVodwd/twU3ABzbWY3I0I"
    "xzZBsI/baLkt+h0GFHHTN+lCV/czrps99i3+vrZTgebmWEpIhZPBnwxRhHGcXrkbvtZ2Zj/F4xK6ipfWdnbFcJvDqQ0+Z+mt"
    "TYpSX5GW3HCjtsyIsrMjG2GZQI15eRFlVl8QmGwE+WgOtJdop63isHmTq+C27MVtTiNsirM26VBzqXgoRcsIHaICPVIYRT3U"
    "IA/pkdxZHuMlbY6ThLirm3wN3cLt2HriJ7u5yc21uOGkb92Tvk8Oohxs74rUf78QO/c7fdjl5covRmuIzP8oMZSIHFuI9dyu"
    "+EU/ajfqWOJ2+RNcKKjbUUWaP9EofooU3yTeEOkIwC7uuVMHA9ojanPHXuxxR6PvQ0D2KIOzcVnUHoZjVzANIJoixSjZ2E/s"
    "n/C6KzTPRnlHQoZ4Zr+tudwJp3cEY8/rimDtzPTOFO8OHhQhyWpNovUWX3fmUMPFPosbMF++wQzQC0fJQoZQ0HC7Y2XhBzdA"
    "5p1PFfIIu8JkQMGLkLt58QTIl7xB9a6Qvdk7wqMlTEPdQ1PQy325GOKLZnr/Xq9jQns56lLQtQkuWRSIxe1AeSniktt9EE1y"
    "p3CnSMiEH2SY4Mt5kmN63oI/VyHCF5xSTQc2FfyoGWzmIXk8hn08gpYHeAVf3IKkX9HNuCI8h+oJpN0OtN0hRh6s90O6lok5"
    "8jyDC77HwUQIAhDxSo+x/g4CliMn18nUubnWdBzZJuawKZQ0jUDaYnXIkaPYeYzaOhRWHcjp0eV5glhWERrQylQkACUpeTAL"
    "ihZXVyi+Axd6nc3ULxmPF55gJAmmGZpeTisTJEbekhdIkMPI9ZOrYGpFFu2gxyva9kXNGf6yKPpDEoyFE8m+OTKXoh3jEIkk"
    "BDZvovBFZLjf0q/hF4z2ZlRA5YnI1mkEMWE9ICep6YircIkcaHuRgEhKJTd83ph+giv9dL96jRbxZIWZDIAKcsGFpMipUwm3"
    "RMaLhIUQG03RhomTDHh0+BdInwpZ8BnlT/RHhqWPBcbWE37L4zjdgVq1eFVL/f4gPj8jVfUzsWJE+P39vX4kuhhO0QSe0vE/"
    "4ZE4/ORZP63YH5yKHwkHQoVb9EOWScik/hB7/3RnqUWi2PhDAsFJ/Ldcjank/HqzpgW3QMaxQ7+vN0mAt6RDv+TrRDntcrdF"
    "Nf9v8Vm/hbXyZshv8oWUn/h6Jxmxd4obiOESPq9T+kY/DUCo3kgN4oye5OdPUlIn4Z54JT7sXN0tc1180Vy1adQncR+YcLxl"
    "NqcXGY2TKFBQMSYKMFxfIcQpPUA5TBug9SbU3OADo7/PIJ0t4X4NARdiuM4Q63hKSuEct9IuXSJSBflGyeDF+rlzcKRQ1IJC"
    "LIFcC6lO0YKbInH1CjlhyomZGDb+JAfrBMvJYhJqik7ckTP+h4G3nysnHNNDzCmwepNbYFDFPFtVykWg//BbMYKsHfsgEpqT"
    "jQ3ZEfEy003udN7tmGYbFbnsvKoYRg/7br/77A6Yz54moxbt2X9ZSee34OFebDdptVzqiLSBPihMkuSL7Z6L+NSx2TX9aLYv"
    "ZviScp+4zd3EVwifWRWiewbtc4t218NBvqT3B1EXhLvbLOPT5e0PlhJHa4qVL0yXAJ5cThmy8Et0g81XRW7YNbVR4zde8nYu"
    "7P4lWZGkXqTFBJaAC9t3BbxzhhhW2lHINQlPIqGLPPw10gsiLGmcDI9DvoKgLNxCji8rqMv5wAs/6SKW8IPmdtsh03DJ7jBi"
    "LT4LifzoN2C5uCKx48WKFIy+R+JdIRHCJYdj8du2KiQm+BiL9iLkZhoYfvwNtPDrRXDlGVfuUuBzgpiAS2tdP7Sk1kAkGrxG"
    "fC0yuCuHTkPI9Mo5sSu7rZIIfq9cJcHSjdfIjf+LEEXckqyTpcP7AxdSKIhCUlJX3zYedjqlACDeEuSrVw9MLzBoOb7OvasA"
    "Q1BrV/cW5vWtQa6EiMX9+qqXaWLxJNzENN3SZSLeRUiSlK/QnUsjukjsuyXyuImQIkkzNL8edmck07+gOilcVhwhi+KHlSf+"
    "ec8shd7gSnLAkcJTBb96jnoeM5syop0yEZ0C+ojiTPIOfLOwVkTofXaFNo3qzXDA5USUxyWqBzWbOmldfW+s3+SUI0nWPL1f"
    "8im/AttFfTpK8qQ9FsYs6mHk2fOS54/Td3nRUyFLgmQMbWZF7a+8bfyCS3QhbxgAwo78ltuDH5StsfL5vW5NUUbBkZR9sccj"
    "kRLDc3IeTkRv3Lx/E4jnO47Ht12IfHt28ti7zAWXUUGMXcGRVRIqQNNkK5yhp8UJbJHdcVsu5DVecqmcKRgCmXuzdyE6rnAF"
    "RGz1MwGjmJpe9rvwmPWj9PvduWvheuU/xmJ35568am+Ws5N1t0KUhbKiSILwCdQs3dYkQvfinm5jIZ6+J+dKbxItN/LpsuTz"
    "Rqnd1mY3SkwQR01nrG8rsyTKarqxb/f09dq9gzuh+eu+KECd/ERWSVyB7fpNRPWii2bwln1jLMFZb/02JEaUKRTB6LGRcx8e"
    "vtzULHT25D6+Wo9i3q2QSHfj4tHGYW3vGOhN3PkFWsG7FDBSbB8bLqRg73hTTx42jz3u+PcnFg6eyk3g8+fI3N32rJxWVLfd"
    "i9OpsRubBu4AwnNnOV4CvZzx5m95ZQXkEVZaRKr1Zvf3JvN/Z7mtrlIshE7g/ivUOPu9SjvyhDPEOudGauBnfhDPkQ272fD2"
    "JxRw0Uny9vC1hM2PyRX7to+CiDaaKNIfvhyvIp3CC2kXHU/IjvjSM1Pixwwp8Q9EyVxQZ5pE1+6WMqkJEaeJRa0WRK/sl3Pe"
    "wHsMpBBJ0snc/lWTE4Fn7/70mfj67uuKUhLHTuB+DZf/li+Kyr3tRtz9RsQ6Qd3dy9hBU8Ej6MUr/rbauklusCrv/vcHp7/q"
    "qZwL0nbUFk1NtkC0sBr/66R6xAEZHs075gf4EzAkRbxojsKxGVVy7Ot9F609zbAwZqE654B4TJI0uHRTwTctHAQBcYOHLlK0"
    "rP4Ups37CGXkEthkpoFHvz+pmHEKxTuNxDl8POAJC70TXIL3Y0UCGlMU8S/sTvihd0ZK8LxJWGyESnDwI8KaL2GPblZhOs92"
    "C20JP6PqOf2CXhuFYwTby2cXSrCPJjIcGBXwLESy+5FW35TxelkzlWAtjaRGHtx4RyJelaLknskEETBJjJduEhylqoAzK6KQ"
    "xdWrlpk7VEnyqePjtVZGq42tzhJ6GiP7DPbJSaAzzk2VQ7ZdPIgzPzabvUis5L1QxqZ+iRvft8nFJOhFxFTLhmufr/Eev0QQ"
    "/6E4W1i8w1Pws4t3K7WOsrH7wlGbFosTOV4sgnd0WV1Cikt2eFycpR4HcArWRojDXfpsnhMIF6mogrtTeuLHMZbScR+qOlCH"
    "bRFx9F2njYvIw9OPT8KUytEnsAF8p+Lv1JForkShVXajyrkTzfWIooiU0F5oxXCQ2yZ7GcAEFBftLleFMVwd4TJBQ1aORdHK"
    "IiczF3VPYuuNcxW0eOuiVQISa7LHdften181TPxw7OtYFpWZr2xvrBBkmVjcjYVl6IiKT1bZ66xht42r3tGAqDdIsERfKpSY"
    "tzrsQp+OPsoBDxXirbIqbo62HWCJKAKu6NtXPRwLiChYEzqJIwozDjpw+GukHOQJiZdkj0VcG5+mkigSIEWV7BDIbXKwQh6y"
    "XITd2zKVFI9Qup1nSEQ95AjTsUPDjrOPM1RUm32UGgOTZrH2XmGVEw87iBcEJy+d/r6CBvSBqEXBu9t1tFYYbLQ3U5F/xEYB"
    "QsV21LcvnRsQifwYNcpcQO/f6PpKcC+4BCQT6jk0R7VFrc5s1hHxilAr46ZVzH41Y53HrhdaUEjDFxFJvchxCDlgUBPKWsit"
    "hEwl8x63t2au5a3y1eyd7GqeZ/ldNTMrtvTCNbqOOgWOAyPV+RoOjeHQVELmmn2fUK16njRNAJJJrvOfFhOhazcKsNp+V5wz"
    "vn+TkpDVlOPN0blxz8J7W3a8JVwVQvglc+r2QQSRty94PRIy1vs04l5bayLat3tonSsEOPglJPVZb+u4KiNbsY8B4vNOhGU+"
    "qVZHPCGyRllRUbjZrAkUBLCSG3aPjdoV5EPWaEI12zyyFtxUoAGmnrRYfuGX8dDi0tyT5vlomcQBFEY3KxCnUYVMQcOO7lxK"
    "X/C9Yl7IzXUbWhW7+9x9AlbUfR55UEVyYB8BjijuqgjKtPZxeLYSX9buzG7tDmBq5zSNkJz+ywmk2p2Grp1K7EcIOe5Y++3b"
    "NwGpSLEexLMVeH+sclwLxBlzYSj+yrkH3hmnKEUdZ9Xnn2Z5zOlnMsiu1wdfXchXH6uVh5XzmJePXeL64B/U7zXDRUVZnKWo"
    "34J0fj0lY4Y5gGmyv3xuoE3WE41TTppb4Oaxt4IaSZRG/kTYNEEiv/HVfHqxsTvekF6CPf0IJDjQGiuEcqFCpaRYtx1ungx9"
    "s81oZAwFzHiz5AspMiyhmjmyT3S1g1MFQjwiETGpke8GrVzaOOPSUC4t7r5zcm1PpnHyRYKntqWH8SxWoZOvLaLsm426Ilrc"
    "QVFy9ULZWb2ceS5uHL6IHM5rPvaH+DaqX+MQosVYwF6liFWchbpZZZHC1E++sfD2V7F2wsT5VdHm4L9xHqdlkkBNeiW6Z3Zx"
    "mkOHRgDasnpoh7U5WmxsLdF0cfqt2WsVpopUN6xu88mhhj96vnwudDhXzbzFvxOimJqPnjQfhRTuZqcsEUAzWXEdxCcptApd"
    "rbt48kAePjwq+EZChs4Mczyo9REw/VukracJIBSWh0dCyY6ewNPyBFSxSJKtbw9qUZgA2n7EtS/S+r0dZvZd31fLUmjn9Orj"
    "qIGITwMr3vDVOJgyxEaYBT6iLkKeoqexxSRP0z61KEezRRqgdytXpLGTqHOsPUnahN3nFHv6BC5vZzP7vXuC+u3toC6FLUBz"
    "9Bst0sss62dFMRwvPHgfORdwZLnj0Ugi/jXexv8MfKaF5SbSpa4/EzInT1V27DPOwYt8uJX4sff8mWQdhOMo1geB/3hD/ROO"
    "CGs+MJtLTmJAHKWL0nQoM0AyEBYwhx+C2w9HH04RLXa+Fc3zD6luuheX8bW4WK8TIOaXvfYPe5I7VVMbVFaYBor9blG/Vycg"
    "0lQd95vxw0id5f74oKQPf3/yyblUKCfQffTpI/dazT//QP1+JjX3oO/QtwDpkIf+ciYHWbHWfUglixMPy+Zhi/ixJny8AfHg"
    "H2NMnrGvKMLUWlM/xFYnxErjCbN+IxyWDn+z0p7A+WrJt/e8HpTkI+Y/3r160JHPEQbSEprysYp8cCUFjsAf9J2A77Ob8BBA"
    "PthZVsnDltkD4QkfJ6vyjG2vx5tWIrQZK2Hsg/Z5kJXn3xmFJ5+bgCT9k71iHvYrH5Sa7Y2Tm4LTRc3w4xzlg755ClnTh40x"
    "xmRF9vjkxmMD/kWlfeHXN9jufXPnxyM7Un9BUiQs+eXU2l/O/wP0dH8+"
)
BIP39_WORDS = zlib.decompress(base64.b64decode(_B39_BLOB)).decode().split()
_B39_SET = frozenset(BIP39_WORDS)
assert len(BIP39_WORDS) == 2048 and BIP39_WORDS[0] == 'abandon' and BIP39_WORDS[-1] == 'zoo'

def mnemonic_from_entropy(entropy_bytes):
    """BIP39: entropy -> 12/24-word mnemonic (same algorithm as the mnemonic
    library; used for the Phantom entropy structure)"""
    import hashlib as _h
    ent = bytes(entropy_bytes)
    if len(ent) not in (16, 20, 24, 28, 32):
        return None
    chk_len = len(ent) * 8 // 32
    bits = int.from_bytes(ent, 'big')
    nbits = len(ent) * 8
    chk = int.from_bytes(_h.sha256(ent).digest(), 'big') >> (256 - chk_len)
    idx_bits = (bits << chk_len) | chk
    total = nbits + chk_len
    words = []
    for i in range(total // 11 - 1, -1, -1):
        words.append(BIP39_WORDS[(idx_bits >> (11 * i)) & 0x7FF])
    return ' '.join(words)

def looks_like_mnemonic(text):
    ws = text.strip().lower().split()
    return (12 <= len(ws) <= 24 and len(ws) in (12, 15, 18, 21, 24)
            and all(w in _B39_SET for w in ws))

# ==============================================================================
# Part 4: Key derivation
# ==============================================================================
def _evp_bytestokey(pw, salt, dlen, md5=True):
    """Classic OpenSSL EVP_BytesToKey (MD5, 1 iteration): the default derivation
    of old wallets / 'openssl enc'"""
    h = hashlib.md5 if md5 else hashlib.sha256
    d = b''; prev = b''
    while len(d) < dlen:
        prev = h(prev + pw + salt).digest()
        d += prev
    return d[:dlen]

def derive_key(scheme, password):
    pw = password if isinstance(password, bytes) else password.encode('utf-8')
    dklen = scheme.get('keylen', 32)
    kdf = scheme['kdf']
    if kdf == 'scrypt':
        N, r, p = scheme['scrypt']
        return hashlib.scrypt(pw, salt=scheme['salt'], n=N, r=r, p=p,
                              dklen=dklen, maxmem=128 * r * N + (16 << 20))
    if kdf == 'evp':
        return _evp_bytestokey(pw, scheme['salt'], dklen)
    if kdf == 'direct':
        h = hashlib.new(scheme.get('hash', 'sha256'))
        if scheme.get('direct_rev'):
            h.update(scheme['salt'] + pw)
        else:
            h.update(pw + scheme['salt'])
        return h.digest()[:dklen]
    return hashlib.pbkdf2_hmac(scheme['hash'], pw, scheme['salt'],
                               scheme['iters'], dklen=dklen)

# ==============================================================================
# Part 5: LevelDB reading (log + SSTable + Snappy), pure standard library
# ==============================================================================
def _varint(buf, pos):
    result = 0; shift = 0
    while True:
        b = buf[pos]; pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError('varint too long')

def iter_log_records(data):
    n = len(data); pos = 0; frag = b''
    while pos + 7 <= n:
        left = 32768 - (pos & 32767)
        if left < 7:
            pos += left; continue
        crc, length, rtype = struct.unpack_from('<IHB', data, pos)
        if rtype == 0:
            pos += 7 + (length if length <= n - pos - 7 else 0); continue
        start = pos + 7
        payload = data[start:start + length]
        pos = start + length
        if rtype == 1:
            yield payload; frag = b''
        elif rtype == 2:
            frag = payload
        elif rtype == 3:
            frag += payload
        elif rtype == 4:
            frag += payload; yield frag; frag = b''
        else:
            frag = b''

def parse_writebatch(rec):
    if len(rec) < 12:
        return []
    out = []; pos = 12; n = len(rec)
    while pos < n:
        try:
            tag = rec[pos]; pos += 1
            klen, pos = _varint(rec, pos)
            if pos + klen > n: break
            key = rec[pos:pos + klen]; pos += klen
            if tag == 1:
                vlen, pos = _varint(rec, pos)
                if pos + vlen > n: break
                out.append((key, rec[pos:pos + vlen])); pos += vlen
            elif tag == 0:
                out.append((key, None))
            else:
                break
        except Exception:
            break
    return out

def _snappy_decompress(src):
    ulen, pos = _varint(src, 0)
    out = bytearray(); n = len(src)
    while pos < n and len(out) < ulen:
        tag = src[pos]; pos += 1
        t = tag & 3
        if t == 0:
            ln = (tag >> 2) + 1
            if ln > 60:
                extra = ln - 60
                ln = int.from_bytes(src[pos:pos + extra], 'little') + 1
                pos += extra
            out += src[pos:pos + ln]; pos += ln
        else:
            if t == 1:
                ln = ((tag >> 2) & 7) + 4
                off = ((tag >> 5) << 8) | src[pos]; pos += 1
            elif t == 2:
                ln = (tag >> 2) + 1
                off = int.from_bytes(src[pos:pos + 2], 'little'); pos += 2
            else:
                ln = (tag >> 2) + 1
                off = int.from_bytes(src[pos:pos + 4], 'little'); pos += 4
            start = len(out) - off
            if off >= ln and start >= 0:
                out += out[start:start + ln]
            else:
                for i in range(ln):
                    out.append(out[start + i])
    return bytes(out)

LDB_MAGIC = b'\x57\xfb\x80\x8b\x24\x75\x47\xdb'

def _read_handle(buf, pos):
    off, pos = _varint(buf, pos)
    size, pos = _varint(buf, pos)
    return off, size, pos

def _iter_block_entries(block):
    if len(block) < 4:
        return
    num_restarts = int.from_bytes(block[-4:], 'little')
    end = len(block) - 4 * (num_restarts + 1)
    if end <= 0:
        end = len(block)
    pos = 0; last_key = b''
    while pos < end:
        try:
            shared, pos = _varint(block, pos)
            nonshared, pos = _varint(block, pos)
            vlen, pos = _varint(block, pos)
        except Exception:
            break
        if shared > len(last_key) or pos + nonshared + vlen > end:
            break
        key = last_key[:shared] + block[pos:pos + nonshared]; pos += nonshared
        val = block[pos:pos + vlen]; pos += vlen
        last_key = key
        yield key, val

def iter_ldb_blocks(data):
    if len(data) < 48 or data[-8:] != LDB_MAGIC:
        return
    footer = data[-48:]
    _, _, p1 = _read_handle(footer, 0)
    idx_off, idx_size, _ = _read_handle(footer, p1)
    if idx_off + idx_size + 5 > len(data):
        return
    ib = data[idx_off:idx_off + idx_size + 5]
    ctype = ib[idx_size]; payload = ib[:idx_size]
    if ctype == 1:
        try:
            payload = _snappy_decompress(payload)
        except Exception:
            return
    elif ctype != 0:
        return
    for _, handle in _iter_block_entries(payload):
        try:
            off, size, _ = _read_handle(handle, 0)
        except Exception:
            continue
        if off + size + 5 > len(data):
            continue
        raw = data[off:off + size + 5]
        blk = raw[:size]
        if raw[size] == 1:
            try:
                blk = _snappy_decompress(blk)
            except Exception:
                continue
        elif raw[size] != 0:
            continue
        yield blk

def _snappy_compress_is_needed(raw):
    return len(raw) > 64

# Helpers to build synthetic .ldb files (self-test only): single uncompressed
# block each, readable by iter_ldb_blocks
def _ldb_build_block(entries):
    """entries: [(key, value)] -> (block_bytes, restarts_offsets)"""
    out = bytearray(); restarts = []; last_key = b''; pos = 0
    for k, v in entries:
        restarts.append(pos)
        shared = 0
        while shared < min(len(last_key), len(k)) and shared < 32 and last_key[:shared + 1] == k[:shared + 1]:
            shared += 1
        nonshared = len(k) - shared
        out += _varint_enc(shared) + _varint_enc(nonshared) + _varint_enc(len(v))
        out += k[shared:] + v
        pos = len(out)
        last_key = k
    for off in restarts:
        out += off.to_bytes(4, 'little')
    out += len(restarts).to_bytes(4, 'little')
    return bytes(out)

def _varint_enc(n):
    out = b''
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            out += bytes([b])
            return out

def _ldb_build_sstable(blocks):
    """blocks: [block_bytes] -> full .ldb file content (uncompressed)"""
    data = bytearray()
    index_entries = []
    for blk in blocks:
        off = len(data)
        data += blk
        data += b'\x00'                      # compression type 0 = none
        data += b'\x00\x00\x00\x01'          # CRC (placeholder; the parser does not verify)
        index_entries.append((b'idx' + off.to_bytes(4, 'little'), _varint_enc(off) + _varint_enc(len(blk))))
    idx_off = len(data)
    idx_block = _ldb_build_block(index_entries)
    data += idx_block + b'\x00' + b'\x00\x00\x00\x01'
    metaindex_off = len(data)
    meta = _ldb_build_block([(b'meta', b'x')])
    data += meta + b'\x00' + b'\x00\x00\x00\x01'
    footer = _varint_enc(metaindex_off) + _varint_enc(len(meta)) \
           + _varint_enc(idx_off) + _varint_enc(len(idx_block))
    footer += b'\x00' * (40 - len(footer))
    footer += LDB_MAGIC
    data += footer
    return bytes(data)

# ==============================================================================
# CryptoJS-salted records / bare token records / Solflare legacy + current
# scanning and decryption
# ==============================================================================
_SALTED_RE = re.compile(r'U2FsdGVkX1[A-Za-z0-9+/=]{16,}')


def scan_salted_records(text, found):
    """CryptoJS.AES.encrypt(plaintext, 'password') default form: base64
    'U2FsdGVkX1...' = OpenSSL 'Salted__' header + EVP_BytesToKey(MD5) +
    AES-256-CBC. Older OKX/BitKeep builds used it to encrypt mnemonics.
    True/false is decided by JSON structural validation."""
    for m in list(_SALTED_RE.finditer(text))[:40]:
        s = m.group(0)
        found.setdefault(('salted', s), {'salted': s})


_BARE_HEX = re.compile(r'[0-9a-fA-F]{64,4096}')


def _bare_value_after(text, pos, maxlen=4400):
    """In bare records, the first long hex/base64 run after the token."""
    m = _BARE_HEX.search(text, pos)
    if m and m.start() - pos <= 48:
        return m.group(0)
    mb = re.match(r'[A-Za-z0-9+/=]{64,}', text[pos:pos + maxlen])
    if mb:
        return mb.group(0)
    return None


def scan_bare_keystore(text, found):
    """IndexedDB structured-clone values are not JSON - field names and values
    appear as adjacent bare tokens (Chrome stores IDB strings as UTF-16; the
    ingest layer already decoded utf-16-le, so what we get here is bare text).
    Extract keystore-family records leniently by token + adjacent hex; the
    keccak-mac decides authenticity - extraction only 'finds candidates'."""
    if 'ciphertext' not in text:
        return
    for m in list(re.finditer(r'ciphertext', text))[:24]:
        ct = _bare_value_after(text, m.end())
        if not ct or not re.fullmatch(r'[0-9a-fA-F]+', ct) or len(ct) < 64:
            continue
        region = text[max(0, m.start() - 700): m.end() + 900]
        if 'argon2Params' in region:
            continue          # Argon2id envelopes go through the dedicated path, not the keystore family
        mac = ''
        mm = re.search(r'\bmac\b[^0-9a-fA-F]{0,40}([0-9a-fA-F]{64})', region)
        if mm:
            mac = mm.group(1)
        if not mac:
            continue          # the keystore family always has a keccak-mac; bare segments without one have a high false-positive rate
        sm = re.search(r'\bsalt\b[^0-9a-fA-F]{0,40}([0-9a-fA-F]{32,128})', region)
        if not sm:
            continue
        salt_hex = sm.group(1)
        ivm = re.search(r'\biv\b[^0-9a-fA-F]{0,40}([0-9a-fA-F]{24,40})', region)
        iv_hex = ivm.group(1) if ivm else ''
        km = re.search(r'\bkdf\b[^0-9a-zA-Z]{0,12}(scrypt|pbkdf2)', region, re.I)
        kdf = (km.group(1).lower() if km else 'scrypt')
        nm = re.search(r'\bn\b[^0-9]{0,16}([0-9]{3,8})', region)
        rm = re.search(r'\br\b[^0-9]{0,16}([0-9]{1,3})', region)
        pm = re.search(r'\bp\b[^0-9]{0,16}([0-9]{1,3})', region)
        dm = re.search(r'\bdklen\b[^0-9]{0,16}([0-9]{2,3})', region)
        c = (int(nm.group(1)) if nm else 131072,
             int(rm.group(1)) if rm else 8,
             int(pm.group(1)) if pm else 1)
        dk = int(dm.group(1)) if dm else 32
        found.setdefault(('bareks', ct[:80]),
                         {'v3': {'kdf': kdf, 'c': c if kdf == 'scrypt' else 1000,
                                 'salt_hex': salt_hex, 'dklen': dk, 'key_bytes': 16,
                                 'iv_hex': iv_hex, 'ct_hex': ct, 'mac_hex': mac,
                                 'cipher_name': 'aes-128-ctr'}})


def scan_solflare_legacy(text, found):
    """Solflare legacy: Crypto:{ciphertext(hex), cipherparams:{counter},
    [kdfparams]}. aes-js Counter is an integer counter; the CTR IV is the
    counter encoded as 16 big-endian bytes."""
    if 'Crypto' not in text:
        return
    for m in list(re.finditer(r'"Crypto"\s*:\s*\{', text))[:24]:
        st = text.index('{', m.start())
        end = _obj_end(text, st)
        if end is None:
            continue
        try:
            obj = json.loads(text[st:end + 1])
        except Exception:
            continue
        if not isinstance(obj, dict) or 'ciphertext' not in obj:
            continue
        ct = _read_hex_field(obj.get('ciphertext'))
        if not ct:
            continue
        if ('v3', ct.hex()) in found:
            continue          # same ciphertext already captured by the V3 extractor; avoid duplicates
        cp = obj.get('cipherparams') if isinstance(obj.get('cipherparams'), dict) else {}
        if 'counter' not in cp:
            continue          # ethers family (iv/kdfparams/mac) goes through the V3 path, not legacy Crypto/CTR
        counter = cp.get('counter')
        iv_hex = ''
        if isinstance(counter, int) and 0 <= counter < (1 << 128):
            iv_hex = int(counter).to_bytes(16, 'big').hex()
        elif isinstance(counter, str):
            hb = _read_hex_field(counter)
            if hb:
                iv_hex = hb.hex()
        ivf = _read_hex_field(cp.get('iv'))
        if not iv_hex and ivf:
            iv_hex = ivf.hex()
        kp = obj.get('kdfparams') if isinstance(obj.get('kdfparams'), dict) else {}
        sh = _read_hex_field(kp.get('salt'))
        iters = kp.get('c') if isinstance(kp.get('c'), int) else None
        found.setdefault(('sfl', ct.hex()[:80]),
                         {'solflare_legacy': {'ct_hex': ct.hex(), 'iv_hex': iv_hex,
                                              'counter': counter if isinstance(counter, int) else None,
                                              'salt_hex': sh.hex() if sh else '',
                                              'pbkdf2_iters': iters}})


def scan_solflare_argon2(text, found):
    """Solflare current credential envelope: {ciphertext, nonce, salt,
    argon2Params, ...} (extension source: Argon2id derivation + AEAD; no real
    sample available - best effort, decided by the AEAD tag)."""
    if 'argon2Params' not in text:
        return
    for m in list(re.finditer(r'argon2Params', text))[:24]:
        region = text[max(0, m.start() - 900): m.end() + 1200]
        def _f(tok, lo):
            mm = re.search(r'\b%s\b[^0-9a-fA-F]{0,40}([0-9a-fA-F]{%d,2048})' % (tok, lo), region)
            return mm.group(1) if mm else ''
        ct = _f('ciphertext', 64)
        nonce = _f('nonce', 16)
        salt = _f(r'salt', 16)
        if not (ct and nonce and salt):
            continue
        ap = {}
        for key, rx in (('timeCost', r'timeCost[^0-9]{0,12}([0-9]{1,4})'),
                        ('memoryCost', r'memoryCost[^0-9]{0,12}([0-9]{3,7})'),
                        ('parallelism', r'parallelism[^0-9]{0,12}([0-9]{1,2})'),
                        ('hashLength', r'hashLength[^0-9]{0,12}([0-9]{2,3})'),
                        ('version', r'version[^0-9]{0,12}(19)')):
            vm = re.search(rx, region)
            if vm:
                ap[key] = int(vm.group(1))
        found.setdefault(('sfa', ct[:80]),
                         {'solflare_argon2': {'ct_hex': ct, 'nonce_hex': nonce,
                                              'salt_hex': salt, 'argon2params': ap}})


def _solflare_legacy_attempt(e, password):
    """Solflare legacy Crypto/CTR: no public sample of the KDF - all candidates
    are guesses (labeled as such)."""
    ct = bytes.fromhex(e['ct_hex'])
    if e.get('iv_hex'):
        iv = bytes.fromhex(e['iv_hex'])[:16].ljust(16, b'\0')
    elif e.get('counter') is not None:
        iv = (int(e['counter']) % (1 << 128)).to_bytes(16, 'big')
    else:
        return None
    pw = password.encode('utf-8')
    salt = bytes.fromhex(e['salt_hex']) if e.get('salt_hex') else b''
    cands = []
    its = [e.get('pbkdf2_iters')] if e.get('pbkdf2_iters') else []
    its += [2048, 4096, 5000, 10000, 100000]
    for it in its:
        if not it or it <= 0:
            continue
        cands.append(('PBKDF2-SHA256 @%d (guess)' % it,
                      hashlib.pbkdf2_hmac('sha256', pw, salt, it, dklen=32)))
    if salt:
        cands.append(('SHA256(password+salt) (guess)', hashlib.sha256(pw + salt).digest()))
        cands.append(('SHA256(salt+password) (guess)', hashlib.sha256(salt + pw).digest()))
        cands.append(('EVP-MD5 (guess)', _evp_bytestokey(pw, salt, 32)))
    try:
        cands.append(('scrypt(16384,8,1) (guess)',
                      hashlib.scrypt(pw, salt=salt or b'Solflare', n=16384, r=8, p=1,
                                     dklen=32, maxmem=128 * 8 * 16384 + (16 << 20))))
    except Exception:
        pass
    for label, key in cands:
        pt = _ctr_xor(key[:16], iv, ct)
        try:
            t = pt.decode('utf-8')
        except UnicodeDecodeError:
            continue
        if _looks_like_wallet_json(t):
            return (t, label)
    return None


def _solflare_argon2_attempt(e, password):
    """Solflare current envelope: Argon2id derivation + AES-GCM (best effort;
    the tag decides)."""
    if not HAVE_ARGON2:
        return None
    ap = e.get('argon2params') or {}
    t_cost = int(ap.get('timeCost') or 2)
    m_cost = int(ap.get('memoryCost') or 19456)
    par = int(ap.get('parallelism') or 1)
    hash_len = int(ap.get('hashLength') or 32)
    version = int(ap.get('version') or 0x13)
    try:
        key = _argon2_raw(secret=password.encode('utf-8'),
                          salt=bytes.fromhex(e['salt_hex']),
                          time_cost=t_cost, memory_cost=m_cost, parallelism=par,
                          hash_len=hash_len, type=_Argon2Type.ID, version=version)
    except Exception:
        return None
    iv = bytes.fromhex(e['nonce_hex'])
    pt = _gcm_decrypt(key[:32], iv[:12].ljust(12, b'\0'), bytes.fromhex(e['ct_hex']))
    if pt is None:
        return None
    try:
        return pt.decode('utf-8')
    except UnicodeDecodeError:
        return None


def _pw_disp(pw):
    """Uniform terminal truncation of displayed passwords (the full value only
    goes to the result file)."""
    if isinstance(pw, str) and len(pw) > 32:
        return pw[:20] + '…' + pw[-8:] + '(full value in the result file)'
    return pw

# ==============================================================================
# OKX / Coinbase / Solflare (current) / Bitget handlers
#   (all verified against the official CRX extension source)
#   OKX       chrome.storage.local "KeyringController": PBKDF2(password+randomPassword,
#             randomPassword = OS + extension ID + CPU model, a device
#             fingerprint) + AES-256-GCM (16-byte iv, authenticated)
#   Coinbase  the vault is NOT in chrome.storage.local! It lives in the
#             extension origin's localStorage (key
#             CBStore.plaintext:multiAccountEncryptedMnemonic) and IndexedDB
#             walletExt/secrets (secrets-id): PBKDF2-SHA256@300000 (legacy
#             100000) + AES-256-GCM (12-byte iv, authenticated); value:
#             {"<id>":{mnemonic|secret, salt[32], passwordIv[12]}}
#   Solflare  chrome.storage.local key walletdata (legacy solflaredata /
#             privateWalletData): PBKDF2-SHA256@600000 + TweetNaCl SecretBox
#             (authenticated); fields encrypted64/nonce64/salt64
#   Bitget    chrome.storage.local keys accounts/backupAccounts with
#             token="v2:ivB64:ctB64" (AES-256-CBC,
#             PBKDF2-SHA256@app.crypto.kdfSalt@900000, structural validation)
# ==============================================================================
_OKX_EXTID = 'mcohilncbfahbmgdjkbpemcciiolgcge'
_CB_HASHITERS = []
_BITGET_META = {}
_BITGET_AUTHS = set()   # authKey candidates (CRX confirmed the v2 decryption input is authKey, not the password)


def _okx_device_parts():
    """Local OS name (chrome.runtime.getPlatformInfo().os) and CPU model
    (chrome.system.cpu.getInfo().modelName). The recovery tool runs on the
    same machine, so both can be probed directly; the OKX_CPU environment
    variable overrides the CPU model."""
    try:
        import platform as _pf
        import subprocess as _sp
    except Exception:
        return '', ''
    osname = {'Darwin': 'mac', 'Windows': 'win', 'Linux': 'linux',
              'Windows_NT': 'win'}.get(_pf.system(), _pf.system().lower())
    cpu = os.environ.get('OKX_CPU') or ''
    if not cpu:
        try:
            if _pf.system() == 'Darwin':
                cpu = _sp.check_output(['sysctl', '-n', 'machdep.cpu.brand_string'],
                                       text=True, stderr=_sp.DEVNULL).strip()
            elif _pf.system() == 'Linux':
                with open('/proc/cpuinfo') as f:
                    for line in f:
                        if line.startswith('model name'):
                            cpu = line.split(':', 1)[1].strip()
                            break
            elif _pf.system() == 'Windows':
                out = _sp.check_output(['reg', 'query',
                                        r'HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0',
                                        '/v', 'ProcessorNameString'],
                                       text=True, stderr=_sp.DEVNULL)
                for line in out.splitlines():
                    if 'REG_SZ' in line:
                        cpu = line.split('REG_SZ')[-1].strip()
                        break
        except Exception:
            cpu = ''
    return osname, cpu


def _okx_rp_candidates(params=None):
    """randomPassword candidates: version 0 = empty string (no device
    binding); version 1 = OS + extension ID + CPU model. Older flat envelopes
    ({algo,iterations,scrypt}) do not record the parameters - the full
    candidate matrix is tried."""
    osname, cpu = _okx_device_parts()
    cands, seen = [], set()

    def add(s):
        if s and s not in seen:
            seen.add(s)
            cands.append(s)

    def addp(s):
        if s not in seen:
            seen.add(s)
            cands.append(s)
    ver = (params or {}).get('randomPasswordParams', {}).get('version')
    if ver == 0:
        addp('')
        return cands
    # Per the extension source, randomPassword = sha256hex(OS + extensionID +
    # CPU model); the OS string appears as both 'darwin' and 'mac' styles;
    # a successfulList gate yields 7 segment combinations; the bare
    # concatenation is kept too (older builds did not apply sha256).
    os_l = []
    for o in (osname or 'mac', 'mac', 'darwin'):
        if o and o not in os_l:
            os_l.append(o)
    seg_sets = [(True, True, True), (True, True, False), (True, False, True),
                (False, True, True), (True, False, False), (False, True, False),
                (False, False, True)]
    for o in os_l:
        for a, b, c in seg_sets:
            raw = (o if a else '') + (_OKX_EXTID if b else '') + (cpu if c else '')
            if raw:
                add(hashlib.sha256(raw.encode('utf-8')).hexdigest())
                add(raw)
    addp('')
    return cands


def _okx_attempt(norm, password):
    """OKX KeyringController record. GCM authentication decides; on a hit
    returns (plaintext, label)"""
    try:
        salt = base64.b64decode(norm['salt'])
        iv = base64.b64decode(norm['iv'])
        data = base64.b64decode(norm['data'])
    except Exception:
        return None
    iters_env = norm.get('iterations') or 10000
    params = (norm.get('km_raw') or {}).get('params') or {}
    h = params.get('hash')
    if h in ('SHA-256', 'SHA-512'):
        hashes = [h.replace('-', '').lower()]
    elif 700000 < iters_env <= 900000:
        # OKX random rule: >700k -> SHA-256
        hashes = ['sha256']
    else:
        # 600k~700k is a coin flip; the rest may be older builds / the
        # compatibility default - try both
        hashes = ['sha256', 'sha512']
    # Iteration sources: the envelope value first; older flat envelopes
    # without keyMetadata also get the current fixed 900000
    iters_l = [iters_env]
    if not params and iters_env != 900000:
        iters_l.append(900000)
    for iters in iters_l:
        for rp in _okx_rp_candidates(params):
            for hh in hashes:
                key = hashlib.pbkdf2_hmac(hh, (password + rp).encode('utf-8'), salt, iters, 32)
                pt = _gcm_decrypt(key, iv, data)
                if pt is None:
                    continue
                try:
                    return pt.decode('utf-8'), ('OKX passworder (password+device fingerprint, '
                                                'PBKDF2-%s @%d + AES-256-GCM, authenticated)'
                                                % (hh.upper(), iters))
                except UnicodeDecodeError:
                    continue
    return None


def scan_coinbase_cbstore(text, found):
    """Coinbase: the encrypted mnemonic JSON in localStorage CBStore.plaintext
    / IndexedDB secrets-id. Extension source (modules 600617/58498): one entry
    = {mnemonic|secret: b64, salt: [32 ints], passwordIv: [12 ints]}, possibly
    nested per account id; the legacy key encryptedMnemonic has the same
    structure."""
    global _CB_HASHITERS
    try:
        t = text.replace('\\"', '"')
    except Exception:
        t = text
    for m in re.finditer(r'hashIterations\D{0,12}(\d{4,9})', t):
        v = int(m.group(1))
        if v in (100000, 300000) and v not in _CB_HASHITERS:
            _CB_HASHITERS.append(v)
    pats = [
        (r'"(?:mnemonic|secret)"\s*:\s*"([A-Za-z0-9+/=]{24,})"\s*,\s*"salt"\s*:\s*'
         r'\[([0-9,\s]{20,200})\]\s*,\s*"passwordIv"\s*:\s*\[([0-9,\s]{6,80})\]', 2, 3),
        (r'"(?:mnemonic|secret)"\s*:\s*"([A-Za-z0-9+/=]{24,})"\s*,\s*"passwordIv"\s*:\s*'
         r'\[([0-9,\s]{6,80})\]\s*,\s*"salt"\s*:\s*\[([0-9,\s]{20,200})\]', 3, 2),
    ]
    n_hit = 0
    for pat, gi_salt, gi_iv in pats:
        for m in re.finditer(pat, t):
            try:
                salt = bytes(int(x) for x in m.group(gi_salt).replace(' ', '').split(',') if x != '')
                iv = bytes(int(x) for x in m.group(gi_iv).replace(' ', '').split(',') if x != '')
            except (ValueError, TypeError):
                continue
            if not salt or not iv or len(salt) > 64 or len(iv) > 16:
                continue
            iters_c = [300000, 100000] + [x for x in _CB_HASHITERS if x not in (100000, 300000)]
            found.setdefault(('cb', m.group(1)[:80]),
                             {'coinbase': {'secret_b64': m.group(1), 'salt': salt,
                                           'iv': iv, 'iters_c': iters_c[:4]}})
            n_hit += 1
    if not n_hit and re.search(r'CBStore\.plaintext:multiAccountEncryptedMnemonic|'
                               r'CBStore\.plaintext:encryptedMnemonic|"secrets-id"', t):
        found.setdefault(('cbdiag', 'cb'),
                         {'coinbase_diag': {'note': 'Found Coinbase CBStore/secrets-id storage '
                                                    'keys, but the value structure does not match '
                                                    'the known format - use --dump to export the '
                                                    'record and open a GitHub issue to request '
                                                    'format support'}})


def _coinbase_attempt(e, password):
    try:
        secret = base64.b64decode(e['secret_b64'])
    except Exception:
        return None
    for iters in e['iters_c']:
        key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), e['salt'], iters, 32)
        pt = _gcm_decrypt(key, e['iv'], secret)
        if pt is None:
            continue
        try:
            return pt.decode('utf-8'), 'Coinbase (PBKDF2-SHA256 @%d + AES-256-GCM, authenticated)' % iters
        except UnicodeDecodeError:
            continue
    return None


def scan_solflare_wd(text, found):
    """Solflare: walletdata/solflaredata envelope - field order per the CRX
    source (3206.js): encryption returns {encrypted64, nonce64, salt64,
    iterations, digest, encoding:'base64'}; KDF = pbkdf2(password, salt,
    iterations, secretbox.keyLength=32, digest); decryption =
    secretbox.open(encrypted, nonce, key). Older builds use base58 fields; the
    legacy matcher requires nearby Solflare context so Phantom-style wallets
    with the same scheme are not misattributed."""
    try:
        t = text.replace('\\"', '"')
    except Exception:
        t = text
    # Window-based unordered matching: in real envelopes the JSON keys are in
    # alphabetical order - encrypted64 is followed by iterations/kdf, then
    # nonce64/salt64; a "fields must be adjacent" regex would never match
    for m in re.finditer(r'"encrypted64"\s*:\s*"([A-Za-z0-9+/=]{100,})"', t):
        seg = t[max(0, m.start() - 400):m.start() + 1200]
        nn = re.search(r'"nonce64"\s*:\s*"([A-Za-z0-9+/=]{20,})"', seg)
        ss = re.search(r'"salt64"\s*:\s*"([A-Za-z0-9+/=]{12,})"', seg)
        ii = re.search(r'"iterations"\s*:\s*(\d{4,9})', seg)
        if nn and ss and ii:
            found.setdefault(('sfwd', m.group(1)[:80]),
                             {'solflare_wd': {'enc_b64': m.group(1), 'nonce_b64': nn.group(1),
                                              'salt_b64': ss.group(1), 'iters': int(ii.group(1)),
                                              'legacy': False}})
    # hex-field variant (publicly documented format:
    # $solflare$iterations$salt16B$nonce24B$ciphertext; '0' is not in the
    # base58 alphabet, so the legacy b58 regex misses hex records)
    for m in re.finditer(r'"encrypted"\s*:\s*"([0-9a-fA-F]{200,})"', t):
        seg = t[max(0, m.start() - 500):m.start() + 900]
        nn = re.search(r'"nonce"\s*:\s*"([0-9a-fA-F]{44,52})"', seg)
        ss = re.search(r'"salt"\s*:\s*"([0-9a-fA-F]{28,36})"', seg)
        ii = re.search(r'"iterations"\s*:\s*(\d{4,9})', seg)
        if nn and ss and ii:
            found.setdefault(('sfhex', m.group(1)[:80]),
                             {'solflare_wd': {'enc_hex': m.group(1), 'nonce_hex': nn.group(1),
                                              'salt_hex': ss.group(1), 'iters': int(ii.group(1)),
                                              'legacy': False}})
    # legacy base58 records - only when Solflare context is nearby
    for m in re.finditer(r'"encrypted"\s*:\s*"([1-9A-HJ-NP-Za-km-z]{40,})"', t):
        seg = t[max(0, m.start() - 400):m.start() + 600]
        if not re.search(r'solflare|walletdata|privateWalletData|credentialType|'
                         r'"locked"\s*:\s*true', seg, re.I):
            continue
        nn = re.search(r'"nonce"\s*:\s*"([1-9A-HJ-NP-Za-km-z]{30,})"', seg)
        ss = re.search(r'"salt"\s*:\s*"([1-9A-HJ-NP-Za-km-z]{16,})"', seg)
        if nn and ss:
            found.setdefault(('sflg', m.group(1)[:80]),
                             {'solflare_wd': {'enc_b58': m.group(1), 'nonce_b58': nn.group(1),
                                              'salt_b58': ss.group(1),
                                              'iters_c': [100000, 600000], 'legacy': True}})


def _solflare_wd_attempt(e, password):
    try:
        if e.get('legacy'):
            enc = b58decode(e['enc_b58'])
            nonce = b58decode(e['nonce_b58'])
            salt = b58decode(e['salt_b58'])
            if not enc or not nonce or not salt:
                return None
            iters_c = e.get('iters_c') or [100000, 600000]
            tag = 'Solflare legacy (base58, SecretBox authenticated, PBKDF2-SHA256 @%d)'
        elif e.get('enc_hex'):
            # hex-field variant (publicly documented format)
            enc = bytes.fromhex(e['enc_hex'])
            nonce = bytes.fromhex(e['nonce_hex'])
            salt = bytes.fromhex(e['salt_hex'])
            iters_c = [e.get('iters') or 100000]
            tag = 'Solflare walletdata (hex fields, PBKDF2-SHA256 @%d + SecretBox, authenticated)'
        elif e.get('enc_b64n'):
            enc = base64.b64decode(e['enc_b64n'])
            nonce = base64.b64decode(e['nonce_b64n'])
            salt = base64.b64decode(e['salt_b64n'])
            iters_c = [e.get('iters') or 100000]
            tag = 'Solflare walletdata (b64 without 64-suffix, PBKDF2-SHA256 @%d + SecretBox, authenticated)'
        else:
            enc = base64.b64decode(e['enc_b64'])
            nonce = base64.b64decode(e['nonce_b64'])
            salt = base64.b64decode(e['salt_b64'])
            iters_c = [e.get('iters') or 600000]
            tag = 'Solflare walletdata (PBKDF2-SHA256 @%d + SecretBox, authenticated)'
    except Exception:
        return None
    # Password preprocessing h() from the CRX source (module 5718):
    # base58(nacl.hash(utf8(pw))) - nacl.hash is SHA-512, so the PBKDF2 input
    # is the UTF-8 bytes of base58(sha512(password)), not the original password.
    try:
        pw_inputs = [
            ('password preprocessed via SHA-512 + base58 (CRX h())',
             b58encode(hashlib.sha512(password.encode('utf-8')).digest()).encode('utf-8')),
            ('raw password', password.encode('utf-8')),
        ]
    except Exception:
        pw_inputs = [('raw password', password.encode('utf-8'))]
    for _pwn, _pwb in pw_inputs:
        for it in iters_c:
            for _dg in ('sha256', 'sha512'):
                key = hashlib.pbkdf2_hmac(_dg, _pwb, salt, it, 32)
                pt = _secretbox_decrypt(key, nonce, enc)
                if pt is None:
                    continue
                # A passing SecretBox Poly1305 check = a cryptographic-grade
                # hit; even non-strict-UTF-8 plaintext must not be discarded
                try:
                    s = pt.decode('utf-8')
                except UnicodeDecodeError:
                    s = pt.decode('utf-8', 'replace') + '  [plaintext is not strict UTF-8; decoded with replacement]'
                # Solflare plaintext entities.*.data.base = base58(mnemonic) - decode it directly
                try:
                    _obj = json.loads(s)
                    for _ent in (_obj.get('entities') or {}).values():
                        _d = (_ent or {}).get('data') or {}
                        if isinstance(_d, dict) and _d.get('base'):
                            try:
                                _mt = b58decode(_d['base']).decode('utf-8')
                                _ws = _mt.split()
                                if _mt and len(_ws) in (12, 15, 18, 21, 24) \
                                        and all(w.isalpha() for w in _ws):
                                    s += '\n[Derived mnemonic] ' + _mt
                            except Exception:
                                pass
                except Exception:
                    pass
                return s, (_pwn + ', ' + tag.replace('SHA256', _dg.upper())) % it
    return None


def scan_bitget(text, found):
    """Bitget: app.crypto kdfSalt/kdfIterations metadata + accounts.token='v2:iv:ct' ciphertext"""
    try:
        t = text.replace('\\"', '"')
    except Exception:
        t = text
    for m in re.finditer(r'"kdfSalt"\s*:\s*"([0-9a-fA-F]{64})"', t):
        seg = t[max(0, m.start() - 200):m.end() + 200]
        mi = re.search(r'"kdfIterations"\s*:\s*(\d+)', seg)
        _meta = {'salt_hex': m.group(1),
                 'iters': int(mi.group(1)) if mi else 900000}
        found.setdefault(('bgm', m.group(1)), {'bitget_meta': _meta})
        # Fill the module-level global at scan time so the attempt stage can
        # use it immediately (and spawned workers receive it via the record).
        _BITGET_META[('bgm', m.group(1))] = _meta
    for m in re.finditer(r'"token"\s*:\s*"(v2:[A-Za-z0-9+/=]{16,}:[A-Za-z0-9+/=]{16,})"', t):
        found.setdefault(('bgt', m.group(1)[:80]), {'bitget_token': {'token': m.group(1)}})
    # Collect authKey candidates (uuid/hex 16-64 char field values): the CRX
    # confirmed the v2 decryption input is the authKey (not the wallet
    # password), and it is not stored in any CRX-readable path - gather it
    # from Bitget's own record fields
    for _m in re.finditer(r'"(\w*[Ii]d|\w*[Kk]ey|\w*[Uu]uid\w*|\w*[Dd]evice\w*|\w*[Aa]uth\w*)"'
                          r'\s*:\s*"([0-9a-f]{16,64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-'
                          r'[0-9a-f]{4}-[0-9a-f]{12})"', t):
        try:
            _BITGET_AUTHS.add(_m.group(2))
        except Exception:
            pass
    if not any(isinstance(r, dict) and 'bitget_token' in r for r in found.values()) \
            and re.search(r'"kdfSalt"\s*:\s*"[0-9a-fA-F]{64}"', t):
        found.setdefault(('bgdiag', 'bg'),
                         {'bitget_diag': {'note': 'Found Bitget kdfSalt metadata but no token '
                                                 'ciphertext - the wallet may not be created (or '
                                                 'not in this profile); check with --dump'}})


def _b64pad(s):
    return s + '=' * (-len(s) % 4)


def _bitget_attempt(e, password):
    parts = e['token'].split(':')
    if len(parts) != 3 or parts[0] != 'v2':
        return None
    try:
        iv = base64.b64decode(_b64pad(parts[1]))
        ct = base64.b64decode(_b64pad(parts[2]))
    except Exception:
        return None
    if len(iv) != 16 or not ct or len(ct) % 16:
        return None
    metas = e.get('metas') or sorted(_BITGET_META.values(), key=lambda x: -x.get('iters', 0))
    if not metas:
        return None
    metas = sorted(metas, key=lambda x: -x.get('iters', 0))
    # CRX-confirmed: Bitget v2's PBKDF2 input is the authKey =
    # chrome.runtime.id (the extension ID), not the wallet password! The
    # password only protects the keystore layer.
    auths = []
    if e.get('ext_id'):
        auths.append(('authKey=extension ID (CRX runtime.id)', e['ext_id'].encode('utf-8')))
    auths.append(('authKey=password (legacy compatibility)', password.encode('utf-8')))
    # storage-field candidates (uuid/hex), capped at 80 as a fallback
    for _i, _ac in enumerate(sorted(_BITGET_AUTHS)[:80]):
        auths.append(('authKey=storage-field candidate #%d' % _i, _ac.encode('utf-8')))
    for _an, _ab in auths:
      for meta in metas:
        if not meta.get('salt_hex'):
            continue
        try:
            salt = bytes.fromhex(meta['salt_hex'])
        except ValueError:
            continue
        for _dgd, _dk in (('sha256', 32), ('sha256', 16), ('sha1', 32), ('sha1', 16)):
            key = hashlib.pbkdf2_hmac(_dgd, _ab, salt,
                                      meta.get('iters') or 900000, _dk)
            pt = _cbc_decrypt(key, iv, ct)
            if pt is None:
                continue
            if pt and 1 <= pt[-1] <= 16 and pt[-pt[-1]:] == bytes([pt[-1]]) * pt[-1]:
                pt2 = pt[:-pt[-1]]
            else:
                pt2 = pt
            try:
                s = pt2.decode('utf-8')
            except UnicodeDecodeError:
                continue
            ok = (_looks_like_wallet_json(s) or looks_like_mnemonic(s)
                  or re.fullmatch(r'[0-9a-fA-F]{64}', s.strip())
                  or (len(s) >= 12 and sum(c.isalnum() or c in '._-{}"[]:, ' for c in s)
                      >= 0.85 * len(s)))
            if ok:
                return s, ('Bitget v2 (%s, PBKDF2-%s @%d + AES-CBC, structural validation)'
                           % (_an, _dgd.upper(), meta.get('iters') or 900000))
    return None


def _scan_new_wallet_records(text, levels, found):
    for tx in [text] + list(levels):
        if tx:
            scan_coinbase_cbstore(tx, found)
            scan_solflare_wd(tx, found)
            scan_bitget(tx, found)
    # spawned worker processes (spawn) do not inherit module globals; carry
    # the Bitget metadata along with the record
    metas = list(_BITGET_META.values())
    if metas:
        for rec in found.values():
            if isinstance(rec, dict) and 'bitget_token' in rec:
                rec['bitget_token']['metas'] = metas


def _mark_website_origins(found, key):
    """localStorage record attribution: an https origin = website data (not a
    wallet; decryption is skipped); a chrome-extension origin = attributed by
    extension ID."""
    if not key:
        return
    m = re.search(r'https?://[A-Za-z0-9.-]+', key)
    if m:
        for rec in found.values():
            if isinstance(rec, dict) and 'salted' in rec:
                rec['website_origin'] = m.group(0)
        return
    m2 = re.search(r'chrome-extension://([a-p]{32})', key)
    if m2:
        w = WALLETS.get(m2.group(1))
        if w:
            for rec in found.values():
                if isinstance(rec, dict):
                    rec.setdefault('wallet', w[0])
                    rec.setdefault('style', w[1])


def dump_problem_wallet_storage(prob_targets, outdir):
    """For wallets that have a storage directory but zero extracted records
    (currently Solflare/Bitget): export the full storage content to
    recovered_vaults/diag_storage_dump.txt - attach it to a GitHub issue to
    request support for that format. Covers: LevelDB keys/values of the
    extension's Local/Sync Extension Settings, the IndexedDB directory, the
    blob file listing, and the extension origin's records in the shared
    Local Storage. Read-only; contains no decryption."""
    ids = {'Solflare': 'bhhhlbepdkbapadjdnnojkbgioiodbic',
           'Bitget Wallet': 'jiidiaalihmmhddjgbnbgdfflelocpak'}

    def _prev(b, cap=800):
        try:
            if not isinstance(b, (bytes, bytearray)):
                b = str(b).encode('utf-8', 'replace')
            return b[:cap].decode('utf-8', 'backslashreplace')
        except Exception:
            return repr(b[:cap])

    def _file_records(fp):
        try:
            data = open(fp, 'rb').read()
        except Exception as _e:
            return [('(read failed: %s)' % _e, b'')]
        recs = []
        try:
            if os.path.basename(fp).endswith('.log'):
                for k, v in iter_log_records_v2(data):
                    recs.append((k, v))
            else:
                for blk in iter_ldb_blocks(data):
                    try:
                        for k, v in _iter_block_entries(blk):
                            recs.append((k, v))
                    except Exception:
                        pass
        except Exception:
            pass
        if not recs:
            recs.append(('(raw preview)', data))
        return recs

    def _dump_tokens(data, cap=25):
        """Extract candidate key material from raw bytes of unparseable files
        (64-char hex / 32-byte b64), with preceding context; also hexdump
        around kdfSalt markers (in structured clones the salt is binary and
        only visible in a hexdump)"""
        try:
            s = data.decode('latin-1')
        except Exception:
            return []
        out = []
        for m in re.finditer(r'kdfSalt', s):
            seg = s[m.start():m.start() + 96]
            hx = ''.join('%02x' % ord(c) for c in seg)
            out.append('[kdfSalt context hex] %s' % hx)
            if len(out) >= cap:
                return out
        for m in re.finditer(r'[0-9a-fA-F]{64}', s):
            ctx = s[max(0, m.start() - 36):m.start()].replace('\n', ' ')
            out.append('[hex64] %s | before: %s' % (m.group(0), _prev(ctx.encode('latin-1', 'ignore'), 70)))
            if len(out) >= cap:
                return out
        for m in re.finditer(r'[A-Za-z0-9+/=]{40,48}', s):
            ctx = s[max(0, m.start() - 36):m.start()].replace('\n', ' ')
            out.append('[b64] %s | before: %s' % (m.group(0), _prev(ctx.encode('latin-1', 'ignore'), 70)))
            if len(out) >= cap:
                return out
        # Structured clones (IndexedDB/IDB) store strings as UTF-16LE -
        # invisible from a latin-1 view; decode a UTF-16LE view and search it
        # again (kdfSalt/64-hex)
        try:
            _s16 = data.decode('utf-16-le', 'ignore')
        except Exception:
            _s16 = ''
        if _s16:
            for m in re.finditer(r'kdfSalt', _s16):
                _ctx = ''.join(c if 32 <= ord(c) < 127 else '.' for c in _s16[m.start():m.start() + 90])
                out.append('[kdfSalt (UTF16 context)] %s' % _ctx)
                if len(out) >= cap:
                    return out
            for m in re.finditer(r'[0-9a-fA-F]{64}', _s16):
                out.append('[hex64 (UTF16)] %s' % m.group(0))
                if len(out) >= cap:
                    return out
        return out

    lines = ['Diagnostic storage export - attach this whole file to a GitHub issue to request '
             'format support (ciphertext and key names only)',
             '=' * 62]
    try:
        for t in prob_targets:
            nm, d = t.get('wallet'), t.get('dir') or ''
            eid = ids.get(nm, '')
            lines += ['', '### %s  [%s/%s]  %s' % (nm, t.get('browser'),
                                                   t.get('profile'), t.get('storage')),
                      'directory: %s' % d]
            try:
                fl = sorted(os.listdir(d))
            except Exception as _e:
                fl = []
                lines.append('(listdir failed: %s)' % _e)
            if fl:
                sizes = []
                for f in fl:
                    fp = os.path.join(d, f)
                    sizes.append('%s(%dB)' % (f, os.path.getsize(fp))
                                 if os.path.isfile(fp) else f + '/')
                lines.append('files: %s' % ', '.join(sizes))
            else:
                lines.append('files: (empty)')
            cnt = 0
            for f in fl:
                fp = os.path.join(d, f)
                if (not os.path.isfile(fp) or os.path.getsize(fp) == 0
                        or f in ('CURRENT', 'LOCK', 'LOG', 'LOG.old')
                        or f.startswith('MANIFEST-')):
                    continue
                lines.append('  -- %s --' % f)
                for k, v in _file_records(fp)[:60]:
                    lines.append('  key: %s' % _prev(k, 240))
                    lines.append('  value: %s' % _prev(v))
                    if k == '(raw preview)' and isinstance(v, (bytes, bytearray)) and v:
                        for _tk in _dump_tokens(v):
                            lines.append('  [candidate token] %s' % _tk)
                    cnt += 1
                if cnt > 240:
                    break
            prof = os.path.dirname(os.path.dirname(d)) if d else ''
            idbd = os.path.join(prof, 'IndexedDB')
            if eid and os.path.isdir(idbd):
                for entry in sorted(os.listdir(idbd)):
                    if eid not in entry:
                        continue
                    p2 = os.path.join(idbd, entry)
                    lines.append('  [IndexedDB] %s' % entry)
                    if os.path.isdir(p2):
                        for f2 in sorted(os.listdir(p2)):
                            fp2 = os.path.join(p2, f2)
                            if os.path.isdir(fp2):
                                lines.append('    subdir %s: %d files' % (f2, len(os.listdir(fp2))))
                                continue
                            lines.append('    %s (%dB)' % (f2, os.path.getsize(fp2)))
                            if f2.endswith(('.log', '.ldb', '.sst')):
                                for k2, v2 in _file_records(fp2)[:50]:
                                    lines.append('    key: %s' % _prev(k2, 200))
                                    lines.append('    value: %s' % _prev(v2, 600))
                    else:
                        lines.append('    (file) %dB' % os.path.getsize(p2))
            lsd = os.path.join(prof, 'Local Storage', 'leveldb')
            if eid and os.path.isdir(lsd):
                hit = 0
                for f2 in sorted(os.listdir(lsd)):
                    fp2 = os.path.join(lsd, f2)
                    if not (os.path.isfile(fp2) and f2.endswith(('.log', '.ldb', '.sst'))):
                        continue
                    for k2, v2 in _file_records(fp2)[:300]:
                        kb = k2 if isinstance(k2, (bytes, bytearray)) else str(k2).encode('utf-8', 'replace')
                        if eid.encode() in kb:
                            lines.append('  [LocalStorage] key: %s' % _prev(k2, 240))
                            lines.append('  [LocalStorage] value: %s' % _prev(v2))
                            hit += 1
                            if hit > 40:
                                break
                    if hit > 40:
                        break
                if not hit:
                    lines.append('  [LocalStorage] no records for this extension origin (or the key lacks the extension ID)')
        out = os.path.join(outdir, 'diag_storage_dump.txt')
        open(out, 'w', encoding='utf-8').write('\n'.join(lines))
        return out
    except Exception:
        return None

# ==============================================================================
# Correctness hardening:
#   1) LevelDB log blocks are CRC32c-verified (corrupted blocks are dropped),
#      and the log is resolved to the final state per key (later writes
#      override earlier ones; deleted records no longer resurrect old values).
#      Keys deleted by the log also hide stale sstable values.
#   2) 64-char hex "private keys" are not trusted on length+format alone:
#      the secp256k1-derived EVM address is compared against addresses in
#      the report; only a match is marked "verified", others "suspected
#      (unverified)".
#   3) Statistics: besides record counts, independent plaintext counts,
#      merged-entry counts and the number of wallets involved are reported.
# ==============================================================================
_LDB_TOMBSTONES = set()
_STAT_UNIQUE = set()
_STAT_MERGED = [0]
_STAT_WALLETS = set()

_CRC32C_TBL = []


def _crc32c(data):
    if not _CRC32C_TBL:
        for i in range(256):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
            _CRC32C_TBL.append(c)
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TBL[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def _unmask_crc(masked):
    rot = (masked - 0xa282ead8) & 0xFFFFFFFF
    return ((rot >> 17) | (rot << 15)) & 0xFFFFFFFF


def iter_log_records_v2(data, msgs=None, fn=''):
    """iter_log_records + real CRC32c validation of LevelDB log blocks;
    blocks that fail validation are dropped and counted in a notice"""
    n = len(data); pos = 0; frag = b''
    bad = 0
    while pos + 7 <= n:
        left = 32768 - (pos & 32767)
        if left < 7:
            pos += left; continue
        crc, length, rtype = struct.unpack_from('<IHB', data, pos)
        if rtype == 0:
            pos += 7 + (length if length <= n - pos - 7 else 0); continue
        start = pos + 7
        payload = data[start:start + length]
        pos = start + length
        if _unmask_crc(crc) != _crc32c(bytes([rtype]) + payload):
            bad += 1
            frag = b''
            continue
        if rtype == 1:
            yield payload; frag = b''
        elif rtype == 2:
            frag = payload
        elif rtype == 3:
            frag += payload
        elif rtype == 4:
            frag += payload; yield frag; frag = b''
        else:
            frag = b''
    if bad and msgs is not None:
        msgs.append('%d log blocks failed CRC validation (dropped as corrupt)' % bad)


_SECP_P = 2 ** 256 - 2 ** 32 - 977
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _secpk1_addr(priv_hex):
    """A 64-hex suspected private key -> EVM address (40 lowercase hex); used
    for cross-validation against addresses in the report. Returns None if
    keccak is unavailable or derivation fails."""
    try:
        d = int(priv_hex, 16)
    except (ValueError, TypeError):
        return None
    if not (1 <= d < _SECP_P):
        return None
    kfn = None
    for nm in ('keccak256', '_keccak256', 'keccak_256', '_keccak'):
        kfn = globals().get(nm)
        if callable(kfn):
            break
    if kfn is None:
        return None
    qx = qy = None
    bx, by = _SECP_GX, _SECP_GY
    while d:
        if d & 1:
            if qx is None:
                qx, qy = bx, by
            elif qx == bx and qy == by:
                l = (3 * qx * qx) * pow(2 * qy, _SECP_P - 2, _SECP_P) % _SECP_P
                x3 = (l * l - 2 * qx) % _SECP_P
                qy = (l * (qx - x3) - qy) % _SECP_P
                qx = x3
            else:
                l = (by - qy) * pow(bx - qx, _SECP_P - 2, _SECP_P) % _SECP_P
                x3 = (l * l - qx - bx) % _SECP_P
                qy = (l * (qx - x3) - qy) % _SECP_P
                qx = x3
        l = (3 * bx * bx) * pow(2 * by, _SECP_P - 2, _SECP_P) % _SECP_P
        x3 = (l * l - 2 * bx) % _SECP_P
        by = (l * (bx - x3) - by) % _SECP_P
        bx = x3
        d >>= 1
    if qx is None:
        return None
    try:
        pub = bytes([0x04]) + qx.to_bytes(32, 'big') + qy.to_bytes(32, 'big')
        res = kfn(pub[1:])
        if isinstance(res, str):
            res = bytes.fromhex(res[2:] if res[:2] == '0x' else res)
        return res[-20:].hex()
    except Exception:
        return None

# ==============================================================================
# Part 6: Encrypted-vault extraction from text/blocks
#   A) browser-passworder style (MetaMask/Ronin): {data,iv,salt[,keyMetadata]}
#   B) Phantom style: encryptedKey{encrypted,salt,nonce,kdf,iterations}
#                     + content{encrypted,salt,nonce,kdf,iterations} in pairs
# ==============================================================================
def _unescape_once(s):
    if '\\' not in s:
        return s
    s = s.replace('\\\\', '\x00')
    s = s.replace('\\"', '"')
    return s.replace('\x00', '\\')

def _obj_start_candidates(text, pos, max_back=65536):
    i = pos; lo = max(0, pos - max_back); cands = []
    while i >= lo and len(cands) < 5:
        if text[i] == '{':
            cands.append(i)
        i -= 1
    return cands

def _obj_end(text, start, limit=262144):
    depth = 0; i = start; n = min(len(text), start + limit)
    in_str = False; esc = False
    while i < n:
        c = text[i]
        if in_str:
            if esc: esc = False
            elif c == '\\': esc = True
            elif c == '"': in_str = False
        else:
            if c == '"': in_str = True
            elif c == '{': depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return None

def _norm_vault(obj):
    """Class A: browser-passworder style. Returns a normalized dict or None"""
    if not isinstance(obj, dict):
        return None
    data = iv = salt = None
    for k in DATA_KEYS:
        v = obj.get(k)
        if isinstance(v, str) and len(v) >= 16:
            data = v; break
    iv = obj.get('iv'); salt = obj.get('salt')
    if not (isinstance(iv, str) and isinstance(salt, str)):
        return None
    if not data or len(salt) < 8:
        return None
    iters = None; algo = 'PBKDF2'; scrypt = None
    km = obj.get('keyMetadata')
    if isinstance(km, dict):
        for path in (('params', 'iterations'), ('derivationParams', 'iterations'), ('iterations',)):
            v = km; ok = True
            for k in path:
                if isinstance(v, dict) and k in v: v = v[k]
                else: ok = False; break
            if ok and isinstance(v, int) and v > 0:
                iters = v; break
        a = km.get('algorithm') or km.get('algo')
        if isinstance(a, str) and 'SCRYPT' in a.upper():
            algo = 'SCRYPT'
            pr = km.get('params') or km.get('derivationParams') or {}
            scrypt = (int(pr.get('N') or pr.get('n') or 131072),
                      int(pr.get('r') or 8), int(pr.get('p') or 1))
    if iters is None and isinstance(obj.get('iterations'), int):
        iters = obj['iterations']
    nv = {'data': data, 'iv': iv, 'salt': salt,
          'iterations': iters, 'algo': algo, 'scrypt': scrypt}
    if isinstance(km, dict) and km.get('params'):
        nv['km_raw'] = {'params': km['params']}
    return nv

def _collect(obj, found, depth=0):
    if depth > 5 or not isinstance(obj, dict):
        return
    norm = _norm_vault(obj)
    if norm:
        found.setdefault((norm['data'], norm['iv'], norm['salt']), norm)
    for v in obj.values():
        if isinstance(v, str) and v.lstrip()[:1] == '{':
            try:
                _collect(json.loads(v), found, depth + 1)
            except (ValueError, RecursionError):
                pass
        elif isinstance(v, dict):
            _collect(v, found, depth + 1)
        elif isinstance(v, list):
            for x in v[:80]:
                if isinstance(x, (dict, str)):
                    _collect(x, found, depth + 1)

_V3_CIPHER_KB = {'aes-128-ctr': 16, 'aes-192-ctr': 24, 'aes-256-ctr': 32,
                 'aes-128-cbc': 16, 'aes-192-cbc': 24, 'aes-256-cbc': 32}

def _read_hex_field(v):
    """hex field with optional 0x prefix -> bytes; None on invalid input"""
    if not isinstance(v, str) or not v:
        return None
    s = v[2:] if v[:2] == '0x' else v
    if not re.fullmatch(r'[0-9a-fA-F]+', s) or len(s) % 2:
        return None
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None

def _iter_v3_envelopes(o, depth=0, out=None):
    """Collect all V3 keystore envelopes from (possibly nested) JSON:
    {ciphertext, mac, kdfparams}"""
    if out is None:
        out = []
    if depth > 8:
        return out
    if isinstance(o, dict):
        if 'ciphertext' in o and 'mac' in o and 'kdfparams' in o:
            out.append(o)
        for v in o.values():
            _iter_v3_envelopes(v, depth + 1, out)
    elif isinstance(o, list):
        for x in o[:80]:
            _iter_v3_envelopes(x, depth + 1, out)
    return out

def _find_v3_envelope(o, depth=0):
    envs = _iter_v3_envelopes(o)
    return envs[0] if envs else None

def _v3_norm(crypto):
    """V3 envelope -> normalized dict (JSON-serializable); None on invalid input"""
    kb = _V3_CIPHER_KB.get(str(crypto.get('cipher', '')).lower())
    cp = crypto.get('cipherparams') if isinstance(crypto.get('cipherparams'), dict) else {}
    iv = _read_hex_field(cp.get('iv'))
    ct = _read_hex_field(crypto.get('ciphertext'))
    mac = _read_hex_field(crypto.get('mac'))
    kp = crypto.get('kdfparams') if isinstance(crypto.get('kdfparams'), dict) else {}
    kdf = str(crypto.get('kdf', '')).lower()
    v3salt = _read_hex_field(kp.get('salt'))
    dklen = kp.get('dklen', 32)
    if not (kb and iv and len(iv) == 16 and ct and v3salt and isinstance(dklen, int)
            and 16 <= dklen <= 64):
        return None
    c = None
    if kdf == 'pbkdf2':
        if str(kp.get('prf', 'hmac-sha256')).lower() != 'hmac-sha256':
            return None
        c = kp.get('c')
        if not isinstance(c, int) or not (0 < c <= 10000000):
            return None
    elif kdf == 'scrypt':
        n, r, p = kp.get('n'), kp.get('r'), kp.get('p')
        if not all(isinstance(x, int) for x in (n, r, p)) or not (1 < n <= 2 ** 20):
            return None
        c = (n, r, p)
    else:
        return None
    return {'v3': {'kdf': kdf, 'c': c, 'salt_hex': v3salt.hex(), 'dklen': dklen,
                   'key_bytes': kb, 'iv_hex': iv.hex(),
                   'ct_hex': ct.hex(), 'mac_hex': (mac.hex() if mac else ''),
                   'cipher_name': str(crypto.get('cipher', '')).lower()}}

def _json_deep(s, max_depth=4):
    """Repeatedly json.loads to peel 'JSON string wrapped in a JSON string'
    layers (Chrome adds an extra layer when storing string values); returns
    the first dict/list obtained, else None"""
    cur = s
    for _ in range(max_depth):
        if isinstance(cur, (dict, list)):
            return cur
        if not isinstance(cur, str):
            return None
        t = cur.strip()
        try:
            cur = json.loads(t)
        except Exception:
            t2 = _unescape_once(t)
            if t2 != t:
                cur = t2
                continue
            t3 = t.strip('"')
            if t3 != t:
                cur = t3
                continue
            return None
    return cur if isinstance(cur, (dict, list)) else None

def _tp_from_obj(d):
    """{salt(hex/0xhex), iterations} -> {'salt_hex','iterations'} or None.
    Excludes vault-shaped objects (objects containing data/iv are not PBKDF2
    parameter records) and V3 keystore kdfparams (n/r/p/dklen/prf) - those
    also carry a 'salt' field and would be misclassified as parameter
    records, and a wrongly-selected one would feed a bad salt to unlock
    derivation."""
    if not isinstance(d, dict) or 'salt' not in d or 'data' in d or 'iv' in d:
        return None
    if any(k in d for k in ('n', 'r', 'p', 'dklen', 'prf')):
        return None
    hb = _read_hex_field(d.get('salt'))
    if not hb or not (8 <= len(hb) <= 64):
        return None
    it = d.get('iterations')
    if isinstance(it, str) and it.isdigit():
        it = int(it)
    if it is not None and not (isinstance(it, int) and 0 < it <= 10000000):
        return None
    return {'salt_hex': hb.hex(), 'iterations': it if isinstance(it, int) else 210000}

def _tp_walk(o, found, key_ctx, depth=0):
    """Recursively collect Trust PBKDF2 parameters. Only two shapes are
    accepted: 1) the object itself is the parameter record (requires the key
    name context to be trust:*); 2) the value under a 'trust:pbkdf2' key."""
    if depth > 6 or not isinstance(o, (dict, list)):
        return
    if isinstance(o, dict):
        if key_ctx and depth == 0:
            hit = _tp_from_obj(o)
            if hit:
                found.setdefault(('trustpbkdf2', hit['salt_hex']),
                                 {'trustpbkdf2': hit})
        for k, v in o.items():
            if 'trust:pbkdf2' in str(k):
                cur = _json_deep(v) if isinstance(v, str) else v
                if isinstance(cur, dict):
                    hit = _tp_from_obj(cur)
                    if hit:
                        found.setdefault(('trustpbkdf2', hit['salt_hex']),
                                         {'trustpbkdf2': hit})
            elif isinstance(v, (dict, list)):
                _tp_walk(v, found, False, depth + 1)
    else:
        for x in o:
            _tp_walk(x, found, False, depth + 1)

def extract_vaults_from_text(text, key=''):
    """Returns (class-A vault dict, Phantom pair list, cleartext mnemonic list)
    key = LevelDB key name (optional): trust:pbkdf2 / V3 record identification
    needs it"""
    found = {}
    phantom_pairs = []                 # [(encryptionKey_json, seed/content_json)]
    phantom_seen = set()
    cleartext = []
    quick = ('salt' in text or 'cipherText' in text or 'KeyringController' in text
             or 'encryptedKey' in text or 'phantom-labs' in text or 'nonce' in text
             or 'ciphertext' in text or key.startswith('trust:')
             or 'cipherparams' in text or 'argon2Params' in text
             or 'U2FsdGVkX1' in text or 'encrypted64' in text
             or '"token":"v2:' in text or 'walletdata' in text
             or 'kdfSalt' in text or 'kdfIterations' in text
             or 'kdfVersion' in text)
    if not quick:
        return {}, [], []
    levels = [text]
    cur = text
    for _ in range(3):
        cur = _unescape_once(cur)
        if cur == levels[-1]:
            break
        levels.append(cur)
    key_ctx = key.startswith('trust:')
    # --- Trust current: trust:pbkdf2 parameter record (the real KDF salt and
    # iteration count live in a separate key). Real-world values are often
    # double-serialized by Chrome (an extra JSON quoting layer) or nested in a
    # 'storage.local' backup snapshot; extract layer by layer for each shape.
    for lv in levels:
        obj = _json_deep(lv)
        if isinstance(obj, (dict, list)):
            _tp_walk(obj, found, key_ctx)
        if key.startswith('trust:pbkdf2') or 'trust:pbkdf2' in lv:
            for mm in re.finditer(r'\{[^{}\[\]]*?"salt"[^{}\[\]]*?\}', lv):
                cand = _json_deep(mm.group(0))
                if isinstance(cand, dict):
                    hit = _tp_from_obj(cand)
                    if hit:
                        found.setdefault(('trustpbkdf2', hit['salt_hex']),
                                         {'trustpbkdf2': hit})
    # --- Trust current: per-wallet V3 keystore records (wallet-core
    # StoredKey); one record may hold several wallets
    def _emit_v3(crypto):
        nm = _v3_norm(crypto)
        if nm:
            found.setdefault(('v3', nm['v3']['ct_hex']), nm)
    for lv in levels:
        if not ('"ciphertext"' in lv and '"kdfparams"' in lv and '"mac"' in lv):
            continue
        obj = _json_deep(lv)
        if isinstance(obj, (dict, list)):
            for env in _iter_v3_envelopes(obj):
                _emit_v3(env)
        # embedded in a string: find each "crypto":{ ... } and balance braces
        for m in re.finditer(r'"crypto"\s*:\s*\{', lv):
            st = lv.index('{', m.start())
            end = _obj_end(lv, st)
            if end is None:
                continue
            try:
                env_obj = json.loads(lv[st:end + 1])
            except Exception:
                continue
            for env in _iter_v3_envelopes(env_obj):
                _emit_v3(env)
    m = re.search(r'\{\s*"wallet-seed"\s*:\s*"((?:[^"\\]|\\.)*)"', text)
    if m:
        try:
            cleartext.append(json.loads('"' + m.group(1) + '"'))
        except Exception:
            cleartext.append(m.group(1))
    for t in levels:
        if len(t) > 4000000:
            t = t[:4000000]
        # --- Class B: Phantom encryptionKey / vault seed / privateKey ---
        for m in re.finditer(r'"(?:encryptedKey|content)"\s*:\s*\{[^{}]*?"(?:encrypted|salt|nonce)"', t):
            st = _obj_start_candidates(t, m.start(), max_back=4096)
            for s in st:
                # the outer layer of encryptedKey is {encryptedKey:{...}};
                # for content it is {content:{...}}
                s2 = _obj_start_candidates(t, s - 1, max_back=256)
                for cand in [s] + s2[:1]:
                    end = _obj_end(t, cand)
                    if end is None:
                        continue
                    frag = t[cand:end + 1]
                    try:
                        obj = json.loads(frag)
                    except Exception:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    if 'encryptedKey' in obj:
                        ek = obj['encryptedKey']
                        if isinstance(ek, dict) and 'encrypted' in ek and 'nonce' in ek:
                            key_sig = json.dumps(ek, sort_keys=True)[:200]
                            if key_sig not in phantom_seen:
                                phantom_seen.add(key_sig)
                                phantom_pairs.append({'type': 'phantom_key', 'key': ek,
                                                      'raw': frag})
                            break
                    if 'content' in obj:
                        ct = obj['content']
                        if isinstance(ct, dict) and 'encrypted' in ct and 'nonce' in ct:
                            ct_sig = json.dumps(ct, sort_keys=True)[:200]
                            if ct_sig not in phantom_seen:
                                phantom_seen.add(ct_sig)
                                phantom_pairs.append({'type': 'phantom_seed', 'key': ct,
                                                      'raw': frag})
                            break
                    # plain class-A objects keep being handled in _collect
        # --- Class A: browser-passworder ---
        for m in re.finditer(r'"(?:salt|iv|cipherText|ciphertext|encryptedData|data)"\s*:', t):
            for st in _obj_start_candidates(t, m.start()):
                end = _obj_end(t, st)
                if end is None or end <= m.start():
                    continue
                try:
                    obj = json.loads(t[st:end + 1])
                except Exception:
                    continue
                _collect(obj, found)
                break
    # --- CryptoJS-salted / Solflare legacy + current / bare-record scanning ---
    scan_salted_records(text, found)
    for lv2 in levels:
        scan_solflare_legacy(lv2, found)
        scan_solflare_argon2(lv2, found)
        scan_bare_keystore(lv2, found)
    _scan_new_wallet_records(text, levels, found)
    _mark_website_origins(found, key)
    return found, phantom_pairs, cleartext


def _decode_field(s):
    t = re.sub(r'\s+', '', s)
    out = []
    if re.fullmatch(r'[0-9a-fA-F]+', t) and len(t) % 2 == 0 and len(t) >= 16:
        try:
            out.append(('hex', bytes.fromhex(t)))
        except ValueError:
            pass
    if re.fullmatch(r'[A-Za-z0-9+/=_-]+', t) and len(t) >= 12:
        b64 = t.replace('-', '+').replace('_', '/')
        try:
            b = base64.b64decode(b64 + '=' * (-len(b64) % 4))
            if b:
                out.append(('b64', b))
        except ValueError:
            pass
    uniq = []
    for enc, b in out:
        if b not in [x[1] for x in uniq]:
            uniq.append((enc, b))
    return uniq

def _decode_b58_field(s):
    """Phantom fields are always base58; None if undecodable or wrong length"""
    b = b58decode(s)
    return b if (b is not None and len(b) >= 8) else None

# ==============================================================================
# Part 7: Decryption attempts
#   GCM: tag authentication = cryptographic-grade confirmation;
#   SecretBox: Poly1305 tag = cryptographic-grade confirmation;
#   CBC: no authentication tag - only the triple structural check
#   "valid PKCS7 + JSON structure + wallet keywords", a strong heuristic
#   rather than authentication - both code and output label it honestly,
#   never as an "authenticated" hit.
# ==============================================================================
LOOKFOR = ('mnemonic', 'keyrings', 'wallets', 'seedPhrase', 'privateKey', 'vault', 'entropy')

def _looks_like_wallet_json(t):
    try:
        json.loads(t)
    except Exception:
        if looks_like_mnemonic(t):
            return True
        return False
    return any(k in t for k in LOOKFOR)

# ---- Phantom scheme ladder ----
def phantom_ladder(ek):
    """ek = encryptionKey JSON. Yields [(label, kdf, iters, scrypt)]"""
    kdf_name = str(ek.get('kdf', 'pbkdf2')).lower()
    it = ek.get('iterations')
    out = []
    if 'scrypt' in kdf_name:
        out.append(('scrypt N=4096 r=8 p=1 (publicly documented parameters)', 'scrypt', None, (4096, 8, 1)))
    if isinstance(it, int) and it > 0:
        out.append(('PBKDF2-SHA256 @%d (declared in vault)' % it, 'pbkdf2', it, None))
    else:
        for guess in (600000, 100000, 10000):   # common values when not declared
            out.append(('PBKDF2-SHA256 @%d (guess)' % guess, 'pbkdf2', guess, None))
    if 'scrypt' not in kdf_name:                # the declaration may be wrong; keep a fallback
        out.append(('scrypt N=4096 r=8 p=1 (fallback)', 'scrypt', None, (4096, 8, 1)))
    return out

def phantom_open_ek(ek, password):
    """Layer 1: password -> decrypt encryptionKey -> 32-byte intermediate key
    (None on failure). Note: the intermediate key is shared by ALL seeds, so a
    brute-force run should open the ek once per password and then try every
    seed with it, instead of re-deriving per seed."""
    salt = _decode_b58_field(ek.get('salt', ''))
    nonce = _decode_b58_field(ek.get('nonce', ''))
    enc = _decode_b58_field(ek.get('encrypted', ''))
    if not (salt and nonce and enc):
        return None
    for label, kdf, iters, scrypt in phantom_ladder(ek):
        if kdf == 'pbkdf2':
            key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iters, dklen=32)
        else:
            try:
                key = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=scrypt[0],
                                    r=scrypt[1], p=scrypt[2], dklen=32,
                                    maxmem=128 * scrypt[1] * scrypt[0] + (16 << 20))
            except Exception:
                continue
        mid = _secretbox_decrypt(key, nonce, enc)
        if mid is not None and len(mid) == 32:
            return mid
    return None

def phantom_open_seed(seed_obj, mids):
    """Layer 2: try to open a seed record with one or more intermediate keys;
    returns the plaintext JSON text or None"""
    s_salt = _decode_b58_field(seed_obj.get('salt', ''))
    s_nonce = _decode_b58_field(seed_obj.get('nonce', ''))
    s_enc = _decode_b58_field(seed_obj.get('encrypted', ''))
    if not (s_salt and s_nonce and s_enc) or not mids:
        return None
    ladder = phantom_ladder(seed_obj)
    for mid in mids:
        for sl, skdf, siters, sscrypt in ladder:
            if skdf == 'pbkdf2':
                dkey = hashlib.pbkdf2_hmac('sha256', mid, s_salt, siters, dklen=32)
            else:
                try:
                    dkey = hashlib.scrypt(mid, salt=s_salt, n=sscrypt[0], r=sscrypt[1],
                                          p=sscrypt[2], dklen=32,
                                          maxmem=128 * sscrypt[1] * sscrypt[0] + (16 << 20))
                except Exception:
                    continue
            pt = _secretbox_decrypt(dkey, s_nonce, s_enc)
            if pt is None:
                continue
            try:
                return pt.decode('utf-8')
            except UnicodeDecodeError:
                continue
    return None

def phantom_attempt(ek, seed_obj, password):
    """Single ek x single seed compatibility interface (self-test). Returns
    (intermediate key, plaintext text) on success"""
    mid = phantom_open_ek(ek, password)
    if mid is None:
        return None
    txt = phantom_open_seed(seed_obj, [mid])
    return (mid, txt) if txt is not None else None

def phantom_bundle_worker(eks, seeds, pwds):
    """A full attempt over one password chunk: for each password, first open
    all eks to obtain intermediate keys, then open all seeds with them.
    Returns [(password, seed_index, plaintext)]. Every seed a password can
    open is collected."""
    hits = []
    for pw in pwds:
        mids = []
        for ek in eks:
            mid = phantom_open_ek(ek, pw)
            if mid is not None:
                mids.append(mid)
        if not mids:
            continue
        for si, seed in enumerate(seeds):
            txt = phantom_open_seed(seed, mids)
            if txt is not None:
                hits.append((pw, si, txt))
    return hits

# ---- Class A (browser-passworder) scheme ladder ----
def build_encodings(norm, style, thorough):
    order = {'metamask': 'b64', 'phantom': 'b58', 'generic': 'b64'}.get(style, 'b64')
    def ranked(field):
        opts = _decode_field(field)
        return sorted(opts, key=lambda x: 0 if x[0] == order else 1)
    s_opts = ranked(norm['salt'])[:2]
    i_opts = ranked(norm['iv'])[:2]
    d_opts = ranked(norm['data'])[:2 if thorough else 1]
    combos = []
    for s in s_opts:
        for i in i_opts:
            for d in d_opts:
                combos.append((s[1], i[1], d[1]))
                if len(combos) >= 6:
                    return combos
    return combos

def build_ladder(norm, deep, scrypt_ok, trust_ext=False):
    it = norm['iterations']; ladder = []; seen = set()
    def add(label, kdf='pbkdf2', h='sha256', iters=10000, scrypt=None, cbc=False,
            cipher=None):
        key = (kdf, h, iters, scrypt, cbc, cipher)
        if key not in seen:
            seen.add(key)
            ladder.append({'label': label, 'kdf': kdf, 'hash': h,
                           'iters': iters, 'scrypt': scrypt, 'cbc': cbc,
                           'cipher': cipher})
    if norm['algo'] == 'SCRYPT' and norm['scrypt'] and scrypt_ok:
        add('scrypt%s (from keyMetadata)' % (norm['scrypt'],),
            kdf='scrypt', scrypt=norm['scrypt'])
    if it:                            # iterations declared in the vault take priority
        add('PBKDF2-SHA256 @%d (iterations from vault)' % it, iters=it)
        if not trust_ext:
            add('PBKDF2-SHA512 @%d' % it, h='sha512', iters=it)
    else:                             # unknown wallet: cover common parameters (all guesses, no sample guarantee)
        add('PBKDF2-SHA256 @10000 (MetaMask default)', iters=10000)
        add('PBKDF2-SHA512 @100000', h='sha512', iters=100000)
        add('PBKDF2-SHA256 @600000', iters=600000)
        add('PBKDF2-SHA256 @100000', iters=100000)
        add('PBKDF2-SHA256 @250000', iters=250000)
        add('PBKDF2-SHA256 @900000 (Trust unlock-parameter extension default)', iters=900000)
        add('PBKDF2-SHA512 @10000', h='sha512', iters=10000)
    if deep and scrypt_ok:
        add('scrypt N=131072 r=8 p=1 (browser-passworder SCRYPT)',
            kdf='scrypt', scrypt=(131072, 8, 1))
    ivd = _decode_field(norm.get('iv') or '')
    iv16 = bool(ivd) and bool(ivd[0][1]) and len(ivd[0][1]) == 16
    if trust_ext:
        # For trust:vault records that declare iterations, the GCM single
        # scheme is the empirically confirmed path; CBC needs a 16-byte iv,
        # so running CBC on a 12-byte GCM record is pure waste (~6x speedup)
        if it:
            if iv16:
                add('AES-256-CBC @%d (CBC only possible with iv=16B; structural validation, not authenticated)' % it,
                    iters=it, cbc=True)
        else:
            if scrypt_ok:
                add('scrypt(16384,8,4)+AES-128-CTR (documented Trust scheme; structural validation)',
                    kdf='scrypt', scrypt=(16384, 8, 4), cipher='ctr')
                add('scrypt(16384,8,4)+AES-CBC (structural validation, not authenticated)',
                    kdf='scrypt', scrypt=(16384, 8, 4), cbc=True)
            if _TRUST_ITERS and it != _TRUST_ITERS:
                add('PBKDF2-SHA256 @%d (iterations from the parameter record)' % _TRUST_ITERS, iters=_TRUST_ITERS)
    else:
        if not it:
            add('AES-256-CBC @10000 (very old vault; structural validation, not authenticated)', iters=10000, cbc=True)
        elif iv16:
            add('AES-256-CBC @%d (structural validation, not authenticated)' % it, iters=it, cbc=True)
    return ladder

# ---- probe: scheme-space search for "password known, scheme unknown" ----
PROBE_PW_LIMIT = 200          # max passwords for probe (schemes x passwords; pin the scheme first with a known-correct password, then run the full dictionary)

def probe_schemes(norm):
    """Systematically enumerate encoding x KDF x cipher variants. Ordered by
    likelihood, bounded (a few hundred schemes)."""
    s_opts = _decode_field(norm['salt'])
    i_opts = _decode_field(norm['iv'])
    d_opts = _decode_field(norm['data'])
    if not (s_opts and i_opts and d_opts):
        return []
    combos = [(s[1], i[1], d[1]) for s in s_opts for i in i_opts for d in d_opts]
    combos = combos[:6]
    it = norm['iterations']
    kdfs = []
    def K(label, heavy, **kw):
        kdfs.append((label, heavy, kw))
    if it:
        K('PBKDF2-SHA256 @%d' % it, True, kdf='pbkdf2', hash='sha256', iters=it)
        K('PBKDF2-SHA512 @%d' % it, True, kdf='pbkdf2', hash='sha512', iters=it)
        K('PBKDF2-SHA1 @%d' % it, True, kdf='pbkdf2', hash='sha1', iters=it)
        K('PBKDF2-SHA256 @%d keylen=16 (AES-128)' % it, True,
          kdf='pbkdf2', hash='sha256', iters=it, keylen=16)
    K('PBKDF2-SHA256 @10000', False, kdf='pbkdf2', hash='sha256', iters=10000)
    K('PBKDF2-SHA512 @10000', False, kdf='pbkdf2', hash='sha512', iters=10000)
    K('PBKDF2-SHA256 @2048 (very old default)', False, kdf='pbkdf2', hash='sha256', iters=2048)
    K('PBKDF2-SHA256 @4096 (old default)', False, kdf='pbkdf2', hash='sha256', iters=4096)
    K('EVP_BytesToKey-MD5 (OpenSSL style)', False, kdf='evp', hash='md5', iters=None)
    K('SHA256(password+salt) as direct key', False, kdf='direct', hash='sha256', iters=None)
    K('SHA256(salt+password) as direct key', False, kdf='direct', hash='sha256', iters=None,
      direct_rev=True)
    K('SHA512(password+salt) as direct key', False, kdf='direct', hash='sha512', iters=None)
    K('scrypt N=4096 r=8 p=1', False, kdf='scrypt', hash='sha256', iters=None,
      scrypt=(4096, 8, 1))
    K('PBKDF2-SHA256 @900000 (Trust common)', True, kdf='pbkdf2', hash='sha256', iters=900000)
    K('PBKDF2-SHA512 @900000', True, kdf='pbkdf2', hash='sha512', iters=900000)
    K('PBKDF2-SHA256 @600000 (MetaMask current)', True, kdf='pbkdf2', hash='sha256', iters=600000)
    K('PBKDF2-SHA256 @100000', True, kdf='pbkdf2', hash='sha256', iters=100000)
    K('scrypt N=16384 r=8 p=1', True, kdf='scrypt', hash='sha256', iters=None,
      scrypt=(16384, 8, 1))
    # cipher variants: standard GCM / GCM-nonce12 / GCM tag-first / GCM tag
    # offset / CBC / CTR / openssl format / SecretBox
    light = [('gcm', {}),
             ('gcm', {'nonce_len': 12}),
             ('gcm', {'tag_first': True}),
             ('gcm', {'tag_skip': 1}),
             ('gcm', {'tag_skip': 2}),
             ('cbc', {}),
             ('ctr', {}),
             ('openssl_cbc', {}),
             ('box', {})]
    if HAVE_CRYPTOGRAPHY:
        light.append(('chacha', {}))
    heavy = [('gcm', {}), ('gcm', {'tag_first': True}),
             ('gcm', {'tag_skip': 1}), ('cbc', {})]
    seen = set(); schemes = []
    disp_map = {'gcm': 'GCM', 'cbc': 'CBC(structural validation)', 'ctr': 'CTR(structural validation)',
                'openssl_cbc': 'OpenSSL-SaltedCBC(structural validation)',
                'box': 'SecretBox', 'chacha': 'ChaCha20-Poly1305'}
    def run_set(heavy_kdfs, ciphers):
        for label, is_heavy, kw in kdfs:
            if is_heavy != heavy_kdfs:
                continue
            for cname, cx in ciphers:
                disp = disp_map.get(cname, 'GCM variant')
                if cx.get('nonce_len') == 12:
                    disp += '-nonce12'
                if cx.get('tag_first'):
                    disp += '-tag-first'
                if cx.get('tag_skip'):
                    disp += '-first %d bytes are a version prefix' % cx['tag_skip']
                for salt, iv, data in combos:
                    sc = {'label': '%s + %s' % (label, disp),
                          'kdf': kw.get('kdf', 'pbkdf2'), 'hash': kw.get('hash', 'sha256'),
                          'iters': kw.get('iters'), 'scrypt': kw.get('scrypt'),
                          'cbc': cname == 'cbc',
                          'cipher': cname, 'salt': salt, 'iv': iv, 'data': data}
                    for xk in ('keylen', 'direct_rev'):
                        if kw.get(xk) is not None:
                            sc[xk] = kw[xk]
                    sc.update(cx)
                    k = tuple(sorted((a, str(b)) for a, b in sc.items() if a != 'label'))
                    if k not in seen:
                        seen.add(k)
                        schemes.append(sc)
    run_set(False, light)      # cheap KDFs x all cipher variants first
    run_set(True, heavy)       # expensive KDFs (declared iterations / big-N scrypt) x high-probability ciphers
    if len(schemes) > 800:
        schemes = schemes[:800]
    return schemes

_KEY_CACHE = {}
def _ctr_xor(key, iv16, data):
    """Pure-Python AES-CTR (unauthenticated; a hit must pass JSON structural validation)"""
    ex = _expand_key(key)
    out = bytearray()
    base = int.from_bytes(iv16, 'big')
    for i in range(0, len(data), 16):
        blk = ((base + (i // 16)) % (1 << 128)).to_bytes(16, 'big')
        ks = _enc_block(ex, blk)
        out.extend(a ^ b for a, b in zip(data[i:i + 16], ks))
    return bytes(out)

# ---- Keccak-256 (the mac hash of the Ethereum V3 keystore; note: not
#      SHA3-256 - the padding differs) ----
_KEC_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008)
_KEC_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61),
            (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_MASK64 = (1 << 64) - 1

def _keccak_f(A):
    for rc in _KEC_RC:
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ ((C[(x + 1) % 5] << 1 | C[(x + 1) % 5] >> 63) & _MASK64)
             for x in range(5)]
        for x in range(5):
            for y in range(5):
                A[x][y] ^= D[x]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = _KEC_ROT[x][y]
                v = A[x][y]
                B[y][(2 * x + 3 * y) % 5] = ((v << r) | (v >> (64 - r))) & _MASK64
        for x in range(5):
            for y in range(5):
                A[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) & _MASK64
        A[0][0] ^= rc
    return A

def _keccak256(data):
    rate = 136
    A = [[0] * 5 for _ in range(5)]
    padded = bytearray(data)
    padded.append(0x01)                              # Keccak padding (unlike SHA3's 0x06)
    while len(padded) % rate:
        padded.append(0x00)
    padded[-1] |= 0x80
    for off in range(0, len(padded), rate):
        blk = padded[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            A[x][y] ^= int.from_bytes(blk[8 * i:8 * i + 8], 'little')
        _keccak_f(A)
    out = b''
    for i in range(4):                               # 32 bytes = the first 4 lanes
        out += A[i % 5][i // 5].to_bytes(8, 'little')
    return out[:32]

# ---- Trust current V3 keystore (wallet-core StoredKey: PBKDF2/AES-CTR/keccak-mac) ----
_V3_KEY_CACHE = {}
_TRUST_PRE_CACHE = {}

def trust_unlock_candidates(password, tsalt, iters):
    """Trust extension unlock-key derivation candidates:
    '0x' + hex(PBKDF2-SHA512(password, parameter-record salt, iterations, dklen)).
    dklen = 512 bytes: the algorithm used by the real extension (a 512-byte
              pre-derived secret is required by current builds);
    dklen = 64 bytes: an older assumption kept for compatibility (other
              extension versions may differ);
    iterations = the value in the trust:pbkdf2 parameter record, and 20000
    (the reference implementation's built-in default).
    Which one is real is not guessed - the V3 record's keccak-mac decides
    on the spot."""
    pw = password.encode('utf-8') if isinstance(password, str) else password
    its = []
    for it in (int(iters) if iters else None, 20000):
        if it and it > 0 and it not in its:
            its.append(it)
    out = []
    for dklen in (512, 64):
        for it in its:
            ck = (pw, tsalt, it, dklen)
            v = _TRUST_PRE_CACHE.get(ck)
            if v is None:
                v = '0x' + hashlib.pbkdf2_hmac('sha512', pw, tsalt, it,
                                               dklen=dklen).hex()
                if len(_TRUST_PRE_CACHE) > 256:
                    _TRUST_PRE_CACHE.clear()
                _TRUST_PRE_CACHE[ck] = v
            out.append(v)
    return out

def _v3_attempt(sc, password):
    """Unified V3/ethers keystore attempt:
    secret candidates (documented order: derived unlock key -> raw password ->
    legacy hash) -> the record's own KDF (scrypt/PBKDF2) -> AES-128/192/256-
    CTR/CBC -> keccak-mac authentication.
    ethers-family extension (OKX/Bitget/Binance/Coinbase - verified against
    the official CRX source):
      - dklen candidates = declared value + 64 + 32 (the OKX/Coinbase source
        calls scrypt with 64 while the JSON declares 32 - all are tried, the
        mac decides)
      - mac slice candidates = keccak256(key[16:36]+ct) (ethers) and
        keccak256(key[16:]+ct) (Trust; equivalent when dklen=32)
    Records without a mac (bare records etc.) degrade to CTR + JSON
    structural validation, labeled honestly as unauthenticated."""
    kb = sc.get('key_bytes', 16)
    iv = sc['iv']; ct = sc['data']; mac = sc.get('mac')
    v3salt = sc['salt']
    c = sc.get('v3_c')
    pw = password.encode('utf-8') if isinstance(password, str) else password
    cands = []
    ts = sc.get('trust_salt')
    if ts:
        cands.extend(trust_unlock_candidates(password, ts, sc.get('unlock_iters')))
    cands.append(password)
    legacy = _keccak256(pw).hex()
    if legacy not in cands:
        cands.append(legacy)
    use_cbc = str(sc.get('v3_cipher') or '').endswith('-cbc')
    declared = sc.get('dklen') or 32
    dk_cands = [declared]
    if mac is not None:
        for d in (64, 32):
            if 16 <= d <= 64 and d not in dk_cands:
                dk_cands.append(d)
    for sec in cands:
        skb = sec.encode('utf-8') if isinstance(sec, str) else sec
        for dklen in dk_cands:
            ck = (skb, v3salt, c, sc.get('kdf'), dklen, sc.get('scrypt'))
            key = _V3_KEY_CACHE.get(ck)
            if key is None:
                try:
                    if sc.get('kdf') == 'scrypt':
                        n, r, p = c
                        key = hashlib.scrypt(skb, salt=v3salt, n=n, r=r, p=p,
                                             dklen=dklen, maxmem=128 * r * n + (16 << 20))
                    else:
                        key = hashlib.pbkdf2_hmac('sha256', skb, v3salt, c, dklen=dklen)
                except Exception:
                    return None
                if len(_V3_KEY_CACHE) > 512:
                    _V3_KEY_CACHE.clear()
                _V3_KEY_CACHE[ck] = key
            if mac is not None:
                ok = (_keccak256(key[16:36] + ct) == mac
                      or (len(key) > 36 and _keccak256(key[16:] + ct) == mac))
                if not ok:
                    continue
            if use_cbc:
                pt = _cbc_decrypt(key[:kb], iv[:16].ljust(16, b'\0'), ct)
                if pt is None:
                    continue
            else:
                pt = _ctr_xor(key[:kb], iv[:16].ljust(16, b'\0'), ct)
            try:
                t = pt.decode('utf-8')
            except UnicodeDecodeError:
                continue
            if mac is None and not _looks_like_wallet_json(t):
                continue
            return t
    return None


def attempt(scheme, password):
    if scheme.get('cipher') == 'v3':
        return _v3_attempt(scheme, password)
    ck = (scheme['kdf'], scheme['hash'], scheme['iters'], scheme['scrypt'],
          scheme.get('keylen', 32), scheme.get('direct_rev', False),
          scheme['salt'], password)
    key = _KEY_CACHE.get(ck)
    if key is None:
        try:
            key = derive_key(scheme, password)
        except Exception:
            return None
        if len(_KEY_CACHE) > 4096:
            _KEY_CACHE.clear()
        _KEY_CACHE[ck] = key
    cipher = scheme.get('cipher') or ('cbc' if scheme.get('cbc') else 'gcm')
    data = scheme['data']; iv = scheme['iv']
    if cipher == 'openssl_cbc':                    # classic 'openssl enc' format
        if data[:8] != b'Salted__':
            return None
        kv = _evp_bytestokey(password.encode('utf-8') if isinstance(password, str)
                             else password, data[8:16], 48)
        pt = _cbc_decrypt(kv[:32], kv[32:48], data[16:])
        if pt is None:
            return None
        t = pt.decode('utf-8', 'replace')
        return t if _looks_like_wallet_json(t) else None
    skip = scheme.get('tag_skip', 0)
    if skip:
        data = data[skip:]
    if cipher == 'gcm':
        if scheme.get('tag_first'):                # tag||ct order variant
            if len(data) < 16:
                return None
            data = data[16:] + data[:16]
        nl = scheme.get('nonce_len')
        if nl and len(iv) > nl:
            iv = iv[:nl]
        pt = _gcm_decrypt(key, iv, data)
        if pt is None:
            return None
        try:
            return pt.decode('utf-8')
        except UnicodeDecodeError:
            return None
    if cipher == 'cbc':
        pt = _cbc_decrypt(key, iv, data)
        if pt is None:
            return None
        t = pt.decode('utf-8', 'replace')
        return t if _looks_like_wallet_json(t) else None
    if cipher == 'ctr':
        iv16 = iv[:16].ljust(16, b'\0')
        pt = _ctr_xor(key, iv16, data)
        t = pt.decode('utf-8', 'replace')
        return t if _looks_like_wallet_json(t) else None
    if cipher == 'chacha':
        if not HAVE_CRYPTOGRAPHY:
            return None
        try:
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
            pt = ChaCha20Poly1305(key).decrypt(iv[:12], data, None)
        except Exception:
            return None
        try:
            return pt.decode('utf-8')
        except UnicodeDecodeError:
            return None
    if cipher == 'box':                            # NaCl SecretBox (nonce = the iv field)
        pt = _secretbox_decrypt(key, iv[:24].ljust(24, b'\0'), data)
        if pt is None:
            return None
        try:
            return pt.decode('utf-8')
        except UnicodeDecodeError:
            return None
    return None

def _worker_task(task):
    kind, payload, pwds = task
    if kind == 'a_vault':
        scheme = payload
        for pw in pwds:
            r = attempt(scheme, pw)
            if r is not None:
                return ('a_vault', [(pw, 0, scheme['label'], r)])
    elif kind == 'phantom_bundle':
        eks, seeds = payload
        hits = phantom_bundle_worker(eks, seeds, pwds)
        if hits:
            return ('phantom_bundle',
                    [(pw, si, 'two-layer SecretBox (authenticated)', txt) for pw, si, txt in hits])
    return None

# ==============================================================================
# Part 8: Environment detection / browser discovery / file scanning
# ==============================================================================
def browser_roots():
    p = sys.platform
    if p == 'win32':
        local = os.environ.get('LOCALAPPDATA') or os.path.join(
            os.path.expanduser('~'), 'AppData', 'Local')
        roam = os.environ.get('APPDATA') or os.path.join(
            os.path.expanduser('~'), 'AppData', 'Roaming')
        return [('Chrome', os.path.join(local, r'Google\Chrome\User Data')),
                ('Edge', os.path.join(local, r'Microsoft\Edge\User Data')),
                ('Brave', os.path.join(local, r'BraveSoftware\Brave-Browser\User Data')),
                ('Chromium', os.path.join(local, r'Chromium\User Data')),
                ('Vivaldi', os.path.join(local, r'Vivaldi\User Data')),
                ('Opera', os.path.join(roam, 'Opera Software'))]
    if p == 'darwin':
        base = os.path.expanduser('~/Library/Application Support')
        return [('Chrome', base + '/Google/Chrome'),
                ('Edge', base + '/Microsoft Edge'),
                ('Brave', base + '/BraveSoftware/Brave-Browser'),
                ('Chromium', base + '/Chromium'),
                ('Vivaldi', base + '/Vivaldi'),
                ('Opera', base + '/com.operasoftware.Opera')]
    home = os.path.expanduser('~/.config')
    return [('Chrome', home + '/google-chrome'),
            ('Chrome-Beta', home + '/google-chrome-beta'),
            ('Chromium', home + '/chromium'),
            ('Edge', home + '/microsoft-edge'),
            ('Brave', home + '/BraveSoftware/Brave-Browser'),
            ('Vivaldi', home + '/vivaldi'),
            ('Opera', home + '/opera'),
            ('Firefox', home + '/firefox')]

def firefox_profiles(root):
    """root = a Firefox user directory: find profiles.ini or list the profile
    directories directly"""
    out = []
    ini = os.path.join(root, 'profiles.ini')
    if os.path.isfile(ini):
        try:
            import configparser
            cp = configparser.ConfigParser()
            cp.read(ini)
            for sec in cp.sections():
                if sec.lower().startswith('profile'):
                    d = dict(cp[sec])
                    path = d.get('path', '')
                    if d.get('isrelative', '1') == '1':
                        path = os.path.join(root, path)
                    if path and os.path.isdir(path):
                        out.append(path)
        except Exception:
            pass
    if not out:
        try:
            for sub in os.listdir(root):
                d = os.path.join(root, sub)
                if os.path.isdir(d) and (sub.endswith('.default') or sub.endswith('.default-release')
                                         or 'default' in sub):
                    out.append(d)
        except Exception:
            pass
    return out

def find_leveldb_dirs(root, wallet_filter):
    hits = []
    def add_profile(profile, label):
        for sub, stor in (('Local Extension Settings', 'chrome.storage.local'),
                          ('Sync Extension Settings', 'chrome.storage.sync')):
            les = os.path.join(profile, sub)
            if not os.path.isdir(les):
                continue
            for ext_id in os.listdir(les):
                d = os.path.join(les, ext_id)
                if not os.path.isdir(d):
                    continue
                name, style = WALLETS.get(ext_id, ('unknown extension ' + ext_id[:10] + '…', 'unknown'))
                if wallet_filter and wallet_filter not in name.lower():
                    continue
                hits.append({'wallet': name, 'style': style, 'browser': label,
                             'profile': os.path.basename(profile),
                             'storage': stor, 'dir': d})
        ls = os.path.join(profile, 'Local Storage', 'leveldb')
        if os.path.isdir(ls):
            if not wallet_filter or any(wallet_filter in w.lower() for w, _ in WALLETS.values()):
                hits.append({'wallet': '(shared localStorage)', 'style': None,
                             'browser': label, 'profile': os.path.basename(profile),
                             'storage': 'localStorage', 'dir': ls})
        idb = os.path.join(profile, 'IndexedDB')
        if os.path.isdir(idb):
            for entry in os.listdir(idb):
                if entry.startswith('chrome-extension_') and entry.endswith('.indexeddb.leveldb'):
                    ext_id = entry[len('chrome-extension_'):-len('_0.indexeddb.leveldb')]
                    name, style = WALLETS.get(ext_id, ('unknown extension ' + ext_id[:10] + '…', 'unknown'))
                    if wallet_filter and wallet_filter not in name.lower():
                        continue
                    hits.append({'wallet': name, 'style': style, 'browser': label,
                                 'profile': os.path.basename(profile),
                                 'storage': 'IndexedDB', 'dir': os.path.join(idb, entry)})
    def add_firefox(profile, label):
        bed = os.path.join(profile, 'browser-extension-data')
        if not os.path.isdir(bed):
            return
        ff_map = {                      # Firefox extension directory names (XPI ids, not Chrome IDs)
            'phantom-extension@phn.io': ('Phantom', 'phantom'),
            '{8fc137de-7a90-4a5f-9c58-1e7823d5f797}': ('Phantom (legacy)', 'phantom'),
        }
        for entry in os.listdir(bed):
            d = os.path.join(bed, entry)
            if not os.path.isdir(d):
                continue
            name, style = ff_map.get(entry, ('Firefox extension ' + entry[:16] + '…', 'unknown'))
            if wallet_filter and wallet_filter not in name.lower():
                continue
            hits.append({'wallet': name, 'style': style, 'browser': label,
                         'profile': os.path.basename(profile),
                         'storage': 'browser-extension-data', 'dir': d})
    roots = browser_roots()
    if root:                                        # --path manual override: scan only it
        roots = [('manual path', root)]
    for label, r in roots:
        if not os.path.isdir(r):
            continue
        # --path pointing directly at a Firefox profile directory
        # (containing browser-extension-data)
        if os.path.isdir(os.path.join(r, 'browser-extension-data')):
            add_firefox(r, label)
            continue
        try:
            subs = os.listdir(r)
        except Exception:
            continue
        if label == 'Firefox':
            for prof in firefox_profiles(r):
                add_firefox(prof, label)
            continue
        add_profile(r, label)
        for sub in subs:
            prof = os.path.join(r, sub)
            if os.path.isdir(prof) and any(os.path.isdir(os.path.join(prof, x)) for x in
                                           ('Local Extension Settings', 'Sync Extension Settings',
                                            'Local Storage', 'IndexedDB')):
                add_profile(prof, label)
    return hits

def file_chunks(path):
    """One file -> [(key_text, blob)]: .log goes through the log parser,
    .ldb/.sst through the SSTable parser; anything else (json/js/whatever)
    falls back to UTF-8/UTF-16 text scanning. --file mode and directory
    scanning share this function, so .ldb is parsed at every entry point."""
    fn = os.path.basename(path)
    out = []
    try:
        if os.path.getsize(path) > 200 * 1024 * 1024:
            return out, ['file over 200MB, skipped']
        with open(path, 'rb') as f:
            data = f.read()
    except Exception as e:
        return out, ['cannot read %s (%s)' % (path, e)]
    msgs = []
    if fn.endswith('.log') and re.fullmatch(r'\d+\.log', fn):
        recs = list(iter_log_records_v2(data, msgs, fn))
        if recs:
            final = {}
            for rec in recs:
                for k, v in parse_writebatch(rec):
                    kk = k.decode('utf-8', 'ignore')
                    if v:
                        final[kk] = v          # repeated writes to one key: keep only the final state
                    else:
                        final.pop(kk, None)    # deletion record: final state = absent
            for kk, v in final.items():
                out.append((kk, v))
            out.append(('', data))
        else:
            out.append(('', data))
            msgs.append('log parsing yielded no records; fell back to raw scanning')
    elif fn.endswith(('.ldb', '.sst')):
        blocks = list(iter_ldb_blocks(data))
        if blocks:
            for blk in blocks:
                for k, v in _iter_block_entries(blk):   # keys/values attributed per block entry
                    out.append((k.decode('utf-8', 'ignore'), v))
            out.append(('', b''))                        # placeholder: raw block text fallback below
            for blk in blocks:
                out.append(('', blk))
        else:
            out.append(('', data))
            msgs.append('SSTable parsing failed; fell back to raw scanning (bad magic or corrupted)')
    else:
        out.append(('', data))
    return out, msgs

def scan_dir(target, results):
    d = target['dir']
    files = []
    for fn in sorted(os.listdir(d)):
        if re.fullmatch(r'\d+\.(log|ldb|sst)', fn):
            files.append(fn)
        elif fn in ('storage.js', 'storage.js.backing') or fn.endswith('.json') or fn.endswith('.js'):
            files.append(fn)
    for fn in files:
        chunks, msgs = file_chunks(os.path.join(d, fn))
        for msg in msgs:
            print('    [note] %s: %s' % (fn, msg))
        for key_text, blob in chunks:
            if not blob and not key_text:
                continue
            ingest_chunk(target, fn, key_text, blob, results)

def ingest_chunk(target, fn, key_text, blob, results):
    ctx = key_text or ''
    if ctx and ctx in _LDB_TOMBSTONES:
        return
    texts = [blob.decode('utf-8', 'ignore'),
             blob.decode('utf-16-le', 'ignore')]
    for t in set(texts):
        if not t:
            continue
        found, phantom_pairs, cleartext = extract_vaults_from_text(t, ctx)
        for trip, norm in found.items():
            wallet = target['wallet']
            if wallet.startswith('(shared'):
                for eid, (nm, _) in WALLETS.items():
                    if eid in ctx:
                        wallet = nm; break
            style = target['style']
            if style is None or style == 'unknown':
                for eid, (nm, st) in WALLETS.items():
                    if eid in ctx:
                        style = st; break
            if 'bitget_token' in norm:
                _me = re.search(r'[a-p]{32}', (target.get('dir') or ''))
                if _me:
                    norm['bitget_token']['ext_id'] = _me.group(0)
            results.append({'wallet': wallet, 'style': style or 'unknown',
                            'browser': target['browser'], 'profile': target['profile'],
                            'storage': target['storage'], 'file': fn, 'key': key_text[:60],
                            'norm': norm})
        for p in phantom_pairs:
            style = target['style'] or 'phantom'
            if style == 'unknown' or style is None:
                style = 'phantom'
            results.append({'wallet': target['wallet'], 'style': 'phantom',
                            'browser': target['browser'], 'profile': target['profile'],
                            'storage': target['storage'], 'file': fn, 'key': key_text[:60],
                            'norm': {'phantom': p}})
        for phrase in cleartext:
            results.append({'wallet': target['wallet'], 'style': None,
                            'browser': target['browser'], 'profile': target['profile'],
                            'storage': target['storage'], 'file': fn, 'key': key_text[:60],
                            'norm': {'cleartext': phrase}})

# ==============================================================================
# Part 9: Plaintext result processing
# ==============================================================================
_PUBKEY_KEYS = ('publickey', 'pubkey', 'public_key', 'address')
_PRIVKEY_KEYS = ('privatekey', 'privkey', 'private_key', 'secretkey', 'secret_key')
_MNEMONIC_KEYS = ('mnemonic', 'seedphrase', 'phrase', 'seed')

def _classify_key_bytes(raw, type_hint=''):
    """32/64-byte private key -> (privates [(label, text)], publics [(label, text)])"""
    privs, pubs = [], []
    th = (type_hint or '').lower()
    if len(raw) == 64:
        privs.append(('Solana full key (base58, first 32 + last 32 bytes)', b58encode(raw)))
        pubs.append(('Solana public key (base58, last 32 bytes of the key)', b58encode(raw[32:])))
    elif len(raw) == 32:
        if 'secp' in th or 'eth' in th or 'evm' in th:
            privs.append(('EVM private key (hex)', '0x' + raw.hex()))
        else:
            privs.append(('private key (base58)', b58encode(raw)))
            privs.append(('private key (hex)', '0x' + raw.hex()))
    elif 16 <= len(raw) <= 66:
        privs.append(('private key (hex)', raw.hex()))
    return privs, pubs

def _hex_material(s):
    """Bare hex string -> (label, value) or None. The value is kept verbatim
    (with or without 0x). 62-char forms (= 31 bytes) occur when the private
    key's leading byte is zero (hex drops the leading zero), so we must
    accept every even length in 40..66: 40 chars = an EVM-address shape;
    62/64 chars = a 31/32-byte key; other even lengths = other key
    material."""
    t = (s or '').strip()
    if not t:
        return None
    core = t[2:] if t[:2] == '0x' else t
    if not re.fullmatch(r'[0-9a-fA-F]+', core) or len(core) % 2 \
            or not (40 <= len(core) <= 66):
        return None
    if len(core) == 40:
        return ('40-char hex string (EVM-address shape; for manual cross-checking)', t)
    if len(core) in (62, 64):
        return ('%d-char hex key (%d bytes; Ronin internal key, likely the password of the main vault)'
                % (len(core), len(core) // 2), t)
    return ('%d-char hex key material (%d bytes)' % (len(core), len(core) // 2), t)

def _extract_materials_inner(text):
    """Extract from a plaintext: (mnemonic list, publics [(label, value)],
    privates [(label, value)], notes list). Results go to the result file
    only, never to the terminal."""
    mns, pubs, privs, notes = [], [], [], []
    hm = None
    obj = None
    try:
        obj = json.loads(text)
    except Exception:
        obj = None
    if isinstance(obj, str):
        # Chrome double serialization: the plaintext is "JSON wrapped in a
        # JSON string" - peel the extra layer before extracting, or records
        # like the Ronin wallet-storage-key would be misreported as
        # containing no key material
        inner = _json_deep(obj)
        if inner is not None:
            obj = inner
    if obj is None:
        hm = _hex_material(text)                 # bare hex text (not JSON)
        if hm:
            privs.append(hm)
            notes.append('The whole plaintext is a hex key string, not JSON - captured as key '
                         'material and automatically chained as a candidate password for the '
                         'other unresolved vaults')
        elif looks_like_mnemonic(text):
            mns.append(text.strip())
        return mns, pubs, privs, notes
    if isinstance(obj, str):
        # still a string after peeling: the shape of a bare-hex passcode record
        hm = _hex_material(obj)
        if hm:
            privs.append(hm)
            notes.append('This record is the wallet internal encryption key (hex), no mnemonic; '
                         'it is very likely the real password of the wallet-storage-key main '
                         'vault - automatically chained as a candidate password')
        elif looks_like_mnemonic(obj):
            mns.append(obj.strip())
        return mns, pubs, privs, notes
    def walk(o, th=''):
        if isinstance(o, dict):
            th2 = str(o.get('type') or o.get('curve') or th)
            for k, v in o.items():
                kl = k.lower()
                if kl in _MNEMONIC_KEYS and isinstance(v, str) and v.strip() \
                        and looks_like_mnemonic(v):
                    mns.append(v)
                elif kl in _PRIVKEY_KEYS and isinstance(v, dict) \
                        and isinstance(v.get('data'), list) \
                        and v['data'] and all(isinstance(x, int) for x in v['data']):
                    p2, b2 = _classify_key_bytes(bytes(v['data']),
                                                 str(v.get('type') or th2))
                    privs.extend(p2); pubs.extend(b2)
                elif isinstance(v, list) and v and all(isinstance(x, int) for x in v):
                    if kl in _PRIVKEY_KEYS and len(v) in (16, 32, 64):
                        p2, b2 = _classify_key_bytes(bytes(v), th2)
                        privs.extend(p2); pubs.extend(b2)
                    elif kl in _MNEMONIC_KEYS:
                        try:
                            s = bytes(v).decode('utf-8')
                            if looks_like_mnemonic(s):
                                mns.append(s)
                        except UnicodeDecodeError:
                            pass
                    elif kl == 'entropy' and 16 <= len(v) <= 64:
                        mn = mnemonic_from_entropy(bytes(v))
                        if mn:
                            mns.append(mn)
                elif isinstance(v, str) and v.strip():
                    if kl in _MNEMONIC_KEYS:
                        if looks_like_mnemonic(v):
                            mns.append(v)
                    elif kl in _PRIVKEY_KEYS and 40 <= len(v) <= 140:
                        privs.append(('private key (raw string)', v))
                    elif kl in _PUBKEY_KEYS and 20 <= len(v) <= 100:
                        pubs.append(('public key / address', v))
                    else:
                        walk(v, th2)
                else:
                    walk(v, th2)
        elif isinstance(o, list):
            for x in o:
                walk(x, th)
    walk(obj)
    if isinstance(obj, dict):
        # Phantom entropy dict form: {"entropy":{"0":173,...}}
        ent = obj.get('entropy')
        if isinstance(ent, dict) and ent:
            try:
                eb = bytes(int(ent[k]) for k in sorted(ent.keys(), key=lambda x: int(x)))
                mn = mnemonic_from_entropy(eb)
                if mn:
                    mns.append(mn)
            except Exception:
                pass
        # Solana privateKey {data:[...], type:...} top-level form
        pk = obj.get('privateKey')
        if isinstance(pk, dict) and isinstance(pk.get('data'), list) \
                and pk['data'] and all(isinstance(x, int) for x in pk['data']):
            p2, b2 = _classify_key_bytes(bytes(pk['data']),
                                         str(pk.get('type') or obj.get('type') or ''))
            privs.extend(p2); pubs.extend(b2)
        # Phantom auth2 signing key pair (ephemeral signer; not a mnemonic - labeled honestly)
        if obj.get('type') == 'ephemeral' or ('secretKey' in obj and 'publicKey' in obj):
            if isinstance(obj.get('secretKey'), str):
                privs.append(('auth2 signing private key (base58)', obj['secretKey']))
            if isinstance(obj.get('publicKey'), str):
                pubs.append(('auth2 signing public key (base58)', obj['publicKey']))
            notes.append('This record is a Phantom internal signing key pair (auth2) and does '
                         'not contain a recovery phrase')
    if not (mns or pubs or privs):
        # Fallback for unknown formats: scan the raw text for runs of
        # "12/15/18/21/24 consecutive BIP39 words"
        run = []
        for w in re.findall(r'[a-z]+', text.lower()):
            if w in _B39_SET:
                run.append(w)
            else:
                if len(run) in (12, 15, 18, 21, 24):
                    mns.append(' '.join(run))
                run = []
        if len(run) in (12, 15, 18, 21, 24):
            mns.append(' '.join(run))
    def dd(seq):
        seen = set(); out = []
        for x in seq:
            k = x if isinstance(x, str) else x[1]
            if k not in seen:
                seen.add(k); out.append(x)
        return out
    return dd(mns), dd(pubs), dd(privs), notes

def extract_mnemonics(text):
    """Compatibility interface: return mnemonics only"""
    mns, _, _, _ = extract_materials(text)
    return mns

def _chain_candidates(plain):
    """Chained password candidates: extract strings from one decrypted
    plaintext that "can serve as the password of another vault". Typical
    case: a passcode record decrypts to a 31/32-byte hex string - that is the
    real encryption password of the main wallet-storage-key vault, not the
    human password the user typed. Only even-length (40..66 chars) hex
    (optionally 0x-prefixed) and short spaceless tokens are collected; no
    mnemonics or long sentences."""
    out = []
    def push(s):
        s = (s or '').strip().strip('"').strip("'")
        if not s or len(s) > 210 or ' ' in s:
            return
        core = s[2:] if s[:2] == '0x' else s
        if re.fullmatch(r'[0-9a-fA-F]+', core) and len(core) % 2 == 0 \
                and 40 <= len(core) <= 66:
            out.extend([core, s] if s != core else [core])
    t = plain.strip()
    if len(t) <= 220:
        push(t)
    for m in re.findall(r'0x[0-9a-fA-F]{40,66}|[0-9a-fA-F]{40,66}', plain)[:8]:
        push(m)
    return list(dict.fromkeys(out))

def save_text(path, text):
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

def _json_default(o):
    """bytes/bytearray -> hex string: keeps every JSON diagnostics export
    crash-free when a record holds binary fields (e.g. the Coinbase salt/iv
    record is kept as raw bytes in memory for speed)"""
    if isinstance(o, (bytes, bytearray)):
        return o.hex()
    return repr(o)

# ==============================================================================
# Part 10: Self-test - standard vectors + synthetic-sample end-to-end
# decryption assertions (no files are modified)
# ==============================================================================
def self_test():
    errs = []
    if not __debug__:
        return ['self-test disabled by -O / PYTHONOPTIMIZE; re-run without optimization flags']
    # --- AES / GCM / CBC (standard vectors) ---
    try:
        assert _enc_block(_expand_key(bytes(range(16))),
                          bytes.fromhex('00112233445566778899aabbccddeeff')) \
               == bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
        assert _enc_block(_expand_key(bytes(range(32))),
                          bytes.fromhex('00112233445566778899aabbccddeeff')) \
               == bytes.fromhex('8ea2b7ca516745bfeafc49904b496089')
    except Exception as e:
        errs.append('AES core: %r' % e)
    try:
        _, t1 = _gcm_encrypt(bytes(16), bytes(12), b'')
        assert t1 == bytes.fromhex('58e2fccefa7e3061367f1d57a4e7455a')
        c2, t2 = _gcm_encrypt(bytes(16), bytes(12), bytes(16))
        assert c2 == bytes.fromhex('0388dace60b6a392f328c2b971b2fe78')
        assert t2 == bytes.fromhex('ab6e47d42cec13bdf53a67b21257bddf')
        msg = b'wallet-recover-selftest' * 3
        c, t = _gcm_encrypt(bytes(range(32)), bytes(16), msg)
        assert _gcm_decrypt(bytes(range(32)), bytes(16), c + t) == msg
        bad = bytearray(c + t); bad[-1] ^= 1
        assert _gcm_decrypt(bytes(range(32)), bytes(16), bytes(bad)) is None
    except Exception as e:
        errs.append('GCM: %r' % e)
    try:
        ct = bytes.fromhex('265c6c2548555838c5fab3b6887803c8d2d01700caf15385b3d5e19791c71297b'
                           '17e9fd57923a548215d41cbb209effa')
        assert _cbc_decrypt(bytes(range(16)), bytes(range(16)), ct) == b'A' * 40
        assert _cbc_decrypt(bytes(range(1, 17)), bytes(range(16)), ct) is None
    except Exception as e:
        errs.append('CBC: %r' % e)
    # --- Salsa20 keystream: fixed vector (generated with pycryptodome for
    #     authoritativeness at build time; the shipped tool needs no dependency) ---
    try:
        expect = bytes.fromhex(
            '2ead0f5f185729ced672b3a928e454f72fdb44a87b9cd8d219e4ec14aef9c6bc'
            '77bf057f5659d7753848f8d3fe769ca5fdd8057d46326990e5f136e2fcb7bb7c')
        assert _salsa20_xor(bytes(range(32)), bytes(range(8)), bytes(64), 0)[:64] \
            == expect[:64]
    except Exception as e:
        errs.append('Salsa20 fixed vector: %r' % e)
    # --- Poly1305 RFC 8439 2.5.2 ---
    try:
        tag = _poly1305(b'Cryptographic Forum Research Group',
                        bytes.fromhex('85d6be7857556d337f4452fe42d506a8'
                                      '0103808afb0db2fd4abff6af4149f51b'))
        assert tag == bytes.fromhex('a8061dc1305136c6c22b8baf0c0127a9')
    except Exception as e:
        errs.append('Poly1305: %r' % e)
    # --- SecretBox round trip + anti-false-positive (libsodium layout tag||ct) ---
    try:
        key = bytes(range(32)); nonce = bytes(range(24))
        msg = b'{"entropy":{"0":173,"1":43}}'
        # the encryption side is constructed manually: Salsa20 + poly1305 tag
        sub = _hsalsa20(key, nonce[:16])
        ks = _salsa20_xor(sub, nonce[16:], bytes(32 + len(msg)), 0)
        ct = bytes(m ^ k for m, k in zip(msg, ks[32:]))
        tag = _poly1305(ct, ks[:32])
        boxed = tag + ct
        assert _secretbox_decrypt(key, nonce, boxed) == msg
        bad = bytearray(boxed); bad[0] ^= 1
        assert _secretbox_decrypt(key, nonce, bytes(bad)) is None
    except Exception as e:
        errs.append('SecretBox round trip: %r' % e)
    # --- base58 official vectors ---
    try:
        assert b58encode(b'hello world') == 'StV1DL6CwTryKyV'
        assert b58decode('StV1DL6CwTryKyV') == b'hello world'
        assert b58encode(b'\x00\x00') == '11'
        assert b58decode('16UwLL9Risc3QfP9BUvBonHwjEJ') \
            == bytes.fromhex('001df15f1a844297ae4a724281dfc92a8aee70fb')
    except Exception as e:
        errs.append('base58: %r' % e)
    # --- BIP39 ---
    try:
        assert mnemonic_from_entropy(bytes(16)) == \
            'abandon abandon abandon abandon abandon abandon abandon abandon abandon ' \
            'abandon abandon about'
        assert looks_like_mnemonic('abandon abandon abandon abandon abandon abandon '
                                   'abandon abandon abandon abandon abandon about')
        assert not looks_like_mnemonic('not a real mnemonic phrase test')
    except Exception as e:
        errs.append('BIP39: %r' % e)
    # --- synthetic .ldb end to end: write a Phantom structure -> file_chunks
    #     parses it -> the extractor identifies it ---
    try:
        ek = {'encrypted': 'StV1DL6CwTryKyV', 'salt': '2v4iKv',
              'nonce': '16UwLL9Risc3QfP9BUvBonHwjEJ', 'kdf': 'pbkdf2', 'iterations': 10000}
        blob = json.dumps({'encryptedKey': ek}).encode()
        sst = _ldb_build_sstable([_ldb_build_block(
            [(b'phantom-labs.encryption.encryptionKey', blob)])])
        import tempfile
        tmpdir = tempfile.mkdtemp(prefix='wr_selftest_')
        p = os.path.join(tmpdir, '000005.ldb')
        with open(p, 'wb') as f:
            f.write(sst)
        chunks, msgs = file_chunks(p)
        got_pair = False
        for kt, b in chunks:
            if not b:
                continue
            _, ph, _ = extract_vaults_from_text(b.decode('utf-8', 'ignore'))
            if any(x['type'] == 'phantom_key' for x in ph):
                got_pair = True
        import shutil
        shutil.rmtree(tmpdir, ignore_errors=True)
        assert got_pair, 'Phantom encryptedKey in synthetic ldb not extracted'
    except AssertionError:
        errs.append('synthetic ldb: Phantom encryptedKey not extracted')
    except Exception as e:
        errs.append('synthetic ldb: %r' % e)
    # --- synthetic Phantom two-layer decryption assertion: real structure,
    #     the correct password must decrypt, a wrong one must fail ---
    try:
        import tempfile, shutil
        pwd = 'correct horse battery staple'
        mid_key = bytes(range(32))                      # intermediate key recovered in layer 1
        seed_plain = json.dumps({'entropy': {str(i): i for i in range(16)}}).encode()
        # layer 1: password -> mid_key
        ek_salt = b'EK-SALT-01'; ek_nonce = bytes(24)
        k1 = hashlib.pbkdf2_hmac('sha256', pwd.encode(), ek_salt, 10000, dklen=32)
        sub = _hsalsa20(k1, ek_nonce[:16])
        ks = _salsa20_xor(sub, ek_nonce[16:], bytes(32 + 32), 0)
        ct1 = bytes(m ^ k for m, k in zip(mid_key, ks[32:]))
        tag1 = _poly1305(ct1, ks[:32])
        # layer 2: mid_key -> seed JSON
        sd_salt = b'SD-SALT-01'; sd_nonce = bytes([1] * 24)
        k2 = hashlib.pbkdf2_hmac('sha256', mid_key, sd_salt, 10000, dklen=32)
        sub2 = _hsalsa20(k2, sd_nonce[:16])
        ks2 = _salsa20_xor(sub2, sd_nonce[16:], bytes(32 + len(seed_plain)), 0)
        ct2 = bytes(m ^ k for m, k in zip(seed_plain, ks2[32:]))
        tag2 = _poly1305(ct2, ks2[:32])
        ek = {'encrypted': b58encode(tag1 + ct1), 'salt': b58encode(ek_salt),
              'nonce': b58encode(ek_nonce), 'kdf': 'pbkdf2', 'iterations': 10000}
        sd = {'encrypted': b58encode(tag2 + ct2), 'salt': b58encode(sd_salt),
              'nonce': b58encode(sd_nonce), 'kdf': 'pbkdf2', 'iterations': 10000}
        r = phantom_attempt(ek, sd, pwd)
        assert r is not None, 'correct password failed to decrypt the Phantom two-layer vault'
        assert json.loads(r[1])['entropy']['5'] == 5
        assert phantom_attempt(ek, sd, 'wrong password') is None, 'wrong password must not decrypt'
        mns = extract_mnemonics(r[1])
        assert mns and mns[0].startswith('abandon'), 'entropy should convert to a mnemonic'
        # bundle assertion: 1 ek x multiple seeds (seed + signing key pair) -
        # one password unlocks all of them, covering the real-world case of
        # several independent Phantom wallets sharing one encryptionKey
        signer_plain = json.dumps({'version': 2, 'type': 'ephemeral',
                                   'publicKey': 'A' * 43, 'secretKey': 'B' * 43}).encode()
        sd2_salt = b'SD-SALT-02'; sd2_nonce = bytes([2] * 24)
        k3 = hashlib.pbkdf2_hmac('sha256', mid_key, sd2_salt, 10000, dklen=32)
        sub3 = _hsalsa20(k3, sd2_nonce[:16])
        ks3 = _salsa20_xor(sub3, sd2_nonce[16:], bytes(32 + len(signer_plain)), 0)
        ct3 = bytes(m ^ k for m, k in zip(signer_plain, ks3[32:]))
        tag3 = _poly1305(ct3, ks3[:32])
        sd2 = {'encrypted': b58encode(tag3 + ct3), 'salt': b58encode(sd2_salt),
               'nonce': b58encode(sd2_nonce), 'kdf': 'pbkdf2', 'iterations': 10000}
        hits = phantom_bundle_worker([ek], [sd, sd2], ['wrong-password', pwd])
        assert len(hits) == 2, 'bundle should decrypt all 2 records, got %d' % len(hits)
        assert json.loads(hits[0][2])['entropy']['5'] == 5
        assert json.loads(hits[1][2])['type'] == 'ephemeral'
        mns2, _, _, notes2 = extract_materials(hits[1][2])
        assert mns2 == [], 'signing-key records must not produce mnemonics'
        assert any('does not contain a recovery phrase' in x for x in notes2), \
            'signing-key records must be labeled honestly'
    except AssertionError as e:
        errs.append('Phantom two-layer assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('Phantom two-layer assertion: %r' % e)
    # --- CTR (SP800-38A F.5.1 AES-128-CTR first-block vector) ---
    try:
        ct1 = _ctr_xor(bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c'),
                       bytes.fromhex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'),
                       bytes.fromhex('6bc1bee22e409f67e35e2250a68a3a82'))
        assert ct1[:16] == bytes.fromhex('874d6191b620e3d7118c34254c149b66'), \
            'CTR vector mismatch: %s' % ct1[:16].hex()
    except AssertionError as e:
        errs.append('CTR: %s' % e.args[0])
    except Exception as e:
        errs.append('CTR: %r' % e)
    # --- probe scheme space: EVP/openssl and SHA1+tag-first synthetic
    #     samples must both be found ---
    try:
        import base64 as _b64
        pw = 'probe-selftest'
        # sample 1: openssl enc classic EVP_BytesToKey-MD5 + AES-256-CBC (Salted__ format)
        salt = b'\x11' * 8
        kv = _evp_bytestokey(pw.encode(), salt, 48)
        msg = json.dumps({'KeyringController': {'vault': 'x' * 40}}).encode()
        pd = 16 - len(msg) % 16
        padded = msg + bytes([pd]) * pd
        ex = _expand_key(kv[:32]); prev = kv[32:48]; ct = b''
        for i in range(0, len(padded), 16):
            blk = bytes(a ^ b for a, b in zip(padded[i:i + 16], prev))
            prev = _enc_block(ex, blk); ct += prev
        data = b'Salted__' + salt + ct
        sc1 = {'kdf': 'evp', 'hash': 'md5', 'iters': None, 'scrypt': None,
               'cbc': False, 'cipher': 'openssl_cbc', 'salt': b'', 'iv': b'', 'data': data}
        r1 = attempt(sc1, pw)
        assert r1 is not None and 'KeyringController' in r1, 'openssl_cbc probe failed'
        # sample 2: PBKDF2-SHA1@10000 + GCM, tag first (not in the regular
        # ladder; only probe can find it)
        salt2 = b'\x22' * 16; iv2 = b'\x33' * 12
        k2 = hashlib.pbkdf2_hmac('sha1', pw.encode(), salt2, 10000, dklen=32)
        m2 = json.dumps({'mnemonic': 'test vault probe'}).encode()
        c2, t2 = _gcm_encrypt(k2, iv2, m2)
        norm2 = {'salt': _b64.b64encode(salt2).decode(),
                 'iv': _b64.b64encode(iv2).decode(),
                 'data': _b64.b64encode(t2 + c2).decode(),
                 'iterations': 10000, 'algo': 'PBKDF2', 'scrypt': None}
        schemes2 = probe_schemes(norm2)
        hit2 = [s for s in schemes2
                if s['kdf'] == 'pbkdf2' and s['hash'] == 'sha1'
                and s.get('tag_first')]
        assert hit2, 'probe ladder lacks the SHA1 + tag-first variant'
        got = [attempt(s, pw) for s in hit2]
        assert any(g and 'mnemonic' in g for g in got), 'SHA1 + tag-first probe failed'
        # sample 3: direct hash key
        k3 = hashlib.sha256(pw.encode() + salt2).digest()
        c3, t3 = _gcm_encrypt(k3, iv2, m2)
        sc3 = {'kdf': 'direct', 'hash': 'sha256', 'iters': None, 'scrypt': None,
               'cbc': False, 'cipher': 'gcm', 'salt': salt2, 'iv': iv2,
               'data': c3 + t3}
        assert attempt(sc3, pw) is not None, 'direct-hash probe failed'
    except AssertionError as e:
        errs.append('probe assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('probe assertion: %r' % e)
    # --- extract_materials: mnemonic/public/private key classification and
    #     the structure needed by the file footer ---
    try:
        # Solana 64-byte private key: the last 32 bytes are the public key
        kp64 = bytes(range(64))
        mns3, pubs3, privs3, notes3 = extract_materials(
            json.dumps({'privateKey': {'data': list(kp64), 'type': 'ed25519'}}))
        assert privs3 and 'Solana full key' in privs3[0][0], '64B key not classified as Solana'
        assert pubs3 and pubs3[0][1] == b58encode(kp64[32:]), 'Solana public key extraction error'
        # auth2 signing key pair
        mns4, pubs4, privs4, notes4 = extract_materials(
            json.dumps({'version': 2, 'type': 'ephemeral',
                        'publicKey': 'PUB' * 20, 'secretKey': 'SEC' * 20}))
        assert pubs4 and privs4 and notes4, 'auth2 key pair not extracted'
        assert mns4 == [], 'signing-key records must not produce mnemonics'
        # entropy dict -> mnemonic
        ent5 = {'0': 173, '1': 43}
        mns5, _, _, _ = extract_materials(json.dumps({'entropy': ent5}))
        assert mns5 == [], 'invalid entropy must not produce a mnemonic (needs full length)'
    except AssertionError as e:
        errs.append('extract_materials assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('extract_materials assertion: %r' % e)
    # --- Keccak-256 (the Ethereum V3 mac hash; vectors cross-checked with
    #     pycryptodome Crypto.Hash.keccak) ---
    try:
        assert _keccak256(b'').hex() == \
            'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470', \
            'keccak256(empty) vector mismatch'
        assert _keccak256(b'abc').hex() == \
            '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45', \
            'keccak256(abc) vector mismatch'
        assert _keccak256(b'The quick brown fox jumps over the lazy dog').hex() == \
            '4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15', \
            'keccak256(fox) vector mismatch'
    except AssertionError as e:
        errs.append('Keccak-256: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('Keccak-256: %r' % e)
    # --- Trust current V3 keystore synthetic sample: extractor identification
    #     + mac-authenticated decryption (extension-source scheme) ---
    try:
        import base64 as _b64x
        pw = 'trust-v3-selftest'
        # 1) trust:pbkdf2 parameter record
        tsalt = b'\x77' * 32
        tp_json = json.dumps({'salt': '0x' + tsalt.hex(), 'iterations': 210000})
        unlock_hex = '0x' + hashlib.pbkdf2_hmac('sha512', pw.encode(), tsalt,
                                                210000, dklen=64).hex()
        # 2) V3 record: secret=unlock_hex, PBKDF2-SHA256@c + AES-128-CTR + keccak mac
        v3salt = b'\x88' * 16; viv = bytes(range(16)); c_iter = 1000
        secret_plain = json.dumps({'mnemonic': 'word ' * 11 + 'done'}).encode()
        key = hashlib.pbkdf2_hmac('sha256', unlock_hex.encode(), v3salt,
                                  c_iter, dklen=32)
        ct = _ctr_xor(key[:16], viv, secret_plain)
        mac = _keccak256(key[16:] + ct)
        stored = {'id': 'w1', 'name': 'Wallet1', 'type': 'Mnemonic',
                  'data': {'crypto': {'cipher': 'aes-128-ctr',
                                      'cipherparams': {'iv': viv.hex()},
                                      'ciphertext': ct.hex(),
                                      'kdf': 'pbkdf2',
                                      'kdfparams': {'prf': 'hmac-sha256',
                                                    'c': c_iter,
                                                    'salt': v3salt.hex(),
                                                    'dklen': 32},
                                      'mac': mac.hex()}}}
        found3, _, _ = extract_vaults_from_text(json.dumps(stored))
        assert any('v3' in n for n in found3.values()), 'V3 envelope not extracted'
        v3n = next(n for n in found3.values() if 'v3' in n)['v3']
        sc = {'cipher': 'v3', 'kdf': v3n['kdf'], 'v3_c': v3n['c'],
              'scrypt': None, 'salt': bytes.fromhex(v3n['salt_hex']),
              'dklen': v3n['dklen'], 'key_bytes': v3n['key_bytes'],
              'iv': bytes.fromhex(v3n['iv_hex']), 'data': bytes.fromhex(v3n['ct_hex']),
              'mac': bytes.fromhex(v3n['mac_hex']), 'trust_salt': tsalt,
              'unlock_iters': 210000}
        got = attempt(sc, pw)
        assert got is not None and 'mnemonic' in got, 'V3 mac-authenticated decryption failed'
        assert attempt(sc, pw + 'x') is None, 'wrong password must not pass the V3 mac'
        # 3) trust:pbkdf2 parameter record identification
        found4, _, _ = extract_vaults_from_text(tp_json, key='trust:pbkdf2\x01VS')
        assert any('trustpbkdf2' in n for n in found4.values()), \
            'trust:pbkdf2 parameter record not identified'
    except AssertionError as e:
        errs.append('Trust V3 assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('Trust V3 assertion: %r' % e)
    # --- Trust V3 (documented Trust scheme): scrypt + unlock pre-derivation
    #     to 512 bytes. The unlock-parameter record deliberately declares
    #     210000 iterations while the actual derivation uses 20000 - the
    #     candidate matrix must cover both. ---
    try:
        pw = 'pwn-style-512'
        tsalt = bytes(range(32))                          # trust:pbkdf2 parameter salt
        unlock = '0x' + hashlib.pbkdf2_hmac('sha512', pw.encode(), tsalt,
                                            20000, dklen=512).hex()
        v3salt = bytes(range(16, 32)); viv = bytes(range(32, 48))
        secret_plain = json.dumps({'mnemonic': 'pwn ' * 11 + 'style'}).encode()
        n, r, p = 16384, 8, 4
        dk = hashlib.scrypt(unlock.encode(), salt=v3salt, n=n, r=r, p=p,
                            dklen=32, maxmem=128 * r * n + (16 << 20))
        ct = _ctr_xor(dk[:16], viv, secret_plain)
        mac = _keccak256(dk[16:] + ct)
        sc5 = {'cipher': 'v3', 'kdf': 'scrypt', 'v3_c': (n, r, p),
               'v3_cipher': 'aes-128-ctr', 'scrypt': (n, r, p), 'salt': v3salt,
               'dklen': 32, 'key_bytes': 16, 'iv': viv, 'data': ct, 'mac': mac,
               'trust_salt': tsalt, 'unlock_iters': 210000}
        got5 = _v3_attempt(sc5, pw)
        assert got5 is not None and 'mnemonic' in got5, '512B unlock-derived sample not decrypted'
        assert _v3_attempt(sc5, pw + 'x') is None, 'wrong password must not pass the 512B sample mac'
    except AssertionError as e:
        errs.append('Trust 512B assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('Trust 512B assertion: %r' % e)
    # --- Trust legacy trust:vault ({data,iv,salt,iterations}): derived unlock
    #     password + PBKDF2-SHA256@900000 + GCM - must be decrypted by the
    #     trust_ext ladder + derived-password pool ---
    try:
        import base64 as _b64t
        pw = 'trust-old-vault'
        tsalt = bytes(range(40, 72))
        unlock = trust_unlock_candidates(pw, tsalt, 210000)[0]   # (512B, record says 210000 iterations)
        salt6 = bytes(range(16)); iv6 = bytes(range(16, 28))     # standard 12-byte GCM iv
        msg6 = json.dumps({'mnemonic': 'old trust vault mnemonic here'}).encode()
        k6 = hashlib.pbkdf2_hmac('sha256', unlock.encode(), salt6, 900000, dklen=32)
        c6, t6 = _gcm_encrypt(k6, iv6, msg6)
        norm6 = {'salt': _b64t.b64encode(salt6).decode(),
                 'iv': _b64t.b64encode(iv6).decode(),
                 'data': _b64t.b64encode(c6 + t6).decode(),
                 'iterations': 900000, 'algo': 'PBKDF2', 'scrypt': None}
        schemes6 = []
        for s in build_ladder(norm6, False, True, trust_ext=True):
            schemes6.append({'label': s['label'], 'kdf': s['kdf'], 'hash': s['hash'],
                             'iters': s['iters'], 'scrypt': s['scrypt'], 'cbc': s['cbc'],
                             'cipher': s.get('cipher'),
                             'salt': salt6, 'iv': iv6, 'data': c6 + t6})
        pool = [pw, unlock]
        hits6 = [p6 for p6 in pool for s in schemes6
                 if s['iters'] == 900000 and attempt(s, p6)]
        assert unlock in hits6, 'trust:vault + derived unlock password not decrypted by the trust_ext ladder'
        assert pw not in hits6, 'the raw password must not decrypt (a derived password was used for encryption)'
    except AssertionError as e:
        errs.append('trust:vault assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('trust:vault assertion: %r' % e)
    # --- Ronin bare-hex plaintext: key-material identification + password
    #     chaining (regression anchor for the 62-char form - hex with a
    #     trimmed leading zero byte) ---
    try:
        hexv = 'ab' * 31
        assert len(hexv) == 62, 'regression anchor must stay at 62 chars (trimmed-leading-zero form)'
        mns7, pubs7, privs7, notes7 = extract_materials(json.dumps(hexv))
        assert privs7 and hexv == privs7[0][1], 'Ronin bare hex not identified as key material'
        assert notes7, 'bare hex should carry the chaining note'
        hex64 = 'ab' * 32                                   # standard 64-char form
        mns8, pubs8, privs8, notes8 = extract_materials('"0x' + hex64 + '"')
        assert privs8 and ('0x' + hex64) in privs8[0][1], '0x+64-char hex not identified'
        ch = _chain_candidates(json.dumps(hexv))
        assert hexv in ch, 'chained candidates must include this hex'
        ch2 = _chain_candidates(json.dumps('0x' + hex64))
        assert hex64 in ch2 and ('0x' + hex64) in ch2, '0x-prefixed chained candidates missing'
        ch3 = _chain_candidates(json.dumps('abandon abandon abandon abandon abandon '
                                           'abandon abandon abandon abandon abandon '
                                           'abandon about'))
        assert ch3 == [], 'mnemonics/long sentences must not enter chained candidates'
    except AssertionError as e:
        errs.append('Ronin hex assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('Ronin hex assertion: %r' % e)
    # --- ethers-keystore family (OKX/Bitget/Binance/Coinbase): dklen/mac variants ---
    try:
        pw = 'ethers-family-selftest'
        salt = bytes(range(48, 80)); iv = bytes(range(16))
        secret = json.dumps({'mnemonic': 'ethers family test phrase here'}).encode()
        n, r, p = 4096, 8, 1
        key = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=r, p=p, dklen=64,
                             maxmem=128 * r * n + (16 << 20))
        ct = _ctr_xor(key[:16], iv, secret)
        mac = _keccak256(key[16:36] + ct)
        env = {'crypto': {'cipher': 'aes-128-ctr', 'cipherparams': {'iv': iv.hex()},
                          'ciphertext': ct.hex(), 'kdf': 'scrypt',
                          'kdfparams': {'salt': salt.hex(), 'n': n, 'r': r, 'p': p,
                                        'dklen': 32}, 'mac': mac.hex()}, 'version': 3}
        foundE, _, _ = extract_vaults_from_text(json.dumps(env))
        v3recs = [x for x in foundE.values() if 'v3' in x]
        assert v3recs, 'ethers keystore envelope not extracted'
        v3n = v3recs[0]['v3']
        sc = {'cipher': 'v3', 'kdf': v3n['kdf'], 'v3_c': v3n['c'],
              'v3_cipher': v3n['cipher_name'], 'salt': bytes.fromhex(v3n['salt_hex']),
              'dklen': v3n['dklen'], 'key_bytes': v3n['key_bytes'],
              'iv': bytes.fromhex(v3n['iv_hex']), 'data': bytes.fromhex(v3n['ct_hex']),
              'mac': bytes.fromhex(v3n['mac_hex']) if v3n['mac_hex'] else None}
        got = _v3_attempt(sc, pw)
        assert got is not None and 'mnemonic' in got, \
            'ethers family dklen64/mac[16:36] not hit (JSON declares 32, actual 64)'
        assert _v3_attempt(sc, pw + 'x') is None, 'wrong password must not pass the ethers mac'
    except AssertionError as e:
        errs.append('ethers keystore assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('ethers keystore assertion: %r' % e)
    # --- CryptoJS-salted single-field record: extraction + decryption ---
    try:
        pw = 'salted-selftest'
        salt = bytes(range(8))
        kv = _evp_bytestokey(pw.encode(), salt, 48)
        msg = json.dumps({'mnemonic': 'salted vault test here'}).encode()
        pd = 16 - len(msg) % 16
        padded = msg + bytes([pd]) * pd
        ex = _expand_key(kv[:32]); prev = kv[32:48]; ct = b''
        for i in range(0, len(padded), 16):
            blk = bytes(a ^ b for a, b in zip(padded[i:i + 16], prev))
            prev = _enc_block(ex, blk); ct += prev
        s = base64.b64encode(b'Salted__' + salt + ct).decode()
        foundS, _, _ = extract_vaults_from_text('{"mnemonic":"%s","extra":1}' % s)
        assert any('salted' in x for x in foundS.values()), 'Salted record not extracted'
        sc2 = {'label': 'salted', 'kdf': 'evp', 'hash': 'md5', 'iters': None,
               'scrypt': None, 'cbc': False, 'cipher': 'openssl_cbc',
               'salt': b'', 'iv': b'', 'data': base64.b64decode(s)}
        r2 = attempt(sc2, pw)
        assert r2 is not None and 'mnemonic' in r2, 'Salted record decryption failed'
    except AssertionError as e:
        errs.append('Salted assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('Salted assertion: %r' % e)
    # --- bare (structured-clone) record: extraction + mac-authenticated decryption ---
    try:
        pw = 'bare-test'
        salt3 = bytes(range(32)); iv3 = bytes(range(16))
        k3 = hashlib.scrypt(pw.encode(), salt=salt3, n=4096, r=8, p=1, dklen=64,
                            maxmem=128 * 8 * 4096 + (16 << 20))
        secret3 = json.dumps({'mnemonic': 'bare record test phrase ok'}).encode()
        ct3 = _ctr_xor(k3[:16], iv3, secret3)
        mac3 = _keccak256(k3[16:36] + ct3)
        blob = (b'account\x00w1\x00cipher\x00aes-128-ctr\x00iv\x00' + iv3.hex().encode()
                + b'\x00ciphertext\x00' + ct3.hex().encode()
                + b'\x00kdf\x00scrypt\x00salt\x00' + salt3.hex().encode()
                + b'\x00n\x004096\x00r\x008\x00p\x001\x00dklen\x0032\x00mac\x00'
                + mac3.hex().encode())
        foundB, _, _ = extract_vaults_from_text(blob.decode('utf-8', 'ignore'))
        v3recs = [x for x in foundB.values() if 'v3' in x]
        assert v3recs, 'bare-token keystore record not extracted'
        v3n = v3recs[0]['v3']
        sc3b = {'cipher': 'v3', 'kdf': v3n['kdf'], 'v3_c': v3n['c'],
                'v3_cipher': v3n['cipher_name'],
                'salt': bytes.fromhex(v3n['salt_hex']),
                'dklen': v3n['dklen'], 'key_bytes': v3n['key_bytes'],
                'iv': bytes.fromhex(v3n['iv_hex']),
                'data': bytes.fromhex(v3n['ct_hex']),
                'mac': bytes.fromhex(v3n['mac_hex']) if v3n['mac_hex'] else None}
        got3 = _v3_attempt(sc3b, pw)
        assert got3 is not None and 'mnemonic' in got3, 'bare record decryption failed'
    except AssertionError as e:
        errs.append('bare record assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('bare record assertion: %r' % e)
    # --- Solflare legacy Crypto/CTR (counter IV) synthetic sample ---
    try:
        pw = 'solflare-legacy-selftest'
        salt4 = bytes(range(64, 96))
        secret4 = json.dumps({'mnemonic': 'solflare legacy test phrase ok'}).encode()
        k4 = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt4, 4096, dklen=32)
        ct4 = _ctr_xor(k4[:16], (1).to_bytes(16, 'big'), secret4)
        rec = {'Crypto': {'ciphertext': ct4.hex(), 'cipherparams': {'counter': 1},
                          'kdfparams': {'salt': salt4.hex(), 'c': 4096}}}
        foundL, _, _ = extract_vaults_from_text(json.dumps(rec))
        recs = [x for x in foundL.values() if 'solflare_legacy' in x]
        assert recs, 'Solflare legacy record not extracted'
        r4 = _solflare_legacy_attempt(recs[0]['solflare_legacy'], pw)
        assert r4 is not None and 'mnemonic' in r4[0], 'Solflare legacy CTR decryption failed'
        assert _solflare_legacy_attempt(recs[0]['solflare_legacy'], pw + 'x') is None, \
            'wrong password must not decrypt the Solflare legacy record'
    except AssertionError as e:
        errs.append('Solflare legacy assertion: %s' % (e.args[0] if e.args else 'fail'))
    except Exception as e:
        errs.append('Solflare legacy assertion: %r' % e)
    return errs

# ==============================================================================
# Part 11: Main flow
# ==============================================================================
_TRUST_SALT = None        # real KDF salt from the trust:pbkdf2 record (hex-decoded)
_TRUST_ITERS = 210000     # UNLOCK_ITERATIONS from the trust:pbkdf2 record (Trust source default)

def decrypt_vault(idx, v, passwords, jobs, deep, thorough, outdir, seen_plain=None):
    """Returns (password, plaintext) - the plaintext feeds password chaining in
    main; returns (None, None) on a miss"""
    norm = v['norm']
    if 'v3' in norm:
        # Trust current: per-wallet V3 keystore record (wallet-core StoredKey)
        e = norm['v3']
        sc = {'cipher': 'v3', 'kdf': e['kdf'],
              'v3_c': e['c'], 'v3_cipher': e.get('cipher_name', 'aes-128-ctr'),
              'scrypt': e['c'] if e['kdf'] == 'scrypt' else None,
              'salt': bytes.fromhex(e['salt_hex']), 'dklen': e['dklen'],
              'key_bytes': e['key_bytes'], 'iv': bytes.fromhex(e['iv_hex']),
              'data': bytes.fromhex(e['ct_hex']),
              'mac': bytes.fromhex(e['mac_hex']) if e['mac_hex'] else None,
              'trust_salt': None, 'unlock_iters': _TRUST_ITERS,
              'label': '%s keystore (%s@%s + %s, keccak-mac authenticated)'
                       % (v['wallet'], e['kdf'], e['c'],
                          e.get('cipher_name', 'aes-128-ctr'))}
        print('\n[%d] %s (%s/%s, %s) [confidence: V3/ethers keystore - mac authenticated, '
              'aligned with the ethers/trustwallet keystore implementations]' % (idx, v['wallet'],
                                                                                v['browser'],
                                                                                v['profile'], v['storage']))
        cand_note = []
        if _TRUST_SALT:
            sc['trust_salt'] = _TRUST_SALT
            cand_note.append('derived unlock key (0x+PBKDF2-SHA512, 512/64 bytes x record/20000 iterations)')
        cand_note.append('raw password')
        cand_note.append('legacy hash (keccak256)')
        print('    secret candidates (documented order): %s - the mac decides which one is real'
              % ' -> '.join(cand_note))
        hit = _run_tasks([('a_vault', sc, passwords)], jobs)
        if hit:
            _, hits = hit
            pw, _, label, plain = hits[0]
            report_hit(idx, v, pw, label, plain, outdir, seen_plain)
            return pw, plain
        report_miss(idx, v, outdir)
        return None, None
    if 'cleartext' in norm:
        print('\n[!!] [%d] %s @ %s/%s is a legacy plaintext vault - no password needed!'
              % (idx, v['wallet'], v['browser'], v['profile']))
        mns, pubs, privs, notes = extract_materials(norm['cleartext'])
        for nt in notes:
            print('    [note] %s' % nt)
        print('    contents: %s (values are not printed to the terminal)' % _content_summary(mns, pubs, privs))
        path = os.path.join(outdir, 'recovered_%02d_%s.txt' % (idx, re.sub(r'\W+', '_', v['wallet'])))
        lines = ['password: (not needed - legacy plaintext vault)', 'scheme: plaintext',
                 'location: %s' % v, '', norm['cleartext'], '']
        lines += _materials_footer_lines(mns, pubs, privs)
        save_text(path, '\n'.join(lines) + '\n')
        print('    full plaintext saved: %s (contains sensitive data - delete when done / keep offline!)' % path)
        return '', norm['cleartext']
    if 'phantom' in norm:
        # Phantom is handled by the pairing logic in main; it never reaches here
        return None, None
    if 'salted' in norm:
        if norm.get('website_origin'):
            print('\n[%d] %s - origin %s (ordinary website data, not a wallet record; skipped)'
                  % (idx, v['wallet'], norm['website_origin']))
            return None, None
        # CryptoJS/OpenSSL Salted__ single-field record: EVP-MD5 + AES-256-CBC
        # (structural validation)
        print('\n[%d] %s (%s/%s, %s) [confidence: CryptoJS-Salted record - no authentication '
              'tag, structural validation]' % (idx, v['wallet'], v['browser'], v['profile'], v['storage']))
        try:
            data = base64.b64decode(norm['salted'])
        except Exception:
            data = b''
        if data[:8] != b'Salted__':
            print('    [diag] missing Salted__ header; skipped')
            report_miss(idx, v, outdir)
            return None, None
        sc = {'label': 'CryptoJS/OpenSSL-Salted (EVP-MD5 + AES-256-CBC, structural validation)',
              'kdf': 'evp', 'hash': 'md5', 'iters': None, 'scrypt': None,
              'cbc': False, 'cipher': 'openssl_cbc', 'salt': b'', 'iv': b'',
              'data': data}
        print('    scheme: EVP_BytesToKey(MD5) + AES-256-CBC; the password is the passphrase')
        hit = _run_tasks([('a_vault', sc, passwords)], jobs)
        if hit:
            _, hits = hit
            pw, _, label, plain = hits[0]
            report_hit(idx, v, pw, label, plain, outdir, seen_plain)
            return pw, plain
        report_miss(idx, v, outdir)
        return None, None
    if 'solflare_legacy' in norm:
        # Solflare legacy: Crypto.ciphertext + cipherparams.counter -> aes-js CTR
        e = norm['solflare_legacy']
        print('\n[%d] %s (%s/%s, %s) [confidence: legacy Crypto/CTR - no authentication tag, '
              'KDF parameters are best-effort guesses]' % (idx, v['wallet'], v['browser'],
                                                           v['profile'], v['storage']))
        if not e.get('iv_hex') and e.get('counter') is None:
            print('    [diag] record lacks iv/counter; cannot build a CTR IV; skipped')
            report_miss(idx, v, outdir)
            return None, None
        print('    IV = counter(%s) as 16 big-endian bytes; KDF candidates: PBKDF2/direct '
              'SHA256/EVP-MD5/scrypt (all labeled as guesses)' % e.get('counter'))
        for pw in passwords:
            r = _solflare_legacy_attempt(e, pw)
            if r is not None:
                report_hit(idx, v, pw, r[1], r[0], outdir, seen_plain)
                return pw, r[0]
        report_miss(idx, v, outdir)
        return None, None
    if 'solflare_argon2' in norm:
        # Solflare current envelope: Argon2id + AEAD (best effort; the tag decides)
        e = norm['solflare_argon2']
        print('\n[%d] %s (%s/%s, %s) [confidence: Solflare Argon2id envelope - best effort, '
              'AEAD tag decides]' % (idx, v['wallet'], v['browser'], v['profile'],
                                     v['storage']))
        if not HAVE_ARGON2:
            print('    [diag] argon2-cffi not installed (Argon2 cannot be implemented with '
                  'the standard library); skipping this record: pip install argon2-cffi and re-run')
            report_miss(idx, v, outdir)
            return None, None
        print('    Argon2id parameters (record values first; defaults t=2 m=19456 p=1): %s' % e.get('argon2params'))
        for pw in passwords:
            r = _solflare_argon2_attempt(e, pw)
            if r is not None:
                report_hit(idx, v, pw, 'Argon2id + AES-GCM (best effort)', r,
                           outdir, seen_plain)
                return pw, r
        report_miss(idx, v, outdir)
        return None, None
    if v.get('wallet', '').startswith('OKX') and 'salted' not in norm \
            and 'coinbase' not in norm and 'solflare_wd' not in norm \
            and 'bitget_token' not in norm and 'bitget_meta' not in norm \
            and 'cleartext' not in norm and 'phantom' not in norm and 'v3' not in norm:
        # OKX KeyringController (verified against the CRX source): the KDF
        # input = password + randomPassword (device fingerprint)
        print('\n[%d] %s (%s/%s, %s) [confidence: verified against extension source - OKX '
              'passworder variant, GCM authenticated]' % (idx, v['wallet'], v['browser'], v['profile'], v['storage']))
        osname, cpu = _okx_device_parts()
        print('    scheme: PBKDF2(password+randomPassword, salt, iterations, SHA-256/512) + AES-256-GCM')
        print('    randomPassword candidates: %s' % (' / '.join(
            ('(empty)' if not r else (r[:12] + '…' if len(r) > 14 else r))
            for r in _okx_rp_candidates((norm.get('km_raw') or {}).get('params')))))
        print('    [device fingerprint] OS=%s CPU=%s%s (the OKX_CPU environment variable overrides)'
              % (osname or '?', (cpu[:40] + '…') if len(cpu) > 40 else (cpu or '?'),
                 '' if cpu else '  <- not detected! set OKX_CPU and re-run'))
        for pw in passwords:
            r = _okx_attempt(norm, pw)
            if r is not None:
                report_hit(idx, v, pw, r[1], r[0], outdir, seen_plain)
                return pw, r[0]
        print('    [note] no hit: the randomPassword device fingerprint did not match or the '
              'password is not in the list - verify OKX_CPU and re-run; if it still fails, '
              'export the record with --dump to inspect the version')
        report_miss(idx, v, outdir)
        return None, None
    if 'coinbase' in norm:
        e = norm['coinbase']
        print('\n[%d] %s (%s/%s, %s) [confidence: verified against extension source - Coinbase '
              'CBStore, AES-GCM authenticated]' % (idx, v['wallet'], v['browser'], v['profile'], v['storage']))
        print('    scheme: PBKDF2-SHA256 @%s + AES-256-GCM (12-byte iv, authenticated) - the '
              'ciphertext lives in the extension origin localStorage/IndexedDB, not in '
              'chrome.storage.local' % '/'.join(str(x) for x in e['iters_c']))
        for pw in passwords:
            r = _coinbase_attempt(e, pw)
            if r is not None:
                report_hit(idx, v, pw, r[1], r[0], outdir, seen_plain)
                return pw, r[0]
        report_miss(idx, v, outdir)
        return None, None
    if 'solflare_wd' in norm:
        e = norm['solflare_wd']
        print('\n[%d] %s (%s/%s, %s) [confidence: verified against extension source - Solflare '
              'walletdata, SecretBox authenticated]' % (idx, v['wallet'], v['browser'], v['profile'], v['storage']))
        print('    scheme: PBKDF2-SHA256 @%s + TweetNaCl SecretBox (XSalsa20-Poly1305)'
              % ('/'.join(str(x) for x in (e.get('iters_c') or [e.get('iters')]))))
        for pw in passwords:
            r = _solflare_wd_attempt(e, pw)
            if r is not None:
                report_hit(idx, v, pw, r[1], r[0], outdir, seen_plain)
                return pw, r[0]
        report_miss(idx, v, outdir)
        return None, None
    if 'bitget_token' in norm:
        e = norm['bitget_token']
        print('\n[%d] %s (%s/%s, %s) [confidence: verified against extension source - Bitget '
              'v2 token, AES-CBC structural validation]' % (idx, v['wallet'], v['browser'], v['profile'], v['storage']))
        if not (e.get('metas') or _BITGET_META):
            print('    [diag] no app.crypto kdfSalt metadata record found; cannot derive the '
                  'key - the wallet may not be created, or the version differs; check with --dump')
            report_miss(idx, v, outdir)
            return None, None
        print('    scheme: PBKDF2-SHA256(kdfSalt) + AES-256-CBC (16-byte iv) '
              '(%d kdfSalt metadata records)' % len(e.get('metas') or _BITGET_META))
        for pw in passwords:
            r = _bitget_attempt(e, pw)
            if r is not None:
                report_hit(idx, v, pw, r[1], r[0], outdir, seen_plain)
                return pw, r[0]
        report_miss(idx, v, outdir)
        return None, None
    if 'bitget_meta' in norm:
        print('\n[%d] %s (%s/%s, %s) [info] Bitget KDF metadata (kdfSalt+kdfIterations), used '
              'to decrypt accounts.token records; no password needed' % (idx, v['wallet'], v['browser'],
                                                                         v['profile'], v['storage']))
        return None, None
    if 'coinbase_diag' in norm:
        print('\n[%d] %s - [diag] %s' % (idx, v['wallet'], norm['coinbase_diag']['note']))
        return None, None
    if 'bitget_diag' in norm:
        print('\n[%d] %s - [diag] %s' % (idx, v['wallet'], norm['bitget_diag']['note']))
        return None, None

    conf = WALLET_CONFIDENCE.get(v['style'], WALLET_CONFIDENCE['generic'])

    print('\n[%d] %s (%s/%s, %s) [confidence: %s]'
          % (idx, v['wallet'], v['browser'], v['profile'], v['storage'], conf))
    combos = build_encodings(norm, v['style'], thorough)
    scrypt_ok = True
    try:
        hashlib.scrypt(b'x', salt=b'y', n=2, r=1, p=1, maxmem=1 << 20, dklen=1)
    except Exception:
        scrypt_ok = False
    trust_ext = (v['wallet'] == 'Trust Wallet')
    ladder = build_ladder(norm, deep, scrypt_ok, trust_ext=trust_ext)
    schemes = []
    for salt, iv, dt in combos:
        for sc in ladder:
            schemes.append({'label': sc['label'], 'kdf': sc['kdf'], 'hash': sc['hash'],
                            'iters': sc['iters'], 'scrypt': sc['scrypt'], 'cbc': sc['cbc'],
                            'cipher': sc.get('cipher'),
                            'salt': salt, 'iv': iv, 'data': dt})
    total = len(schemes) * len(passwords)
    print('    %d scheme combos, %d passwords, %d attempts total' % (len(schemes), len(passwords), total))
    hit = _run_tasks([('a_vault', s, passwords) for s in schemes], jobs)
    if hit:
        _, hits = hit
        pw, _, label, plain = hits[0]
        report_hit(idx, v, pw, label, plain, outdir, seen_plain)
        return pw, plain
    report_miss(idx, v, outdir)
    return None, None

def _run_tasks(tasks, jobs):
    """tasks: [(kind, payload, pwds)]. Returns (kind, pw, label, plain) on a hit"""
    hit = None
    flat = []
    for kind, payload, pwds in tasks:
        for pw_chunk in _chunked(pwds, 200):
            flat.append((kind, payload, pw_chunk))
    if not flat:
        return None
    n_total = len(flat)
    if jobs > 1 and n_total > 1:
        try:
            with ProcessPoolExecutor(max_workers=jobs) as ex:
                futs = [ex.submit(_worker_task, t) for t in flat]
                done = 0; t0 = time.time()
                for fu in as_completed(futs):
                    done += 1
                    sys.stdout.write('\r    progress %d/%d tasks, %.0fs'
                                     % (done, len(futs), time.time() - t0))
                    sys.stdout.flush()
                    r = fu.result()
                    if r:
                        hit = r
                        for f2 in futs:
                            f2.cancel()
                        break
            sys.stdout.write('\n')
            return hit
        except KeyboardInterrupt:
            raise
        except Exception as e:
            print('\n    [multiprocessing unavailable (%r); falling back to a single process]' % e)
    t0 = time.time(); cnt = 0
    total_pw = sum(len(t[2]) for t in flat)
    for t in flat:
        for pw in t[2]:
            cnt += 1
            if cnt % 25 == 0:
                sys.stdout.write('\r    tried %d/%d (%.0fs)' % (cnt, total_pw, time.time() - t0))
                sys.stdout.flush()
            r = _worker_task(t)
            if r:
                sys.stdout.write('\n')
                return r
    sys.stdout.write('\n')
    return None

def _chunked(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]

def _materials_footer_lines(mns, pubs, privs):
    """Key-material footer: public keys / private keys / mnemonics (if any) -
    written to the result file only. 64-char hex suspected private keys are
    cross-validated by deriving the secp256k1 address."""
    addrs = []
    for lb, val in (pubs or []):
        if isinstance(val, str) and re.fullmatch(r'(0x)?[0-9a-fA-F]{40}', val.strip()):
            addrs.append(val.strip().lower()[-40:])
    lines = ['---- Key materials (appended to the report) ----', 'Public keys:']
    if pubs:
        lines.extend('  %s: %s' % (lb, val) for lb, val in pubs)
    else:
        lines.append('  (none)')
    lines.append('Private keys:')
    n_hex64 = n_ver = 0
    if privs:
        for lb, val in privs:
            mark = ''
            if isinstance(val, str) and re.fullmatch(r'(0x)?[0-9a-fA-F]{64}', val.strip()):
                n_hex64 += 1
                a = _secpk1_addr(val.strip())
                if a and a in addrs:
                    n_ver += 1
                    mark = '  [verified: secp256k1-derived address %s... matches a public key/address in the report]' % a[:10]
                else:
                    mark = '  [suspected: length+format inference only; does not match any reported address (hash values also match this pattern)]'
            lines.append('  %s: %s%s' % (lb, val, mark))
    else:
        lines.append('  (none)')
    if n_hex64 and not n_ver and not addrs:
        lines.append('  [note] the report contains no 40-char address to compare against; the '
                    '64-char hex strings above are suspected keys - verify by importing into a '
                    'wallet app before use.')
    lines.append('Mnemonic phrases (if any):')
    if mns:
        lines.extend('  %s' % m for m in mns)
    else:
        lines.append('  (none)')
    return lines

def extract_materials(text):
    """Wrapper: Solflare hits append a '[Derived mnemonic] ...' line to the
    plaintext tail - strip it before the regular extraction (json.loads
    would otherwise fail on the appended line), and collect the publicKey
    (Solana address) fields from the Solflare JSON into public keys."""
    extra = None
    mi = text.find('\n[Derived mnemonic] ')
    if mi >= 0:
        extra = text[mi + len('\n[Derived mnemonic] '):].strip().split('\n')[0]
        text = text[:mi]
    mns, pubs, privs, notes = _extract_materials_inner(text)
    if extra and extra not in mns:
        mns.append(extra)
    try:
        _seen = {p[1] for p in pubs}
        for _am in re.finditer(r'"publicKey"\s*:\s*"([1-9A-HJ-NP-Za-km-z]{43,44})"', text):
            if _am.group(1) not in _seen:
                _seen.add(_am.group(1))
                pubs.append(('Solana address', _am.group(1)))
    except Exception:
        pass
    return mns, pubs, privs, notes


def _content_summary(mns, pubs, privs):
    kinds = []
    if mns:
        kinds.append('mnemonic x%d' % len(mns))
    if privs:
        kinds.append('private key x%d' % len(privs))
    if pubs:
        kinds.append('public key/address x%d' % len(pubs))
    return '+'.join(kinds) if kinds else 'no key materials (see the raw plaintext in the result file)'

def report_hit(idx, v, pw, label, plain, outdir, seen_plain=None):
    """Hit report. The terminal never shows mnemonics/private keys/public
    keys (only counts and types); all key materials are appended to the end
    of the result file as a public/private/mnemonic block."""
    h = hashlib.sha256(plain.encode('utf-8', 'replace')).hexdigest()[:16]
    _STAT_WALLETS.add(v['wallet'])
    if seen_plain is not None and h in seen_plain:
        _STAT_MERGED[0] += 1
        print('    [OK] [%d] %s - decrypted with password=%s, but the plaintext is identical '
              'to [%s] (merged; no separate file)' % (idx, _rec_label(v), _pw_disp(pw), seen_plain[h]))
        return
    if seen_plain is not None:
        _STAT_UNIQUE.add(h)
        seen_plain[h] = idx
    mns, pubs, privs, notes = extract_materials(plain)
    disp_pw = _pw_disp(pw)
    print('    [OK] HIT! [%d] %s  password=%s  scheme=%s' % (idx, _rec_label(v), disp_pw, label))
    for nt in notes:
        print('    [note] %s' % nt)
    print('    contents: %s' % _content_summary(mns, pubs, privs))
    print('    (mnemonics/private keys are not printed to the terminal; values are in the '
          '"Key materials" block at the end of the result file)')
    path = os.path.join(outdir, 'recovered_%02d_%s.txt' % (idx, re.sub(r'\W+', '_', v['wallet'])))
    lines = ['password: %r' % pw, 'scheme: %s' % label, 'location: %s' % v, '', plain, '']
    lines += _materials_footer_lines(mns, pubs, privs)
    save_text(path, '\n'.join(lines) + '\n')
    print('    full plaintext saved: %s (contains sensitive data - delete when done / keep offline!)' % path)

def report_miss(idx, v, outdir):
    print('    [..] [%d] %s no hit (exporting JSON for later analysis)' % (idx, _rec_label(v)))
    n = v['norm']
    if 'v3' in n:
        e = n['v3']
        print('    [diag] %s keystore record: kdf=%s params=%s cipher=aes-%d-ctr ct=%dB mac=%s'
              % (v['wallet'], e['kdf'], e['c'], e['key_bytes'] * 8,
                 len(e['ct_hex']) // 2, 'present (keccak-authenticated)' if e['mac_hex'] else 'none'))
        if not _TRUST_SALT:
            print('    [diag] no trust:pbkdf2 parameter record found -> only the raw password / '
                  'legacy hash were tried;')
            print('            the derived unlock key cannot be computed. Make sure the browser '
                  'data directory is complete')
            print('            (the chrome.storage.local .log/.ldb files), or open a GitHub '
                  'issue with the output.')
        else:
            print('    [diag] secret candidates tried: derived unlock key (0x + PBKDF2-SHA512, '
                  '512/64 bytes x record/20000 iterations) + raw password + legacy hash; none passed the mac.')
            print('            If the password is definitely correct, your extension version '
                  'may use a derivation outside the matrix -')
            print('            please open a GitHub issue with the exported vault_NN_Trust_Wallet.json '
                  'and the trust:pbkdf2')
            print('            parameter record so the derivation can be checked against the '
                  'extension source.')
    elif 'coinbase' in n:
        print('    [diag] Coinbase record: PBKDF2-SHA256@300000/100000 + AES-GCM no hit - '
              'the password is not in your list.')
    elif 'solflare_wd' in n:
        print('    [diag] Solflare record: PBKDF2-SHA256 + SecretBox no hit - '
              'the password is not in your list.')
    elif 'bitget_token' in n:
        print('    [diag] Bitget record: AES-CBC structural validation failed - wrong password '
              'or missing/mismatched kdfSalt metadata (check with --dump).')
    elif v.get('wallet', '').startswith('OKX') and 'data' in n:
        print('    [diag] OKX record: randomPassword = OS+extensionID+CPU-model device '
              'fingerprint; the CPU model was probed locally (the OKX_CPU environment '
              'variable overrides). If it still misses, the OKX version may have changed - '
              'export the record with --dump and open a GitHub issue.')
    elif 'salted' in n:
        print('    [diag] CryptoJS-Salted record: ciphertext %dB, tried EVP-MD5+AES-256-CBC; '
              'the JSON structural validation did not pass - wrong password, or the plaintext '
              'is not wallet JSON.' % (len(n['salted']) * 3 // 4))
    elif 'solflare_legacy' in n:
        e2 = n['solflare_legacy']
        print('    [diag] Crypto/CTR record: ct=%dB iv=%s counter=%s salt=%s'
              % (len(e2['ct_hex']) // 2, 'yes' if e2.get('iv_hex') else 'none',
                 e2.get('counter'), bool(e2.get('salt_hex'))))
    elif 'solflare_argon2' in n:
        e2 = n['solflare_argon2']
        print('    [diag] Argon2id envelope: ct=%dB nonce=%dB salt=%dB params=%s'
              % (len(e2['ct_hex']) // 2, len(e2['nonce_hex']) // 2,
                 len(e2['salt_hex']) // 2, e2.get('argon2params')))
    elif 'trustpbkdf2' not in n and 'cleartext' not in n and 'phantom' not in n:
        def fmt(opts):
            return '/'.join('%s:%dB' % (lb, len(b)) for lb, b in opts) or '(undecodable)'
        print('    [diag] fields: salt[%s] iv[%s] data[%s] iters=%s'
              % (fmt(_decode_field(n['salt'])), fmt(_decode_field(n['iv'])),
                 fmt(_decode_field(n['data'])), n.get('iterations')))
        print('    [diag] common shapes: salt 16-32B, iv 12/16B, data>=48B (ciphertext + 16B tag).')
        print('    [diag] if the password is definitely correct: search the scheme space with '
              '--probe (encodings x KDFs x cipher variants).')
        if (v.get('key') or '').startswith('SnapController'):
            print('    [diag] this record\'s key is SnapController: it is the encrypted '
                  'storage of a MetaMask Snap (each Snap uses its own password), not the '
                  'keyring mnemonic vault -')
            print('            failing to decrypt it with the main password is expected; your '
                  'mnemonic lives in the vault records that did hit.')
    path = os.path.join(outdir, 'vault_%02d_%s.json' % (idx, re.sub(r'\W+', '_', v['wallet'])))
    save_text(path, json.dumps({'location': {k: v[k] for k in
                                             ('wallet', 'browser', 'profile', 'storage', 'file', 'key')},
                                'vault': v['norm']}, ensure_ascii=False, indent=2,
                               default=_json_default))
    return None

def _rec_label(v):
    """Label record types honestly by their LevelDB key name - so you know
    whether what was decrypted is a mnemonic or something else. Without a
    key name (e.g. whole-file Firefox storage.js scans), fall back to an
    honest label derived from the wrapper type."""
    n = v['norm']
    if 'phantom' in n:
        k = (v.get('key') or '').lower()
        t = n['phantom']['type']
        if 'auth2-signer' in k:
            return 'Phantom auth2 signing key (not a mnemonic)'
        if t == 'phantom_key':
            return 'Phantom encryptionKey (outer password wrapper)'
        if 'privatekey' in k:
            return 'Phantom private-key record'
        if 'seed' in k:
            return 'Phantom seed record (the mnemonic lives here)'
        if t == 'phantom_seed':
            return 'Phantom seed/vault record (content confirmed after decryption)'
        return 'Phantom vault record (%s)' % t
    if 'cleartext' in n:
        return 'plaintext vault (no password needed)'
    if 'v3' in n:
        return '%s keystore record (mnemonic/private key lives here; keccak-mac authenticated)' % v['wallet']
    if 'trustpbkdf2' in n:
        return 'Trust PBKDF2 parameter record'
    if 'salted' in n:
        return 'CryptoJS/OpenSSL-Salted record (structural validation, not authenticated)'
    if 'solflare_legacy' in n:
        return '%s Crypto/CTR record (structural validation, not authenticated)' % v['wallet']
    if 'solflare_argon2' in n:
        return 'Solflare Argon2id envelope (best effort; AEAD tag decides)'
    if 'coinbase' in n:
        return 'Coinbase Wallet encrypted mnemonic record (verified against extension source)'
    if 'solflare_wd' in n:
        return 'Solflare walletdata encrypted record (verified against extension source)'
    if 'bitget_token' in n:
        return 'Bitget encrypted account material accounts.token (verified against extension source)'
    if 'bitget_meta' in n:
        return 'Bitget KDF metadata app.crypto'
    return v['wallet']

def main():
    ap = argparse.ArgumentParser(description='WoW_Wallet_Recover - offline browser wallet vault recovery (fully local, no network)')
    ap.add_argument('--passwords', help='password dictionary file (UTF-8, one per line)')
    ap.add_argument('--password', action='append', default=[], help='single password (repeatable)')
    ap.add_argument('--find-only', action='store_true', help='only locate and export vaults; do not try passwords')
    ap.add_argument('--wallet', help='only process wallets whose name contains this (e.g. MetaMask/Phantom/Trust)')
    ap.add_argument('--path', help='manually specify a browser User Data directory')
    ap.add_argument('--file', help='analyze a single file (.log/.ldb/.sst automatically use the '
                                   'LevelDB parser; other files are scanned as text)')
    ap.add_argument('--jobs', type=int, default=0, help='parallel processes (default = CPU count)')
    ap.add_argument('--deep', action='store_true', help='add slow schemes such as scrypt')
    ap.add_argument('--thorough', action='store_true', help='try more encoding combinations when fields are ambiguous')
    ap.add_argument('--dump', action='store_true',
                    help='export the target wallet raw storage records as JSON (no password '
                         'attempts) for format-support requests')
    ap.add_argument('--probe', action='store_true',
                    help='search the scheme space (encodings x KDFs x cipher variants) for '
                         'missed vaults - for cases where the password is known to be correct; '
                         'password count must be <= %d' % PROBE_PW_LIMIT)
    args = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except (AttributeError, ValueError):
        pass
    print('=== WoW_Wallet_Recover v1.0.0 (offline - no network access) ===')
    print('[1/5] Cryptographic self-test (AES/GCM/CBC/Salsa20/Poly1305/SecretBox/base58/BIP39/synthetic samples)...')
    errs = self_test()
    if errs:
        print('  [fail] %s' % '; '.join(errs))
        print('  self-test failed; stopping.')
        sys.exit(1)
    print('  all passed (AES backend: %s; SecretBox backend: built-in pure Python)'
          % ('cryptography' if HAVE_CRYPTOGRAPHY else 'built-in pure Python'))
    file_pwds = []
    if args.passwords:
        with open(args.passwords, encoding='utf-8-sig', errors='replace') as f:
            file_pwds = f.read().splitlines()
    pwds = list(dict.fromkeys(
        [p for p in PASSWORDS_MANUAL if p and not p.startswith('PASTE')]
        + args.password + file_pwds))
    extra = []
    for p in pwds:
        ps = p.strip()
        if ps and ps != p:
            extra.append(ps)
    pwds += [x for x in extra if x not in pwds]
    print('[2/5] %d passwords (after dedup)' % len(pwds))
    outdir = 'recovered_vaults'
    os.makedirs(outdir, exist_ok=True)
    if sys.platform == 'win32':
        print('  (Windows: output file permissions cannot be tightened as on macOS/Linux; '
              'please restrict access to %s/ yourself)' % outdir)
    print('[3/5] Scanning browser data...')
    print('  Browsers: Chrome/Edge/Brave/Chromium/Vivaldi/Opera (all platforms) + Firefox (basic)')
    print('  Wallets: MetaMask/Ronin (verified), Phantom (verified), Trust (V3 verified), '
          'OKX/Bitget/Binance/Coinbase (keystore family, checked against extension source), '
          'Solflare (best effort + --dump)')
    vaults = []
    if args.file:
        # --file mode shares the file_chunks -> ingest_chunk chain with the
        # directory scan
        target = {'wallet': 'manual file', 'style': 'unknown', 'browser': '-',
                  'profile': '-', 'storage': 'file', 'dir': ''}
        chunks, msgs = file_chunks(args.file)
        for msg in msgs:
            print('  [note] %s' % msg)
        for kt, blob in chunks:
            ingest_chunk(target, os.path.basename(args.file), kt, blob, vaults)
    else:
        targets = find_leveldb_dirs(args.path,
                                    args.wallet.lower() if args.wallet else None)
        print('  found %d wallet storage directories' % len(targets))
        if args.dump:
            ddir = os.path.join(outdir, 'dump')
            os.makedirs(ddir, exist_ok=True)
            for t in targets:
                safe = re.sub(r'\W+', '_', '%s_%s_%s' % (t['wallet'], t['browser'],
                                                          t['profile']))[:60]
                tdir = os.path.join(ddir, safe)
                os.makedirs(tdir, exist_ok=True)
                cnt = 0
                for fn in sorted(os.listdir(t['dir'])):
                    if not (re.fullmatch(r'\d+\.(log|ldb|sst)', fn)
                            or fn == 'storage.js' or fn.endswith('.json')):
                        continue
                    chunks2, _m2 = file_chunks(os.path.join(t['dir'], fn))
                    for i2, (kt2, blob2) in enumerate(chunks2):
                        if not blob2:
                            continue
                        rec = {'wallet': t['wallet'], 'storage': t['storage'],
                               'file': fn, 'key': kt2[:120],
                               'value': blob2[:1048576].decode('utf-8', 'replace')}
                        p2 = os.path.join(tdir, '%s__%02d.json'
                                          % (re.sub(r'\W+', '_', fn), i2))
                        save_text(p2, json.dumps(rec, ensure_ascii=False,
                                                 default=_json_default))
                        cnt += 1
                print('  exported %d raw records -> %s/' % (cnt, tdir))
            print('(--dump done; attach suspicious record JSONs to a GitHub issue to request '
                  'a custom decryptor)')
            return
        for t in targets:
            scan_dir(t, vaults)
    # Dedup: class A by (data,iv,salt); phantom by key signature; cleartext by content
    seen = set(); uniq = []
    for v in vaults:
        n = v['norm']
        if 'phantom' in n:
            k = ('ph', json.dumps(n['phantom']['key'], sort_keys=True))
        elif 'cleartext' in n:
            k = ('ct', n['cleartext'])
        elif 'v3' in n:
            k = ('v3', n['v3']['ct_hex'])
        elif 'trustpbkdf2' in n:
            k = ('tp', n['trustpbkdf2']['salt_hex'])
        elif 'salted' in n:
            k = ('salted', n['salted'])
        elif 'coinbase' in n:
            k = ('cb', n['coinbase']['secret_b64'][:80])
        elif 'solflare_wd' in n:
            k = ('sfw', (n['solflare_wd'].get('enc_b64')
                         or n['solflare_wd'].get('enc_b64n')
                         or n['solflare_wd'].get('enc_hex')
                         or n['solflare_wd'].get('enc_b58', ''))[:80])
        elif 'bitget_token' in n:
            k = ('bgt', n['bitget_token']['token'][:80])
        elif 'bitget_meta' in n:
            k = ('bgm', n['bitget_meta']['salt_hex'])
        elif 'coinbase_diag' in n:
            k = ('cbdiag', 'cb')
        elif 'bitget_diag' in n:
            k = ('bgdiag', 'bg')
        elif 'solflare_legacy' in n:
            k = ('sfl', n['solflare_legacy']['ct_hex'][:80])
        elif 'solflare_argon2' in n:
            k = ('sfa', n['solflare_argon2']['ct_hex'][:80])
        else:
            k = ('a', n.get('data'), n.get('iv'), n.get('salt'))
        if k in seen:
            continue
        seen.add(k); uniq.append(v)
    print('[4/5] extracted %d vault candidates:' % len(uniq))
    for i, v in enumerate(uniq, 1):
        v['_no'] = i
        n = v['norm']
        if 'phantom' in n:
            info = '%s (base58+SecretBox)' % _rec_label(v)
        elif 'cleartext' in n:
            info = 'plaintext (no password needed)'
        elif 'v3' in n:
            e = n['v3']
            info = '%s keystore (%s@%s+%s, keccak-mac authenticated)' % (
                v['wallet'], e['kdf'], e['c'],
                'aes-%d-ctr' % (e['key_bytes'] * 8))
        elif 'trustpbkdf2' in n:
            info = 'Trust PBKDF2 parameter record (salt+iterations; needed to decrypt the seeds)'
        elif 'salted' in n:
            info = 'CryptoJS-Salted record (EVP-MD5+AES-256-CBC, structural validation)'
        elif 'coinbase' in n:
            info = 'Coinbase Wallet encrypted mnemonic (PBKDF2@300k+AES-GCM, verified against extension source)'
        elif 'solflare_wd' in n:
            info = 'Solflare walletdata (PBKDF2@600k+SecretBox, verified against extension source)'
        elif 'bitget_token' in n:
            info = 'Bitget encrypted account material v2:iv:ct (AES-CBC, verified against extension source)'
        elif 'bitget_meta' in n:
            info = 'Bitget KDF metadata (kdfSalt+kdfIterations)'
        elif 'solflare_legacy' in n:
            info = 'Solflare legacy Crypto/CTR (counter IV, structural validation)'
        elif 'solflare_argon2' in n:
            info = 'Solflare Argon2id envelope (best effort)'
        else:
            info = 'iter=%s algo=%s' % (n.get('iterations'), n.get('algo'))
        print('  [%d] %-16s %-8s %-14s %s  %s'
              % (i, v['wallet'], v['browser'], v['profile'], v['storage'], info))
    if not args.file:
        # Wallet coverage diagnostics: answer "why don't I see wallet X" -
        # is the directory missing, or present without encrypted data (the
        # extension is installed but no wallet was created / the data is on
        # the phone), instead of staying silent about it
        print('  Wallet coverage diagnostics:')
        for nm in ('MetaMask', 'Ronin', 'Phantom', 'Trust Wallet',
                   'Coinbase Wallet', 'Solflare', 'OKX Wallet',
                   'Bitget Wallet', 'Binance Wallet',
                   'Binance Chain Wallet (legacy)', 'TokenPocket'):
            nd = sum(1 for t in targets if t['wallet'] == nm)
            nc = sum(1 for v in uniq if v['wallet'] == nm)
            if nd and nc:
                print('    + %-30s storage dirs %d, encrypted/plaintext records %d' % (nm, nd, nc))
            elif nd:
                print('    ~ %-30s found %d storage dirs, but no encrypted vault extracted - '
                      'the extension is installed but the wallet may not be created yet '
                      '(or the data is empty/plaintext only)' % (nm, nd))
            else:
                print('    - %-30s no storage directory found - this profile may not have the '
                      'extension installed/enabled (mobile-app wallets never appear in '
                      'browser data)' % nm)
        nu = sum(1 for t in targets if t['wallet'].startswith('unknown extension'))
        if nu:
            print('    [i] %d additional extension storage directories not in the list above '
                  '(extracted generically where possible)' % nu)
        # wallets with a directory but zero records (Solflare/Bitget) get an
        # automatic storage dump
        try:
            _pt = [t for t in targets if t['wallet'] in ('Solflare', 'Bitget Wallet')
                   and not any(v['wallet'] == t['wallet'] for v in uniq)]
            if _pt:
                _dp = dump_problem_wallet_storage(_pt, outdir)
                if _dp:
                    print('    [diag] Solflare/Bitget storage content exported: %s - please '
                          'attach it to a GitHub issue to request format support' % _dp)
        except Exception:
            pass
    if not uniq:
        print('\nNo vaults found. Checklist:')
        print('  1) Is the browser installed in a non-default location? (use --path)')
        print('  2) Are there multiple profiles / multiple browsers?')
        print('  3) Firefox needs --path pointing at the directory containing profiles.ini '
              '(auto-support is limited)')
        print('  4) Still stuck? Open a GitHub issue with the full output')
        return
    if args.find_only:
        for i, v in enumerate(uniq, 1):
            p = os.path.join(outdir, 'vault_%02d.json' % i)
            save_text(p, json.dumps(v['norm'], ensure_ascii=False, indent=2,
                                    default=_json_default))
            print('  exported: %s' % p)
        print('(find-only mode done; re-run without --find-only to attempt passwords)')
        return
    if not pwds:
        print('\nNo usable passwords: paste them into PASSWORDS_MANUAL or use a --passwords file')
        return
    jobs = args.jobs or (os.cpu_count() or 1)
    # late website-origin attribution for localStorage data (gap filler)
    for _vv in uniq:
        _nn = _vv['norm']
        if 'salted' in _nn and not _nn.get('website_origin') and _vv.get('key'):
            _mm = re.search(r'https?://[A-Za-z0-9.-]+', _vv['key'])
            if _mm:
                _nn['website_origin'] = _mm.group(0)
    print('[5/5] starting offline attempts (parallel processes: %d)' % jobs)
    print('  Note: GCM/SecretBox hits = cryptographic authentication; CBC hits = structural '
          'validation (probabilistic);')
    print('        if the correct password is not in your list, recovery is impossible - this '
          'tool does not do unlimited brute force')
    ok = 0; found_pwds = []; seen_plain = {}
    missed = []   # probe: missed generic vaults
    chain_added = []          # chained candidates: internal keys / derived strings from hits

    def _absorb(plain):
        """a hit's plaintext -> chained candidates (bare hex internal keys
        etc.), for retrying missed records"""
        for np_ in _chain_candidates(plain or ''):
            if np_ not in chain_added and np_ not in found_pwds:
                chain_added.append(np_)
    # ---- Phantom: all encryptionKeys x all seed records (no "consumptive"
    # pairing). One password first opens an ek to get the intermediate key,
    # which is shared by all seeds; so scan per password as a whole instead
    # of re-deriving per seed - fixing the "only one pair" bug and cutting
    # the KDF cost by an order of magnitude. ----
    ph_all = [v for v in uniq if 'phantom' in v['norm']]
    eks = [v['norm']['phantom']['key'] for v in ph_all
           if v['norm']['phantom']['type'] == 'phantom_key']
    ph_seed = [v for v in ph_all if v['norm']['phantom']['type'] == 'phantom_seed']
    ph_ids = {id(v) for v in ph_all}
    # Trust V3 records run after the parameter record: once the parameter
    # record hits, the derived hex enters found_pwds and the V3 secret
    # candidates reuse it without recomputation
    run_list = [v for v in uniq if id(v) not in ph_ids
                and 'trustpbkdf2' not in v['norm']
                and 'v3' not in v['norm']] + \
               [v for v in uniq if id(v) not in ph_ids and 'v3' in v['norm']]
    # ---- Trust current: trust:pbkdf2 parameter record -> derived secret ----
    tp_rec = next((v['norm']['trustpbkdf2'] for v in uniq
                   if 'trustpbkdf2' in v['norm']), None)
    global _TRUST_SALT, _TRUST_ITERS
    if tp_rec:
        _TRUST_SALT = bytes.fromhex(tp_rec['salt_hex'])
        _TRUST_ITERS = tp_rec['iterations']
        print('\n[i] Trust PBKDF2 parameter record: salt=%s iterations=%d'
              % (tp_rec['salt_hex'], _TRUST_ITERS))
        print('    Trust derived password = 0x + hex(PBKDF2-SHA512(password, this salt, iterations, dklen)) -')
        print('    candidates of 512/64 bytes x record/20000 iterations are injected (the mac '
              'decides which is real),')
        print('    used by both the V3 keystore records and the legacy trust:vault records')
    extra_pwds = []
    if _TRUST_SALT and len(pwds) <= 20:
        for p in pwds:
            # unlock-key derivation candidates (512/64 bytes x record/20000
            # iterations): 512B is the algorithm used by current builds
            extra_pwds.extend(trust_unlock_candidates(p, _TRUST_SALT, _TRUST_ITERS))
            extra_pwds.append(_keccak256(p.encode('utf-8')).hex())
        extra_pwds = list(dict.fromkeys(extra_pwds))
    if ph_seed:
        print('\n--- Phantom: %d encryptionKeys x %d seed records (two-layer SecretBox, '
              'authenticated decryption) ---' % (len(eks), len(ph_seed)))
        if not eks:
            print('    [!] no encryptionKey record found; the seeds cannot be decrypted.')
            print('        The record whose key contains phantom-labs.encryption.encryptionKey '
                  'is required;')
            print('        make sure the browser data directory is complete (both .log and .ldb files).')
        else:
            resolved = {}
            pool = list(dict.fromkeys(found_pwds + chain_added + pwds))
            while True:
                unresolved = [v for v in ph_seed if id(v) not in resolved]
                if not unresolved:
                    break
                tasks = [('phantom_bundle',
                          (eks, [v['norm']['phantom']['key'] for v in unresolved]),
                          pool)]
                hit = _run_tasks(tasks, jobs)
                new_hits = hit[1] if hit else []
                progress = False
                for pw, si, label, plain in new_hits:
                    v = unresolved[si]
                    if id(v) in resolved:
                        continue
                    resolved[id(v)] = (pw, label, plain)
                    progress = True
                if not progress:
                    break
                for v in ph_seed:
                    if id(v) in resolved and not v.get('_reported'):
                        pw, label, plain = resolved[id(v)]
                        report_hit(v['_no'], v, pw, label, plain, outdir, seen_plain)
                        v['_reported'] = True
                        ok += 1
                        if pw not in found_pwds:
                            found_pwds.append(pw)
                        _absorb(plain)
                unresolved2 = [v for v in ph_seed if id(v) not in resolved]
                if unresolved2:
                    print('    [..] %d seeds still unresolved, trying the remaining passwords...' % len(unresolved2))
                    pool = [p for p in pwds if p not in found_pwds]
                    if not pool:
                        break
            for v in ph_seed:
                if id(v) not in resolved:
                    report_miss(v['_no'], v, outdir)
    # ---- stage 1: full pool (hit passwords + chained candidates + user
    #      passwords [+ Trust derived strings]) ----
    for v in run_list:
        trust_v = (v['wallet'] == 'Trust Wallet')
        pool = list(dict.fromkeys(found_pwds + chain_added + pwds
                                  + (extra_pwds if trust_v else [])))
        hit_pw, hit_plain = decrypt_vault(v['_no'], v, pool, jobs, args.deep,
                                          args.thorough, outdir, seen_plain)
        if hit_pw is None:
            missed.append(v)
            continue
        ok += 1
        if hit_pw and hit_pw not in found_pwds:
            found_pwds.append(hit_pw)
        _absorb(hit_plain)
    # ---- stage 2 (chained retry): internal keys recovered from decrypted
    #      plaintexts (e.g. a 32-byte hex inside a Ronin passcode record = the
    #      real password of the main vault) are retried against missed
    #      records. Trust records get the full pool (including derived
    #      strings); others only get the new candidates. ----
    if missed and chain_added:
        print('\n[chain] recovered %d internal keys/derived strings from decrypted plaintexts; '
              'retrying them against %d missed records...' % (len(chain_added), len(missed)))
        still = []
        for v in missed:
            trust_v = (v['wallet'] == 'Trust Wallet')
            pool = list(dict.fromkeys(chain_added + pwds
                                      + (found_pwds + extra_pwds if trust_v else [])))
            hit_pw, hit_plain = decrypt_vault(v['_no'], v, pool, jobs, args.deep,
                                              args.thorough, outdir, seen_plain)
            if hit_pw is None:
                still.append(v)
                continue
            ok += 1
            if hit_pw and hit_pw not in found_pwds:
                found_pwds.append(hit_pw)
            _absorb(hit_plain)
        missed = still
    # ---- probe: password known but scheme unknown - search the scheme
    #      space for missed vaults ----
    # probe pool = user passwords + hit passwords + chained candidates
    # (internal keys are very likely correct passwords)
    probe_pool = list(dict.fromkeys(pwds + found_pwds + chain_added))
    if missed and (args.probe or len(probe_pool) <= 20):
        if len(probe_pool) > PROBE_PW_LIMIT:
            print('\n[probe] password pool of %d exceeds the limit of %d; skipping the '
                  'scheme-space search.' % (len(probe_pool), PROBE_PW_LIMIT))
            print('        First pin down the scheme with a known-correct password via '
                  '--probe, then run the full dictionary.')
        else:
            auto = 'auto ' if not args.probe else ''
            print('\n--- [probe] %sscheme-space search: %d missed vaults x %d passwords ---'
                  % (auto, len(missed), len(probe_pool)))
            print('    Variants: base64/hex encodings x PBKDF2(sha256/512/sha1)/scrypt/EVP/'
                  'direct hash x GCM (incl. tag-first / version prefix)/CBC/CTR/OpenSSL '
                  'format/SecretBox')
            for v in missed:
                if ('v3' in v['norm'] or 'trustpbkdf2' in v['norm']
                        or 'salted' in v['norm']
                        or 'solflare_legacy' in v['norm']
                        or 'solflare_argon2' in v['norm']
                        or 'coinbase' in v['norm']
                        or 'solflare_wd' in v['norm']
                        or 'bitget_token' in v['norm']
                        or 'bitget_meta' in v['norm']):
                    print('\n[probe] [%d] %s is a Trust V3/parameter record; already attempted '
                          'via the Trust scheme in the main flow; generic probe does not apply.'
                          % (v['_no'], v['wallet']))
                    continue
                schemes = probe_schemes(v['norm'])
                if not schemes:
                    print('\n[probe] [%d] %s: fields cannot be decoded to bytes; skipped '
                          '(see the exported JSON)' % (v['_no'], v['wallet']))
                    continue
                print('\n[probe] [%d] %s (%s/%s): %d scheme variants'
                      % (v['_no'], v['wallet'], v['browser'], v['profile'], len(schemes)))
                hit = _run_tasks([('a_vault', s, probe_pool) for s in schemes], jobs)
                if hit:
                    _, hits = hit
                    pw, _, label, plain = hits[0]
                    report_hit(v['_no'], v, pw, label, plain, outdir, seen_plain)
                    ok += 1
                    if pw not in found_pwds:
                        found_pwds.append(pw)
                    _absorb(plain)
                else:
                    print('    [probe] all %d variants missed.' % len(schemes))
                    print('    [probe] conclusion: either the password is not the one you think '
                          '(try unlocking once in the extension to verify), or the scheme is '
                          'outside the variant space - open a GitHub issue with the exported '
                          'vault_NN_*.json.')
    total_vaults = len(uniq) - (1 if tp_rec else 0)
    print('\nDone: %d/%d records recovered. Results are in the %s/ directory (handle with care!)'
          % (ok, total_vaults, outdir))
    print('[stats] these are record counts - one wallet produces several records (internal '
          'keys / mnemonic records etc.), not wallets.')
    print('[stats] deduplicated: %d unique plaintexts; %d more were identical to earlier '
          'plaintexts (merged, not re-saved); %d wallets involved.'
          % (len(_STAT_UNIQUE), _STAT_MERGED[0], len(_STAT_WALLETS)))

if __name__ == '__main__':
    main()
