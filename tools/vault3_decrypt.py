#!/usr/bin/env python3
"""Independent, clean-room reader for Vault v3 files, written only from SPEC.md.

Purpose: (1) prove the specification is complete and matches the program;
(2) a way to get your data back without the Vault program, if ever needed.
Slow (pure-Python Serpent): fine for small files and the index, not for big dossiers.

  pip install argon2-cffi cryptography py7zr
  python3 vault3_decrypt.py <file.vault|index.db> --out DIR     (asks for the passwords)
"""
import argparse, getpass, hashlib, hmac, io, os, struct, sys, unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CHUNK = 1 << 20
HEADER = 82
PRESETS = {(262144, 3, 4), (1048576, 4, 4)}  # Standard, Paranoid

# ---------------------------------------------------------------- Serpent
# Classic bitslice description from the Serpent paper (Anderson, Biham, Knudsen).
SBOX = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
    [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
    [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
    [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
    [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
]
M32 = 0xFFFFFFFF


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def sbox(i, w):
    out = [0, 0, 0, 0]
    for bit in range(32):
        v = sum(((w[l] >> bit) & 1) << l for l in range(4))
        s = SBOX[i][v]
        for l in range(4):
            out[l] |= ((s >> l) & 1) << bit
    return out


def serpent_subkeys(key):
    k = bytearray(key) + b"\0" * (32 - len(key))
    if len(key) < 32:
        k[len(key)] |= 1
    w = list(struct.unpack("<8I", bytes(k)))
    for i in range(132):
        w.append(rotl(w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ 0x9E3779B9 ^ i, 11))
    w = w[8:]
    return [sbox((3 - i) % 8, w[4 * i:4 * i + 4]) for i in range(33)]


def serpent_encrypt(K, block):
    x = list(struct.unpack("<4I", block))
    for r in range(32):
        x = [a ^ b for a, b in zip(x, K[r])]
        x = sbox(r % 8, x)
        if r < 31:
            x[0] = rotl(x[0], 13); x[2] = rotl(x[2], 3)
            x[1] ^= x[0] ^ x[2]; x[3] ^= x[2] ^ ((x[0] << 3) & M32)
            x[1] = rotl(x[1], 1); x[3] = rotl(x[3], 7)
            x[0] ^= x[1] ^ x[3]; x[2] ^= x[3] ^ ((x[1] << 7) & M32)
            x[0] = rotl(x[0], 5); x[2] = rotl(x[2], 22)
        else:
            x = [a ^ b for a, b in zip(x, K[32])]
    return struct.pack("<4I", *x)


def serpent_ctr(key, iv, data):
    K = serpent_subkeys(key)
    ctr = int.from_bytes(iv, "big")
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = serpent_encrypt(K, ((ctr + off // 16) % (1 << 128)).to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[off:off + 16], ks))
    return bytes(out)


# ---------------------------------------------------------------- XChaCha20
def hchacha20(key, nonce16):
    c = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s = c + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))

    def qr(a, b, cc, d):
        s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 16)
        s[cc] = (s[cc] + s[d]) & M32; s[b] = rotl(s[b] ^ s[cc], 12)
        s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 8)
        s[cc] = (s[cc] + s[d]) & M32; s[b] = rotl(s[b] ^ s[cc], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xchacha20(key, nonce24, data):
    sub = hchacha20(key, nonce24[:16])
    nonce = b"\0" * 4 + b"\0" * 4 + nonce24[16:]  # 32-bit counter 0, then 96-bit nonce
    c = Cipher(algorithms.ChaCha20(sub, nonce), mode=None).encryptor()
    return c.update(data)


# ---------------------------------------------------------------- keys
def secret(kind, passwords):
    s = b"vault-v3/secret" + kind + bytes([len(passwords)])
    for p in passwords:
        n = unicodedata.normalize("NFC", p).encode()
        s += struct.pack(">I", len(n)) + n
    return s


def hkdf_sha3_256(salt, ikm, info, n):
    prk = hmac.new(salt, ikm, hashlib.sha3_256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha3_256).digest()
        out += t
        i += 1
    return out[:n]


def decrypt(blob, passwords):
    h = blob[:HEADER]
    if h[:4] != b"VLT3" or h[4] != 3:
        raise ValueError("not a v3 Vault file")
    kind = h[5:6]
    mem, iters, lanes = struct.unpack(">III", h[6:18])
    if (mem, iters, lanes) not in PRESETS:
        raise ValueError("unknown key settings")
    need = 2 if kind == b"F" else 3
    master = hash_secret_raw(secret(kind, passwords[:need]), h[18:50], time_cost=iters, memory_cost=mem,
                             parallelism=lanes, hash_len=32, type=Type.ID)
    fsalt = h[50:82]
    k_aes = hkdf_sha3_256(fsalt, master, b"vault-v3/aes256gcm", 32)
    k_xch = hkdf_sha3_256(fsalt, master, b"vault-v3/xchacha20", 32)
    k_srp = hkdf_sha3_256(fsalt, master, b"vault-v3/serpent256", 32)
    k_mac = hkdf_sha3_256(fsalt, master, b"vault-v3/hmac-sha3-512", 64)
    rest, i, out = blob[HEADER:], 0, bytearray()
    full = CHUNK + 16 + 64
    while True:
        if len(rest) < 80:
            raise ValueError("cut off or damaged")
        n = min(len(rest), full)
        last = n == len(rest)
        chunk, rest = rest[:n], rest[n:]
        aad = h + struct.pack(">Q", i) + bytes([last])
        ct, tag = chunk[:-64], chunk[-64:]
        if not hmac.compare_digest(hmac.new(k_mac, aad + ct, hashlib.sha3_512).digest(), tag):
            raise ValueError("wrong password, or the file is damaged or was modified")
        c2 = serpent_ctr(k_srp, struct.pack(">QQ", i, 0), ct)
        c1 = xchacha20(k_xch, b"\0" * 16 + struct.pack(">Q", i), c2)
        out += AESGCM(k_aes).decrypt(struct.pack(">IQ", 0, i), c1, aad)
        i += 1
        if last:
            return kind, bytes(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--out", default="vault3-out")
    a = ap.parse_args()
    pws = [os.environ.get(f"VAULT_PW{i}") or getpass.getpass(f"Password {i}: ") for i in (1, 2, 3)]
    kind, plain = decrypt(open(a.file, "rb").read(), pws)
    (n,) = struct.unpack(">I", plain[:4])
    path, data = plain[4:4 + n].decode(), plain[4 + n:]
    print(f"kind {kind.decode()}, stored path: {path!r}, archive {len(data)} bytes")
    import py7zr
    base = os.path.join(a.out, *[p for p in path.split("/") if p not in ("", ".", "..")])
    with py7zr.SevenZipFile(io.BytesIO(data)) as z:
        entries = z.list()
        names = [e.filename for e in entries]
        # Vault 0.5-0.6.3 wrote folder entries without the folder attribute; some
        # readers see them as empty files. Treat a name that is a parent of other
        # names as a folder.
        files = [e.filename for e in entries if not e.is_directory and not any(n.startswith(e.filename + "/") for n in names)]
        if path.endswith("/") or path == "":
            os.makedirs(base, exist_ok=True)
            z.extract(path=base, targets=files)
        else:  # old single-file Android vault: the stored path is the file name
            os.makedirs(os.path.dirname(base) or ".", exist_ok=True)
            tmp = base + ".tmp-extract"
            z.extract(path=tmp, targets=files)
            os.rename(os.path.join(tmp, files[0]), base)
            os.rmdir(tmp)
        got = files
    print(f"{len(got)} file(s) extracted under", base)


if __name__ == "__main__":
    main()
