
"""
PUF-based recursive folder encryption.

Encrypts all files under the "Test" folder using a device-unique key
derived from CPU, MAC, and OS information.
Original files are replaced in-place.
"""

import os
import sys
import hashlib
import platform
import uuid
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    print("Missing dependency 'cryptography'. Install with: pip install cryptography", file=sys.stderr)
    raise

# ---------- Config ----------
DEFAULT_DIR = Path(__file__).parent / "Test"
NONCE_LEN = 12
MAGIC = b"PUFv1"  # header to identify encrypted files

# ---------- PUF simulation ----------
def get_device_entropy():
    cpu_info = platform.processor() or ""
    mac = str(uuid.getnode())
    os_info = platform.platform() or ""
    combined = "|".join([cpu_info, mac, os_info])
    return combined.encode("utf-8")

def derive_key_from_entropy(entropy_bytes, key_len=32):
    digest = hashlib.sha256(entropy_bytes).digest()
    return digest[:key_len]

# ---------- AES-GCM ----------
def encrypt_aes_gcm(key: bytes, plaintext: bytes) -> bytes:
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LEN)
    ct = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return MAGIC + nonce + ct

# ---------- File helpers ----------
def read_file(path: Path) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def write_file(path: Path, data: bytes):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)

def iter_files(root: Path):
    for p in root.rglob("*"):
        if p.is_file():
            yield p

# ---------- Main ----------
def main():
    root = DEFAULT_DIR
    if not root.exists() or not root.is_dir():
        print(f"Directory not found: {root}", file=sys.stderr)
        return 1

    # Derive key
    entropy = get_device_entropy()
    key = derive_key_from_entropy(entropy, 32)
    print(f"Device-derived PUF key (hex): {key.hex()}\n")

    total = 0
    encrypted = 0
    skipped = 0
    errors = 0

    for fpath in iter_files(root):
        total += 1
        try:
            data = read_file(fpath)
        except Exception as e:
            print(f"[Error] reading {fpath}: {e}", file=sys.stderr)
            errors += 1
            continue

        if data.startswith(MAGIC):
            skipped += 1
            continue  # already encrypted

        try:
            new_data = encrypt_aes_gcm(key, data)
            write_file(fpath, new_data)
            encrypted += 1
        except Exception as e:
            print(f"[Error] encrypting {fpath}: {e}", file=sys.stderr)
            errors += 1

    print("\nEncryption complete.")
    print(f"Total files examined: {total}")
    print(f"Encrypted: {encrypted}")
    print(f"Skipped (already encrypted): {skipped}")
    print(f"Errors: {errors}")

    return 0

if __name__ == "__main__":
    sys.exit(main())
