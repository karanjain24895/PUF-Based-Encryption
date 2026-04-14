"""
PUF-based folder decryption with optional manual key input.

Decrypts all PUF-encrypted files under the "Test" folder.
Original files are replaced in-place.
Key can be provided manually or derived from device (PUF simulation).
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
MAGIC = b"PUFv1"  # must match encryption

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
def decrypt_aes_gcm(key: bytes, blob: bytes) -> bytes:
    if len(blob) < len(MAGIC) + NONCE_LEN + 16:
        raise ValueError("Encrypted blob too short")
    if not blob.startswith(MAGIC):
        raise ValueError("Not a PUF-encrypted file")
    nonce = blob[len(MAGIC):len(MAGIC)+NONCE_LEN]
    ct = blob[len(MAGIC)+NONCE_LEN:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, associated_data=None)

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

    # ---------- Key input ----------
    key_input = input("Enter hex key (leave empty to use device PUF key): ").strip()
    if key_input:
        import binascii
        key = binascii.unhexlify("".join(key_input.split()))
    else:
        # Uncomment the following lines to use automatic device-derived PUF key
        # entropy = get_device_entropy()
        # key = derive_key_from_entropy(entropy, 32)
        print("[Error] No key provided. Please provide a hex key to decrypt.")
        return 1

    print(f"Using key (hex): {key.hex()}\n")

    total = 0
    decrypted = 0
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

        if not data.startswith(MAGIC):
            skipped += 1
            continue  # not encrypted

        try:
            plaintext = decrypt_aes_gcm(key, data)
            write_file(fpath, plaintext)
            decrypted += 1
        except Exception as e:
            print(f"[Error] decrypting {fpath}: {e}", file=sys.stderr)
            errors += 1

    print("\nDecryption complete.")
    print(f"Total files examined: {total}")
    print(f"Decrypted: {decrypted}")
    print(f"Skipped (not encrypted): {skipped}")
    print(f"Errors: {errors}")

    return 0

if __name__ == "__main__":
    sys.exit(main())
