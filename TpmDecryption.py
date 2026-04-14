
"""
Decrypt all TPM-encrypted files under a directory.
- Prompts user to input the key (hex).
- Automatic TPM+GUID derivation is commented out for optional use.
"""

import os
import sys
import json
import binascii
import hashlib
import subprocess
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    print("Missing dependency 'cryptography'. Install with: pip install cryptography", file=sys.stderr)
    raise

MAGIC = b"TPMENCv1"
NONCE_LEN = 12
DEFAULT_DIR = Path(__file__).parent / "Test"

def decrypt_aes_gcm(key: bytes, blob: bytes) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("Not a TPM-encrypted file")
    nonce = blob[len(MAGIC):len(MAGIC)+NONCE_LEN]
    ct = blob[len(MAGIC)+NONCE_LEN:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, associated_data=None)

def read_file(path: Path) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def write_file(path: Path, data: bytes):
    tmp = path.with_suffix(path.suffix + ".tmpdec")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)

def iter_files(root: Path):
    for p in root.rglob("*"):
        if p.is_file():
            yield p

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Decrypt TPM-encrypted files (user key input)")
    parser.add_argument("--dir", "-d", dest="rootdir", type=Path, default=DEFAULT_DIR)
    args = parser.parse_args()

    root = args.rootdir
    if not root.exists() or not root.is_dir():
        print(f"Directory not found: {root}", file=sys.stderr)
        return 1


    while True:
        key_hex = input("Enter decryption key (hex): ").strip()
        try:
            key = binascii.unhexlify(key_hex)
            break
        except Exception:
            print("Invalid hex key. Please try again.")

    """
    # Automatic TPM+GUID derivation (optional)
    tpm_info = get_tpm_info()
    tpm_serialized = serialize_tpm(tpm_info)
    key = derive_tpm_key(tpm_serialized, length=32, include_guid=True)
    """

    total = 0; decrypted = 0; skipped = 0; errors = 0
    for fpath in iter_files(root):
        total += 1
        try:
            data = read_file(fpath)
        except Exception as e:
            print(f"[Error] reading {fpath}: {e}", file=sys.stderr)
            errors += 1
            continue

        if len(data) < len(MAGIC) or not data.startswith(MAGIC):
            skipped += 1
            continue

        try:
            plaintext = decrypt_aes_gcm(key, data)
            write_file(fpath, plaintext)
            decrypted += 1
        except Exception as e:
            print(f"[Error] decrypting {fpath}: {e}", file=sys.stderr)
            errors += 1

    print("\nDecryption complete.")
    print(f"Files examined: {total}, Decrypted: {decrypted}, Skipped: {skipped}, Errors: {errors}")

if __name__ == "__main__":
    sys.exit(main())
