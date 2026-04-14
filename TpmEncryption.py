
"""
Encrypt all files under a directory with TPM-derived key, optionally combined with Machine GUID.
Files already starting with MAGIC are skipped.

Usage:
    python TpmEncryption.py --dir ./Test --include-guid  # include Machine GUID for unique-per-device keys
    python TpmEncryption.py --dir ./Test --save-key key.bin
"""

import os
import sys
import json
import argparse
import binascii
import hashlib
import subprocess
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
except ImportError:
    print("Missing dependency 'cryptography'. Install with: pip install cryptography", file=sys.stderr)
    raise

MAGIC = b"TPMENCv1"   # 8 bytes marker
NONCE_LEN = 12
DEFAULT_DIR = Path(__file__).parent / "Test"

# ---------- TPM helpers ----------
def get_tpm_info(timeout: int = 10):
    ps_command = 'Get-Tpm | ConvertTo-Json -Depth 5'
    shells = ["pwsh", "powershell"]
    for shell in shells:
        try:
            proc = subprocess.run([shell, "-NoProfile", "-Command", ps_command],
                                  capture_output=True, text=True, timeout=timeout)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        stdout = proc.stdout.strip() if proc.stdout else ""
        stderr = proc.stderr.strip() if proc.stderr else ""
        if stderr:
            if "administrator" in stderr.lower() or "access is denied" in stderr.lower():
                print(f"[Warning] PowerShell/Admin may be required: {stderr}", file=sys.stderr)
            else:
                print(f"[PowerShell stderr]: {stderr}", file=sys.stderr)
        if not stdout:
            continue
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            return stdout
    return None

def serialize_tpm(tpm_obj) -> bytes:
    if tpm_obj is None:
        return b""
    try:
        if isinstance(tpm_obj, (dict, list)):
            s = json.dumps(tpm_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            return s.encode("utf-8")
        else:
            return str(tpm_obj).encode("utf-8")
    except Exception:
        return str(tpm_obj).encode("utf-8")

def get_machine_guid() -> bytes:
    try:
        import winreg
    except ImportError:
        raise RuntimeError("winreg not available: must run on Windows.")
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ)
        value, _ = winreg.QueryValueEx(key, "MachineGuid")
        winreg.CloseKey(key)
        return value.encode("utf-8")
    except Exception as e:
        raise RuntimeError(f"Failed to read MachineGuid from registry: {e}")

def derive_tpm_key(tpm_serialized: bytes, length: int = 32, include_guid: bool = True) -> bytes:
    sha = hashlib.sha512()
    if include_guid:
        try:
            guid = get_machine_guid()
        except Exception as e:
            print(f"[Warning] Could not read Machine GUID: {e}", file=sys.stderr)
            guid = b""
        sha.update(b"MKGUID:"); sha.update(hashlib.sha256(guid).digest())
    sha.update(b"TPMJSON:"); sha.update(hashlib.sha256(tpm_serialized).digest())
    sha.update(b"DERIVE-V1")
    master_entropy = sha.digest()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=b"tpm-device-key"
    )
    return hkdf.derive(master_entropy)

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
    tmp = path.with_suffix(path.suffix + ".tmpenc")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)

def iter_files(root: Path):
    for p in root.rglob("*"):
        if p.is_file():
            yield p

# ---------- Main ----------
def main():
    parser = argparse.ArgumentParser(description="Encrypt files with TPM-derived key.")
    parser.add_argument("--dir", "-d", dest="rootdir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--len", "-l", dest="length", type=int, default=32)
    parser.add_argument("--save-key", dest="save_key", type=Path, default=None)
    parser.add_argument("--hex-only", action="store_true")
    parser.add_argument("--include-guid", action="store_true", help="Include Machine GUID in key (unique per device)")
    args = parser.parse_args()

    root = args.rootdir
    if not root.exists() or not root.is_dir():
        print(f"Directory not found: {root}", file=sys.stderr)
        return 1

    tpm_info = get_tpm_info()
    if tpm_info is None:
        print("[Error] Could not obtain TPM info", file=sys.stderr)
        return 2
    tpm_serialized = serialize_tpm(tpm_info)
    key = derive_tpm_key(tpm_serialized, args.length, include_guid=args.include_guid)
    hexkey = binascii.hexlify(key).decode()

    total = 0; skipped = 0; encrypted = 0; errors = 0
    for fpath in iter_files(root):
        total += 1
        try:
            data = read_file(fpath)
        except Exception as e:
            print(f"[Error] reading {fpath}: {e}", file=sys.stderr)
            errors += 1
            continue
        if len(data) >= len(MAGIC) and data.startswith(MAGIC):
            skipped += 1
            continue
        try:
            enc_blob = encrypt_aes_gcm(key, data)
            write_file(fpath, enc_blob)
            encrypted += 1
        except Exception as e:
            print(f"[Error] encrypting {fpath}: {e}", file=sys.stderr)
            errors += 1

    if args.save_key:
        try:
            with open(args.save_key, "wb") as kf:
                kf.write(key)
            save_msg = f"Saved raw key to {args.save_key}"
        except Exception as e:
            save_msg = f"Failed to save key: {e}"
    else:
        save_msg = None

    if args.hex_only:
        print(hexkey)
    else:
        print("Encryption complete.")
        print(f"Directory: {root}")
        print(f"Files examined: {total}")
        print(f"Encrypted: {encrypted}")
        print(f"Skipped: {skipped}")
        print(f"Errors: {errors}")
        if save_msg:
            print(save_msg)
        print("Derived key (hex):", hexkey)

if __name__ == "__main__":
    sys.exit(main())
