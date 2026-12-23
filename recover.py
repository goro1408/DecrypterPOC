#!/usr/bin/env python3
"""Recover files that a ransomware demo locked with the .jcrypt format.

It works on a folder you choose, checks each result, and writes a report. It
never deletes or changes a locked file, so you can always try again.

Use it only on lab files or on files you are allowed to recover.

Usage:
    python3 recover.py ./locked --dry-run
    python3 recover.py ./locked --report report.csv
"""

import argparse
import csv
import getpass
import hashlib
import os
import sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    sys.exit("This tool needs one package. Run: pip install -r requirements.txt")

# The .jcrypt layout: 32 bytes of salt, then AES-256-CBC data.
EXTENSION = ".jcrypt"
SALT_SIZE = 32
BLOCK_SIZE = 16
ROUNDS = 50_000


class RecoveryError(Exception):
    """A file could not be recovered. The message says why."""


def derive_key_and_iv(password, salt):
    """Turn the password and salt into the AES key and starting block."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=48, salt=salt,
                     iterations=ROUNDS)
    material = kdf.derive(password.encode("utf-8"))
    return material[:32], material[32:]


def decrypt(data, password):
    """Return the original bytes, or raise RecoveryError."""
    body = data[SALT_SIZE:]
    if len(body) < BLOCK_SIZE or len(body) % BLOCK_SIZE:
        raise RecoveryError("damaged or incomplete file")
    key, iv = derive_key_and_iv(password, data[:SALT_SIZE])
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(body) + decryptor.finalize()
    unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        raise RecoveryError("wrong password or damaged file") from None


def recover_file(locked, password):
    """Write the recovered copy next to the locked file. Return its SHA-256."""
    target = locked.with_suffix("")
    if target.exists():
        raise RecoveryError(f"{target.name} already exists")
    data = decrypt(locked.read_bytes(), password)
    # Mode "x" fails if the file appeared since the check above.
    with open(target, "xb") as output:
        output.write(data)
    return hashlib.sha256(data).hexdigest()


def find_locked(folder):
    """List the locked files, without following links out of the folder."""
    return sorted(path for path in folder.rglob("*" + EXTENSION)
                  if path.is_file() and not path.is_symlink())


def parse_args():
    parser = argparse.ArgumentParser(
        description="Recover files locked with the .jcrypt format.")
    parser.add_argument("folder", type=Path, help="Folder with the locked files")
    parser.add_argument("--dry-run", action="store_true",
                        help="List the locked files and stop")
    parser.add_argument("--report", type=Path, metavar="FILE",
                        help="Save the results as CSV")
    return parser.parse_args()


def main():
    args = parse_args()
    # Show unusual file names instead of crashing on them.
    sys.stdout.reconfigure(errors="backslashreplace")
    if not args.folder.is_dir():
        sys.exit(f"Not a folder: {args.folder}")
    files = find_locked(args.folder)
    print(f"Locked files found: {len(files)}")
    if args.dry_run or not files:
        for path in files:
            print(f"  {path}")
        return 0

    report = None
    if args.report:
        # Mode "x" refuses to replace a file. Open it first, so a bad path stops
        # the run before any work is done.
        try:
            report = open(args.report, "x", newline="", encoding="utf-8",
                          errors="backslashreplace")
        except OSError as error:
            sys.exit(f"Could not create the report: {error}")

    password = os.environ.get("RECOVERY_PASSWORD") or getpass.getpass("Password: ")
    rows = []
    for path in files:
        try:
            rows.append((str(path), "recovered", recover_file(path, password)))
            print(f"OK      {path}")
        except (RecoveryError, OSError) as error:
            rows.append((str(path), f"failed: {error}", ""))
            print(f"FAILED  {path}: {error}")

    recovered = sum(1 for row in rows if row[1] == "recovered")
    print(f"\n{recovered} of {len(rows)} recovered. The locked files were not changed.")
    if report:
        with report:
            writer = csv.writer(report)
            writer.writerow(("file", "result", "sha256"))
            writer.writerows(rows)
        print(f"Report saved to {args.report}")
    return 0 if recovered == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
