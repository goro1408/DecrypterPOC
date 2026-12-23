"""Tests for recover.py. They use temporary files only."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import recover  # noqa: E402
from cryptography.hazmat.primitives import padding  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402


def make_sample(data, password):
    """Build one locked sample in memory, so the tests need no real ransomware."""
    salt = os.urandom(recover.SALT_SIZE)
    key, iv = recover.derive_key_and_iv(password, salt)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return salt + encryptor.update(padded) + encryptor.finalize()


class TestRecover(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def add(self, name, data, password="lab-password"):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(make_sample(data, password))
        return path

    def run_tool(self, *options, password="lab-password"):
        env = dict(os.environ, RECOVERY_PASSWORD=password)
        return subprocess.run(
            [sys.executable, str(ROOT / "recover.py"), str(self.folder), *options],
            capture_output=True, text=True, env=env)

    def test_round_trip(self):
        for data in (b"", b"hello", b"x" * 16, os.urandom(5000)):
            self.assertEqual(recover.decrypt(make_sample(data, "pw"), "pw"), data)

    def test_recovers_subfolders_and_keeps_locked_files(self):
        first = self.add("notes.txt.jcrypt", b"notes")
        second = self.add("sub/photo.jpg.jcrypt", b"photo")
        before = first.read_bytes()
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.folder / "notes.txt").read_bytes(), b"notes")
        self.assertEqual((self.folder / "sub/photo.jpg").read_bytes(), b"photo")
        self.assertEqual(first.read_bytes(), before)
        self.assertTrue(second.exists())

    def test_never_overwrites_a_file(self):
        self.add("notes.txt.jcrypt", b"old")
        (self.folder / "notes.txt").write_bytes(b"newer work")
        result = self.run_tool()
        self.assertEqual(result.returncode, 1)
        self.assertEqual((self.folder / "notes.txt").read_bytes(), b"newer work")

    def test_damaged_file_does_not_stop_the_rest(self):
        self.add("a.txt.jcrypt", b"good")
        (self.folder / "b.txt.jcrypt").write_bytes(b"too short")
        result = self.run_tool("--report", str(self.folder / "report.csv"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("1 of 2 recovered", result.stdout)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse((self.folder / "b.txt").exists())
        self.assertIn("damaged", (self.folder / "report.csv").read_text())

    def test_report_never_replaces_a_file(self):
        locked = self.add("a.txt.jcrypt", b"good")
        before = locked.read_bytes()
        result = self.run_tool("--report", str(locked))
        self.assertIn("Could not create the report", result.stderr)
        self.assertEqual(locked.read_bytes(), before)
        self.assertFalse((self.folder / "a.txt").exists())

    def test_unusual_file_names(self):
        self.add("\u30e1\u30e2.txt.jcrypt", b"memo")
        env = dict(os.environ, RECOVERY_PASSWORD="lab-password",
                   PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
        result = subprocess.run(
            [sys.executable, str(ROOT / "recover.py"), str(self.folder)],
            capture_output=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.folder / "\u30e1\u30e2.txt").read_bytes(), b"memo")

    def test_wrong_password_is_reported(self):
        # Fixed salt, so the result is the same on every run.
        key, iv = recover.derive_key_and_iv("right", b"s" * 32)
        encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        body = encryptor.update(b"hello" + bytes([11]) * 11) + encryptor.finalize()
        with self.assertRaises(recover.RecoveryError):
            recover.decrypt(b"s" * 32 + body, "wrong")

    def test_dry_run_changes_nothing(self):
        self.add("notes.txt.jcrypt", b"notes")
        result = self.run_tool("--dry-run")
        self.assertEqual(result.returncode, 0)
        self.assertFalse((self.folder / "notes.txt").exists())


if __name__ == "__main__":
    unittest.main()
