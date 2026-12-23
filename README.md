# Ransomware file recovery

A Python tool that recovers files locked by a ransomware demo, when you have the
password. It is for lab and incident response practice.

Inspired by Josh Madakor's
[DecrypterPOC](https://github.com/joshmadakor1/DecrypterPOC). This repository
first held a copy of that project. The code here is new.

## What this version does differently

The original deletes each locked file after it tries to decrypt it, even when the
password is wrong. In a real incident, that can destroy the only copy.

| | Original | This version |
|---|---|---|
| Locked files | Deleted | Never changed |
| Files that already exist | Overwritten | Kept |
| Where it looks | Desktop, Documents, Pictures | The folder you choose |
| Password | Written in the code | Asked for when it runs |
| Record | Text log | CSV with a SHA-256 for each recovered file |

## Try it

The `samples` folder has one good file and one damaged file. The password is
`lab-password`. It needs Python 3.8 or newer.

```sh
pip install -r requirements.txt
python3 recover.py samples --report report.csv
```

Output:

```
Locked files found: 2
FAILED  samples/damaged.txt.jcrypt: damaged or incomplete file
OK      samples/meeting-notes.txt.jcrypt

1 of 2 recovered. The locked files were not changed.
Report saved to report.csv
```

The tool never replaces a file. To run it again, use a new report name and move
the recovered files first.

Add `--dry-run` to list the locked files without recovering anything.

## How it works

1. It reads the salt from the first 32 bytes of the file.
2. It turns the password and salt into a key with PBKDF2.
3. It decrypts the rest with AES-256 in CBC mode.
4. It checks the padding, then writes the recovered copy next to the locked file.

## Tests

```sh
python3 tests/test_recover.py
```

## Limits

- It needs the correct password. It does not break the encryption.
- This file format has no built-in check for changes. A wrong password can pass
  the padding check by chance, about 1 time in 256. Open the recovered files
  before you delete the locked ones.
- It reads each file into memory, so very large files need a lot of it.

Use it only on lab files or on files you are allowed to recover.
