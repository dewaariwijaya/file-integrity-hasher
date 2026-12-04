# file-integrity-hasher

Hash a file or a whole directory tree (SHA-256 by default), save the hashes
in a manifest, and verify the manifest later to catch any tampering: changed
files, deleted files, and files that appeared since the manifest was made.

The classic use is tamper detection — hash a backup, a download, or a
config folder once, keep the manifest somewhere safe, and re-check it
whenever you want proof that nothing changed. A single changed byte in any
file changes its hash completely, so verification is exact, not a guess.

## Usage

No installation needed — Python 3.8+ standard library only. Everything
runs locally; nothing is uploaded anywhere.

```sh
# Hash a directory and write a manifest
python3 file_integrity_hasher.py create my-backup --output manifest.sha256

# Verify it later (paths are relative to the manifest's own directory)
python3 file_integrity_hasher.py verify manifest.sha256

# Hash a single file, or pick another algorithm
python3 file_integrity_hasher.py create report.pdf -o report.sha256
python3 file_integrity_hasher.py create my-backup --algorithm sha512

# Skip files with a glob (repeatable); .git, __pycache__ and *.pyc are
# skipped by default
python3 file_integrity_hasher.py create my-backup --exclude "*.log" --exclude "tmp/*"
```

Try the bundled examples first (fully offline):

```sh
python3 file_integrity_hasher.py --sample          # create + verify: all OK
python3 file_integrity_hasher.py --sample-tamper   # verify against a copy
                                                   # with one file edited and
                                                   # one deleted: CHANGED + MISSING
```

Add `--json` for machine-readable output. Exit codes: `0` = manifest
written / everything verified OK, `1` = verification found differences,
`2` = usage error or unreadable input.

## Example run

```sh
$ python3 file_integrity_hasher.py create samples --output /tmp/sample-manifest.sha256
Manifest written: /tmp/sample-manifest.sha256
  Algorithm: sha256 | Root: samples | Files hashed: 2

$ cat /tmp/sample-manifest.sha256
# file-integrity-hasher manifest v1
# algorithm: sha256
# created: 2026-12-04T23:12:53+00:00
# root: samples
# files: 2
aac8f4a896e5874ae875b2c052d7d05d58e76ce64426bd88e010761440586eb5  138  hello.txt
bf237a8e950e9dbfe2c57b6c5d90bd3587f568d2535b3d5e32401b4971792568  325  notes/checklist.txt

$ python3 file_integrity_hasher.py verify /tmp/sample-manifest.sha256 samples
Verifying /tmp/sample-manifest.sha256 against samples
  OK       hello.txt
  OK       notes/checklist.txt
---
OK — nothing changed: 2 OK, 0 changed, 0 missing, 0 new, 0 errors

$ python3 file_integrity_hasher.py --sample-tamper
== Sample: create manifest for samples/ and verify it ==
Verifying /tmp/file-integrity-sample.sha256 against .../samples
  OK       hello.txt
  OK       notes/checklist.txt
---
OK — nothing changed: 2 OK, 0 changed, 0 missing, 0 new, 0 errors

== Sample: same manifest vs a tampered copy (one file edited, one deleted) ==
Verifying /tmp/file-integrity-sample.sha256 against /tmp/fih-tamper-.../samples
  CHANGED  hello.txt (size 138 -> 160)
  MISSING  notes/checklist.txt
---
DIFFERENCES FOUND: 0 OK, 1 changed, 1 missing, 0 new, 0 errors
```

## What verification reports

| Result    | Meaning |
|-----------|---------|
| `OK`      | File matches the manifest (same hash and size) |
| `CHANGED` | File exists but its bytes differ from the manifest |
| `MISSING` | File listed in the manifest is gone |
| `NEW`     | File on disk was not in the manifest |
| `ERROR`   | File could not be read (permissions, broken link) |

Symlinks are never followed and are reported as skipped: hashing a link
target would silently hash a file outside the tree being audited. The
manifest file itself is never hashed into its own manifest, and never
flagged as `NEW` when it lives inside the folder it audits.

## The manifest format

One file per line — a hash, the file size in bytes, and the path relative
to the audited root — with a small comment header naming the algorithm,
creation time and root folder:

```
# file-integrity-hasher manifest v1
# algorithm: sha256
# created: 2026-12-04T23:12:53+00:00
# root: samples
# files: 2
aac8f4a8...  138  hello.txt
bf237a8e...  325  notes/checklist.txt
```

It is plain text, so you can inspect it, diff it, or store it in version
control. Supported algorithms: `sha256` (default), `sha512`, `blake2b`.

## Authorised use only

This tool hashes files and directories you own or are authorised to audit.
A hash manifest is an audit record: store it somewhere the files being
checked cannot overwrite it — if an attacker can rewrite both your files
and your manifest, verification proves nothing. Keep a copy of the
manifest offline (a USB stick, a separate machine, a printed hash for a
single critical file) for the cases that matter.
