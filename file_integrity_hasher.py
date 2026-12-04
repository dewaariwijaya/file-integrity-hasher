#!/usr/bin/env python3
"""file-integrity-hasher — SHA-256 file and directory hasher with a manifest.

Create a manifest of cryptographic hashes for a file or a whole directory
tree, then verify it later to spot any change: modified files, deleted
files, and files that were added since the manifest was made. The classic
use is tamper detection — hash a backup, a download, or a config folder
once, keep the manifest somewhere safe, and re-check it whenever you want
proof that nothing changed.

Manifest format (one file per line, like sha256sum with the size added):

    # file-integrity-hasher manifest v1
    # algorithm: sha256
    # created: 2026-12-05T08:15:00+09:00
    # root: my-backup
    <hex-digest>  <size-in-bytes>  <relative/path/to/file>

Usage:
    python3 file_integrity_hasher.py create <path> [--output manifest.sha256]
    python3 file_integrity_hasher.py verify <manifest> [root]
    python3 file_integrity_hasher.py --sample          # offline demo (OK)
    python3 file_integrity_hasher.py --sample-tamper   # offline demo (tampering caught)
    python3 file_integrity_hasher.py --sample --json

Options:
    --algorithm {sha256,sha512,blake2b}   hash algorithm (default: sha256)
    --exclude PATTERN                     skip paths matching a glob (repeatable)
    --json                                machine-readable output
    --quiet                               only print the final summary

Exit codes: 0 = manifest written / everything verified OK,
1 = verification found differences, 2 = usage error or unreadable input.

Python 3.8+ standard library only. Everything runs locally; nothing is
uploaded anywhere. Authorised use only: hash files and directories you own
or are authorised to audit — a hash manifest is an audit record, so keep
the manifest itself somewhere the files being checked cannot overwrite it.
"""

import argparse
import fnmatch
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

VERSION = "1.0.0"
MANIFEST_HEADER = "# file-integrity-hasher manifest v1"
ALGORITHMS = ("sha256", "sha512", "blake2b")
# Noise that is almost never worth hashing: version-control metadata,
# Python bytecode caches and the manifest itself.
DEFAULT_EXCLUDES = (".git/*", ".git", "__pycache__/*", "*.pyc", "*.pyo")
CHUNK_SIZE = 1024 * 1024  # read files in 1 MiB chunks


class UsageError(Exception):
    """A usage error: bad arguments, missing file, unreadable input."""


def hash_file(path, algorithm):
    """Return (hex digest, size in bytes) for one file, streaming it."""
    digest = hashlib.new(algorithm)
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def is_excluded(relative_path, patterns):
    """True if a slash-separated relative path matches any glob pattern."""
    for pattern in patterns:
        if fnmatch.fnmatch(relative_path, pattern):
            return True
        # A directory pattern such as ".git/*" should also exclude the
        # directory itself, and a bare name should match at any depth.
        if fnmatch.fnmatch(os.path.basename(relative_path), pattern):
            return True
        if relative_path.startswith(pattern.rstrip("/*") + "/"):
            return True
    return False


def collect_files(root, excludes, manifest_abspath=None):
    """Walk a file or directory tree and return sorted relative file paths.

    Symlinks are not followed and are reported as skipped: hashing a link
    target would silently hash a file outside the tree being audited.
    """
    files, skipped = [], []
    if os.path.isfile(root):
        if os.path.islink(root):
            skipped.append((os.path.basename(root), "symlink (not followed)"))
        else:
            files.append(os.path.basename(root))
        return files, skipped

    if not os.path.isdir(root):
        raise UsageError("not a file or directory: %s" % root)

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune excluded directories so their contents are never listed.
        dirnames[:] = sorted(
            d for d in dirnames
            if not is_excluded(
                os.path.relpath(os.path.join(dirpath, d), root), excludes)
        )
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if manifest_abspath and os.path.abspath(full) == manifest_abspath:
                continue  # never hash the manifest we are writing
            if os.path.islink(full):
                skipped.append((rel, "symlink (not followed)"))
            elif is_excluded(rel, excludes):
                skipped.append((rel, "excluded"))
            else:
                files.append(rel)
    return sorted(files), skipped


def write_manifest(path, algorithm, root_label, entries):
    """Write a manifest file. entries: list of (digest, size, rel path)."""
    created = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    lines = [
        MANIFEST_HEADER,
        "# algorithm: %s" % algorithm,
        "# created: %s" % created,
        "# root: %s" % root_label,
        "# files: %d" % len(entries),
    ]
    for digest, size, rel in entries:
        lines.append("%s  %d  %s" % (digest, size, rel))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return created


def read_manifest(path):
    """Parse a manifest file. Returns (algorithm, entries dict, header)."""
    if not os.path.isfile(path):
        raise UsageError("manifest not found: %s" % path)
    algorithm = "sha256"
    entries = {}
    try:
        with open(path, encoding="utf-8") as handle:
            for lineno, raw in enumerate(handle, 1):
                line = raw.rstrip("\n")
                if not line:
                    continue
                if line.startswith("#"):
                    if line.startswith("# algorithm:"):
                        algorithm = line.split(":", 1)[1].strip()
                    continue
                parts = line.split(None, 2)
                if len(parts) != 3:
                    raise UsageError(
                        "manifest %s line %d is malformed: %r" % (path, lineno, line)
                    )
                digest, size, rel = parts
                try:
                    int(size)
                except ValueError:
                    raise UsageError(
                        "manifest %s line %d has a bad size: %r" % (path, lineno, size)
                    )
                entries[rel] = (digest, int(size))
    except UnicodeDecodeError:
        raise UsageError("manifest is not valid UTF-8 text: %s" % path)
    if algorithm not in ALGORITHMS:
        raise UsageError("manifest uses unsupported algorithm: %s" % algorithm)
    if not entries:
        raise UsageError("manifest contains no file entries: %s" % path)
    return algorithm, entries


def cmd_create(args):
    """Hash a file or directory tree and write a manifest."""
    target = args.path
    if not os.path.exists(target):
        raise UsageError("not found: %s" % target)
    excludes = list(DEFAULT_EXCLUDES) + list(args.exclude or [])
    output = args.output or "manifest.sha256"
    manifest_abspath = os.path.abspath(output)

    if os.path.isdir(target):
        root_label = os.path.basename(os.path.abspath(target)) or target
        rel_files, skipped = collect_files(target, excludes, manifest_abspath)
        base = target
    else:
        root_label = os.path.basename(target)
        rel_files, skipped = collect_files(target, excludes, manifest_abspath)
        base = os.path.dirname(os.path.abspath(target)) or "."

    entries = []
    errors = []
    for rel in rel_files:
        full = os.path.join(base, rel) if os.path.isdir(target) else target
        try:
            digest, size = hash_file(full, args.algorithm)
        except OSError as exc:
            errors.append((rel, str(exc)))
            continue
        entries.append((digest, size, rel))

    created = write_manifest(output, args.algorithm, root_label, entries)

    result = {
        "command": "create",
        "algorithm": args.algorithm,
        "root": root_label,
        "manifest": output,
        "created": created,
        "files_hashed": len(entries),
        "files_skipped": len(skipped),
        "files_errored": len(errors),
        "skipped": [{"path": p, "reason": r} for p, r in skipped],
        "errors": [{"path": p, "error": e} for p, e in errors],
    }
    if args.json:
        print(json.dumps(result, indent=2))
    elif not args.quiet:
        print("Manifest written: %s" % output)
        print("  Algorithm: %s | Root: %s | Files hashed: %d"
              % (args.algorithm, root_label, len(entries)))
        for rel, reason in skipped:
            print("  skipped: %s (%s)" % (rel, reason))
        for rel, error in errors:
            print("  ERROR: %s — %s" % (rel, error))
    if errors:
        return 2
    return 0


def cmd_verify(args):
    """Re-hash everything in a manifest and report differences."""
    algorithm, entries = read_manifest(args.manifest)
    root = args.root or os.path.dirname(os.path.abspath(args.manifest)) or "."
    if not os.path.isdir(root):
        raise UsageError("root directory not found: %s" % root)

    ok, changed, missing, errored = [], [], [], []
    for rel in sorted(entries):
        expected_digest, expected_size = entries[rel]
        full = os.path.join(root, rel)
        if not os.path.exists(full):
            missing.append(rel)
            continue
        if os.path.islink(full):
            errored.append((rel, "is now a symlink (not followed)"))
            continue
        try:
            digest, size = hash_file(full, algorithm)
        except OSError as exc:
            errored.append((rel, str(exc)))
            continue
        if digest == expected_digest and size == expected_size:
            ok.append(rel)
        else:
            changed.append({
                "path": rel,
                "expected_size": expected_size, "actual_size": size,
                "expected_hash": expected_digest, "actual_hash": digest,
            })

    # Files present on disk but absent from the manifest are new, not
    # verified — worth flagging, since a new file in an audited folder
    # is exactly what tamper detection is for. The manifest file itself
    # is not counted: it normally lives inside the folder it audits.
    excludes = list(DEFAULT_EXCLUDES)
    disk_files, _ = collect_files(
        root, excludes, manifest_abspath=os.path.abspath(args.manifest))
    new = sorted(set(disk_files) - set(entries))

    clean = not changed and not missing and not new and not errored
    result = {
        "command": "verify",
        "manifest": args.manifest,
        "root": root,
        "algorithm": algorithm,
        "ok": len(ok),
        "changed": changed,
        "missing": missing,
        "new": new,
        "errors": [{"path": p, "error": e} for p, e in errored],
        "verdict": "OK — nothing changed" if clean else "DIFFERENCES FOUND",
    }
    if args.json:
        print(json.dumps(result, indent=2))
    elif not args.quiet:
        print("Verifying %s against %s" % (args.manifest, root))
        for rel in ok:
            print("  OK       %s" % rel)
        for item in changed:
            print("  CHANGED  %s (size %d -> %d)"
                  % (item["path"], item["expected_size"], item["actual_size"]))
        for rel in missing:
            print("  MISSING  %s" % rel)
        for rel in new:
            print("  NEW      %s (not in manifest)" % rel)
        for rel, error in errored:
            print("  ERROR    %s — %s" % (rel, error))
        print("---")
        print("%s: %d OK, %d changed, %d missing, %d new, %d errors"
              % (result["verdict"], len(ok), len(changed),
                 len(missing), len(new), len(errored)))
    return 0 if clean else 1


def run_sample(args, tamper):
    """Offline demo on the bundled samples directory.

    Creates a manifest for samples/, verifies it (all OK), and — with
    --sample-tamper — copies the samples to a temp dir, modifies one file
    and deletes another, then verifies the same manifest against the
    tampered copy so the CHANGED / MISSING lines are visible.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    samples = os.path.join(here, "samples")
    if not os.path.isdir(samples):
        raise UsageError("samples directory not found next to the script: %s"
                         % samples)
    manifest = os.path.join(tempfile.gettempdir(), "file-integrity-sample.sha256")
    create_args = argparse.Namespace(
        path=samples, output=manifest, algorithm="sha256",
        exclude=[], json=False, quiet=True)
    if cmd_create(create_args) != 0:
        raise UsageError("sample manifest creation failed")
    verify_args = argparse.Namespace(
        manifest=manifest, root=samples, json=args.json, quiet=False)
    print("== Sample: create manifest for samples/ and verify it ==")
    status = cmd_verify(verify_args)
    if tamper:
        with tempfile.TemporaryDirectory(prefix="fih-tamper-") as tmp:
            import shutil
            copy = os.path.join(tmp, "samples")
            shutil.copytree(samples, copy)
            with open(os.path.join(copy, "hello.txt"), "a",
                      encoding="utf-8") as handle:
                handle.write("An attacker was here.\n")
            os.remove(os.path.join(copy, "notes", "checklist.txt"))
            print("\n== Sample: same manifest vs a tampered copy "
                  "(one file edited, one deleted) ==")
            tamper_args = argparse.Namespace(
                manifest=manifest, root=copy, json=args.json, quiet=False)
            tamper_status = cmd_verify(tamper_args)
            print("\nTamper demo: verification correctly reported differences "
                  "(exit %d)." % tamper_status)
    return status


def build_parser():
    parser = argparse.ArgumentParser(
        prog="file_integrity_hasher.py",
        description="SHA-256 file/directory hasher: write a manifest, "
                    "verify it later, catch tampering.")
    sub = parser.add_subparsers(dest="command")

    create = sub.add_parser("create", help="hash a file or directory, write a manifest")
    create.add_argument("path", help="file or directory to hash")
    create.add_argument("--output", "-o", default=None,
                        help="manifest file to write (default: manifest.sha256)")
    create.add_argument("--algorithm", default="sha256", choices=ALGORITHMS)
    create.add_argument("--exclude", action="append", default=[],
                        help="skip paths matching this glob (repeatable)")
    create.add_argument("--json", action="store_true")
    create.add_argument("--quiet", "-q", action="store_true")

    verify = sub.add_parser("verify", help="re-hash and compare against a manifest")
    verify.add_argument("manifest", help="manifest file to check")
    verify.add_argument("root", nargs="?", default=None,
                        help="directory the manifest paths are relative to "
                             "(default: the manifest's own directory)")
    verify.add_argument("--json", action="store_true")
    verify.add_argument("--quiet", "-q", action="store_true")

    parser.add_argument("--sample", action="store_true",
                        help="offline demo: create + verify a manifest for samples/")
    parser.add_argument("--sample-tamper", action="store_true",
                        help="offline demo: verify the sample manifest against a "
                             "tampered copy (shows CHANGED / MISSING)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable output (with --sample)")
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.sample_tamper:
            return run_sample(args, tamper=True)
        if args.sample:
            return run_sample(args, tamper=False)
        if args.command == "create":
            return cmd_create(args)
        if args.command == "verify":
            return cmd_verify(args)
        parser.print_help()
        return 2
    except UsageError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
