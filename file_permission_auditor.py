#!/usr/bin/env python3
"""File Permission Auditor - flag risky permissions (world-writable, exposed secrets)."""
import argparse
import os
import stat
import sys

SENSITIVE = (".pem", ".key", ".p12", ".pfx", ".env", "id_rsa", "id_ed25519",
             ".credentials", ".aws", "credentials.json", ".netrc", ".gnupg")

def audit(root):
    problems = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                mode = os.stat(path).st_mode
            except OSError:
                continue
            total += 1
            perms = stat.S_IMODE(mode)
            rel = os.path.relpath(path, root)
            if perms & 0o002:
                problems.append((rel, "World-writable (%s)" % oct(perms)))
            if perms & 0o004 and name.lower().endswith(SENSITIVE):
                problems.append((rel, "World-readable sensitive file (%s)" % oct(perms)))
            if perms & 0o111 and name.lower().endswith((".txt", ".md", ".csv", ".json")):
                problems.append((rel, "Data file is executable (%s)" % oct(perms)))
            if name in ("id_rsa", "id_ed25519") and perms & 0o077:
                problems.append((rel, "Private key readable by group/others (%s) - should be 600" % oct(perms)))
    return total, problems

def main():
    p = argparse.ArgumentParser(description="Audit file permissions in a directory.")
    p.add_argument("path", nargs="?", default=".", help="Directory to audit (default: current)")
    a = p.parse_args()
    if not os.path.isdir(a.path):
        print("Not a directory: %s" % a.path)
        return 1
    total, problems = audit(a.path)
    print("Scanned %d files under %s" % (total, a.path))
    if not problems:
        print("OK - no risky permissions found.")
        return 0
    print("Found %d issue(s):" % len(problems))
    for path, msg in problems:
        print("  [!] %s - %s" % (path, msg))
    return 0

if __name__ == "__main__":
    sys.exit(main())
