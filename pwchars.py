#!/usr/bin/env python3
"""Print selected characters (1-indexed) of a password stored in macOS Keychain.

Usage:
    ./pwchars.py 4 7 15
    ./pwchars.py 4 7 15 --service "NatWest"      # keychain item name / server
    ./pwchars.py --list                          # list keychain items (no passwords)
    ./pwchars.py --all                           # whole entry as JSON (includes the full password!)

The full password is never printed; only the requested characters.
"""
import argparse
import json
import re
import subprocess
import sys

DEFAULT_SERVICE = "NatWest"


def fetch_password(service: str, debug: bool = False) -> str:
    # Match on label (the name shown in Keychain Access) or service/server,
    # for website (internet) passwords first, then generic ones.
    for kind in ("find-internet-password", "find-generic-password"):
        for field in ("-l", "-s"):
            cmd = ["security", kind, field, service, "-w"]
            result = subprocess.run(cmd, capture_output=True, text=True)
            if debug:
                print(f"[debug] {' '.join(cmd)}  ->  exit {result.returncode}", file=sys.stderr)
                if result.returncode != 0:
                    print(f"[debug]   stderr: {result.stderr.strip()}", file=sys.stderr)
            if result.returncode == 0:
                return result.stdout.rstrip("\n")
    if debug:
        # Metadata-only lookup (no -w, so no password is printed) to show what exists.
        for kind in ("find-internet-password", "find-generic-password"):
            cmd = ["security", kind, "-l", service]
            result = subprocess.run(cmd, capture_output=True, text=True)
            print(f"[debug] {' '.join(cmd)}  ->  exit {result.returncode}", file=sys.stderr)
            print(f"[debug]   stdout: {result.stdout.strip()}", file=sys.stderr)
            print(f"[debug]   stderr: {result.stderr.strip()}", file=sys.stderr)
    sys.exit(f"No keychain item found for '{service}'. Use --service to set its name.")


def parse_attr(output: str, key: str):
    """Pull a quoted attribute (e.g. acct, srvr) out of `security` metadata output."""
    m = re.search(r'^\s*"?%s"?\s*<[^>]*>=(?:0x[0-9A-Fa-f]+\s+)?(?:"(.*)"|<NULL>)\s*$' % key, output, re.M)
    return m.group(1) if m and m.group(1) is not None else None


def fetch_entry(service: str, debug: bool = False) -> dict:
    """Return the whole keychain entry: title, username, password and site."""
    for kind in ("find-internet-password", "find-generic-password"):
        for field in ("-l", "-s"):
            meta = subprocess.run(["security", kind, field, service], capture_output=True, text=True)
            if debug:
                print(f"[debug] security {kind} {field} {service}  ->  exit {meta.returncode}", file=sys.stderr)
            if meta.returncode != 0:
                continue
            pw = subprocess.run(["security", kind, field, service, "-w"], capture_output=True, text=True)
            if pw.returncode != 0:
                continue
            out = meta.stdout
            return {
                "title": parse_attr(out, "labl") or parse_attr(out, "0x00000007"),
                "username": parse_attr(out, "acct"),
                "password": pw.stdout.rstrip("\n"),
                "site": parse_attr(out, "srvr") or parse_attr(out, "svce"),
            }
    sys.exit(f"No keychain item found for '{service}'. Use --service to set its name.")


def list_items() -> list:
    """List password items (metadata only, no secrets) from the keychain search list."""
    result = subprocess.run(["security", "dump-keychain"], capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"security dump-keychain failed: {result.stderr.strip()}")
    items = set()
    for record in re.split(r"^keychain: ", result.stdout, flags=re.M):
        m = re.search(r'^class: "(genp|inet)"', record, re.M)
        if not m:
            continue
        kind = "internet" if m.group(1) == "inet" else "generic"
        label = parse_attr(record, "0x00000007") or parse_attr(record, "labl")
        service = parse_attr(record, "srvr") or parse_attr(record, "svce")
        account = parse_attr(record, "acct")
        items.add((kind, label or "", service or "", account or ""))
    return sorted(items, key=lambda i: (i[1].lower(), i[2].lower(), i[3].lower()))


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("positions", nargs="*", type=int, metavar="N", help="three 1-based positions")
    p.add_argument("--all", action="store_true", help="print the entire entry (title, username, password, site) as JSON")
    p.add_argument("--list", action="store_true", help="list the password items in the keychain (no passwords shown)")
    p.add_argument("--service", default=DEFAULT_SERVICE, help=f"keychain item name (default: {DEFAULT_SERVICE})")
    p.add_argument("--debug", action="store_true", help="show the keychain lookups being tried (never prints the password)")
    args = p.parse_args()

    if args.list:
        print(json.dumps([dict(zip(("type", "label", "service", "account"), i)) for i in list_items()], indent=2))
        return

    if args.all:
        print(json.dumps(fetch_entry(args.service, args.debug), indent=2))
        return

    if len(args.positions) != 3:
        p.error("exactly three positions are required (or use --all)")
    password = fetch_password(args.service, args.debug)
    for pos in args.positions:
        if not 1 <= pos <= len(password):
            sys.exit(f"Position {pos} is out of range (password has {len(password)} characters).")
        print(f"Character {pos}: {password[pos - 1]}")


if __name__ == "__main__":
    main()
