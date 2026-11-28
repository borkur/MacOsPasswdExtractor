#!/usr/bin/env python3
"""Print selected characters (1-indexed) of a password stored in macOS Keychain.

Usage:
    ./pwchars.py 4 7 15
    ./pwchars.py 4 7 15 --service "NatWest"      # keychain item name / server

The full password is never printed; only the requested characters.
"""
import argparse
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


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("positions", nargs=3, type=int, metavar="N", help="three 1-based positions")
    p.add_argument("--service", default=DEFAULT_SERVICE, help=f"keychain item name (default: {DEFAULT_SERVICE})")
    p.add_argument("--debug", action="store_true", help="show the keychain lookups being tried (never prints the password)")
    args = p.parse_args()

    password = fetch_password(args.service, args.debug)
    for pos in args.positions:
        if not 1 <= pos <= len(password):
            sys.exit(f"Position {pos} is out of range (password has {len(password)} characters).")
        print(f"Character {pos}: {password[pos - 1]}")


if __name__ == "__main__":
    main()
