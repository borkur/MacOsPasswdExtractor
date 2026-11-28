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


def fetch_password(service: str) -> str:
    # Try a generic password item first, then an internet password (e.g. Safari-saved).
    for kind in ("find-generic-password", "find-internet-password"):
        result = subprocess.run(
            ["security", kind, "-s", service, "-w"],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            return result.stdout.rstrip("\n")
    sys.exit(f"No keychain item found for '{service}'. Use --service to set its name.")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("positions", nargs=3, type=int, metavar="N", help="three 1-based positions")
    p.add_argument("--service", default=DEFAULT_SERVICE, help=f"keychain item name (default: {DEFAULT_SERVICE})")
    args = p.parse_args()

    password = fetch_password(args.service)
    for pos in args.positions:
        if not 1 <= pos <= len(password):
            sys.exit(f"Position {pos} is out of range (password has {len(password)} characters).")
        print(f"Character {pos}: {password[pos - 1]}")


if __name__ == "__main__":
    main()
