"""Explicit local provisioning: python -m backend.security.auth.bootstrap."""
import argparse
from getpass import GetPassWarning, getpass
import sys
import warnings
import sqlite3

from argon2.exceptions import HashingError

from .users import UserConfigurationError, UserStore


def main(argv: list[str] | tuple[str, ...] = ()) -> int:
    parser = argparse.ArgumentParser(description="Provision local AgentGuard accounts")
    parser.add_argument("--admin", action="store_true", help="Provision the separate admin account only")
    args = parser.parse_args(argv)
    store = UserStore()
    try:
        store.initialize()
        if args.admin:
            missing = ("admin",) if store.get_by_username("admin") is None else ()
        else:
            missing = store.missing_demo_users()
        if not missing:
            print("Admin already initialized; no changes." if args.admin else "Demo accounts already initialized; no changes.")
            return 0
        passwords = {}
        with warnings.catch_warnings():
            # Refuse input if the terminal cannot hide the password.
            warnings.simplefilter("error", GetPassWarning)
            for username in missing:
                password = getpass(f"New password for {username}: ")
                if password != getpass(f"Confirm password for {username}: "):
                    print("Password confirmation mismatch; no accounts changed.", file=sys.stderr)
                    return 1
                passwords[username] = password
        if args.admin:
            created = ("admin",) if store.seed_admin(passwords["admin"]) else ()
        else:
            created = store.seed_demo_users(passwords)
        print("Created: " + (", ".join(created) or "none"))
        return 0
    except (UserConfigurationError, ValueError, GetPassWarning, EOFError, KeyboardInterrupt, OSError, sqlite3.Error, HashingError):
        print("Initialization failed; check configuration, password requirements and terminal access.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

