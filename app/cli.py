"""Command line helpers. Usage:
    python -m app.cli create-admin you@example.com      (asks for the password; nothing is echoed)
    python -m app.cli promote you@example.com           (make an existing user an admin)
    python -m app.cli ftp-account you@example.com       (create/reset that admin's FTP password; shown once)
"""
import argparse
import getpass
import sys

from sqlalchemy import select

from app.security import EMAIL_RE, hash_password, password_problem
from db.models import User
from db.session import SessionLocal


def create_admin(email: str, password: str | None = None) -> int:
    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        print("Invalid e-mail address.")
        return 1
    if password is None:
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat password: "):
            print("Passwords do not match.")
            return 1
    if problem := password_problem(password):
        print(problem)
        return 1
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.email == email)):
            print("That e-mail already exists; use `promote` to make it an admin.")
            return 1
        db.add(User(email=email, password_hash=hash_password(password), role="admin"))
        db.commit()
    print(f"Admin {email} created.")
    return 0


def promote(email: str) -> int:
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email.strip().lower()))
        if not user:
            print("No such user.")
            return 1
        user.role = "admin"
        db.commit()
    print(f"{email} is now an admin.")
    return 0


def ftp_account(email: str) -> int:
    from app.services import ftp_accounts
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email.strip().lower()))
        if not user or user.role != "admin":
            print("No such administrator. Create one first with: python -m app.cli create-admin EMAIL")
            return 1
        account, password = ftp_accounts.create_or_rotate(db, user)
    print(f"FTP account: {account.username}\nFTP password (shown once): {password}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("create-admin").add_argument("email")
    sub.add_parser("promote").add_argument("email")
    sub.add_parser("ftp-account").add_argument("email")
    args = parser.parse_args(argv)
    return {"create-admin": create_admin, "promote": promote, "ftp-account": ftp_account}[args.cmd](args.email)


if __name__ == "__main__":
    sys.exit(main())
