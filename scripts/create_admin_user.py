import sys
import getpass
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from datetime import datetime
from sqlalchemy.orm import sessionmaker

from app.database.base import Base
from app.database.session import engine
from app.core.security import get_password_hash, validate_password_strength
from app.models.user import User
from app.config import ROLE_PERMISSIONS

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def print_header(text: str):
    print("\n" + "=" * 60)
    print(text)
    print("=" * 60)


def validate_email_format(email: str) -> bool:
    return "@" in email and "." in email.split("@")[-1]


def prompt_for_user_details():
    print_header("SOC Insight AI - Create Administrator Account")

    username = input("Username: ").strip()
    while not username or len(username) < 3:
        print("  Username must be at least 3 characters.")
        username = input("Username: ").strip()

    email = input("Email: ").strip()
    while not validate_email_format(email):
        print("  Please enter a valid email address.")
        email = input("Email: ").strip()

    full_name = input("Full name: ").strip()
    while not full_name:
        full_name = input("Full name: ").strip()

    department = input("Department (optional, press Enter to skip): ").strip() or None

    while True:
        password = getpass.getpass("Password: ")
        is_valid, errors = validate_password_strength(password)
        if not is_valid:
            print("  Password does not meet requirements:")
            for err in errors:
                print(f"    - {err}")
            continue

        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("  Passwords do not match. Try again.")
            continue

        break

    return {
        "username": username,
        "email": email,
        "full_name": full_name,
        "department": department,
        "password": password,
    }


def create_admin_from_args(args) -> dict:
    is_valid, errors = validate_password_strength(args.password)
    if not is_valid:
        print_header("Password validation failed")
        for err in errors:
            print(f"  - {err}")
        sys.exit(1)

    return {
        "username": args.username,
        "email": args.email,
        "full_name": args.full_name,
        "department": args.department,
        "password": args.password,
    }


def create_admin_user(user_data: dict, role: str = "admin"):
    db = SessionLocal()

    try:
        existing_username = db.query(User).filter(User.username == user_data["username"]).first()
        if existing_username:
            print(f"\n  ERROR: Username '{user_data['username']}' already exists.")
            sys.exit(1)

        existing_email = db.query(User).filter(User.email == user_data["email"]).first()
        if existing_email:
            print(f"\n  ERROR: Email '{user_data['email']}' already exists.")
            sys.exit(1)

        if role not in ROLE_PERMISSIONS:
            print(f"\n  ERROR: Invalid role '{role}'. Must be one of: {list(ROLE_PERMISSIONS.keys())}")
            sys.exit(1)

        new_user = User(
            username=user_data["username"],
            email=user_data["email"],
            full_name=user_data["full_name"],
            department=user_data["department"],
            hashed_password=get_password_hash(user_data["password"]),
            role=role,
            is_active=True,
            is_locked=False,
            is_superuser=(role == "admin"),
            failed_login_attempts=0,
            created_at=datetime.utcnow(),
        )

        db.add(new_user)
        db.commit()
        db.refresh(new_user)

        print_header("Account created successfully")
        print(f"  Username: {new_user.username}")
        print(f"  Email: {new_user.email}")
        print(f"  Role: {new_user.role}")
        print(f"  Permissions: {len(ROLE_PERMISSIONS.get(role, []))} granted")
        print(f"  User ID: {new_user.id}")
        print("\n  You can now log in to SOC Insight AI with these credentials.")

        return new_user

    except Exception as e:
        db.rollback()
        print(f"\n  ERROR: Failed to create user: {e}")
        sys.exit(1)
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description="Create an administrator account for SOC Insight AI")
    parser.add_argument("--username", help="Username for the new account")
    parser.add_argument("--email", help="Email address for the new account")
    parser.add_argument("--full-name", help="Full name for the new account")
    parser.add_argument("--password", help="Password for the new account (not recommended via CLI; prefer interactive mode)")
    parser.add_argument("--department", default=None, help="Department name (optional)")
    parser.add_argument("--role", default="admin", choices=list(ROLE_PERMISSIONS.keys()), help="Role to assign (default: admin)")
    parser.add_argument("--non-interactive", action="store_true", help="Skip interactive prompts; requires --username, --email, --full-name, --password")

    args = parser.parse_args()

    Base.metadata.create_all(bind=engine)

    if args.non_interactive:
        if not all([args.username, args.email, args.full_name, args.password]):
            print("ERROR: --non-interactive requires --username, --email, --full-name, and --password")
            sys.exit(1)
        user_data = create_admin_from_args(args)
    else:
        user_data = prompt_for_user_details()

    create_admin_user(user_data, role=args.role)


if __name__ == "__main__":
    main()