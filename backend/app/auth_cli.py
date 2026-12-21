import argparse
from getpass import getpass

from app.db.session import SessionLocal
from app.models.user import UserRole
from app.schemas.auth import UserCreate
from app.services.auth_service import UserConflict, create_user


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage SupplyChain Sentinel users.")
    parser.add_argument(
        "command",
        choices=["create-admin"],
        help="Create the first administrator account.",
    )
    parser.add_argument("--username", required=True, help="Administrator username.")
    args = parser.parse_args()

    password = getpass("Password (at least 12 characters): ")
    confirmation = getpass("Confirm password: ")
    if len(password) < 12:
        parser.error("Password must contain at least 12 characters.")
    if password != confirmation:
        parser.error("Passwords do not match.")

    try:
        user_data = UserCreate(
            username=args.username,
            password=password,
            role=UserRole.ADMIN,
        )
    except ValueError as exc:
        parser.error(str(exc))

    with SessionLocal() as db:
        try:
            user = create_user(
                db,
                user_data.username,
                user_data.password,
                role=user_data.role,
            )
        except UserConflict as exc:
            parser.error(str(exc))
    print(f"Administrator '{user.username}' created.")


if __name__ == "__main__":
    main()
