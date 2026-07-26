"""
One-time migration: assign orphaned CSPM data (no user_id) to a specific user.

Usage:
    python migrate_data_to_user.py
    python migrate_data_to_user.py --email other@example.com
"""
import argparse
import asyncio
import sys

from app.database import get_db, close_db


async def find_user(db, email: str):
    """Resolve user by exact email, with fallback for common typo variants."""
    normalized = email.strip().lower()
    user = await db["users"].find_one({"email": normalized})
    if user:
        return user, normalized

    # Fallback: abdulbaseerk vs abdulbaseer typo
    if "abdulbaseerk" in normalized:
        alt = normalized.replace("abdulbaseerk", "abdulbaseer")
        user = await db["users"].find_one({"email": alt})
        if user:
            print(f"Note: matched existing account '{alt}' (typo variant of '{normalized}')")
            return user, alt
    elif "abdulbaseer" in normalized:
        alt = normalized.replace("abdulbaseer", "abdulbaseerk")
        user = await db["users"].find_one({"email": alt})
        if user:
            print(f"Note: matched existing account '{alt}'")
            return user, alt

    return None, normalized


async def migrate(email: str) -> None:
    db = get_db()

    user, resolved_email = await find_user(db, email)
    if not user:
        # Helpful hint if a close match exists
        similar = await db["users"].find(
            {"email": {"$regex": email.strip().split("@")[0][:8], "$options": "i"}}
        ).to_list(5)
        print(f"ERROR: No user found with email '{email.strip().lower()}'")
        if similar:
            print("Similar accounts in database:")
            for u in similar:
                print(f"  - {u.get('email')} (id: {u['_id']})")
        sys.exit(1)

    user_id = str(user["_id"])
    print(f"Migrating orphaned data to: {resolved_email} (user_id: {user_id})")
    print("-" * 60)

    # Cloud accounts without user_id
    accounts_result = await db["cloud_accounts"].update_many(
        {"$or": [{"user_id": {"$exists": False}}, {"user_id": None}, {"user_id": ""}]},
        {"$set": {"user_id": user_id}},
    )
    print(f"cloud_accounts:  {accounts_result.modified_count} updated")

    # Scan sessions without user_id
    scans_result = await db["scan_sessions"].update_many(
        {"$or": [{"user_id": {"$exists": False}}, {"user_id": None}, {"user_id": ""}]},
        {"$set": {"user_id": user_id, "initiated_by": user_id}},
    )
    print(f"scan_sessions:   {scans_result.modified_count} updated")

    # Scans with initiated_by still set to "system"
    initiated_result = await db["scan_sessions"].update_many(
        {"user_id": user_id, "initiated_by": "system"},
        {"$set": {"initiated_by": user_id}},
    )
    print(f"scan_sessions:   {initiated_result.modified_count} initiated_by fixed")

    # Audit logs owned by system or missing user_id
    audit_result = await db["audit_logs"].update_many(
        {"$or": [
            {"user_id": {"$exists": False}},
            {"user_id": None},
            {"user_id": ""},
            {"user_id": "system"},
        ]},
        {"$set": {"user_id": user_id}},
    )
    print(f"audit_logs:      {audit_result.modified_count} updated")

    # Sync connected_accounts count on user profile
    account_count = await db["cloud_accounts"].count_documents({"user_id": user_id})
    await db["users"].update_one(
        {"_id": user["_id"]},
        {"$set": {"connected_accounts": account_count}},
    )
    print(f"user profile:    connected_accounts set to {account_count}")

    # Summary
    total_accounts = await db["cloud_accounts"].count_documents({"user_id": user_id})
    total_scans = await db["scan_sessions"].count_documents({"user_id": user_id})
    scan_ids = [
        s["scan_id"]
        async for s in db["scan_sessions"].find({"user_id": user_id}, {"scan_id": 1})
    ]
    total_findings = (
        await db["findings"].count_documents({"scan_id": {"$in": scan_ids}})
        if scan_ids else 0
    )
    total_audit = await db["audit_logs"].count_documents({"user_id": user_id})

    print("-" * 60)
    print("Migration complete. Totals for this user:")
    print(f"  Accounts:  {total_accounts}")
    print(f"  Scans:     {total_scans}")
    print(f"  Findings:  {total_findings} (linked via scan_id)")
    print(f"  Audit log: {total_audit}")


async def main():
    parser = argparse.ArgumentParser(description="Migrate orphaned CSPM data to a user")
    parser.add_argument(
        "--email",
        default="abdulbaseerk135@gmail.com",
        help="Target user email (default: abdulbaseerk135@gmail.com)",
    )
    args = parser.parse_args()

    try:
        await migrate(args.email)
    finally:
        await close_db()


if __name__ == "__main__":
    asyncio.run(main())
