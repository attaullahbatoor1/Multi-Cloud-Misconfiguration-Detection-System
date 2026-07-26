import asyncio
from app.database import get_db
from app.auth.password import hash_password
from datetime import datetime, timezone

async def create_test_user():
    db = get_db()
    
    # Hash the password
    hashed_pwd = hash_password("TestPassword123!")
    
    # Check if user already exists
    existing = await db["users"].find_one({"email": "abdulbaseerk135@gmail.com"})
    if existing:
        print("User already exists, updating...")
        await db["users"].update_one(
            {"email": "abdulbaseerk135@gmail.com"},
            {
                "$set": {
                    "hashed_password": hashed_pwd,
                    "is_verified": True,
                    "otp": None,
                    "otp_expires_at": None,
                }
            }
        )
    else:
        print("Creating new test user...")
        user_doc = {
            "full_name": "Abdul Baseer",
            "email": "abdulbaseerk135@gmail.com",
            "hashed_password": hashed_pwd,
            "is_verified": True,
            "otp": None,
            "otp_expires_at": None,
            "reset_token": None,
            "reset_token_expires_at": None,
            "profile_picture": None,
            "role": "user",
            "created_at": datetime.now(timezone.utc),
            "last_login": None,
            "refresh_token": None,
            "connected_accounts": 0,
        }
        result = await db["users"].insert_one(user_doc)
        print(f"Test user created with ID: {result.inserted_id}")
    
    print("✓ Test user ready: abdulbaseerk135@gmail.com / TestPassword123!")

asyncio.run(create_test_user())
