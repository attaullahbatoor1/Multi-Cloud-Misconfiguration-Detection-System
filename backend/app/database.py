from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from app.config import settings

# Module-level client — shared across all requests (Motor is async-safe)
_client: AsyncIOMotorClient | None = None


def get_client() -> AsyncIOMotorClient:
    global _client
    if _client is None:
        _client = AsyncIOMotorClient(settings.mongodb_uri)
    return _client


def get_db() -> AsyncIOMotorDatabase:
    """
    Returns the application database instance.
    Use as a FastAPI dependency or call directly in services.
    """
    return get_client()[settings.mongodb_db_name]


async def close_db():
    """Call on app shutdown to cleanly close the MongoDB connection."""
    global _client
    if _client:
        _client.close()
        _client = None
