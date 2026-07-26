import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.database import get_db, close_db
from app.config import settings
from app.detection.engine import load_all_rules

# ── Import routers (add more as you build each module) ──────────────
from app.routers import scans, findings, accounts, audit, reports, dashboard, auth, profile

logger = logging.getLogger("multi_cloud_mds")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Startup: verify MongoDB connection and create indexes.
    Shutdown: close the MongoDB client gracefully.
    """
    # --- Startup ---
    load_all_rules()
    db = get_db()
    # Ensure indexes for frequent query patterns
    await db["findings"].create_index([("scan_id", 1), ("severity", 1)])
    await db["findings"].create_index([("finding_id", 1)], unique=True)
    await db["findings"].create_index([("provider", 1)])
    await db["findings"].create_index([("category", 1)])
    await db["findings"].create_index([("status", 1)])
    await db["findings"].create_index([("scan_id", 1), ("provider", 1), ("severity", 1)])
    await db["scan_sessions"].create_index([("scan_id", 1)], unique=True)
    await db["scan_sessions"].create_index([("started_at", -1)])
    await db["scan_sessions"].create_index([("status", 1), ("started_at", -1)])
    await db["cloud_accounts"].create_index([("account_id", 1)], unique=True)
    await db["cloud_accounts"].create_index([("user_id", 1)])
    await db["scan_sessions"].create_index([("user_id", 1)])
    await db["audit_logs"].create_index([("user_id", 1), ("timestamp", -1)])
    await db["audit_logs"].create_index([("timestamp", -1)])
    await db["audit_logs"].create_index([("action", 1), ("timestamp", -1)])
    # User indexes for authentication
    await db["users"].create_index([("email", 1)], unique=True)
    await db["users"].create_index([("created_at", -1)])
    logger.info("Connected to MongoDB: %s", settings.mongodb_db_name)
    yield
    # --- Shutdown ---
    await close_db()
    logger.info("MongoDB connection closed.")


app = FastAPI(
    title="Multi-Cloud Misconfiguration Detection System",
    description=(
        "A lightweight CSPM tool that scans AWS and Azure for security "
        "misconfigurations, normalizes findings into a unified schema, "
        "and visualizes results on an interactive dashboard."
    ),
    version="1.0.0",
    lifespan=lifespan,
)


def get_cors_origins() -> list[str]:
    """Build the allowed CORS origin list from settings."""
    origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
    if settings.app_env == "development":
        dev_origins = [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:3001",
            "http://127.0.0.1:3001",
        ]
        for origin in dev_origins:
            if origin not in origins:
                origins.append(origin)
    return origins


def cors_response_headers(request: Request) -> dict[str, str]:
    """Attach CORS headers to error responses that bypass middleware."""
    origin = request.headers.get("origin")
    if origin and origin in get_cors_origins():
        return {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
        }
    return {}


# ── CORS: Allow origins from configuration ────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Global Exception Handler ─────────────────────────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Catch all unhandled exceptions so the client always gets valid JSON."""
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
        headers=cors_response_headers(request),
    )

# ── Register API routers ─────────────────────────────────────────────
app.include_router(auth.router,      prefix="/api/v1/auth",      tags=["Authentication"])
app.include_router(profile.router,   prefix="/api/v1",           tags=["User Profile"])
app.include_router(accounts.router,  prefix="/api/v1/accounts",  tags=["Cloud Accounts"])
app.include_router(scans.router,     prefix="/api/v1/scans",     tags=["Scans"])
app.include_router(findings.router,  prefix="/api/v1/findings",  tags=["Findings"])
app.include_router(audit.router,     prefix="/api/v1/audit",     tags=["Audit Logs"])
app.include_router(reports.router,   prefix="/api/v1/reports",   tags=["Reports"])
app.include_router(dashboard.router, prefix="/api/v1/dashboard", tags=["Dashboard"])


@app.get("/", tags=["Health"])
async def root():
    """Health check endpoint."""
    return {
        "service": "Multi-Cloud MDS API",
        "status": "running",
        "version": "1.0.0",
    }


@app.get("/health", tags=["Health"])
async def health_check():
    """Verifies DB connectivity for load balancer / uptime checks."""
    db = get_db()
    await db.command("ping")
    return {"status": "healthy", "database": "connected"}
