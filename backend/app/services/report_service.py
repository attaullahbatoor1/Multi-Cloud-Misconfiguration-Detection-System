"""
Report Service — generates scan reports and CSV exports.
"""
import csv
import io
from datetime import datetime
from typing import AsyncIterator

from fastapi import HTTPException

from app.database import get_db
from app.auth.user_scope import assert_scan_owned


async def get_report(scan_id: str, user_id: str) -> dict:
    """Generate a JSON report for the given scan."""
    db = get_db()

    scan = await assert_scan_owned(db, scan_id, user_id)

    findings = await db["findings"].find({"scan_id": scan_id}).to_list(5000)
    for f in findings:
        f["_id"] = str(f["_id"])

    severity_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    provider_counts: dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "UNKNOWN")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        cat = f.get("category", "UNKNOWN")
        category_counts[cat] = category_counts.get(cat, 0) + 1
        prov = f.get("provider", "UNKNOWN")
        provider_counts[prov] = provider_counts.get(prov, 0) + 1

    scan["_id"] = str(scan["_id"])
    if isinstance(scan.get("started_at"), datetime):
        scan["started_at"] = scan["started_at"].isoformat()
    if isinstance(scan.get("ended_at"), datetime):
        scan["ended_at"] = scan["ended_at"].isoformat()

    return {
        "scan":               scan,
        "total_findings":     len(findings),
        "severity_breakdown": severity_counts,
        "category_breakdown": category_counts,
        "provider_breakdown": provider_counts,
        "findings":           findings,
    }


_CSV_FIELDS = [
    "finding_id", "provider", "account_id", "region", "resource_id",
    "resource_name", "category", "severity", "status", "issue",
    "remediation", "control_id", "control_name", "detected_at",
]


async def csv_stream(scan_id: str, user_id: str) -> AsyncIterator[str]:
    """Yield CSV rows one-by-one from a DB cursor — constant memory."""
    db = get_db()
    await assert_scan_owned(db, scan_id, user_id)

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    yield buf.getvalue()

    cursor = db["findings"].find({"scan_id": scan_id})
    async for doc in cursor:
        if isinstance(doc.get("detected_at"), datetime):
            doc["detected_at"] = doc["detected_at"].isoformat()
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
        writer.writerow(doc)
        yield buf.getvalue()


async def validate_scan_for_export(scan_id: str, user_id: str) -> int:
    """Verify scan exists and has findings. Returns finding count."""
    db = get_db()
    await assert_scan_owned(db, scan_id, user_id)
    count = await db["findings"].count_documents({"scan_id": scan_id})
    if count == 0:
        raise HTTPException(status_code=404, detail="No findings for this scan")
    return count
