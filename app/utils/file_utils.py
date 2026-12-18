import hashlib
import uuid
import re
from pathlib import Path
from typing import Optional, List
from datetime import datetime, timezone

from app.config import settings


def generate_upload_id() -> str:
    return f"upload_{uuid.uuid4().hex[:12]}"


def generate_report_id() -> str:
    return f"report_{uuid.uuid4().hex[:12]}"


def get_safe_filename(filename: str) -> str:
    name = Path(filename).stem
    ext = Path(filename).suffix
    safe = re.sub(r"[^\w\-.]", "_", name)
    return f"{safe}{ext}"


def get_upload_path(filename: str) -> Path:
    return settings.UPLOAD_DIR / get_safe_filename(filename)


def get_report_path(filename: str) -> Path:
    return settings.REPORTS_DIR / get_safe_filename(filename)


def get_export_path(filename: str) -> Path:
    return settings.EXPORTS_DIR / get_safe_filename(filename)


def is_valid_upload(filename: str, size_bytes: int) -> tuple[bool, str]:
    ext = Path(filename).suffix.lower()
    if ext not in settings.ALLOWED_EXTENSIONS:
        return False, f"File type '{ext}' not allowed. Allowed: {settings.ALLOWED_EXTENSIONS}"
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if size_bytes > max_bytes:
        return False, f"File too large. Max size: {settings.MAX_UPLOAD_SIZE_MB}MB"
    return True, ""


def calculate_file_hash(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def get_file_size_mb(path: Path) -> float:
    try:
        return path.stat().st_size / (1024 * 1024)
    except OSError:
        return 0.0


def delete_upload(filename: str) -> bool:
    path = settings.UPLOAD_DIR / filename
    try:
        if path.exists():
            path.unlink()
            return True
    except OSError:
        pass
    return False


def delete_report(filename: str) -> bool:
    path = settings.REPORTS_DIR / filename
    try:
        if path.exists():
            path.unlink()
            return True
    except OSError:
        pass
    return False


def list_reports() -> List[dict]:
    reports = []
    try:
        for path in settings.REPORTS_DIR.iterdir():
            if path.is_file():
                stat = path.stat()
                reports.append({
                    "filename": path.name,
                    "size_mb": round(stat.st_size / (1024 * 1024), 2),
                    "created_at": datetime.fromtimestamp(stat.st_ctime, tz=timezone.utc).isoformat(),
                })
    except OSError:
        pass
    return sorted(reports, key=lambda x: x["created_at"], reverse=True)