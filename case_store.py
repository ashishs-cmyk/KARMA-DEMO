"""Local encrypted case records for KARMA's staff review workflow.

Public scans never use this module. Case storage stays disabled unless both
KARMA_ADMIN_PASSWORD (16+ characters) and KARMA_CASE_ENCRYPTION_KEY (Fernet
key) are configured in the server environment.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("KARMA_CASE_DB", str(BASE_DIR / "data" / "cases.sqlite3")))

REVIEW_STATUSES = {
    "pending": "Pending human review",
    "needs_more_evidence": "Need more evidence",
    "possible_manipulation": "Possible manipulation — escalate",
    "no_strong_indicators": "No strong indicators found",
}


def retention_days() -> int:
    try:
        value = int(os.environ.get("KARMA_CASE_RETENTION_DAYS", "90"))
    except (TypeError, ValueError):
        value = 90
    return max(1, min(value, 3650))


def _fernet() -> Fernet | None:
    raw = os.environ.get("KARMA_CASE_ENCRYPTION_KEY", "").strip()
    if not raw:
        return None
    try:
        return Fernet(raw.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return None


def storage_status() -> dict[str, Any]:
    password = os.environ.get("KARMA_ADMIN_PASSWORD", "")
    user = os.environ.get("KARMA_ADMIN_USER", "reviewer")
    crypto = _fernet()
    ready = bool(len(password) >= 16 and user and crypto)
    if ready:
        message = "Encrypted local case storage is configured."
    else:
        message = (
            "Case saving is disabled. Configure KARMA_ADMIN_PASSWORD (at least 16 characters) "
            "and KARMA_CASE_ENCRYPTION_KEY before storing customer evidence."
        )
    return {
        "enabled": ready,
        "mode": "local encrypted storage" if ready else "disabled until configured",
        "retention_days": retention_days(),
        "message": message,
    }


def _require_crypto() -> Fernet:
    status = storage_status()
    crypto = _fernet()
    if not status["enabled"] or crypto is None:
        raise RuntimeError(status["message"])
    return crypto


def initialize_storage() -> None:
    """Create the local store and purge expired records when enabled."""
    if not storage_status()["enabled"]:
        return
    with _db() as conn:
        _purge_expired(conn)
        conn.commit()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(DB_PATH.parent, 0o700)
    except OSError:
        pass
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA secure_delete = ON")
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.execute("PRAGMA synchronous = FULL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            encrypted_payload BLOB NOT NULL,
            encrypted_image BLOB NOT NULL,
            encrypted_reference BLOB
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_cases_expires ON cases(expires_at);
        CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_log(case_id, id);
        """
    )
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass
    return conn


@contextmanager
def _db():
    conn = _connect()
    try:
        yield conn
    finally:
        conn.close()


def _audit(conn: sqlite3.Connection, case_id: str, action: str, actor: str) -> None:
    conn.execute(
        "INSERT INTO audit_log(case_id, action, actor, at) VALUES (?, ?, ?, ?)",
        (case_id, action, actor[:80], _iso(_now())),
    )


def _purge_expired(conn: sqlite3.Connection) -> int:
    now = _iso(_now())
    rows = conn.execute("SELECT id FROM cases WHERE expires_at <= ?", (now,)).fetchall()
    for row in rows:
        _audit(conn, row["id"], "retention_expired", "system")
    conn.execute("DELETE FROM cases WHERE expires_at <= ?", (now,))
    return len(rows)


def _decrypt_json(crypto: Fernet, value: bytes) -> dict[str, Any]:
    try:
        return json.loads(crypto.decrypt(value).decode("utf-8"))
    except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Case data could not be decrypted or failed integrity validation") from exc


def _case_summary(case_id: str, created_at: str, expires_at: str, payload: dict[str, Any]) -> dict[str, Any]:
    analysis = payload.get("analysis", {})
    file_info = payload.get("submitted_file", {})
    return {
        "case_id": case_id,
        "created_at": created_at,
        "expires_at": expires_at,
        "case_reference": payload.get("case_reference", ""),
        "file_name": file_info.get("name", "uploaded image"),
        "screening_score": analysis.get("screening_score", analysis.get("ai_probability")),
        "verdict": analysis.get("verdict", "Not analyzed"),
        "review_status": payload.get("review_status", "pending"),
        "review_status_label": REVIEW_STATUSES.get(payload.get("review_status", "pending"), "Pending human review"),
    }


def create_case(
    *,
    case_reference: str,
    complaint_summary: str,
    image_bytes: bytes,
    image_name: str,
    image_media_type: str,
    analysis: dict[str, Any],
    actor: str,
    reference_bytes: bytes | None = None,
    reference_name: str = "",
    reference_media_type: str = "",
) -> dict[str, Any]:
    crypto = _require_crypto()
    if not image_bytes:
        raise ValueError("The submitted image is empty")

    case_id = str(uuid.uuid4())
    now = _now()
    created_at = _iso(now)
    expires_at = _iso(now + timedelta(days=retention_days()))
    payload = {
        "case_reference": case_reference.strip()[:200],
        "complaint_summary": complaint_summary.strip()[:4000],
        "submitted_file": {
            "name": Path(image_name or "complaint-image").name[:200],
            "media_type": image_media_type[:100],
            "size_bytes": len(image_bytes),
            "sha256": hashlib.sha256(image_bytes).hexdigest(),
        },
        "reference_file": None,
        "analysis": analysis,
        "review_status": "pending",
        "review_notes": "",
        "reviewed_by": "",
        "reviewed_at": None,
    }
    encrypted_reference = None
    if reference_bytes:
        payload["reference_file"] = {
            "name": Path(reference_name or "reference-image").name[:200],
            "media_type": reference_media_type[:100],
            "size_bytes": len(reference_bytes),
            "sha256": hashlib.sha256(reference_bytes).hexdigest(),
        }
        encrypted_reference = crypto.encrypt(reference_bytes)

    encrypted_payload = crypto.encrypt(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    encrypted_image = crypto.encrypt(image_bytes)

    with _db() as conn:
        _purge_expired(conn)
        conn.execute(
            """INSERT INTO cases(id, created_at, expires_at, encrypted_payload, encrypted_image, encrypted_reference)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (case_id, created_at, expires_at, encrypted_payload, encrypted_image, encrypted_reference),
        )
        _audit(conn, case_id, "case_created", actor)
        conn.commit()
    return _case_summary(case_id, created_at, expires_at, payload)


def list_cases() -> list[dict[str, Any]]:
    crypto = _require_crypto()
    with _db() as conn:
        _purge_expired(conn)
        rows = conn.execute(
            "SELECT id, created_at, expires_at, encrypted_payload FROM cases ORDER BY created_at DESC LIMIT 500"
        ).fetchall()
        conn.commit()
    result = []
    for row in rows:
        payload = _decrypt_json(crypto, row["encrypted_payload"])
        result.append(_case_summary(row["id"], row["created_at"], row["expires_at"], payload))
    return result


def get_case(case_id: str) -> dict[str, Any] | None:
    crypto = _require_crypto()
    with _db() as conn:
        _purge_expired(conn)
        row = conn.execute(
            "SELECT id, created_at, expires_at, encrypted_payload FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        payload = _decrypt_json(crypto, row["encrypted_payload"])
        audit_rows = conn.execute(
            "SELECT action, actor, at FROM audit_log WHERE case_id = ? ORDER BY id ASC", (case_id,)
        ).fetchall()
        conn.commit()
    return {
        **_case_summary(row["id"], row["created_at"], row["expires_at"], payload),
        **payload,
        "case_id": row["id"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "audit_log": [dict(item) for item in audit_rows],
    }


def get_case_image(case_id: str, kind: str) -> tuple[bytes, str, str] | None:
    crypto = _require_crypto()
    if kind not in {"submitted", "reference"}:
        raise ValueError("Image type must be 'submitted' or 'reference'")
    with _db() as conn:
        _purge_expired(conn)
        row = conn.execute(
            "SELECT encrypted_payload, encrypted_image, encrypted_reference FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        conn.commit()
    if row is None:
        return None
    payload = _decrypt_json(crypto, row["encrypted_payload"])
    if kind == "submitted":
        encrypted = row["encrypted_image"]
        file_info = payload.get("submitted_file") or {}
    else:
        encrypted = row["encrypted_reference"]
        file_info = payload.get("reference_file") or {}
    if encrypted is None:
        return None
    try:
        data = crypto.decrypt(encrypted)
    except InvalidToken as exc:
        raise ValueError("Stored image failed integrity validation") from exc
    if hashlib.sha256(data).hexdigest() != file_info.get("sha256"):
        raise ValueError("Stored image hash does not match its case record")
    return data, file_info.get("media_type") or "application/octet-stream", file_info.get("name") or "image"


def update_case(case_id: str, *, status: str, notes: str, actor: str) -> dict[str, Any] | None:
    if status not in REVIEW_STATUSES:
        raise ValueError("Unsupported review status")
    crypto = _require_crypto()
    with _db() as conn:
        _purge_expired(conn)
        row = conn.execute(
            "SELECT id, created_at, expires_at, encrypted_payload FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        payload = _decrypt_json(crypto, row["encrypted_payload"])
        payload["review_status"] = status
        payload["review_notes"] = notes.strip()[:4000]
        payload["reviewed_by"] = actor[:80]
        payload["reviewed_at"] = _iso(_now())
        encrypted = crypto.encrypt(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        conn.execute("UPDATE cases SET encrypted_payload = ? WHERE id = ?", (encrypted, case_id))
        _audit(conn, case_id, f"review_updated:{status}", actor)
        conn.commit()
    return _case_summary(row["id"], row["created_at"], row["expires_at"], payload)


def delete_case(case_id: str, actor: str) -> bool:
    _require_crypto()
    with _db() as conn:
        _purge_expired(conn)
        found = conn.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not found:
            conn.commit()
            return False
        conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        _audit(conn, case_id, "case_deleted", actor)
        conn.commit()
    return True
