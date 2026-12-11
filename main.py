"""KARMA — AI image screening API and local case-review site."""

import base64
import hmac
import io
import os
import re
from pathlib import Path

from PIL import Image

from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles

import analyzer
import case_store

app = FastAPI(title="KARMA — Image Screening & Case Review")
security = HTTPBasic(auto_error=False)
MAX_BYTES = 20 * 1024 * 1024


@app.on_event("startup")
def initialize_case_storage():
    case_store.initialize_storage()


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.url.path.startswith("/api/cases") or request.url.path.startswith("/api/auth/") or request.url.path == "/api/compare":
        response.headers["Cache-Control"] = "no-store"
    return response


def require_staff(credentials: HTTPBasicCredentials | None = Depends(security)) -> str:
    status = case_store.storage_status()
    if not status["enabled"]:
        raise HTTPException(503, status["message"])
    expected_user = os.environ.get("KARMA_ADMIN_USER", "reviewer")
    expected_password = os.environ.get("KARMA_ADMIN_PASSWORD", "")
    user_ok = bool(credentials and hmac.compare_digest(credentials.username, expected_user))
    password_ok = bool(credentials and hmac.compare_digest(credentials.password, expected_password))
    if not (user_ok and password_ok):
        raise HTTPException(
            401,
            "Staff authentication required",
            headers={"WWW-Authenticate": "Basic realm=KARMA staff review"},
        )
    return credentials.username


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "KARMA",
        "case_storage": case_store.storage_status()["mode"],
    }


@app.get("/api/cases/config")
def case_config():
    """Public setup status only; never returns credentials or encryption material."""
    return case_store.storage_status()


@app.post("/api/analyze")
async def analyze(file: UploadFile = File(...)):
    """Public quick scan. The file is analyzed in memory and never case-stored."""
    data = await file.read()
    if not data:
        raise HTTPException(400, "Empty file")
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "File exceeds the 20 MB limit")
    try:
        return analyzer.analyze_image(data, file.filename or "image")
    except ValueError as e:
        raise HTTPException(413, str(e))
    except Exception as e:  # unreadable / unsupported image
        raise HTTPException(422, f"Could not process image: {e}")


@app.post("/api/compare")
async def compare_images(
    reference_file: UploadFile = File(...),
    candidate_file: UploadFile = File(...),
):
    """Compare two supplied images in memory; this endpoint never stores either file."""
    reference_bytes = await reference_file.read()
    candidate_bytes = await candidate_file.read()
    if not reference_bytes or not candidate_bytes:
        raise HTTPException(400, "Both image files are required")
    if len(reference_bytes) > MAX_BYTES or len(candidate_bytes) > MAX_BYTES:
        raise HTTPException(413, "Each image must be 20 MB or smaller")
    try:
        comparison = analyzer.compare_image_pair(reference_bytes, candidate_bytes)
        heatmap = None
        if comparison.get("comparable"):
            heatmap = base64.b64encode(analyzer.difference_heatmap(reference_bytes, candidate_bytes)).decode("ascii")
        return {
            "comparison": comparison,
            "difference_map_png_base64": heatmap,
            "stored": False,
        }
    except Exception as e:
        raise HTTPException(422, f"Could not compare images: {e}")


@app.post("/api/auth/check")
def auth_check(staff: str = Depends(require_staff)): 
    return {"authenticated": True, "username": staff}


@app.get("/api/cases")
def list_cases(staff: str = Depends(require_staff)):
    try:
        return {"cases": case_store.list_cases()}
    except Exception as e:
        raise HTTPException(500, f"Could not read case records: {e}")


def verified_image_media_type(data: bytes) -> str:
    with Image.open(io.BytesIO(data)) as image:
        fmt = (image.format or "").upper()
        image.verify()
    return Image.MIME.get(fmt, "application/octet-stream")


@app.post("/api/cases")
async def create_case(
    case_reference: str = Form(default=""),
    complaint_summary: str = Form(default=""),
    file: UploadFile = File(...),
    reference_file: UploadFile | None = File(default=None),
    staff: str = Depends(require_staff),
):
    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(400, "Submitted image is empty")
    if len(image_bytes) > MAX_BYTES:
        raise HTTPException(413, "Submitted image exceeds the 20 MB limit")

    reference_bytes = None
    reference_media_type = ""
    if reference_file is not None and reference_file.filename:
        reference_bytes = await reference_file.read()
        if not reference_bytes:
            reference_bytes = None
        elif len(reference_bytes) > MAX_BYTES:
            raise HTTPException(413, "Reference image exceeds the 20 MB limit")
        else:
            try:
                reference_media_type = verified_image_media_type(reference_bytes)
            except Exception as e:
                raise HTTPException(422, f"Reference file is not a readable image: {e}")

    try:
        analysis_result = analyzer.analyze_image(image_bytes, file.filename or "complaint-image")
        if reference_bytes:
            analysis_result["reference_comparison"] = analyzer.compare_image_pair(reference_bytes, image_bytes)
    except ValueError as e:
        raise HTTPException(413, str(e))
    except Exception as e:
        raise HTTPException(422, f"Could not process complaint image: {e}")

    try:
        format_name = analysis_result.get("file", {}).get("format", "")
        image_media_type = Image.MIME.get(format_name, "application/octet-stream")
        case = case_store.create_case(
            case_reference=case_reference,
            complaint_summary=complaint_summary,
            image_bytes=image_bytes,
            image_name=file.filename or "complaint-image",
            image_media_type=image_media_type,
            analysis=analysis_result,
            actor=staff,
            reference_bytes=reference_bytes,
            reference_name=(reference_file.filename if reference_file else "") or "",
            reference_media_type=reference_media_type,
        )
        return {"case": case}
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))
    except Exception as e:
        raise HTTPException(500, f"Could not create case: {e}")


@app.get("/api/cases/{case_id}")
def get_case(case_id: str, staff: str = Depends(require_staff)):
    try:
        case = case_store.get_case(case_id)
    except Exception as e:
        raise HTTPException(500, f"Could not read case: {e}")
    if case is None:
        raise HTTPException(404, "Case not found or expired")
    return case


@app.get("/api/cases/{case_id}/image/{kind}")
def get_case_image(case_id: str, kind: str, staff: str = Depends(require_staff)):
    try:
        image = case_store.get_case_image(case_id, kind)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(500, f"Could not read stored image: {e}")
    if image is None:
        raise HTTPException(404, "Image not found")
    data, media_type, filename = image
    safe_name = re.sub(r"[^A-Za-z0-9._ -]", "_", Path(filename).name)[:120] or "image"
    return Response(
        content=data,
        media_type=media_type,
        headers={"Content-Disposition": f'inline; filename="{safe_name}"', "Cache-Control": "no-store"},
    )


@app.get("/api/cases/{case_id}/diff")
def get_case_difference_map(case_id: str, staff: str = Depends(require_staff)):
    try:
        reference = case_store.get_case_image(case_id, "reference")
        submitted = case_store.get_case_image(case_id, "submitted")
        if reference is None or submitted is None:
            raise HTTPException(404, "A stored reference and submitted image are both required")
        png = analyzer.difference_heatmap(reference[0], submitted[0])
        return Response(content=png, media_type="image/png", headers={"Cache-Control": "no-store"})
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(422, str(e))
    except Exception as e:
        raise HTTPException(500, f"Could not create difference map: {e}")


@app.patch("/api/cases/{case_id}")
def update_case(case_id: str, body: dict = Body(...), staff: str = Depends(require_staff)): 
    status = body.get("review_status", "pending")
    notes = body.get("review_notes", "")
    if not isinstance(notes, str):
        raise HTTPException(422, "review_notes must be text")
    try:
        result = case_store.update_case(case_id, status=status, notes=notes, actor=staff)
    except ValueError as e:
        raise HTTPException(422, str(e))
    except Exception as e:
        raise HTTPException(500, f"Could not update case: {e}")
    if result is None:
        raise HTTPException(404, "Case not found or expired")
    return {"case": result}


@app.delete("/api/cases/{case_id}")
def remove_case(case_id: str, staff: str = Depends(require_staff)):
    try:
        deleted = case_store.delete_case(case_id, staff)
    except Exception as e:
        raise HTTPException(500, f"Could not delete case: {e}")
    if not deleted:
        raise HTTPException(404, "Case not found or expired")
    return {"deleted": True, "case_id": case_id}


FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="static")
