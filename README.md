# KARMA — Image Screening & Customer-Claim Review

KARMA has two separate workflows:

1. **Public quick scan** (`/`) — in-memory, no case retention.
2. **Staff review** (`/review.html`) — case records are disabled until staff authentication and local encryption are configured. When enabled, uploaded evidence and case notes are encrypted in a local SQLite database, with a 90-day retention default (configurable).

## Important limits

The current scanner is a transparent **heuristic screening tool**, not a trained universal detector. Its 0–100 score is **not a calibrated probability** and does not prove AI authorship, image manipulation, or fraud. It can miss partial edits and images altered or recompressed by messaging apps. Do not deny a refund or accuse a customer based only on a KARMA score; use an evidence-based human review and a customer response process.

Cloud detector APIs are not used. The staff workflow supports saving the submitted image and an optional original/reference image for comparison by a reviewer. A reference difference is not itself proof of AI use.

## Run locally

```bash
cd backend
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000` for the public quick scan. The staff page is `http://localhost:8000/review.html`.

## Deploy the current Python app on Google Cloud Run

Apps Script cannot run this Python/FastAPI backend directly. The included `Dockerfile` makes the current project deployable as a container on Cloud Run. In Google Cloud Shell, upload and extract `KARMA-final.zip`, then run these commands from the extracted `KARMA` folder:

```bash
gcloud config set project YOUR_GOOGLE_CLOUD_PROJECT_ID
gcloud run deploy karma --source . --region me-central2 --allow-unauthenticated --memory 1Gi --cpu 1 --timeout 300
```

Enable billing and accept any prompts to enable Cloud Run / Cloud Build APIs. Cloud Run prints the public service URL after deployment. `me-central2` is the Dammam region; choose an available region that meets your organization's data-location requirements. The public scan and pair-comparison features work without persistent storage. Case saving is disabled by default; Cloud Run's local filesystem is not configured as durable case storage.

`--allow-unauthenticated` makes the test site public. Use non-sensitive test images only until you have approved security, privacy, rate limits, and deployment settings. For an internal-only service, omit this flag and configure staff access before sharing it.

If your assignment specifically requires a Google Apps Script URL, Apps Script can host a JavaScript/HTML front end, but it still needs to call a separately deployed backend such as Cloud Run. It cannot execute this Python analyzer by itself.

## Enable encrypted staff cases

**Do not enable case storage on a public server until it is behind HTTPS and staff-only access is configured.** Set these server environment variables before starting KARMA:

- `KARMA_ADMIN_USER` — staff login name (defaults to `reviewer`).
- `KARMA_ADMIN_PASSWORD` — unique secret, at least 16 characters.
- `KARMA_CASE_ENCRYPTION_KEY` — a Fernet key. Generate one with:

  ```bash
  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```

- `KARMA_CASE_RETENTION_DAYS` — days to retain case files; defaults to `90`.
- `KARMA_CASE_DB` — optional absolute path for the SQLite file; defaults to `backend/data/cases.sqlite3`.

Keep the password and encryption key outside the source tree, back up the key separately, and do not share it. Losing the key makes saved images unreadable. The database directory and file are created with owner-only permissions where supported. Public scans continue not to be stored.

The staff page uses one configured HTTP Basic account (not multi-user SSO); production deployment must use individual staff identities, enforce HTTPS, restrict access, and follow the organization's privacy and retention policy. The built-in audit list records case creation, review updates, deletion, and expiry; it is an application log, not a tamper-proof legal record.

## API

- `GET /api/health`
- `GET /api/cases/config` (shows whether secure storage is configured; never returns secrets)
- `POST /api/analyze` — multipart field `file`; does not retain the upload
- `POST /api/compare` — multipart fields `reference_file` and `candidate_file`; returns a visual-difference summary/map and does not retain either upload
- Authenticated staff routes: `POST /api/auth/check`, `GET /api/cases`, `POST /api/cases`, `GET /api/cases/{id}`, `GET /api/cases/{id}/image/{submitted|reference}`, `GET /api/cases/{id}/diff`, `PATCH /api/cases/{id}`, `DELETE /api/cases/{id}`

## Evaluate before operational use

Use `backend/evaluate_dataset.py` to measure false alarms and missed edits on a labelled local set. Suggested folders are `real/`, `ai_full/`, and `ai_edited/`; include edited examples after the same WhatsApp/export path customers use. Keep all versions of one source image in the same split, and hold out examples that were not used while changing the detector. The script does not tune thresholds. A handful of samples is not a valid operational evaluation; track both missed manipulations and false alarms before any pilot.
