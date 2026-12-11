# BakarCipher EvidenceVault

**Preserve. Protect. Prove.**

A digital evidence management and chain-of-custody application for organizing investigations, preserving encrypted originals, controlling custody and access, verifying integrity, and exporting forensic records.

The project combines a React investigation workspace with a FastAPI backend. Docker Compose configures PostgreSQL, Redis, background workers, and an Nginx frontend. Direct local development uses SQLite by default. This is a portfolio application with implemented cryptographic operations and workflows; production deployment requires additional validation and hardening.

## Features

- **Investigation cases:** descriptions, objectives, priorities, statuses, staff assignments, notes, activity history, search, and pagination.
- **Evidence collection:** file uploads with progress, source and acquisition metadata, categories, confidentiality classifications, tags, duplicate detection, and configured upload/storage limits.
- **Encrypted originals:** AWS Encryption SDK framed AES-256-GCM, per-object data keys, locally managed wrapping keys, and authenticated evidence identifiers. Files are stored under generated identifiers rather than user-supplied paths.
- **Integrity verification:** incremental SHA-256, SHA-512, SHA-1, and MD5 hashing; manual, bulk, and scheduled verification; recorded outcomes and failure notifications. SHA-1 and MD5 serve legacy compatibility only.
- **Chain of custody:** chronological events, deterministic JSON serialization, SHA-256 hash chaining, chain validation, and signed checkpoints.
- **Custody transfers:** request, manager approval/rejection, recipient acceptance, cancellation, and transaction-controlled custodian updates.
- **Controlled access:** case permissions, reasoned requests, time-limited download approvals, revocation, and expiration enforcement.
- **Digital signatures:** Ed25519 evidence manifests, verification-record references, custody checkpoints, signature verification, and signed evidence ZIP exports.
- **Labels and reporting:** individual/bulk QR-coded PDF labels and eight report categories in PDF, CSV, and JSON: evidence, cases, custody, integrity, transfers, access, signatures, and audit/retention.
- **Retention:** archive/restore, legal holds, expiry dates, category/day policies, independently approved disposal, reminders, and background ciphertext cleanup with history preserved.
- **Administration:** staff creation, roles, activation/deactivation, session revocation, audit records, security/service information, and in-app notifications.
- **Interface:** Imperial Amethyst theme, animated landing/authentication pages, responsive navigation, database-driven dashboard charts, locally bundled Inter, and reduced-motion support.

Uploaded documents, media, logs, captures, disk images, memory dumps, archives, and other binary artifacts are handled as opaque data. The application does not execute uploads or provide an evidence-content preview.

## 🖥️ Application Preview

![BakarCipher EvidenceVault Application Preview](./application-preview.png)

**Preserve. Protect. Prove.**

*Digital Evidence Management & Chain-of-Custody Platform.*

---


## Technology stack

The following technologies are declared in the source and dependency files; version ranges are not a claim that every compatible release has been tested.

| Layer | Implementation |
| --- | --- |
| Languages | Python, TypeScript/TSX, CSS, PowerShell; SQL through SQLAlchemy/Alembic |
| Frontend | React 19, Vite 7, TypeScript 5, React Router 7 |
| UI | Tailwind CSS 4, Radix Dialog with local reusable UI components, Motion, Lucide React, Inter |
| Client data and charts | TanStack Query 5, Recharts 3 |
| Backend | FastAPI, Uvicorn, Pydantic models |
| Persistence | SQLAlchemy 2, Alembic, Psycopg 3; PostgreSQL 17 in Compose, SQLite for direct development |
| Background processing | Redis 7, RQ, a periodic Python scheduler |
| Cryptography/authentication | AWS Encryption SDK 4, `cryptography`, `argon2-cffi`, Python `hashlib` |
| Exports | ReportLab, QRCode/Pillow, standard-library CSV/JSON/ZIP utilities |
| Testing | pytest, FastAPI TestClient, HTTPX; `pypdf` for PDF assertions |
| Containers | Docker Compose, Python 3.13 backend image, Node.js 22 build image, Nginx |

## Architecture

```mermaid
flowchart LR
    Browser[React workspace] --> Web[Vite dev proxy / Nginx]
    Web --> API[FastAPI API]
    API --> DB[(SQLite locally / PostgreSQL in Compose)]
    API --> Objects[Encrypted original objects]
    API --> Keys[Separate wrapping and signing keys]
    Scheduler[Periodic scheduler] --> Redis[(Redis queue)]
    Redis --> Worker[RQ worker]
    Worker --> DB
    Worker --> Objects
    Worker --> Keys
```

The backend stores users, sessions, cases, assignments, evidence, custody events, and typed workflow/history records. The `records` table consolidates notifications, approvals, policies, verification results, signatures, labels, reports, and audit entries.

```text
backend/
  app/
    main.py           Authentication, authorization, evidence and workflows
    models.py         SQLAlchemy schema and connection configuration
    crypto.py         Streaming encryption and signing primitives
    management.py     Case details, metadata, retention policies, signed exports
    exports.py        PDF/CSV/JSON reports and QR labels
    worker.py         Periodic verification, reminders, disposal cleanup
    setup_keys.py     Guarded first-run key initialization
    create_admin.py   Interactive administrator bootstrap
  alembic/            Schema migrations and PostgreSQL custody trigger
  tests/              Synthetic workflow tests
frontend/
  src/                React pages, API client, reusable UI, theme
  nginx.conf          Container proxy and response headers
scripts/
  start-local.ps1     Windows development launcher
compose.yaml          Database, queue, API, worker, scheduler, web services
.env.example          Configuration template without operational secrets
```

## Installation and running

### Docker Compose

Use Docker with Compose support. From the project root:

```powershell
Copy-Item .env.example .env
```

Edit `.env` privately and replace the database-password placeholder with your own value. The current Compose file interpolates it into a database URI, so use a URI-safe value. Do not commit `.env`.

```powershell
docker compose up --build -d
```

Open [http://localhost:8080](http://localhost:8080). The published web port is bound to loopback. The API, PostgreSQL, and Redis have no separately published host ports in the supplied Compose configuration.

The API entrypoint initializes new-vault keys and runs `alembic upgrade head` before starting Uvicorn. The worker and scheduler wait for API readiness.

```powershell
docker compose logs -f api worker scheduler
docker compose down
```

Preserve database volumes, evidence storage, and key backups when stopping or upgrading the application.

### Direct development on Windows

Use Python 3.13 and Node.js 22 to match the Docker build environments, plus npm. Previous project verification also recorded Python 3.14 and Node.js 26.

Run from the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r backend/requirements.txt
Set-Location frontend
npm ci
Set-Location ..
$env:APP_ENV = 'development'
.\scripts\start-local.ps1
```

Open Vite's printed local URL, normally [http://127.0.0.1:5173](http://127.0.0.1:5173). Vite may choose another available port. The launcher starts the API at `http://127.0.0.1:8011`, and Vite proxies `/api` there. Exiting the frontend command stops the backend process owned by the launcher.

If an existing `.deps/` directory is present, the launcher uses it with the system Python instead of `.venv`. It is a workspace convenience, not a portable dependency bundle.

To run the API separately, use another PowerShell terminal at the project root:

```powershell
$env:PYTHONPATH = Join-Path $PWD 'backend'
$env:APP_ENV = 'development'
.\.venv\Scripts\python -m app.setup_keys
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8011
```

Start the frontend with `npm run dev` from `frontend/`. Redis jobs are not started by the Windows launcher; use Compose for the configured background-processing stack.

## Configuration

Compose reads `.env`. Direct Python startup reads process environment variables; it does not automatically load `.env`.

| Variable | Purpose/default behavior |
| --- | --- |
| `APP_ENV` | Defaults to `development`, which enables local schema creation and HTTP sessions. Other values require HTTPS for authenticated browser sessions. |
| `POSTGRES_PASSWORD` | Privately configured Compose database credential; no operational value is included here. |
| `DATABASE_URL` | Backend SQLAlchemy connection URI. Defaults to `sqlite:///./data/vault.db`; Compose supplies the PostgreSQL connection. |
| `REDIS_URL` | Redis connection used by the queue/scheduler and service checks; supplied internally by Compose. |
| `VAULT_PATH` | Storage root; `./data` directly and `/data` in Compose. |
| `VAULT_KEYS_PATH` | Key directory; defaults to the storage root's `keys/` subdirectory. Compose uses the separate `/keys` mount. |
| `MAX_UPLOAD_MB` | Per-file limit, default 1024 MiB. |
| `VAULT_QUOTA_MB` | Configured vault quota, default 10240 MiB. |
| `VERIFY_INTERVAL_SECONDS` | Scheduler interval, default 86400 seconds. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`, `SMTP_USER`, `SMTP_PASSWORD` | Optional password-reset delivery through authenticated STARTTLS SMTP. Keep operational settings private. |

Nginx has an independent request-body limit in `frontend/nginx.conf`; coordinate it with the API limit when changing upload sizes.

## Database setup and migrations

Development startup creates missing tables through SQLAlchemy. This does not migrate an existing schema. Compose runs Alembic migrations automatically against PostgreSQL.

To apply migrations explicitly in Compose:

```powershell
docker compose exec api alembic upgrade head
```

For a direct environment, set `DATABASE_URL` privately to the intended database and run from `backend/`:

```powershell
..\.venv\Scripts\python -m alembic upgrade head
```

Alembic's environment reads `DATABASE_URL`; its configuration-file fallback is overridden. The initial revision is an explicit schema snapshot. A subsequent PostgreSQL-only migration creates a trigger rejecting custody-event updates and deletions. Add new migrations for future schema changes rather than editing revisions already applied to a database.

## Accounts, demo setup, and roles

Public registration creates a `VIEWER`. A manager assigns case access. Fresh installations start without an administrator.

Create the first administrator interactively after database initialization. For direct development, start the local launcher first and run the bootstrap in a second terminal.

```powershell
# Compose
docker compose exec api python -m app.create_admin
```

For direct Windows development, run from the project root with the same database environment as the API:

```powershell
$env:PYTHONPATH = Join-Path $PWD 'backend'
.\.venv\Scripts\python -m app.create_admin
```

The bootstrap prompts for account details and a password of at least 14 characters. Password entry is hidden, and existing accounts are preserved. If you reuse a vault from an older version that seeded a development administrator, reset that account's password and revoke its sessions before exposing the vault. Use synthetic files for demonstrations.

For deployment, set `APP_ENV=production` before the first API startup, run migrations, and use the interactive bootstrap. Configure HTTPS termination before browser login. The supplied Nginx configuration serves HTTP.

| Role | Implemented access |
| --- | --- |
| `SUPER_ADMIN` | Global case/evidence access, staff creation, role/account administration, sessions, approvals, and retention controls. |
| `FORENSIC_MANAGER` | Global case/evidence access, investigator assignments, workflow approvals, and retention management; staff creation and administrative role changes remain super-admin operations. |
| `INVESTIGATOR` | Owned/assigned case work, collection, verification, signing, and permitted custody workflows. |
| `EVIDENCE_CUSTODIAN` | Owned/assigned case work and the same writer-role operations, with original downloads permitted for current custody. |
| `AUDITOR` | Owned/assigned case records, integrity verification, reports, signature verification, and audit inspection; no collection or custody-changing writer operations. |
| `VIEWER` | Owned/assigned case metadata, reports, signature verification, and access requests; no administrative or collection privileges. |

All original downloads require case access plus manager status, current custody, or an active approved **download** grant. A **view** request records approval of a metadata review; it does not authorize decryption. Disposed evidence cannot be downloaded.

## Evidence workflow

1. Create a case and assign the investigation team.
2. Collect a file with its source, method, classification, timestamps, notes, and tags.
3. Preserve original fingerprints, encrypt the object, and record collection/storage custody events.
4. Request a transfer, obtain manager approval, and have the designated recipient accept custody.
5. Authenticate decryption and compare recalculated fingerprints with the stored originals.
6. Sign the verified manifest and its custody checkpoint.
7. Export labels, reports, or an authorized signed evidence package.

PDF reports include a cover, numbered contents, case/investigator details, recorded findings, inventory and hashes, status visualization, custody history, limitations, and page numbering. Report export reflects stored verification statuses; it does not itself re-verify every original.

Retention policies are explicitly applied and calculate expiry from the record's server-created timestamp. Acquisition time can also be recorded in collection metadata. Expiry creates reminders rather than automatic disposal. Disposal requires a different approving manager and is blocked by legal hold; physical ciphertext removal occurs during maintenance after the disposal state is committed.

## Authentication, cryptography, and recovery

- Passwords use Argon2id. Sessions use opaque cookies with hashed identifiers in the database, an eight-hour lifetime, HttpOnly/SameSite attributes, and CSRF checks on authenticated mutations.
- Login/reset throttles are database-backed and identify clients from the request's direct peer address. Reverse-proxy and multi-user throttling behavior needs deployment testing.
- AES-256-GCM envelope encryption uses the AWS Encryption SDK's framed, key-committing format with a local raw AES wrapping key. Encryption requires no AWS account or KMS connection.
- Downloads authenticate the complete encrypted stream and compare plaintext SHA-256 before releasing bytes. Downloads and export packages can spool plaintext to temporary disk beyond their in-memory threshold.
- Ed25519 signs canonical JSON. Signature envelopes preserve public keys and key identifiers. Mathematical signature validity is distinct from independently trusting the signing key.
- Custody chains are **tamper-evident**, not tamper-proof against privileged database, filesystem, or key administrators. Independently preserve signed checkpoints when stronger historical assurance is needed.

Compose stores encrypted originals in `data/originals/` and keys in the separate `secrets/` mount. Direct development defaults to `data/keys/`. These locations are ignored by Git.

Back up the database, original objects, and initialization marker consistently. Keep encrypted key backups separately, with restrictive operating-system permissions. Windows deployments require appropriate NTFS ACLs. Missing keys in an initialized vault cause setup to refuse replacement; restore the original key backup. Losing the wrapping key makes existing evidence unrecoverable.

Automatic master-key rotation/rewrapping is not implemented. Preserve the original key versions and historical public-key trust information. Do not publish runtime directories, database snapshots, reset-delivery files, private keys, or credential-bearing local documentation.

Without SMTP, development password-reset instructions are delivered to a local runtime file. In non-development mode, SMTP must be configured for delivery. SMTP is implemented for password reset only; workflow notifications use the in-app channel.

## API documentation

Direct development exposes [Swagger UI](http://127.0.0.1:8011/docs) and [OpenAPI JSON](http://127.0.0.1:8011/openapi.json). The supplied Nginx proxy forwards `/api`; it does not expose these documentation routes.

See [API_REFERENCE.md](API_REFERENCE.md) for the endpoint inventory. Main groups cover authentication, cases, evidence, events, workflows, retention policies, labels, report exports, users, notifications/history records, the dashboard, and service checks.

## Testing and build verification

From the project root, using the virtual environment created above:

```powershell
# PDF assertions need pypdf, which is not declared in backend/requirements.txt.
.\.venv\Scripts\python -m pip install pypdf
$env:PYTHONPATH = Join-Path $PWD 'backend'
.\.venv\Scripts\python -m pytest backend/tests -q

Set-Location frontend
npm run build
```

The suite creates isolated SQLite databases, keys, and synthetic artifacts under `tmp/`. Tests cover administrator bootstrap, ciphertext tampering, original hashes, custody and signature validation, transfers, access expiry, case isolation, retention, reporting, password resets, and login throttling.

## Known limitations

- Recorded validation did not execute Docker services, PostgreSQL concurrency/immutability triggers, live Redis/RQ scheduling, or real SMTP delivery. These paths need runtime integration testing.
- Bulk verification and report creation run synchronously. Timeline filters scan authorized events in memory before pagination. Option pickers currently load the first 25 records.
- Some business entities share typed JSON records rather than separate normalized tables. Backend route modules also have cross-imports that warrant care during refactoring.
- Storage immutability is enforced through application behavior and a PostgreSQL custody trigger, not filesystem WORM storage. Privileged administrators remain inside the trust boundary.
- Automatic key rotation, KMS/HSM integration, malware scanning, remote acquisition, a working-copy editor, and content previews are not implemented.
- In-app notifications honor preferences; retention reminder deduplication is per evidence rather than per revised expiry. No general email-notification service is implemented.
- API coverage is broader than browser coverage. Full mobile/accessibility, role-specific UI, large-file, and operational recovery testing remain outstanding.
- No independent security audit, jurisdictional compliance assessment, government-certified signature status, or guaranteed legal admissibility is claimed.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Missing encryption/signing key | Restore the original key backup and correct key path; retain the initialization marker. |
| API port unavailable | Free loopback port 8011 or coordinate the API port with the Vite proxy. |
| No visible cases | Create a case with an authorized role or obtain a manager's assignment. |
| Original download denied | Check case access, current custody, and approved download-grant expiry. |
| Background work absent | Inspect `docker compose logs worker scheduler`; direct frontend/API startup does not start these services. |
| Database authentication fails after configuration changes | Existing PostgreSQL volumes retain their initialized account state; changing `.env` alone does not update it. Preserve backups while resolving the mismatch. |
| Non-development login does not persist | Check HTTPS termination and Secure-cookie handling. |
| Reset instructions are not delivered | Check SMTP settings; the local fallback exists only in development mode. |

## Author & Attribution

**Created by [BakarCipher](https://www.linkedin.com/in/bakarcipher/)**
