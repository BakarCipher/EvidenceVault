# API reference

Generated from the implemented FastAPI schema. Protected routes require the session cookie; mutations require X-CSRF-Token.

| Method | Endpoint | Operation |
| --- | --- | --- |
| POST | `/api/auth/forgot` | Forgot |
| POST | `/api/auth/login` | Login |
| POST | `/api/auth/logout` | Logout |
| GET | `/api/auth/me` | Me |
| POST | `/api/auth/register` | Register |
| POST | `/api/auth/reset` | Reset |
| POST | `/api/cases` | Create Case |
| GET | `/api/cases` | Cases |
| PATCH | `/api/cases/{case_id}` | Edit Case |
| GET | `/api/cases/{case_id}` | Case Detail |
| POST | `/api/cases/{case_id}/notes` | Case Note |
| GET | `/api/dashboard` | Dashboard |
| GET | `/api/events` | Events |
| POST | `/api/evidence` | Upload |
| GET | `/api/evidence` | Evidence List |
| GET | `/api/evidence/{evidence_id}` | Evidence Detail |
| GET | `/api/evidence/{evidence_id}/chain` | Chain |
| GET | `/api/evidence/{evidence_id}/download` | Download |
| PATCH | `/api/evidence/{evidence_id}/metadata` | Metadata |
| GET | `/api/evidence/{evidence_id}/package` | Package |
| POST | `/api/evidence/{evidence_id}/retention` | Retention |
| POST | `/api/evidence/{evidence_id}/sign` | Sign |
| POST | `/api/evidence/{evidence_id}/verify` | Verify |
| GET | `/api/health` | Health |
| GET | `/api/labels` | Labels |
| POST | `/api/notifications/{notification_id}/read` | Read Notification |
| GET | `/api/records/{kind}` | Records |
| GET | `/api/reports/export` | Export |
| POST | `/api/retention/policies` | Policy |
| POST | `/api/retention/policies/{policy_id}/apply` | Apply Policy |
| POST | `/api/signatures/verify` | Verify Signature |
| GET | `/api/users` | Users |
| POST | `/api/users` | Create User |
| PATCH | `/api/users/{user_id}` | Update User |
| POST | `/api/verify-bulk` | Bulk Verify |
| POST | `/api/workflows/{kind}` | Request Workflow |
| POST | `/api/workflows/{request_id}/decision` | Decision |
