import base64
import csv
import hashlib
import io
import json
import os
import secrets
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Request, Response, UploadFile, File, Form
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from argon2 import PasswordHasher
from sqlalchemy import select, func, or_, text
from sqlalchemy.orm import Session as DB
from .models import Base, engine, SessionLocal, User, Session, Case, Assignment, Evidence, Event, Record, uid, now
from .crypto import ROOT, KEY_ROOT, canonical, encrypt, decrypt, signer, public_key, key

ph = PasswordHasher()
MANAGERS = {'SUPER_ADMIN', 'FORENSIC_MANAGER'}
WRITERS = MANAGERS | {'INVESTIGATOR', 'EVIDENCE_CUSTODIAN'}
ROLES = sorted(WRITERS | {'AUDITOR', 'VIEWER'})
CLASSES = ['Public', 'Internal', 'Confidential', 'Restricted', 'Highly Restricted']
CASE_STATUSES = ['Open', 'In Progress', 'Under Review', 'Closed', 'Archived']
DEV = os.getenv('APP_ENV', 'development') == 'development'
MAX_UPLOAD = int(os.getenv('MAX_UPLOAD_MB', '1024')) * 1024 * 1024

def db():
    with SessionLocal() as s:
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise

def record(s, kind, user, data, case=None, evidence=None):
    r = Record(kind=kind, owner=user.id, data=json.dumps(data), case_id=case, evidence_id=evidence)
    s.add(r)
    s.flush()
    return r

def audit(s, user, action, **data):
    record(s, 'audit', user, {'action': action, **data})

def notify(s, user_id, message):
    u = s.get(User, user_id)
    if u and json.loads(u.preferences).get('notifications', True):
        s.add(Record(kind='notification', owner=user_id, data=json.dumps({'message': message, 'read': False})))

@asynccontextmanager
async def lifespan(app):
    for directory in ['originals', 'working', 'reports', 'temporary']:
        (ROOT / directory).mkdir(parents=True, exist_ok=True)
    key('master-v1.key')
    key('signing-v1.key')
    if DEV:
        Base.metadata.create_all(engine)
    yield

app = FastAPI(title='BakarCipher EvidenceVault', lifespan=lifespan)

@app.middleware('http')
async def security_headers(request, call_next):
    if request.url.path == '/api/evidence' and request.method == 'POST':
        length = request.headers.get('content-length', '')
        if length.isdigit() and int(length) > MAX_UPLOAD + 1024 * 1024:
            return Response(content='Upload exceeds configured limit', status_code=413)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Cache-Control'] = 'no-store'
    return response

def current(request: Request, s: DB = Depends(db)):
    token = request.cookies.get('vault_session', '')
    session = s.get(Session, hashlib.sha256(token.encode()).hexdigest())
    if not session or session.expires < now():
        raise HTTPException(401, 'Sign in required')
    user = s.get(User, session.user_id)
    if not user or not user.active:
        raise HTTPException(401, 'Account disabled')
    if request.method not in ('GET', 'HEAD', 'OPTIONS') and not secrets.compare_digest(request.headers.get('X-CSRF-Token', ''), session.csrf):
        raise HTTPException(403, 'Invalid CSRF token')
    return user

def require(user, roles):
    if user.role not in roles:
        raise HTTPException(403, 'Insufficient role permissions')

def public_user(user):
    return {k: getattr(user, k) for k in ['id', 'email', 'name', 'role', 'active']}

def case_access(s, user, case_id):
    c = s.get(Case, case_id)
    if not c:
        raise HTTPException(404, 'Case not found')
    if user.role not in MANAGERS and c.owner != user.id and not s.scalar(select(Assignment).where(Assignment.case_id == case_id, Assignment.user_id == user.id)):
        audit(s, user, 'access_denied', case_id=case_id)
        s.commit()
        raise HTTPException(403, 'Case assignment required')
    return c

def evidence_access(s, user, evidence_id, download=False):
    e = s.get(Evidence, evidence_id)
    if not e:
        raise HTTPException(404, 'Evidence not found')
    case_access(s, user, e.case_id)
    if e.disposed:
        raise HTTPException(410, 'Evidence was disposed; records preserved')
    if download and user.role not in MANAGERS and e.custodian != user.id:
        grants = s.scalars(select(Record).where(Record.kind == 'access', Record.owner == user.id, Record.evidence_id == e.id)).all()
        if not any((d := json.loads(r.data)).get('status') == 'Approved' and d.get('expires', '') > now() and d.get('permission') == 'download' for r in grants):
            audit(s, user, 'download_denied', evidence_id=e.id)
            s.commit()
            raise HTTPException(403, 'An active approved download request is required')
    return e

def event(s, e, user, action, **details):
    # Row lock serializes appending events on PostgreSQL.
    s.execute(select(Evidence).where(Evidence.id == e.id).with_for_update()).scalar_one()
    last = s.scalar(select(Event).where(Event.evidence_id == e.id).order_by(Event.sequence.desc()).limit(1))
    previous = last.digest if last else '0' * 64
    payload = canonical({'id': uid(), 'evidence_id': e.id, 'sequence': last.sequence + 1 if last else 1, 'actor': user.id, 'action': action, 'timestamp': now(), 'details': details}).decode()
    ev = Event(evidence_id=e.id, sequence=last.sequence + 1 if last else 1, payload=payload, previous=previous, digest=hashlib.sha256(previous.encode() + payload.encode()).hexdigest())
    s.add(ev)
    s.flush()
    return ev

def serialized(obj):
    if isinstance(obj, Record):
        data = json.loads(obj.data)
        if obj.kind == 'signature':
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            try:
                Ed25519PublicKey.from_public_bytes(base64.b64decode(data['public_key'])).verify(base64.b64decode(data['signature']), canonical(data['manifest']))
                data['status'] = 'Valid'
            except Exception:
                data['status'] = 'Invalid'
        return {'id': obj.id, 'owner': obj.owner, 'case_id': obj.case_id, 'evidence_id': obj.evidence_id, 'created': obj.created, **data}
    if isinstance(obj, Event):
        return {**json.loads(obj.payload), 'previous_hash': obj.previous, 'event_hash': obj.digest}
    excluded = {'wrapped_key', 'password', 'hashes', 'metadata_json'}
    out = {col.name: getattr(obj, col.name) for col in obj.__table__.columns if col.name not in excluded}
    if isinstance(obj, Evidence):
        out['metadata'] = json.loads(obj.metadata_json)
        out['hashes'] = json.loads(obj.hashes)
        out['encrypted'] = True
    return out

class Credentials(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=10, max_length=128)
    name: str = Field(default='Investigator', min_length=2, max_length=120)

def valid_email(email):
    email = email.strip().lower()
    if '@' not in email or '.' not in email.split('@')[-1]:
        raise HTTPException(422, 'Valid email required')
    return email

def rate_limit(s, request, action, limit=8):
    ip = request.client.host if request.client else 'unknown'
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat()
    # Database-backed limiter works across API workers; IP never taken from untrusted headers.
    count = s.scalar(select(func.count()).select_from(Record).where(Record.kind == 'rate', Record.created > cutoff, Record.data == json.dumps({'ip': ip, 'action': action})))
    if count >= limit:
        raise HTTPException(429, 'Too many attempts; retry in 15 minutes')
    admin = s.scalar(select(User).limit(1))
    if admin:
        record(s, 'rate', admin, {'ip': ip, 'action': action})
        s.commit()

@app.post('/api/auth/register')
def register(body: Credentials, request: Request, s: DB = Depends(db)):
    rate_limit(s, request, 'register', 5)
    email = valid_email(body.email)
    if s.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, 'Email already registered')
    u = User(email=email, name=body.name, password=ph.hash(body.password), role='VIEWER')
    s.add(u)
    s.flush()
    audit(s, u, 'registered')
    return public_user(u)

@app.post('/api/auth/login')
def login(body: Credentials, request: Request, response: Response, s: DB = Depends(db)):
    rate_limit(s, request, 'login')
    user = s.scalar(select(User).where(User.email == valid_email(body.email)))
    try:
        ph.verify(user.password if user else ph.hash('dummy-comparison'), body.password)
        if not user or not user.active:
            raise ValueError()
    except Exception:
        actor = user or s.scalar(select(User).limit(1))
        if actor:
            audit(s, actor, 'login_failed')
            s.commit()
        raise HTTPException(401, 'Invalid credentials')
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    s.add(Session(id=hashlib.sha256(token.encode()).hexdigest(), user_id=user.id, csrf=csrf, expires=(datetime.now(timezone.utc) + timedelta(hours=8)).isoformat()))
    response.set_cookie('vault_session', token, httponly=True, secure=not DEV, samesite='strict', max_age=28800, path='/')
    audit(s, user, 'login')
    return {'user': public_user(user), 'csrf': csrf}

@app.get('/api/auth/me')
def me(request: Request, user=Depends(current), s: DB = Depends(db)):
    session = s.get(Session, hashlib.sha256(request.cookies['vault_session'].encode()).hexdigest())
    return {'user': public_user(user), 'csrf': session.csrf}

@app.post('/api/auth/logout')
def logout(request: Request, response: Response, user=Depends(current), s: DB = Depends(db)):
    session = s.get(Session, hashlib.sha256(request.cookies['vault_session'].encode()).hexdigest())
    s.delete(session)
    response.delete_cookie('vault_session')
    return {'ok': True}

class ResetRequest(BaseModel):
    email: str

@app.post('/api/auth/forgot')
def forgot(body: ResetRequest, request: Request, s: DB = Depends(db)):
    rate_limit(s, request, 'reset', 5)
    user = s.scalar(select(User).where(User.email == body.email.lower()))
    if user:
        token = secrets.token_urlsafe(32)
        record(s, 'reset', user, {'digest': hashlib.sha256(token.encode()).hexdigest(), 'expires': (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat(), 'used': False})
        if os.getenv('SMTP_HOST'):
            import smtplib
            from email.message import EmailMessage
            msg = EmailMessage()
            msg['From'] = os.environ['SMTP_FROM']
            msg['To'] = user.email
            msg['Subject'] = 'EvidenceVault password reset'
            msg.set_content(f"Reset token (expires in 20 minutes): {token}")
            with smtplib.SMTP(os.environ['SMTP_HOST'], int(os.getenv('SMTP_PORT', '587')), timeout=15) as smtp:
                smtp.starttls()
                smtp.login(os.environ['SMTP_USER'], os.environ['SMTP_PASSWORD'])
                smtp.send_message(msg)
        elif DEV:
            # Local-only delivery into protected directory; never returned by an API.
            (ROOT / 'temporary' / 'password-reset.txt').write_text(f'{user.email}\n{token}', encoding='utf-8')
    return {'message': 'If the account exists, reset instructions have been delivered.'}

class Reset(BaseModel):
    token: str
    password: str = Field(min_length=10, max_length=128)

@app.post('/api/auth/reset')
def reset(body: Reset, request: Request, s: DB = Depends(db)):
    rate_limit(s, request, 'reset-confirm', 8)
    digest = hashlib.sha256(body.token.encode()).hexdigest()
    for r in s.scalars(select(Record).where(Record.kind == 'reset')).all():
        d = json.loads(r.data)
        if secrets.compare_digest(d['digest'], digest) and not d['used'] and d['expires'] > now():
            user = s.get(User, r.owner)
            user.password = ph.hash(body.password)
            d['used'] = True
            r.data = json.dumps(d)
            for session in s.scalars(select(Session).where(Session.user_id == user.id)):
                s.delete(session)
            audit(s, user, 'password_reset')
            return {'ok': True}
    raise HTTPException(400, 'Invalid or expired reset token')

class CaseInput(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default='', max_length=10000)
    objectives: str = Field(default='', max_length=10000)
    priority: str = 'Medium'
    status: str = 'Open'
    investigators: list[str] = []

@app.post('/api/cases')
def create_case(body: CaseInput, user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS)
    if body.status not in CASE_STATUSES or body.priority not in ['Low', 'Medium', 'High', 'Critical']:
        raise HTTPException(422, 'Invalid status or priority')
    if body.investigators and user.role not in MANAGERS:
        raise HTTPException(403, 'Managers assign investigators')
    c = Case(**body.model_dump(exclude={'investigators'}), owner=user.id)
    s.add(c)
    s.flush()
    for member in set(body.investigators + [user.id]):
        if not s.get(User, member):
            raise HTTPException(422, 'Unknown investigator')
        s.add(Assignment(case_id=c.id, user_id=member))
    audit(s, user, 'case_created', case_id=c.id)
    return serialized(c)

@app.patch('/api/cases/{case_id}')
def edit_case(case_id: str, body: CaseInput, user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS)
    c = case_access(s, user, case_id)
    if body.status not in CASE_STATUSES or body.priority not in ['Low', 'Medium', 'High', 'Critical']:
        raise HTTPException(422, 'Invalid status or priority')
    for k, v in body.model_dump(exclude={'investigators'}).items():
        setattr(c, k, v)
    if body.investigators:
        require(user, MANAGERS)
        for a in s.scalars(select(Assignment).where(Assignment.case_id == c.id)):
            s.delete(a)
        s.flush()
        for member in set(body.investigators + [c.owner]):
            if not s.get(User, member):
                raise HTTPException(422, 'Unknown investigator')
            s.add(Assignment(case_id=c.id, user_id=member))
    audit(s, user, 'case_updated', case_id=c.id)
    return serialized(c)

def visible_cases(s, user):
    query = select(Case.id)
    if user.role not in MANAGERS:
        query = query.where(or_(Case.owner == user.id, Case.id.in_(select(Assignment.case_id).where(Assignment.user_id == user.id))))
    return query

@app.get('/api/cases')
def cases(q: str = '', status: str = '', page: int = 1, user=Depends(current), s: DB = Depends(db)):
    query = select(Case).where(Case.id.in_(visible_cases(s, user)), Case.title.ilike(f'%{q}%'))
    if status:
        query = query.where(Case.status == status)
    total = s.scalar(select(func.count()).select_from(query.subquery()))
    rows = s.scalars(query.order_by(Case.created.desc()).offset((max(page, 1) - 1) * 25).limit(25)).all()
    return {'items': [serialized(c) for c in rows], 'total': total}

@app.post('/api/evidence')
def upload(case_id: str = Form(...), title: str = Form(...), classification: str = Form('Confidential'), category: str = Form('Document'), metadata: str = Form('{}'), file: UploadFile = File(...), user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS)
    case_access(s, user, case_id)
    if classification not in CLASSES or len(title) < 3 or len(title) > 200:
        raise HTTPException(422, 'Invalid title or classification')
    try:
        meta = json.loads(metadata)
        if not isinstance(meta, dict):
            raise ValueError()
    except Exception:
        raise HTTPException(422, 'Metadata must be a JSON object')
    evidence_id = uid()
    path = ROOT / 'originals' / evidence_id
    filename = Path((file.filename or 'evidence').replace('\\', '/')).name[:255]
    if filename in ['', '.', '..'] or any(ord(c) < 32 for c in filename):
        raise HTTPException(422, 'Invalid original filename')
    if engine.dialect.name == 'postgresql':
        s.execute(text('SELECT pg_advisory_xact_lock(271828)'))
    quota = int(os.getenv('VAULT_QUOTA_MB', '10240')) * 1024 * 1024
    used = sum(p.stat().st_size for p in (ROOT / 'originals').iterdir() if p.is_file())
    try:
        wrapped, size, hashes = encrypt(file.file, evidence_id, path, min(MAX_UPLOAD, max(0, quota - used)))
        if size == 0:
            raise ValueError('Empty files are not accepted')
        duplicate = s.scalar(select(Evidence).where(Evidence.case_id == case_id, Evidence.sha256 == hashes['sha256']))
        if duplicate:
            raise ValueError(f'Duplicate evidence in this case: {duplicate.id}')
        e = Evidence(id=evidence_id, case_id=case_id, title=title, filename=Path((file.filename or 'evidence').replace('\\', '/')).name[:255], size=size, sha256=hashes['sha256'], hashes=json.dumps(hashes), metadata_json=json.dumps({**meta, 'content_type': file.content_type, 'encryption': 'AWS Encryption SDK framed AES-256-GCM', 'key_version': 'master-v1'}), wrapped_key=wrapped, custodian=user.id, collector=user.id, classification=classification, category=category)
        s.add(e)
        s.flush()
        event(s, e, user, 'Collected', source=meta.get('source', ''), reason=meta.get('description', ''))
        event(s, e, user, 'Encrypted and stored', key_version='master-v1', sha256=e.sha256)
        s.commit()
        return serialized(e)
    except ValueError as exc:
        s.rollback()
        path.unlink(missing_ok=True)
        raise HTTPException(400, str(exc))
    except Exception:
        s.rollback()
        path.unlink(missing_ok=True)
        raise

@app.get('/api/evidence')
def evidence_list(q: str = '', status: str = '', classification: str = '', case_id: str = '', page: int = 1, user=Depends(current), s: DB = Depends(db)):
    query = select(Evidence).where(Evidence.case_id.in_(visible_cases(s, user)), or_(Evidence.title.ilike(f'%{q}%'), Evidence.filename.ilike(f'%{q}%'), Evidence.id.ilike(f'%{q}%'), Evidence.metadata_json.ilike(f'%{q}%')))
    if status:
        query = query.where(Evidence.status == status)
    if classification:
        query = query.where(Evidence.classification == classification)
    if case_id:
        query = query.where(Evidence.case_id == case_id)
    total = s.scalar(select(func.count()).select_from(query.subquery()))
    return {'items': [serialized(e) for e in s.scalars(query.order_by(Evidence.created.desc()).offset((max(page, 1) - 1) * 25).limit(25))], 'total': total}

@app.get('/api/evidence/{evidence_id}')
def evidence_detail(evidence_id: str, user=Depends(current), s: DB = Depends(db)):
    e = evidence_access(s, user, evidence_id)
    event(s, e, user, 'Metadata viewed')
    return serialized(e)

@app.get('/api/evidence/{evidence_id}/download')
def download(evidence_id: str, user=Depends(current), s: DB = Depends(db)):
    e = evidence_access(s, user, evidence_id, download=True)
    # Authenticate ALL records and hash before releasing any plaintext bytes.
    tmp = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
    h = hashlib.sha256()
    try:
        for block in decrypt(e):
            h.update(block)
            tmp.write(block)
        if h.hexdigest() != e.sha256:
            raise ValueError('Plaintext digest mismatch')
    except Exception:
        tmp.close()
        e.status = 'Integrity Failed'
        event(s, e, user, 'Download blocked', reason='Authentication or digest failure')
        notify(s, e.custodian, f'Integrity failure: {e.title}')
        s.commit()
        raise HTTPException(409, 'Evidence authentication failed; download blocked')
    event(s, e, user, 'Downloaded', reason='Authorized original download')
    s.commit()
    tmp.seek(0)
    def chunks():
        try:
            while chunk := tmp.read(1024 * 1024):
                yield chunk
        finally:
            tmp.close()
    from urllib.parse import quote
    return StreamingResponse(chunks(), media_type='application/octet-stream', headers={'Content-Disposition': f"attachment; filename*=UTF-8''{quote(e.filename)}"})

def verify_one(s, e, user, expected=''):
    hashes = {name: hashlib.new(name) for name in ['sha256', 'sha512', 'sha1', 'md5']}
    try:
        for block in decrypt(e):
            for h in hashes.values():
                h.update(block)
        actual = {k: v.hexdigest() for k, v in hashes.items()}
        valid = actual == json.loads(e.hashes) and (not expected or expected.lower() == actual['sha256'])
        e.status = 'Verified' if valid else 'Integrity Failed'
        details = {'status': e.status, 'hashes': actual, 'expected_sha256': expected or e.sha256}
    except Exception as exc:
        from aws_encryption_sdk.exceptions import AWSEncryptionSDKClientError
        from cryptography.exceptions import InvalidTag
        e.status = 'Integrity Failed' if isinstance(exc, (ValueError, InvalidTag, AWSEncryptionSDKClientError)) else 'Verification Error'
        details = {'status': e.status, 'error': 'Authenticated verification could not complete'}
    r = record(s, 'verification', user, details, e.case_id, e.id)
    event(s, e, user, 'Integrity checked', result=e.status, verification_id=r.id)
    if e.status != 'Verified':
        notify(s, e.custodian, f'{e.status}: {e.title}')
    return serialized(r)

class VerifyInput(BaseModel):
    expected: str = ''

@app.post('/api/evidence/{evidence_id}/verify')
def verify(evidence_id: str, body: VerifyInput, user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS | {'AUDITOR'})
    return verify_one(s, evidence_access(s, user, evidence_id), user, body.expected)

@app.post('/api/verify-bulk')
def bulk_verify(user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS | {'AUDITOR'})
    return [verify_one(s, e, user) for e in s.scalars(select(Evidence).where(Evidence.case_id.in_(visible_cases(s, user)), Evidence.disposed == False)).all()]

def chain_result(s, evidence_id):
    previous, sequence = '0' * 64, 1
    rows = s.scalars(select(Event).where(Event.evidence_id == evidence_id).order_by(Event.sequence)).all()
    for row in rows:
        payload = json.loads(row.payload)
        if row.sequence != sequence or payload.get('sequence') != sequence or payload.get('evidence_id') != evidence_id or canonical(payload).decode() != row.payload or row.previous != previous or hashlib.sha256(previous.encode() + row.payload.encode()).hexdigest() != row.digest:
            return {'valid': False, 'events': len(rows), 'failed_sequence': sequence}
        previous, sequence = row.digest, sequence + 1
    # Signed checkpoints detect changed or truncated history when a checkpoint exists.
    for r in s.scalars(select(Record).where(Record.kind == 'signature', Record.evidence_id == evidence_id)):
        d = json.loads(r.data)
        manifest = d['manifest']
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(d['public_key'])).verify(base64.b64decode(d['signature']), canonical(manifest))
        except Exception:
            return {'valid': False, 'events': len(rows), 'error': 'Invalid checkpoint signature'}
        if manifest['event_count'] > len(rows) or (manifest['event_count'] and rows[manifest['event_count'] - 1].digest != manifest['chain_head']):
            return {'valid': False, 'events': len(rows), 'error': 'Signed checkpoint mismatch'}
    return {'valid': bool(rows), 'events': len(rows), 'head': previous}

@app.get('/api/evidence/{evidence_id}/chain')
def chain(evidence_id: str, user=Depends(current), s: DB = Depends(db)):
    evidence_access(s, user, evidence_id)
    return chain_result(s, evidence_id)

@app.post('/api/evidence/{evidence_id}/sign')
def sign(evidence_id: str, user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS)
    e = evidence_access(s, user, evidence_id)
    result = verify_one(s, e, user)
    if result['status'] != 'Verified':
        s.commit()
        raise HTTPException(409, 'Successful integrity verification required')
    chain = chain_result(s, e.id)
    if not chain['valid']:
        raise HTTPException(409, 'Custody chain invalid')
    manifest = {'evidence_id': e.id, 'case_id': e.case_id, 'sha256': e.sha256, 'hashes': result['hashes'], 'verification_id': result['id'], 'size': e.size, 'chain_head': chain['head'], 'event_count': chain['events'], 'signed_at': now(), 'signer': user.id, 'key_id': hashlib.sha256(public_key()).hexdigest()[:16]}
    signature = base64.b64encode(signer().sign(canonical(manifest))).decode()
    r = record(s, 'signature', user, {'manifest': manifest, 'signature': signature, 'public_key': base64.b64encode(public_key()).decode(), 'status': 'Valid'}, e.case_id, e.id)
    event(s, e, user, 'Manifest signed', signature_id=r.id)
    return serialized(r)

class SignatureInput(BaseModel):
    manifest: dict
    signature: str
    public_key: str

@app.post('/api/signatures/verify')
def verify_signature(body: SignatureInput, user=Depends(current), s: DB = Depends(db)):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        pub = base64.b64decode(body.public_key, validate=True)
        Ed25519PublicKey.from_public_bytes(pub).verify(base64.b64decode(body.signature, validate=True), canonical(body.manifest))
        audit(s, user, 'signature_verified', valid=True, key_id=hashlib.sha256(pub).hexdigest()[:16])
        return {'valid': True, 'trusted_current_key': secrets.compare_digest(pub, public_key())}
    except Exception:
        audit(s, user, 'signature_verified', valid=False)
        return {'valid': False, 'trusted_current_key': False}

class WorkflowInput(BaseModel):
    evidence_id: str
    recipient: str = ''
    reason: str = Field(min_length=3, max_length=2000)
    hours: int = Field(default=24, ge=1, le=168)
    permission: str = 'download'

@app.post('/api/workflows/{kind}')
def request_workflow(kind: str, body: WorkflowInput, user=Depends(current), s: DB = Depends(db)):
    if kind not in ['transfer', 'access', 'disposal']:
        raise HTTPException(404, 'Unknown workflow')
    e = evidence_access(s, user, body.evidence_id)
    if kind != 'access':
        require(user, WRITERS)
        if e.custodian != user.id and user.role not in MANAGERS:
            raise HTTPException(403, 'Custodian required')
    if kind == 'transfer':
        recipient = s.get(User, body.recipient)
        if not recipient or not recipient.active or recipient.id == e.custodian or recipient.role not in WRITERS:
            raise HTTPException(422, 'Choose an active staff recipient other than current custodian')
        case_access(s, recipient, e.case_id)
        for pending in s.scalars(select(Record).where(Record.kind == 'transfer', Record.evidence_id == e.id)):
            if json.loads(pending.data)['status'] in ['Pending', 'Approved']:
                raise HTTPException(409, 'An active transfer already exists')
    if kind == 'access' and body.permission not in ['view', 'download']:
        raise HTTPException(422, 'Invalid permission')
    if kind == 'disposal' and e.legal_hold:
        raise HTTPException(409, 'Legal hold prevents disposal')
    r = record(s, kind, user, {**body.model_dump(exclude={'evidence_id'}), 'sender': e.custodian, 'status': 'Pending'}, e.case_id, e.id)
    event(s, e, user, f'{kind.title()} requested', request_id=r.id, reason=body.reason)
    for manager in s.scalars(select(User).where(User.role.in_(MANAGERS), User.active == True)):
        notify(s, manager.id, f'Pending {kind}: {e.title}')
    return serialized(r)

class Decision(BaseModel):
    action: str

@app.post('/api/workflows/{request_id}/decision')
def decision(request_id: str, body: Decision, user=Depends(current), s: DB = Depends(db)):
    r = s.scalar(select(Record).where(Record.id == request_id).with_for_update())
    if not r or r.kind not in ['transfer', 'access', 'disposal']:
        raise HTTPException(404, 'Request not found')
    e = evidence_access(s, user, r.evidence_id)
    s.execute(select(Evidence).where(Evidence.id == e.id).with_for_update()).scalar_one()
    d = json.loads(r.data)
    action = body.action
    if action in ['approve', 'reject']:
        require(user, MANAGERS)
        if d['status'] != 'Pending':
            raise HTTPException(409, 'Request already decided')
        d['status'] = 'Approved' if action == 'approve' else 'Rejected'
        d['decided_by'], d['decided_at'] = user.id, now()
        if r.kind == 'access' and action == 'approve':
            d['expires'] = (datetime.now(timezone.utc) + timedelta(hours=d['hours'])).isoformat()
        if r.kind == 'disposal' and action == 'approve':
            if e.legal_hold or r.owner == user.id:
                raise HTTPException(409, 'Disposal needs a second manager and no legal hold')
            e.disposed = True
            d['status'] = 'Completed'
            # Tombstone commits first; worker removes ciphertext after commit.
    elif action == 'accept' and r.kind == 'transfer':
        if d['status'] != 'Approved' or d['recipient'] != user.id:
            raise HTTPException(403, 'Only approved recipient can accept')
        if e.custodian != d['sender']:
            raise HTTPException(409, 'Custodian changed; request a new transfer')
        d['status'], d['accepted_at'] = 'Completed', now()
        e.custodian = user.id
    elif action == 'cancel':
        if r.owner != user.id or d['status'] not in ['Pending', 'Approved']:
            raise HTTPException(403, 'Cannot cancel this request')
        d['status'] = 'Cancelled'
    elif action == 'revoke' and r.kind == 'access':
        require(user, MANAGERS)
        d['status'] = 'Revoked'
    else:
        raise HTTPException(422, 'Invalid workflow action')
    r.data = json.dumps(d)
    event(s, e, user, f'{r.kind.title()} {action}', request_id=r.id, reason=d['reason'], previous_custodian=d.get('sender'), new_custodian=e.custodian)
    notify(s, r.owner, f'{r.kind.title()} {d["status"]}: {e.title}')
    if r.kind == 'transfer' and d.get('recipient'):
        notify(s, d['recipient'], f'Transfer {d["status"]}: {e.title}')
    return serialized(r)

class RetentionInput(BaseModel):
    action: str
    reason: str = Field(min_length=3, max_length=2000)
    expires: str | None = None
    classification: str | None = None

@app.post('/api/evidence/{evidence_id}/retention')
def retention(evidence_id: str, body: RetentionInput, user=Depends(current), s: DB = Depends(db)):
    require(user, MANAGERS)
    e = evidence_access(s, user, evidence_id)
    if body.action == 'archive':
        e.archived = True
    elif body.action == 'restore':
        e.archived = False
    elif body.action == 'hold':
        e.legal_hold = True
    elif body.action == 'release':
        e.legal_hold = False
    elif body.action == 'expiry':
        try:
            e.expires = datetime.fromisoformat(body.expires).astimezone(timezone.utc).isoformat()
        except Exception:
            raise HTTPException(422, 'Valid ISO expiry required')
    elif body.action == 'classify' and body.classification in CLASSES:
        e.classification = body.classification
    else:
        raise HTTPException(422, 'Invalid retention action')
    event(s, e, user, f'Retention: {body.action}', reason=body.reason, expires=e.expires, classification=e.classification)
    return serialized(e)

@app.get('/api/events')
def events(q: str = '', evidence_id: str = '', actor: str = '', category: str = '', start: str = '', end: str = '', page: int = 1, user=Depends(current), s: DB = Depends(db)):
    query = select(Event).where(Event.evidence_id.in_(select(Evidence.id).where(Evidence.case_id.in_(visible_cases(s, user)))))
    if evidence_id:
        query = query.where(Event.evidence_id == evidence_id)
    if q:
        query = query.where(Event.payload.ilike(f'%{q}%'))
    rows = [serialized(r) for r in s.scalars(query.order_by(Event.evidence_id, Event.sequence))]
    rows = [r for r in rows if (not actor or r['actor'] == actor) and (not category or category.lower() in r['action'].lower()) and (not start or r['timestamp'] >= start) and (not end or r['timestamp'] <= end)]
    rows.sort(key=lambda r: r['timestamp'], reverse=True)
    return {'items': rows[(max(page, 1) - 1) * 25:max(page, 1) * 25], 'total': len(rows)}

@app.get('/api/records/{kind}')
def records(kind: str, q: str = '', status: str = '', page: int = 1, user=Depends(current), s: DB = Depends(db)):
    if kind not in ['transfer', 'access', 'disposal', 'verification', 'signature', 'notification', 'audit', 'report', 'note', 'policy']:
        raise HTTPException(404)
    if kind in ['audit', 'policy']:
        require(user, MANAGERS | {'AUDITOR'})
    query = select(Record).where(Record.kind == kind)
    if kind == 'notification':
        query = query.where(Record.owner == user.id)
        if status in ['Unread', 'Read']:
            query = query.where(Record.data.contains('"read": ' + ('false' if status == 'Unread' else 'true')))
    elif kind not in ['audit', 'policy']:
        query = query.where(Record.case_id.in_(visible_cases(s, user)))
    query = query.where(Record.data.ilike(f'%{q}%'))
    total = s.scalar(select(func.count()).select_from(query.subquery()))
    rows = [serialized(r) for r in s.scalars(query.order_by(Record.created.desc()).offset((max(page, 1) - 1) * 25).limit(25))]
    if kind == 'access':
        for row in rows:
            if row['status'] == 'Approved' and row.get('expires', '') < now():
                row['status'] = 'Expired'
    return {'items': rows, 'total': total}

@app.post('/api/notifications/{notification_id}/read')
def read_notification(notification_id: str, user=Depends(current), s: DB = Depends(db)):
    r = s.get(Record, notification_id)
    if not r or r.kind != 'notification' or r.owner != user.id:
        raise HTTPException(404)
    r.data = json.dumps({**json.loads(r.data), 'read': True})
    return {'ok': True}

class NoteInput(BaseModel):
    text: str = Field(min_length=1, max_length=10000)

@app.post('/api/cases/{case_id}/notes')
def case_note(case_id: str, body: NoteInput, user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS)
    case_access(s, user, case_id)
    r = record(s, 'note', user, {'text': body.text}, case_id)
    audit(s, user, 'case_note_added', case_id=case_id)
    return serialized(r)

@app.get('/api/users')
def users(q: str = '', page: int = 1, user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS | {'AUDITOR'})
    query = select(User).where(or_(User.name.ilike(f'%{q}%'), User.email.ilike(f'%{q}%'), User.role.ilike(f'%{q}%')))
    total = s.scalar(select(func.count()).select_from(query.subquery()))
    return {'items': [public_user(u) for u in s.scalars(query.order_by(User.name).offset((max(page, 1) - 1) * 25).limit(25))], 'total': total}

class StaffInput(Credentials):
    role: str = 'INVESTIGATOR'

@app.post('/api/users')
def create_user(body: StaffInput, user=Depends(current), s: DB = Depends(db)):
    require(user, {'SUPER_ADMIN'})
    if body.role not in ROLES:
        raise HTTPException(422, 'Invalid role')
    email = valid_email(body.email)
    if s.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, 'Email exists')
    u = User(email=email, name=body.name, password=ph.hash(body.password), role=body.role)
    s.add(u)
    s.flush()
    audit(s, user, 'staff_created', subject=u.id)
    return public_user(u)

class UserEdit(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    role: str | None = None
    active: bool | None = None
    revoke_sessions: bool = False
    preferences: dict | None = None

@app.patch('/api/users/{user_id}')
def update_user(user_id: str, body: UserEdit, user=Depends(current), s: DB = Depends(db)):
    if user.id != user_id or body.role is not None or body.active is not None:
        require(user, {'SUPER_ADMIN'})
    target = s.get(User, user_id)
    if not target:
        raise HTTPException(404)
    if user_id == user.id and (body.active is False or (body.role is not None and body.role != user.role)):
        raise HTTPException(409, 'Cannot deactivate or demote your own account')
    if body.role and body.role not in ROLES:
        raise HTTPException(422, 'Invalid role')
    for k in ['name', 'role', 'active']:
        if getattr(body, k) is not None:
            setattr(target, k, getattr(body, k))
    if body.preferences is not None:
        target.preferences = json.dumps(body.preferences)
    if body.revoke_sessions or body.active is False or body.role:
        for session in s.scalars(select(Session).where(Session.user_id == target.id)):
            s.delete(session)
    audit(s, user, 'user_updated', subject=target.id)
    return public_user(target)

@app.get('/api/dashboard')
def dashboard(user=Depends(current), s: DB = Depends(db)):
    es = s.scalars(select(Evidence).where(Evidence.case_id.in_(visible_cases(s, user)))).all()
    cs = s.scalars(select(Case).where(Case.id.in_(visible_cases(s, user)))).all()
    counts = {}
    for e in es:
        counts[e.classification] = counts.get(e.classification, 0) + 1
    def pending(kind):
        return sum(json.loads(r.data).get('status') in ['Pending', 'Approved'] for r in s.scalars(select(Record).where(Record.kind == kind, Record.case_id.in_(visible_cases(s, user)))))
    return {'total_evidence': len(es), 'active_cases': sum(c.status not in ['Closed', 'Archived'] for c in cs), 'encrypted_files': sum(not e.disposed for e in es), 'verified': sum(e.status == 'Verified' for e in es), 'failures': sum(e.status == 'Integrity Failed' for e in es), 'pending_transfers': pending('transfer'), 'pending_access': pending('access'), 'archived': sum(e.archived for e in es), 'storage_bytes': sum(e.size for e in es if not e.disposed), 'quota_bytes': int(os.getenv('VAULT_QUOTA_MB', '10240')) * 1024 * 1024, 'classifications': [{'name': k, 'value': v} for k, v in counts.items()], 'recent_cases': [serialized(c) for c in cs[-5:]], 'unread': sum(not json.loads(r.data).get('read') for r in s.scalars(select(Record).where(Record.kind == 'notification', Record.owner == user.id)))}

@app.get('/api/health')
def health(user=Depends(current), s: DB = Depends(db)):
    require(user, MANAGERS)
    s.execute(select(func.count()).select_from(User))
    redis_state = 'not configured'
    if os.getenv('REDIS_URL'):
        try:
            import redis
            redis.Redis.from_url(os.environ['REDIS_URL']).ping()
            redis_state = 'reachable'
        except Exception:
            redis_state = 'unreachable'
    return {'database': 'connected', 'master_key': 'available' if (KEY_ROOT / 'master-v1.key').exists() else 'missing', 'redis': redis_state, 'active_sessions': s.scalar(select(func.count()).select_from(Session).where(Session.expires > now())), 'storage_bytes': sum(p.stat().st_size for p in (ROOT / 'originals').iterdir()), 'environment': 'development' if DEV else 'production', 'timestamp': now()}

@app.get('/api/ready', include_in_schema=False)
def ready(s: DB = Depends(db)):
    s.execute(select(func.count()).select_from(User))
    key('master-v1.key')
    return {'status': 'ready'}

# Export routes are kept in their own module.
from .exports import router
app.include_router(router)
from .management import router as management_router
app.include_router(management_router)
