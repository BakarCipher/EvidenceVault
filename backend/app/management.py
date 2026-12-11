"""Case details, evidence metadata, retention policies, and signed packages."""
import base64
import hashlib
import json
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DB
from .models import Case, Assignment, Evidence, Record, Event, now
from .main import db, current, require, MANAGERS, WRITERS, CLASSES, case_access, evidence_access, serialized, record, event, verify_one, chain_result, audit
from .crypto import canonical, signer, public_key, decrypt

router = APIRouter()

@router.get('/api/cases/{case_id}')
def case_detail(case_id: str, user=Depends(current), s: DB = Depends(db)):
    c = case_access(s, user, case_id)
    return {**serialized(c), 'investigators': [a.user_id for a in s.scalars(select(Assignment).where(Assignment.case_id == c.id))], 'evidence': [serialized(e) for e in s.scalars(select(Evidence).where(Evidence.case_id == c.id))], 'notes': [serialized(r) for r in s.scalars(select(Record).where(Record.kind == 'note', Record.case_id == c.id))], 'activity': [serialized(r) for r in s.scalars(select(Record).where(Record.kind == 'audit', Record.data.contains(c.id)))]}

class MetadataInput(BaseModel):
    description: str = Field(default='', max_length=10000)
    notes: str = Field(default='', max_length=10000)
    tags: list[str] = Field(default=[], max_length=30)
    reason: str = Field(min_length=3, max_length=2000)

@router.patch('/api/evidence/{evidence_id}/metadata')
def metadata(evidence_id: str, body: MetadataInput, user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS)
    e = evidence_access(s, user, evidence_id)
    old = json.loads(e.metadata_json)
    e.metadata_json = json.dumps({**old, **body.model_dump(exclude={'reason'})})
    event(s, e, user, 'Investigation metadata updated', reason=body.reason, previous=old, new=json.loads(e.metadata_json))
    return serialized(e)

class PolicyInput(BaseModel):
    title: str = Field(min_length=3, max_length=120)
    days: int = Field(ge=1, le=36500)
    category: str = Field(default='All', max_length=40)

@router.post('/api/retention/policies')
def policy(body: PolicyInput, user=Depends(current), s: DB = Depends(db)):
    require(user, MANAGERS)
    r = record(s, 'policy', user, body.model_dump())
    audit(s, user, 'retention_policy_created', policy_id=r.id)
    return serialized(r)

class ApplyPolicy(BaseModel):
    evidence_ids: list[str] = Field(min_length=1, max_length=100)

@router.post('/api/retention/policies/{policy_id}/apply')
def apply_policy(policy_id: str, body: ApplyPolicy, user=Depends(current), s: DB = Depends(db)):
    require(user, MANAGERS)
    policy = s.get(Record, policy_id)
    if not policy or policy.kind != 'policy':
        raise HTTPException(404, 'Policy not found')
    d = json.loads(policy.data)
    output = []
    for eid in set(body.evidence_ids):
        e = evidence_access(s, user, eid)
        if d['category'] != 'All' and e.category != d['category']:
            raise HTTPException(422, 'Policy category does not match evidence')
        e.expires = (datetime.fromisoformat(e.created) + timedelta(days=d['days'])).isoformat()
        event(s, e, user, 'Retention policy applied', policy_id=policy.id, expires=e.expires)
        output.append(serialized(e))
    return output

@router.get('/api/evidence/{evidence_id}/package')
def package(evidence_id: str, user=Depends(current), s: DB = Depends(db)):
    require(user, WRITERS)
    e = evidence_access(s, user, evidence_id, download=True)
    if verify_one(s, e, user)['status'] != 'Verified':
        s.commit()
        raise HTTPException(409, 'Original integrity check failed')
    chain = chain_result(s, e.id)
    if not chain['valid']:
        raise HTTPException(409, 'Chain validation failed')
    manifest = {'evidence': serialized(e), 'chain': chain, 'chain_head': chain['head'], 'event_count': chain['events'], 'exported_utc': now(), 'actor': user.id}
    signature = base64.b64encode(signer().sign(canonical(manifest))).decode()
    envelope = {'manifest': manifest, 'signature': signature, 'public_key': base64.b64encode(public_key()).decode(), 'key_id': hashlib.sha256(public_key()).hexdigest()[:16], 'algorithm': 'Ed25519'}
    output = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
    try:
        with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_STORED) as archive:
            with archive.open('original/' + e.filename, 'w', force_zip64=True) as target:
                h = hashlib.sha256()
                for block in decrypt(e):
                    h.update(block)
                    target.write(block)
                if h.hexdigest() != e.sha256:
                    raise ValueError('Original changed during export')
            archive.writestr('signed-manifest.json', json.dumps(envelope, indent=2))
            archive.writestr('custody.json', json.dumps([serialized(ev) for ev in s.scalars(select(Event).where(Event.evidence_id == e.id).order_by(Event.sequence))], indent=2))
        record(s, 'signature', user, {**envelope, 'status': 'Valid', 'purpose': 'export_package'}, e.case_id, e.id)
        event(s, e, user, 'Signed export package generated', sha256=e.sha256)
        s.commit()
        output.seek(0)
    except Exception:
        output.close()
        raise HTTPException(409, 'Export failed authentication; package withheld')
    def chunks():
        try:
            while block := output.read(1024 * 1024):
                yield block
        finally:
            output.close()
    return StreamingResponse(chunks(), media_type='application/zip', headers={'Content-Disposition': f'attachment; filename="evidence-{e.id}.zip"'})
