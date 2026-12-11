"""Harmless synthetic end-to-end API and cryptographic tests."""
import os
import secrets
import tempfile
from pathlib import Path
TMP = Path(__file__).resolve().parents[2] / 'tmp'
TMP.mkdir(exist_ok=True)
TEST_ROOT = Path(tempfile.mkdtemp(prefix='evidencevault-test-', dir=TMP))
os.environ['VAULT_PATH'] = str(TEST_ROOT)
os.environ['VAULT_KEYS_PATH'] = str(TEST_ROOT / 'keys')
os.environ['DATABASE_URL'] = 'sqlite:///' + str(TEST_ROOT / 'test.db')
os.environ['APP_ENV'] = 'development'
import hashlib
import io
import json
import runpy
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from app.setup_keys import main as setup_keys
from app.main import app
from app.models import SessionLocal, User, Record, Evidence, Event
from app.crypto import decrypt
from pypdf import PdfReader
setup_keys()
ADMIN_EMAIL = 'admin@example.test'
ADMIN_PASSWORD = secrets.token_urlsafe(24)

def ok(response):
    assert response.status_code == 200, response.text
    return response.json()

@pytest.fixture(scope='module')
def admin():
    with TestClient(app) as c:
        with SessionLocal() as s:
            assert s.scalar(select(User)) is None
        with patch('builtins.input', side_effect=[ADMIN_EMAIL, 'Test Administrator']), patch('getpass.getpass', return_value=ADMIN_PASSWORD):
            runpy.run_module('app.create_admin', run_name='__main__')
        r=ok(c.post('/api/auth/login',json={'email':ADMIN_EMAIL,'password':ADMIN_PASSWORD}))
        c.headers['X-CSRF-Token']=r['csrf']
        yield c

@pytest.fixture(scope='module')
def case(admin):
    return ok(admin.post('/api/cases',json={'title':'Synthetic incident 001','description':'Harmless test investigation','objectives':'Verify preservation'}))

@pytest.fixture(scope='module')
def evidence(admin,case):
    plaintext=b'SYNTHETIC EVIDENCE - no personal data\n'*70000
    r=ok(admin.post('/api/evidence',data={'case_id':case['id'],'title':'Synthetic acquisition','metadata':json.dumps({'source':'unit test'})},files={'file':('../../harmless.log',plaintext,'text/plain')}))
    assert r['sha256']==hashlib.sha256(plaintext).hexdigest()
    assert r['filename']=='harmless.log'
    r['_plaintext']=plaintext
    return r

def test_admin_sessions_and_csrf(admin):
    assert ok(admin.get('/api/auth/me'))['user']['role']=='SUPER_ADMIN'
    with TestClient(app) as other:
        assert other.get('/api/evidence').status_code==401
    token=admin.headers.pop('X-CSRF-Token')
    assert admin.post('/api/cases',json={'title':'Forbidden'}).status_code==403
    admin.headers['X-CSRF-Token']=token

def test_registration_least_privilege(admin):
    with TestClient(app) as c:
        r=ok(c.post('/api/auth/register',json={'email':'viewer@example.test','password':'Viewer-pass@123','name':'Test Viewer','role':'SUPER_ADMIN'}))
        assert r['role']=='VIEWER'
        login=ok(c.post('/api/auth/login',json={'email':'viewer@example.test','password':'Viewer-pass@123'}))
        c.headers['X-CSRF-Token']=login['csrf']
        assert c.post('/api/cases',json={'title':'Not permitted'}).status_code==403
        assert c.get('/api/users').status_code==403

def test_encryption_download_duplicates(admin,evidence,case):
    path=TEST_ROOT/'originals'/evidence['id']
    assert b'SYNTHETIC EVIDENCE' not in path.read_bytes()
    with SessionLocal() as s:
        assert b''.join(decrypt(s.get(Evidence,evidence['id'])))==evidence['_plaintext']
        assert s.scalar(select(User).where(User.email==ADMIN_EMAIL)).password.startswith('$argon2id$')
    r=admin.get('/api/evidence/'+evidence['id']+'/download')
    assert r.status_code==200 and r.content==evidence['_plaintext']
    assert admin.post('/api/evidence',data={'case_id':case['id'],'title':'Duplicate'},files={'file':('duplicate.log',evidence['_plaintext'])}).status_code==400
    assert len(list((TEST_ROOT/'originals').iterdir()))==1

def test_integrity_tamper_and_truncation(admin,evidence):
    eid=evidence['id'];path=TEST_ROOT/'originals'/eid
    assert ok(admin.post(f'/api/evidence/{eid}/verify',json={}))['status']=='Verified'
    original=path.read_bytes();modified=bytearray(original);modified[len(modified)//2]^=1
    path.write_bytes(modified)
    assert ok(admin.post(f'/api/evidence/{eid}/verify',json={}))['status']!='Verified'
    assert admin.get(f'/api/evidence/{eid}/download').status_code==409
    path.write_bytes(original[:-30])
    assert ok(admin.post(f'/api/evidence/{eid}/verify',json={}))['status']!='Verified'
    path.write_bytes(original)
    assert ok(admin.post(f'/api/evidence/{eid}/verify',json={}))['status']=='Verified'

def test_chain_and_signatures(admin,evidence):
    eid=evidence['id']
    assert ok(admin.get(f'/api/evidence/{eid}/chain'))['valid']
    signature=ok(admin.post(f'/api/evidence/{eid}/sign',json={}))
    fields={k:signature[k] for k in ['manifest','signature','public_key']}
    assert ok(admin.post('/api/signatures/verify',json=fields))['valid']
    fields['manifest']['size']+=1
    assert not ok(admin.post('/api/signatures/verify',json=fields))['valid']
    with SessionLocal.begin() as s:
        ev=s.scalar(select(Event).where(Event.evidence_id==eid).order_by(Event.sequence));original=ev.payload;ev.payload=original.replace('Collected','Tampered')
    assert not ok(admin.get(f'/api/evidence/{eid}/chain'))['valid']
    with SessionLocal.begin() as s:
        ev=s.scalar(select(Event).where(Event.evidence_id==eid).order_by(Event.sequence));ev.payload=original
    assert ok(admin.get(f'/api/evidence/{eid}/chain'))['valid']

def test_transfer_approval_access_expiry_scope(admin,case,evidence):
    recipient=ok(admin.post('/api/users',json={'email':'recipient@example.test','name':'Test Recipient','password':'Recipient@123','role':'INVESTIGATOR'}))
    viewer=next(u for u in ok(admin.get('/api/users'))['items'] if u['email']=='viewer@example.test')
    ok(admin.patch('/api/cases/'+case['id'],json={**case,'investigators':[recipient['id'],viewer['id']]}))
    with TestClient(app) as rc,TestClient(app) as vc:
        for c,email,password in [(rc,recipient['email'],'Recipient@123'),(vc,viewer['email'],'Viewer-pass@123')]:
            login=ok(c.post('/api/auth/login',json={'email':email,'password':password}));c.headers['X-CSRF-Token']=login['csrf']
        eid=evidence['id']
        transfer=ok(admin.post('/api/workflows/transfer',json={'evidence_id':eid,'recipient':recipient['id'],'reason':'Synthetic handoff'}))
        assert rc.post('/api/workflows/'+transfer['id']+'/decision',json={'action':'accept'}).status_code==403
        ok(admin.post('/api/workflows/'+transfer['id']+'/decision',json={'action':'approve'}))
        assert ok(rc.post('/api/workflows/'+transfer['id']+'/decision',json={'action':'accept'}))['status']=='Completed'
        assert ok(admin.get('/api/evidence/'+eid))['custodian']==recipient['id']
        assert vc.get('/api/evidence/'+eid+'/download').status_code==403
        access=ok(vc.post('/api/workflows/access',json={'evidence_id':eid,'reason':'Review synthetic original','hours':1,'permission':'download'}))
        ok(admin.post('/api/workflows/'+access['id']+'/decision',json={'action':'approve'}))
        assert vc.get('/api/evidence/'+eid+'/download').content==evidence['_plaintext']
        with SessionLocal.begin() as s:
            row=s.get(Record,access['id']);d=json.loads(row.data);d['expires']='2000-01-01T00:00:00+00:00';row.data=json.dumps(d)
        assert vc.get('/api/evidence/'+eid+'/download').status_code==403
        other=ok(admin.post('/api/cases',json={'title':'Unassigned separate case'}))
        assert other['id'] not in [r['id'] for r in ok(vc.get('/api/cases'))['items']]

def test_retention_hold_and_disposal(admin,evidence):
    eid=evidence['id']
    ok(admin.post(f'/api/evidence/{eid}/retention',json={'action':'hold','reason':'Synthetic litigation hold'}))
    assert admin.post('/api/workflows/disposal',json={'evidence_id':eid,'reason':'Should be blocked'}).status_code==409
    ok(admin.post(f'/api/evidence/{eid}/retention',json={'action':'archive','reason':'Synthetic archive'}))
    assert ok(admin.get(f'/api/evidence/{eid}'))['archived']
    ok(admin.post(f'/api/evidence/{eid}/retention',json={'action':'restore','reason':'Synthetic restore'}))
    ok(admin.post(f'/api/evidence/{eid}/retention',json={'action':'release','reason':'Synthetic hold released'}))
    disposal=ok(admin.post('/api/workflows/disposal',json={'evidence_id':eid,'reason':'Synthetic disposal request'}))
    assert admin.post('/api/workflows/'+disposal['id']+'/decision',json={'action':'approve'}).status_code==409
    ok(admin.post('/api/workflows/'+disposal['id']+'/decision',json={'action':'reject'}))

def test_labels_reports(admin,evidence):
    label=admin.get('/api/labels',params={'ids':evidence['id']})
    assert label.status_code==200
    assert 'BAKARCIPHER' in PdfReader(io.BytesIO(label.content)).pages[0].extract_text()
    (TEST_ROOT/'label.pdf').write_bytes(label.content)
    for kind in ['evidence','case','custody','integrity','transfer','access','signature','audit']:
        for format in ['pdf','csv','json']:
            r=admin.get('/api/reports/export',params={'kind':kind,'format':format})
            assert r.status_code==200,r.text
            if format=='pdf':
                reader=PdfReader(io.BytesIO(r.content));assert len(reader.pages)>=2
                assert 'BAKARCIPHER' in reader.pages[0].extract_text()
            if kind=='evidence' and format=='pdf':(TEST_ROOT/'report.pdf').write_bytes(r.content)
            if format=='json':assert r.json()['evidence'][0]['sha256']==evidence['sha256']

def test_metrics_notifications_reset(admin,evidence):
    d=ok(admin.get('/api/dashboard'))
    assert d['total_evidence']==1 and d['verified']==1
    assert ok(admin.get('/api/health'))['database']=='connected'
    ns=ok(admin.get('/api/records/notification'))['items'];assert ns
    ok(admin.post('/api/notifications/'+ns[0]['id']+'/read',json={}))
    ok(admin.post('/api/auth/forgot',json={'email':'viewer@example.test'}))
    token=(TEST_ROOT/'temporary/password-reset.txt').read_text().splitlines()[1]
    ok(admin.post('/api/auth/reset',json={'token':token,'password':'Changed-password@123'}))
    assert admin.post('/api/auth/reset',json={'token':token,'password':'Changed-password@123'}).status_code==400

def test_policy_case_details_and_signed_export(admin,evidence,case):
    import zipfile
    policy=ok(admin.post('/api/retention/policies',json={'title':'Synthetic one-year policy','days':365,'category':'All'}))
    applied=ok(admin.post('/api/retention/policies/'+policy['id']+'/apply',json={'evidence_ids':[evidence['id']]}))
    assert applied[0]['expires']
    ok(admin.post('/api/cases/'+case['id']+'/notes',json={'text':'Synthetic investigation note'}))
    detail=ok(admin.get('/api/cases/'+case['id']))
    assert detail['notes'][0]['text']=='Synthetic investigation note'
    assert detail['evidence'][0]['id']==evidence['id']
    r=admin.get('/api/evidence/'+evidence['id']+'/package')
    assert r.status_code==200,r.text
    with zipfile.ZipFile(io.BytesIO(r.content)) as archive:
        assert archive.read('original/harmless.log')==evidence['_plaintext']
        envelope=json.loads(archive.read('signed-manifest.json'))
        assert ok(admin.post('/api/signatures/verify',json=envelope))['valid']

def test_session_revocation_and_second_manager_disposal(admin,evidence):
    manager=ok(admin.post('/api/users',json={'email':'manager@example.test','name':'Test Manager','password':'Manager@1234','role':'FORENSIC_MANAGER'}))
    request=ok(admin.post('/api/workflows/disposal',json={'evidence_id':evidence['id'],'reason':'Authorized synthetic disposal test'}))
    with TestClient(app) as c:
        login=ok(c.post('/api/auth/login',json={'email':manager['email'],'password':'Manager@1234'}));c.headers['X-CSRF-Token']=login['csrf']
        assert ok(c.post('/api/workflows/'+request['id']+'/decision',json={'action':'approve'}))['status']=='Completed'
        assert c.get('/api/evidence/'+evidence['id']+'/download').status_code==410
        ok(admin.patch('/api/users/'+manager['id'],json={'revoke_sessions':True}))
        assert c.get('/api/auth/me').status_code==401
    from app.worker import maintenance
    maintenance()
    assert not (TEST_ROOT/'originals'/evidence['id']).exists()
    with SessionLocal() as s:
        assert s.scalar(select(Event).where(Event.evidence_id==evidence['id']))

def test_output_location():
    print(f'PDF_QA_DIRECTORY={TEST_ROOT}')

def test_missing_key_refuses_replacement():
    from app.crypto import KEY_ROOT
    path=KEY_ROOT/'master-v1.key'
    original=path.read_bytes()
    path.unlink()
    try:
        with pytest.raises(RuntimeError,match='missing a key'):
            setup_keys()
        assert not path.exists()
    finally:
        path.write_bytes(original)

def test_login_throttling(admin):
    with TestClient(app) as c:
        statuses=[c.post('/api/auth/login',json={'email':'not-existing@example.test','password':'Invalid-password@123'}).status_code for _ in range(10)]
        assert 429 in statuses
