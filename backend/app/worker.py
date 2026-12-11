"""Periodic verification, expiry reminders, disposal cleanup. Run through RQ."""
import os
import time
import json
from sqlalchemy import select
from .models import SessionLocal, User, Evidence, Record, now
from .main import verify_one, notify
from .crypto import ROOT

def maintenance():
    with SessionLocal.begin() as s:
        admin = s.scalar(select(User).where(User.role == 'SUPER_ADMIN', User.active == True))
        if not admin:
            return
        for e in s.scalars(select(Evidence)):
            if e.disposed:
                (ROOT / 'originals' / e.id).unlink(missing_ok=True)
                continue
            verify_one(s, e, admin)
            if e.expires and e.expires < now():
                prior = s.scalar(select(Record).where(Record.kind == 'reminder', Record.evidence_id == e.id))
                if not prior:
                    notify(s, e.custodian, f'Retention expired: {e.title}. Legal hold: {e.legal_hold}. No automatic disposal.')
                    s.add(Record(kind='reminder', owner=admin.id, evidence_id=e.id, case_id=e.case_id, data='{}'))

def main():
    import redis
    from rq import Queue
    connection = redis.Redis.from_url(os.environ['REDIS_URL'])
    queue = Queue(connection=connection)
    while True:
        queue.enqueue(maintenance, job_timeout=3600)
        time.sleep(int(os.getenv('VERIFY_INTERVAL_SECONDS', '86400')))

if __name__ == '__main__':
    main()
