import csv
import io
import json
from xml.sax.saxutils import escape
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session as DB
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image, KeepTogether
from reportlab.platypus.tableofcontents import TableOfContents
import qrcode
from .main import db, current, evidence_access, visible_cases, serialized, record, event, audit, MANAGERS
from .models import Case, Evidence, Event, Record, now

router = APIRouter()
PURPLE = colors.HexColor('#7047B8')
STYLES = getSampleStyleSheet()
STYLES.add(ParagraphStyle(name='VaultTitle', fontSize=30, leading=36, textColor=PURPLE, spaceAfter=20))
STYLES.add(ParagraphStyle(name='Fingerprint', fontName='Courier', fontSize=7, leading=10, wordWrap='CJK'))
for name in ['Heading1', 'Heading2', 'Heading3']:
    STYLES[name].keepWithNext = True
    STYLES[name].textColor = colors.HexColor('#291D3D')

class VaultDocument(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name == 'Heading1' and flowable.getPlainText() not in ['EVIDENCEVAULT', 'Contents']:
            self.notify('TOCEntry', (0, flowable.getPlainText(), self.page))

def p(text, style='BodyText'):
    return Paragraph(escape(str(text)), STYLES[style])

def page(canvas, doc):
    canvas.setStrokeColor(PURPLE)
    canvas.line(42, 40, 553, 40)
    canvas.setFont('Helvetica', 8)
    canvas.drawString(42, 28, 'BAKARCIPHER / EVIDENCEVAULT - Confidential investigation record')
    canvas.drawRightString(553, 28, f'{doc.page}')

def pdf_response(story, filename):
    output = io.BytesIO()
    VaultDocument(output, pagesize=(595, 842), rightMargin=42, leftMargin=42, topMargin=45, bottomMargin=55, title='BakarCipher EvidenceVault').multiBuild(story, onFirstPage=page, onLaterPages=page)
    return Response(output.getvalue(), media_type='application/pdf', headers={'Content-Disposition': f'attachment; filename="{filename}"'})

@router.get('/api/labels')
def labels(ids: str, user=Depends(current), s: DB = Depends(db)):
    selected = list(dict.fromkeys(ids.split(',')))
    if len(selected) > 50:
        raise HTTPException(422, 'Maximum 50 labels per request')
    story = []
    for index, evidence_id in enumerate(selected):
        e = evidence_access(s, user, evidence_id)
        if index:
            story.append(PageBreak())
        qr = qrcode.make(e.id)
        output = io.BytesIO()
        qr.save(output, format='PNG')
        output.seek(0)
        story += [p('BAKARCIPHER', 'VaultTitle'), p('EVIDENCEVAULT / PRESERVE. PROTECT. PROVE.', 'Heading2'), Spacer(1, 20), Image(output, 180, 180), Spacer(1, 20)]
        for label, value in [('Evidence', e.id), ('Case', e.case_id), ('Title', e.title), ('Category', e.category), ('Collected (UTC)', e.created), ('Classification', e.classification), ('SHA-256', e.sha256)]:
            story += [p(label, 'Heading3'), p(value, 'Fingerprint' if label == 'SHA-256' else 'BodyText')]
        record(s, 'label', user, {'format': 'PDF', 'qr_payload': e.id}, e.case_id, e.id)
        event(s, e, user, 'Label generated')
    s.commit()
    return pdf_response(story, 'evidence-labels.pdf')

TYPES = {'evidence': 'Digital Evidence Management Report', 'case': 'Investigation Case Report', 'custody': 'Chain of Custody Report', 'integrity': 'Evidence Integrity Verification Report', 'transfer': 'Custody Transfer Report', 'access': 'Evidence Access History Report', 'signature': 'Digital Signature Verification Report', 'audit': 'Audit and Retention Report', 'timeline': 'Evidence Timeline'}

@router.get('/api/reports/export')
def export(kind: str = 'evidence', format: str = 'pdf', case_id: str = '', q: str = '', actor: str = '', start: str = '', end: str = '', category: str = '', user=Depends(current), s: DB = Depends(db)):
    if kind not in TYPES or format not in ['pdf', 'csv', 'json']:
        raise HTTPException(422, 'Unsupported report type or format')
    if kind == 'audit' and user.role not in MANAGERS | {'AUDITOR'}:
        raise HTTPException(403)
    cases = s.scalars(select(Case).where(Case.id.in_(visible_cases(s, user)))).all()
    if case_id:
        cases = [c for c in cases if c.id == case_id]
        if not cases:
            raise HTTPException(403, 'Case access denied')
    evidence = s.scalars(select(Evidence).where(Evidence.case_id.in_([c.id for c in cases]))).all()
    evidence_ids = [e.id for e in evidence]
    events = [serialized(ev) for ev in s.scalars(select(Event).where(Event.evidence_id.in_(evidence_ids)).order_by(Event.evidence_id, Event.sequence))]
    if kind in ['custody', 'timeline']:
        events = [ev for ev in events if (not q or q.lower() in json.dumps(ev).lower()) and (not actor or actor == ev['actor']) and (not start or ev['timestamp'] >= start) and (not end or ev['timestamp'] <= end) and (not category or category.lower() in ev['action'].lower())]
    records = s.scalars(select(Record).where(Record.case_id.in_([c.id for c in cases]))).all()
    data = {'report': TYPES[kind], 'generated_utc': now(), 'investigator': user.name, 'cases': [serialized(c) for c in cases], 'evidence': [serialized(e) for e in evidence], 'events': events, 'records': [serialized(r) for r in records if r.kind in {'verification', 'transfer', 'access', 'signature', 'disposal', 'note'}]}
    if kind == 'audit':
        data['audit'] = [serialized(r) for r in s.scalars(select(Record).where(Record.kind == 'audit'))]
    rows = data['evidence']
    if kind == 'case':
        rows = data['cases']
    elif kind in ['custody', 'timeline']:
        rows = events
    elif kind in ['transfer', 'access', 'signature', 'integrity']:
        target = 'verification' if kind == 'integrity' else kind
        rows = [serialized(r) for r in records if r.kind == target]
    elif kind == 'audit':
        rows = data['audit']
    record(s, 'report', user, {'title': TYPES[kind], 'format': format, 'kind': kind}, cases[0].id if cases else None)
    for e in evidence:
        event(s, e, user, 'Report exported', kind=kind, format=format)
    audit(s, user, 'report_export', kind=kind, format=format)
    s.commit()
    headers = {'Content-Disposition': f'attachment; filename="evidencevault-{kind}.{format}"'}
    if format == 'json':
        return Response(json.dumps(data, indent=2), media_type='application/json', headers=headers)
    if format == 'csv':
        output = io.StringIO(newline='')
        keys = sorted({k for row in rows for k in row}) or ['id', 'status']
        writer = csv.DictWriter(output, fieldnames=keys)
        writer.writeheader()
        def safe(value):
            value = json.dumps(value) if isinstance(value, (dict, list)) else str(value if value is not None else '')
            return "'" + value if value.startswith(('=', '+', '-', '@', '\t', '\r')) else value
        writer.writerows({k: safe(v) for k, v in row.items()} for row in rows)
        return Response(output.getvalue(), media_type='text/csv', headers=headers)
    story = [Spacer(1, 75), p('BAKARCIPHER', 'VaultTitle'), p('EVIDENCEVAULT', 'Heading1'), p(TYPES[kind], 'Heading2'), Spacer(1, 30), p('Preserve. Protect. Prove.'), p(f'Generated UTC: {data["generated_utc"]}'), p(f'Prepared by: {user.name}'), p(f'Record scope: {len(cases)} cases / {len(evidence)} evidence items'), PageBreak()]
    sections = ['Executive summary', 'Case and investigator details', 'Evidence inventory and cryptographic hashes', 'Recorded findings', 'Chain of custody', 'Limitations', 'Conclusion']
    toc = TableOfContents()
    toc.levelStyles = [ParagraphStyle(name='ContentsEntry', fontSize=10, leading=19, textColor=colors.HexColor('#554964'))]
    story += [p('Contents', 'Heading1'), toc]
    story += [Spacer(1, 25), p(sections[0], 'Heading1'), p(f'{len(evidence)} evidence items. {sum(e.status == "Verified" for e in evidence)} currently marked verified. {sum(e.status == "Integrity Failed" for e in evidence)} integrity failures. These are stored statuses; export does not re-verify files.'), p(sections[1], 'Heading1')]
    if evidence:
        drawing = Drawing(490, 105)
        chart = HorizontalBarChart()
        chart.x, chart.y, chart.width, chart.height = 125, 20, 330, 75
        chart.data = [[sum(e.status == status for e in evidence) for status in ['Verified', 'Pending Verification', 'Integrity Failed', 'Verification Error']]]
        chart.categoryAxis.categoryNames = ['Verified', 'Pending', 'Integrity failed', 'Verification error']
        chart.valueAxis.valueMin = 0
        chart.valueAxis.valueMax = max(1, len(evidence))
        chart.valueAxis.valueStep = max(1, len(evidence) // 5)
        chart.bars[0].fillColor = PURPLE
        chart.bars[0].strokeColor = None
        chart.categoryAxis.labels.fontSize = 8
        chart.valueAxis.labels.fontSize = 8
        drawing.add(chart)
        story.insert(-1, drawing)
    for c in cases:
        story += [p(c.title, 'Heading2'), p(f'{c.id} | {c.status} | {c.priority}'), p(c.description), p(f'Objectives: {c.objectives}')]
    story += [p(sections[2], 'Heading1')]
    for e in evidence:
        story += [p(e.title, 'Heading2'), p(f'{e.id} | {e.filename} | {e.size} bytes'), p(f'{e.classification} | {e.status} | Collector: {e.collector}'), p(f'Legal hold: {e.legal_hold} / Archived: {e.archived} / Disposed: {e.disposed}')]
        for name, value in json.loads(e.hashes).items():
            story += [p(f'{name.upper()}: {value}', 'Fingerprint')]
    story += [p(sections[3], 'Heading1')]
    if not rows:
        story.append(p('No records in the selected scope.'))
    for row in rows:
        heading = row.get('title') or row.get('action') or row.get('status') or row.get('id', 'Record')
        details = [p(heading, 'Heading3')]
        for k, value in row.items():
            if isinstance(value, (dict, list)) or k in ['title', 'wrapped_key']:
                continue
            details.append(p(f'{k.replace("_", " ").capitalize()}: {value}', 'Fingerprint' if 'hash' in k or k in ['sha256', 'signature', 'public_key'] else 'BodyText'))
        story += details + [Spacer(1, 10)]
    story += [p(sections[4], 'Heading1')]
    for ev in events:
        story += [KeepTogether([p(f'{ev["timestamp"]} | {ev["action"]}', 'Heading3'), p(f'Evidence: {ev["evidence_id"]} / Actor: {ev["actor"]}'), p(f'Event hash: {ev["event_hash"]}', 'Fingerprint')])]
    story += [p(sections[5], 'Heading1'), p('Hash chains are tamper-evident, not tamper-proof against privileged administrators. Export findings reflect stored records, not a legal conclusion. MD5 and SHA-1 are retained only for legacy compatibility. Ed25519 signatures are not government-certified. No jurisdictional compliance or legal admissibility is claimed.'), p(sections[6], 'Heading1'), p('Preserve original encrypted objects and independently protect key backups and signed checkpoints. Review any integrity failures before relying on evidence.')]
    return pdf_response(story, f'evidencevault-{kind}.pdf')
