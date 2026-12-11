import os
import uuid
from datetime import datetime, timezone
from sqlalchemy import create_engine, String, Text, ForeignKey, Integer, Boolean, UniqueConstraint, event as sa_event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

def now():
    return datetime.now(timezone.utc).isoformat()

def uid():
    return str(uuid.uuid4())

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = 'users'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    password: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(32), default='VIEWER')
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    preferences: Mapped[str] = mapped_column(Text, default='{}')

class Session(Base):
    __tablename__ = 'sessions'
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'), index=True)
    csrf: Mapped[str] = mapped_column(String(64))
    expires: Mapped[str] = mapped_column(String(40))

class Record(Base):
    __tablename__ = 'records'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    owner: Mapped[str] = mapped_column(ForeignKey('users.id'), index=True)
    case_id: Mapped[str | None] = mapped_column(ForeignKey('cases.id'), nullable=True, index=True)
    evidence_id: Mapped[str | None] = mapped_column(ForeignKey('evidence.id'), nullable=True, index=True)
    data: Mapped[str] = mapped_column(Text, default='{}')
    created: Mapped[str] = mapped_column(String(40), default=now)

class Case(Base):
    __tablename__ = 'cases'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    title: Mapped[str] = mapped_column(String(200), index=True)
    description: Mapped[str] = mapped_column(Text, default='')
    objectives: Mapped[str] = mapped_column(Text, default='')
    priority: Mapped[str] = mapped_column(String(20), default='Medium')
    status: Mapped[str] = mapped_column(String(24), default='Open')
    owner: Mapped[str] = mapped_column(ForeignKey('users.id'))
    created: Mapped[str] = mapped_column(String(40), default=now)

class Assignment(Base):
    __tablename__ = 'case_assignments'
    __table_args__ = (UniqueConstraint('case_id', 'user_id'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id'), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))

class Evidence(Base):
    __tablename__ = 'evidence'
    __table_args__ = (UniqueConstraint('case_id', 'sha256'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    case_id: Mapped[str] = mapped_column(ForeignKey('cases.id'), index=True)
    title: Mapped[str] = mapped_column(String(200), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    hashes: Mapped[str] = mapped_column(Text)
    metadata_json: Mapped[str] = mapped_column(Text)
    wrapped_key: Mapped[str] = mapped_column(Text)
    custodian: Mapped[str] = mapped_column(ForeignKey('users.id'))
    collector: Mapped[str] = mapped_column(ForeignKey('users.id'))
    classification: Mapped[str] = mapped_column(String(32))
    category: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(32), default='Pending Verification')
    archived: Mapped[bool] = mapped_column(Boolean, default=False)
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False)
    disposed: Mapped[bool] = mapped_column(Boolean, default=False)
    expires: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created: Mapped[str] = mapped_column(String(40), default=now)

class Event(Base):
    __tablename__ = 'custody_events'
    __table_args__ = (UniqueConstraint('evidence_id', 'sequence'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    evidence_id: Mapped[str] = mapped_column(ForeignKey('evidence.id'), index=True)
    sequence: Mapped[int] = mapped_column(Integer)
    payload: Mapped[str] = mapped_column(Text)
    previous: Mapped[str] = mapped_column(String(64))
    digest: Mapped[str] = mapped_column(String(64))

DATABASE_URL = os.getenv('DATABASE_URL', 'sqlite:///./data/vault.db')
engine = create_engine(DATABASE_URL, connect_args={'check_same_thread': False} if DATABASE_URL.startswith('sqlite') else {}, pool_pre_ping=True)
if DATABASE_URL.startswith('sqlite'):
    @sa_event.listens_for(engine, 'connect')
    def sqlite_constraints(connection, _):
        connection.execute('PRAGMA foreign_keys=ON')
SessionLocal = sessionmaker(engine, expire_on_commit=False)
