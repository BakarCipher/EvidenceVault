"""Explicit production bootstrap; reads a password interactively."""
from getpass import getpass
from sqlalchemy import select
from .models import SessionLocal, User
from .main import ph, valid_email

if __name__ == '__main__':
    email = valid_email(input('Administrator email: '))
    name = input('Administrator name: ').strip()
    password = getpass('Administrator password (at least 14 characters): ')
    if len(password) < 14 or not name:
        raise SystemExit('Name and strong password required')
    with SessionLocal.begin() as s:
        if s.scalar(select(User).where(User.email == email)):
            raise SystemExit('Account exists; bootstrap will not overwrite it')
        s.add(User(email=email, name=name, password=ph.hash(password), role='SUPER_ADMIN'))
    print('Administrator created.')
