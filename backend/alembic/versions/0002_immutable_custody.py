"""Application-level PostgreSQL custody immutability."""
from alembic import op
revision = '0002'
down_revision = '0001'

def upgrade():
    if op.get_bind().dialect.name == 'postgresql':
        op.execute("""CREATE FUNCTION block_custody_mutation() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION 'Historical custody events cannot be updated or deleted'; END;
        $$ LANGUAGE plpgsql""")
        op.execute('CREATE TRIGGER custody_immutable BEFORE UPDATE OR DELETE ON custody_events FOR EACH ROW EXECUTE FUNCTION block_custody_mutation()')

def downgrade():
    if op.get_bind().dialect.name == 'postgresql':
        op.execute('DROP TRIGGER custody_immutable ON custody_events')
        op.execute('DROP FUNCTION block_custody_mutation()')
