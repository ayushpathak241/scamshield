"""unique scan source uid

Revision ID: 71284114e273
Revises: 976af63cdd30
"""
from alembic import op
import sqlalchemy as sa


revision = '71284114e273'
down_revision = '976af63cdd30'
branch_labels = None
depends_on = None


def upgrade():
    # Existing databases may already hold the double-processing this constraint prevents (e.g. one inbox message scanned twice).
    # Keep the first scan of each (source, source_uid) and detach the later ones (their results stay, they just lose the uid).
    # The derived table makes the statement valid on MySQL too ("can't specify target table in FROM").
    op.execute("""
        UPDATE scans SET source_uid = NULL
        WHERE source_uid IS NOT NULL AND id NOT IN (
            SELECT keep_id FROM (SELECT MIN(id) AS keep_id FROM scans WHERE source_uid IS NOT NULL GROUP BY source, source_uid) AS keepers)
    """)
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.create_unique_constraint('uq_scan_source_uid', ['source', 'source_uid'])



def downgrade():
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_constraint('uq_scan_source_uid', type_='unique')

