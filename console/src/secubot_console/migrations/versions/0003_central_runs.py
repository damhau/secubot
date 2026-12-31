"""central runs"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("repositories", sa.Column("language", sa.String(length=64), nullable=True))
    op.add_column("repositories", sa.Column("draft_dependabot", sa.Text(), nullable=True))
    op.add_column("runs", sa.Column("central", sa.Boolean(), nullable=False))
    op.create_index(
        "uq_runs_unfinished",
        "runs",
        ["repository_id", "instance"],
        unique=True,
        postgresql_where=sa.text("central and status in ('waiting', 'running')"),
    )


def downgrade() -> None:
    op.drop_index(
        "uq_runs_unfinished",
        table_name="runs",
        postgresql_where=sa.text("central and status in ('waiting', 'running')"),
    )
    op.drop_column("runs", "central")
    op.drop_column("repositories", "draft_dependabot")
    op.drop_column("repositories", "language")
