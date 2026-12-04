from types import SimpleNamespace
from sqlalchemy import create_engine, inspect

from backend.database.migrations import MigrationManager, upgrade_001, upgrade_004


def test_upgrade_001_and_004_emit_postgres_compatible_sql():
    executed_sql = []

    class DummyConn:
        def execute(self, stmt):
            executed_sql.append(str(stmt))

    pg_engine = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    upgrade_001(DummyConn(), pg_engine)
    upgrade_004(DummyConn(), pg_engine)

    joined = "\n".join(executed_sql)
    assert "AUTOINCREMENT" not in joined
    assert "SERIAL PRIMARY KEY" in joined
    assert "DEFAULT 0" not in joined
    assert "DEFAULT FALSE" in joined


def test_sqlite_upgrade_from_001_to_latest_and_reapply(tmp_path):
    db_path = tmp_path / "upgrade_test.db"
    engine = create_engine(f"sqlite:///{db_path}")
    mgr = MigrationManager(engine)
    mgr.apply_all()
    mgr.rollback_to("001_initial_schema")
    assert mgr.get_applied_migrations() == ["001_initial_schema"]

    mgr.apply_all()
    applied_first = mgr.get_applied_migrations()
    assert "006_alerts_table" in applied_first

    # Idempotent re-run
    mgr.apply_all()
    assert mgr.get_applied_migrations() == applied_first

    cols = [c["name"] for c in inspect(engine).get_columns("events")]
    assert {"schema_version", "source", "is_simulation"}.issubset(set(cols))
