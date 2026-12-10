from sqlalchemy import create_engine, text

from app.migrations import downgrade_auth_schema, upgrade_auth_schema


def test_auth_migration_is_additive_repeatable_and_reversible():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"))
        connection.execute(text("INSERT INTO projects(id, name) VALUES (1, 'existing project')"))

    upgrade_auth_schema(engine)
    upgrade_auth_schema(engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT name FROM projects WHERE id=1")).scalar_one() == "existing project"
        assert connection.execute(text("SELECT version FROM schema_migrations")).scalar_one() == 1
        assert connection.execute(text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='auth_users'")).first()

    downgrade_auth_schema(engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT name FROM projects WHERE id=1")).scalar_one() == "existing project"
        assert connection.execute(text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='auth_users'")).first() is None
        assert connection.execute(text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'")).first() is None
    engine.dispose()
