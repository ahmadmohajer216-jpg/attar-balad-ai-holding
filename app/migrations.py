"""Small, additive SQLite migrations for the local MVP."""

from datetime import datetime, timezone
import argparse
import os

from sqlalchemy import Engine, text


AUTH_SCHEMA_VERSION = 1


def upgrade_auth_schema(engine: Engine) -> None:
    """Create auth-only tables in one transaction without touching app data."""
    if engine.dialect.name != "sqlite":
        raise RuntimeError("The local authentication migration currently supports SQLite only.")

    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        ))
        applied = {
            row[0]
            for row in connection.execute(text("SELECT version FROM schema_migrations"))
        }
        if any(version > AUTH_SCHEMA_VERSION for version in applied):
            raise RuntimeError("Database has a newer schema migration than this application supports.")
        if AUTH_SCHEMA_VERSION in applied:
            return

        statements = (
            """CREATE TABLE auth_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username VARCHAR(64) NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                totp_secret TEXT NOT NULL,
                totp_enabled BOOLEAN NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )""",
            """CREATE TABLE auth_sessions (
                id VARCHAR(32) PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES auth_users(id),
                token_hash VARCHAR(64) NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                revoked_at TEXT
            )""",
            """CREATE TABLE auth_recovery_codes (
                id VARCHAR(32) PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES auth_users(id),
                code_hash VARCHAR(64) NOT NULL,
                used_at TEXT
            )""",
            """CREATE TABLE auth_security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type VARCHAR(64) NOT NULL,
                actor_id INTEGER,
                remote_ip VARCHAR(64),
                user_agent VARCHAR(256),
                created_at TEXT NOT NULL
            )""",
            """CREATE TABLE auth_login_attempts (
                id VARCHAR(80) PRIMARY KEY,
                failures INTEGER NOT NULL,
                window_started_at REAL NOT NULL,
                locked_until REAL
            )""",
            "CREATE INDEX ix_auth_sessions_user_id ON auth_sessions(user_id)",
            "CREATE INDEX ix_auth_recovery_codes_user_id ON auth_recovery_codes(user_id)",
            "CREATE INDEX ix_auth_security_events_created_at ON auth_security_events(created_at)",
        )
        for statement in statements:
            connection.execute(text(statement))
        connection.execute(
            text("INSERT INTO schema_migrations(version, applied_at) VALUES (:version, :applied_at)"),
            {"version": AUTH_SCHEMA_VERSION, "applied_at": datetime.now(timezone.utc).isoformat()},
        )


def downgrade_auth_schema(engine: Engine) -> None:
    """Remove only auth tables; legacy application tables and rows are preserved."""
    if engine.dialect.name != "sqlite":
        raise RuntimeError("The local authentication migration currently supports SQLite only.")

    with engine.begin() as connection:
        exists = connection.execute(text(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
        )).first()
        if not exists:
            return
        applied = {
            row[0]
            for row in connection.execute(text("SELECT version FROM schema_migrations"))
        }
        if any(version > AUTH_SCHEMA_VERSION for version in applied):
            raise RuntimeError("Refusing to downgrade a database with a newer schema migration.")
        if AUTH_SCHEMA_VERSION not in applied:
            return
        for table in (
            "auth_login_attempts",
            "auth_security_events",
            "auth_recovery_codes",
            "auth_sessions",
            "auth_users",
        ):
            connection.execute(text(f"DROP TABLE {table}"))
        connection.execute(
            text("DELETE FROM schema_migrations WHERE version = :version"),
            {"version": AUTH_SCHEMA_VERSION},
        )
        if not connection.execute(text("SELECT 1 FROM schema_migrations LIMIT 1")).first():
            connection.execute(text("DROP TABLE schema_migrations"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Manage the additive local SQLite authentication migration.")
    parser.add_argument("action", choices=("upgrade-auth", "downgrade-auth"))
    args = parser.parse_args()
    from sqlalchemy import create_engine
    database_url = os.getenv("DATABASE_URL", "sqlite:///./ai_holding.db")
    database_engine = create_engine(database_url)
    if args.action == "upgrade-auth":
        upgrade_auth_schema(database_engine)
    else:
        downgrade_auth_schema(database_engine)
    print(f"Authentication migration {args.action} completed.")
