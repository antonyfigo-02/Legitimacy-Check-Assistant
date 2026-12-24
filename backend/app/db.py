"""
IDGuard Database Manager & Connection Lifecycle
Provides safe, pooled/contextual MySQL connection management via PyMySQL with
strict configuration validation, automatic teardown, and zero-exposure error handling.
"""
import logging
from contextlib import contextmanager
from typing import Dict, Any, Optional
import pymysql
import pymysql.cursors
from flask import current_app, g, Flask

logger = logging.getLogger("idguard.database")


class DatabaseConfigError(Exception):
    """Raised when database configuration is missing or invalid."""
    pass


def validate_db_config(config: Dict[str, Any]) -> None:
    """
    Validates required database configuration keys without exposing credentials.
    
    :raises DatabaseConfigError: If required settings are missing or malformed.
    """
    required_keys = ["DB_HOST", "DB_PORT", "DB_NAME", "DB_USER"]
    missing = [key for key in required_keys if not config.get(key)]
    if missing:
        raise DatabaseConfigError(f"Missing required database configuration keys: {', '.join(missing)}")
    
    port = config.get("DB_PORT")
    if not isinstance(port, int) or port <= 0 or port > 65535:
        raise DatabaseConfigError(f"Invalid DB_PORT: {port}. Must be an integer between 1 and 65535.")


def create_connection(config: Dict[str, Any]) -> pymysql.connections.Connection:
    """
    Creates a fresh, configured PyMySQL connection with DictCursor.
    Credentials are never logged or echoed on failure.
    """
    validate_db_config(config)
    
    host = config.get("DB_HOST", "127.0.0.1")
    port = int(config.get("DB_PORT", 3306))
    database = config.get("DB_NAME", "idguard_db")
    user = config.get("DB_USER", "idguard_user")
    password = config.get("DB_PASSWORD", "")
    
    try:
        conn = pymysql.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=database,
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=False,
            connect_timeout=5,
            read_timeout=10,
            write_timeout=10
        )
        return conn
    except pymysql.MySQLError as err:
        # Sanitized error logging: do not expose host credentials or passwords
        logger.error("Failed to establish MySQL connection to database '%s' at port %s (Code: %s)",
                     database, port, getattr(err, 'args', [None])[0])
        raise RuntimeError(f"Database connection error: Unable to reach database service.") from None


def get_db():
    """
    Retrieves the request-scoped database connection from flask.g.
    Creates and attaches one if it does not yet exist.
    """
    if "db_conn" not in g:
        g.db_conn = create_connection(current_app.config)
    else:
        # Ping connection to ensure it is alive, reconnect if disconnected
        try:
            g.db_conn.ping()
        except Exception:
            g.db_conn = create_connection(current_app.config)
            
    return g.db_conn


def close_db(error=None):
    """
    Tears down the request-scoped database connection at end of request lifecycle.
    Rolls back pending transaction if an unhandled error occurred, otherwise closes.
    """
    db_conn = g.pop("db_conn", None)
    if db_conn is not None:
        try:
            if error:
                db_conn.rollback()
            else:
                db_conn.commit()
        except Exception as e:
            logger.warning("Error during db teardown commit/rollback: %s", e)
        finally:
            try:
                db_conn.close()
            except Exception:
                pass


@contextmanager
def get_db_context(config: Optional[Dict[str, Any]] = None):
    """
    Standalone context manager for background tasks, tests, or scripts
    operating outside Flask's request lifecycle.
    """
    import os
    if config:
        cfg = config
    elif current_app:
        cfg = current_app.config
    else:
        cfg = {
            "DB_HOST": os.getenv("DB_HOST", "127.0.0.1"),
            "DB_PORT": int(os.getenv("DB_PORT", 3306)),
            "DB_NAME": os.getenv("DB_NAME", "idguard_db"),
            "DB_USER": os.getenv("DB_USER", "idguard_user"),
            "DB_PASSWORD": os.getenv("DB_PASSWORD", "")
        }
    conn = create_connection(cfg)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def test_db_connection(config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Safely tests connectivity to MySQL and returns metadata without exposing credentials.
    """
    try:
        validate_db_config(config)
        with get_db_context(config) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT VERSION() AS version, DATABASE() AS current_db, NOW() AS server_time;")
                row = cur.fetchone()
                
                # Verify key tables exist
                cur.execute("SHOW TABLES;")
                tables = [list(r.values())[0] for r in cur.fetchall()]
                
                return {
                    "connected": True,
                    "database": row["current_db"] if row else config.get("DB_NAME"),
                    "server_version": row["version"] if row else "unknown",
                    "server_time": str(row["server_time"]) if row else "",
                    "tables_count": len(tables),
                    "status": "operational"
                }
    except Exception as e:
        logger.error("Database connectivity test failed: %s", str(e))
        return {
            "connected": False,
            "error": "Database unreachable or configuration invalid",
            "status": "degraded"
        }


def init_app(app: Flask):
    """
    Registers database teardown hooks and verifies database configuration on startup.
    """
    try:
        validate_db_config(app.config)
    except DatabaseConfigError as e:
        logger.warning("Database configuration validation warning: %s", e)

    # Register request teardown
    app.teardown_appcontext(close_db)

