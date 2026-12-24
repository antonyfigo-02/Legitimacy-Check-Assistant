"""
Unit tests for database connection lifecycle, pooling safety, and configuration validation.
"""
import pytest
from app.db import validate_db_config, DatabaseConfigError, test_db_connection as check_db_connection, get_db_context


def test_validate_db_config_valid():
    valid_cfg = {
        "DB_HOST": "127.0.0.1",
        "DB_PORT": 3306,
        "DB_NAME": "idguard_test_db",
        "DB_USER": "idguard_user",
        "DB_PASSWORD": "secret"
    }
    # Should not raise
    validate_db_config(valid_cfg)


def test_validate_db_config_missing_keys():
    invalid_cfg = {
        "DB_HOST": "127.0.0.1",
        # Missing DB_PORT, DB_NAME, DB_USER
    }
    with pytest.raises(DatabaseConfigError) as exc_info:
        validate_db_config(invalid_cfg)
    assert "Missing required database configuration keys" in str(exc_info.value)


def test_validate_db_config_invalid_port():
    invalid_cfg = {
        "DB_HOST": "127.0.0.1",
        "DB_PORT": 99999,  # Port out of bounds
        "DB_NAME": "idguard_test_db",
        "DB_USER": "idguard_user"
    }
    with pytest.raises(DatabaseConfigError) as exc_info:
        validate_db_config(invalid_cfg)
    assert "Invalid DB_PORT" in str(exc_info.value)


def test_database_connectivity_operational(app):
    with app.app_context():
        status = check_db_connection(app.config)
        assert status["connected"] is True
        assert status["status"] == "operational"
        assert status["tables_count"] >= 17
        assert "password" not in status
        assert "user" not in status


def test_database_context_manager(app):
    with app.app_context():
        with get_db_context() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 AS test_val;")
                res = cur.fetchone()
                assert res["test_val"] == 1
