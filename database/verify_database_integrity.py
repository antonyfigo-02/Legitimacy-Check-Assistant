"""
IDGuard Database Integrity Verifier
Checks tables, columns, indexes, and seeded data across dev and test databases.
"""
import os
import sys
import pymysql
from pathlib import Path
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(ROOT_DIR / "backend" / ".env")


def verify_database(db_name: str) -> dict:
    host = os.getenv("DB_HOST", "127.0.0.1")
    port = int(os.getenv("DB_PORT", 3306))
    user = os.getenv("DB_USER", "idguard_user")
    password = os.getenv("DB_PASSWORD", "")

    try:
        conn = pymysql.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=db_name,
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor
        )
    except Exception as e:
        print(f"[-] Could not connect to `{db_name}`: {e}")
        return {"status": "error", "error": str(e)}

    print(f"[*] Verifying database `{db_name}`...")
    report = {"database": db_name, "tables": {}, "columns": {}, "brokers_count": 0}

    with conn.cursor() as cur:
        # Check tables
        cur.execute("SHOW TABLES;")
        tables = [list(row.values())[0] for row in cur.fetchall()]
        report["tables"] = tables
        print(f"    Tables found ({len(tables)}): {', '.join(sorted(tables))}")

        # Check columns for privacy, account security, unified risk, and incident/evidence tables
        for table in [
            "data_brokers", "privacy_rights_requests", "privacy_consents", "privacy_profiles",
            "user_known_devices", "account_security_events", "account_security_evaluations",
            "user_sessions", "user_device_identifiers", "risk_policy_versions", "risk_assessments",
            "unified_risk_signals", "risk_assessment_evidence", "threat_alerts", "alert_status_history",
            "incidents", "incident_alert_links", "incident_timeline_events", "evidence_records",
            "evidence_access_logs", "evidence_reports"
        ]:
            if table in tables:
                cur.execute(f"DESCRIBE `{table}`;")
                cols = {row["Field"]: row["Type"] for row in cur.fetchall()}
                report["columns"][table] = cols
                print(f"    Table `{table}` columns ({len(cols)}): {list(cols.keys())}")

        # Check risk policy version seed
        if "risk_policy_versions" in tables:
            cur.execute("SELECT version_tag, policy_name, is_active FROM risk_policy_versions;")
            policies = cur.fetchall()
            print(f"    Risk Policy Versions ({len(policies)}):")
            for p in policies:
                print(f"      - {p['version_tag']}: {p['policy_name']} (active={p['is_active']})")

        # Check data brokers seed count and categories
        if "data_brokers" in tables:
            cur.execute("""
                SELECT provider_category, source_verification_status, COUNT(*) as cnt 
                FROM data_brokers 
                GROUP BY provider_category, source_verification_status;
            """)
            breakdown = cur.fetchall()
            print(f"    Data brokers category & verification breakdown:")
            for b in breakdown:
                print(f"      - {b['provider_category']} | {b['source_verification_status']}: {b['cnt']}")

            cur.execute("""
                SELECT broker_code, name, provider_category, source_verification_status, 
                       opt_out_process_tested, has_live_api_integration, official_source_url 
                FROM data_brokers 
                WHERE broker_code IN ('CA_CPPA_DROP', 'US_ACXIOM', 'IN_JUSTDIAL');
            """)
            sample_brokers = cur.fetchall()
            print(f"    Sample broker evidence verification:")
            for sb in sample_brokers:
                print(f"      - [{sb['broker_code']}] {sb['name']}")
                print(f"        Category: {sb['provider_category']} | Status: {sb['source_verification_status']}")
                print(f"        Opt-out tested: {sb['opt_out_process_tested']} | Live API: {sb['has_live_api_integration']}")
                print(f"        Official Source: {sb['official_source_url']}")

    conn.close()
    return report


if __name__ == "__main__":
    dev_db = os.getenv("DB_NAME", "idguard_db")
    test_db = os.getenv("TEST_DB_NAME", "idguard_test_db")

    for db in [dev_db, test_db]:
        verify_database(db)
        print("-" * 60)
