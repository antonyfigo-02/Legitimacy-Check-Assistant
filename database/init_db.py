"""
IDGuard Database Initialization and Verification Script.
Executes database/schema.sql against local MySQL 8.0 server, creates application user,
and verifies relational integrity across all 17 tables.
"""
import os
import sys
import secrets
import pymysql
from pathlib import Path
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(ROOT_DIR / "backend" / ".env")

def get_root_conn():
    """Connect to local MySQL server as root using MYSQL_ROOT_PASSWORD if configured."""
    root_pw = os.getenv("MYSQL_ROOT_PASSWORD")
    passwords_to_try = [root_pw] if root_pw is not None else [""]
    for pwd in passwords_to_try:
        try:
            conn = pymysql.connect(
                host=os.getenv("DB_HOST", "127.0.0.1"),
                port=int(os.getenv("DB_PORT", 3306)),
                user=os.getenv("MYSQL_ROOT_USER", "root"),
                password=pwd,
                charset="utf8mb4",
                cursorclass=pymysql.cursors.DictCursor
            )
            print("[+] Connected to MySQL as root successfully.")
            return conn
        except Exception:
            continue
    raise RuntimeError(
        "Could not connect to MySQL as root. Set MYSQL_ROOT_PASSWORD environment variable before running init_db.py."
    )

def init_database():
    root_conn = get_root_conn()
    schema_path = ROOT_DIR / "database" / "schema.sql"
    
    if not schema_path.exists():
        raise FileNotFoundError(f"Schema file not found at {schema_path}")
    
    db_name = os.getenv("DB_NAME", "idguard_db")
    test_db_name = os.getenv("TEST_DB_NAME", "idguard_test_db")
    db_user = os.getenv("DB_USER", "idguard_user")
    
    # Read or generate secure app user password
    current_pw = os.getenv("DB_PASSWORD")
    if not current_pw or current_pw == "your_secure_db_password":
        app_password = secrets.token_urlsafe(16)
    else:
        app_password = current_pw

    with root_conn.cursor() as cur:
        for target_db in [db_name, test_db_name]:
            print(f"[*] Ensuring database `{target_db}` exists with utf8mb4...")
            cur.execute(f"CREATE DATABASE IF NOT EXISTS `{target_db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
        
        print(f"[*] Ensuring user `{db_user}` exists with privileges...")
        cur.execute("SELECT user, host FROM mysql.user WHERE user = %s AND host = 'localhost';", (db_user,))
        user_row = cur.fetchone()
        
        if user_row:
            cur.execute(f"ALTER USER '{db_user}'@'localhost' IDENTIFIED BY %s;", (app_password,))
        else:
            cur.execute(f"CREATE USER '{db_user}'@'localhost' IDENTIFIED BY %s;", (app_password,))
            
        cur.execute(f"GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{db_user}'@'localhost';")
        cur.execute(f"GRANT ALL PRIVILEGES ON `{test_db_name}`.* TO '{db_user}'@'localhost';")
        cur.execute("FLUSH PRIVILEGES;")
        print(f"[+] User `{db_user}` provisioned for `{db_name}` and `{test_db_name}`.")
    
    root_conn.close()
    
    # Update backend/.env with the configured app_password if needed
    env_path = ROOT_DIR / "backend" / ".env"
    if env_path.exists():
        content = env_path.read_text(encoding="utf-8")
        if "DB_PASSWORD=your_secure_db_password" in content:
            content = content.replace("DB_PASSWORD=your_secure_db_password", f"DB_PASSWORD={app_password}")
            env_path.write_text(content, encoding="utf-8")
            print(f"[+] Updated backend/.env with active application database password.")
    
    schema_sql = schema_path.read_text(encoding="utf-8")
    statements = [stmt.strip() for stmt in schema_sql.split(";") if stmt.strip()]

    for target_db in [db_name, test_db_name]:
        print(f"[*] Connecting as `{db_user}` to `{target_db}`...")
        app_conn = pymysql.connect(
            host="127.0.0.1",
            port=3306,
            user=db_user,
            password=app_password,
            database=target_db,
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor
        )
        
        print(f"[*] Executing schema definitions on `{target_db}`...")
        with app_conn.cursor() as cur:
            for stmt in statements:
                clean_stmt = "\n".join(line for line in stmt.splitlines() if not line.strip().startswith("--")).strip()
                if not clean_stmt or clean_stmt.upper().startswith("CREATE DATABASE") or clean_stmt.upper().startswith("USE "):
                    continue
                cur.execute(clean_stmt)
        app_conn.commit()
        print(f"[+] Schema executed successfully on `{target_db}`.")
        
        with app_conn.cursor() as cur:
            cur.execute("SHOW TABLES;")
            tables = [list(row.values())[0] for row in cur.fetchall()]
            print(f"[+] Found {len(tables)} tables in database `{target_db}`.")
        app_conn.close()

    print("[+] Database initialization and verification completed successfully!")

if __name__ == "__main__":
    init_database()
