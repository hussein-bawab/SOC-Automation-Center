import sqlite3
from pathlib import Path

# 1. SET THE DATABASE FILE LOCATION
BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = BASE_DIR / "soc_automation.db"


# 2. CONNECT TO THE DATABASE
def get_connection():
    con = sqlite3.connect(DATABASE_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 15000")
    return con


# 3. GET THE TEAM OF A USER
def get_user_team(con, user_id):
    row = con.execute("""
        SELECT t.team_name FROM team_members tm
        JOIN teams t ON t.team_id=tm.team_id
        WHERE tm.user_id=? ORDER BY t.team_id LIMIT 1
    """, (user_id,)).fetchone()
    return row["team_name"] if row else None


# 4. CREATE THE DATABASE TABLES
def initialize_database():
    con = get_connection()
    try:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('supervisor','analyst')),
            account_status TEXT NOT NULL DEFAULT 'active' CHECK(account_status IN ('active','inactive')),
            must_change_password INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS teams (
            team_id INTEGER PRIMARY KEY AUTOINCREMENT,
            team_name TEXT NOT NULL UNIQUE,
            description TEXT
        );
        CREATE TABLE IF NOT EXISTS team_members (
            user_id INTEGER NOT NULL REFERENCES users(user_id),
            team_id INTEGER NOT NULL REFERENCES teams(team_id),
            PRIMARY KEY(user_id,team_id)
        );
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_name TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'Medium',
            source_ip TEXT,
            status TEXT NOT NULL DEFAULT 'New',
            source TEXT NOT NULL DEFAULT 'Manual test',
            external_event_id TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'Medium',
            status TEXT NOT NULL DEFAULT 'Open',
            description TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id INTEGER REFERENCES users(user_id),
            action TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alert_assignments (
            assignment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
            assigned_to_user_id INTEGER NOT NULL REFERENCES users(user_id),
            assigned_by_user_id INTEGER REFERENCES users(user_id),
            assigned_at TEXT NOT NULL,
            assignment_status TEXT NOT NULL DEFAULT 'Active'
        );
        CREATE UNIQUE INDEX IF NOT EXISTS ux_one_active_assignment
            ON alert_assignments(alert_id) WHERE assignment_status='Active';
        CREATE TABLE IF NOT EXISTS alert_escalations (
            escalation_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
            escalated_by_user_id INTEGER NOT NULL REFERENCES users(user_id),
            escalated_to_team_id INTEGER NOT NULL REFERENCES teams(team_id),
            escalation_reason TEXT NOT NULL,
            handoff_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            l2_sla_started_at TEXT,
            l2_sla_stopped_at TEXT
        );
        CREATE TABLE IF NOT EXISTS investigation_notes (
            note_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
            user_id INTEGER NOT NULL REFERENCES users(user_id),
            note_text TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incident_alerts (
            incident_id INTEGER NOT NULL REFERENCES incidents(incident_id),
            alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
            PRIMARY KEY(incident_id, alert_id)
        );
        CREATE TABLE IF NOT EXISTS response_actions (
            response_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
            requested_by_user_id INTEGER NOT NULL REFERENCES users(user_id),
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            reason TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pending Wazuh integration',
            result TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS system_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            updated_by_user_id INTEGER REFERENCES users(user_id)
        );
        CREATE TABLE IF NOT EXISTS l2_feedback (
            feedback_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
            user_id INTEGER NOT NULL REFERENCES users(user_id),
            category TEXT NOT NULL,
            feedback TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS push_subscriptions (
            subscription_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            endpoint TEXT NOT NULL,
            p256dh TEXT NOT NULL,
            auth TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(user_id, endpoint)
        );""")

        # 5. UPDATE THE OLD ALERT ASSIGNMENT TABLE IF NEEDED
        # This allows the system to keep previous assignment records.
        assignment_row = con.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='alert_assignments'"
        ).fetchone()
        if assignment_row and "alert_id INTEGER NOT NULL UNIQUE" in assignment_row["sql"]:
            con.execute("PRAGMA foreign_keys = OFF")
            con.execute("ALTER TABLE alert_assignments RENAME TO alert_assignments_legacy")
            con.execute(
                '''
                CREATE TABLE alert_assignments (
                    assignment_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
                    assigned_to_user_id INTEGER NOT NULL REFERENCES users(user_id),
                    assigned_by_user_id INTEGER REFERENCES users(user_id),
                    assigned_at TEXT NOT NULL,
                    assignment_status TEXT NOT NULL DEFAULT 'Active'
                )
                '''
            )
            con.execute(
                '''
                INSERT INTO alert_assignments(
                    assignment_id, alert_id, assigned_to_user_id,
                    assigned_by_user_id, assigned_at, assignment_status
                )
                SELECT assignment_id, alert_id, assigned_to_user_id,
                       assigned_by_user_id, assigned_at, assignment_status
                FROM alert_assignments_legacy
                '''
            )
            con.execute("DROP TABLE alert_assignments_legacy")
            con.execute("PRAGMA foreign_keys = ON")
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS ux_one_active_assignment "
                "ON alert_assignments(alert_id) WHERE assignment_status='Active'"
            )

        # 6. ADD MISSING COLUMNS TO OLDER DATABASES
        # Existing data is preserved during these upgrades.
        columns = {r["name"] for r in con.execute("PRAGMA table_info(alert_escalations)")}
        for name, definition in (
            ("handoff_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("l2_sla_started_at", "TEXT"),
            ("l2_sla_stopped_at", "TEXT"),
        ):
            if name not in columns:
                con.execute(f"ALTER TABLE alert_escalations ADD COLUMN {name} {definition}")

        # 7. CREATE THE DEFAULT SOC TEAMS
        teams = [
            ("SOC Analyst L1", "Initial alert monitoring and triage"),
            ("SOC Analyst L2", "Advanced investigation and incident response"),
            ("Security Engineering", "Detection engineering and security infrastructure"),
        ]
        con.executemany("INSERT OR IGNORE INTO teams(team_name,description) VALUES(?,?)", teams)

        # 8. CREATE DATABASE INDEXES TO HELP SEARCH DATA
        con.execute("CREATE INDEX IF NOT EXISTS idx_alert_status ON alerts(status)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_alert_severity ON alerts(severity)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_notes_alert ON investigation_notes(alert_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_escalations_alert ON alert_escalations(alert_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at)")

        # 9. SAVE THE DATABASE CHANGES
        con.commit()
        print("SOC database initialized. Existing data preserved.")

    # 10. HANDLE ERRORS AND CLOSE THE DATABASE
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()