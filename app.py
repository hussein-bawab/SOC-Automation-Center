# ============================================================
# SOC AUTOMATION CENTER — FLASK BACKEND
# PURPOSE: Main application setup, security, workflows, routes, and APIs.
# This file includes explanatory section headings for code navigation.
# Comments explain the existing code; application logic is preserved.
# ============================================================

import csv
import io
import ipaddress
import json
import os
import secrets
import smtplib
import sqlite3
import string
import threading
import time
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from functools import wraps
from pathlib import Path
from dotenv import load_dotenv
import requests
from pywebpush import webpush, WebPushException



from flask import (
    Flask, abort, flash, g, make_response, redirect,
    render_template, request, session, url_for, jsonify
)
from werkzeug.security import check_password_hash, generate_password_hash

from models.database import (
    get_connection, initialize_database, get_user_team
)
from ml_engine import analyze_alerts

# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

# Developer-controlled application settings
DASHBOARD_REFRESH_SECONDS = 5
WAZUH_SYNC_LOCK = threading.Lock()




# ============================================================
# APPLICATION SUPPORT AND SECURITY HELPERS
# HELPER FUNCTIONS FOR TIME, SESSIONS, CSRF, AUTHORIZATION, AUDIT, AND PASSWORDS
# ============================================================



load_dotenv(BASE_DIR / ".env")
WAZUH_SYNC_INTERVAL_SECONDS = max(15, int(os.environ.get("WAZUH_SYNC_INTERVAL_SECONDS", "30")))


# ============================================================
# WAZUH ACTIVE RESPONSE API
# Send approved response actions to the configured Windows agent.
# ============================================================

def send_wazuh_active_response(command, alert_data=None):
    """Authenticate to the Wazuh Manager API and dispatch one response command."""
    base_url = os.environ.get("WAZUH_API_URL", "").strip().rstrip("/")
    username = os.environ.get("WAZUH_API_USERNAME", "").strip()
    password = os.environ.get("WAZUH_API_PASSWORD", "")
    agent_id = os.environ.get("WAZUH_AGENT_ID", "001").strip()

    if not all((base_url, username, password, agent_id)):
        raise RuntimeError("Wazuh API URL, credentials, or agent ID are missing.")
    if not base_url.startswith("https://"):
        raise RuntimeError("WAZUH_API_URL must use HTTPS.")

    ca_cert = os.environ.get("WAZUH_CA_CERT", "").strip()
    verify_setting = os.environ.get("WAZUH_VERIFY_SSL", "1").strip()
    verify_tls = ca_cert if ca_cert else verify_setting != "0"

    login = requests.post(
        f"{base_url}/security/user/authenticate",
        auth=(username, password),
        params={"raw": "true"},
        verify=verify_tls,
        timeout=15,
    )
    login.raise_for_status()
    token = login.text.strip().strip('"')
    if not token:
        raise RuntimeError("Wazuh API authentication returned an empty token.")

    payload = {"command": command}
    if alert_data is not None:
        payload["alert"] = {"data": alert_data}

    response = requests.put(
        f"{base_url}/active-response",
        params={"agents_list": agent_id},
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
        verify=verify_tls,
        timeout=20,
    )
    response.raise_for_status()
    result = response.json()
    data = result.get("data", {})
    failed = data.get("total_failed_items", 0)
    affected = data.get("affected_items", [])

    if failed or not affected:
        details = data.get("failed_items") or result.get("message") or result
        raise RuntimeError(f"Wazuh did not dispatch the command: {details}")

    return result


app = Flask(__name__)



app.config.update(
    SECRET_KEY=os.environ.get(
        "SECRET_KEY",
        "CHANGE-ME-USE-A-LONG-RANDOM-SECRET",
    ),

    # Browser session security
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",

   # Do not keep login sessions permanently
    SESSION_PERMANENT=False,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=10),

    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)


# ------------------------------------------------------------
# GET THE CURRENT UTC TIMESTAMP
# ------------------------------------------------------------

# ==================================================
# 3. Get the current date and time
# ==================================================

def now():
    return datetime.now(timezone.utc).isoformat()



# ------------------------------------------------------------
# FORMAT TIMESTAMPS FOR DISPLAY
# ------------------------------------------------------------

# ==================================================
# 4. Change a saved date and time into a readable format
# ==================================================

def format_timestamp(value):
    """Format stored ISO timestamps in the server's local timezone."""
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone().strftime("%d %b %Y, %H:%M")
    except (TypeError, ValueError):
        return str(value)


app.jinja_env.filters["format_timestamp"] = format_timestamp


# ------------------------------------------------------------
# CREATE OR RETRIEVE THE SESSION CSRF TOKEN
# ------------------------------------------------------------

# ==================================================
# 5. Create a safety code for forms
# ==================================================

def csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return session["_csrf_token"]

app.jinja_env.globals["csrf_token"] = csrf_token


# ------------------------------------------------------------
# VALIDATE THE CSRF TOKEN SUBMITTED BY A FORM
# ------------------------------------------------------------

# ==================================================
# 6. Check that a form contains the correct safety code
# ==================================================

def valid_csrf():
    submitted = request.form.get("csrf_token", "")
    expected = session.get("_csrf_token", "")
    return bool(submitted and expected and secrets.compare_digest(submitted, expected))


# ------------------------------------------------------------
# LOAD AND VALIDATE THE CURRENT SESSION USER
# ------------------------------------------------------------

# ==================================================
# 7. Check who is logged in before each page is opened
# ==================================================

@app.before_request
def load_current_user():
    g.current_user = None
    uid = session.get("user_id")
    if uid:
        con = get_connection()
        try:
            user = con.execute("""
                SELECT user_id, full_name, email, role, account_status,
                       must_change_password
                FROM users WHERE user_id = ?
            """, (uid,)).fetchone()
        finally:
            con.close()
        if not user or user["account_status"] != "active":
            session.clear()
        else:
            g.current_user = user
            if user["must_change_password"] and request.endpoint not in {
                "change_password", "logout", "static"
            }:
                return redirect(url_for("change_password"))


# ------------------------------------------------------------
# MAKE USER AND TEAM INFORMATION AVAILABLE TO TEMPLATES
# ------------------------------------------------------------

# ==================================================
# 8. Make the logged-in user's name and team available to web pages
# ==================================================

@app.context_processor
def inject_user():
    team = None
    if g.get("current_user"):
        con = get_connection()
        try:
            team = get_user_team(con, g.current_user["user_id"])
        finally:
            con.close()
    return {"current_user": g.get("current_user"), "current_team": team}


# ------------------------------------------------------------
# REQUIRE THE USER TO BE LOGGED IN
# ------------------------------------------------------------

# ==================================================
# 9. Stop visitors who are not logged in from opening a protected page
# ==================================================

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if g.current_user is None:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped


# ------------------------------------------------------------
# RESTRICT A ROUTE TO SUPERVISORS
# ------------------------------------------------------------

# ==================================================
# 10. Allow only Supervisors to open this page
# ==================================================

def supervisor_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*args, **kwargs):
        if g.current_user["role"] != "supervisor":
            abort(403)
        return fn(*args, **kwargs)
    return wrapped


# ------------------------------------------------------------
# RECORD AN ACTION IN THE AUDIT LOG
# ------------------------------------------------------------

# ==================================================
# 11. Save a record of an action in the system history
# ==================================================

def audit(con, actor_id, action, details=""):
    con.execute("""
        INSERT INTO audit_logs(actor_user_id, action, details, created_at)
        VALUES (?, ?, ?, ?)
    """, (actor_id, action, details, now()))


# ------------------------------------------------------------
# GENERATE A RANDOM TEMPORARY PASSWORD
# ------------------------------------------------------------

# ==================================================
# 12. Create a temporary password for a new or reset account
# ==================================================

def temporary_password(length=16):
    chars = string.ascii_letters + string.digits + "!@#$%&*"
    return "".join(secrets.choice(chars) for _ in range(length))









# ------------------------------------------------------------
# LOOK UP THE USER'S SOC TEAM
# ------------------------------------------------------------

# ==================================================
# 15. Find out whether an employee belongs to the L1 or L2 team
# ==================================================

def get_role_team(con, user_id):
    return get_user_team(con, user_id)


# ------------------------------------------------------------
# STOP REQUESTS WITH AN INVALID CSRF TOKEN
# ------------------------------------------------------------

# ==================================================
# 16. Stop a form if its safety code is missing or incorrect
# ==================================================

def require_csrf():
    if not valid_csrf():
        abort(400)


# ============================================================================
# NOTIFICATION SYSTEM
# Email delivery, browser push delivery, service worker, and push subscriptions
# ============================================================================

# 1. Write safe browser-push diagnostic messages to a local log file
def push_debug(message):
    """Write push diagnostics to the project folder without exposing secrets."""
    try:
        log_path = BASE_DIR / "push_debug.log"
        with log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(f"{datetime.now().isoformat()} - {message}\n")
    except Exception:
        app.logger.exception("Could not write push_debug.log")

# 2. Serve the browser service worker used by Web Push
@app.route("/sw.js")
def service_worker():
    response = app.send_static_file("sw.js")
    response.headers["Service-Worker-Allowed"] = "/"
    return response

# 3. Send an email notification through the configured SMTP server
def notify(subject, body, recipients=None):
    """Optional SMTP notification. App workflow remains functional without SMTP."""
    host = os.environ.get("SMTP_HOST")
    if not host:
        return False
    recipients = recipients or [
        address.strip()
        for address in os.environ.get("SOC_NOTIFY_EMAILS", "").split(",")
        if address.strip()
    ]
    if not recipients:
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("SMTP_FROM", os.environ.get("SMTP_USER", "soc-alerts@localhost"))
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
    with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=10) as server:
        if os.environ.get("SMTP_STARTTLS", "1") == "1":
            server.starttls()
        user = os.environ.get("SMTP_USER")
        password = os.environ.get("SMTP_PASSWORD")
        if user and password:
            server.login(user, password)
        server.send_message(msg)
    return True

# 4. Send a browser push notification to subscribed users
def send_browser_push(title, body, url="/alerts", user_ids=None):
    """Send a browser push to active subscriptions and log safe diagnostics."""
    push_debug("PUSH FUNCTION STARTED")
    app.logger.warning("PUSH DEBUG: Function called")

    private_key_path = os.environ.get("VAPID_PRIVATE_KEY_PATH")
    claims_email = os.environ.get("VAPID_CLAIMS_EMAIL")

    if not private_key_path or not claims_email:
        push_debug("ERROR: VAPID_PRIVATE_KEY_PATH or VAPID_CLAIMS_EMAIL is missing")
        app.logger.error(
            "Browser push skipped: VAPID_PRIVATE_KEY_PATH or "
            "VAPID_CLAIMS_EMAIL is not configured."
        )
        return

    private_key = Path(private_key_path)
    if not private_key.is_absolute():
        private_key = BASE_DIR / private_key

    if not private_key.is_file():
        push_debug("ERROR: Private VAPID key file was not found")
        app.logger.error("Browser push skipped: private key file was not found.")
        return

    push_debug("VAPID settings and private key file are present")

    try:
        con = get_connection()
        try:
            if user_ids:
                placeholders = ",".join("?" for _ in user_ids)
                subscriptions = con.execute(f"""
                    SELECT
                        ps.subscription_id,
                        ps.endpoint,
                        ps.p256dh,
                        ps.auth
                    FROM push_subscriptions ps
                    JOIN users u ON u.user_id = ps.user_id
                    WHERE u.account_status = 'active'
                      AND u.user_id IN ({placeholders})
                """, tuple(user_ids)).fetchall()
            else:
                subscriptions = con.execute("""
                    SELECT
                        ps.subscription_id,
                        ps.endpoint,
                        ps.p256dh,
                        ps.auth
                    FROM push_subscriptions ps
                    JOIN users u ON u.user_id = ps.user_id
                    WHERE u.account_status = 'active'
                """).fetchall()
        finally:
            con.close()
    except Exception as error:
        push_debug(f"ERROR: Could not read push subscriptions ({type(error).__name__})")
        app.logger.exception("Could not read browser push subscriptions")
        return

    push_debug(f"ACTIVE SUBSCRIPTIONS FOUND: {len(subscriptions)}")
    app.logger.warning("PUSH DEBUG: Found %s active subscriptions", len(subscriptions))

    if not subscriptions:
        push_debug("STOP: No active push subscriptions found")
        app.logger.warning("PUSH DEBUG: No active subscriptions found")
        return

    expired_subscription_ids = []

    for sub in subscriptions:
        subscription_info = {
            "endpoint": sub["endpoint"],
            "keys": {
                "p256dh": sub["p256dh"],
                "auth": sub["auth"],
            },
        }

        push_debug(f"ATTEMPTING WEB PUSH for subscription ID {sub['subscription_id']}")
        try:
            webpush(
                subscription_info=subscription_info,
                data=json.dumps({
                    "title": title,
                    "body": body,
                    "url": url,
                }),
                vapid_private_key=str(private_key),
                vapid_claims={"sub": claims_email},
            )
            push_debug(f"WEB PUSH ACCEPTED for subscription ID {sub['subscription_id']}")
            app.logger.info(
                "Browser push sent successfully to subscription %s",
                sub["subscription_id"],
            )
        except WebPushException as error:
            response = getattr(error, "response", None)
            status_code = getattr(response, "status_code", None)
            push_debug(
                f"WEB PUSH REJECTED for subscription ID {sub['subscription_id']}; "
                f"HTTP status: {status_code if status_code is not None else 'unknown'}"
            )

            if status_code in (404, 410):
                expired_subscription_ids.append(sub["subscription_id"])
                app.logger.info(
                    "Removed expired push subscription %s",
                    sub["subscription_id"],
                )
            else:
                app.logger.exception(
                    "Browser push failed for subscription %s",
                    sub["subscription_id"],
                )
        except Exception as error:
            push_debug(
                f"UNEXPECTED WEB PUSH ERROR for subscription ID "
                f"{sub['subscription_id']}: {type(error).__name__}"
            )
            app.logger.exception(
                "Unexpected browser push error for subscription %s",
                sub["subscription_id"],
            )

    if expired_subscription_ids:
        cleanup_con = get_connection()
        try:
            cleanup_con.executemany(
                "DELETE FROM push_subscriptions WHERE subscription_id = ?",
                [(subscription_id,) for subscription_id in expired_subscription_ids],
            )
            cleanup_con.commit()
            push_debug(f"REMOVED EXPIRED SUBSCRIPTIONS: {len(expired_subscription_ids)}")
        except Exception:
            cleanup_con.rollback()
            app.logger.exception("Could not remove expired push subscriptions")
            push_debug("ERROR: Could not remove expired subscriptions from database")
        finally:
            cleanup_con.close()

    push_debug("PUSH FUNCTION FINISHED")

# 5. Provide the public VAPID key to the logged-in browser
@app.route("/api/push/public-key")
@login_required
def push_public_key():
    public_key = os.environ.get("VAPID_PUBLIC_KEY")

    if not public_key:
        return jsonify({"error": "VAPID public key is not configured"}), 500

    return jsonify({"publicKey": public_key})

# 6. Save or refresh the current user's browser push subscription
@app.route("/api/push/subscribe", methods=["POST"])
@login_required
def push_subscribe():
    subscription = request.get_json(silent=True)

    if not isinstance(subscription, dict):
        return jsonify({"error": "Invalid subscription data"}), 400

    endpoint = subscription.get("endpoint")
    keys = subscription.get("keys", {})

    p256dh = keys.get("p256dh")
    auth = keys.get("auth")

    if not all([endpoint, p256dh, auth]):
        return jsonify({"error": "Incomplete subscription data"}), 400

    con = get_connection()

    try:
        con.execute("""
            INSERT INTO push_subscriptions (
                user_id, endpoint, p256dh, auth, created_at
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(user_id, endpoint) DO UPDATE SET
                p256dh = excluded.p256dh,
                auth = excluded.auth,
                created_at = excluded.created_at
        """, (
            g.current_user["user_id"],
            endpoint,
            p256dh,
            auth,
            now()
        ))

        con.commit()

    finally:
        con.close()

    return jsonify({"success": True, "message": "Push subscription saved"})

# End of notification subsystem

# ==========================================
# AUTOMATIC L1 ALERT ASSIGNMENT
# ==========================================

# Severity-based time limits, shared by automatic assignment and reminders.
SEVERITY_WAIT_MINUTES = {
    "Critical": 2,
    "High": 2,
    "Medium": 5,
    "Low": 5,
}
AUTO_ASSIGN_CHECK_SECONDS = 10



# ------------------------------------------------------------
# GET THE WAITING TIME FOR AN ALERT'S SEVERITY
# ------------------------------------------------------------

# ============================================================
# AUTOMATIC L1 ALERT ASSIGNMENT
# SEVERITY-BASED AUTO-ASSIGNMENT AND SUPERVISOR REMINDERS
# ============================================================

# ==================================================
# 17. Choose how long the system waits based on alert severity
# ==================================================

def severity_wait_minutes(severity):
    """Return the assignment/reminder delay for an alert severity."""
    return SEVERITY_WAIT_MINUTES.get(str(severity or "").title(), 5)



# ------------------------------------------------------------
# CHECK WHETHER THE REQUIRED WAITING TIME HAS PASSED
# ------------------------------------------------------------

# ==================================================
# 18. Check whether the waiting time has finished
# ==================================================

def timestamp_is_due(timestamp, wait_minutes):
    """Return True when an ISO timestamp is at least wait_minutes old."""
    if not timestamp:
        return False
    try:
        parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) >= parsed.astimezone(timezone.utc) + timedelta(minutes=wait_minutes)
    except (TypeError, ValueError):
        app.logger.warning("Could not parse workflow timestamp: %r", timestamp)
        return False
_auto_assignment_thread = None
_auto_assignment_lock = threading.Lock()


# ------------------------------------------------------------
# AUTO-ASSIGN OVERDUE UNCLAIMED ALERTS TO AN ELIGIBLE L1 ANALYST
# ------------------------------------------------------------

# ==================================================
# 19. Give an unclaimed alert to an available L1 analyst after the waiting time
# ==================================================

def process_auto_assignments():
    """Assign New alerts after their severity-based unclaimed waiting period.

    Critical/High alerts wait 2 minutes; Medium/Low alerts wait 5 minutes.
    The least-loaded active SOC Analyst L1 is selected. Ties go to the analyst
    with the oldest assignment history; exact ties are randomized. The alert
    stays New until the analyst begins working, while its owner is recorded.
    """
    assigned_alerts = []
    con = get_connection()
    try:
        # Serialize competing worker processes and prevent duplicate assignment.
        con.execute("BEGIN IMMEDIATE")
        pending_alerts = con.execute("""
            SELECT a.alert_id, a.alert_name, a.severity, a.created_at
            FROM alerts a
            WHERE a.status = 'New'
              AND NOT EXISTS (
                  SELECT 1
                  FROM alert_assignments aa
                  WHERE aa.alert_id = a.alert_id
                    AND aa.assignment_status = 'Active'
              )
            ORDER BY a.created_at ASC, a.alert_id ASC
        """).fetchall()

        for alert in pending_alerts:
            wait_minutes = severity_wait_minutes(alert["severity"])
            if not timestamp_is_due(alert["created_at"], wait_minutes):
                continue

            analysts = con.execute("""
                SELECT
                    u.user_id,
                    u.full_name,
                    u.email,
                    COUNT(DISTINCT active.assignment_id) AS active_workload,
                    MAX(history.assigned_at) AS last_assignment
                FROM users u
                JOIN team_members tm ON tm.user_id = u.user_id
                JOIN teams t ON t.team_id = tm.team_id
                LEFT JOIN alert_assignments active
                  ON active.assigned_to_user_id = u.user_id
                 AND active.assignment_status = 'Active'
                LEFT JOIN alert_assignments history
                  ON history.assigned_to_user_id = u.user_id
                WHERE u.account_status = 'active'
                  AND u.role = 'analyst'
                  AND t.team_name = 'SOC Analyst L1'
                GROUP BY u.user_id, u.full_name, u.email
            """).fetchall()

            # If there is no active L1 analyst, leave the alert in the queue.
            # The worker will retry on its next pass.
            if not analysts:
                continue

            # First choose the smallest active workload. Among tied analysts,
            # prefer whoever has gone longest without an assignment. NULL means
            # the analyst has never received an assignment, so they come first.
            best_key = min(
                (row["active_workload"], row["last_assignment"] or "")
                for row in analysts
            )
            tied_analysts = [
                row for row in analysts
                if (row["active_workload"], row["last_assignment"] or "") == best_key
            ]

            # Randomize only among exact ties (including analysts who have
            # never been assigned before) so the same user_id is not favored.
            analyst = secrets.choice(tied_analysts)

            assigned_at = now()
            con.execute("""
                INSERT INTO alert_assignments(
                    alert_id, assigned_to_user_id, assigned_by_user_id,
                    assigned_at, assignment_status
                )
                VALUES (?, ?, NULL, ?, 'Active')
            """, (alert["alert_id"], analyst["user_id"], assigned_at))

            audit(
                con,
                None,
                "ALERT_AUTO_ASSIGNED",
                f"Alert #{alert['alert_id']} automatically assigned to "
                f"{analyst['full_name']} after {wait_minutes} minutes "
                f"({alert['severity']} severity)",
            )
            assigned_alerts.append({
                "alert_id": alert["alert_id"],
                "alert_name": alert["alert_name"],
                "severity": alert["severity"],
                "user_id": analyst["user_id"],
                "full_name": analyst["full_name"],
                "email": analyst["email"],
                "wait_minutes": wait_minutes,
            })

        con.commit()
    except Exception:
        con.rollback()
        app.logger.exception("Automatic alert assignment failed")
    finally:
        con.close()

    # Send notifications after the database transaction has committed.
    for item in assigned_alerts:
        message = (
            f"Alert #{item['alert_id']} — {item['alert_name']} ({item['severity']}) "
            "was automatically assigned to you because it was not claimed "
            f"within {item['wait_minutes']} minutes."
        )
        try:
            notify(
                f"[SOC] Alert #{item['alert_id']} assigned to you",
                message,
                recipients=[item["email"]],
            )
        except Exception:
            app.logger.exception(
                "Email notification failed for auto-assigned alert #%s",
                item["alert_id"],
            )
        try:
            send_browser_push(
                title=f"[SOC] Alert #{item['alert_id']} assigned to you",
                body=f"{item['alert_name']} ({item['severity']}) was assigned to you.",
                url=f"/alerts/{item['alert_id']}",
                user_ids=[item["user_id"]],
            )
        except Exception:
            app.logger.exception(
                "Browser notification failed for auto-assigned alert #%s",
                item["alert_id"],
            )

    return len(assigned_alerts)



# ------------------------------------------------------------
# NOTIFY SUPERVISORS WHEN AN ASSIGNED ANALYST DOES NOT START
# ------------------------------------------------------------

# ==================================================
# 20. Tell the Supervisor if an assigned analyst has not started the alert
# ==================================================

def process_unstarted_assignment_reminders():
    """Notify active supervisors after the severity-based start deadline.

    Critical/High assignments get 2 minutes; Medium/Low assignments get
    5 minutes. An audit-log marker prevents repeat alerts.
    """
    reminders = []
    con = get_connection()
    try:
        # Serialize the reminder check so multiple worker processes do not
        # create duplicate reminder events for the same assignment.
        con.execute("BEGIN IMMEDIATE")
        supervisors = con.execute("""
            SELECT user_id, full_name, email
            FROM users
            WHERE role = 'supervisor' AND account_status = 'active'
            ORDER BY user_id
        """).fetchall()

        # Do not mark reminders as sent if there is nobody to notify.
        if not supervisors:
            con.commit()
            return 0

        overdue_assignments = con.execute("""
            SELECT
                aa.assignment_id,
                aa.alert_id,
                aa.assigned_to_user_id,
                aa.assigned_at,
                a.alert_name,
                a.severity,
                u.full_name AS analyst_name
            FROM alert_assignments aa
            JOIN alerts a ON a.alert_id = aa.alert_id
            JOIN users u ON u.user_id = aa.assigned_to_user_id
            WHERE aa.assignment_status = 'Active'
              AND a.status = 'New'
            ORDER BY aa.assigned_at ASC, aa.assignment_id ASC
        """).fetchall()

        for item in overdue_assignments:
            wait_minutes = severity_wait_minutes(item["severity"])
            if not timestamp_is_due(item["assigned_at"], wait_minutes):
                continue
            marker = (
                f"assignment_id={item['assignment_id']}; "
                f"alert_id={item['alert_id']}"
            )
            already_notified = con.execute("""
                SELECT 1
                FROM audit_logs
                WHERE action = 'SUPERVISOR_NOTIFIED_ANALYST_NOT_STARTED'
                  AND details = ?
                LIMIT 1
            """, (marker,)).fetchone()

            if already_notified:
                continue

            audit(
                con,
                None,
                "SUPERVISOR_NOTIFIED_ANALYST_NOT_STARTED",
                marker,
            )
            reminders.append({
                "assignment_id": item["assignment_id"],
                "alert_id": item["alert_id"],
                "alert_name": item["alert_name"],
                "severity": item["severity"],
                "analyst_name": item["analyst_name"],
                "supervisor_ids": [row["user_id"] for row in supervisors],
                "supervisor_emails": [row["email"] for row in supervisors if row["email"]],
                "wait_minutes": wait_minutes,
            })

        con.commit()
    except Exception:
        con.rollback()
        app.logger.exception("Unstarted-assignment reminder check failed")
    finally:
        con.close()

    # Send only after committing the marker. This makes reminders one-time,
    # even if a push/email provider is temporarily unavailable.
    for item in reminders:
        message = (
            f"Alert #{item['alert_id']} — {item['alert_name']} ({item['severity']}) "
            f"was assigned to {item['analyst_name']}, but the analyst has not "
            f"started the investigation within {item['wait_minutes']} minutes."
        )
        try:
            notify(
                f"[SOC] Analyst has not started alert #{item['alert_id']}",
                message,
                recipients=item["supervisor_emails"],
            )
        except Exception:
            app.logger.exception(
                "Supervisor email notification failed for alert #%s",
                item["alert_id"],
            )

        try:
            send_browser_push(
                title=f"[SOC] Alert #{item['alert_id']} not started",
                body=(
                    f"{item['analyst_name']} has not started "
                    f"{item['alert_name']} within "
                    f"{item['wait_minutes']} minutes."
                ),
                url=f"/alerts/{item['alert_id']}",
                user_ids=item["supervisor_ids"],
            )
        except Exception:
            app.logger.exception(
                "Supervisor browser notification failed for alert #%s",
                item["alert_id"],
            )

    return len(reminders)



# ------------------------------------------------------------
# RUN THE BACKGROUND ASSIGNMENT AND REMINDER CHECKS
# ------------------------------------------------------------

# ==================================================
# 21. Keep checking in the background for alerts that need assignment or reminders
# ==================================================

def _auto_assignment_worker():
    """Background loop for automatic assignment and start reminders."""
    while True:
        try:
            process_auto_assignments()
            process_unstarted_assignment_reminders()
        except Exception:
            app.logger.exception("SOC background workflow encountered an error")
        time.sleep(AUTO_ASSIGN_CHECK_SECONDS)


# ------------------------------------------------------------
# START THE BACKGROUND WORKER THREAD
# ------------------------------------------------------------

# ==================================================
# 22. Start the background checking process
# ==================================================

def start_auto_assignment_worker():
    """Start one background worker in this Flask process."""
    global _auto_assignment_thread
    with _auto_assignment_lock:
        if _auto_assignment_thread is None or not _auto_assignment_thread.is_alive():
            _auto_assignment_thread = threading.Thread(
                target=_auto_assignment_worker,
                name="soc-auto-assignment",
                daemon=True,
            )
            _auto_assignment_thread.start()


# ------------------------------------------------------------
# ENSURE THE BACKGROUND WORKER IS STARTED
# ------------------------------------------------------------

# ==================================================
# 23. Make sure the background checking process is running
# ==================================================

@app.before_request
def ensure_auto_assignment_worker_started():
    # Starting on the first request also works when Flask is served by a WSGI
    # server instead of being launched directly with `python app.py`.
    start_auto_assignment_worker()



# ------------------------------------------------------------
# REDIRECT THE HOME PAGE TO THE DASHBOARD OR LOGIN
# ------------------------------------------------------------

# ============================================================
# AUTHENTICATION AND SESSION ROUTES
# INITIAL SETUP, LOGIN, PASSWORD CHANGE, AND LOGOUT
# ============================================================

# ==================================================
# 24. Send the user to the dashboard or login page
# ==================================================

@app.route("/")
def index():
    return redirect(url_for("dashboard") if g.current_user else url_for("login"))


# ------------------------------------------------------------
# CREATE THE FIRST SUPERVISOR ACCOUNT
# ------------------------------------------------------------

# ==================================================
# 25. Create the first Supervisor account
# ==================================================

@app.route("/setup", methods=["GET", "POST"])
def setup():
    con = get_connection()
    try:
        exists = con.execute("SELECT 1 FROM users WHERE role='supervisor' LIMIT 1").fetchone()
        if exists:
            flash("Initial setup is already complete. Please log in.", "info")
            return redirect(url_for("login"))
        if request.method == "POST":
            require_csrf()
            name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if (
                not name
                or not email
                or len(password) < 12
                or password != request.form.get("confirm_password")
            ):
                flash("Enter all fields, use a 12-character password, and confirm it correctly.", "error")
            else:
                cur = con.execute("""
                    INSERT INTO users(full_name,email,password_hash,role,account_status,
                                      must_change_password,created_at)
                    VALUES(?,?,?,'supervisor','active',0,?)
                """, (name, email, generate_password_hash(password), now()))
                audit(con, cur.lastrowid, "INITIAL_SUPERVISOR_CREATED", email)
                con.commit()
               # Start a non-permanent browser session
                session.clear()
                session.permanent = False
                session["user_id"] = cur.lastrowid
                session["_csrf_token"] = secrets.token_urlsafe(32)
                return redirect(url_for("dashboard"))
        return render_template("setup.html")
    finally:
        con.close()


# ------------------------------------------------------------
# VERIFY LOGIN CREDENTIALS AND CREATE A USER SESSION
# ------------------------------------------------------------

# ==================================================
# 26. Check the email and password and log the user in
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if g.current_user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        require_csrf()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        con = get_connection()
        try:
            user = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if (
                user
                and user["account_status"] == "active"
                and check_password_hash(user["password_hash"], password)
            ):
             # Start a non-permanent browser session
                session.clear()
                session.permanent = False

                session["user_id"] = user["user_id"]
                session["_csrf_token"] = secrets.token_urlsafe(32)
                audit(con, user["user_id"], "LOGIN", "Successful login")
                con.commit()
                destination = (
                    url_for("change_password")
                    if user["must_change_password"]
                    else url_for("dashboard")
                )
                return redirect(destination)
        finally:
            con.close()
        flash("Invalid email or password, or account inactive.", "error")
    con = get_connection()
    try:
        setup_available = con.execute(
            "SELECT 1 FROM users WHERE role='supervisor' LIMIT 1"
        ).fetchone() is None
    finally:
        con.close()

    return render_template("login.html", setup_available=setup_available)


# ------------------------------------------------------------
# SAVE A NEW PASSWORD AND END THE OLD SESSION
# ------------------------------------------------------------

# ==================================================
# 27. Save the user's new password
# ==================================================

@app.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        require_csrf()
        password = request.form.get("password", "")
        if len(password) < 12 or password != request.form.get("confirm_password"):
            flash("Passwords must match and contain at least 12 characters.", "error")
        else:
            con = get_connection()
            try:
                con.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE user_id=?",
                            (generate_password_hash(password), g.current_user["user_id"]))
                audit(con, g.current_user["user_id"], "PASSWORD_CHANGED", "Password updated")
                con.commit()
            finally:
                con.close()
            session.clear()
            flash("Password updated. Please sign in again.", "success")
            return redirect(url_for("login"))
    return render_template("change_password.html")


# ------------------------------------------------------------
# LOG OUT THE CURRENT USER AND RECORD THE ACTION
# ------------------------------------------------------------

# ==================================================
# 28. Log the user out
# ==================================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    require_csrf()
    con = get_connection()
    try:
        audit(con, g.current_user["user_id"], "LOGOUT", "User logged out")
        con.commit()
    finally:
        con.close()
    session.clear()
    return redirect(url_for("login"))


# ------------------------------------------------------------
# LOAD DASHBOARD METRICS, CHART DATA, AND RECENT ACTIVITY
# ------------------------------------------------------------

# ============================================================
# DASHBOARD
# ROLE-AWARE DASHBOARD METRICS, CHART DATA, AND RECENT ACTIVITY
# ============================================================

# ==================================================
# 29. Collect the numbers, charts, alerts, and activity shown on the dashboard
# ==================================================

@app.route("/dashboard")
@login_required
def dashboard():
    """Role-aware SOC overview with analytics and completed L2 SLA metrics."""
    con = get_connection()
    try:
        team = get_role_team(con, g.current_user["user_id"])
        is_supervisor = g.current_user["role"] == "supervisor"
        if is_supervisor:
            visible_sql, visible_params = "", ()
            totals = {
                "total": con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
                "critical": con.execute("SELECT COUNT(*) FROM alerts WHERE severity='Critical'").fetchone()[0],
                "l1": con.execute(
                    """SELECT COUNT(*) FROM alerts
                       WHERE status IN ('New', 'In Progress')
                         AND NOT EXISTS (
                             SELECT 1 FROM alert_escalations e
                             WHERE e.alert_id = alerts.alert_id
                         )"""
                ).fetchone()[0],
                "l2": con.execute("SELECT COUNT(*) FROM alerts WHERE status='Escalated'").fetchone()[0],
                "incidents": con.execute("SELECT COUNT(*) FROM incidents WHERE status!='Resolved'").fetchone()[0],
            }
            recent = con.execute("""SELECT a.*, u.full_name AS owner_name
                FROM alerts a
                LEFT JOIN alert_assignments aa
                  ON aa.alert_id=a.alert_id AND aa.assignment_status='Active'
                LEFT JOIN users u ON u.user_id=aa.assigned_to_user_id
                ORDER BY a.alert_id DESC LIMIT 4""").fetchall()
        else:
            visible_sql, visible_params = alert_visibility_sql(con, g.current_user)
            totals = {
                "total": con.execute(
                    f"SELECT COUNT(*) FROM alerts a WHERE 1=1 {visible_sql}", visible_params
                ).fetchone()[0],
                "critical": con.execute(
                    f"SELECT COUNT(*) FROM alerts a WHERE a.severity='Critical' {visible_sql}", visible_params
                ).fetchone()[0],
                "l1": (
                    con.execute("""SELECT COUNT(*) FROM alerts
                        WHERE status IN ('New', 'In Progress')
                          AND NOT EXISTS (SELECT 1 FROM alert_escalations e
                                          WHERE e.alert_id=alerts.alert_id)""").fetchone()[0]
                    if team == "SOC Analyst L1" else 0
                ),
                "l2": (
                    con.execute("SELECT COUNT(*) FROM alerts WHERE status='Escalated'").fetchone()[0]
                    if team == "SOC Analyst L2" else 0
                ),
                "incidents": con.execute("""SELECT COUNT(DISTINCT i.incident_id)
                    FROM incidents i
                    JOIN incident_alerts ia ON ia.incident_id=i.incident_id
                    JOIN alert_assignments aa ON aa.alert_id=ia.alert_id
                    WHERE aa.assigned_to_user_id=? AND i.status!='Resolved'""",
                    (g.current_user["user_id"],)).fetchone()[0],
            }
            recent = con.execute(f"""SELECT a.*, u.full_name AS owner_name
                FROM alerts a
                LEFT JOIN alert_assignments aa
                  ON aa.alert_id=a.alert_id AND aa.assignment_status='Active'
                LEFT JOIN users u ON u.user_id=aa.assigned_to_user_id
                WHERE 1=1 {visible_sql}
                ORDER BY a.alert_id DESC LIMIT 4""", visible_params).fetchall()

        # Distribution data is always supplied, including zero-count categories,
        # so the dashboard can render a stable chart for every user role.
        severity_counts = {row["severity"]: row["total"] for row in con.execute(
            f"SELECT a.severity, COUNT(*) AS total FROM alerts a WHERE 1=1 {visible_sql} GROUP BY a.severity",
            visible_params,
        ).fetchall()}
        status_counts = {row["status"]: row["total"] for row in con.execute(
            f"SELECT a.status, COUNT(*) AS total FROM alerts a WHERE 1=1 {visible_sql} GROUP BY a.status",
            visible_params,
        ).fetchall()}
        severity_data = [
            {"label": label, "total": severity_counts.get(label, 0)}
            for label in ("Critical", "High", "Medium", "Low")
        ]
        status_data = [
            {"label": label, "total": status_counts.get(label, 0)}
            for label in ("New", "In Progress", "Escalated", "Resolved", "Closed")
        ]
        chart_max = max([item["total"] for item in severity_data + status_data] + [1])

        avg_row = con.execute("""SELECT AVG(
                (julianday(l2_sla_stopped_at)-julianday(l2_sla_started_at))*1440.0
            ) AS avg_minutes
            FROM alert_escalations
            WHERE l2_sla_started_at IS NOT NULL
              AND l2_sla_stopped_at IS NOT NULL
              AND julianday(l2_sla_stopped_at) >= julianday(l2_sla_started_at)""").fetchone()
        avg_minutes = avg_row["avg_minutes"] if avg_row else None
        if avg_minutes is None:
            avg_l2_display = "No data yet"
        elif avg_minutes >= 60:
            hours = int(avg_minutes // 60)
            minutes = int(round(avg_minutes % 60))
            if minutes == 60:
                hours += 1
                minutes = 0
            avg_l2_display = f"{hours}h {minutes}m"
        else:
            avg_l2_display = f"{int(round(avg_minutes))} min"

        activity = con.execute("""SELECT al.*, u.full_name
            FROM audit_logs al
            LEFT JOIN users u ON u.user_id=al.actor_user_id
            ORDER BY al.log_id DESC LIMIT 8""").fetchall()
    finally:
        con.close()

    dashboard_alert_state = json.dumps([
        {
            "id": row["alert_id"],
            "name": row["alert_name"],
            "severity": row["severity"],
            "status": row["status"],
            "source_ip": row["source_ip"],
            "owner": row["owner_name"],
        }
        for row in recent
    ])
    return render_template(
        "dashboard.html",
        totals=totals,
        alerts=recent,
        activity=activity,
        is_supervisor=is_supervisor,
        team=team,
        dashboard_alert_state=dashboard_alert_state,
        severity_data=severity_data,
        status_data=status_data,
        chart_max=chart_max,
        avg_l2_display=avg_l2_display,
    )


# ------------------------------------------------------------
# CREATE USERS AND DISPLAY THE EMPLOYEE LIST
# ------------------------------------------------------------

# ============================================================
# USER MANAGEMENT
# SUPERVISOR USER CREATION, DEACTIVATION, DELETION, AND PASSWORD RESET
# ============================================================

# ==================================================
# 30. Show employees and let the Supervisor create new accounts
# ==================================================

@app.route("/users", methods=["GET", "POST"])
@supervisor_required
def users():
    temp = None
    con = get_connection()
    try:
        if request.method == "POST":
            require_csrf()
            name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            role = request.form.get("role", "analyst")
            team_id = request.form.get("team_id", type=int)
            if (
                not name
                or not email
                or role not in ("analyst", "supervisor")
                or (role == "analyst" and not team_id)
            ):
                flash("Complete all required fields and choose a valid role/team.", "error")
            else:
                temp = temporary_password()
                try:
                    cur = con.execute("""
                        INSERT INTO users(
                            full_name,
                            email,
                            password_hash,
                            role,
                            account_status,
                            must_change_password,
                            created_at
                        )
                        VALUES(?,?,?,?,'active',1,?)
                    """, (name, email, generate_password_hash(temp), role, now()))
                    if role == "analyst":
                        con.execute(
                            """
                            INSERT INTO team_members(user_id, team_id)
                            VALUES (?, ?)
                            """,
                            (cur.lastrowid, team_id),
                        )
                    audit(con, g.current_user["user_id"], "USER_CREATED", f"{email}; role={role}")
                    con.commit()
                    flash(f"Account created. Give the temporary password to {name} securely.", "success")
                except sqlite3.IntegrityError:
                    con.rollback()
                    temp = None
                    flash("That email is already registered.", "error")
        teams = con.execute("SELECT * FROM teams ORDER BY team_id").fetchall()
        employees = con.execute("""
            SELECT u.*, GROUP_CONCAT(t.team_name, ', ') AS team_names
            FROM users u LEFT JOIN team_members tm ON tm.user_id=u.user_id
            LEFT JOIN teams t ON t.team_id=tm.team_id
            GROUP BY u.user_id ORDER BY u.user_id DESC
        """).fetchall()
    finally:
        con.close()
    return render_template("users.html", teams=teams, employees=employees, temporary_password=temp)


# ------------------------------------------------------------
# DEACTIVATE AN EMPLOYEE ACCOUNT
# ------------------------------------------------------------

# ==================================================
# 31. Turn off an employee account without deleting its history
# ==================================================

@app.route("/users/<int:user_id>/deactivate", methods=["POST"])
@supervisor_required
def deactivate_user(user_id):
    require_csrf()
    if user_id == g.current_user["user_id"]:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("users"))
    con = get_connection()
    try:
        target = con.execute("SELECT * FROM users WHERE user_id=?", (user_id,)).fetchone()
        if not target:
            abort(404)
        if target["role"] == "supervisor" and con.execute(
            """
            SELECT COUNT(*)
            FROM users
            WHERE role = 'supervisor'
              AND account_status = 'active'
            """
        ).fetchone()[0] <= 1:
            flash("At least one active supervisor must remain.", "error")
        else:
            con.execute("UPDATE users SET account_status='inactive' WHERE user_id=?", (user_id,))
            audit(con, g.current_user["user_id"], "USER_DEACTIVATED", target["email"])
            con.commit()
            flash("Account deactivated.", "success")
    finally:
        con.close()
    return redirect(url_for("users"))


# ------------------------------------------------------------
# DELETE AN INACTIVE USER ONLY WHEN NO SOC HISTORY DEPENDS ON IT
# ------------------------------------------------------------

# ==================================================
# 32. Delete an inactive account only if no SOC history depends on it
# ==================================================

@app.route("/users/<int:user_id>/delete", methods=["POST"])
@supervisor_required
def delete_user(user_id):
    """Permanently delete an inactive account only when no historical records depend on it."""
    require_csrf()

    if user_id == g.current_user["user_id"]:
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("users"))

    con = get_connection()
    try:
        target = con.execute(
            "SELECT user_id, full_name, email, role, account_status FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if not target:
            abort(404)

        if target["account_status"] != "inactive":
            flash("Deactivate this account before deleting it.", "error")
            return redirect(url_for("users"))

        # Preserve audit, alert, incident, and investigation history. If any record
        # refers to this employee, keep the account as an inactive historical record.
        references = {
            "team membership": ("team_members", "user_id"),
            "alert assignments": ("alert_assignments", "assigned_to_user_id"),
            "assignment history (assigner)": ("alert_assignments", "assigned_by_user_id"),
            "escalation history": ("alert_escalations", "escalated_by_user_id"),
            "investigation notes": ("investigation_notes", "user_id"),
            "audit history": ("audit_logs", "actor_user_id"),
            "response-action history": ("response_actions", "requested_by_user_id"),
            "L2 feedback history": ("l2_feedback", "user_id"),
        }
        used_in = []
        for label, (table, column) in references.items():
            count = con.execute(
                f"SELECT COUNT(*) FROM {table} WHERE {column} = ?",
                (user_id,),
            ).fetchone()[0]
            if count:
                used_in.append(label)

        if used_in:
            flash(
                "This inactive account has historical records and cannot be permanently deleted. "
                "It will remain inactive to preserve SOC history (" + ", ".join(used_in) + ").",
                "error",
            )
            return redirect(url_for("users"))

        # Remove non-historical account links, then delete the now-unreferenced user.
        con.execute("DELETE FROM team_members WHERE user_id = ?", (user_id,))
        con.execute("DELETE FROM push_subscriptions WHERE user_id = ?", (user_id,))
        audit(
            con,
            g.current_user["user_id"],
            "USER_DELETED",
            f"Deleted inactive account {target['email']} (user #{user_id})",
        )
        con.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
        con.commit()
        flash(f"Inactive account for {target['full_name']} was permanently deleted.", "success")
    except sqlite3.IntegrityError:
        con.rollback()
        flash(
            "This account is still linked to SOC records and cannot be deleted. "
            "Keep it inactive to preserve the history.",
            "error",
        )
    finally:
        con.close()
    return redirect(url_for("users"))



# ------------------------------------------------------------
# RESET AN EMPLOYEE PASSWORD AND REQUIRE A NEW ONE AT NEXT LOGIN
# ------------------------------------------------------------

# ==================================================
# 33. Give an employee a temporary password and require a new one at next login
# ==================================================

@app.route("/users/<int:user_id>/reset-password", methods=["POST"])
@supervisor_required
def reset_user_password(user_id):
    require_csrf()

    if user_id == g.current_user["user_id"]:
        flash("You cannot reset your own password here.", "error")
        return redirect(url_for("users"))

    con = get_connection()
    try:
        target = con.execute(
            "SELECT * FROM users WHERE user_id = ?",
            (user_id,)
        ).fetchone()

        if not target:
            abort(404)

        if target["account_status"] != "active":
            flash("You cannot reset the password of an inactive account.", "error")
            return redirect(url_for("users"))

        temp = temporary_password()

        con.execute("""
            UPDATE users
            SET password_hash = ?, must_change_password = 1
            WHERE user_id = ?
        """, (generate_password_hash(temp), user_id))

        audit(
            con,
            g.current_user["user_id"],
            "USER_PASSWORD_RESET",
            f"Password reset for user #{user_id}"
        )
        con.commit()

        teams = con.execute(
            "SELECT * FROM teams ORDER BY team_id"
        ).fetchall()

        employees = con.execute("""
            SELECT u.*, GROUP_CONCAT(t.team_name, ', ') AS team_names
            FROM users u
            LEFT JOIN team_members tm ON tm.user_id = u.user_id
            LEFT JOIN teams t ON t.team_id = tm.team_id
            GROUP BY u.user_id
            ORDER BY u.user_id DESC
        """).fetchall()

        flash(
            f"Password reset successfully for {target['full_name']}.",
            "success"
        )

        return render_template(
            "users.html",
            teams=teams,
            employees=employees,
            temporary_password=temp
        )

    finally:
        con.close()


# ------------------------------------------------------------
# BUILD THE ALERT FILTER FOR EACH USER ROLE AND TEAM
# ------------------------------------------------------------

# ============================================================
# ALERT VISIBILITY AND ALERT QUEUE
# ROLE-BASED ALERT ACCESS AND ALERT LISTING
# ============================================================

# ==================================================
# 34. Decide which alerts each role and team is allowed to see
# ==================================================

def alert_visibility_sql(con, user):
    if user["role"] == "supervisor":
        return "", ()
    team = get_role_team(con, user["user_id"])
    if team == "SOC Analyst L1":
        return (
            """
            AND a.status IN ('New', 'In Progress')
            AND NOT EXISTS (
                SELECT 1
                FROM alert_escalations e
                WHERE e.alert_id = a.alert_id
            )
            """,
            (),
        )
    if team == "SOC Analyst L2":
        return (
            """
            AND (
                a.status IN ('Escalated', 'Resolved')
                OR (
                    a.status = 'In Progress'
                    AND EXISTS (
                        SELECT 1
                        FROM alert_escalations e
                        WHERE e.alert_id = a.alert_id
                    )
                )
                OR EXISTS (
                    SELECT 1
                    FROM alert_assignments aa
                    WHERE aa.alert_id = a.alert_id
                      AND aa.assigned_to_user_id = ?
                      AND aa.assignment_status = 'Active'
                )
            )
            """,
            (user["user_id"],),
        )
    return " AND 1=0", ()


# ------------------------------------------------------------
# LOAD THE ALERT QUEUE AND TEAM-SPECIFIC HISTORY
# ------------------------------------------------------------

# ==================================================
# 35. Show the alert list for the logged-in user
# ==================================================

# ============================================================
# WAZUH INDEXER INTEGRATION
# Retrieve real Wazuh alerts and import them into the SOC database.
# Configure WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, and
# WAZUH_INDEXER_PASSWORD in the project's .env file.
# ============================================================

def wazuh_severity(rule_level):
    """Map Wazuh rule levels to the SOC dashboard's four severity labels."""
    try:
        level = int(rule_level or 0)
    except (TypeError, ValueError):
        level = 0
    if level >= 12:
        return "Critical"
    if level >= 10:
        return "High"
    if level >= 7:
        return "Medium"
    return "Low"


def fetch_wazuh_alerts(size=1000):
    """Fetch recent Windows alerts plus a separate Sysmon result set.

    CIS/SCA benchmark findings can be very numerous. A single newest-first
    query may therefore fill its result limit before older Sysmon detections
    are reached. This function fetches both the newest general alerts and a
    dedicated Sysmon set, then merges them by Wazuh document ID.
    """
    base_url = os.environ.get("WAZUH_INDEXER_URL", "").strip().rstrip("/")
    username = os.environ.get("WAZUH_INDEXER_USER", "").strip()
    password = os.environ.get("WAZUH_INDEXER_PASSWORD", "")
    index_pattern = os.environ.get("WAZUH_INDEXER_INDEX", "wazuh-alerts-4.x-*").strip()
    agent_name = os.environ.get("WAZUH_AGENT_NAME", "Windows11-SOC").strip()

    if not base_url or not username or not password:
        raise RuntimeError(
            "Wazuh settings are missing. Set WAZUH_INDEXER_URL, "
            "WAZUH_INDEXER_USER, and WAZUH_INDEXER_PASSWORD in .env."
        )
    if not base_url.startswith("https://"):
        raise RuntimeError("WAZUH_INDEXER_URL must use HTTPS.")

    agent_filter = ([{"match_phrase": {"agent.name": agent_name}}] if agent_name else [])
    general_query = {"bool": {"filter": agent_filter}} if agent_filter else {"match_all": {}}
    sysmon_filters = list(agent_filter)
    sysmon_filters.append({"term": {"rule.groups": "sysmon"}})
    sysmon_query = {"bool": {"filter": sysmon_filters}}

    ca_cert = os.environ.get("WAZUH_CA_CERT", "").strip()
    verify_ssl = os.environ.get("WAZUH_VERIFY_SSL", "1").strip() != "0"
    if ca_cert:
        context = ssl.create_default_context(cafile=ca_cert)
    elif verify_ssl:
        context = ssl.create_default_context()
    else:
        context = ssl._create_unverified_context()

    auth = __import__("base64").b64encode(
        f"{username}:{password}".encode("utf-8")
    ).decode("ascii")

    def run_search(wazuh_query):
        query = {
            "size": max(1, min(int(size), 1000)),
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": wazuh_query,
        }
        req = urllib.request.Request(
            f"{base_url}/{index_pattern}/_search",
            data=json.dumps(query).encode("utf-8"),
            headers={
                "Authorization": f"Basic {auth}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20, context=context) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(
                f"Wazuh Indexer returned HTTP {error.code}: {detail}"
            ) from error
        except urllib.error.URLError as error:
            raise RuntimeError(
                f"Could not connect to Wazuh Indexer: {error.reason}"
            ) from error
        return payload.get("hits", {}).get("hits", [])

    # General Windows events preserve CIS/SCA findings. The second query
    # ensures Sysmon detections are included even when CIS alerts are numerous.
    combined = {}
    for hit in run_search(general_query) + run_search(sysmon_query):
        document_id = hit.get("_id")
        if document_id:
            combined[document_id] = hit

    return sorted(
        combined.values(),
        key=lambda item: (item.get("_source") or {}).get("timestamp", ""),
        reverse=True,
    )


def import_wazuh_alerts(size=1000):
    """Import Wazuh events once; external_event_id prevents duplicate records."""
    hits = fetch_wazuh_alerts(size=size)
    con = get_connection()
    imported = 0
    skipped = 0
    try:
        # The column already exists in the supplied database schema. The
        # partial unique index also protects against concurrent sync requests.
        # Preserve the complete original Wazuh event for investigation.
        alert_columns = {
            row["name"] for row in con.execute("PRAGMA table_info(alerts)")
        }
        if "wazuh_details" not in alert_columns:
            con.execute("ALTER TABLE alerts ADD COLUMN wazuh_details TEXT")

        con.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS ux_alerts_external_event_id
            ON alerts(external_event_id)
            WHERE external_event_id IS NOT NULL AND external_event_id != ''
        """)

        for hit in hits:
            event_id = str(hit.get("_id") or "").strip()
            source = hit.get("_source") or {}
            rule = source.get("rule") or {}
            agent = source.get("agent") or {}
            if not event_id:
                skipped += 1
                continue

            description = str(rule.get("description") or "Wazuh security event").strip()
            agent_name = str(agent.get("name") or "Unknown agent").strip()
            # Store only an event's actual source IP, never the Wazuh agent IP.
            # Endpoint events such as Sysmon process creation may have no source IP.
            event_data = source.get("data") or {}
            event_source = source.get("source") or {}
            event_network = source.get("network") or {}
            win_data = event_data.get("win") or {}
            win_eventdata = win_data.get("eventdata") or {}
            candidate_ips = (
                win_eventdata.get("sourceIp"),
                event_data.get("srcip"),
                event_data.get("src_ip"),
                event_source.get("ip"),
                event_network.get("src_ip"),
                source.get("srcip"),
            )
            event_source_ip = None
            for candidate_ip in candidate_ips:
                if candidate_ip:
                    try:
                        event_source_ip = str(
                            ipaddress.ip_address(str(candidate_ip).strip())
                        )
                        break
                    except ValueError:
                        continue

            event_time = source.get("timestamp") or now()
            rule_id = str(rule.get("id") or "unknown")
            rule_level = rule.get("level", 0)
            event_id_windows = ((source.get("data") or {}).get("win") or {}).get("system") or {}
            windows_event_id = event_id_windows.get("eventID")
            event_name = f"{description} — {agent_name}"
            details = f"Wazuh rule {rule_id}, level {rule_level}"
            if windows_event_id is not None:
                details += f", Windows Event ID {windows_event_id}"

            raw_details = json.dumps(source, ensure_ascii=False, separators=(",", ":"))
            cur = con.execute("""
                INSERT OR IGNORE INTO alerts(
                    alert_name, severity, source_ip, status, source,
                    external_event_id, created_at, wazuh_details
                ) VALUES (?, ?, ?, 'New', 'Wazuh', ?, ?, ?)
            """, (
                event_name[:250],
                wazuh_severity(rule_level),
                event_source_ip,
                event_id,
                event_time,
                raw_details,
            ))
            if cur.rowcount == 1:
                imported += 1
            else:
                # Backfill details for alerts imported before this enhancement.
                con.execute("""
                    UPDATE alerts
                    SET source_ip = CASE
                            WHEN source_ip IS NULL OR TRIM(source_ip) = ''
                            THEN ? ELSE source_ip
                        END,
                        wazuh_details = CASE
                            WHEN wazuh_details IS NULL OR wazuh_details = ''
                            THEN ? ELSE wazuh_details
                        END
                    WHERE external_event_id = ?
                      AND (
                          source_ip IS NULL OR TRIM(source_ip) = ''
                          OR wazuh_details IS NULL OR wazuh_details = ''
                      )
                """, (event_source_ip, raw_details, event_id))
                skipped += 1

        if imported:
            audit(con, None, "WAZUH_ALERTS_IMPORTED", f"Imported {imported} new Wazuh alert(s)")
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

    return {"fetched": len(hits), "imported": imported, "skipped": skipped}


def automatic_wazuh_sync_loop():
    """Periodically import new Wazuh alerts without user interaction."""
    app.logger.info(
        "Automatic Wazuh synchronization started (every %s seconds).",
        WAZUH_SYNC_INTERVAL_SECONDS,
    )

    # Perform a first sync shortly after Flask starts, then repeat at the interval.
    while True:
        if WAZUH_SYNC_LOCK.acquire(blocking=False):
            try:
                result = import_wazuh_alerts(size=1000)
                app.logger.info(
                    "Automatic Wazuh sync complete: fetched=%s, imported=%s, skipped=%s.",
                    result["fetched"], result["imported"], result["skipped"],
                )
            except Exception:
                app.logger.exception("Automatic Wazuh synchronization failed; it will retry.")
            finally:
                WAZUH_SYNC_LOCK.release()
        else:
            app.logger.warning("Wazuh sync skipped because another sync is still running.")

        time.sleep(WAZUH_SYNC_INTERVAL_SECONDS)


def start_automatic_wazuh_sync():
    """Start one daemon worker in this Flask process."""
    worker = threading.Thread(
        target=automatic_wazuh_sync_loop,
        name="wazuh-auto-sync",
        daemon=True,
    )
    worker.start()
    return worker


@app.route("/alerts")
@login_required
def alerts():
    con = get_connection()
    try:
        team = get_role_team(con, g.current_user["user_id"])
        sql_filter, params = alert_visibility_sql(con, g.current_user)
        rows = con.execute(f"""
            SELECT a.*,
                   aa.assigned_to_user_id,
                   owner.full_name AS owner_name,
                   (SELECT COUNT(*) FROM investigation_notes n WHERE n.alert_id=a.alert_id) AS note_count,
                   (SELECT MAX(e.created_at) FROM alert_escalations e WHERE e.alert_id=a.alert_id) AS escalated_at
            FROM alerts a
            LEFT JOIN alert_assignments aa ON aa.alert_id=a.alert_id AND aa.assignment_status='Active'
            LEFT JOIN users owner ON owner.user_id=aa.assigned_to_user_id
            WHERE 1=1 {sql_filter}
            ORDER BY a.alert_id DESC
        """, params).fetchall()

        # Keep a separate read-only history of alerts this L1 analyst escalated.
        # These alerts stay out of the active L1 queue but remain reviewable.
        escalated_alerts = []
        if team == "SOC Analyst L1":
            escalated_alerts = con.execute("""
                SELECT
                    a.alert_id,
                    a.alert_name,
                    a.severity,
                    a.status,
                    a.source_ip,
                    a.source,
                    MAX(e.created_at) AS escalated_at,
                    (
                        SELECT u.full_name
                        FROM alert_assignments active_assignment
                        JOIN users u
                          ON u.user_id = active_assignment.assigned_to_user_id
                        WHERE active_assignment.alert_id = a.alert_id
                          AND active_assignment.assignment_status = 'Active'
                        LIMIT 1
                    ) AS owner_name
                FROM alert_escalations e
                JOIN alerts a ON a.alert_id = e.alert_id
                WHERE e.escalated_by_user_id = ?
                GROUP BY a.alert_id
                ORDER BY MAX(e.created_at) DESC, a.alert_id DESC
            """, (g.current_user["user_id"],)).fetchall()

        teams = (
            con.execute(
                "SELECT * FROM teams ORDER BY team_id"
            ).fetchall()
            if g.current_user["role"] == "supervisor"
            else []
        )
        analysts = con.execute("""
            SELECT u.user_id,u.full_name,t.team_name FROM users u
            JOIN team_members tm ON tm.user_id=u.user_id JOIN teams t ON t.team_id=tm.team_id
            WHERE u.account_status='active' ORDER BY u.full_name
        """).fetchall() if g.current_user["role"] == "supervisor" else []
        # Developer-controlled dashboard refresh interval (seconds).
        refresh_seconds = DASHBOARD_REFRESH_SECONDS
        alert_state = json.dumps([
            {
                "id": row["alert_id"],
                "name": row["alert_name"],
                "severity": row["severity"],
                "status": row["status"],
                "source_ip": row["source_ip"],
                "source": row["source"],
                "created_at": row["created_at"],
                "owner": row["owner_name"],
            }
            for row in rows
        ])
    finally:
        con.close()

    return render_template(
        "alerts.html",
        alerts=rows,
        escalated_alerts=escalated_alerts,
        team=team,
        teams=teams,
        analysts=analysts,
        refresh_seconds=refresh_seconds,
        alert_state=alert_state,
    )


# ------------------------------------------------------------
# CHECK WHETHER THE CURRENT USER MAY OPEN AN ALERT
# ------------------------------------------------------------

# ============================================================
# ALERT INVESTIGATION WORKFLOW
# ALERT DETAILS, CLAIMING, INVESTIGATION, NOTES, AND L1-TO-L2 HANDOFF
# ============================================================

# ==================================================
# 36. Check whether this user is allowed to open this alert
# ==================================================

def can_access_alert(con, alert_id, user):
    alert = con.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
    if not alert:
        abort(404)
    if user["role"] == "supervisor":
        return alert
    team = get_role_team(con, user["user_id"])
    if team == "SOC Analyst L1" and alert["status"] in ("New", "In Progress", "Escalated", "Resolved", "Closed"):
        return alert
    if team == "SOC Analyst L2":
        if alert["status"] in ("Escalated", "In Progress", "Resolved", "Closed"):
            return alert

        assigned = con.execute(
            """
            SELECT 1
            FROM alert_assignments
            WHERE alert_id = ?
              AND assigned_to_user_id = ?
              AND assignment_status = 'Active'
            """,
            (alert_id, user["user_id"]),
        ).fetchone()
        if assigned:
            return alert
    abort(403)



# ------------------------------------------------------------
# LOAD ALERT DETAILS, ASSIGNMENT, NOTES, AND TIMELINE
# ------------------------------------------------------------

# ==================================================
# 37. Show one alert, its owner, notes, and history
# ==================================================

@app.route("/alerts/<int:alert_id>")
@login_required
def alert_detail(alert_id):
    con = get_connection()
    try:
        alert = can_access_alert(con, alert_id, g.current_user)
        alert = dict(alert)
        wazuh_event = {}
        if alert.get("wazuh_details"):
            try:
                parsed_event = json.loads(alert["wazuh_details"])
                if isinstance(parsed_event, dict):
                    wazuh_event = parsed_event
            except (TypeError, ValueError):
                wazuh_event = {}
        assignment = con.execute("""
            SELECT aa.*, u.full_name AS owner_name
            FROM alert_assignments aa
            JOIN users u ON u.user_id = aa.assigned_to_user_id
            WHERE aa.alert_id = ? AND aa.assignment_status = 'Active'
        """, (alert_id,)).fetchone()

        notes = con.execute("""
            SELECT n.*, u.full_name
            FROM investigation_notes n
            JOIN users u ON u.user_id = n.user_id
            WHERE n.alert_id = ?
            ORDER BY n.note_id DESC
        """, (alert_id,)).fetchall()

        history = con.execute("""
            SELECT e.*, u.full_name AS actor_name, t.team_name
            FROM alert_escalations e
            JOIN users u ON u.user_id = e.escalated_by_user_id
            JOIN teams t ON t.team_id = e.escalated_to_team_id
            WHERE e.alert_id = ?
            ORDER BY e.escalation_id DESC
        """, (alert_id,)).fetchall()

        # Decode escalation handoff data for display in the template.
        formatted_history = []
        for history_item in history:
            item = dict(history_item)
            raw_handoff = item.get("handoff_json")
            handoff_data = {}
            if raw_handoff:
                try:
                    handoff_data = json.loads(raw_handoff) if isinstance(raw_handoff, str) else raw_handoff
                    for _ in range(2):
                        if isinstance(handoff_data, str):
                            handoff_data = json.loads(handoff_data)
                        else:
                            break
                    if not isinstance(handoff_data, dict):
                        handoff_data = {}
                except (TypeError, ValueError):
                    handoff_data = {}
            item["handoff_data"] = handoff_data
            formatted_history.append(item)
        history = formatted_history

        team = get_role_team(con, g.current_user["user_id"])
        l2_feedback_rows = con.execute("""
            SELECT f.*, u.full_name AS actor_name
            FROM l2_feedback f
            JOIN users u ON u.user_id = f.user_id
            WHERE f.alert_id = ?
            ORDER BY f.feedback_id DESC
        """, (alert_id,)).fetchall()

        timeline = [{
            "timestamp": alert["created_at"],
            "title": "Alert created",
            "detail": f"{alert['alert_name']} entered the SOC queue.",
            "kind": "created",
        }]

        assignment_events = con.execute("""
            SELECT aa.assigned_at, aa.assignment_status,
                   u.full_name AS analyst_name, t.team_name
            FROM alert_assignments aa
            JOIN users u ON u.user_id = aa.assigned_to_user_id
            LEFT JOIN team_members tm ON tm.user_id = u.user_id
            LEFT JOIN teams t ON t.team_id = tm.team_id
            WHERE aa.alert_id = ?
            ORDER BY aa.assigned_at ASC
        """, (alert_id,)).fetchall()
        for row in assignment_events:
            team_name = row["team_name"] or "SOC analyst"
            timeline.append({
                "timestamp": row["assigned_at"],
                "title": f"Claimed by {team_name}",
                "detail": f"{row['analyst_name']} · {row['assignment_status']}",
                "kind": "assignment",
            })

        for row in notes:
            timeline.append({
                "timestamp": row["created_at"],
                "title": "Investigation note added",
                "detail": f"{row['full_name']} recorded an investigation note.",
                "kind": "note",
            })

        for row in history:
            timeline.append({
                "timestamp": row["created_at"],
                "title": "Escalated to SOC Analyst L2",
                "detail": f"Escalated by {row['actor_name']}: {row['escalation_reason']}",
                "kind": "escalation",
            })

        for row in l2_feedback_rows:
            timeline.append({
                "timestamp": row["created_at"],
                "title": f"L2 feedback recorded: {row['category']}",
                "detail": f"{row['actor_name']} submitted L2 investigation feedback.",
                "kind": "feedback",
            })

        if alert["status"] == "Resolved" and l2_feedback_rows:
            resolved_feedback = max(l2_feedback_rows, key=lambda item: item["created_at"] or "")
            timeline.append({
                "timestamp": resolved_feedback["created_at"],
                "title": "Alert resolved",
                "detail": "L2 marked the alert as resolved.",
                "kind": "resolved",
            })

        timeline.sort(key=lambda item: item["timestamp"] or "")

        analysts = con.execute("""
            SELECT u.user_id, u.full_name, t.team_name
            FROM users u
            JOIN team_members tm ON tm.user_id = u.user_id
            JOIN teams t ON t.team_id = tm.team_id
            WHERE u.role = 'analyst' AND u.account_status = 'active'
            ORDER BY u.full_name
        """).fetchall() if g.current_user["role"] == "supervisor" else []
    finally:
        con.close()

    return render_template(
        "alert_detail.html",
        alert=alert,
        wazuh_event=wazuh_event,
        assignment=assignment,
        notes=notes,
        history=history,
        team=team,
        feedback=l2_feedback_rows,
        timeline=timeline,
        analysts=analysts,
    )



# ------------------------------------------------------------
# LET AN ANALYST CLAIM AN AVAILABLE ALERT
# ------------------------------------------------------------

# ==================================================
# 38. Let an L1 analyst take an alert that has no owner
# ==================================================

@app.route("/alerts/<int:alert_id>/claim", methods=["POST"])
@login_required
def claim_alert(alert_id):
    require_csrf()
    con = get_connection()
    try:
        alert = can_access_alert(con, alert_id, g.current_user)
        team = get_role_team(con, g.current_user["user_id"])
        if team not in ("SOC Analyst L1", "SOC Analyst L2"):
            abort(403)
        if team == "SOC Analyst L1" and alert["status"] not in ("New", "In Progress"):
            abort(409)
        if team == "SOC Analyst L2" and alert["status"] != "Escalated":
            abort(409)

        try:
            con.execute("""
                INSERT INTO alert_assignments(
                    alert_id, assigned_to_user_id, assigned_by_user_id,
                    assigned_at, assignment_status
                )
                VALUES(?,?,?,?, 'Active')
            """, (
                alert_id,
                g.current_user["user_id"],
                g.current_user["user_id"],
                now(),
            ))
            con.execute(
                "UPDATE alerts SET status='In Progress' WHERE alert_id=?",
                (alert_id,),
            )
            audit(
                con,
                g.current_user["user_id"],
                "ALERT_CLAIMED",
                f"Alert #{alert_id} claimed by {team}",
            )
            con.commit()
            flash("Alert claimed successfully.", "success")
        except sqlite3.IntegrityError:
            con.rollback()
            flash("Another analyst already owns this alert. Refresh the page.", "error")
    finally:
        con.close()

    return redirect(url_for("alert_detail", alert_id=alert_id))



# ------------------------------------------------------------
# LET THE ASSIGNED L1 ANALYST START AN AUTO-ASSIGNED ALERT
# ------------------------------------------------------------

# ==================================================
# 39. Record that the analyst has started working on the alert
# ==================================================

@app.route("/alerts/<int:alert_id>/start", methods=["POST"])
@login_required
def start_alert_investigation(alert_id):
    """Allow the assigned L1 or L2 analyst to start an alert investigation."""
    require_csrf()
    con = get_connection()
    try:
        alert = can_access_alert(con, alert_id, g.current_user)
        team = get_role_team(con, g.current_user["user_id"])

        if team not in ("SOC Analyst L1", "SOC Analyst L2"):
            abort(403)

        owner = con.execute("""
            SELECT assigned_to_user_id
            FROM alert_assignments
            WHERE alert_id = ? AND assignment_status = 'Active'
        """, (alert_id,)).fetchone()

        # Only the analyst who currently owns the alert may start it.
        if not owner or owner["assigned_to_user_id"] != g.current_user["user_id"]:
            abort(403)

        if alert["status"] != "New":
            flash("This alert has already been started or its status has changed.", "info")
        else:
            con.execute(
                "UPDATE alerts SET status='In Progress' WHERE alert_id=?",
                (alert_id,),
            )
            audit(
                con,
                g.current_user["user_id"],
                "ALERT_STARTED",
                f"Alert #{alert_id} investigation started by {team}",
            )
            con.commit()
            flash("Investigation started. The alert is now In Progress.", "success")
    finally:
        con.close()

    return redirect(url_for("alert_detail", alert_id=alert_id))


# ------------------------------------------------------------
# SAVE A NOTE TO AN ALERT INVESTIGATION
# ------------------------------------------------------------

# ==================================================
# 40. Save a note written by an analyst during the investigation
# ==================================================

@app.route("/alerts/<int:alert_id>/notes", methods=["POST"])
@login_required
def add_note(alert_id):
    require_csrf()
    note = request.form.get("note_text", "").strip()
    if not note:
        flash("Investigation note cannot be empty.", "error")
        return redirect(url_for("alert_detail", alert_id=alert_id))
    con = get_connection()
    try:
        can_access_alert(con, alert_id, g.current_user)
        owner = con.execute(
            """
            SELECT assigned_to_user_id
            FROM alert_assignments
            WHERE alert_id = ?
              AND assignment_status = 'Active'
            """,
            (alert_id,),
        ).fetchone()
        if (
            g.current_user["role"] != "supervisor"
            and (
                not owner
                or owner["assigned_to_user_id"] != g.current_user["user_id"]
            )
        ):
            abort(403)
        con.execute(
            "INSERT INTO investigation_notes(alert_id,user_id,note_text,created_at) VALUES(?,?,?,?)",
            (alert_id, g.current_user["user_id"], note, now()),
        )
        audit(
            con,
            g.current_user["user_id"],
            "INVESTIGATION_NOTE_ADDED",
            f"Alert #{alert_id}",
        )
        con.commit()
        flash("Investigation note saved.", "success")
    finally:
        con.close()
    return redirect(url_for("alert_detail", alert_id=alert_id))



# ------------------------------------------------------------
# HAND OFF AN L1 ALERT TO THE L2 TEAM
# ------------------------------------------------------------

# ==================================================
# 41. Send an alert from the L1 team to the L2 team
# ==================================================

@app.route("/alerts/<int:alert_id>/escalate", methods=["POST"])
@login_required
def escalate_alert(alert_id):
    require_csrf()
    con = get_connection()
    try:
        alert = can_access_alert(con, alert_id, g.current_user)
        if get_role_team(con, g.current_user["user_id"]) != "SOC Analyst L1":
            abort(403)
        owner = con.execute(
            """
            SELECT assigned_to_user_id
            FROM alert_assignments
            WHERE alert_id = ?
              AND assignment_status = 'Active'
            """,
            (alert_id,),
        ).fetchone()
        if not owner or owner["assigned_to_user_id"] != g.current_user["user_id"]:
            flash("Claim the alert before escalating it.", "error")
            return redirect(url_for("alert_detail", alert_id=alert_id))
        handoff = {
            "summary": request.form.get("summary", "").strip(),
            "evidence": request.form.get("evidence", "").strip(),
            "affected_assets": request.form.get("affected_assets", "").strip(),
            "actions_taken": request.form.get("actions_taken", "").strip(),
            "recommended_action": request.form.get("recommended_action", "").strip(),
            "reason": request.form.get("reason", "").strip(),
            "severity": request.form.get("severity", alert["severity"]),
        }
        if handoff["severity"] not in ("Critical", "High", "Medium", "Low"):
            abort(400)
        if not all(handoff[k] for k in ("summary", "reason", "recommended_action")):
            flash("Complete the summary, escalation reason and recommended action.", "error")
            return redirect(url_for("alert_detail", alert_id=alert_id))
        l2 = con.execute(
            "SELECT team_id FROM teams WHERE team_name='SOC Analyst L2'"
        ).fetchone()
        if not l2:
            flash("SOC Analyst L2 team was not found.", "error")
            return redirect(url_for("alert_detail", alert_id=alert_id))
        con.execute(
            """
            INSERT INTO alert_escalations(
                alert_id, escalated_by_user_id, escalated_to_team_id,
                escalation_reason, handoff_json, created_at, l2_sla_started_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                g.current_user["user_id"],
                l2["team_id"],
                handoff["reason"],
                json.dumps(handoff),
                now(),
                now(),
            ),
        )
        con.execute(
            "UPDATE alerts SET status='Escalated', severity=? WHERE alert_id=?",
            (handoff["severity"], alert_id),
        )
        con.execute(
            """
            UPDATE alert_assignments
            SET assignment_status='Completed'
            WHERE alert_id=? AND assignment_status='Active'
            """,
            (alert_id,),
        )
        audit(
            con,
            g.current_user["user_id"],
            "ALERT_ESCALATED_TO_L2",
            f"Alert #{alert_id}; severity={handoff['severity']}",
        )
        con.commit()
        try:
            recipients = [r["email"] for r in con.execute(
                """
                SELECT u.email
                FROM users u
                JOIN team_members tm ON tm.user_id=u.user_id
                JOIN teams t ON t.team_id=tm.team_id
                WHERE t.team_name='SOC Analyst L2'
                  AND u.account_status='active'
                """
            ).fetchall()]
            notify(
                f"[SOC] Alert #{alert_id} escalated to L2",
                json.dumps(handoff, indent=2),
                recipients,
            )
        except Exception:
            app.logger.exception("L2 notification failed")
        flash(
            "Alert escalated to the shared L2 queue. L2 ownership is now unassigned.",
            "success",
        )
    finally:
        con.close()
    return redirect(url_for("alerts"))



# ------------------------------------------------------------
# CREATE A TEST ALERT FOR DEMONSTRATION
# ------------------------------------------------------------

# ==================================================
# 42. Add a sample alert for testing the system
# ==================================================

@app.route("/alerts/create-test", methods=["POST"])
@supervisor_required
def create_test_alert():
    push_debug("CREATE TEST ALERT ROUTE REACHED")
    app.logger.warning("TEST ALERT ROUTE REACHED")
    print("DEBUG: CREATE TEST ALERT ROUTE ENTERED", flush=True)

    require_csrf()
    con = get_connection()

    try:
        name = request.form.get("alert_name", "").strip()
        severity = request.form.get("severity", "Medium")

        if not name or severity not in ("Critical", "High", "Medium", "Low"):
            flash("Enter an alert name and valid severity.", "error")
        else:
            cur = con.execute("""
                INSERT INTO alerts(
                    alert_name, severity, source_ip, status, source, created_at
                )
                VALUES(?,?,?,'New','Manual test',?)
            """, (
                name,
                severity,
                request.form.get("source_ip", "").strip(),
                now()
            ))

            audit(
                con,
                g.current_user["user_id"],
                "TEST_ALERT_CREATED",
                f"Alert #{cur.lastrowid}"
            )

            con.commit()

            try:
                notify(
                    f"[SOC] New {severity} alert",
                    f"{name}\\nAlert ID: {cur.lastrowid}"
                )
            except Exception:
                app.logger.exception("SMTP notification failed")

            try:
                push_debug("ABOUT TO CALL send_browser_push")
                app.logger.warning("PUSH DEBUG: Calling send_browser_push")

                send_browser_push(
                    title=f"[SOC] New {severity} alert",
                    body=f"{name} (Alert ID: {cur.lastrowid})",
                    url="/alerts",
                )

                push_debug("send_browser_push FINISHED")
                app.logger.warning("PUSH DEBUG: send_browser_push returned")

            except Exception as error:
                push_debug(f"send_browser_push RAISED: {type(error).__name__}")
                app.logger.exception("Browser push notification failed")

            flash("Test alert created in the L1 queue.", "success")

    finally:
        con.close()

    return redirect(url_for("alerts"))


# ------------------------------------------------------------
# SAVE L2 INVESTIGATION FEEDBACK
# ------------------------------------------------------------

# ==================================================
# 43. Let the L2 analyst record the result of their investigation
# ==================================================

@app.route("/alerts/<int:alert_id>/feedback", methods=["POST"])
@login_required
def l2_feedback(alert_id):
    require_csrf()
    con = get_connection()
    try:
        alert = can_access_alert(con, alert_id, g.current_user)
        if get_role_team(con, g.current_user["user_id"]) != "SOC Analyst L2":
            abort(403)
        owner = con.execute(
            """
            SELECT assigned_to_user_id
            FROM alert_assignments
            WHERE alert_id = ?
              AND assignment_status = 'Active'
            """,
            (alert_id,),
        ).fetchone()
        if not owner or owner["assigned_to_user_id"] != g.current_user["user_id"]:
            abort(403)
        category = request.form.get("category", "")
        if category not in ("True Positive", "False Positive", "Tuning Suggestion"):
            abort(400)
        feedback = request.form.get("feedback", "").strip()
        con.execute("""
            INSERT INTO l2_feedback(alert_id,user_id,category,feedback,created_at)
            VALUES(?,?,?,?,?)
        """, (alert_id, g.current_user["user_id"], category, feedback, now()))
        if request.form.get("resolve") == "yes":
            con.execute("UPDATE alerts SET status='Resolved' WHERE alert_id=?", (alert_id,))
            con.execute(
            """
            UPDATE alert_assignments
            SET assignment_status = 'Completed'
            WHERE alert_id = ?
              AND assignment_status = 'Active'
            """,
            (alert_id,),
        )
            con.execute(
                """
                UPDATE alert_escalations
                SET l2_sla_stopped_at = ?
                WHERE alert_id = ?
                  AND l2_sla_stopped_at IS NULL
                """,
                (now(), alert_id),
            )
        audit(con, g.current_user["user_id"], "L2_FEEDBACK_RECORDED", f"Alert #{alert_id}: {category}")
        con.commit()
        flash("L2 feedback saved.", "success")
    finally:
        con.close()
    return redirect(url_for("alert_detail", alert_id=alert_id))


# ------------------------------------------------------------
# LET A SUPERVISOR REASSIGN AN ALERT
# ------------------------------------------------------------

# ==================================================
# 44. Let the Supervisor move an alert to another analyst
# ==================================================

@app.route("/alerts/<int:alert_id>/reassign", methods=["POST"])
@supervisor_required
def reassign_alert(alert_id):
    require_csrf()
    new_user = request.form.get("user_id", type=int)
    con = get_connection()
    try:
        can_access_alert(con, alert_id, g.current_user)
        target = con.execute("""
            SELECT u.user_id,t.team_name FROM users u
            JOIN team_members tm ON tm.user_id=u.user_id JOIN teams t ON t.team_id=tm.team_id
            WHERE u.user_id=? AND u.account_status='active'
        """, (new_user,)).fetchone()
        if not target or target["team_name"] not in ("SOC Analyst L1", "SOC Analyst L2"):
            flash("Choose an active L1 or L2 analyst.", "error")
        else:
            con.execute(
                """
                UPDATE alert_assignments
                SET assignment_status = 'Reassigned'
                WHERE alert_id = ?
                  AND assignment_status = 'Active'
                """,
                (alert_id,),
            )
            con.execute("""
                INSERT INTO alert_assignments(
                    alert_id,
                    assigned_to_user_id,
                    assigned_by_user_id,
                    assigned_at,
                    assignment_status
                )
                VALUES(?,?,?,?, 'Active')
            """, (alert_id, new_user, g.current_user["user_id"], now()))
            audit(
                con,
                g.current_user["user_id"],
                "ALERT_REASSIGNED",
                f"Alert #{alert_id} to user #{new_user}",
            )
            con.commit()
            flash("Alert reassigned.", "success")
    finally:
        con.close()
    return redirect(url_for("alert_detail", alert_id=alert_id))


# ------------------------------------------------------------
# DISPLAY THE SYSTEM AUDIT HISTORY
# ------------------------------------------------------------

# ============================================================
# REPORTING AND AUDIT
# AUDIT HISTORY, REPORT SUMMARIES, AND CSV EXPORT
# ============================================================

# ==================================================
# 45. Show the history of actions performed in the system
# ==================================================

@app.route("/audit")
@supervisor_required
def audit_page():
    # Read the filters from the URL.
    selected_user = request.args.get("user_id", "").strip()
    selected_action = request.args.get("action", "").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    con = get_connection()

    try:
        # Build SQL conditions safely using parameterized values.
        conditions = []
        params = []

        if selected_user.isdigit():
            conditions.append("a.actor_user_id = ?")
            params.append(int(selected_user))

        if selected_action:
            conditions.append("a.action = ?")
            params.append(selected_action)

        if date_from:
            conditions.append("date(a.created_at) >= date(?)")
            params.append(date_from)

        if date_to:
            conditions.append("date(a.created_at) <= date(?)")
            params.append(date_to)

        where_clause = (
            "WHERE " + " AND ".join(conditions)
            if conditions else ""
        )

        # Retrieve matching audit records.
        rows = con.execute(f"""
            SELECT a.*, u.full_name
            FROM audit_logs a
            LEFT JOIN users u ON u.user_id = a.actor_user_id
            {where_clause}
            ORDER BY a.log_id DESC
            LIMIT 500
        """, params).fetchall()

        # Include inactive employees so their historical actions remain searchable.
        users = con.execute("""
            SELECT user_id, full_name, account_status
            FROM users
            ORDER BY full_name
        """).fetchall()

        # Load action types currently recorded in the audit log.
        actions = con.execute("""
            SELECT DISTINCT action
            FROM audit_logs
            WHERE action IS NOT NULL AND action != ''
            ORDER BY action
        """).fetchall()

    finally:
        con.close()

    return render_template(
        "audit.html",
        logs=rows,
        users=users,
        actions=actions,
        selected_user=selected_user,
        selected_action=selected_action,
        date_from=date_from,
        date_to=date_to,
    )


# ------------------------------------------------------------
# CALCULATE REPORT SUMMARY DATA
# ------------------------------------------------------------

# ==================================================
# 46. Prepare the information shown on the reports page
# ==================================================

@app.route("/reports")
@login_required
def reports():
    con = get_connection()
    try:
        if g.current_user["role"] == "supervisor":
            summary = con.execute(
                """
                SELECT severity, status, COUNT(*) AS total
                FROM alerts
                GROUP BY severity, status
                ORDER BY severity, status
                """
            ).fetchall()
            sla = con.execute(
                """
                SELECT alert_id, created_at, l2_sla_started_at, l2_sla_stopped_at
                FROM alert_escalations
                ORDER BY escalation_id DESC
                LIMIT 100
                """
            ).fetchall()
        else:
            summary = con.execute("""SELECT a.severity,a.status,COUNT(*) AS total FROM alerts a
                JOIN alert_assignments aa ON aa.alert_id=a.alert_id
                WHERE aa.assigned_to_user_id=?
                GROUP BY a.severity, a.status
                ORDER BY a.severity, a.status
                """,
                (g.current_user["user_id"],),
            ).fetchall()
            sla = con.execute("""SELECT e.alert_id,e.created_at,e.l2_sla_started_at,e.l2_sla_stopped_at
                FROM alert_escalations e JOIN alert_assignments aa ON aa.alert_id=e.alert_id
                WHERE aa.assigned_to_user_id=?
                ORDER BY e.escalation_id DESC
                LIMIT 100
                """,
                (g.current_user["user_id"],),
            ).fetchall()
    finally:
        con.close()
    return render_template("reports.html", summary=summary, sla=sla)


# ------------------------------------------------------------
# EXPORT REPORT DATA AS A CSV FILE
# ------------------------------------------------------------

# ==================================================
# 47. Download report information as a CSV file
# ==================================================

@app.route("/reports/export.csv")
@supervisor_required
def export_reports():
    con = get_connection()
    try:
        rows = con.execute("""
            SELECT a.alert_id,a.alert_name,a.severity,a.status,a.source_ip,a.source,a.created_at,
                   e.created_at AS escalated_at,e.l2_sla_started_at,e.l2_sla_stopped_at
            FROM alerts a LEFT JOIN alert_escalations e ON e.alert_id=a.alert_id
            ORDER BY a.alert_id DESC
        """).fetchall()
    finally:
        con.close()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Alert ID",
        "Name",
        "Severity",
        "Status",
        "Source IP",
        "Source",
        "Created",
        "Escalated",
        "L2 SLA Started",
        "L2 SLA Stopped",
    ])
    writer.writerows([tuple(r) for r in rows])
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv"
    response.headers["Content-Disposition"] = "attachment; filename=soc-alert-report.csv"
    return response


# ---------------------------------------------------------------------------
# Additional storyboard modules: incidents, ML analysis, response, teams,
# settings, and live alert refresh.
# ---------------------------------------------------------------------------


# ------------------------------------------------------------
# GET ALERTS ASSOCIATED WITH AN ANALYST
# ------------------------------------------------------------

# ==================================================
# 48. Find the alerts connected to an analyst
# ==================================================

def analyst_alert_ids(con, user_id):
    return [row[0] for row in con.execute("""
        SELECT DISTINCT alert_id FROM alert_assignments
        WHERE assigned_to_user_id = ?
        UNION
        SELECT DISTINCT alert_id FROM investigation_notes
        WHERE user_id = ?
    """, (user_id, user_id)).fetchall()]


# ------------------------------------------------------------
# DISPLAY AND CREATE INCIDENT RECORDS
# ------------------------------------------------------------

# ============================================================
# INCIDENT MANAGEMENT AND RESPONSE
# INCIDENT RECORDS, STATUS CHANGES, AND RESPONSE REQUESTS
# ============================================================

# ==================================================
# 49. Show and create security incidents
# ==================================================

@app.route("/incidents", methods=["GET", "POST"])
@login_required
def incidents():
    con = get_connection()
    try:
        if request.method == "POST":
            require_csrf()
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            severity = request.form.get("severity", "Medium")
            alert_id = request.form.get("alert_id", type=int)
            if not title or severity not in ("Critical", "High", "Medium", "Low"):
                flash("Enter an incident title and valid severity.", "error")
            elif g.current_user["role"] != "supervisor" and not alert_id:
                flash("Analysts must link an incident to an alert they are authorized to investigate.", "error")
            else:
                if alert_id:
                    can_access_alert(con, alert_id, g.current_user)
                    if g.current_user["role"] != "supervisor":
                        active = con.execute("""SELECT 1 FROM alert_assignments
                            WHERE alert_id=? AND assigned_to_user_id=? AND assignment_status='Active'""",
                            (alert_id, g.current_user["user_id"])).fetchone()
                        if not active:
                            abort(403)
                cur = con.execute("""INSERT INTO incidents(title,severity,status,description,created_at)
                    VALUES(?,?, 'Open', ?, ?)""", (title, severity, description, now()))
                if alert_id:
                    con.execute(
                        "INSERT INTO incident_alerts(incident_id, alert_id) VALUES(?, ?)",
                        (cur.lastrowid, alert_id),
                    )
                audit(con, g.current_user["user_id"], "INCIDENT_CREATED", f"Incident #{cur.lastrowid}")
                con.commit()
                flash("Incident created successfully.", "success")
        if g.current_user["role"] == "supervisor":
            rows = con.execute("""SELECT i.*, GROUP_CONCAT(ia.alert_id) AS linked_alerts
                FROM incidents i LEFT JOIN incident_alerts ia ON ia.incident_id=i.incident_id
                GROUP BY i.incident_id ORDER BY i.incident_id DESC""").fetchall()
        else:
            ids = analyst_alert_ids(con, g.current_user["user_id"])
            if ids:
                marks = ",".join("?" for _ in ids)
                rows = con.execute(f"""SELECT DISTINCT i.*, GROUP_CONCAT(ia.alert_id) AS linked_alerts
                    FROM incidents i JOIN incident_alerts ia ON ia.incident_id=i.incident_id
                    WHERE ia.alert_id IN ({marks})
                    GROUP BY i.incident_id
                    ORDER BY i.incident_id DESC
                    """,
                    ids,
                ).fetchall()
            else:
                rows = []
        own_alerts = []
        if g.current_user["role"] == "analyst":
            own_alerts = con.execute("""SELECT DISTINCT a.alert_id,a.alert_name FROM alerts a
                JOIN alert_assignments aa ON aa.alert_id=a.alert_id
                WHERE aa.assigned_to_user_id=? ORDER BY a.alert_id DESC""", (g.current_user["user_id"],)).fetchall()
    finally:
        con.close()
    return render_template("incidents.html", incidents=rows, own_alerts=own_alerts)


# ------------------------------------------------------------
# CHANGE AN INCIDENT'S STATUS
# ------------------------------------------------------------

# ==================================================
# 50. Change an incident's status and save the change
# ==================================================

@app.route("/incidents/<int:incident_id>/status", methods=["POST"])
@login_required
def update_incident_status(incident_id):
    require_csrf()
    status = request.form.get("status", "")
    if status not in ("Open", "In Progress", "Resolved"):
        abort(400)
    con = get_connection()
    try:
        incident = con.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        if not incident:
            abort(404)
        if g.current_user["role"] != "supervisor":
            allowed = con.execute("""SELECT 1 FROM incident_alerts ia
                JOIN alert_assignments aa ON aa.alert_id=ia.alert_id
                WHERE ia.incident_id=? AND aa.assigned_to_user_id=?""",
                (incident_id, g.current_user["user_id"])).fetchone()
            if not allowed:
                abort(403)
        con.execute("UPDATE incidents SET status=? WHERE incident_id=?", (status, incident_id))
        audit(con, g.current_user["user_id"], "INCIDENT_STATUS_UPDATED", f"Incident #{incident_id}: {status}")
        con.commit()
        flash("Incident status updated.", "success")
    finally:
        con.close()
    return redirect(url_for("incidents"))


# ------------------------------------------------------------
# DISPLAY THE APPLICATION'S ML AND RISK-ANALYSIS OUTPUT
# ------------------------------------------------------------

# ==================================================
# 51. Show the alert risk analysis provided by the application
# ==================================================

@app.route("/ml-analysis")
@login_required
def ml_analysis():
    """Run Isolation Forest on visible Sysmon alerts and compare with L2 feedback."""
    con = get_connection()
    try:
        sysmon = "a.wazuh_details LIKE '%Microsoft-Windows-Sysmon%'"
        if g.current_user["role"] == "supervisor":
            rows = con.execute(
                f"SELECT a.* FROM alerts a WHERE {sysmon} ORDER BY a.alert_id DESC LIMIT 1000"
            ).fetchall()
        else:
            rows = con.execute(f"""
                SELECT DISTINCT a.* FROM alerts a
                JOIN alert_assignments aa ON aa.alert_id = a.alert_id
                WHERE aa.assigned_to_user_id = ? AND {sysmon}
                ORDER BY a.alert_id DESC LIMIT 1000
            """, (g.current_user["user_id"],)).fetchall()
        # Ordered oldest first, so the latest verdict for each alert wins.
        labels = {r["alert_id"]: r["category"] for r in con.execute("""
            SELECT alert_id, category FROM l2_feedback
            WHERE category IN ('True Positive', 'False Positive')
            ORDER BY feedback_id
        """)}
    finally:
        con.close()

    analysis = analyze_alerts(rows, minimum_training_alerts=20, labels=labels)
    return render_template("ml_analysis.html", analysis=analysis)

# ------------------------------------------------------------
# RECORD OR PROCESS AN INCIDENT-RESPONSE REQUEST
# ------------------------------------------------------------

# ==================================================
# 52. Record a requested action to respond to an incident
# ==================================================

@app.route("/incident-response", methods=["GET", "POST"])
@login_required
def incident_response():
    """Authorize and dispatch approved endpoint responses through Wazuh."""
    con = get_connection()
    try:
        current_team = get_role_team(con, g.current_user["user_id"])

        can_authorize_response = (
            current_team == "SOC Analyst L2"
            or g.current_user["role"] == "supervisor"
        )

        if request.method == "POST":
            require_csrf()
            if not can_authorize_response:
                abort(403)

            alert_id = request.form.get("alert_id", type=int)
            action = request.form.get("action", "").strip()
            target = request.form.get("target", "").strip()
            reason = request.form.get("reason", "").strip()
            allowed = ("Request host isolation", "Request IP block")

            if action not in allowed or not alert_id or not target or not reason:
                flash("Complete the response request fields.", "error")
            else:
                alert = can_access_alert(con, alert_id, g.current_user)
                if current_team == "SOC Analyst L2":
                    owner = con.execute("""SELECT assigned_to_user_id
                        FROM alert_assignments
                        WHERE alert_id=? AND assignment_status='Active'""",
                        (alert_id,)).fetchone()
                    if not owner or owner["assigned_to_user_id"] != g.current_user["user_id"]:
                        abort(403)
                    if alert["status"] not in ("Escalated", "In Progress"):
                        flash("L2 can authorize a response only for an active investigation.", "error")
                        owner_authorized = False
                    else:
                        owner_authorized = True
                else:
                    # Supervisors may authorize responses without being the assigned alert owner.
                    owner_authorized = True

                if owner_authorized:
                    if action == "Request IP block":
                        try:
                            target_ip = str(ipaddress.ip_address(target))
                            if ipaddress.ip_address(target_ip).version != 4:
                                raise ValueError("Only IPv4 targets are supported by this response script.")
                        except ValueError:
                            flash("Enter a valid IPv4 address for an IP block.", "error")
                            target_ip = None

                        # Read the destination IP from the original Wazuh event.
                        try:
                            details = json.loads(alert["wazuh_details"] or "{}")
                        except (TypeError, ValueError):
                            details = {}

                        destination_ip = (
                            details.get("data", {})
                            .get("win", {})
                            .get("eventdata", {})
                            .get("destinationIp")
                        )

                        alert_destination_ip = (destination_ip or "").strip()

                        if target_ip and not alert_destination_ip:
                            flash(
                                "This alert has no verified destination IP. IP blocking is not available for this alert.",
                                "error",
                            )
                            target_ip = None
                        elif target_ip and target_ip != alert_destination_ip:
                            flash(
                                "The target IP must match the destination IP recorded on the selected alert.",
                                "error",
                            )
                            target_ip = None
                    else:
                        target_ip = None

                    if action != "Request IP block" or target_ip:
                        # Save the authorization first so a database record exists even
                        # if the Wazuh API or endpoint is temporarily unavailable.
                        status = "Authorized - dispatching to Wazuh"
                        cur = con.execute("""INSERT INTO response_actions(
                            alert_id, requested_by_user_id, action, target,
                            reason, status, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)""", (
                            alert_id, g.current_user["user_id"], action, target,
                            reason, status, now(),
                        ))
                        response_id = cur.lastrowid
                        audit(
                            con,
                            g.current_user["user_id"],
                            "RESPONSE_ACTION_AUTHORIZED",
                            f"Alert #{alert_id}: {action}; authorized by {g.current_user['role']}; dispatch started.",
                        )
                        con.commit()

                        try:
                            if action == "Request IP block":
                                command = "soc-block-ip60"
                                alert_data = {
                                    "win": {
                                        "eventdata": {
                                            "destinationIp": target_ip
                                        }
                                    }
                                }
                            else:
                                command = "soc-isolate-host0"
                                alert_data = {}

                            wazuh_result = send_wazuh_active_response(
                                command,
                                alert_data=alert_data,
                            )
                            final_status = "Done"
                            result_text = json.dumps(wazuh_result, ensure_ascii=False)
                            audit_action = "RESPONSE_ACTION_SENT_TO_WAZUH"
                            audit_details = (
                                f"Response #{response_id}; alert #{alert_id}; "
                                f"command={command}; agent={os.environ.get('WAZUH_AGENT_ID', '001')}; "
                                "Wazuh accepted the dispatch. Endpoint execution must be verified in agent logs."
                            )
                            flash(
                                "Wazuh accepted the response command. Check the Windows agent response log to confirm execution.",
                                "success",
                            )
                        except Exception as error:
                            final_status = "Wazuh dispatch failed"
                            result_text = f"{type(error).__name__}: {str(error)[:700]}"
                            audit_action = "RESPONSE_ACTION_WAZUH_FAILED"
                            audit_details = (
                                f"Response #{response_id}; alert #{alert_id}; "
                                f"dispatch failed: {result_text}"
                            )
                            app.logger.exception("Wazuh Active Response dispatch failed")
                            flash(
                                "The response was authorized but Wazuh dispatch failed. See the response history and Flask log.",
                                "error",
                            )

                        con.execute(
                            "UPDATE response_actions SET status=?, result=? WHERE response_id=?",
                            (final_status, result_text, response_id),
                        )
                        audit(
                            con,
                            g.current_user["user_id"],
                            audit_action,
                            audit_details,
                        )
                        con.commit()

        # Supervisors retain oversight visibility. L2 sees the team response history.
        # Other users can see only their own legacy requests.
        if g.current_user["role"] == "supervisor":
            actions = con.execute("""SELECT r.*,u.full_name,a.alert_name
                FROM response_actions r
                JOIN users u ON u.user_id=r.requested_by_user_id
                JOIN alerts a ON a.alert_id=r.alert_id
                ORDER BY r.response_id DESC""").fetchall()
            alert_rows = con.execute(
                "SELECT alert_id,alert_name FROM alerts ORDER BY alert_id DESC"
            ).fetchall()
        elif current_team == "SOC Analyst L2":
            actions = con.execute("""SELECT r.*,u.full_name,a.alert_name
                FROM response_actions r
                JOIN users u ON u.user_id=r.requested_by_user_id
                JOIN alerts a ON a.alert_id=r.alert_id
                ORDER BY r.response_id DESC""").fetchall()
            alert_rows = con.execute("""SELECT DISTINCT a.alert_id,a.alert_name
                FROM alerts a
                JOIN alert_assignments aa ON aa.alert_id=a.alert_id
                WHERE aa.assigned_to_user_id=? AND aa.assignment_status='Active'
                ORDER BY a.alert_id DESC""",
                (g.current_user["user_id"],)).fetchall()
        else:
            actions = con.execute("""SELECT r.*,u.full_name,a.alert_name
                FROM response_actions r
                JOIN users u ON u.user_id=r.requested_by_user_id
                JOIN alerts a ON a.alert_id=r.alert_id
                WHERE r.requested_by_user_id=?
                ORDER BY r.response_id DESC""",
                (g.current_user["user_id"],)).fetchall()
            alert_rows = con.execute("""SELECT DISTINCT a.alert_id,a.alert_name
                FROM alerts a
                JOIN alert_assignments aa ON aa.alert_id=a.alert_id
                WHERE aa.assigned_to_user_id=? AND aa.assignment_status='Active'
                ORDER BY a.alert_id DESC""",
                (g.current_user["user_id"],)).fetchall()
    finally:
        con.close()
    return render_template(
        "incident_response.html",
        actions=actions,
        alerts=alert_rows,
        can_authorize_response=(
            current_team == "SOC Analyst L2"
            or g.current_user["role"] == "supervisor"
        ),
    )


# ------------------------------------------------------------
# DISPLAY TEAM ASSIGNMENTS AND WORKLOAD
# ------------------------------------------------------------

# ============================================================
# TEAM WORKFLOW
# TEAM ASSIGNMENT AND WORKLOAD OPERATIONS
# ============================================================

# ==================================================
# 53. Show the teams and who has alerts assigned
# ==================================================

@app.route("/teams")
@supervisor_required
def teams_assignments():
    con=get_connection()
    try:
        teams=con.execute("""SELECT t.team_id,t.team_name,t.description,COUNT(tm.user_id) AS member_count
            FROM teams t
            LEFT JOIN team_members tm ON tm.team_id=t.team_id
            GROUP BY t.team_id
            ORDER BY t.team_id
            """).fetchall()
        members=con.execute("""SELECT u.user_id,u.full_name,u.email,u.account_status,t.team_name
            FROM users u JOIN team_members tm ON tm.user_id=u.user_id JOIN teams t ON t.team_id=tm.team_id
            ORDER BY t.team_id,u.full_name""").fetchall()
        assignments=con.execute("""SELECT a.alert_id,a.alert_name,a.status,u.full_name,t.team_name
            FROM alert_assignments aa JOIN alerts a ON a.alert_id=aa.alert_id
            JOIN users u ON u.user_id=aa.assigned_to_user_id JOIN team_members tm ON tm.user_id=u.user_id
            JOIN teams t ON t.team_id=tm.team_id WHERE aa.assignment_status='Active'
            ORDER BY aa.assigned_at DESC""").fetchall()
        unassigned=con.execute("""SELECT a.alert_id,a.alert_name,a.status FROM alerts a
            WHERE a.status IN ('New','Escalated') AND NOT EXISTS
            (SELECT 1 FROM alert_assignments aa WHERE aa.alert_id=a.alert_id AND aa.assignment_status='Active')
            ORDER BY a.alert_id DESC""").fetchall()
        analysts=con.execute("""SELECT u.user_id,u.full_name,t.team_name FROM users u
            JOIN team_members tm ON tm.user_id=u.user_id JOIN teams t ON t.team_id=tm.team_id
            WHERE u.role='analyst' AND u.account_status='active' ORDER BY u.full_name""").fetchall()
    finally:
        con.close()
    return render_template(
        "teams.html",
        teams=teams,
        members=members,
        assignments=assignments,
        unassigned=unassigned,
        analysts=analysts,
    )


# ------------------------------------------------------------
# ASSIGN AN ALERT THROUGH THE TEAM WORKFLOW
# ------------------------------------------------------------

# ==================================================
# 54. Assign an alert through the team assignment page
# ==================================================

@app.route("/teams/assign", methods=["POST"])
@supervisor_required
def team_assign_alert():
    require_csrf()
    alert_id = request.form.get("alert_id", type=int)
    user_id = request.form.get("user_id", type=int)
    con = get_connection()
    try:
        alert = con.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
        target = con.execute("""SELECT u.user_id,t.team_name FROM users u
            JOIN team_members tm ON tm.user_id=u.user_id JOIN teams t ON t.team_id=tm.team_id
            WHERE u.user_id=? AND u.role='analyst' AND u.account_status='active'""", (user_id,)).fetchone()
        valid_team = bool(
            alert
            and target
            and target["team_name"] in ("SOC Analyst L1", "SOC Analyst L2")
            and not (alert["status"] == "Escalated" and target["team_name"] != "SOC Analyst L2")
            and not (alert["status"] == "New" and target["team_name"] != "SOC Analyst L1")
        )
        if not valid_team:
            flash("Choose an active analyst from the correct L1 or L2 queue.", "error")
        else:
            con.execute(
                """
                UPDATE alert_assignments
                SET assignment_status='Reassigned'
                WHERE alert_id=? AND assignment_status='Active'
                """,
                (alert_id,),
            )
            con.execute(
                """
                INSERT INTO alert_assignments(
                    alert_id, assigned_to_user_id, assigned_by_user_id,
                    assigned_at, assignment_status
                )
                VALUES(?, ?, ?, ?, 'Active')
                """,
                (alert_id, user_id, g.current_user["user_id"], now()),
            )
            if alert["status"] in ("New", "Escalated"):
                con.execute("UPDATE alerts SET status='In Progress' WHERE alert_id=?", (alert_id,))
            audit(
                con,
                g.current_user["user_id"],
                "ALERT_ASSIGNED_FROM_TEAM_PAGE",
                f"Alert #{alert_id} assigned to user #{user_id}",
            )
            con.commit()
            flash("Alert assigned successfully.", "success")
    finally:
        con.close()
    return redirect(url_for("teams_assignments"))






# ------------------------------------------------------------
# RETURN ALERT DATA FOR THE LIVE ALERT REFRESH
# ------------------------------------------------------------

# ==================================================
# 57. Send the latest alert information to the page when it refreshes
# ==================================================

@app.route("/api/alerts/updates")
@login_required
def alert_updates():
    """Return the current alert queue snapshot for lightweight polling."""
    con = get_connection()
    try:
        sql_filter, params = alert_visibility_sql(con, g.current_user)
        limit = request.args.get("limit", type=int)
        # A requested limit is used by compact dashboard previews; the full
        # Alerts page omits it and receives the complete visible alert list.
        if limit is not None:
            limit = max(1, min(limit, 10000))
            limit_clause = "LIMIT ?"
            query_params = (*params, limit)
        else:
            limit_clause = ""
            query_params = params
        rows = con.execute(
            f"""
            SELECT
                a.alert_id,
                a.alert_name,
                a.severity,
                a.status,
                a.source_ip,
                a.source,
                a.created_at,
                (
                    SELECT u.full_name
                    FROM alert_assignments aa
                    JOIN users u ON u.user_id = aa.assigned_to_user_id
                    WHERE aa.alert_id = a.alert_id
                      AND aa.assignment_status = 'Active'
                    LIMIT 1
                ) AS owner_name
            FROM alerts a
            WHERE 1 = 1 {sql_filter}
            ORDER BY a.alert_id DESC
            {limit_clause}
            """,
            query_params,
        ).fetchall()
        state = [
            {
                "id": row["alert_id"],
                "name": row["alert_name"],
                "severity": row["severity"],
                "status": row["status"],
                "source_ip": row["source_ip"],
                "source": row["source"],
                "created_at": row["created_at"],
                "owner": row["owner_name"],
                "owner_name": row["owner_name"],
            }
            for row in rows
        ]
    finally:
        con.close()

    return jsonify({"state": state, "server_time": now()})


# ------------------------------------------------------------
# RETURN UPDATED DASHBOARD COUNTS AND CHART DATA
# ------------------------------------------------------------

# ==================================================
# 58. Send updated numbers to the dashboard
# ==================================================

@app.route("/api/dashboard/updates")
@login_required
def dashboard_updates():
    """Return live dashboard metrics and chart data for the current user."""
    con = get_connection()

    try:
        team = get_role_team(con, g.current_user["user_id"])
        is_supervisor = g.current_user["role"] == "supervisor"

        if is_supervisor:
            visible_sql, visible_params = "", ()

            totals = {
                "total": con.execute(
                    "SELECT COUNT(*) FROM alerts"
                ).fetchone()[0],

                "critical": con.execute(
                    "SELECT COUNT(*) FROM alerts WHERE severity='Critical'"
                ).fetchone()[0],

                "l1": con.execute("""
                    SELECT COUNT(*) FROM alerts
                    WHERE status IN ('New', 'In Progress')
                    AND NOT EXISTS (
                        SELECT 1 FROM alert_escalations e
                        WHERE e.alert_id = alerts.alert_id
                    )
                """).fetchone()[0],

                "l2": con.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status='Escalated'"
                ).fetchone()[0],

                "incidents": con.execute(
                    "SELECT COUNT(*) FROM incidents WHERE status!='Resolved'"
                ).fetchone()[0],
            }

        else:
            visible_sql, visible_params = alert_visibility_sql(
                con, g.current_user
            )

            totals = {
                "total": con.execute(
                    f"SELECT COUNT(*) FROM alerts a WHERE 1=1 {visible_sql}",
                    visible_params,
                ).fetchone()[0],

                "critical": con.execute(
                    f"""SELECT COUNT(*) FROM alerts a
                    WHERE a.severity='Critical' {visible_sql}""",
                    visible_params,
                ).fetchone()[0],

                "l1": (
                    con.execute("""
                        SELECT COUNT(*) FROM alerts
                        WHERE status IN ('New', 'In Progress')
                        AND NOT EXISTS (
                            SELECT 1 FROM alert_escalations e
                            WHERE e.alert_id = alerts.alert_id
                        )
                    """).fetchone()[0]
                    if team == "SOC Analyst L1" else 0
                ),

                "l2": (
                    con.execute(
                        "SELECT COUNT(*) FROM alerts WHERE status='Escalated'"
                    ).fetchone()[0]
                    if team == "SOC Analyst L2" else 0
                ),

                "incidents": con.execute("""
                    SELECT COUNT(DISTINCT i.incident_id)
                    FROM incidents i
                    JOIN incident_alerts ia
                        ON ia.incident_id = i.incident_id
                    JOIN alert_assignments aa
                        ON aa.alert_id = ia.alert_id
                    WHERE aa.assigned_to_user_id = ?
                    AND i.status != 'Resolved'
                """, (g.current_user["user_id"],)).fetchone()[0],
            }

        severity_rows = con.execute(f"""
            SELECT a.severity, COUNT(*) AS total
            FROM alerts a
            WHERE 1=1 {visible_sql}
            GROUP BY a.severity
        """, visible_params).fetchall()

        status_rows = con.execute(f"""
            SELECT a.status, COUNT(*) AS total
            FROM alerts a
            WHERE 1=1 {visible_sql}
            GROUP BY a.status
        """, visible_params).fetchall()

        severity_order = ("Critical", "High", "Medium", "Low")
        status_order = (
            "New", "In Progress", "Escalated", "Resolved", "Closed"
        )

        severity_counts = {
            row["severity"]: row["total"] for row in severity_rows
        }

        status_counts = {
            row["status"]: row["total"] for row in status_rows
        }

        severity_data = [
            {"label": label, "total": severity_counts.get(label, 0)}
            for label in severity_order
        ]

        status_data = [
            {"label": label, "total": status_counts.get(label, 0)}
            for label in status_order
        ]

        avg_l2_minutes = con.execute("""
            SELECT AVG(
                (julianday(l2_sla_stopped_at) -
                 julianday(l2_sla_started_at)) * 1440.0
            )
            FROM alert_escalations
            WHERE l2_sla_started_at IS NOT NULL
            AND l2_sla_stopped_at IS NOT NULL
            AND julianday(l2_sla_stopped_at) >=
                julianday(l2_sla_started_at)
        """).fetchone()[0]

        if avg_l2_minutes is None:
            avg_l2_display = "No data yet"
        elif avg_l2_minutes >= 60:
            avg_l2_display = f"{avg_l2_minutes / 60:.1f} hrs"
        else:
            avg_l2_display = f"{avg_l2_minutes:.1f} min"

        return jsonify({
            "totals": totals,
            "severity_data": severity_data,
            "status_data": status_data,
            "avg_l2_display": avg_l2_display,
            "server_time": now(),
        })

    finally:
        con.close()




# ------------------------------------------------------------
# RETURN APPLICATION HEALTH INFORMATION
# ------------------------------------------------------------

# ============================================================
# HEALTH CHECK AND ERROR HANDLERS
# APPLICATION HEALTH AND STANDARD HTTP ERROR PAGES
# ============================================================

# ==================================================
# 59. Check that the application is responding
# ==================================================

@app.route("/health")
def health():
    configured = all(os.environ.get(key) for key in (
        "WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD"
    ))
    return {
        "status": "ok",
        "application": "SOC Automation Center",
        "wazuh": "configured" if configured else "not_configured",
    }


# ------------------------------------------------------------
# DISPLAY THE HTTP 400 ERROR PAGE
# ------------------------------------------------------------

# ==================================================
# 60. Show an error page when a request is invalid
# ==================================================

@app.errorhandler(400)
def bad_request(_):
    return render_template(
        "error.html",
        code=400,
        message="Request validation failed. Refresh and try again.",
    ), 400


# ------------------------------------------------------------
# DISPLAY THE HTTP 403 PERMISSION ERROR PAGE
# ------------------------------------------------------------

# ==================================================
# 61. Show an error page when the user is not allowed to do something
# ==================================================

@app.errorhandler(403)
def forbidden(_):
    return render_template(
        "error.html",
        code=403,
        message="You do not have permission to perform this action.",
    ), 403


# ------------------------------------------------------------
# DISPLAY THE HTTP 404 PAGE-NOT-FOUND ERROR
# ------------------------------------------------------------

# ==================================================
# 62. Show an error page when the requested page does not exist
# ==================================================

@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="The requested page was not found."), 404


# ------------------------------------------------------------
# DISPLAY THE HTTP 409 WORKFLOW-CONFLICT ERROR
# ------------------------------------------------------------

# ==================================================
# 63. Show an error page when an action conflicts with existing data
# ==================================================

@app.errorhandler(409)
def conflict(_):
    return render_template(
        "error.html",
        code=409,
        message=(
            "This alert has already been claimed or its state changed. "
            "Refresh and try again."
        ),
    ), 409

if __name__ == "__main__":
    initialize_database()
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"

    # Werkzeug starts a parent and child process in debug mode. Start the
    # background worker only in the child process that serves requests.
    if not debug_mode or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        start_automatic_wazuh_sync()

    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
