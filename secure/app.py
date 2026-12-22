# ShieldDesk v2 - SECURE version (CYS401 project)
# Each control is tagged with the lab it comes from and the OWASP ASVS 5.0.0 requirement.
import logging
import os
import re
import secrets
import sqlite3
import subprocess
import time

from cryptography.fernet import Fernet
from flask import Flask, abort, redirect, request, session
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
DB = os.path.join(DATA, "shielddesk.db")
LOG_DIR = os.environ.get("SHIELDDESK_LOG_DIR", os.path.join(BASE, "logs"))
HTTPS = os.environ.get("SHIELDDESK_HTTPS", "0") == "1"
os.makedirs(DATA, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

app = Flask(__name__)

# --- Secrets come from the environment, never the source (Lab 6/8; ASVS 13.3.1) ---
app.secret_key = os.environ.get("SHIELDDESK_SECRET_KEY") or secrets.token_hex(32)


def load_fernet():
    """Key for encryption at rest (Lab 9 Step 7). Env var first, else a 0600 key file outside Git."""
    key = os.environ.get("SHIELDDESK_FERNET_KEY")
    if not key:
        path = os.path.join(DATA, "fernet.key")
        if not os.path.exists(path):
            with open(path, "wb") as fh:
                fh.write(Fernet.generate_key())
            os.chmod(path, 0o600)
        key = open(path, "rb").read()
    return Fernet(key)


FERNET = load_fernet()

# --- Session cookie hardening (Lab 3; ASVS 3.3.1, 3.3.2, 3.3.4) ---
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=HTTPS,                       # Secure needs TLS (Lab 3 Step 1)
    SESSION_COOKIE_NAME="__Host-shielddesk" if HTTPS else "shielddesk_session",
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=16 * 1024,
)

# --- Security event logging (project Task 5.3; ASVS 16.2.1, 16.3.1, 16.3.2) ---
seclog = logging.getLogger("security")
seclog.setLevel(logging.INFO)
_h = logging.FileHandler(os.path.join(LOG_DIR, "security.log"))
_h.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%dT%H:%M:%S"))
seclog.addHandler(_h)


def log_event(event, **fields):
    # strip CR/LF and spaces so a user cannot forge log lines (ASVS 16.4.1)
    clean = {k: re.sub(r"[\r\n\s]", "_", str(v))[:60] for k, v in fields.items()}
    clean["ip"] = request.remote_addr if request else "-"
    seclog.info("event=%s %s", event, " ".join(f"{k}={v}" for k, v in clean.items()))


# --- Allowlist input validation at the server (Lab 4; ASVS 2.2.1, 2.2.2) ---
RULES = {
    "username": re.compile(r"^[a-z0-9_]{3,20}$"),
    "full_name": re.compile(r"^[A-Za-z][A-Za-z .'\-]{1,59}$"),
    "student_id": re.compile(r"^20\d{5}$"),
    "title": re.compile(r"^[A-Za-z0-9 .,'?!()\-]{3,80}$"),
    "host": re.compile(r"^[A-Za-z0-9.\-]{1,60}$"),
}
CATEGORIES = {"fees", "grading", "timetable", "it-support", "other"}
STATUSES = {"open", "in-progress", "closed"}


def valid(field, value):
    ok = bool(RULES[field].fullmatch(value or ""))
    if not ok:
        log_event("INPUT_REJECTED", field=field)
    return ok


# --- Usable password policy (ASVS 6.2.1, 6.2.4, 6.2.5, 6.2.9) ---
try:
    with open(os.path.join(BASE, "common_passwords.txt")) as fh:
        COMMON = {line.strip().lower() for line in fh if line.strip()}
except FileNotFoundError:
    COMMON = set()


def password_problem(pw, username):
    if len(pw) < 12:
        return "Use at least 12 characters. A short phrase such as 'blue tram exam lunch' works well."
    if len(pw) > 128:
        return "Use at most 128 characters."
    if pw.lower() in COMMON or username.lower() in pw.lower():
        return "That password is too common or contains your username. Please choose another."
    return None  # no composition rules: any characters allowed (ASVS 6.2.5)


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = db()
    # data minimisation: no national ID, no date of birth (Lab 9 Step 4; Lab 10 minimisation)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT,
        full_name TEXT, student_id TEXT);
    CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, category TEXT,
        details_enc TEXT, status TEXT DEFAULT 'open', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS login_throttle (
        username TEXT PRIMARY KEY, failures INTEGER DEFAULT 0, locked_until REAL DEFAULT 0);
    """)
    con.commit()
    con.close()


init_db()

# --- Central security headers on every response (Lab 3 hardening file; ASVS 3.4.x, 14.3.2) ---
@app.after_request
def harden(resp):
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; object-src 'none'; base-uri 'none'; "
                                               "frame-ancestors 'none'; form-action 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Server"] = "ShieldDesk"
    return resp


# --- CSRF token on every state-changing form (ASVS 3.5.1; complements SameSite from Lab 3) ---
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            log_event("CSRF_REJECTED", path=request.path)
            abort(400)


# --- Safe error handling: generic messages, no stack traces (ASVS 13.4.2, 16.5.1) ---
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(500)
def error(e):
    code = getattr(e, "code", 500)
    return page("Error", f"<h2>Something went wrong ({code})</h2><p>The request could not be completed.</p>"), code


def page(title, body):
    # Every dynamic value placed in HTML goes through escape() (Lab 7 Step 7; ASVS 1.2.1)
    user = session.get("username")
    nav = "<a href='/'>Home</a> | <a href='/search?q=password'>Help search</a> | "
    if user:
        nav += "<a href='/dashboard'>My requests</a> | <a href='/my-data'>My data</a> | "
        if session.get("role") == "staff":
            nav += "<a href='/admin'>Staff</a> | "
        nav += f"<a href='/logout'>Logout ({escape(user)})</a>"
    else:
        nav += "<a href='/login'>Login</a> | <a href='/register'>Register</a>"
    return (f"<!DOCTYPE html><html><head><title>ShieldDesk - {escape(title)}</title></head><body>"
            f"<h1>ShieldDesk</h1><p>{nav}</p><hr>{body}</body></html>")


def hidden_csrf():
    return f"<input type=hidden name=csrf value='{escape(csrf_token())}'>"


def login_required(role=None):
    if "uid" not in session:
        return redirect("/login")
    if role and session.get("role") != role:
        # function-level access control (Lab 10 least privilege; ASVS 8.2.1)
        log_event("ACCESS_DENIED", user=session.get("username"), path=request.path)
        abort(403)
    return None


@app.route("/")
def home():
    return page("Home", "<h2>University service desk</h2><p>Submit and track requests.</p>"
                        "<form action='/search'>Search help: <input name='q' maxlength=60><button>Go</button></form>")


@app.route("/search")
def search():
    q = request.args.get("q", "")[:60]
    # FIX (Lab 4/7): output encoded for the HTML context
    return page("Search", "<h2>Results for " + str(escape(q)) + "</h2><p>No help articles matched.</p>"
                "<form action='/search'><input name='q' maxlength=60><button>Search</button></form>")


@app.route("/register", methods=["GET", "POST"])
def register():
    msg = ""
    if request.method == "POST":
        f = request.form
        username, full_name = f.get("username", ""), f.get("full_name", "")
        student_id, pw = f.get("student_id", ""), f.get("password", "")
        if not (valid("username", username) and valid("full_name", full_name) and valid("student_id", student_id)):
            msg = "Please check the form: username 3-20 lowercase letters/digits/_, student ID like 2020123."
        elif password_problem(pw, username):
            msg = password_problem(pw, username)
        else:
            con = db()
            try:
                # FIX (Lab 4): parameterised query; FIX (Lab 5): salted, slow password hash
                con.execute("INSERT INTO users (username,password,role,full_name,student_id) VALUES (?,?,?,?,?)",
                            (username, generate_password_hash(pw), "student", full_name, student_id))
                con.commit()
                log_event("USER_REGISTERED", user=username)
                return page("Registered", "<p>Account created. <a href='/login'>Login</a></p>")
            except sqlite3.IntegrityError:
                msg = "That username cannot be used. Please choose another."
    return page("Register", f"<p style='color:red'>{escape(msg)}</p><form method=post>{hidden_csrf()}"
                "Username <input name=username maxlength=20><br>"
                "Password <input name=password type=password maxlength=128> (12+ characters, any characters)<br>"
                "Full name <input name=full_name maxlength=60><br>Student ID <input name=student_id maxlength=7><br>"
                "<button>Register</button></form>")


DUMMY_HASH = generate_password_hash("timing-equaliser-not-a-real-password")
MAX_FAILS, LOCK_SECONDS = 5, 300


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username", "")[:40]
        p = request.form.get("password", "")[:128]
        con = db()
        t = con.execute("SELECT failures, locked_until FROM login_throttle WHERE username=?", (u,)).fetchone()
        if t and t["locked_until"] > time.time():
            # lockout applies to any username, existing or not, so it reveals nothing (ASVS 6.3.1)
            log_event("LOGIN_BLOCKED_LOCKED", user=u)
            msg = "Too many failed attempts. Please wait 5 minutes and try again."
        else:
            row = con.execute("SELECT * FROM users WHERE username = ?", (u,)).fetchone()  # FIX: parameterised
            ok = check_password_hash(row["password"] if row else DUMMY_HASH, p)          # same work either way
            if row and ok:
                con.execute("DELETE FROM login_throttle WHERE username=?", (u,))
                con.commit()
                session.clear()  # fresh session on login (ASVS 7.2.4)
                session.update(uid=row["id"], username=row["username"], role=row["role"])
                log_event("LOGIN_SUCCESS", user=u)
                return redirect("/dashboard")
            fails = (t["failures"] if t else 0) + 1
            locked = time.time() + LOCK_SECONDS if fails >= MAX_FAILS else 0
            con.execute("INSERT INTO login_throttle (username,failures,locked_until) VALUES (?,?,?) "
                        "ON CONFLICT(username) DO UPDATE SET failures=excluded.failures, locked_until=excluded.locked_until",
                        (u, 0 if locked else fails, locked))
            con.commit()
            log_event("LOGIN_FAILED", user=u, attempt=fails)
            if locked:
                log_event("ACCOUNT_LOCKED", user=u)
            # one generic message: clear for humans, useless for account enumeration
            msg = "Invalid username or password."
    return page("Login", f"<p style='color:red'>{escape(msg)}</p><form method=post>{hidden_csrf()}"
                         "Username <input name=username maxlength=40><br>"
                         "Password <input name=password type=password maxlength=128><br><button>Login</button></form>")


@app.route("/logout")
def logout():
    log_event("LOGOUT", user=session.get("username"))
    session.clear()
    return redirect("/")


@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    r = login_required()
    if r:
        return r
    con, msg = db(), ""
    if request.method == "POST":
        title, cat = request.form.get("title", ""), request.form.get("category", "")
        details = request.form.get("details", "")[:1000]
        if not valid("title", title) or cat not in CATEGORIES or not details.strip():
            msg = "Please give a title (3-80 letters/digits/punctuation), a category and some details."
        else:
            # details encrypted at rest (Lab 9 Step 7; Lab 10 integrity & confidentiality)
            con.execute("INSERT INTO requests (owner_id,title,category,details_enc) VALUES (?,?,?,?)",
                        (session["uid"], title, cat, FERNET.encrypt(details.encode()).decode()))
            con.commit()
    rows = con.execute("SELECT id,title,status FROM requests WHERE owner_id=?", (session["uid"],)).fetchall()
    items = "".join(f"<li><a href='/request/{r['id']}'>#{r['id']} {escape(r['title'])}</a> ({escape(r['status'])})</li>"
                    for r in rows)
    opts = "".join(f"<option>{c}</option>" for c in sorted(CATEGORIES))
    return page("My requests", f"<p style='color:red'>{escape(msg)}</p><h2>My requests</h2><ul>{items}</ul>"
                f"<form method=post>{hidden_csrf()}Title <input name=title maxlength=80><br>"
                f"Category <select name=category>{opts}</select><br>"
                "Details <textarea name=details maxlength=1000></textarea><br><button>Submit request</button></form>")


@app.route("/request/<int:rid>")
def view_request(rid):
    r = login_required()
    if r:
        return r
    row = db().execute("SELECT r.*, u.full_name FROM requests r JOIN users u ON u.id=r.owner_id WHERE r.id=?",
                       (rid,)).fetchone()
    # FIX (Lab 5): server-side ownership check - owner or staff only (ASVS 8.2.2)
    if not row or (row["owner_id"] != session["uid"] and session.get("role") != "staff"):
        log_event("ACCESS_DENIED", user=session.get("username"), path=request.path)
        abort(403)
    details = FERNET.decrypt(row["details_enc"].encode()).decode()
    return page("Request", f"<h2>#{row['id']} {escape(row['title'])}</h2><p>From: {escape(row['full_name'])}</p>"
                           f"<p>Category: {escape(row['category'])}</p><p>{escape(details)}</p>"
                           f"<p>Status: {escape(row['status'])}</p>")


@app.route("/my-data")
def my_data():
    # Right of access (Lab 10 Step 6): the user's own data, decrypted, nothing else
    r = login_required()
    if r:
        return r
    con = db()
    u = con.execute("SELECT username, full_name, student_id, role FROM users WHERE id=?", (session["uid"],)).fetchone()
    reqs = con.execute("SELECT id,title,category,details_enc,status,created_at FROM requests WHERE owner_id=?",
                       (session["uid"],)).fetchall()
    log_event("DATA_EXPORT", user=session["username"])
    items = "".join(f"<li>#{x['id']} {escape(x['title'])} [{escape(x['category'])}] {escape(x['status'])} "
                    f"{escape(x['created_at'])}: {escape(FERNET.decrypt(x['details_enc'].encode()).decode())}</li>"
                    for x in reqs)
    return page("My data", f"<h2>Data we hold about you</h2><p>Username: {escape(u['username'])}<br>"
                f"Name: {escape(u['full_name'])}<br>Student ID: {escape(u['student_id'])}<br>Role: {escape(u['role'])}</p>"
                f"<ul>{items}</ul><form method=post action='/my-data/delete'>{hidden_csrf()}"
                "<button>Delete my account and requests</button></form>")


@app.route("/my-data/delete", methods=["POST"])
def erase_me():
    # Right to erasure (Lab 10 Step 7): removes the rows, not just hides them
    r = login_required()
    if r:
        return r
    con = db()
    con.execute("DELETE FROM requests WHERE owner_id=?", (session["uid"],))
    con.execute("DELETE FROM users WHERE id=?", (session["uid"],))
    con.commit()
    log_event("DATA_ERASED", user=session["username"])
    session.clear()
    return page("Deleted", "<p>Your account and requests have been permanently deleted.</p>")


@app.route("/admin", methods=["GET", "POST"])
def admin():
    r = login_required(role="staff")
    if r:
        return r
    con = db()
    if request.method == "POST":
        rid, status = request.form.get("rid", ""), request.form.get("status", "")
        if rid.isdigit() and status in STATUSES:
            con.execute("UPDATE requests SET status=? WHERE id=?", (status, int(rid)))
            con.commit()
            log_event("STATUS_CHANGED", user=session["username"], rid=rid, status=status)
    # least privilege: staff list shows only the fields needed to triage (ASVS 15.3.1)
    rows = con.execute("SELECT r.id, r.title, r.category, r.status, u.full_name FROM requests r "
                       "JOIN users u ON u.id=r.owner_id").fetchall()
    items = "".join(f"<li><a href='/request/{x['id']}'>#{x['id']}</a> {escape(x['title'])} [{escape(x['category'])}] - "
                    f"{escape(x['full_name'])} ({escape(x['status'])})</li>" for x in rows)
    return page("Staff", f"<h2>All requests</h2><ul>{items}</ul><form method=post>{hidden_csrf()}"
                "Request # <input name=rid size=4> <select name=status><option>open</option><option>in-progress</option>"
                "<option>closed</option></select><button>Update</button></form>"
                "<h3>Network check</h3><form action='/admin/ping'>Host <input name=host maxlength=60><button>Ping</button></form>")


@app.route("/admin/ping")
def ping():
    r = login_required(role="staff")
    if r:
        return r
    host = request.args.get("host", "127.0.0.1")
    # FIX (Lab 5/6): allowlist validation + no shell, arguments as a list (ASVS 1.2.5)
    if not valid("host", host):
        abort(400)
    res = subprocess.run(["ping", "-c", "1", "-W", "2", host], capture_output=True, text=True, timeout=5)
    return page("Ping", "<pre>" + str(escape(res.stdout or "host unreachable")) + "</pre>")


if __name__ == "__main__":
    # debug OFF; listens on loopback unless the container sets SHIELDDESK_HOST (ASVS 13.4.2)
    app.run(host=os.environ.get("SHIELDDESK_HOST", "127.0.0.1"), port=5000, debug=False)
