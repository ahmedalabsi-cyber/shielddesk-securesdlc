# ShieldDesk v1 - DELIBERATELY VULNERABLE baseline (CYS401 project)
# Every weakness below is planted on purpose and is fixed in secure/app.py.
# Run ONLY on your own Kali VM, bound to 127.0.0.1, with synthetic data.
import hashlib
import os
import sqlite3
import subprocess

from flask import Flask, request, session, redirect

app = Flask(__name__)

# FLAW 1 (secret in source, Lab 6/8): hard-coded keys committed to Git
app.secret_key = "shielddesk-dev-secret-2024"
API_KEY = "sk_live_51H8xYzAbCdEf0123456789"

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "shielddesk.db")


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def md5(p):
    # FLAW 2 (Lab 5): fast, unsalted hash for passwords (MD5)
    return hashlib.md5(p.encode()).hexdigest()


def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT,
        full_name TEXT, student_id TEXT, national_id TEXT, dob TEXT, email TEXT);
    CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, details TEXT,
        status TEXT DEFAULT 'open', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        # synthetic demo accounts (default 'admin' account = another finding)
        seed = [("admin", "admin123", "staff", "Admin User", "", "", "", "admin@shielddesk.local"),
                ("sara", "sara2024", "student", "Sara S.", "2020001", "784-1234567890", "1999-04-12", "sara@shielddesk.local"),
                ("ali", "password1", "student", "Ali K.", "2020002", "784-1987654321", "2000-11-02", "ali@shielddesk.local")]
        for u, p, r, n, s, nid, dob, e in seed:
            con.execute("INSERT INTO users (username,password,role,full_name,student_id,national_id,dob,email) "
                        "VALUES (?,?,?,?,?,?,?,?)", (u, md5(p), r, n, s, nid, dob, e))
        con.execute("INSERT INTO requests (owner_id,title,details) VALUES (2,'Fee refund','Please refund my lab fee, card ending 4421')")
        con.execute("INSERT INTO requests (owner_id,title,details) VALUES (3,'Grade appeal','My CYS401 midterm grade is wrong')")
    con.commit()
    con.close()


def page(title, body):
    user = session.get("username")
    nav = f"<a href='/'>Home</a> | <a href='/search?q=password'>Help search</a> | "
    nav += (f"<a href='/dashboard'>My requests</a> | <a href='/admin'>Staff</a> | "
            f"<a href='/logout'>Logout ({user})</a>") if user else "<a href='/login'>Login</a> | <a href='/register'>Register</a>"
    return f"<!DOCTYPE html><html><head><title>ShieldDesk - {title}</title></head><body>" \
           f"<h1>ShieldDesk</h1><p>{nav}</p><hr>{body}</body></html>"


@app.route("/")
def home():
    return page("Home", "<h2>University service desk</h2><p>Submit and track requests.</p>"
                        "<form action='/search'>Search help: <input name='q'><button>Go</button></form>")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # FLAW 3 (Lab 4/7): reflected XSS - user input written into HTML unescaped
    return page("Search", "<h2>Results for " + q + "</h2><p>No help articles matched.</p>"
                "<form action='/search'><input name='q'><button>Search</button></form>")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        # FLAW 4 (Lab 4): no input validation; no password policy; collects national ID + DOB
        con = db()
        con.execute(f"INSERT INTO users (username,password,role,full_name,student_id,national_id,dob,email) "
                    f"VALUES ('{f['username']}','{md5(f['password'])}','student','{f['full_name']}',"
                    f"'{f['student_id']}','{f['national_id']}','{f['dob']}','{f['email']}')")
        con.commit()
        return page("Registered", "<p>Account created. <a href='/login'>Login</a></p>")
    return page("Register", """<form method=post>
      Username <input name=username><br>Password <input name=password type=password><br>
      Full name <input name=full_name><br>Student ID <input name=student_id><br>
      National ID <input name=national_id><br>Date of birth <input name=dob><br>
      Email <input name=email><br><button>Register</button></form>""")


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        con = db()
        # FLAW 5 (Lab 4): SQL built by string concatenation -> SQL injection
        sql = "SELECT * FROM users WHERE username = '" + u + "' AND password = '" + md5(p) + "'"
        row = con.execute(sql).fetchone()
        if row:
            session["uid"], session["username"], session["role"] = row["id"], row["username"], row["role"]
            return redirect("/dashboard")
        # FLAW 6: error message reveals whether the account exists; no lockout, no logging
        exists = con.execute("SELECT id FROM users WHERE username = '" + u + "'").fetchone()
        msg = "Wrong password for " + u if exists else "No account called " + u
    return page("Login", f"<p style='color:red'>{msg}</p><form method=post>"
                         "Username <input name=username><br>Password <input name=password type=password><br>"
                         "<button>Login</button></form>")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    if "uid" not in session:
        return redirect("/login")
    con = db()
    if request.method == "POST":
        con.execute("INSERT INTO requests (owner_id,title,details) VALUES ("
                    + str(session["uid"]) + ",'" + request.form["title"] + "','" + request.form["details"] + "')")
        con.commit()
    rows = con.execute("SELECT * FROM requests WHERE owner_id = " + str(session["uid"])).fetchall()
    items = "".join(f"<li><a href='/request/{r['id']}'>#{r['id']} {r['title']}</a> ({r['status']})</li>" for r in rows)
    return page("My requests", f"<h2>My requests</h2><ul>{items}</ul><form method=post>"
                               "Title <input name=title><br>Details <textarea name=details></textarea><br>"
                               "<button>Submit request</button></form>")


@app.route("/request/<rid>")
def view_request(rid):
    if "uid" not in session:
        return redirect("/login")
    # FLAW 7 (Lab 5): IDOR - no check that this request belongs to the user
    r = db().execute("SELECT r.*, u.full_name, u.student_id FROM requests r JOIN users u ON u.id=r.owner_id "
                     "WHERE r.id = " + rid).fetchone()
    if not r:
        return page("Not found", "<p>No such request</p>")
    return page("Request", f"<h2>#{r['id']} {r['title']}</h2><p>From: {r['full_name']} ({r['student_id']})</p>"
                           f"<p>{r['details']}</p><p>Status: {r['status']}</p>")


@app.route("/admin")
def admin():
    # FLAW 8: function-level access control missing - any logged-in user is "staff"
    if "uid" not in session:
        return redirect("/login")
    rows = db().execute("SELECT r.id, r.title, r.status, u.full_name, u.national_id FROM requests r "
                        "JOIN users u ON u.id = r.owner_id").fetchall()
    items = "".join(f"<li>#{r['id']} {r['title']} - {r['full_name']} (NID {r['national_id']}) [{r['status']}]</li>" for r in rows)
    return page("Staff", f"<h2>All requests</h2><ul>{items}</ul>"
                         "<h3>Network check</h3><form action='/admin/ping'>Host <input name=host><button>Ping</button></form>")


@app.route("/admin/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # FLAW 9 (Lab 5/6): OS command injection - input glued into a shell command
    out = subprocess.check_output("ping -c 1 " + host, shell=True, stderr=subprocess.STDOUT)
    return page("Ping", "<pre>" + out.decode() + "</pre>")


if __name__ == "__main__":
    init_db()
    # FLAW 10: debug mode on (stack traces + interactive debugger leak internals)
    # (host stays 127.0.0.1 on the VM; the Dockerfile sets 0.0.0.0 inside the container only)
    app.run(host=os.environ.get("SHIELDDESK_HOST", "127.0.0.1"), port=5000, debug=True)
