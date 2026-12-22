# create_user.py - create a ShieldDesk account from the terminal (no default accounts, ASVS 6.3.2)
# usage: python3 create_user.py <username> <student|staff> "<Full Name>" [student_id]
import getpass
import sys

import app as shielddesk
from werkzeug.security import generate_password_hash

if len(sys.argv) < 4:
    sys.exit('usage: python3 create_user.py <username> <student|staff> "<Full Name>" [student_id]')
username, role, full_name = sys.argv[1], sys.argv[2], sys.argv[3]
student_id = sys.argv[4] if len(sys.argv) > 4 else ""
if role not in ("student", "staff") or not shielddesk.RULES["username"].fullmatch(username):
    sys.exit("invalid username or role")
pw = getpass.getpass("Password (12+ characters): ")
problem = shielddesk.password_problem(pw, username)
if problem:
    sys.exit(problem)
con = shielddesk.db()
con.execute("INSERT INTO users (username,password,role,full_name,student_id) VALUES (?,?,?,?,?)",
            (username, generate_password_hash(pw), role, full_name, student_id))
con.commit()
print(f"created {role} account '{username}'")
