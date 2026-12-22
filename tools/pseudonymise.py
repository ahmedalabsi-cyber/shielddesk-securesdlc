# pseudonymise.py - Task 4.5 privacy technique (Lab 9 Data Privacy)
# Pseudonymisation: replace direct identifiers with non-identifying tokens,
# keeping a SEPARATE key so the mapping is reversible only by the data holder.
# This is NOT anonymisation: with the key, re-identification is still possible.
import csv
import hashlib
import hmac
import os
import sqlite3
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "data", "shielddesk.db")

# Secret pepper kept out of the dataset (would live in a vault / separate file).
PEPPER = os.environ.get("SHIELDDESK_PEPPER", "demo-pepper-keep-separate").encode()


def token(value, prefix):
    # HMAC-SHA256 so the token can't be reversed without the pepper (Lab 9)
    digest = hmac.new(PEPPER, str(value).encode(), hashlib.sha256).hexdigest()[:10]
    return f"{prefix}_{digest}"


def generalise_year(student_id):
    # data minimisation / generalisation: keep only the cohort year (20XX), drop the unique tail
    s = str(student_id)
    return s[:4] + "xxx" if len(s) >= 4 else "unknown"


def main():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    rows = con.execute("SELECT id, username, full_name, student_id, role FROM users").fetchall()

    with open(os.path.join(BASE, "evidence", "users_original.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["id", "username", "full_name", "student_id", "role"])
        for r in rows: w.writerow([r["id"], r["username"], r["full_name"], r["student_id"], r["role"]])

    with open(os.path.join(BASE, "evidence", "users_pseudonymised.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["id", "user_token", "name_token", "cohort", "role"])
        for r in rows:
            w.writerow([r["id"], token(r["username"], "u"), token(r["full_name"], "n"),
                        generalise_year(r["student_id"]), r["role"]])

    print("wrote evidence/users_original.csv and evidence/users_pseudonymised.csv")
    print("direct identifiers (name, exact student ID) -> tokens + cohort year.")
    print("Reversible ONLY with the separate PEPPER key, so this is pseudonymisation, not anonymisation.")


if __name__ == "__main__":
    main()
