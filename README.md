# ShieldDesk – SecureSDLC (CYS401)

Course project for CYS401 Engineering Secure Software. A small Flask helpdesk app taken through the secure SDLC: vulnerable baseline, remediation, and a DevSecOps pipeline.

> **Warning:** `vulnerable/` contains deliberately insecure code (SQL injection, XSS, command injection, hardcoded secrets, debug mode). The secrets in it are fake. Run it only on `127.0.0.1` in a lab VM. Never deploy it.

| Folder | What it is |
|---|---|
| `vulnerable/` | Baseline app with planted flaws (Task 2: Bandit + manual testing) |
| `secure/` | Remediated app: parameterised SQL, output encoding, salted password hashing (Werkzeug), CSRF, lockout, security logging (Tasks 3–4) |
| `pipeline/ci.sh` | Security gates: secret scan, Bandit, pip-audit, ZAP baseline. Blocks v1, passes v2 (Task 5) |
| `tools/` | `pseudonymise.py` (Lab 9 privacy), `monitor_alert.py` (brute-force alerting) |

## Run (secure version)

```bash
cd secure
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
export SHIELDDESK_SECRET_KEY=$(python3 -c "import secrets;print(secrets.token_hex(32))")
python3 create_user.py
python3 app.py   # http://127.0.0.1:5000
```

## Run the pipeline

```bash
bash pipeline/ci.sh
```
