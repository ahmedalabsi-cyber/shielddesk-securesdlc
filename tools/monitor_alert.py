# monitor_alert.py - Task 5.3 monitoring rule (Lab 8 logging/alerting)
# Reads the app's security log and raises an alert when one username has
# 5+ failed logins (brute-force indicator). Alert-on-threshold, like a SIEM rule.
import os
import re
from collections import defaultdict

BASE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(BASE, "logs", "security.log")
THRESHOLD = 5

fails = defaultdict(int)
locked = set()
with open(LOG) as fh:
    for line in fh:
        m = re.search(r"event=(\S+).*user=(\S+)", line)
        if not m:
            continue
        event, user = m.group(1), m.group(2)
        if event == "LOGIN_FAILED":
            fails[user] += 1
        if event in ("ACCOUNT_LOCKED", "LOGIN_BLOCKED_LOCKED"):
            locked.add(user)

print(f"Monitoring rule: alert when failed logins >= {THRESHOLD} for one account\n")
alerts = 0
for user, n in fails.items():
    if n >= THRESHOLD:
        alerts += 1
        state = "account locked" if user in locked else "NOT locked - investigate"
        print(f"[ALERT] Possible brute-force: user='{user}' had {n} failed logins ({state})")
if not alerts:
    print("No alerts: no account reached the failed-login threshold.")
else:
    print(f"\n{alerts} alert(s) raised from synthetic log entries.")
