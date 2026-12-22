#!/bin/bash
# ci.sh - ShieldDesk DevSecOps pipeline (CYS401 project, Task 5)
# Built from Lab 6 (secret scan + Bandit + pre-commit hook), Lab 7 (ZAP DAST gate)
# and Lab 8 (run ALL gates, report each, block on any High/Critical, add pip-audit SCA).
# Gate policy (Lab 8): High/Critical findings BLOCK the build; Medium/Low are reported only.

cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
mkdir -p reports
FAIL=0
ZAP=${ZAP:-zaproxy}            # set ZAP=zap.sh if your launcher has that name (Lab 7 note)
TARGET="http://127.0.0.1:5000/search?q=test"

echo "=================================================="
echo "[CI] ShieldDesk security pipeline  $(date '+%F %T')"
echo "=================================================="

echo "[CI] Gate 1: secret scan (Lab 6/8 grep pattern)"
if grep -rniE "(api_key|secret_key|secret|password|passwd|token)[[:space:]]*=[[:space:]]*['\"][^'\"]{8,}" \
     --exclude-dir=.git --exclude-dir=data --exclude-dir=logs --exclude-dir=reports --exclude=ci.sh . ; then
  echo "[CI]   -> FAIL: hard-coded secret found"; FAIL=1
else
  echo "[CI]   -> pass: no secrets in source"
fi

echo "[CI] Gate 2: SAST - Bandit, block on HIGH (Lab 6)"
bandit -q -r . -x ./tools,./data,./reports -f json -o reports/bandit.json 2>/dev/null   # full report for metrics
if bandit -q -r . -x ./tools,./data,./reports --severity-level high ; then
  echo "[CI]   -> pass: no high-severity SAST findings"
else
  echo "[CI]   -> FAIL: Bandit found a high-severity issue"; FAIL=1
fi

echo "[CI] Gate 3: dependency scan - pip-audit (Lab 8)"
if pip-audit -r requirements.txt ; then
  echo "[CI]   -> pass: no known-vulnerable dependencies"
else
  echo "[CI]   -> FAIL: vulnerable dependency"; FAIL=1
fi

echo "[CI] Gate 4: DAST - OWASP ZAP, block on HIGH risk (Lab 7)"
pkill -f "python3 app.py" 2>/dev/null; fuser -k 5000/tcp 2>/dev/null   # free the port (Lab 7 note)
python3 app.py > reports/app_ci.log 2>&1 &
APP_PID=$!
for i in $(seq 1 20); do curl -s -o /dev/null http://127.0.0.1:5000/ && break; sleep 1; done
rm -f reports/zap.json
"$ZAP" -cmd -quickurl "$TARGET" -quickout "$PWD/reports/zap.json" -quickprogress
kill $APP_PID 2>/dev/null
if [ ! -s reports/zap.json ]; then
  echo "[CI]   -> FAIL: ZAP produced no report"; FAIL=1
else
  HIGHS=$(python3 -c "import json;d=json.load(open('reports/zap.json'));\
print(sum(1 for s in d['site'] for a in s['alerts'] if a['riskcode']=='3'))")
  python3 -c "import json;d=json.load(open('reports/zap.json'));\
[print('[CI]     ', a['riskdesc'], '->', a['alert']) for s in d['site'] for a in s['alerts']]"
  if [ "$HIGHS" -gt 0 ]; then
    echo "[CI]   -> FAIL: $HIGHS high-risk DAST alert(s)"; FAIL=1
  else
    echo "[CI]   -> pass: no high-risk DAST alerts"
  fi
fi

echo "=================================================="
if [ "$FAIL" -ne 0 ]; then
  echo "[CI] BUILD BLOCKED - fix the findings above"; exit 1
fi
echo "[CI] All gates passed - release allowed"; exit 0
