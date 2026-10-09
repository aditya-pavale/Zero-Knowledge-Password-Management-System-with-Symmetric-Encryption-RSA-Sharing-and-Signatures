#!/usr/bin/env bash
# Same scans as CI, locally: Bandit + Semgrep (+ ZAP if Docker and a running server), then the analyzer.
#   tools/scan.sh                       (ZAP target: ZAP_TARGET=http://localhost:8000)
set -uo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-.venv/bin/python}; BIN=$(dirname "$PY"); mkdir -p reports

echo "== Bandit";  "$BIN/bandit" -r vault config -x tests -f json -o reports/bandit.json -q; "$BIN/bandit" -r vault config -q -ll || true
echo "== Semgrep"
if [ -x "$BIN/semgrep" ] || command -v semgrep >/dev/null; then
  SG=$([ -x "$BIN/semgrep" ] && echo "$BIN/semgrep" || echo semgrep)
  "$SG" scan --metrics=off --quiet --config p/python --config p/django --config p/javascript --config p/secrets \
    --exclude frontend/static/vendor --exclude tests --json -o reports/semgrep.json .
else echo "(semgrep not installed: pip install semgrep)"; fi

ARGS=(); TARGET=${ZAP_TARGET:-http://localhost:8000}
if command -v docker >/dev/null && curl -fsS "$TARGET/api/health" >/dev/null 2>&1; then
  echo "== OWASP ZAP baseline against $TARGET"
  docker run --rm --network host -v "$PWD/reports:/zap/wrk:rw" -v "$PWD/tools:/zap/rules:ro" \
    ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t "$TARGET" -c /zap/rules/zap-rules.tsv -J zap.json -r zap.html -I
  ARGS=(--zap reports/zap.json)
else echo "== Skipping ZAP (needs Docker and a running server at $TARGET)"; fi

echo "== AI analyzer"
python3 tools/analyze.py --bandit reports/bandit.json --semgrep reports/semgrep.json "${ARGS[@]}"
