#!/usr/bin/env bash
# ./run.sh          set everything up and start the vault at http://127.0.0.1:8000
# ./run.sh --demo   same, and first create demo users alice_* / bob_* (needs node)
# ./run.sh --test   run all tests (python + node)
set -euo pipefail
cd "$(dirname "$0")"
PORT=8000

need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing '$1'. $2" >&2; exit 1; }; }
need python3 "Install Python 3.10 or newer (Ubuntu: sudo apt install python3 python3-venv)."

# a half-created venv (python3-venv missing) has no pip: remove it and say what to install
[ -x .venv/bin/pip ] || { rm -rf .venv; python3 -m venv .venv 2>/dev/null || { echo "Could not create a virtualenv. Ubuntu/Debian: sudo apt install python3-venv" >&2; exit 1; }; }
PIP="pip install -q --default-timeout 60 --retries 5"   # tolerant of slow networks

if [ "${1:-}" = "--test" ]; then
  need node "Install Node.js 20 or newer (needed for the browser-crypto tests)."
  .venv/bin/$PIP -r requirements-dev.txt
  .venv/bin/python -m pytest -q
  node --test tests/*.test.mjs
  exit
fi

# refuse to start if something already answers on the port (the demo would talk to the wrong server)
if curl -s -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; then
  echo "Port $PORT is already in use. Stop the other server first (Ctrl+C in its terminal, or: fuser -k $PORT/tcp)." >&2
  exit 1
fi

.venv/bin/$PIP -r requirements.txt
.venv/bin/python manage.py migrate -v 0
.venv/bin/python manage.py clearsessions   # drop expired login sessions

if [ "${1:-}" = "--demo" ]; then
  need node "Install Node.js 20 or newer (the demo creates users with the browser's own crypto code)."
  .venv/bin/python manage.py runserver 127.0.0.1:$PORT --noreload >/dev/null 2>&1 &
  trap 'kill $!' EXIT
  for _ in $(seq 60); do curl -s -o /dev/null "http://127.0.0.1:$PORT/" && break; sleep 0.5; done
  node demo.mjs
  kill $! ; trap - EXIT; sleep 0.5
  echo "NOTE: the demo users have publicly known passwords and now live in db.sqlite3. Delete that file before any real use."
fi
echo "Open http://127.0.0.1:$PORT"
exec .venv/bin/python manage.py runserver 127.0.0.1:$PORT
