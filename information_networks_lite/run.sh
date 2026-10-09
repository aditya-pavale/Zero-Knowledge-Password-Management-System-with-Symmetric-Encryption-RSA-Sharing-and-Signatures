#!/usr/bin/env bash
# ./run.sh          set everything up and start the vault at http://127.0.0.1:8000
# ./run.sh --demo   same, and also create demo users alice_* / bob_* (needs node)
# ./run.sh --test   run all tests (python + node)
set -euo pipefail
cd "$(dirname "$0")"

[ -d .venv ] || python3 -m venv .venv
PIP="pip install -q --default-timeout 60 --retries 5"   # tolerant of slow networks
if [ "${1:-}" = "--test" ]; then
  .venv/bin/$PIP -r requirements-dev.txt
  .venv/bin/python -m pytest -q
  node --test tests/*.test.mjs
  exit
fi

.venv/bin/$PIP -r requirements.txt
.venv/bin/python manage.py migrate -v 0
if [ "${1:-}" = "--demo" ]; then
  .venv/bin/python manage.py runserver 127.0.0.1:8000 --noreload >/dev/null 2>&1 &
  trap 'kill $!' EXIT
  until curl -s -o /dev/null http://127.0.0.1:8000/; do sleep 0.3; done
  node demo.mjs
  kill $! ; trap - EXIT; sleep 0.5
fi
echo "Open http://127.0.0.1:8000"
exec .venv/bin/python manage.py runserver 127.0.0.1:8000
