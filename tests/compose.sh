#!/usr/bin/env bash
# The pilot's setup (docs/PILOT.md) on a Linux host: compose up, a question through the
# sensor, a sign-in, the report. Needs Docker, sudo and the internet; CI runs it.
#   tests/compose.sh            published ports
#   tests/compose.sh host       the sensor on the host's network
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-ports}
compose=(docker compose)
trap '"${compose[@]}" logs --tail 40; "${compose[@]}" down' EXIT

if [ "$mode" = host ]; then
  python3 - > /tmp/compose-host.yml <<'PY'
text = open("docker-compose.yml").read()
ports = '    ports:\n      - "53:53/udp"\n      - "53:53/tcp"\n'
assert text.count(ports) == 1
print(text.replace(ports, "    network_mode: host\n"), end="")
PY
  compose=(docker compose --project-directory . -f /tmp/compose-host.yml)
fi

mkdir -p data && touch data/allowlist.txt && sudo chown -R 10001 data
"${compose[@]}" run --rm -T --entrypoint python admin -c "
from pathlib import Path
from app.admin.auth import save_password
save_password(Path('/data/admin.json'), 'only for this test')"
"${compose[@]}" up -d --wait --wait-timeout 90

uv run python -m app.query example.com --server 127.0.0.1 --port 53 | tee /dev/stderr | grep -q NOERROR
code=$(curl -s -o /dev/null -w '%{http_code}' -d 'password=only for this test' http://127.0.0.1:8053/login)
test "$code" = 303
sleep 2 # the log is written in batches
"${compose[@]}" exec -T admin python -m app.report --db /data/queries.db --days 1 | tee /dev/stderr | grep -q "1 devices"
