#!/usr/bin/env bash
# The pilot's setup (docs/PILOT.md) on a Linux host: compose up, a question through the
# sensor, a sign-in, the report. Needs Docker, sudo and the internet; CI runs it.
#   tests/compose.sh            published ports
#   tests/compose.sh host       the sensor on the host's network
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-ports}
trap 'docker compose logs --tail 40; docker compose down' EXIT

SENSOR_ADDRESS=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
export SENSOR_ADDRESS
if [ "$mode" = host ]; then
  export COMPOSE_FILE=docker-compose.yml:docker-compose.host.yml
  sudo sysctl -w net.ipv4.ip_unprivileged_port_start=53
fi

mkdir -p data && touch data/allowlist.txt && sudo chown -R 10001 data
docker compose run --rm -T --entrypoint python admin -c "
from pathlib import Path
from app.admin.auth import save_password
save_password(Path('/data/admin.json'), 'only for this test')"
docker compose up -d --wait --wait-timeout 90

uv run python -m app.query example.com --server "$SENSOR_ADDRESS" --port 53 > answer.txt
cat answer.txt && grep -q NOERROR answer.txt
code=$(curl -s -o /dev/null -w '%{http_code}' -d 'password=only for this test' http://127.0.0.1:8053/login)
test "$code" = 303
sleep 2 # the log is written in batches
docker compose exec -T admin python -m app.report --db /data/queries.db --days 1 > report.md
cat report.md && grep -q "1 devices" report.md
docker compose logs --no-color > console.txt
if grep -q "example\.com" console.txt; then
  echo "a lookup was printed on the console" >&2
  exit 1
fi
