#!/usr/bin/env bash
# Build + start the full Arbiter stack PLUS the SRE-autopilot demo overlay,
# then prune dangling images so repeated `--build` runs don't leave `<none>`
# entries piling up in `docker images`.
#
# Usage (from anywhere):
#   demo-sre/up.sh               # build, start, prune
#   demo-sre/up.sh --no-prune    # skip the prune step
#   demo-sre/up.sh --down        # tear down instead
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

NO_PRUNE=0
DOWN=0
for arg in "$@"; do
  case "$arg" in
    --no-prune) NO_PRUNE=1 ;;
    --down)     DOWN=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [[ "$DOWN" == "1" ]]; then
  exec docker compose \
    -f "$ROOT/deploy/docker-compose.yml" \
    -f "$HERE/docker-compose.demo.yml" \
    down
fi

docker compose \
  -f "$ROOT/deploy/docker-compose.yml" \
  -f "$HERE/docker-compose.demo.yml" \
  up --build -d

if [[ "$NO_PRUNE" != "1" ]]; then
  echo
  echo "Pruning dangling images..."
  docker image prune -f
fi
