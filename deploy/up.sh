#!/usr/bin/env bash
# Build + start Arbiter, then prune dangling intermediate-stage images
# (the `<none>` entries left by the multi-stage Dockerfile's ui-build stage).
set -e
cd "$(dirname "$0")"
docker compose -f docker-compose.yml up --build -d
docker image prune -f
