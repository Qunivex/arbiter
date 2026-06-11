#!/usr/bin/env pwsh
# Build + start Arbiter, then prune dangling intermediate-stage images
# (the `<none>` entries left by the multi-stage Dockerfile's ui-build stage).
$ErrorActionPreference = "Stop"
$composeFile = Join-Path $PSScriptRoot "docker-compose.yml"
docker compose -f $composeFile up --build -d
if ($LASTEXITCODE -eq 0) { docker image prune -f }
