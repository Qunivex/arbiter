#!/usr/bin/env pwsh
# Build + start the full Arbiter stack PLUS the SRE-autopilot demo overlay,
# then prune dangling images so repeated `--build` runs don't leave `<none>`
# entries piling up in `docker images`.
#
# Usage (from repo root or anywhere):
#   demo-sre\up.ps1                # build, start, prune
#   demo-sre\up.ps1 -NoPrune       # skip the prune step
#   demo-sre\up.ps1 -Down          # tear down instead
param(
    [switch]$NoPrune,
    [switch]$Down
)

$ErrorActionPreference = "Stop"

$root        = Split-Path -Parent $PSScriptRoot
$baseCompose = Join-Path $root "deploy\docker-compose.yml"
$demoCompose = Join-Path $PSScriptRoot "docker-compose.demo.yml"

if ($Down) {
    docker compose -f $baseCompose -f $demoCompose down
    exit $LASTEXITCODE
}

docker compose -f $baseCompose -f $demoCompose up --build -d
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $NoPrune) {
    Write-Host "`nPruning dangling images..." -ForegroundColor Cyan
    docker image prune -f
}
