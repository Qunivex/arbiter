"""
Local development runner — no Docker required.
Requires:  Python 3.11+  and  PostgreSQL 15+ running locally.
Redis is optional (server runs fine without it, just no L2 cache).

Usage:
    python start_local.py [--skip-migrate] [--skip-seed] [--port 8000]
"""
from __future__ import annotations

import argparse
import asyncio
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent


def install_packages() -> None:
    print("→ Installing packages (pip editable installs) ...")
    packages = [
        "packages/shared",
        "packages/tenancy",
        "packages/audit_basic",
        "packages/core",
        "apps/pdp-server",
        "apps/admin-server",
    ]
    cmd = [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"]
    for pkg in packages:
        cmd += ["-e", pkg]
    subprocess.run(cmd, check=True, cwd=ROOT)


async def run_migrations() -> None:
    print("→ Running Alembic migrations ...")
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "alembic", "upgrade", "head",
        cwd=ROOT,
    )
    rc = await proc.wait()
    if rc != 0:
        print("✗ Migration failed. Make sure PostgreSQL is running and DATABASE_URL is correct.")
        sys.exit(rc)


async def run_seed() -> None:
    print("→ Seeding demo tenants ...")
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "tools/seed_demo.py",
        cwd=ROOT,
    )
    await proc.wait()


def start_server(port: int) -> None:
    print(f"\n✓ Starting PDP server on http://localhost:{port}")
    print("  Press Ctrl+C to stop.\n")
    subprocess.run(
        [
            sys.executable, "-m", "uvicorn",
            "arbiter_pdp.main:app",
            "--host", "0.0.0.0",
            "--port", str(port),
            "--reload",
            "--log-level", "info",
        ],
        cwd=ROOT,
        check=False,
    )


async def _async_main(args: argparse.Namespace) -> None:
    if not args.skip_migrate:
        await run_migrations()
    if not args.skip_seed:
        await run_seed()


def main() -> None:
    parser = argparse.ArgumentParser(description="Start Arbiter PDP locally")
    parser.add_argument("--skip-install", action="store_true", help="Skip pip install step")
    parser.add_argument("--skip-migrate", action="store_true", help="Skip Alembic migration")
    parser.add_argument("--skip-seed", action="store_true", help="Skip demo tenant seeding")
    parser.add_argument("--port", type=int, default=8000, help="PDP server port (default 8000)")
    parser.add_argument("--no-redis", action="store_true", help="Disable Redis (L1 cache only)")
    args = parser.parse_args()

    if args.no_redis:
        os.environ.setdefault("REDIS_URL", "")

    if not args.skip_install:
        install_packages()

    asyncio.run(_async_main(args))
    start_server(args.port)


if __name__ == "__main__":
    main()
