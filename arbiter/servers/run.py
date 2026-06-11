"""Boot the whole platform in one process: PDP + admin console + MCP proxy.

    python -m arbiter run

Three threaded HTTP servers over one SQLite file. For production you can run
each server in its own process (same module, --only pdp|admin|proxy) — SQLite
WAL mode keeps them consistent — or put the file on a shared volume.
"""
from __future__ import annotations

import logging
from pathlib import Path

from arbiter.config import Config
from arbiter.httpkit import serve
from arbiter.notify import ApprovalNotifier
from arbiter.service import Arbiter
from arbiter.servers import admin as admin_server
from arbiter.servers import pdp as pdp_server
from arbiter.servers import proxy as proxy_server
from arbiter.store import Database

log = logging.getLogger("arbiter.run")

UI_DIR = Path(__file__).resolve().parent.parent / "ui"


def build_arbiter(cfg: Config) -> Arbiter:
    notifier = ApprovalNotifier(
        cfg.approval_webhook_url, cfg.webhook_secret,
        cfg.callback_base_url or f"http://{cfg.host}:{cfg.admin_port}")
    return Arbiter(Database(cfg.db_path), key_secret=cfg.key_secret,
                   audit_secret=cfg.audit_secret, on_approval_created=notifier)


def start(cfg: Config | None = None, *, only: str | None = None) -> dict[str, object]:
    """Start the requested servers (all by default). Returns the server handles."""
    cfg = cfg or Config.load()
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    handles: dict[str, object] = {}

    if only in (None, "pdp", "admin"):
        arb = build_arbiter(cfg)
        handles["arbiter"] = arb
        if only in (None, "pdp"):
            handles["pdp"] = serve(pdp_server.build_router(arb, cfg),
                                   host=cfg.host, port=cfg.pdp_port, server_name="arbiter-pdp")
        if only in (None, "admin"):
            handles["admin"] = serve(admin_server.build_router(arb, cfg, UI_DIR),
                                     host=cfg.host, port=cfg.admin_port,
                                     server_name="arbiter-admin")

    if only in (None, "proxy"):
        handles["proxy"] = serve(proxy_server.build_router(cfg),
                                 host=cfg.host, port=cfg.proxy_port,
                                 server_name="arbiter-proxy")

    if cfg.fail_mode == "open":
        log.warning("=" * 70)
        log.warning("ARBITER_FAIL_MODE=open — the proxy will ALLOW calls when the "
                    "PDP is unreachable. This bypasses governance. Every fail-open "
                    "event is counted and shown in the console.")
        log.warning("=" * 70)

    log.info("Arbiter up — console: http://%s:%s  pdp: http://%s:%s  proxy: http://%s:%s",
             cfg.host, cfg.admin_port, cfg.host, cfg.pdp_port, cfg.host, cfg.proxy_port)
    return handles


def main(only: str | None = None) -> None:
    import threading
    start(only=only)
    try:
        threading.Event().wait()   # serve forever
    except KeyboardInterrupt:
        log.info("shutting down")
