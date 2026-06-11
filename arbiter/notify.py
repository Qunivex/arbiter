"""Approval routing — webhook / Slack notifications with signed callbacks.

When a REQUIRE_APPROVAL verdict creates an approval, Arbiter POSTs a JSON
payload to ARBITER_APPROVAL_WEBHOOK_URL (if configured). The payload includes
one-click approve/deny URLs back to the admin server, each carrying an HMAC
signature over (approval_id | op | expiry) — so the webhook receiver (Slack,
Teams, a pager bridge) needs no Arbiter credentials, and a forged or expired
callback is rejected.

If the URL looks like a Slack incoming webhook, the payload is formatted as
Slack blocks; otherwise it is plain JSON.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import time
import urllib.request
from typing import Any

log = logging.getLogger("arbiter.notify")

CALLBACK_TTL_S = 24 * 3600


def sign_callback(secret: str, approval_id: str, op: str, exp: int) -> str:
    msg = f"{approval_id}|{op}|{exp}"
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()


def verify_callback(secret: str, approval_id: str, op: str, exp: str, sig: str) -> bool:
    try:
        exp_i = int(exp)
    except (TypeError, ValueError):
        return False
    if time.time() > exp_i:
        return False
    expected = sign_callback(secret, approval_id, op, exp_i)
    return hmac.compare_digest(sig or "", expected)


class ApprovalNotifier:
    def __init__(self, webhook_url: str, webhook_secret: str,
                 callback_base_url: str) -> None:
        self.webhook_url = webhook_url
        self.secret = webhook_secret
        self.base_url = callback_base_url.rstrip("/")

    def __call__(self, approval: dict[str, Any]) -> None:
        if not self.webhook_url:
            return
        # Fire from a thread: notification must never block the decision path.
        threading.Thread(target=self._send, args=(approval,), daemon=True).start()

    def _callback_url(self, approval_id: str, op: str) -> str:
        exp = int(time.time()) + CALLBACK_TTL_S
        sig = sign_callback(self.secret, approval_id, op, exp)
        return (f"{self.base_url}/admin/v1/approvals/{approval_id}/callback"
                f"?op={op}&exp={exp}&sig={sig}")

    def _send(self, approval: dict[str, Any]) -> None:
        approve = self._callback_url(approval["id"], "approve")
        deny = self._callback_url(approval["id"], "deny")
        text = (f"Approval needed: agent `{approval['agent_id']}` wants "
                f"`{approval['action']}` — {approval['reason']}")

        if "hooks.slack.com" in self.webhook_url:
            payload: dict[str, Any] = {
                "text": text,
                "blocks": [
                    {"type": "section",
                     "text": {"type": "mrkdwn",
                              "text": text + f"\n```{json.dumps(approval['params'])[:500]}```"}},
                    {"type": "actions", "elements": [
                        {"type": "button", "style": "primary", "url": approve,
                         "text": {"type": "plain_text", "text": "Approve"}},
                        {"type": "button", "style": "danger", "url": deny,
                         "text": {"type": "plain_text", "text": "Deny"}},
                    ]},
                ],
            }
        else:
            payload = {"event": "approval.created", "approval": approval,
                       "approve_url": approve, "deny_url": deny}

        try:
            req = urllib.request.Request(
                self.webhook_url, data=json.dumps(payload, default=str).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=5)  # noqa: S310
        except Exception as exc:
            log.warning("approval webhook failed: %s", exc)
