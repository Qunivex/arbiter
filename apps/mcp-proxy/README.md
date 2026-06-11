# Arbiter MCP Proxy

Drop-in HTTP gateway that stands in front of your MCP server and gates every
`tools/call` through the Arbiter PDP. Pass-through for all other JSON-RPC
methods (`initialize`, `tools/list`, `ping`, …).

## Configuration

All settings come from environment variables (`ARBITER_*`):

| Variable | Required | Default | Notes |
|---|---|---|---|
| `ARBITER_PDP_URL` | yes | `http://localhost:8000` | PDP HTTP endpoint |
| `ARBITER_UPSTREAM_URL` | yes | _(empty)_ | URL of the real MCP server (`/mcp`) |
| `ARBITER_UPSTREAM_AUTH` | no | _(none)_ | full `Authorization` header to send upstream |
| `ARBITER_FAIL_MODE` | no | `closed` | `closed` denies on PDP outage, `open` allows |
| `ARBITER_APPROVAL_WAIT_SECONDS` | no | `0` | block on approval polling |
| `ARBITER_APPROVAL_POLL_INTERVAL` | no | `2.0` | seconds between polls |

## Run

```bash
uvicorn arbiter_mcp_proxy.main:app --port 9000
```

## Agent integration

Point your agent at `http://<proxy>:9000/mcp` instead of the real MCP server,
and supply your Arbiter API key:

```
Authorization: Bearer ak_<your_arbiter_api_key>
X-Arbiter-Agent-Id: my-agent-name   (optional)
```

## Decision flow

```
Agent ──► Proxy ──► PDP /v1/decide
                ◄── verdict
            ALLOW       → forward to upstream
            TRANSFORM   → forward upstream with verdict.transformed_params
            DENY        → JSON-RPC error -32002
            REQUIRE_APPROVAL → poll PDP /v1/approvals/{id}
                              (or return -32001 with approval_id immediately)
```
