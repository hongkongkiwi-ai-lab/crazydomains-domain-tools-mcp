---
name: crazydomains-domain-tools-mcp
description: Manage CrazyDomains / Dreamscape Reseller domains, DNS records, transfers, customers, and DNS security audits via crazydomains-domain-tools-mcp.
---

# CrazyDomains Domain Tools MCP

Fast Rust MCP server and CLI for the CrazyDomains / Dreamscape Networks Reseller REST API (`https://reseller-api.ds.network/domains/v1`, sandbox `https://reseller-api.sandbox.ds.network/domains/v1`) with safe merge-write DNS, automatic local DNS backups, DNS security audits, customer management, domain transfers, and role-based security guardrails. Runs over stdio, Streamable HTTP (`serve`), and direct CLI (`call` / `cli`).

## Installation

```bash
# Install binary directly from GitHub
cargo install --git https://github.com/hongkongkiwi-ai-lab/crazydomains-domain-tools-mcp --locked

# Or build from a local checkout
git clone https://github.com/hongkongkiwi-ai-lab/crazydomains-domain-tools-mcp.git
cd crazydomains-domain-tools-mcp
cargo build --release
# Binary: target/release/crazydomains-domain-tools-mcp
```

## Configuration & Environment Variables

### Credentials & Upstream API

| Variable | Required | Default | Description |
|---|---|---|---|
| `CRAZYDOMAINS_API_KEY` | Yes* | unset | Dreamscape / CrazyDomains Reseller API key (signs `Api-Signature = MD5(request_id + api_key)`). |
| `CRAZYDOMAINS_RESELLER_ID` | No | unset | Optional Reseller ID header (`Api-Reseller-Id`). |
| `CRAZYDOMAINS_SANDBOX` | No | `0` | Set `1` / `true` to target `https://reseller-api.sandbox.ds.network/domains/v1`. |
| `CRAZYDOMAINS_API_BASE_URL` | No | `https://reseller-api.ds.network/domains/v1` | Override upstream API base URL. |
| `CRAZYDOMAINS_PROXY_URL` | No* | unset | Optional reverse proxy URL (forwards `Authorization: Bearer $CRAZYDOMAINS_PROXY_TOKEN`). |
| `CRAZYDOMAINS_PROXY_TOKEN` | No | unset | Optional Bearer token for `CRAZYDOMAINS_PROXY_URL`. |

### Security Policy, Guardrails & Backups

| Variable | Default | Description |
|---|---|---|
| `CRAZYDOMAINS_MODE` | `free-write` | Role preset: `read-only`, `free-write`, `paid`, or `full`. |
| `CRAZYDOMAINS_READ_ONLY` | `0` | Set `1` to enforce read-only mode. |
| `CRAZYDOMAINS_ALLOW_WRITE` / `CRAZYDOMAINS_ALLOW_DESTRUCTIVE` | preset | Fine-grained write and destructive toggles. |
| `CRAZYDOMAINS_ALLOW_PAID` / `CRAZYDOMAINS_ALLOW_PURCHASE` | `0` | Set `1` to expose and allow paid actions (`register`, `renew`, `transfers.create`, `billing.*`). |
| `CRAZYDOMAINS_ALLOW_TRANSFER` / `CRAZYDOMAINS_ALLOW_UNLOCK` | `0` | Opt-in toggles for transfers and domain unlock. |
| `CRAZYDOMAINS_ALLOW_DNS_WRITE` / `CRAZYDOMAINS_ALLOW_DNS_REPLACE` | `1` / `0` | Control DNS merge-write vs full-zone `dns.replace`. |
| `CRAZYDOMAINS_MAX_PURCHASE_USD` | unset | Spend cap in USD checked before paid actions. |
| `CRAZYDOMAINS_ALLOWED_DOMAINS` / `CRAZYDOMAINS_PROTECTED_DOMAINS` | unset | Comma-separated domain allowlist / denylist (supports `*.example.com.au`). |
| `CRAZYDOMAINS_ENABLED_FEATURES` / `CRAZYDOMAINS_DISABLED_FEATURES` | unset | Feature-level include/exclude filters. |
| `CRAZYDOMAINS_ENABLED_TOOLS` / `CRAZYDOMAINS_DISABLED_TOOLS` | unset | Tool-level include/exclude filters. |
| `CRAZYDOMAINS_ENABLED_ACTIONS` / `CRAZYDOMAINS_DISABLED_ACTIONS` | unset | Action-level include/exclude filters. |
| `CRAZYDOMAINS_BACKUP_DIR` | `~/.local/share/crazydomains-mcp/backups` | Directory for automatic pre-mutation DNS backups. |
| `CRAZYDOMAINS_DISABLE_BACKUPS` | `0` | Set `1` to disable automatic DNS backups. |
| `CRAZYDOMAINS_AUDIT_LOG` | unset | Optional path to append mutation audit logs. |

### HTTP Server & Outbound Proxy

| Variable | Default | Description |
|---|---|---|
| `CRAZYDOMAINS_MCP_HOST` | `127.0.0.1` | Bind host for `serve`. |
| `CRAZYDOMAINS_MCP_PORT` | `8080` | Bind port for `serve`. |
| `CRAZYDOMAINS_MCP_API_KEY` / `MCP_API_KEY` | unset | Optional Bearer / `X-API-Key` required on HTTP `/mcp`. |
| `MCP_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `SOCKS_PROXY` | unset | Outbound proxy env vars (overridden by `--proxy`). |
| `NO_PROXY` | unset | Comma-separated proxy bypass list (overridden by `--no-proxy`). |
| `MCP_PROXY_INSECURE` | `0` | Set `1` to allow insecure TLS through corporate MITM proxies. |

## CLI Usage

Binary name: `crazydomains-domain-tools-mcp`. Global options `--proxy <URL>` and `--no-proxy <LIST>` apply to all subcommands.

```bash
# Run MCP server over stdio (default when omitted)
crazydomains-domain-tools-mcp
crazydomains-domain-tools-mcp stdio

# Run Streamable HTTP MCP server (POST /mcp, GET /health)
crazydomains-domain-tools-mcp serve --host 127.0.0.1 --port 8080 --api-key "$CRAZYDOMAINS_MCP_API_KEY"

# Print available MCP tools as JSON (filtered by active security policy)
crazydomains-domain-tools-mcp list-tools

# Invoke a tool directly (`call` or `cli` alias)
crazydomains-domain-tools-mcp call account --args '{"action":"security_policy"}'
crazydomains-domain-tools-mcp cli account --args '{"action":"balance"}'
crazydomains-domain-tools-mcp call dns --args '{"action":"security_audit","domain":"example.com.au"}'
```

## MCP Server Usage

### Stdio (`mcpServers`)

```json
{
  "mcpServers": {
    "crazydomains": {
      "command": "/path/to/crazydomains-domain-tools-mcp",
      "args": ["stdio"],
      "env": {
        "CRAZYDOMAINS_API_KEY": "your-api-key",
        "CRAZYDOMAINS_MODE": "free-write"
      }
    }
  }
}
```

### Streamable HTTP

Start `crazydomains-domain-tools-mcp serve --host 127.0.0.1 --port 8080 --api-key "$CRAZYDOMAINS_MCP_API_KEY"` and connect to `http://127.0.0.1:8080/mcp` (`GET /health` for health checks).

## Tools

Tools and action enums are dynamically filtered in `tools/list` and enforced on `tools/call` based on the active security policy:

| Tool | Cost Tier | Actions |
|---|---|---|
| `domains` | Free (paid gated) | `list`, `get`, `check`, `get_nameservers`, `set_nameservers`, `set_lock`, `set_autorenew`, `set_privacy`, `get_contacts`, `set_contacts`, `get_auth_code`, `dnssec_list`, `dnssec_add`, `dnssec_delete`, `hosts_list`, `hosts_create`, `hosts_delete`; paid: `register`, `renew` |
| `dns` | Free | `get`, `set`, `delete`, `replace`, `security_audit`, `apply_security_preset`, `list_backups`, `restore_backup` |
| `transfers` | Free + paid `create` | `check`, `get`; paid: `create` |
| `customers` | Free | `list`, `get`, `create`, `update` |
| `account` | Free | `balance`, `tlds`, `pricing`, `security_policy` |
| `billing` | Paid only (hidden by default) | `domain_register`, `domain_renew`, `domain_transfer` |

## Operational Rules & Safety Guardrails

1. **Inspect policy first:** Call `account` with `{"action":"security_policy"}` first to inspect the active mode (`read-only`, `free-write`, `paid`, `full`), allowed/protected domains, and exposed actions.
2. **Always dry-run DNS mutations:** Use `dns` with `{"action":"set"}` (safe merge-write) or `{"action":"delete"}` with `"dryRun": true` before mutating production zones. Never use `dns.replace` unless explicitly requested.
3. **Protected records & backups:** Protected records (`@` MX/NS/SPF, `_dmarc`, `_domainkey`, `@` CAA) require `"force": true` after reviewing `dryRun` output. Automatic local backups are created before every DNS mutation (`dns.list_backups`, `dns.restore_backup`).
4. **Paid action confirmation:** Paid actions (`register`, `renew`, `transfers.create`, `billing.*`) are hidden and blocked unless `CRAZYDOMAINS_ALLOW_PAID=1` / `CRAZYDOMAINS_MODE=paid|full`. Check `account.balance` and `account.pricing` before paid mutations and confirm with the user.
5. **Sandbox testing:** Set `CRAZYDOMAINS_SANDBOX=1` when testing against the Dreamscape Reseller sandbox (`reseller-api.sandbox.ds.network`).
