# CrazyDomains Domain Tools MCP

Fast Rust MCP server (`stdio`, Streamable HTTP `serve`, and direct `cli`/`call`) for CrazyDomains / Dreamscape Networks Reseller REST API domains, safe merge-write DNS, customers, transfers, and security guardrails.

> Note: CrazyDomains exposes programmatic API access via its parent company's Dreamscape Networks Reseller REST API (`https://reseller-api.ds.network/domains/v1`, sandbox `https://reseller-api.sandbox.ds.network/domains/v1`), authenticated with `Api-Request-Id` and `Api-Signature = MD5(request_id + api_key)`.

See [SKILL.md](SKILL.md) for agent usage guidance and safety rules.

## Installation

```bash
cargo install --git https://github.com/hongkongkiwi-ai-lab/crazydomains-domain-tools-mcp --locked
# or build locally:
cargo build --release
```

## Tools

Tools and action enums are dynamically filtered in `tools/list` (and enforced on `tools/call`) based on your security policy and feature filters:

| Tool | Cost Tier | Actions |
| --- | --- | --- |
| `domains` | Free (paid actions gated) | `list`, `get`, `check`, `get_nameservers`, `set_nameservers`, `set_lock`, `set_autorenew`, `set_privacy`, `get_contacts`, `set_contacts`, `get_auth_code`, `dnssec_list`, `dnssec_add`, `dnssec_delete`, `hosts_list`, `hosts_create`, `hosts_delete`, + paid `register`, `renew` |
| `dns` | Free | `get`, `set`, `delete`, `replace`, `security_audit`, `apply_security_preset`, `list_backups`, `restore_backup` |
| `transfers` | Free + paid `create` | `check`, `get`, + paid `create` |
| `customers` | Free | `list`, `get`, `create`, `update` |
| `account` | Free | `balance`, `tlds`, `pricing`, `security_policy` |
| `billing` | Paid only (hidden by default) | `domain_register`, `domain_renew`, `domain_transfer` |

## Mode Presets & Security Guardrails

Set `CRAZYDOMAINS_MODE` for instant role separation:

| `CRAZYDOMAINS_MODE` | Read | Free Write | Paid (`billing` / purchases) | Risky (`unlock`, `dns.replace`) |
| --- | --- | --- | --- | --- |
| `read-only` | Yes | No | No (hidden) | No (hidden) |
| `free-write` *(default)* | Yes | Yes | No (hidden) | Opt-in via env vars |
| `paid` | Yes | Yes | Yes (`billing` exposed) | Opt-in via env vars |
| `full` | Yes | Yes | Yes | Yes |

Key guardrail environment variables:
- `CRAZYDOMAINS_READ_ONLY=1`, `CRAZYDOMAINS_ALLOW_WRITE`, `CRAZYDOMAINS_ALLOW_DESTRUCTIVE`
- `CRAZYDOMAINS_ALLOW_PAID=1` / `CRAZYDOMAINS_ALLOW_PURCHASE=1`, `CRAZYDOMAINS_ALLOW_TRANSFER=1`, `CRAZYDOMAINS_ALLOW_UNLOCK=1`, `CRAZYDOMAINS_ALLOW_DNS_WRITE`, `CRAZYDOMAINS_ALLOW_DNS_REPLACE=1`
- `CRAZYDOMAINS_MAX_PURCHASE_USD` — spend cap in USD checked before paid actions
- `CRAZYDOMAINS_ALLOWED_DOMAINS`, `CRAZYDOMAINS_PROTECTED_DOMAINS` — comma-separated allowlist / denylist (supports `*.example.com.au`)
- `CRAZYDOMAINS_ENABLED_FEATURES` / `CRAZYDOMAINS_DISABLED_FEATURES` / `CRAZYDOMAINS_ENABLED_TOOLS` / `CRAZYDOMAINS_DISABLED_TOOLS` / `CRAZYDOMAINS_ENABLED_ACTIONS` / `CRAZYDOMAINS_DISABLED_ACTIONS`
- `CRAZYDOMAINS_BACKUP_DIR` (default `~/.local/share/crazydomains-mcp/backups`), `CRAZYDOMAINS_DISABLE_BACKUPS=1`, `CRAZYDOMAINS_AUDIT_LOG`

## Credentials & Networking

| Variable | Required | Description |
| --- | --- | --- |
| `CRAZYDOMAINS_API_KEY` | Yes* | Dreamscape / CrazyDomains Reseller API Key (used to sign `Api-Signature`) |
| `CRAZYDOMAINS_RESELLER_ID` | No | Optional Reseller ID header (`Api-Reseller-Id`) |
| `CRAZYDOMAINS_SANDBOX` | No | Set `1` / `true` to target `https://reseller-api.sandbox.ds.network/domains/v1` |
| `CRAZYDOMAINS_API_BASE_URL` | No | Override base URL (default `https://reseller-api.ds.network/domains/v1`) |
| `CRAZYDOMAINS_PROXY_URL` | No* | Optional reverse proxy URL (forwards `Authorization: Bearer $CRAZYDOMAINS_PROXY_TOKEN`) |
| `CRAZYDOMAINS_PROXY_TOKEN` | No | Optional Bearer token for `CRAZYDOMAINS_PROXY_URL` |

Outbound HTTP/HTTPS/SOCKS proxy flags & env vars: `--proxy`, `--no-proxy`, `MCP_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `SOCKS_PROXY`, `NO_PROXY`, `MCP_PROXY_INSECURE=1`.

## Hosting Modes & CLI Usage

```bash
# Stdio MCP Server (default)
crazydomains-domain-tools-mcp

# Streamable HTTP MCP Server (POST /mcp, GET /health)
crazydomains-domain-tools-mcp serve --host 0.0.0.0 --port 8080 --api-key "$CRAZYDOMAINS_MCP_API_KEY"

# Direct CLI
crazydomains-domain-tools-mcp list-tools
crazydomains-domain-tools-mcp cli account --args '{"action":"balance"}'
crazydomains-domain-tools-mcp call dns --args '{"action":"security_audit","domain":"example.com.au"}'
```

### MCP Client Configuration (`mcpServers`)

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

## Containers (Docker & Apple Container)

```bash
docker build -t crazydomains-domain-tools-mcp .
docker run --rm -p 8080:8080 \
  -e CRAZYDOMAINS_API_KEY=... \
  -e CRAZYDOMAINS_MCP_API_KEY=secret \
  crazydomains-domain-tools-mcp
```
