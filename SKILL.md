---
name: crazydomains-domain-tools-mcp
description: Manage CrazyDomains / Dreamscape Reseller domains, DNS records, transfers, customers, and DNS security audits via crazydomains-domain-tools-mcp.
---

# CrazyDomains Domain Tools MCP Skill

1. Call `account` with `{"action":"security_policy"}` first to inspect active mode (`read-only`, `free-write`, `paid`, `full`), allowed/protected domains, and exposed actions.
2. Always use `dns` with `{"action":"set"}` (safe merge-write) or `{"action":"delete"}` with `"dryRun": true` before mutating production zones. Never use `dns.replace` unless explicitly requested.
3. Protected records (`@` MX/NS/SPF, `_dmarc`, `_domainkey`, `@` CAA) require `"force": true` after reviewing `dryRun` output. Automatic local backups are created before every DNS mutation (`dns.list_backups`, `dns.restore_backup`).
4. Paid actions (`register`, `renew`, `transfers.create`, `billing.*`) are hidden and blocked unless `CRAZYDOMAINS_ALLOW_PAID=1` / `CRAZYDOMAINS_MODE=paid|full`. Check `account.balance` and `account.pricing` before paid mutations and confirm with the user.
5. Set `CRAZYDOMAINS_SANDBOX=1` when testing against the Dreamscape Reseller sandbox (`reseller-api.sandbox.ds.network`).
