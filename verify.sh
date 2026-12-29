#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

cargo test -q
cargo clippy -q --all-targets -- -D warnings

if [[ "${1:-}" == "--live" ]]; then
  if [[ -z "${CRAZYDOMAINS_PROXY_URL:-}" && -z "${CRAZYDOMAINS_API_KEY:-}" ]]; then
    echo "Set CRAZYDOMAINS_API_KEY (or CRAZYDOMAINS_PROXY_URL) for --live" >&2
    exit 1
  fi
  bin="target/debug/crazydomains-domain-tools-mcp"
  cargo build -q
  "$bin" list-tools >/dev/null
  "$bin" call account --args '{"action":"security_policy"}'
  "$bin" call account --args '{"action":"balance"}'
fi
