#!/usr/bin/env bash
# Shared helpers. Sourced, not executed.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS_DIR="${SECRETS_DIR:-$REPO_ROOT/.secrets}"   # gitignored; holds lab unseal keys + tokens
VAULT_NS="${VAULT_NS:-vault}"
VAULT_POD="${VAULT_POD:-vault-0}"
export REPO_ROOT SECRETS_DIR VAULT_NS VAULT_POD

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ✓\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m  ✗\033[0m %s\n' "$*" >&2; return 1; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

need() {
  local bin
  for bin in "$@"; do
    command -v "$bin" >/dev/null 2>&1 || die "missing required tool: $bin"
  done
}

# Run the vault CLI inside the Vault pod. The token travels on stdin, never on
# a command line, so it does not show up in `ps` on either side.
#   v  <args>     no input
#   vin <args>    forwards this function's stdin after the token
_vault_exec() {
  kubectl exec -i -n "$VAULT_NS" "$VAULT_POD" -c vault -- \
    sh -c 'IFS= read -r VAULT_TOKEN; export VAULT_TOKEN; exec vault "$@"' vault "$@"
}

v() {
  printf '%s\n' "${VAULT_TOKEN:?VAULT_TOKEN not set}" | _vault_exec "$@"
}

vin() {
  { printf '%s\n' "${VAULT_TOKEN:?VAULT_TOKEN not set}"; cat; } | _vault_exec "$@"
}

# Exported so checks that run in `bash -c` subshells can use them too.
export -f _vault_exec v vin

load_root_token() {
  [[ -f "$SECRETS_DIR/vault-init.json" ]] || die "no $SECRETS_DIR/vault-init.json; run scripts/vault-init.sh first"
  VAULT_TOKEN="$(jq -r .root_token "$SECRETS_DIR/vault-init.json")"
  export VAULT_TOKEN
}

# retry <attempts> <sleep> <cmd...>
retry() {
  local attempts=$1 delay=$2 i
  shift 2
  for ((i = 1; i <= attempts; i++)); do
    if "$@"; then return 0; fi
    sleep "$delay"
  done
  return 1
}
