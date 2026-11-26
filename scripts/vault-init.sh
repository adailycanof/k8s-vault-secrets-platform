#!/usr/bin/env bash
# Initialise (once) and unseal Vault with Shamir keys.
# Lab: 3 key shares, threshold 2, stored in .secrets/ with mode 600.
# Prod: auto-unseal with AWS KMS and hand recovery keys to separate custodians.
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need kubectl jq

umask 077
mkdir -p "$SECRETS_DIR"
init_file="$SECRETS_DIR/vault-init.json"

status() {
  # `vault status` exits 2 when sealed; that is expected, not an error.
  kubectl exec -n "$VAULT_NS" "$VAULT_POD" -c vault -- vault status -format=json 2>/dev/null || true
}

log "Waiting for the Vault API"
retry 60 2 bash -c "kubectl exec -n '$VAULT_NS' '$VAULT_POD' -c vault -- vault status -format=json >/dev/null 2>&1; [[ \$? -ne 1 ]]" \
  || die "Vault API never came up"

if [[ "$(status | jq -r .initialized)" != "true" ]]; then
  log "Initialising Vault"
  kubectl exec -n "$VAULT_NS" "$VAULT_POD" -c vault -- \
    vault operator init -key-shares=3 -key-threshold=2 -format=json >"$init_file"
  ok "init material written to $init_file (gitignored, mode 600)"
else
  ok "already initialised"
  [[ -f "$init_file" ]] || die "Vault is initialised but $init_file is missing; cannot unseal"
fi

if [[ "$(status | jq -r .sealed)" == "true" ]]; then
  log "Unsealing (2 of 3 keys)"
  for i in 0 1; do
    # Key goes over stdin, not argv
    # shellcheck disable=SC2016 # $k expands inside the pod, not here
    jq -r ".unseal_keys_b64[$i]" "$init_file" |
      kubectl exec -i -n "$VAULT_NS" "$VAULT_POD" -c vault -- \
        sh -c 'IFS= read -r k; vault operator unseal -format=json "$k" >/dev/null'
  done
fi

[[ "$(status | jq -r .sealed)" == "false" ]] || die "Vault is still sealed"
ok "Vault unsealed"
