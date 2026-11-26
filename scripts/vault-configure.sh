#!/usr/bin/env bash
# Vault configuration as code. Idempotent: safe to run again at any time.
#   - audit device -> stdout (collected by the cluster log shipper)
#   - KV v2 for static secrets
#   - two-tier PKI (root -> intermediate), signing role for the demo app
#   - Kubernetes auth with one role per ServiceAccount, audience-bound
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need kubectl jq openssl

load_root_token
umask 077

mounted()      { v secrets list -format=json | jq -e --arg p "$1/" 'has($p)' >/dev/null; }
auth_enabled() { v auth list -format=json | jq -e --arg p "$1/" 'has($p)' >/dev/null; }

log "Audit device"
if ! v audit list -format=json 2>/dev/null | jq -e 'has("stdout/")' >/dev/null; then
  v audit enable -path=stdout file file_path=stdout log_raw=false >/dev/null
fi
ok "every request is audit-logged (HMAC'd values) to stdout"

log "Policies"
for f in "$REPO_ROOT"/vault/policies/*.hcl; do
  name="$(basename "$f" .hcl)"
  vin policy write "$name" - <"$f" >/dev/null
  ok "policy $name"
done

log "KV v2"
mounted secret || v secrets enable -path=secret -version=2 kv >/dev/null
if ! v kv get -mount=secret demo/app >/dev/null 2>&1; then
  # Generated here and sent over stdin; never echoed or written to disk.
  openssl rand -base64 24 | tr -d '\n' |
    vin kv put -mount=secret demo/app password=- >/dev/null
  v kv patch -mount=secret demo/app username=demo-app >/dev/null
fi
ok "secret/demo/app present"

log "PKI"
if ! mounted pki; then
  v secrets enable pki >/dev/null
  v secrets tune -max-lease-ttl=87600h pki >/dev/null
  v write -field=certificate pki/root/generate/internal \
    common_name="Vault Lab Root CA" issuer_name=root-2026 \
    key_type=ec key_bits=256 ttl=87600h >/dev/null
  v write pki/config/urls \
    issuing_certificates="http://vault.vault.svc:8200/v1/pki/ca" \
    crl_distribution_points="http://vault.vault.svc:8200/v1/pki/crl" >/dev/null
fi
v read -field=certificate pki/cert/ca >"$SECRETS_DIR/root-ca.pem"
ok "root CA (10y, offline-style: only signs the intermediate)"

if ! mounted pki_int; then
  v secrets enable -path=pki_int pki >/dev/null
  v secrets tune -max-lease-ttl=43800h pki_int >/dev/null
  csr="$(v write -field=csr pki_int/intermediate/generate/internal \
    common_name="Vault Lab Intermediate CA" key_type=ec key_bits=256)"
  signed="$(printf '%s\n' "$csr" | vin write -field=certificate pki/root/sign-intermediate \
    csr=- format=pem_bundle ttl=43800h)"
  printf '%s\n' "$signed" | vin write pki_int/intermediate/set-signed certificate=- >/dev/null
  v write pki_int/config/urls \
    issuing_certificates="http://vault.vault.svc:8200/v1/pki_int/ca" \
    crl_distribution_points="http://vault.vault.svc:8200/v1/pki_int/crl" >/dev/null
fi
v write pki_int/roles/demo-app \
  allowed_domains="demo.svc,demo.svc.cluster.local" \
  allow_subdomains=true allow_bare_domains=false allow_localhost=false \
  allow_ip_sans=false enforce_hostnames=true require_cn=false \
  server_flag=true client_flag=false \
  key_type=ec key_bits=256 max_ttl=72h >/dev/null
ok "intermediate CA + role demo-app (*.demo.svc only, max 72h, EC P-256)"

log "Kubernetes auth"
auth_enabled kubernetes || v auth enable kubernetes >/dev/null
# In-cluster: Vault uses its own ServiceAccount + CA for TokenReview.
v write auth/kubernetes/config kubernetes_host="https://kubernetes.default.svc:443" >/dev/null

v write auth/kubernetes/role/eso-demo \
  bound_service_account_names=vault-reader \
  bound_service_account_namespaces=demo \
  audience=vault \
  token_policies=eso-demo token_ttl=15m token_max_ttl=30m >/dev/null
ok "role eso-demo     <- demo/vault-reader (aud=vault)"

v write auth/kubernetes/role/cert-manager-demo \
  bound_service_account_names=vault-issuer \
  bound_service_account_namespaces=demo \
  audience="vault://demo/vault" \
  token_policies=pki-demo token_ttl=10m token_max_ttl=20m >/dev/null
ok "role cert-manager-demo <- demo/vault-issuer (aud=vault://demo/vault)"

log "Operator token for day-2 rotation (no root needed)"
if [[ ! -s "$SECRETS_DIR/admin-token" ]]; then
  v token create -policy=secrets-admin -ttl=24h -display-name=secrets-admin -field=token \
    >"$SECRETS_DIR/admin-token"
fi
ok "secrets-admin token in $SECRETS_DIR/admin-token (24h)"
