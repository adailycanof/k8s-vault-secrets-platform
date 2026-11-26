#!/usr/bin/env bash
# Build the whole lab: kind cluster -> cert-manager, External Secrets, Vault ->
# init/unseal/configure Vault -> demo workload.
#   CREATE_CLUSTER=false ./scripts/up.sh   # reuse the current kube context (CI does this)
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need kubectl helm jq openssl
# shellcheck source=platform/versions.env
source "$REPO_ROOT/platform/versions.env"

if [[ "${CREATE_CLUSTER:-true}" == "true" ]]; then
  need kind
  if ! kind get clusters 2>/dev/null | grep -qx vault-lab; then
    log "Creating kind cluster vault-lab"
    kind create cluster --config "$REPO_ROOT/kind/cluster.yaml" --wait 120s
  fi
  kubectl config use-context kind-vault-lab >/dev/null
fi

log "Helm repositories"
helm repo add jetstack https://charts.jetstack.io --force-update >/dev/null
helm repo add external-secrets https://charts.external-secrets.io --force-update >/dev/null
helm repo add hashicorp https://helm.releases.hashicorp.com --force-update >/dev/null

log "cert-manager $CERT_MANAGER_CHART_VERSION"
helm upgrade --install cert-manager jetstack/cert-manager \
  --namespace cert-manager --create-namespace \
  --version "$CERT_MANAGER_CHART_VERSION" \
  -f "$REPO_ROOT/platform/cert-manager-values.yaml" --wait --timeout 5m

log "External Secrets $ESO_CHART_VERSION"
helm upgrade --install external-secrets external-secrets/external-secrets \
  --namespace external-secrets --create-namespace \
  --version "$ESO_CHART_VERSION" \
  -f "$REPO_ROOT/platform/external-secrets-values.yaml" --wait --timeout 5m

log "Vault $VAULT_CHART_VERSION"
# No --wait: the pod only turns Ready after it is unsealed.
helm upgrade --install vault hashicorp/vault \
  --namespace "$VAULT_NS" --create-namespace \
  --version "$VAULT_CHART_VERSION" \
  -f "$REPO_ROOT/platform/vault-values.yaml"
kubectl wait -n "$VAULT_NS" --for=jsonpath='{.status.phase}'=Running "pod/$VAULT_POD" --timeout=5m

"$REPO_ROOT/scripts/vault-init.sh"
"$REPO_ROOT/scripts/vault-configure.sh"
kubectl wait -n "$VAULT_NS" --for=condition=Ready "pod/$VAULT_POD" --timeout=2m

log "Demo workload"
kubectl apply -k "$REPO_ROOT/manifests"
kubectl wait -n demo --for=condition=Ready externalsecret/demo-app-credentials --timeout=3m
kubectl wait -n demo --for=condition=Ready certificate/demo-app-tls --timeout=3m
kubectl rollout status -n demo deployment/demo-app --timeout=3m

ok "lab is up. Next: ./scripts/verify.sh"
