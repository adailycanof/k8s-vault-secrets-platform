#!/usr/bin/env bash
# End-to-end security checks for the lab. Every check that should be denied is
# tested as well as every check that should work. Exits non-zero on any failure.
set -uo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need kubectl jq openssl

passed=0
failed=0
check() { # check "<description>" <cmd...>
  local desc=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; ((passed++)); else fail "$desc" || true; ((failed++)); fi
}
check_denied() { # inverse of check
  local desc=$1
  shift
  if "$@" >/dev/null 2>&1; then fail "$desc (was allowed!)" || true; ((failed++)); else ok "$desc"; ((passed++)); fi
}

sha() { sha256sum | cut -d' ' -f1; }
secret_field() { kubectl get secret -n demo "$1" -o "jsonpath={.data.$2}" | base64 -d; }

# Log in to Vault's Kubernetes auth with a JWT on stdin; prints the client token.
vault_login() { # vault_login <role>
  kubectl exec -i -n "$VAULT_NS" "$VAULT_POD" -c vault -- \
    vault write -field=token auth/kubernetes/login role="$1" jwt=-
}
export -f vault_login

# Run a one-shot curl pod that satisfies the "restricted" Pod Security Standard.
run_curl() { # run_curl <namespace> <name> <label-json> <curl args...>
  local ns=$1 name=$2 labels=$3
  shift 3
  kubectl delete pod -n "$ns" "$name" --ignore-not-found --wait >/dev/null
  kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $ns
  labels: $labels
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 100
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: curl
      image: quay.io/curl/curl:8.17.0@sha256:f6710cb71617689b9e3522bde531a1a59f3d39e848be4cb450c9f87c5d15c3a5
      args: $(printf '%s\n' "$@" | jq -R . | jq -sc .)
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: [ALL]}
      resources:
        limits: {cpu: 100m, memory: 32Mi}
      volumeMounts:
        - {name: ca, mountPath: /ca, readOnly: true}
  volumes:
    - name: ca
      configMap: {name: lab-root-ca, optional: true}
YAML
  local phase
  for _ in $(seq 1 60); do
    phase=$(kubectl get pod -n "$ns" "$name" -o jsonpath='{.status.phase}')
    [[ $phase == Succeeded || $phase == Failed ]] && break
    sleep 2
  done
  kubectl delete pod -n "$ns" "$name" --wait=false >/dev/null
  [[ $phase == Succeeded ]]
}

[[ -f "$SECRETS_DIR/root-ca.pem" ]] || die "missing $SECRETS_DIR/root-ca.pem; run scripts/up.sh first"
load_root_token

log "Vault"
check "Vault is initialised and unsealed" \
  bash -c "kubectl exec -n $VAULT_NS $VAULT_POD -c vault -- vault status -format=json | jq -e '.initialized and (.sealed|not)'"
check "audit device is enabled" bash -c "v audit list -format=json | jq -e 'has(\"stdout/\")'"

log "Kubernetes auth is bound to identity AND audience"
reader_jwt="$(kubectl create token -n demo vault-reader --audience vault --duration 10m)"
reader_token="$(printf '%s' "$reader_jwt" | vault_login eso-demo 2>/dev/null)"
check "demo/vault-reader (aud=vault) can log in to role eso-demo" test -n "$reader_token"
check_denied "demo/demo-app cannot log in to role eso-demo" \
  bash -c "kubectl create token -n demo demo-app --audience vault | vault_login eso-demo"
check_denied "demo/vault-reader with the default audience is rejected" \
  bash -c "kubectl create token -n demo vault-reader | vault_login eso-demo"
check_denied "demo/vault-reader cannot use the cert-manager role" \
  bash -c "printf '%s' '$reader_jwt' | vault_login cert-manager-demo"

log "Vault policies are least privilege"
check "eso-demo token can read secret/demo/app" env VAULT_TOKEN="$reader_token" bash -c "v kv get -mount=secret demo/app"
check_denied "eso-demo token cannot write secret/demo/app" \
  env VAULT_TOKEN="$reader_token" bash -c "v kv patch -mount=secret demo/app hacked=true"
check_denied "eso-demo token cannot issue certificates" \
  env VAULT_TOKEN="$reader_token" bash -c "v write pki_int/issue/demo-app common_name=x.demo.svc"
check_denied "PKI role refuses names outside demo.svc" \
  v write pki_int/issue/demo-app common_name=evil.example.com

log "External Secrets"
check "ExternalSecret is Ready" \
  kubectl wait -n demo --for=condition=Ready externalsecret/demo-app-credentials --timeout=30s
vault_pw_hash="$(v kv get -mount=secret -field=password demo/app | sha)"
check "Kubernetes Secret matches Vault" test "$(secret_field demo-app-credentials password | sha)" = "$vault_pw_hash"

log "Rotation: change in Vault -> new Secret in the cluster, using the scoped operator token"
old_hash="$vault_pw_hash"
openssl rand -base64 24 | tr -d '\n' |
  VAULT_TOKEN="$(cat "$SECRETS_DIR/admin-token")" vin kv patch -mount=secret demo/app password=- >/dev/null
kubectl annotate -n demo externalsecret/demo-app-credentials force-sync="$(date +%s)" --overwrite >/dev/null
rotated() { [[ "$(secret_field demo-app-credentials password | sha)" != "$old_hash" ]]; }
check "Secret rotated within 60s" retry 30 2 rotated

log "Audit log never contains plaintext secrets"
pw="$(secret_field demo-app-credentials password)"
check "audit log has request entries" bash -c "kubectl logs -n $VAULT_NS $VAULT_POD -c vault | grep -q '\"type\":\"request\"'"
check_denied "current password does not appear in Vault logs" \
  bash -c "kubectl logs -n $VAULT_NS $VAULT_POD -c vault | grep -qF -- \"\$1\"" _ "$pw"
unset pw

log "cert-manager + Vault PKI"
check "Certificate is Ready" kubectl wait -n demo --for=condition=Ready certificate/demo-app-tls --timeout=30s
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
secret_field demo-app-tls 'tls\.crt' >"$tmp/chain.pem"
openssl x509 -in "$tmp/chain.pem" -out "$tmp/leaf.pem"
check "leaf chains to the lab root CA through the intermediate" \
  openssl verify -CAfile "$SECRETS_DIR/root-ca.pem" -untrusted "$tmp/chain.pem" "$tmp/leaf.pem"
check "issuer is the Vault intermediate" \
  bash -c "openssl x509 -in '$tmp/leaf.pem' -noout -issuer | grep -q 'Vault Lab Intermediate CA'"
check "SAN is demo-app.demo.svc" \
  bash -c "openssl x509 -in '$tmp/leaf.pem' -noout -ext subjectAltName | grep -q 'DNS:demo-app.demo.svc'"
check "key is ECDSA P-256" \
  bash -c "openssl x509 -in '$tmp/leaf.pem' -noout -text | grep -q 'prime256v1'"
check_denied "certificate is short-lived (expires within 25h)" \
  openssl x509 -in "$tmp/leaf.pem" -noout -checkend 90000

log "Network policy + TLS in-cluster"
kubectl create configmap lab-root-ca -n demo --from-file=root-ca.pem="$SECRETS_DIR/root-ca.pem" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
check "labelled client gets HTTPS 200 with a verified Vault-issued cert" \
  run_curl demo tls-client '{"access/demo-app": "true"}' \
  -sS --fail --max-time 10 --tlsv1.2 --cacert /ca/root-ca.pem https://demo-app.demo.svc:8443/
check_denied "unlabelled pod in the same namespace is blocked" \
  run_curl demo no-label '{"test": "netpol"}' -sS --fail --max-time 5 -k https://demo-app.demo.svc:8443/
kubectl create namespace outsider --dry-run=client -o yaml | kubectl apply -f - >/dev/null
check_denied "pod in another namespace is blocked" \
  run_curl outsider outsider '{"access/demo-app": "true"}' -sS --fail --max-time 5 -k https://demo-app.demo.svc.cluster.local:8443/
check_denied "pod in another namespace cannot reach the Vault API" \
  run_curl outsider vault-probe '{"test": "netpol"}' -sS --fail --max-time 5 http://vault.vault.svc:8200/v1/sys/health
kubectl delete namespace outsider --wait=false >/dev/null

log "Admission control"
ok_img="quay.io/curl/curl:8.17.0@sha256:f6710cb71617689b9e3522bde531a1a59f3d39e848be4cb450c9f87c5d15c3a5"
restricted='{"runAsNonRoot":true,"runAsUser":100,"seccompProfile":{"type":"RuntimeDefault"}}'
csc='{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}'
try_pod() { # try_pod <image> <container securityContext json>
  kubectl run admission-test -n demo --image="$1" --dry-run=server --restart=Never \
    --overrides="{\"spec\":{\"securityContext\":$restricted,\"containers\":[{\"name\":\"admission-test\",\"image\":\"$1\",\"securityContext\":$2}]}}"
}
check "compliant pod (approved registry, digest, restricted) is admitted" try_pod "$ok_img" "$csc"
check_denied "privileged pod is rejected (Pod Security Admission)" try_pod "$ok_img" '{"privileged":true}'
check_denied "image from an unapproved registry is rejected (ValidatingAdmissionPolicy)" \
  try_pod "docker.io/library/busybox@sha256:0000000000000000000000000000000000000000000000000000000000000000" "$csc"
check_denied "image referenced by tag only is rejected (ValidatingAdmissionPolicy)" try_pod "quay.io/curl/curl:8.17.0" "$csc"

echo
if ((failed > 0)); then
  printf '\033[1;31m%d passed, %d failed\033[0m\n' "$passed" "$failed"
  exit 1
fi
printf '\033[1;32mall %d checks passed\033[0m\n' "$passed"
