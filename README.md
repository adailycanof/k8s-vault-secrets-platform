# k8s-vault-secrets-platform

Secrets and certificate management for Kubernetes, built on **HashiCorp Vault**,
**External Secrets Operator** and **cert-manager**, and proved by an end-to-end
security test suite that CI runs on a throwaway kind cluster.

Applications never hold a Vault token and never talk to Vault. Two controllers
broker access for them, and each one can only do a single job.

```mermaid
flowchart LR
  subgraph vault-ns[namespace: vault]
    V[(Vault<br/>Raft storage<br/>audit → stdout)]
  end
  subgraph demo[namespace: demo · PSA restricted · default-deny]
    SS[SecretStore<br/>SA vault-reader] --> ES[ExternalSecret] --> S[(Secret)]
    IS[Issuer<br/>SA vault-issuer] --> C[Certificate 24h] --> T[(TLS Secret)]
    S --> APP[demo-app<br/>nginx :8443]
    T --> APP
  end
  ESO[External Secrets<br/>controller] -- k8s auth<br/>role eso-demo · aud=vault --> V
  CM[cert-manager] -- k8s auth<br/>role cert-manager-demo · aud=vault://demo/vault --> V
  ESO -.reconciles.- SS
  CM -.reconciles.- IS
```

## What it demonstrates

| Area | Control |
|---|---|
| Vault | Raft storage, Shamir unseal (3 shares / threshold 2), **audit device** on, configuration as code in [`scripts/vault-configure.sh`](scripts/vault-configure.sh) (idempotent) |
| Identity | Kubernetes auth with one Vault role per ServiceAccount, bound to **namespace + SA + token audience**. cert-manager's role only accepts `vault://demo/vault`, so it is tied to one Issuer |
| Least privilege | `eso-demo` can only *read* `secret/demo/*`; `pki-demo` can only *sign* against one role; day-2 rotation uses a scoped `secrets-admin` token, not root |
| PKI | Two-tier CA (root → intermediate), EC P-256, role limited to `*.demo.svc`, max TTL 72h |
| cert-manager | 24h certificates, renewed 8h early, **new private key on every renewal** |
| Static secrets | KV v2 → ExternalSecret → Kubernetes Secret, refreshed every minute |
| Workload | PSA `restricted`, non-root, read-only root FS, all capabilities dropped, seccomp, no SA token mounted, TLS 1.2+ only |
| Network | Default-deny ingress + egress in `demo`; only labelled clients reach the app; only the two controllers' namespaces reach the Vault API |
| Supply chain | `ValidatingAdmissionPolicy` allows only approved registries and **digest-pinned** images; CI scans those images for CVEs |
| Hygiene | Unseal keys, tokens and secrets travel over stdin, never argv, so they do not appear in `ps`; local lab material lives in a gitignored `.secrets/` with mode 600 |

## The test suite is the point

[`scripts/verify.sh`](scripts/verify.sh) checks that what should work works,
**and that what should be denied is denied**:

```
==> Kubernetes auth is bound to identity AND audience
  ✓ demo/vault-reader (aud=vault) can log in to role eso-demo
  ✓ demo/demo-app cannot log in to role eso-demo
  ✓ demo/vault-reader with the default audience is rejected
  ✓ demo/vault-reader cannot use the cert-manager role
==> Vault policies are least privilege
  ✓ eso-demo token can read secret/demo/app
  ✓ eso-demo token cannot write secret/demo/app
  ✓ eso-demo token cannot issue certificates
  ✓ PKI role refuses names outside demo.svc
==> Rotation: change in Vault -> new Secret in the cluster, using the scoped operator token
  ✓ Secret rotated within 60s
==> Audit log never contains plaintext secrets
  ✓ audit log has request entries
  ✓ current password does not appear in Vault logs
==> cert-manager + Vault PKI
  ✓ leaf chains to the lab root CA through the intermediate
  ✓ certificate is short-lived (expires within 25h)
==> Network policy + TLS in-cluster
  ✓ labelled client gets HTTPS 200 with a verified Vault-issued cert
  ✓ unlabelled pod in the same namespace is blocked
  ✓ pod in another namespace cannot reach the Vault API
==> Admission control
  ✓ privileged pod is rejected (Pod Security Admission)
  ✓ image from an unapproved registry is rejected (ValidatingAdmissionPolicy)
  ✓ image referenced by tag only is rejected (ValidatingAdmissionPolicy)
```

(excerpt: the full suite has more checks)

## CI

| Job | What it does |
|---|---|
| `static` | gitleaks over full history, shellcheck, kubeconform (incl. CRD schemas), Trivy misconfiguration scan → SARIF → Security tab, then a blocking gate |
| `images` | Trivy CVE scan of every image the platform runs; SARIF per image; weekly schedule catches new CVEs |
| `e2e` | kind cluster → `scripts/up.sh` → `scripts/verify.sh`; dumps events and controller logs on failure |

All actions are pinned to commit SHAs and the workflow token defaults to `contents: read`.

## Run it

Needs Docker, kind, kubectl, helm, jq and openssl.

```bash
./scripts/up.sh       # ~3 min: cluster, charts, Vault init/unseal/config, demo app
./scripts/verify.sh   # security test suite
./scripts/down.sh     # delete cluster + .secrets/
```

## Production hardening

These are left out of the lab on purpose:

- **Auto-unseal** with AWS KMS; recovery keys split between custodians; root token revoked after bootstrap
- TLS on the Vault listener (cert-manager-issued), 3-5 Raft replicas across AZs with PDBs
- Vault configuration in Terraform (`hashicorp/vault` provider) with OIDC login for humans
- Dynamic database credentials (database secrets engine) instead of static KV for apps that support it
- Ship the Vault audit stream to Loki/SIEM with alerting on `permission denied` spikes and root-token use
- [Reloader](https://github.com/stakater/Reloader) or a sidecar so pods pick up renewed certificates without a restart
