# cert-manager's Issuer in namespace "demo" may only sign against the demo-app role.
path "pki_int/sign/demo-app" {
  capabilities = ["create", "update"]
}
