# External Secrets in namespace "demo" may read, and only read, the demo app's KV path.
path "secret/data/demo/*" {
  capabilities = ["read"]
}

path "secret/metadata/demo/*" {
  capabilities = ["read", "list"]
}
