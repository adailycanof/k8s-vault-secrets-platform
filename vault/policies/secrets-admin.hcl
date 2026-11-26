# Day-2 operator role: rotate demo secrets without using the root token.
path "secret/data/demo/*" {
  capabilities = ["create", "update", "read"]
}

path "secret/metadata/demo/*" {
  capabilities = ["read", "list"]
}
