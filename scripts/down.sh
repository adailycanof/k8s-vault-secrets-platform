#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need kind
kind delete cluster --name vault-lab
rm -rf "$SECRETS_DIR"
ok "cluster and lab secrets removed"
