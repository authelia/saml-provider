#!/usr/bin/env bash
# Regenerates the interop fixtures with node-saml, replays them against the identity provider, and has node-saml check
# every response. See README.md. Exits non-zero if any response is rejected.
set -euo pipefail

cd "$(dirname "$0")"

emit="$(mktemp -d)"
trap 'rm -rf "$emit"' EXIT

npm ci --ignore-scripts --no-audit --no-fund --silent
node generate.mjs
# The identity provider sends its LogoutRequest to the metadata of the first pass, and node-saml answers it in the second.
(cd ../../.. && SAML_INTEROP_UPDATE=1 go test -count=1 -run '^TestInteropNodeSAMLLogoutRequest$' ./samlidp)
node generate.mjs
(cd ../../.. && SAML_INTEROP_NODE_SAML_EMIT="$emit" go test -count=1 -run '^TestInteropNodeSAML' ./samlidp)
node verify.mjs "$emit"
