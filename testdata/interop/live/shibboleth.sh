#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# Builds and starts the Shibboleth identity provider and service provider, runs the live tests against them, and removes
# them. See README.md.
set -eu

PRODUCT=shibboleth
IDP_IMAGE=saml-interop-shibboleth-idp:5.3.0
SP_IMAGE=saml-interop-shibboleth-sp:3.6.1

# The metadata of the identity provider and the address of the service provider name these ports.
IDP_URL=http://127.0.0.1:18082
SP_URL=http://127.0.0.1:18083

# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"

product_start() {
	if [ -n "${SAML_INTEROP_PORT:-}" ]; then
		echo 'the ports of shibboleth are 18082 and 18083, and SAML_INTEROP_PORT does not change them' >&2

		return 2
	fi

	docker build --tag "$IDP_IMAGE" --file "$ROOT/testdata/interop/live/shibboleth/idp/Dockerfile" "$ROOT/testdata/interop"
	docker build --tag "$SP_IMAGE" --file "$ROOT/testdata/interop/live/shibboleth/sp/Dockerfile" "$ROOT/testdata/interop"

	docker run --detach --name "$NAME-idp" --label "$LABEL" --publish 127.0.0.1:18082:8080 "$IDP_IMAGE" >/dev/null
	docker run --detach --name "$NAME-sp" --label "$LABEL" --publish 127.0.0.1:18083:80 "$SP_IMAGE" >/dev/null

	wait_for "$IDP_URL/idp/shibboleth"
	wait_for "$SP_URL/Shibboleth.sso/Metadata"
}

product_test() {
	SAML_INTEROP_SHIBBOLETH_IDP=$IDP_URL SAML_INTEROP_SHIBBOLETH_SP=$SP_URL go_test Shibboleth "$@"
}

main "$@"
