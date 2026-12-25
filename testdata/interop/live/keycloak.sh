#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# Starts Keycloak, runs the live tests against it, and removes it. See README.md.
set -eu

PRODUCT=keycloak
IMAGE=quay.io/keycloak/keycloak:26.8.4
PORT=${SAML_INTEROP_PORT:-18080}
URL=http://127.0.0.1:$PORT

# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"

product_start() {
	docker run --detach --name "$NAME" --label "$LABEL" --publish "127.0.0.1:$PORT:8080" \
		--env KC_BOOTSTRAP_ADMIN_USERNAME=admin --env KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
		"$IMAGE" start-dev >/dev/null
	wait_for "$URL/realms/master"
}

product_test() {
	SAML_INTEROP_KEYCLOAK=$URL go_test Keycloak "$@"
}

main "$@"
