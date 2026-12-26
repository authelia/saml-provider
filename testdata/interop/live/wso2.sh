#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# Starts WSO2 Identity Server, runs the live tests against it, and removes it. See README.md.
set -eu

PRODUCT=wso2
IMAGE=wso2/wso2is:7.3.0
PORT=${SAML_INTEROP_PORT:-19443}
URL=https://localhost:$PORT

# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"

product_start() {
	# The server puts the port that it listens on in its metadata, so it has to be the same outside the container.
	docker run --detach --name "$NAME" --label "$LABEL" --publish "127.0.0.1:$PORT:$PORT" \
		"$IMAGE" "-DportOffset=$((PORT - 9443))" >/dev/null
	wait_for "$URL/identity/metadata/saml2"
}

product_test() {
	SAML_INTEROP_WSO2=$URL go_test WSO2 "$@"
}

main "$@"
