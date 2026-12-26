#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# Builds and starts SimpleSAMLphp, runs the live tests against it, and removes it. See README.md.
set -eu

PRODUCT=simplesamlphp
IMAGE=saml-interop-simplesamlphp:2.5.6
PORT=${SAML_INTEROP_PORT:-18081}
URL=http://127.0.0.1:$PORT

# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"

product_start() {
	docker build --quiet --tag "$IMAGE" "$(dirname "$0")/simplesamlphp" >/dev/null
	docker run --detach --name "$NAME" --label "$LABEL" --publish "127.0.0.1:$PORT:80" "$IMAGE" >/dev/null
	wait_for "$URL/simplesaml/assets/base/css/stylesheet.css"
}

product_test() {
	SAML_INTEROP_SIMPLESAMLPHP=$URL go_test SimpleSAMLphp "$@"
}

main "$@"
