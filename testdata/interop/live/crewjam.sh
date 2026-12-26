#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# Builds and starts gosamldev, the test server of github.com/crewjam/saml, runs the live tests against it, and removes
# it. See README.md.
set -eu

PRODUCT=crewjam
IMAGE=saml-interop-crewjam:2361eaa10746
PORT=${SAML_INTEROP_PORT:-18084}
URL=http://127.0.0.1:$PORT

# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"

product_start() {
	docker build --quiet --tag "$IMAGE" "$(dirname "$0")/crewjam" >/dev/null
	docker run --detach --name "$NAME" --label "$LABEL" --publish "127.0.0.1:$PORT:8080" \
		--env "GOSAML_BASE_URL=$URL" --env GOSAML_RATE_LIMIT=0 "$IMAGE" >/dev/null
	wait_for "$URL/healthz"
}

product_test() {
	SAML_INTEROP_CREWJAM=$URL go_test Crewjam "$@"
}

main "$@"
