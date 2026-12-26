#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# Starts authentik with its worker and its database, runs the live tests against it, and removes them. See README.md.
set -eu

PRODUCT=authentik
IMAGE=ghcr.io/goauthentik/server:2026.11.1
POSTGRES=postgres:18-alpine
PORT=${SAML_INTEROP_PORT:-19000}
URL=http://127.0.0.1:$PORT
TOKEN=interop-token

# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"

run_authentik() {
	role=$1
	shift

	docker run --detach --name "$NAME-$role" --label "$LABEL" --network "$NAME" "$@" \
		--env AUTHENTIK_SECRET_KEY=interop-interop-interop-interop-interop-interop \
		--env AUTHENTIK_POSTGRESQL__HOST="$NAME-postgres" --env AUTHENTIK_POSTGRESQL__PASSWORD=interop \
		--env AUTHENTIK_BOOTSTRAP_PASSWORD=admin --env AUTHENTIK_BOOTSTRAP_TOKEN="$TOKEN" \
		--env AUTHENTIK_BOOTSTRAP_EMAIL=akadmin@example.com --env AUTHENTIK_WEB__BASE_URL="$URL" \
		--env AUTHENTIK_DISABLE_UPDATE_CHECK=true --env AUTHENTIK_DISABLE_STARTUP_ANALYTICS=true \
		--env AUTHENTIK_ERROR_REPORTING__ENABLED=false \
		"$IMAGE" "$role" >/dev/null
}

# wait_for_defaults waits for up to 5 minutes until the worker has made the flows and the mappings that the tests use.
wait_for_defaults() {
	printf 'waiting for the default flows '

	for _ in $(seq 150); do
		found=$(curl --silent --max-time 5 --header "Authorization: Bearer $TOKEN" \
			"$URL/api/v3/flows/instances/?page_size=100" "$URL/api/v3/propertymappings/provider/saml/" || true)
		missing=

		for name in default-authentication-flow default-invalidation-flow default-provider-invalidation-flow \
			default-provider-authorization-implicit-consent default-source-authentication default-source-enrollment \
			default-source-pre-authentication 2021/02/saml/username; do
			case "$found" in
			*"$name"*) ;;
			*) missing="$missing $name" ;;
			esac
		done

		if [ -z "$missing" ]; then
			echo 'ready'

			return 0
		fi

		printf '.'
		sleep 2
	done

	echo "these are missing after 5 minutes:$missing" >&2

	return 1
}

product_start() {
	docker network create --label "$LABEL" "$NAME" >/dev/null
	docker run --detach --name "$NAME-postgres" --label "$LABEL" --network "$NAME" \
		--env POSTGRES_USER=authentik --env POSTGRES_DB=authentik --env POSTGRES_PASSWORD=interop "$POSTGRES" >/dev/null
	run_authentik server --publish "127.0.0.1:$PORT:9000"
	run_authentik worker
	wait_for "$URL/-/health/ready/"
	wait_for_defaults
}

product_test() {
	SAML_INTEROP_AUTHENTIK=$URL SAML_INTEROP_AUTHENTIK_TOKEN=$TOKEN go_test Authentik "$@"
}

product_stop() {
	containers=$(docker ps --all --quiet --filter "label=$LABEL")

	if [ -n "$containers" ]; then
		# shellcheck disable=SC2086 # There are several containers.
		docker rm --force --volumes $containers >/dev/null
	fi

	docker network ls --quiet --filter "label=$LABEL" | xargs -r docker network rm >/dev/null
}

main "$@"
