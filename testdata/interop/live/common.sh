# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# What the scripts of this directory share. A script sets PRODUCT to its name in lowercase, sources this file, defines
# product_start and product_test, and ends with: main "$@". Every container it starts has a name that starts with $NAME
# and the label $LABEL, by which stop finds them.
#
# SAML_INTEROP_NAME and SAML_INTEROP_PORT change the name and the port, so that two can run side by side.

NAME=${SAML_INTEROP_NAME:-saml-interop-$PRODUCT}
LABEL=com.authelia.saml-interop=$NAME
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)

# wait_for waits for up to 5 minutes until the URL answers with a status that isn't an error.
wait_for() {
	printf 'waiting for %s ' "$1"

	for _ in $(seq 150); do
		if curl --silent --insecure --fail --output /dev/null --max-time 5 "$1"; then
			echo 'ready'

			return 0
		fi

		printf '.'
		sleep 2
	done

	echo 'it is not ready after 5 minutes' >&2

	return 1
}

# go_test runs the live tests whose name starts with TestInteropLive and $1, with the rest of the arguments for go test.
go_test() {
	pattern=$1
	shift

	(cd "$ROOT" && go test -count=1 -run "^TestInteropLive$pattern" "$@" ./internal/interop)
}

product_stop() {
	containers=$(docker ps --all --quiet --filter "label=$LABEL")

	if [ -n "$containers" ]; then
		# shellcheck disable=SC2086 # There can be several containers.
		docker rm --force --volumes $containers >/dev/null
	fi
}

main() {
	action=${1:-}
	[ $# -eq 0 ] || shift

	case "$action" in
	start | test | stop)
		"product_$action" "$@"
		;;
	*)
		echo "usage: $0 start | test [arguments of go test] | stop" >&2

		return 2
		;;
	esac
}
