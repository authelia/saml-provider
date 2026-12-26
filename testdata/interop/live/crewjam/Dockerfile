# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# gosamldev, the test server of github.com/crewjam/saml, for the live interop tests. The commit is pinned by its hash,
# and the bases by digest.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

ARG COMMIT=2361eaa10746956b719da57246b4f4ecef174eb2

RUN apk add --no-cache git

WORKDIR /src

RUN git init --quiet \
	&& git fetch --quiet --depth 1 https://github.com/crewjam/saml "$COMMIT" \
	&& git checkout --quiet FETCH_HEAD

# The server only connects to public addresses, and the tests are at a private one: they resolve artifacts and log out over
# SOAP. This takes the check out, so never let others reach the server. Nothing else is changed.
RUN sed -i 's/, Control: guard\.Safe}/}/' tools/gosamldev/server/fetch.go \
	&& ! grep -q 'Control:' tools/gosamldev/server/fetch.go

RUN cd tools/gosamldev && CGO_ENABLED=0 go build -trimpath -o /gosamldev .

FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2

COPY --from=build /gosamldev /gosamldev

ENTRYPOINT ["/gosamldev"]
