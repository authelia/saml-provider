# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

# SimpleSAMLphp for the live interop tests, and for nothing else: interop.php lets anyone who can reach the server
# change its configuration. The base is pinned by digest, and the release by the SHA-256 that GitHub has for it.
FROM php:8.4-apache@sha256:1811802e779f3f1926156ff8d1b299437cc161cd8272c2db0144bb79273fcff9

ARG SIMPLESAMLPHP_VERSION=2.5.6
ARG SIMPLESAMLPHP_SHA256=c367b833ec0a3a50c20e596f23b9a5510f4531c114326c9fa22d6ed44a7d1dae

WORKDIR /var/simplesamlphp

# SimpleSAMLphp resolves artifacts with the soap extension, which the image of PHP doesn't have.
RUN apt-get update \
	&& apt-get install -y --no-install-recommends libxml2-dev \
	&& docker-php-ext-install soap \
	&& rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/simplesamlphp.tar.gz \
		"https://github.com/simplesamlphp/simplesamlphp/releases/download/v${SIMPLESAMLPHP_VERSION}/simplesamlphp-${SIMPLESAMLPHP_VERSION}-slim.tar.gz" \
	&& echo "${SIMPLESAMLPHP_SHA256}  /tmp/simplesamlphp.tar.gz" | sha256sum -c - \
	&& tar -xzf /tmp/simplesamlphp.tar.gz --strip-components=1 \
	&& rm /tmp/simplesamlphp.tar.gz \
	&& mkdir -p /var/cache/simplesamlphp interop cert \
	&& chown www-data: /var/cache/simplesamlphp interop cert \
	&& printf 'KeepAlive Off\nAlias /simplesaml /var/simplesamlphp/public\n<Directory /var/simplesamlphp/public>\n\tRequire all granted\n</Directory>\n' \
		> /etc/apache2/conf-enabled/simplesamlphp.conf

COPY config.php authsources.php config/
COPY metadata.php metadata/saml20-idp-hosted.php
COPY metadata.php metadata/saml20-idp-remote.php
COPY metadata.php metadata/saml20-sp-remote.php
COPY interop.php public/
