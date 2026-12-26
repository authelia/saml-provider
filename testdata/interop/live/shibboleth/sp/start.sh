#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

set -eu

mkdir -p /run/shibboleth /run/httpd
chown shibd:shibd /run/shibboleth

/usr/sbin/shibd -f -u shibd -g shibd -p /run/shibboleth/shibd.pid -w 30
exec /usr/sbin/httpd -DFOREGROUND
