#!/bin/sh
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: BSD-2-Clause

printf 'Content-Type: text/plain; charset=utf-8\r\n\r\n'
env | grep -v '^\(HTTP\|SERVER\|PATH\|LD_\|SCRIPT\|REQUEST\|GATEWAY\|CONTEXT\|DOCUMENT\|REMOTE_[AP]\)' | sort
