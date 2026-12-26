<?php

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// The authentication sources that the test set through interop.php.

declare(strict_types=1);

$config = ['admin' => ['core:AdminPassword']]
    + (json_decode(file_get_contents('/var/simplesamlphp/interop/interop.json'), true)['authsources'] ?? []);
