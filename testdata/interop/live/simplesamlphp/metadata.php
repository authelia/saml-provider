<?php

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// The metadata that the test set through interop.php. The name of this file says which.

declare(strict_types=1);

$metadata = json_decode(file_get_contents('/var/simplesamlphp/interop/interop.json'), true)[basename(__FILE__, '.php')] ?? [];
