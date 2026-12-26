<?php

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// The configuration of the release, with what the test set through interop.php.

declare(strict_types=1);

require __DIR__ . '/config.php.dist';

$config = array_replace($config, [
    'secretsalt' => 'interop-secret-salt',
    'auth.adminpassword' => 'interop-admin-password',
    'admin.checkforupdates' => false,
    'enable.saml20-idp' => true,
    'module.enable' => ['core' => true, 'admin' => true, 'saml' => true, 'exampleauth' => true],
    'logging.handler' => 'errorlog',
    'logging.level' => SimpleSAML\Logger::INFO,
    'session.cookie.secure' => false,
    'session.cookie.samesite' => null,
    'store.type' => 'sql',
    'store.sql.dsn' => 'sqlite:/var/simplesamlphp/interop/store.sq3',
], json_decode(file_get_contents('/var/simplesamlphp/interop/interop.json'), true)['config'] ?? []);
