<?php

// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// The API that the live interop tests configure SimpleSAMLphp with, and an application that uses it as a service provider.
// It is only for the test image: it has no authentication.
//
//   POST interop.php                     replaces the configuration with the JSON of the body
//   POST interop.php?convert=<set>       converts metadata as the page of the administrator does, for saml20-idp-remote or saml20-sp-remote
//   GET  interop.php?login=<authsource>  logs in, with the JSON of "options", and shows what the application is told
//   GET  interop.php?show=<authsource>   shows it without a login
//   GET  interop.php?logout=<authsource> logs out, and shows the status of that

declare(strict_types=1);

const INTEROP = '/var/simplesamlphp/interop/interop.json';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_GET['convert'])) {
    $body = file_get_contents('php://input');
    $configuration = json_decode($body, true, flags: JSON_THROW_ON_ERROR);

    foreach ($configuration['cert'] ?? [] as $name => $pem) {
        file_put_contents('/var/simplesamlphp/cert/' . basename($name), $pem);
    }

    file_put_contents(INTEROP . '.new', $body);
    rename(INTEROP . '.new', INTEROP);
    http_response_code(204);
    exit;
}

require_once '/var/simplesamlphp/src/_autoload.php';

header('Content-Type: application/json');

if (isset($_GET['convert'])) {
    $entity = SimpleSAML\Metadata\SAMLParser::parseString(file_get_contents('php://input'));
    $converted = $_GET['convert'] === 'saml20-idp-remote' ? $entity->getMetadata20IdP() : $entity->getMetadata20SP();
    unset($converted['entityDescriptor'], $converted['expire']);
    echo json_encode($converted, JSON_THROW_ON_ERROR);
    exit;
}

$source = $_GET['login'] ?? $_GET['show'] ?? $_GET['logout'];
$auth = new SimpleSAML\Auth\Simple($source);
$self = (new SimpleSAML\Utils\HTTP())->getSelfURLNoQuery();

if (isset($_GET['login'])) {
    $auth->login(json_decode($_GET['options'] ?? '[]', true) + ['ReturnTo' => $self . '?show=' . $source]);
}

if (isset($_GET['logout'])) {
    if (!isset($_GET['LogoutState'])) {
        $auth->logout([
            'ReturnTo' => $self . '?logout=' . $source, 'ReturnStateParam' => 'LogoutState', 'ReturnStateStage' => 'interop',
        ] + json_decode($_GET['options'] ?? '[]', true));
    }

    $state = SimpleSAML\Auth\State::loadState($_GET['LogoutState'], 'interop');
    echo json_encode(['authenticated' => $auth->isAuthenticated(), 'logout' => $state['saml:sp:LogoutStatus'] ?? null], JSON_THROW_ON_ERROR);
    exit;
}

$nameID = $auth->getAuthData('saml:sp:NameID');

echo json_encode(['authenticated' => $auth->isAuthenticated()] + (!$auth->isAuthenticated() ? [] : [
    'attributes' => $auth->getAttributes(),
    'nameID' => $nameID?->getValue(),
    'format' => $nameID?->getFormat(),
    'sessionIndex' => $auth->getAuthData('saml:sp:SessionIndex'),
    'authnContext' => $auth->getAuthData('saml:sp:AuthnContext'),
]), JSON_THROW_ON_ERROR);
