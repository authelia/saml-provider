// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

module authelia.com/provider/saml

go 1.27.0

require (
	authelia.com/provider/jose v0.3.0
	github.com/beevik/etree v1.8.1
	github.com/stretchr/testify v1.12.1
	golang.org/x/crypto v0.62.0
)

require go.yaml.in/yaml/v3 v3.0.5 // indirect
