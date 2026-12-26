// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"authelia.com/provider/saml"
)

func method(algorithm string) saml.EncryptionMethod {
	return saml.EncryptionMethod{Algorithm: algorithm}
}

type negotiated struct {
	content      string
	keyTransport string
	digest       string
	mgf          string
}
