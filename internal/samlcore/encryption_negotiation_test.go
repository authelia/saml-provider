// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"authelia.com/provider/saml"
)

func method(algorithm string) saml.EncryptionMethod {
	return saml.EncryptionMethod{Algorithm: algorithm}
}

func oaepMethod(algorithm, digest, mgf string) saml.EncryptionMethod {
	m := saml.EncryptionMethod{Algorithm: algorithm}
	if digest != "" {
		m.DigestMethod = &saml.DigestMethod{Algorithm: digest}
	}

	if mgf != "" {
		m.MGF = &saml.MGF{Algorithm: mgf}
	}

	return m
}
