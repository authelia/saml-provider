// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func spCertTestKeys(t *testing.T) (rsa2048, rsa1024 *rsa.PrivateKey) {
	t.Helper()
	spCertTestKeysOnce.Do(func() {
		var err error
		if spCertTestRSA2048, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}

		if spCertTestRSA1024, err = rsa.GenerateKey(rand.Reader, 1024); err != nil { //nolint:gosec // a weak key is what is tested
			panic(err)
		}
	})

	return spCertTestRSA2048, spCertTestRSA1024
}
