// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/golden"
)

func interopKey(tb testing.TB, name string) (crypto.Signer, *x509.Certificate) {
	tb.Helper()

	read := func(ext string) *pem.Block {
		data, err := os.ReadFile(golden.Path(filepath.Join("interop", "keys", name+ext)))
		require.NoError(tb, err)

		block, _ := pem.Decode(data)
		require.NotNil(tb, block, "%s%s is not PEM", name, ext)

		return block
	}

	key, err := x509.ParsePKCS8PrivateKey(read(".key").Bytes)
	require.NoError(tb, err)

	cert, err := x509.ParseCertificate(read(".crt").Bytes)
	require.NoError(tb, err)

	signer, ok := key.(crypto.Signer)
	require.True(tb, ok, "%s is not a signer", name)

	return signer, cert
}
