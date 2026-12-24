// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package testcert

import (
	"crypto/elliptic"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewDefaults(t *testing.T) {
	key := ECDSA(t, elliptic.P256())
	before := time.Now()

	certificate := New(t, key)

	assert.Equal(t, "test", certificate.Subject.CommonName)
	assert.Equal(t, int64(1), certificate.SerialNumber.Int64())
	assert.True(t, certificate.NotBefore.Before(before))
	assert.True(t, certificate.NotAfter.After(before))
	assert.Equal(t, x509.KeyUsage(0), certificate.KeyUsage)
	assert.True(t, key.PublicKey.Equal(certificate.PublicKey))
	require.NoError(t, certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature))
}

func TestNewOptions(t *testing.T) {
	notBefore, notAfter := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

	certificate := New(t, RSA(t), CommonName("idp"), Validity(notBefore, notAfter), KeyUsage(x509.KeyUsageKeyEncipherment), SerialNumber(2))

	assert.Equal(t, "idp", certificate.Subject.CommonName)
	assert.Equal(t, int64(2), certificate.SerialNumber.Int64())
	assert.True(t, certificate.NotBefore.Equal(notBefore))
	assert.True(t, certificate.NotAfter.Equal(notAfter))
	assert.Equal(t, x509.KeyUsageKeyEncipherment, certificate.KeyUsage)
}
