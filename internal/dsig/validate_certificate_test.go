// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"
)

func TestValidateTriesTheKeyOfEveryCertificate(t *testing.T) {
	signed, signer := signedElementAndCertificate(t)
	_, other := signedElementAndCertificate(t)

	validate := func(el *etree.Element, roots ...*x509.Certificate) error {
		_, err := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: roots}).Validate(el)

		return err
	}

	withoutKeyInfo := signed.Copy()
	signature := withoutKeyInfo.FindElement("./Signature")
	require.NotNil(t, signature.RemoveChild(signature.FindElement("./KeyInfo")))

	for name, el := range map[string]*etree.Element{"KeyInfo": signed, "no KeyInfo": withoutKeyInfo} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, validate(el, signer))
			require.NoError(t, validate(el, other, signer))
			require.NoError(t, validate(el, signer, other))
			require.Error(t, validate(el, other))
			require.Error(t, validate(el))
		})
	}

	altered := signed.Copy()
	altered.CreateAttr("Other", "value")

	require.EqualError(t, validate(altered, signer, other), "Signature could not be verified")
}

func TestValidateIgnoreCertificateValidityPeriod(t *testing.T) {
	signed, signer := signedElementAndCertificate(t)
	_, other := signedElementAndCertificate(t)

	for name, now := range map[string]time.Time{
		"expired":       signer.NotAfter.Add(time.Second),
		"not yet valid": signer.NotBefore.Add(-time.Second),
	} {
		t.Run(name, func(t *testing.T) {
			validationContext := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{signer}})
			validationContext.Clock = NewFakeClockAt(now)

			_, err := validationContext.Validate(signed)
			require.EqualError(t, err, "Cert is not valid at this time")

			validationContext.IgnoreCertificateValidityPeriod = true

			_, err = validationContext.Validate(signed)
			require.NoError(t, err)

			validationContext.CertificateStore = &MemoryX509CertificateStore{Roots: []*x509.Certificate{other}}

			_, err = validationContext.Validate(signed)
			require.Error(t, err)
		})
	}
}

func signedElementAndCertificate(t *testing.T) (*etree.Element, *x509.Certificate) {
	t.Helper()

	store := RandomKeyStoreForTest()

	el := &etree.Element{Tag: "ExampleElement"}
	el.CreateAttr("ID", "id1234")

	signed, err := NewDefaultSigningContext(store).SignEnveloped(el)
	require.NoError(t, err)

	_, der, err := store.GetKeyPair()
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return signed, cert
}
