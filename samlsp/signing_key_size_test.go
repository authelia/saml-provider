// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"crypto"
	"crypto/elliptic"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/testcert"
)

// SAML2Int SDP-MD06 and SDP-MD07.
func TestServiceProviderRefusesSmallSigningKeysOfTheIdentityProvider(t *testing.T) {
	rsa2048, rsa1024 := spCertTestKeys(t)

	testCases := []struct {
		name        string
		have        crypto.Signer
		haveMinimum int
		expected    string
	}{
		{name: "RSA2048", have: rsa2048},
		{name: "RSA1024", have: rsa1024, expected: "the RSA key is 1024-bit, shorter than the minimum of 2048 bits"},
		{name: "RSA1024WithALowerMinimum", have: rsa1024, haveMinimum: 1024},
		{name: "RSA2048WithAHigherMinimum", have: rsa2048, haveMinimum: 3072, expected: "the RSA key is 2048-bit, shorter than the minimum of 3072 bits"},
		{name: "P256", have: testcert.ECDSA(t, elliptic.P256())},
		{name: "P224", have: testcert.ECDSA(t, elliptic.P224()), expected: "the elliptic curve key is on a 224-bit curve, smaller than the minimum of 256 bits"},
		{name: "P224WithALowerMinimumOfRSA", have: testcert.ECDSA(t, elliptic.P224()), haveMinimum: 1024, expected: "the elliptic curve key is on a 224-bit curve, smaller than the minimum of 256 bits"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newExpiringIDPTest(t)
			spConfig(&test.sp).MinimumSigningRSAKeySize = tc.haveMinimum
			slo := spConfig(&test.sp).SloURL.String()

			cert := testcert.New(t, tc.have, testcert.Validity(test.now.AddDate(-1, 0, 0), test.now.AddDate(1, 0, 0)))
			data, digest, algorithm := base64.StdEncoding.EncodeToString(cert.Raw), dsigFingerprintForTest(cert), "http://www.w3.org/2001/04/xmlenc#sha256"

			method := dsig.RSASHA256SignatureMethod
			if _, ok := tc.have.Public().(interface{ Size() int }); !ok {
				method = dsig.ECDSASHA256SignatureMethod
			}

			signer := Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: tc.have, Certificate: cert, EntityID: test.metadata.EntityID, SignatureMethod: method}}
			response := signer.newLogoutResponse(t.Context(), slo, "id-request", saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}})
			require.NoError(t, signer.SignLogoutResponse(t.Context(), response))

			posted, err := samlcore.ElementToBytes(response.Element())
			require.NoError(t, err)

			redirect, err := signer.RedirectURL(t.Context(), response, "")
			require.NoError(t, err)

			trusts := map[string]func(){
				"Metadata":    func() { useIdentityProviderKeys(&test.sp, cert) },
				"Certificate": func() { spConfig(&test.sp).IDPCertificate = &data },
				"Fingerprint": func() {
					spConfig(&test.sp).IDPCertificate = nil
					spConfig(&test.sp).IDPCertificateFingerprint, spConfig(&test.sp).IDPCertificateFingerprintAlgorithm = &digest, &algorithm
				},
			}

			spStore(&test.sp).ReplayStore = forgetfulReplayStore{}

			for _, trust := range []string{"Metadata", "Certificate", "Fingerprint"} {
				trusts[trust]()

				for binding, err := range map[string]error{
					"POST":     test.sp.ValidateLogoutResponseForm(t.Context(), base64.StdEncoding.EncodeToString(posted), []string{"id-request"}),
					"Redirect": test.sp.ValidateLogoutResponseRedirect(t.Context(), redirect, []string{"id-request"}),
				} {
					if tc.expected == "" {
						require.NoError(t, err, "%s %s", trust, binding)
						continue
					}

					require.ErrorIs(t, err, saml.ErrInvalidSignature, "%s %s", trust, binding)
					require.ErrorContains(t, privateError(err), tc.expected, "%s %s", trust, binding)
				}
			}
		})
	}
}

func TestServiceProviderSkipsASmallSigningKeyOfTheIdentityProvider(t *testing.T) {
	_, rsa1024 := spCertTestKeys(t)
	test := newExpiringIDPTest(t)
	_, cert := negotiationKey()

	useIdentityProviderKeys(&test.sp, testcert.New(t, rsa1024), cert)
	assert.NoError(t, test.validate())
}
