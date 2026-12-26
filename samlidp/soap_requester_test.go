// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestVerifySOAPRequesterTransportAuthentication(t *testing.T) {
	testCases := []struct {
		name              string
		haveAuthenticator *testSOAPRequesterAuthenticator
		haveSigned        bool
		haveForged        bool
		haveIssuer        string
		expectedErr       error
		expectedCalled    bool
	}{
		{name: "NoAuthenticator", expectedErr: saml.ErrSignatureRequired},
		{name: "Accepted", haveAuthenticator: &testSOAPRequesterAuthenticator{accept: true}, expectedCalled: true},
		{name: "Refused", haveAuthenticator: &testSOAPRequesterAuthenticator{}, expectedErr: saml.ErrSignatureRequired, expectedCalled: true},
		{name: "Failed", haveAuthenticator: &testSOAPRequesterAuthenticator{err: errors.New("boom")}, expectedErr: saml.ErrServerError, expectedCalled: true},
		{name: "SignedIsVerified", haveAuthenticator: &testSOAPRequesterAuthenticator{accept: true}, haveSigned: true},
		{name: "SignedWithAnotherKey", haveAuthenticator: &testSOAPRequesterAuthenticator{accept: true}, haveSigned: true, haveForged: true, expectedErr: saml.ErrInvalidSignature},
		{name: "UnknownServiceProvider", haveAuthenticator: &testSOAPRequesterAuthenticator{accept: true}, haveIssuer: "https://stranger.example.com/metadata", expectedErr: saml.ErrUnknownServiceProvider},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := artifactTestIDP(t)

			if tc.haveAuthenticator != nil {
				test.Config().SOAPRequesterAuthenticator = tc.haveAuthenticator
			}

			sp := *cloneSP(&test.SP)
			if !tc.haveSigned {
				spConfig(&sp).SignatureMethod = ""
				spConfig(&sp).SendUnsignedAuthnRequests = true
			}

			if tc.haveForged {
				spConfig(&sp).Key, spConfig(&sp).Certificate = propagationServiceProviderKey(t)
			}

			if tc.haveIssuer != "" {
				spConfig(&sp).MetadataURL = mustParseURL(tc.haveIssuer)
			}

			el := soapRequesterTestMessage(t, &sp)
			r := httptest.NewRequest(http.MethodPost, artifactTestURL, nil)

			metadata, verified, err := test.IDP.verifySOAPRequester(r, el, spConfig(&sp).MetadataURL.String())

			if tc.haveAuthenticator != nil {
				assert.Equal(t, tc.haveAuthenticator.calls > 0, tc.expectedCalled)
			}

			if tc.expectedErr != nil {
				assert.True(t, errors.Is(err, tc.expectedErr), "err: %v", err)
				assert.Nil(t, metadata)
				assert.Nil(t, verified)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, metadata.EntityID, spConfig(&test.SP).MetadataURL.String())
			require.NotNil(t, verified)
			assert.Equal(t, verified.SelectAttrValue("ID", ""), el.SelectAttrValue("ID", ""))

			if tc.expectedCalled {
				assert.Equal(t, tc.haveAuthenticator.metadata.EntityID, spConfig(&test.SP).MetadataURL.String())
				assert.Equal(t, tc.haveAuthenticator.request, r)
			}
		})
	}
}

func TestServeArtifactResolutionTransportAuthentication(t *testing.T) {
	test, logs := artifactTestIDP(t)

	artifact, _ := issueTestArtifact(t, test, &test.SP)

	test.Config().SOAPRequesterAuthenticator = &TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer}

	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil

	r, id := artifactResolvePost(t, &unsigned, artifact, nil)
	assertEmptyArtifactResponse(t, serveArtifactResolution(test, r), id)
	assert.Contains(t, logs.String(), "the requester is not authenticated: the message is not signed")

	artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)

	r, id = artifactResolvePost(t, &unsigned, artifact, nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}}
	assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)
}

func TestServeSOAPLogoutTransportAuthentication(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)
	test.Config().SOAPRequesterAuthenticator = &testSOAPRequesterAuthenticator{accept: true}

	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil

	r, id := soapLogoutRequest(t, &unsigned, nil)

	response := soapLogoutResponse(t, serveSOAPLogout(test, r))
	assert.Equal(t, response.InResponseTo, id)
	assertLogoutStatus(t, response, saml.StatusSuccess, "")
	assert.Len(t, provider.terminated, 1)
}

func TestTLSClientCertificateAuthenticator(t *testing.T) {
	test := NewIdentityProviderTest(t)
	_, otherCertificate := propagationServiceProviderKey(t)

	testCases := []struct {
		name          string
		authenticator TLSClientCertificateAuthenticator
		tls           *tls.ConnectionState
		metadata      func() *saml.EntityDescriptor
		expected      bool
		err           bool
	}{
		{
			name:          "NoTLS",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
		},
		{
			name:          "NoClientCertificate",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{},
		},
		{
			name:          "MatchingCertificate",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			expected:      true,
		},
		{
			name:          "MatchingCertificateWhoseKeyIsWeak",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
		},
		{
			name:          "MatchingCertificateInItsValidityPeriod",
			authenticator: TLSClientCertificateAuthenticator{Clock: saml.FixedClock(test.SPCertificate.NotBefore.Add(time.Hour)), SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			expected:      true,
		},
		{
			name:          "MatchingCertificateThatHasExpired",
			authenticator: TLSClientCertificateAuthenticator{Clock: saml.FixedClock(test.SPCertificate.NotAfter.Add(time.Hour)), SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
		},
		{
			name:          "AnotherCertificate",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{otherCertificate}},
		},
		{
			name:          "OnlyTheLeafIsMatched",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{otherCertificate, test.SPCertificate}},
		},
		{
			name:          "EncryptionKey",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			metadata: func() *saml.EntityDescriptor {
				return soapRequesterTestMetadata(saml.KeyDescriptor{Use: "encryption", KeyInfo: soapRequesterTestKeyInfo(test.SPCertificate.Raw)})
			},
		},
		{
			name:          "KeyWithoutAUse",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			metadata: func() *saml.EntityDescriptor {
				return soapRequesterTestMetadata(saml.KeyDescriptor{KeyInfo: soapRequesterTestKeyInfo(test.SPCertificate.Raw)})
			},
			expected: true,
		},
		{
			name:          "MalformedCertificateInMetadata",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			metadata: func() *saml.EntityDescriptor {
				return soapRequesterTestMetadata(saml.KeyDescriptor{Use: "signing", KeyInfo: soapRequesterTestKeyInfo([]byte("not a certificate"))})
			},
			err: true,
		},
		{
			name:          "NoMetadata",
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			metadata:      func() *saml.EntityDescriptor { return nil },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata := test.SP.Metadata(context.Background())
			if tc.metadata != nil {
				metadata = tc.metadata()
			}

			r := httptest.NewRequest(http.MethodPost, artifactTestURL, nil)
			r.TLS = tc.tls

			actual, err := tc.authenticator.AuthenticateSOAPRequester(context.Background(), r, metadata)
			if tc.err {
				assert.Error(t, err)
				assert.False(t, actual)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, actual, tc.expected)
		})
	}
}

type testSOAPRequesterAuthenticator struct {
	accept   bool
	err      error
	calls    int
	request  *http.Request
	metadata *saml.EntityDescriptor
}

func (a *testSOAPRequesterAuthenticator) AuthenticateSOAPRequester(_ context.Context, r *http.Request, serviceProvider *saml.EntityDescriptor) (bool, error) {
	a.calls++
	a.request, a.metadata = r, serviceProvider

	return a.accept, a.err
}

func soapRequesterTestMessage(t *testing.T, sp *samlsp.Provider) *etree.Element {
	t.Helper()

	r, _ := artifactResolvePost(t, sp, "AAQAAA==", nil)

	req, fault := samlcore.ReadSOAPRequest(r)
	require.Nil(t, fault)

	return req.Message
}

func soapRequesterTestMetadata(keyDescriptor saml.KeyDescriptor) *saml.EntityDescriptor {
	return &saml.EntityDescriptor{
		EntityID: "https://sp.example.com/saml2/metadata",
		SPSSODescriptors: []saml.SPSSODescriptor{{
			KeyDescriptors: []saml.KeyDescriptor{keyDescriptor},
		}},
	}
}

func soapRequesterTestKeyInfo(der []byte) saml.KeyInfo {
	return saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(der)}}}}
}
