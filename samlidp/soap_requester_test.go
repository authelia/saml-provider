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
	for name, tc := range map[string]struct {
		authenticator *testSOAPRequesterAuthenticator
		signed        bool
		forged        bool
		issuer        string
		err           error
		called        bool
	}{
		"no authenticator":         {err: saml.ErrSignatureRequired},
		"accepted":                 {authenticator: &testSOAPRequesterAuthenticator{accept: true}, called: true},
		"refused":                  {authenticator: &testSOAPRequesterAuthenticator{}, err: saml.ErrSignatureRequired, called: true},
		"failed":                   {authenticator: &testSOAPRequesterAuthenticator{err: errors.New("boom")}, err: saml.ErrServerError, called: true},
		"signed is verified":       {authenticator: &testSOAPRequesterAuthenticator{accept: true}, signed: true},
		"signed with another key":  {authenticator: &testSOAPRequesterAuthenticator{accept: true}, signed: true, forged: true, err: saml.ErrInvalidSignature},
		"unknown service provider": {authenticator: &testSOAPRequesterAuthenticator{accept: true}, issuer: "https://stranger.example.com/metadata", err: saml.ErrUnknownServiceProvider},
	} {
		t.Run(name, func(t *testing.T) {
			test, _ := artifactTestIDP(t)

			if tc.authenticator != nil {
				test.Config().SOAPRequesterAuthenticator = tc.authenticator
			}

			sp := *cloneSP(&test.SP)
			if !tc.signed {
				spConfig(&sp).SignatureMethod = ""
				spConfig(&sp).SendUnsignedAuthnRequests = true
			}

			if tc.forged {
				spConfig(&sp).Key, spConfig(&sp).Certificate = propagationServiceProviderKey(t)
			}

			if tc.issuer != "" {
				spConfig(&sp).MetadataURL = mustParseURL(tc.issuer)
			}

			el := soapRequesterTestMessage(t, &sp)
			r := httptest.NewRequest(http.MethodPost, artifactTestURL, nil)

			metadata, verified, err := test.IDP.verifySOAPRequester(r, el, spConfig(&sp).MetadataURL.String())

			if tc.authenticator != nil {
				assert.Equal(t, tc.authenticator.calls > 0, tc.called)
			}

			if tc.err != nil {
				assert.True(t, errors.Is(err, tc.err), "err: %v", err)
				assert.Nil(t, metadata)
				assert.Nil(t, verified)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, metadata.EntityID, spConfig(&test.SP).MetadataURL.String())
			require.NotNil(t, verified)
			assert.Equal(t, verified.SelectAttrValue("ID", ""), el.SelectAttrValue("ID", ""))

			if tc.called {
				assert.Equal(t, tc.authenticator.metadata.EntityID, spConfig(&test.SP).MetadataURL.String())
				assert.Equal(t, tc.authenticator.request, r)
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

	for name, tc := range map[string]struct {
		authenticator TLSClientCertificateAuthenticator
		tls           *tls.ConnectionState
		metadata      func() *saml.EntityDescriptor
		expected      bool
		err           bool
	}{
		"no TLS": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
		},
		"no client certificate": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{},
		},
		"matching certificate": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			expected:      true,
		},
		"matching certificate whose key is weak": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
		},
		"matching certificate in its validity period": {
			authenticator: TLSClientCertificateAuthenticator{Clock: saml.FixedClock(test.SPCertificate.NotBefore.Add(time.Hour)), SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			expected:      true,
		},
		"matching certificate that has expired": {
			authenticator: TLSClientCertificateAuthenticator{Clock: saml.FixedClock(test.SPCertificate.NotAfter.Add(time.Hour)), SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
		},
		"another certificate": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{otherCertificate}},
		},
		"only the leaf is matched": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{otherCertificate, test.SPCertificate}},
		},
		"encryption key": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			metadata: func() *saml.EntityDescriptor {
				return soapRequesterTestMetadata(saml.KeyDescriptor{Use: "encryption", KeyInfo: soapRequesterTestKeyInfo(test.SPCertificate.Raw)})
			},
		},
		"key without a use": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			metadata: func() *saml.EntityDescriptor {
				return soapRequesterTestMetadata(saml.KeyDescriptor{KeyInfo: soapRequesterTestKeyInfo(test.SPCertificate.Raw)})
			},
			expected: true,
		},
		"malformed certificate in metadata": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			metadata: func() *saml.EntityDescriptor {
				return soapRequesterTestMetadata(saml.KeyDescriptor{Use: "signing", KeyInfo: soapRequesterTestKeyInfo([]byte("not a certificate"))})
			},
			err: true,
		},
		"no metadata": {
			authenticator: TLSClientCertificateAuthenticator{IgnoreCertificateValidityPeriod: true, SigningKeyEnforcer: legacyFixtureSigningKeyEnforcer},
			tls:           &tls.ConnectionState{PeerCertificates: []*x509.Certificate{test.SPCertificate}},
			metadata:      func() *saml.EntityDescriptor { return nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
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
			SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: []saml.KeyDescriptor{keyDescriptor}}},
		}},
	}
}

func soapRequesterTestKeyInfo(der []byte) saml.KeyInfo {
	return saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(der)}}}}
}
