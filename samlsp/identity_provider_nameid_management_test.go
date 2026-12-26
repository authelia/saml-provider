// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
)

func nameIDTestServiceProviders(test *IdentityProviderTest, edit func(*saml.EntityDescriptor), sps ...*Provider) {
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			for _, sp := range sps {
				if serviceProviderID != spConfig(sp).MetadataURL.String() {
					continue
				}

				metadata := sp.Metadata(context.Background())
				if edit != nil {
					edit(metadata)
				}

				return metadata, nil
			}

			return nil, os.ErrNotExist
		},
	}
}

func testNameID(test *IdentityProviderTest, sp *Provider) *saml.NameID {
	return &saml.NameID{
		Format:          string(saml.PersistentNameIDFormat),
		NameQualifier:   test.Config().MetadataURL.String(),
		SPNameQualifier: spConfig(sp).MetadataURL.String(),
		Value:           "p-alice",
	}
}

func testSigner(sp *Provider, signer *Provider, unsigned bool) *Provider {
	switch {
	case unsigned:
		return nil
	case signer != nil:
		return signer
	default:
		return sp
	}
}

func signTestElement(t *testing.T, signer *Provider, el *etree.Element) *etree.Element {
	t.Helper()

	if signer == nil {
		return el
	}

	signingContext, err := GetSigningContext(context.Background(), signer)
	require.NoError(t, err)

	signed, err := signingContext.SignEnveloped(el)
	require.NoError(t, err)

	return signed
}

func nameIDTestSOAPPost(t *testing.T, target string, el *etree.Element) *http.Request {
	t.Helper()

	r := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(soapLogoutEnvelope(t, el)))
	r.Header.Set("Content-Type", "text/xml")

	return r
}

func nameIDTestSOAPMessage(t *testing.T, w *httptest.ResponseRecorder, tag string) *etree.Element {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	envelope := soapTestParseResponse(t, w)

	body := envelope.FindElement("./Body")
	require.NotNil(t, body)
	require.Len(t, body.ChildElements(), 1)

	message := samlcore.DetachSOAPBodyChild(body.ChildElements()[0])
	require.Equal(t, message.Tag, tag)
	require.Equal(t, message.NamespaceURI(), xmlutil.SAMLProtocolNS)

	verified, err := sigverify.VerifyEnveloped(message, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)

	return verified
}

func checkStatus(t *testing.T, status saml.Status, top, second string) {
	t.Helper()

	assert.Equal(t, status.StatusCode.Value, top)

	if second == "" {
		assert.Nil(t, status.StatusCode.StatusCode)
	} else if assert.True(t, status.StatusCode.StatusCode != nil, "no second-level status") {
		assert.Equal(t, status.StatusCode.StatusCode.Value, second)
	}

	assert.True(t, statusSaysNothingOfTheRequest(status))
	assert.Nil(t, status.StatusDetail)
}

func idpEncrypter(t *testing.T, test *IdentityProviderTest) *samlcore.ElementEncrypter {
	t.Helper()

	encrypter, err := spIDPElementEncrypter(context.Background(), &test.SP)
	require.NoError(t, err)

	return encrypter
}

func otherKeyEncrypter(t *testing.T, test *IdentityProviderTest) *samlcore.ElementEncrypter {
	t.Helper()

	encrypter := *idpEncrypter(t, test)
	_, encrypter.Certificate = propagationServiceProviderKey(t)

	return &encrypter
}
