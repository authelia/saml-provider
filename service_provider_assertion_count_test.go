// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto"
	"crypto/rsa"
	"encoding/xml"
	"io"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSPRefusesUnsignedResponseWithAssertionsBeforeDecryption(t *testing.T) {
	sp, decryptions := countingSP(t)
	plaintext := []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-a" Version="2.0"/>`)
	encrypted := encryptedAssertionTo(t, spConfig(sp).Certificate, plaintext)

	for _, tc := range []struct {
		name    string
		content []string
		count   string
	}{
		{"two encrypted assertions", []string{encrypted, encrypted}, "2"},
		{"an assertion and an encrypted assertion", []string{unsignedResponseAssertion, encrypted}, "2"},
		{"two assertions", []string{unsignedResponseAssertion, unsignedResponseAssertion}, "2"},
		{"many encrypted assertions", []string{encrypted, encrypted, encrypted, encrypted, encrypted}, "5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decryptions.Store(0)

			_, err := sp.ParseXMLResponse(context.Background(), unsignedResponseWith(t, sp, tc.content...), []string{"id-1"}, spConfig(sp).AcsURL)
			require.Error(t, err)
			assert.EqualError(t, privateError(err), unsignedResponseAssertionsError+tc.count)
			assert.Equal(t, int32(0), decryptions.Load())
		})
	}

	t.Run("one encrypted assertion", func(t *testing.T) {
		decryptions.Store(0)

		_, err := sp.ParseXMLResponse(context.Background(), unsignedResponseWith(t, sp, encrypted), []string{"id-1"}, spConfig(sp).AcsURL)
		require.Error(t, err)
		assert.NotContains(t, privateError(err).Error(), unsignedResponseAssertionsError)
		assert.Positive(t, decryptions.Load())
	})
}

func TestSPAcceptsSignedResponseWithTwoAssertions(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	metadata := test.SP.Metadata(context.Background())
	descriptor := &metadata.SPSSODescriptors[0]
	descriptor.KeyDescriptors = nil
	req := &IdpAuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest("GET", "/", nil),
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         descriptor,
		acsEndpoint:             &descriptor.AssertionConsumerServices[0],
	}
	req.Request.ID = "id-request"
	req.Request.Issuer = &Issuer{Value: spConfig(&test.SP).MetadataURL.String()}

	assertionEls := make([]*etree.Element, 0, 2)

	for _, nameID := range []string{"alice", "bob"} {
		require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "session-" + nameID, NameID: nameID}))
		require.NoError(t, req.MakeAssertionEl())

		assertionEls = append(assertionEls, req.assertionEl)
	}

	response := req.newResponse(Status{StatusCode: StatusCode{Value: StatusSuccess}})
	responseEl := mustElement(response.Element())

	for _, el := range assertionEls {
		responseEl.AddChild(el.Copy())
	}

	signingContext, err := test.IDP.defaultSigningContext(context.Background(), &signingExchange{})
	require.NoError(t, err)

	signedEl, err := signingContext.SignEnveloped(responseEl)
	require.NoError(t, err)

	response.Signature = signedEl.ChildElements()[len(signedEl.ChildElements())-1]
	responseEl = mustElement(response.Element())

	for _, el := range assertionEls {
		responseEl.AddChild(el.Copy())
	}

	doc := etree.NewDocument()
	doc.SetRoot(responseEl)
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	assertion, err := test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	assert.Equal(t, assertionEls[0].SelectAttrValue("ID", ""), assertion.Assertion().ID)
	assert.NotEqual(t, assertionEls[1].SelectAttrValue("ID", ""), assertion.Assertion().ID)

	unsigned := etree.NewDocument()
	unsignedEl := mustElement(req.newResponse(Status{StatusCode: StatusCode{Value: StatusSuccess}}).Element())

	for _, el := range assertionEls {
		unsignedEl.AddChild(el.Copy())
	}

	unsigned.SetRoot(unsignedEl)
	body, err = unsigned.WriteToBytes()
	require.NoError(t, err)

	_, err = test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.Error(t, err)
	assert.EqualError(t, privateError(err), unsignedResponseAssertionsError+"2")
}

type countingKey struct {
	*rsa.PrivateKey

	decryptions *atomic.Int32
}

func (k countingKey) Decrypt(rand io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	k.decryptions.Add(1)

	return k.PrivateKey.Decrypt(rand, ciphertext, opts)
}

func countingSP(t *testing.T) (*ServiceProvider, *atomic.Int32) {
	t.Helper()

	test := NewServiceProviderTest(t)
	decryptions := &atomic.Int32{}
	sp := &ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
		Clock:       testClock{},
		Key:         countingKey{PrivateKey: test.Key, decryptions: decryptions},
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
	}}
	require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(sp).IDPMetadata))

	return sp, decryptions
}
