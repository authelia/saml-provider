// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlidp"
)

func TestNameIDMappingWithEncryptedID(t *testing.T) {
	f := newNameIDMappingFixture(t)

	result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
		var err error

		request.EncryptedID, err = idpEncrypter(t, f.test).EncryptNameID(request.NameID)
		require.NoError(t, err)
	}})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

	nameID, err := f.b.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
	require.NoError(t, err)
	assert.Equal(t, nameID.Value, "b-alice")

	require.Len(t, f.provider.calls, 1)
	assert.True(t, f.provider.calls[0].NameIDEncrypted)
	assert.Equal(t, *f.provider.calls[0].Request.NameID, *testNameID(f.test, f.a))
}

func TestNameIDMappingUnknownPrincipal(t *testing.T) {
	testCases := []struct {
		name                 string
		have                 func(t *testing.T, f *nameIDMappingFixture, request *saml.NameIDMappingRequest)
		expectedCalls        int
		expectedUnidentified bool
	}{
		{
			name: "UnknownToTheProvider",
			have: func(_ *testing.T, _ *nameIDMappingFixture, request *saml.NameIDMappingRequest) {
				request.NameID.Value = "p-mallory"
			},
			expectedCalls: 1,
		},
		{
			name: "EncryptedToAnotherKey",
			have: func(t *testing.T, f *nameIDMappingFixture, request *saml.NameIDMappingRequest) {
				var err error

				request.EncryptedID, err = otherKeyEncrypter(t, f.test).EncryptNameID(request.NameID)
				require.NoError(t, err)
			},
			expectedCalls: 1, expectedUnidentified: true,
		},
		{
			name: "EncryptedIdentifierOfAnotherServiceProvider",
			have: func(t *testing.T, f *nameIDMappingFixture, request *saml.NameIDMappingRequest) {
				request.NameID.SPNameQualifier = spConfig(f.c).MetadataURL.String()

				var err error

				request.EncryptedID, err = idpEncrypter(t, f.test).EncryptNameID(request.NameID)
				require.NoError(t, err)
			},
			expectedCalls: 1, expectedUnidentified: true,
		},
		{
			name: "IdentifierOfAnotherServiceProvider",
			have: func(_ *testing.T, f *nameIDMappingFixture, request *saml.NameIDMappingRequest) {
				request.NameID.SPNameQualifier = spConfig(f.c).MetadataURL.String()
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
				tc.have(t, f, request)
			}}).checkNoIdentifier(t, saml.StatusRequester, saml.StatusUnknownPrincipal)

			require.Len(t, f.provider.calls, tc.expectedCalls)

			if tc.expectedCalls != 0 {
				assert.Equal(t, f.provider.calls[0].Unidentified, tc.expectedUnidentified)
			}

			if tc.expectedUnidentified {
				assert.True(t, f.provider.calls[0].Request.NameID.Value != "p-alice")
			}
		})
	}
}

func TestNameIDMappingUnidentifiedIsNeverMapped(t *testing.T) {
	f := newNameIDMappingFixture(t)
	f.provider.mapped = nil
	f.provider.err = nil

	always := &alwaysMappingProvider{}
	f.test.Config().NameIDProvider = always

	f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
		var err error

		request.EncryptedID, err = otherKeyEncrypter(t, f.test).EncryptNameID(request.NameID)
		require.NoError(t, err)
	}}).checkNoIdentifier(t, saml.StatusRequester, saml.StatusUnknownPrincipal)
	assert.Equal(t, always.calls, 1)
}

type nameIDMappingProvider struct {
	samlidp.DefaultNameIDProvider

	mapped map[string]map[string]saml.NameID
	calls  []samlidp.NameIDMappingRequest
	err    error
}

func (p *nameIDMappingProvider) MapNameID(_ context.Context, _ *http.Request, req *samlidp.NameIDMappingRequest) (*saml.NameID, error) {
	p.calls = append(p.calls, *req)

	if p.err != nil {
		return nil, p.err
	}

	targets, ok := p.mapped[req.Request.NameID.Value]
	if !ok {
		return nil, fmt.Errorf("%w: %s", saml.ErrUnknownPrincipal, req.Request.NameID.Value)
	}

	nameID, ok := targets[req.TargetMetadata.EntityID]
	if !ok {
		return nil, fmt.Errorf("%w: no identifier for the target", saml.ErrInvalidNameIDPolicy)
	}

	return &nameID, nil
}

type nameIDMappingFixture struct {
	test     *IdentityProviderTest
	provider *nameIDMappingProvider
	a, b, c  *Provider
}

func newNameIDMappingFixture(t *testing.T) *nameIDMappingFixture {
	t.Helper()

	test := signatureTestIDP(t)
	test.Config().Observer = logObserver(io.Discard)
	test.Config().NameIDMappingURL = mustParseURL(nameIDMappingTestURL)

	f := &nameIDMappingFixture{test: test, a: &test.SP}

	other := func(name string) *Provider {
		sp := *cloneSP(&test.SP)
		spConfig(&sp).MetadataURL = mustParseURL("https://" + name + ".example.com/saml2/metadata")
		spConfig(&sp).AcsURL = mustParseURL("https://" + name + ".example.com/saml2/acs")
		spConfig(&sp).Key, spConfig(&sp).Certificate = propagationServiceProviderKey(t)

		return &sp
	}

	f.b, f.c = other("sp-b"), other("sp-c")

	f.provider = &nameIDMappingProvider{mapped: map[string]map[string]saml.NameID{
		"p-alice": {
			spConfig(f.a).MetadataURL.String(): {Format: string(saml.EmailAddressNameIDFormat), Value: "alice@example.com"},
			spConfig(f.b).MetadataURL.String(): {Format: string(saml.PersistentNameIDFormat), Value: "b-alice", SPProvidedID: "b-alias"},
			spConfig(f.c).MetadataURL.String(): {Format: string(saml.PersistentNameIDFormat), Value: "c-alice"},
		},
	}}
	test.Config().NameIDProvider = f.provider
	test.Config().NameIDMappingPolicy = samlidp.DefaultNameIDMappingPolicy{Targets: map[string][]string{
		spConfig(f.a).MetadataURL.String(): {spConfig(f.b).MetadataURL.String()},
	}}

	for _, sp := range []*Provider{f.a, f.b, f.c} {
		spStore(sp).IDPMetadata = test.IDP.Metadata(context.Background())
	}

	nameIDTestServiceProviders(test, nil, f.a, f.b, f.c)

	return f
}

type nameIDMappingOptions struct {
	mutate func(*saml.NameIDMappingRequest)

	mutateEl func(*etree.Element)

	signer *Provider

	unsigned bool
}

type nameIDMappingResult struct {
	Response *saml.NameIDMappingResponse

	Element *etree.Element

	RequestID string
}

func (f *nameIDMappingFixture) send(t *testing.T, opts nameIDMappingOptions) nameIDMappingResult {
	t.Helper()

	target := spConfig(f.b).MetadataURL.String()

	request := &saml.NameIDMappingRequest{
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Destination:  nameIDMappingTestURL,
		Issuer:       &saml.Issuer{Format: string(saml.EntityNameIDFormat), Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &saml.NameIDPolicy{SPNameQualifier: &target},
	}

	if opts.mutate != nil {
		opts.mutate(request)
	}

	el := request.Element()

	if opts.mutateEl != nil {
		opts.mutateEl(el)
	}

	el = signTestElement(t, testSigner(f.a, opts.signer, opts.unsigned), el)

	w := httptest.NewRecorder()
	f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, el))

	result := nameIDMappingResult{RequestID: request.ID, Response: &saml.NameIDMappingResponse{}}

	result.Element = nameIDTestSOAPMessage(t, w, "NameIDMappingResponse")
	require.NoError(t, samlcore.UnmarshalElement(result.Element, result.Response))

	assert.Equal(t, result.Response.Version, "2.0")
	require.NotNil(t, result.Response.Issuer)
	assert.Equal(t, result.Response.Issuer.Value, f.test.Config().MetadataURL.String())
	assert.Equal(t, result.Response.Issuer.Format, string(saml.EntityNameIDFormat))
	assert.Equal(t, result.Response.Destination, "")

	return result
}

func (result nameIDMappingResult) checkNoIdentifier(t *testing.T, top, second string) {
	t.Helper()

	checkStatus(t, result.Response.Status, top, second)

	assert.Nil(t, result.Element.FindElement("./EncryptedID"))

	nameIDs := result.Element.FindElements("./NameID")
	if assert.Len(t, nameIDs, 1) {
		assert.Equal(t, nameIDs[0].Text(), "")

		for _, attr := range nameIDs[0].Attr {
			assert.True(t, attr.Space == "xmlns" || attr.Key == "xmlns", "attribute %s", attr.Key)
		}
	}

	assert.False(t, strings.Contains(samlcore.ElementToString(result.Element), "alice"))
}

type alwaysMappingProvider struct {
	samlidp.DefaultNameIDProvider
	calls  int
	nameID saml.NameID
}

func (p *alwaysMappingProvider) MapNameID(context.Context, *http.Request, *samlidp.NameIDMappingRequest) (*saml.NameID, error) {
	p.calls++

	if p.nameID.Value == "" {
		return &saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "b-alice"}, nil
	}

	nameID := p.nameID

	return &nameID, nil
}
