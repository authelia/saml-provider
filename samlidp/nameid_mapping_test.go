// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
)

func TestNameIDMappingAllowed(t *testing.T) {
	f := newNameIDMappingFixture(t)

	result := f.send(t, nameIDMappingOptions{})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")
	assert.Equal(t, result.Response.InResponseTo, result.RequestID)

	assert.Equal(t, childTags(result.Element), []string{"Issuer", "Status", "EncryptedID"})
	assert.False(t, strings.Contains(samlcore.ElementToString(result.Element), "alice"))
	assert.False(t, strings.Contains(samlcore.ElementToString(result.Element), "b-alias"))

	encryptedID := result.Element.FindElement("./EncryptedID")
	assert.Equal(t, encryptedID.NamespaceURI(), xmlutil.SAMLAssertionNamespace)

	encryptedKey := encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey")
	require.NotNil(t, encryptedKey)
	assert.Equal(t, encryptedKey.SelectAttrValue("Recipient", ""), spConfig(f.b).MetadataURL.String())

	nameID, err := f.b.DecryptNameID(context.Background(), reparse(t, encryptedID))
	require.NoError(t, err)
	assert.Equal(t, *nameID, saml.NameID{
		Format:          string(saml.PersistentNameIDFormat),
		NameQualifier:   f.test.Config().MetadataURL.String(),
		SPNameQualifier: spConfig(f.b).MetadataURL.String(),
		SPProvidedID:    "b-alias",
		Value:           "b-alice",
	})

	_, err = f.a.DecryptNameID(context.Background(), reparse(t, encryptedID))
	assert.NotNil(t, err)

	require.Len(t, f.provider.calls, 1)

	call := f.provider.calls[0]
	assert.Equal(t, call.serviceProviderMetadata.EntityID, spConfig(f.a).MetadataURL.String())
	assert.Equal(t, call.TargetMetadata.EntityID, spConfig(f.b).MetadataURL.String())
	assert.Equal(t, *call.Request.NameID, *testNameID(f.test, f.a))
	assert.Equal(t, call.Format, "")
	assert.False(t, call.AllowCreate)
	assert.False(t, call.NameIDEncrypted)
	assert.False(t, call.Unidentified)
}

func TestNameIDMappingPolicyAttributes(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"Persistent", string(saml.PersistentNameIDFormat), string(saml.PersistentNameIDFormat)},
		{"Unspecified", string(saml.UnspecifiedNameIDFormat), ""},
		{"Encrypted", string(saml.EncryptedNameIDFormat), ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
				allowCreate := true
				request.NameIDPolicy.Format, request.NameIDPolicy.AllowCreate = &tc.have, &allowCreate
			}})
			checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

			require.Len(t, f.provider.calls, 1)
			assert.Equal(t, f.provider.calls[0].Format, tc.expected)
			assert.True(t, f.provider.calls[0].AllowCreate)
		})
	}
}

func TestNameIDMappingToRequester(t *testing.T) {
	f := newNameIDMappingFixture(t)

	self := func(request *saml.NameIDMappingRequest) {
		format := string(saml.EmailAddressNameIDFormat)
		request.NameIDPolicy = &saml.NameIDPolicy{Format: &format}
	}

	f.send(t, nameIDMappingOptions{mutate: self}).checkNoIdentifier(t, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)
	assert.Len(t, f.provider.calls, 0)

	f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{Targets: map[string][]string{
		spConfig(f.a).MetadataURL.String(): {spConfig(f.a).MetadataURL.String()},
	}}

	result := f.send(t, nameIDMappingOptions{mutate: self})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

	nameID, err := f.a.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
	require.NoError(t, err)
	assert.Equal(t, *nameID, saml.NameID{
		Format: string(saml.EmailAddressNameIDFormat),
		Value:  "alice@example.com",
	})
}

func TestNameIDMappingDenied(t *testing.T) {
	target := func(entityID string) func(*saml.NameIDMappingRequest) {
		return func(request *saml.NameIDMappingRequest) { request.NameIDPolicy.SPNameQualifier = &entityID }
	}

	testCases := []struct {
		name          string
		haveConfigure func(f *nameIDMappingFixture)
		haveMutate    func(f *nameIDMappingFixture) func(*saml.NameIDMappingRequest)
	}{
		{
			name:          "NoPolicy",
			haveConfigure: func(f *nameIDMappingFixture) { f.test.Config().NameIDMappingPolicy = nil },
		},
		{
			name:          "EmptyPolicy",
			haveConfigure: func(f *nameIDMappingFixture) { f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{} },
		},
		{
			name: "AnotherTarget",
			haveMutate: func(f *nameIDMappingFixture) func(*saml.NameIDMappingRequest) {
				return target(spConfig(f.c).MetadataURL.String())
			},
		},
		{
			name: "AnotherRequester",
			haveConfigure: func(f *nameIDMappingFixture) {
				f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{Targets: map[string][]string{
					spConfig(f.c).MetadataURL.String(): {spConfig(f.b).MetadataURL.String()},
				}}
			},
		},
		{
			name: "UnknownTarget",
			haveMutate: func(*nameIDMappingFixture) func(*saml.NameIDMappingRequest) {
				return target("https://unknown.example.com/metadata")
			},
		},
		{
			name: "AllowedTargetWithoutAnEncryptionKey",
			haveConfigure: func(f *nameIDMappingFixture) {
				nameIDTestServiceProviders(f.test, func(metadata *saml.EntityDescriptor) {
					if metadata.EntityID != spConfig(f.b).MetadataURL.String() {
						return
					}

					descriptor := &metadata.SPSSODescriptors[0]
					descriptor.KeyDescriptors = descriptor.KeyDescriptors[:1]
				}, f.a, f.b, f.c)
			},
		},
		{
			name: "AllowedTargetWhoseEncryptionKeyIsRefused",
			haveConfigure: func(f *nameIDMappingFixture) {
				f.test.Config().EncryptionKeyEnforcer = DefaultEncryptionKeyEnforcer{MinimumRSAKeySize: 4096}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			if tc.haveConfigure != nil {
				tc.haveConfigure(f)
			}

			opts := nameIDMappingOptions{}
			if tc.haveMutate != nil {
				opts.mutate = tc.haveMutate(f)
			}

			f.send(t, opts).checkNoIdentifier(t, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)

			assert.Len(t, f.provider.calls, 0)
		})
	}
}

func TestNameIDMappingCustomPolicy(t *testing.T) {
	f := newNameIDMappingFixture(t)

	policy := &recordingMappingPolicy{}
	f.test.Config().NameIDMappingPolicy = policy

	f.send(t, nameIDMappingOptions{}).checkNoIdentifier(t, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)
	assert.Equal(t, policy.requester, spConfig(f.a).MetadataURL.String())
	assert.Equal(t, policy.target, spConfig(f.b).MetadataURL.String())

	policy.allow = true

	checkStatus(t, f.send(t, nameIDMappingOptions{}).Response.Status, saml.StatusSuccess, "")
}

func TestNameIDMappingFromTransient(t *testing.T) {
	f := newNameIDMappingFixture(t)
	f.provider.mapped["t-1234"] = f.provider.mapped["p-alice"]

	result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
		request.NameID.Format, request.NameID.Value = string(saml.TransientNameIDFormat), "t-1234"
	}})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")
}

func TestNameIDMappingWithoutProvider(t *testing.T) {
	f := newNameIDMappingFixture(t)

	assert.Equal(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDMappingServices, []saml.Endpoint{
		{Binding: saml.SOAPBinding, Location: nameIDMappingTestURL},
	})
	assert.Len(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].ManageNameIDServices, 0)

	f.test.Config().NameIDProvider = nil

	f.send(t, nameIDMappingOptions{}).checkNoIdentifier(t, saml.StatusResponder, saml.StatusRequestUnsupported)
	assert.Len(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDMappingServices, 0)

	f.test.Config().NameIDProvider = f.provider
	f.test.Config().NameIDMappingPolicy = nil
	assert.Len(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDMappingServices, 0)

	f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{}
	f.test.Config().NameIDMappingURL = mustParseURL("")
	assert.Len(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDMappingServices, 0)
}

func TestNameIDMappingProviderResult(t *testing.T) {
	testCases := []struct {
		name                        string
		expected                    error
		haveNameID                  saml.NameID
		haveFormat                  string
		expectedTop, expectedSecond string
	}{
		{name: "Failure", expected: errors.New("the database is down: secret detail"), expectedTop: saml.StatusResponder},
		{name: "CannotSupply", expected: fmt.Errorf("nothing to supply: %w", saml.ErrInvalidNameIDPolicy), expectedTop: saml.StatusRequester, expectedSecond: saml.StatusInvalidNameIDPolicy},
		{name: "UnknownPrincipal", expected: saml.ErrUnknownPrincipal, expectedTop: saml.StatusRequester, expectedSecond: saml.StatusUnknownPrincipal},
		{name: "AnotherFormat", haveNameID: saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "alice@example.com"}, haveFormat: string(saml.PersistentNameIDFormat), expectedTop: saml.StatusResponder},
		{name: "TheEncryptedFormat", haveNameID: saml.NameID{Format: string(saml.EncryptedNameIDFormat), Value: "b-alice"}, expectedTop: saml.StatusResponder},
		{name: "AnotherServiceProvider", haveNameID: saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "c-alice", SPNameQualifier: "https://sp-c.example.com/saml2/metadata"}, expectedTop: saml.StatusResponder},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			if tc.expected != nil {
				f.provider.err = tc.expected
			} else {
				f.test.Config().NameIDProvider = &alwaysMappingProvider{nameID: tc.haveNameID}
			}

			f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
				if tc.haveFormat != "" {
					request.NameIDPolicy.Format = &tc.haveFormat
				}
			}}).checkNoIdentifier(t, tc.expectedTop, tc.expectedSecond)
		})
	}

	t.Run("Nil", func(t *testing.T) {
		f := newNameIDMappingFixture(t)
		f.test.Config().NameIDProvider = nilMappingProvider{}

		f.send(t, nameIDMappingOptions{}).checkNoIdentifier(t, saml.StatusRequester, saml.StatusUnknownPrincipal)
	})
}

func TestNameIDMappingRejectsUnauthenticatedRequests(t *testing.T) {
	testCases := []struct {
		name string
		have func(t *testing.T, f *nameIDMappingFixture) nameIDMappingOptions
	}{
		{name: "Unsigned", have: func(*testing.T, *nameIDMappingFixture) nameIDMappingOptions {
			return nameIDMappingOptions{unsigned: true}
		}},
		{name: "SignedByAnotherServiceProvider", have: func(_ *testing.T, f *nameIDMappingFixture) nameIDMappingOptions {
			return nameIDMappingOptions{signer: f.b}
		}},
		{name: "UnknownServiceProvider", have: func(*testing.T, *nameIDMappingFixture) nameIDMappingOptions {
			return nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
				request.Issuer.Value = "https://unknown.example.com/metadata"
			}}
		}},
		{name: "NoIssuer", have: func(*testing.T, *nameIDMappingFixture) nameIDMappingOptions {
			return nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) { request.Issuer = nil }}
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			f.send(t, tc.have(t, f)).checkNoIdentifier(t, saml.StatusRequester, saml.StatusRequestDenied)
			assert.Len(t, f.provider.calls, 0)
		})
	}
}

func TestNameIDMappingRejectsAlteredRequest(t *testing.T) {
	f := newNameIDMappingFixture(t)

	f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{Targets: map[string][]string{
		spConfig(f.a).MetadataURL.String(): {spConfig(f.b).MetadataURL.String(), spConfig(f.c).MetadataURL.String()},
	}}

	target := spConfig(f.b).MetadataURL.String()
	request := &saml.NameIDMappingRequest{
		ID:           "id-altered",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Issuer:       &saml.Issuer{Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &saml.NameIDPolicy{SPNameQualifier: &target},
	}

	el := signTestElement(t, f.a, request.Element())
	el.FindElement("./NameIDPolicy").CreateAttr("SPNameQualifier", spConfig(f.c).MetadataURL.String())

	w := httptest.NewRecorder()
	f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, el))

	response := &saml.NameIDMappingResponse{}
	require.NoError(t, samlcore.UnmarshalElement(nameIDTestSOAPMessage(t, w, "NameIDMappingResponse"), response))
	checkStatus(t, response.Status, saml.StatusRequester, saml.StatusRequestDenied)
	assert.Len(t, f.provider.calls, 0)
}

func TestNameIDMappingRequestStatus(t *testing.T) {
	testCases := []struct {
		name                        string
		haveOptions                 nameIDMappingOptions
		expectedTop, expectedSecond string
	}{
		{
			name: "WrongDestination",
			haveOptions: nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
				request.Destination = soapManageNameIDTestURL
			}},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name:        "VersionTooLow",
			haveOptions: nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) { request.Version = "1.1" }},
			expectedTop: saml.StatusVersionMismatch, expectedSecond: saml.StatusRequestVersionTooLow,
		},
		{
			name: "Expired",
			haveOptions: nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
				request.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
			}},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name:        "NoNameIDPolicy",
			haveOptions: nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) { request.NameIDPolicy = nil }},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name:        "NoIdentifier",
			haveOptions: nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) { request.NameID = nil }},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "BaseID",
			haveOptions: nameIDMappingOptions{
				mutate: func(request *saml.NameIDMappingRequest) { request.NameID = nil },
				mutateEl: func(el *etree.Element) {
					el.InsertChildAt(el.FindElement("./NameIDPolicy").Index(), etree.NewElement("saml:BaseID"))
				},
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestUnsupported,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			f.send(t, tc.haveOptions).checkNoIdentifier(t, tc.expectedTop, tc.expectedSecond)
			assert.Len(t, f.provider.calls, 0)
		})
	}
}

func TestNameIDMappingWithoutDestination(t *testing.T) {
	f := newNameIDMappingFixture(t)

	result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) { request.Destination = "" }})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")
}

func TestServeNameIDMappingEnvelope(t *testing.T) {
	f := newNameIDMappingFixture(t)

	t.Run("NotAPOST", func(t *testing.T) {
		w := httptest.NewRecorder()
		f.test.IDP.ServeNameIDMapping(w, httptest.NewRequest(http.MethodGet, nameIDMappingTestURL, nil))
		assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
	})

	t.Run("NotAnEnvelope", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, nameIDMappingTestURL, strings.NewReader("<a/>"))
		r.Header.Set("Content-Type", "text/xml")

		w := httptest.NewRecorder()
		f.test.IDP.ServeNameIDMapping(w, r)
		assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")
	})

	t.Run("AnotherMessage", func(t *testing.T) {
		el, _ := manageNameIDRequestElement(f.test, nameIDMappingTestURL, manageNameIDOptions{})

		w := httptest.NewRecorder()
		f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, signTestElement(t, f.a, el)))

		response := &saml.NameIDMappingResponse{}
		require.NoError(t, samlcore.UnmarshalElement(nameIDTestSOAPMessage(t, w, "NameIDMappingResponse"), response))
		checkStatus(t, response.Status, saml.StatusRequester, saml.StatusRequestUnsupported)
	})

	t.Run("Handler", func(t *testing.T) {
		w := httptest.NewRecorder()
		f.test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, nameIDMappingTestURL, nil))
		assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
	})

	assert.Len(t, f.provider.calls, 0)
}

func TestNameIDMappingUsesSignedContent(t *testing.T) {
	f := newNameIDMappingFixture(t)

	target := spConfig(f.b).MetadataURL.String()
	request := &saml.NameIDMappingRequest{
		ID:           "id-old",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: testNow().Add(-time.Hour)},
		Issuer:       &saml.Issuer{Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &saml.NameIDPolicy{SPNameQualifier: &target},
	}

	body := smuggledIssueInstant(t, signTestElement(t, f.a, request.Element()))

	w := httptest.NewRecorder()
	f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPostBytes(nameIDMappingTestURL, body))

	response := &saml.NameIDMappingResponse{}
	require.NoError(t, samlcore.UnmarshalElement(nameIDTestSOAPMessage(t, w, "NameIDMappingResponse"), response))
	checkStatus(t, response.Status, saml.StatusRequester, saml.StatusRequestDenied)
	assert.Len(t, f.provider.calls, 0)
}

func TestNameIDMappingRefusesReplay(t *testing.T) {
	f := newNameIDMappingFixture(t)

	store := newRecordingReplayStore()
	f.test.Store().ReplayStore = store

	target := spConfig(f.b).MetadataURL.String()

	request := &saml.NameIDMappingRequest{
		ID:           "id-mapping-request",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Destination:  nameIDMappingTestURL,
		Issuer:       &saml.Issuer{Format: string(saml.EntityNameIDFormat), Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &saml.NameIDPolicy{SPNameQualifier: &target},
	}

	serve := func(el *etree.Element) nameIDMappingResult {
		w := httptest.NewRecorder()
		f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, el))

		result := nameIDMappingResult{RequestID: request.ID, Response: &saml.NameIDMappingResponse{}}
		result.Element = nameIDTestSOAPMessage(t, w, "NameIDMappingResponse")
		require.NoError(t, samlcore.UnmarshalElement(result.Element, result.Response))

		return result
	}

	signed := signTestElement(t, f.a, request.Element())

	serve(request.Element()).checkNoIdentifier(t, saml.StatusRequester, saml.StatusRequestDenied)
	assert.Equal(t, store.calls(), 0)

	result := serve(signed.Copy())
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")
	assert.NotNil(t, result.Element.FindElement("./EncryptedID"))
	require.Equal(t, store.calls(), 1)
	assert.True(t, strings.HasPrefix(store.keys[0], replayKindNameIDMappingRequest+":"))
	assert.Len(t, f.provider.calls, 1)

	result = serve(signed.Copy())
	result.checkNoIdentifier(t, saml.StatusRequester, saml.StatusRequestDenied)
	assert.Equal(t, result.Response.InResponseTo, request.ID)
	assert.Len(t, f.provider.calls, 1)

	store.err = errors.New("store down")
	request.ID = "id-another-request"

	serve(signTestElement(t, f.a, request.Element())).checkNoIdentifier(t, saml.StatusResponder, "")
	assert.Len(t, f.provider.calls, 1)
}

type nameIDMappingProvider struct {
	DefaultNameIDProvider

	mapped map[string]map[string]saml.NameID
	calls  []NameIDMappingRequest
	err    error
}

func (p *nameIDMappingProvider) MapNameID(_ context.Context, _ *http.Request, req *NameIDMappingRequest) (*saml.NameID, error) {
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
	a, b, c  *samlsp.Provider
}

func newNameIDMappingFixture(t *testing.T) *nameIDMappingFixture {
	t.Helper()

	test := signatureTestIDP(t)
	test.Config().Observer = logObserver(io.Discard)
	test.Config().NameIDMappingURL = mustParseURL(nameIDMappingTestURL)

	f := &nameIDMappingFixture{test: test, a: &test.SP}

	other := func(name string) *samlsp.Provider {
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
	test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{Targets: map[string][]string{
		spConfig(f.a).MetadataURL.String(): {spConfig(f.b).MetadataURL.String()},
	}}

	for _, sp := range []*samlsp.Provider{f.a, f.b, f.c} {
		spStore(sp).IDPMetadata = test.IDP.Metadata(context.Background())
	}

	nameIDTestServiceProviders(test, nil, f.a, f.b, f.c)

	return f
}

type nameIDMappingOptions struct {
	mutate func(*saml.NameIDMappingRequest)

	mutateEl func(*etree.Element)

	signer *samlsp.Provider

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

type recordingMappingPolicy struct {
	requester, target string
	allow             bool
}

func (p *recordingMappingPolicy) AllowNameIDMapping(_ context.Context, _ *http.Request, requester, target *saml.EntityDescriptor) bool {
	p.requester, p.target = requester.EntityID, target.EntityID

	return p.allow
}

type alwaysMappingProvider struct {
	DefaultNameIDProvider
	calls  int
	nameID saml.NameID
}

func (p *alwaysMappingProvider) MapNameID(context.Context, *http.Request, *NameIDMappingRequest) (*saml.NameID, error) {
	p.calls++

	if p.nameID.Value == "" {
		return &saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "b-alice"}, nil
	}

	nameID := p.nameID

	return &nameID, nil
}

type nilMappingProvider struct{ DefaultNameIDProvider }

func (nilMappingProvider) MapNameID(context.Context, *http.Request, *NameIDMappingRequest) (*saml.NameID, error) {
	return nil, nil
}
