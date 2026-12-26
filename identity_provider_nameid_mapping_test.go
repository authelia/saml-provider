// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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

	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestNameIDMappingAllowed(t *testing.T) {
	f := newNameIDMappingFixture(t)

	result := f.send(t, nameIDMappingOptions{})
	checkStatus(t, result.Response.Status, StatusSuccess, "")
	assert.Equal(t, result.Response.InResponseTo, result.RequestID)

	assert.Equal(t, childTags(result.Element), []string{"Issuer", "Status", "EncryptedID"})
	assert.False(t, strings.Contains(elementToString(result.Element), "alice"))
	assert.False(t, strings.Contains(elementToString(result.Element), "b-alias"))

	encryptedID := result.Element.FindElement("./EncryptedID")
	assert.Equal(t, encryptedID.NamespaceURI(), xmlutil.SAMLAssertionNamespace)

	encryptedKey := encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey")
	require.NotNil(t, encryptedKey)
	assert.Equal(t, encryptedKey.SelectAttrValue("Recipient", ""), spConfig(f.b).MetadataURL.String())

	nameID, err := f.b.DecryptNameID(context.Background(), reparse(t, encryptedID))
	require.NoError(t, err)
	assert.Equal(t, *nameID, NameID{
		Format:          string(PersistentNameIDFormat),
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
	for name, tc := range map[string]struct {
		format string
		want   string
	}{
		"persistent":  {string(PersistentNameIDFormat), string(PersistentNameIDFormat)},
		"unspecified": {string(UnspecifiedNameIDFormat), ""},
		"encrypted":   {string(EncryptedNameIDFormat), ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
				allowCreate := true
				request.NameIDPolicy.Format, request.NameIDPolicy.AllowCreate = &tc.format, &allowCreate
			}})
			checkStatus(t, result.Response.Status, StatusSuccess, "")

			require.Len(t, f.provider.calls, 1)
			assert.Equal(t, f.provider.calls[0].Format, tc.want)
			assert.True(t, f.provider.calls[0].AllowCreate)
		})
	}
}

func TestNameIDMappingToRequester(t *testing.T) {
	f := newNameIDMappingFixture(t)

	self := func(request *NameIDMappingRequest) {
		format := string(EmailAddressNameIDFormat)
		request.NameIDPolicy = &NameIDPolicy{Format: &format}
	}

	f.send(t, nameIDMappingOptions{mutate: self}).checkNoIdentifier(t, StatusRequester, StatusInvalidNameIDPolicy)
	assert.Len(t, f.provider.calls, 0)

	f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{Targets: map[string][]string{
		spConfig(f.a).MetadataURL.String(): {spConfig(f.a).MetadataURL.String()},
	}}

	result := f.send(t, nameIDMappingOptions{mutate: self})
	checkStatus(t, result.Response.Status, StatusSuccess, "")

	nameID, err := f.a.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
	require.NoError(t, err)
	assert.Equal(t, *nameID, NameID{
		Format: string(EmailAddressNameIDFormat),
		Value:  "alice@example.com",
	})
}

func TestNameIDMappingWithEncryptedID(t *testing.T) {
	f := newNameIDMappingFixture(t)

	result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
		var err error

		request.EncryptedID, err = idpEncrypter(t, f.test).encryptNameID(request.NameID)
		require.NoError(t, err)
	}})
	checkStatus(t, result.Response.Status, StatusSuccess, "")

	nameID, err := f.b.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
	require.NoError(t, err)
	assert.Equal(t, nameID.Value, "b-alice")

	require.Len(t, f.provider.calls, 1)
	assert.True(t, f.provider.calls[0].NameIDEncrypted)
	assert.Equal(t, *f.provider.calls[0].Request.NameID, *testNameID(f.test, f.a))
}

func TestNameIDMappingDenied(t *testing.T) {
	target := func(entityID string) func(*NameIDMappingRequest) {
		return func(request *NameIDMappingRequest) { request.NameIDPolicy.SPNameQualifier = &entityID }
	}

	for name, tc := range map[string]struct {
		configure func(f *nameIDMappingFixture)
		mutate    func(f *nameIDMappingFixture) func(*NameIDMappingRequest)
	}{
		"no policy": {
			configure: func(f *nameIDMappingFixture) { f.test.Config().NameIDMappingPolicy = nil },
		},
		"empty policy": {
			configure: func(f *nameIDMappingFixture) { f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{} },
		},
		"another target": {
			mutate: func(f *nameIDMappingFixture) func(*NameIDMappingRequest) {
				return target(spConfig(f.c).MetadataURL.String())
			},
		},
		"another requester": {
			configure: func(f *nameIDMappingFixture) {
				f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{Targets: map[string][]string{
					spConfig(f.c).MetadataURL.String(): {spConfig(f.b).MetadataURL.String()},
				}}
			},
		},
		"unknown target": {
			mutate: func(*nameIDMappingFixture) func(*NameIDMappingRequest) {
				return target("https://unknown.example.com/metadata")
			},
		},
		"allowed target without an encryption key": {
			configure: func(f *nameIDMappingFixture) {
				nameIDTestServiceProviders(f.test, func(metadata *EntityDescriptor) {
					if metadata.EntityID != spConfig(f.b).MetadataURL.String() {
						return
					}

					descriptor := &metadata.SPSSODescriptors[0]
					descriptor.KeyDescriptors = descriptor.KeyDescriptors[:1]
				}, f.a, f.b, f.c)
			},
		},
		"allowed target whose encryption key is refused": {
			configure: func(f *nameIDMappingFixture) {
				f.test.Config().EncryptionKeyEnforcer = DefaultEncryptionKeyEnforcer{MinimumRSAKeySize: 4096}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			if tc.configure != nil {
				tc.configure(f)
			}

			opts := nameIDMappingOptions{}
			if tc.mutate != nil {
				opts.mutate = tc.mutate(f)
			}

			f.send(t, opts).checkNoIdentifier(t, StatusRequester, StatusInvalidNameIDPolicy)

			assert.Len(t, f.provider.calls, 0)
		})
	}
}

func TestNameIDMappingCustomPolicy(t *testing.T) {
	f := newNameIDMappingFixture(t)

	policy := &recordingMappingPolicy{}
	f.test.Config().NameIDMappingPolicy = policy

	f.send(t, nameIDMappingOptions{}).checkNoIdentifier(t, StatusRequester, StatusInvalidNameIDPolicy)
	assert.Equal(t, policy.requester, spConfig(f.a).MetadataURL.String())
	assert.Equal(t, policy.target, spConfig(f.b).MetadataURL.String())

	policy.allow = true

	checkStatus(t, f.send(t, nameIDMappingOptions{}).Response.Status, StatusSuccess, "")
}

func TestNameIDMappingUnknownPrincipal(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate       func(t *testing.T, f *nameIDMappingFixture, request *NameIDMappingRequest)
		calls        int
		unidentified bool
	}{
		"unknown to the provider": {
			mutate: func(_ *testing.T, _ *nameIDMappingFixture, request *NameIDMappingRequest) {
				request.NameID.Value = "p-mallory"
			},
			calls: 1,
		},
		"encrypted to another key": {
			mutate: func(t *testing.T, f *nameIDMappingFixture, request *NameIDMappingRequest) {
				var err error

				request.EncryptedID, err = otherKeyEncrypter(t, f.test).encryptNameID(request.NameID)
				require.NoError(t, err)
			},
			calls: 1, unidentified: true,
		},
		"encrypted identifier of another service provider": {
			mutate: func(t *testing.T, f *nameIDMappingFixture, request *NameIDMappingRequest) {
				request.NameID.SPNameQualifier = spConfig(f.c).MetadataURL.String()

				var err error

				request.EncryptedID, err = idpEncrypter(t, f.test).encryptNameID(request.NameID)
				require.NoError(t, err)
			},
			calls: 1, unidentified: true,
		},
		"identifier of another service provider": {
			mutate: func(_ *testing.T, f *nameIDMappingFixture, request *NameIDMappingRequest) {
				request.NameID.SPNameQualifier = spConfig(f.c).MetadataURL.String()
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
				tc.mutate(t, f, request)
			}}).checkNoIdentifier(t, StatusRequester, StatusUnknownPrincipal)

			require.Len(t, f.provider.calls, tc.calls)

			if tc.calls != 0 {
				assert.Equal(t, f.provider.calls[0].Unidentified, tc.unidentified)
			}

			if tc.unidentified {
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

	f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
		var err error

		request.EncryptedID, err = otherKeyEncrypter(t, f.test).encryptNameID(request.NameID)
		require.NoError(t, err)
	}}).checkNoIdentifier(t, StatusRequester, StatusUnknownPrincipal)
	assert.Equal(t, always.calls, 1)
}

func TestNameIDMappingFromTransient(t *testing.T) {
	f := newNameIDMappingFixture(t)
	f.provider.mapped["t-1234"] = f.provider.mapped["p-alice"]

	result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
		request.NameID.Format, request.NameID.Value = string(TransientNameIDFormat), "t-1234"
	}})
	checkStatus(t, result.Response.Status, StatusSuccess, "")
}

func TestNameIDMappingWithoutProvider(t *testing.T) {
	f := newNameIDMappingFixture(t)

	assert.Equal(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDMappingServices, []Endpoint{
		{Binding: SOAPBinding, Location: nameIDMappingTestURL},
	})
	assert.Len(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].ManageNameIDServices, 0)

	f.test.Config().NameIDProvider = nil

	f.send(t, nameIDMappingOptions{}).checkNoIdentifier(t, StatusResponder, StatusRequestUnsupported)
	assert.Len(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDMappingServices, 0)

	f.test.Config().NameIDProvider = f.provider
	f.test.Config().NameIDMappingPolicy = nil
	assert.Len(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDMappingServices, 0)

	f.test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{}
	f.test.Config().NameIDMappingURL = mustParseURL("")
	assert.Len(t, f.test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDMappingServices, 0)
}

func TestNameIDMappingProviderResult(t *testing.T) {
	for name, tc := range map[string]struct {
		err         error
		nameID      NameID
		format      string
		top, second string
	}{
		"failure":                  {err: errors.New("the database is down: secret detail"), top: StatusResponder},
		"cannot supply":            {err: fmt.Errorf("nothing to supply: %w", ErrInvalidNameIDPolicy), top: StatusRequester, second: StatusInvalidNameIDPolicy},
		"unknown principal":        {err: ErrUnknownPrincipal, top: StatusRequester, second: StatusUnknownPrincipal},
		"another format":           {nameID: NameID{Format: string(EmailAddressNameIDFormat), Value: "alice@example.com"}, format: string(PersistentNameIDFormat), top: StatusResponder},
		"the encrypted format":     {nameID: NameID{Format: string(EncryptedNameIDFormat), Value: "b-alice"}, top: StatusResponder},
		"another service provider": {nameID: NameID{Format: string(PersistentNameIDFormat), Value: "c-alice", SPNameQualifier: "https://sp-c.example.com/saml2/metadata"}, top: StatusResponder},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			if tc.err != nil {
				f.provider.err = tc.err
			} else {
				f.test.Config().NameIDProvider = &alwaysMappingProvider{nameID: tc.nameID}
			}

			f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
				if tc.format != "" {
					request.NameIDPolicy.Format = &tc.format
				}
			}}).checkNoIdentifier(t, tc.top, tc.second)
		})
	}

	t.Run("nil", func(t *testing.T) {
		f := newNameIDMappingFixture(t)
		f.test.Config().NameIDProvider = nilMappingProvider{}

		f.send(t, nameIDMappingOptions{}).checkNoIdentifier(t, StatusRequester, StatusUnknownPrincipal)
	})
}

func TestNameIDMappingRejectsUnauthenticatedRequests(t *testing.T) {
	for name, options := range map[string]func(t *testing.T, f *nameIDMappingFixture) nameIDMappingOptions{
		"unsigned": func(*testing.T, *nameIDMappingFixture) nameIDMappingOptions {
			return nameIDMappingOptions{unsigned: true}
		},
		"signed by another service provider": func(_ *testing.T, f *nameIDMappingFixture) nameIDMappingOptions {
			return nameIDMappingOptions{signer: f.b}
		},
		"unknown service provider": func(*testing.T, *nameIDMappingFixture) nameIDMappingOptions {
			return nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
				request.Issuer.Value = "https://unknown.example.com/metadata"
			}}
		},
		"no issuer": func(*testing.T, *nameIDMappingFixture) nameIDMappingOptions {
			return nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) { request.Issuer = nil }}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			f.send(t, options(t, f)).checkNoIdentifier(t, StatusRequester, StatusRequestDenied)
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
	request := &NameIDMappingRequest{
		ID:           "id-altered",
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: testNow()},
		Issuer:       &Issuer{Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &NameIDPolicy{SPNameQualifier: &target},
	}

	el := signTestElement(t, f.a, request.Element())
	el.FindElement("./NameIDPolicy").CreateAttr("SPNameQualifier", spConfig(f.c).MetadataURL.String())

	w := httptest.NewRecorder()
	f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, el))

	response := &NameIDMappingResponse{}
	require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "NameIDMappingResponse"), response))
	checkStatus(t, response.Status, StatusRequester, StatusRequestDenied)
	assert.Len(t, f.provider.calls, 0)
}

func TestNameIDMappingRequestStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		options     nameIDMappingOptions
		top, second string
	}{
		"wrong destination": {
			options: nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
				request.Destination = soapManageNameIDTestURL
			}},
			top: StatusRequester, second: StatusRequestDenied,
		},
		"version too low": {
			options: nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) { request.Version = "1.1" }},
			top:     StatusVersionMismatch, second: StatusRequestVersionTooLow,
		},
		"expired": {
			options: nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
				request.IssueInstant = RelaxedTime{Time: testNow().Add(-DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
			}},
			top: StatusRequester, second: StatusRequestDenied,
		},
		"no NameIDPolicy": {
			options: nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) { request.NameIDPolicy = nil }},
			top:     StatusRequester, second: StatusRequestDenied,
		},
		"no identifier": {
			options: nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) { request.NameID = nil }},
			top:     StatusRequester, second: StatusRequestDenied,
		},
		"BaseID": {
			options: nameIDMappingOptions{
				mutate: func(request *NameIDMappingRequest) { request.NameID = nil },
				mutateEl: func(el *etree.Element) {
					el.InsertChildAt(el.FindElement("./NameIDPolicy").Index(), etree.NewElement("saml:BaseID"))
				},
			},
			top: StatusRequester, second: StatusRequestUnsupported,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameIDMappingFixture(t)

			f.send(t, tc.options).checkNoIdentifier(t, tc.top, tc.second)
			assert.Len(t, f.provider.calls, 0)
		})
	}
}

func TestNameIDMappingWithoutDestination(t *testing.T) {
	f := newNameIDMappingFixture(t)

	result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) { request.Destination = "" }})
	checkStatus(t, result.Response.Status, StatusSuccess, "")
}

func TestServeNameIDMappingEnvelope(t *testing.T) {
	f := newNameIDMappingFixture(t)

	t.Run("not a POST", func(t *testing.T) {
		w := httptest.NewRecorder()
		f.test.IDP.ServeNameIDMapping(w, httptest.NewRequest(http.MethodGet, nameIDMappingTestURL, nil))
		assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
	})

	t.Run("not an envelope", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, nameIDMappingTestURL, strings.NewReader("<a/>"))
		r.Header.Set("Content-Type", "text/xml")

		w := httptest.NewRecorder()
		f.test.IDP.ServeNameIDMapping(w, r)
		assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")
	})

	t.Run("another message", func(t *testing.T) {
		el, _ := manageNameIDRequestElement(f.test, nameIDMappingTestURL, manageNameIDOptions{})

		w := httptest.NewRecorder()
		f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, signTestElement(t, f.a, el)))

		response := &NameIDMappingResponse{}
		require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "NameIDMappingResponse"), response))
		checkStatus(t, response.Status, StatusRequester, StatusRequestUnsupported)
	})

	t.Run("handler", func(t *testing.T) {
		w := httptest.NewRecorder()
		f.test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, nameIDMappingTestURL, nil))
		assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
	})

	assert.Len(t, f.provider.calls, 0)
}

func TestNameIDMappingUsesSignedContent(t *testing.T) {
	f := newNameIDMappingFixture(t)

	target := spConfig(f.b).MetadataURL.String()
	request := &NameIDMappingRequest{
		ID:           "id-old",
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: testNow().Add(-time.Hour)},
		Issuer:       &Issuer{Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &NameIDPolicy{SPNameQualifier: &target},
	}

	body := smuggledIssueInstant(t, signTestElement(t, f.a, request.Element()))

	w := httptest.NewRecorder()
	f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPostBytes(nameIDMappingTestURL, body))

	response := &NameIDMappingResponse{}
	require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "NameIDMappingResponse"), response))
	checkStatus(t, response.Status, StatusRequester, StatusRequestDenied)
	assert.Len(t, f.provider.calls, 0)
}

func TestNameIDMappingRefusesReplay(t *testing.T) {
	f := newNameIDMappingFixture(t)

	store := newRecordingReplayStore()
	f.test.Store().ReplayStore = store

	target := spConfig(f.b).MetadataURL.String()

	request := &NameIDMappingRequest{
		ID:           "id-mapping-request",
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: testNow()},
		Destination:  nameIDMappingTestURL,
		Issuer:       &Issuer{Format: string(EntityNameIDFormat), Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &NameIDPolicy{SPNameQualifier: &target},
	}

	serve := func(el *etree.Element) nameIDMappingResult {
		w := httptest.NewRecorder()
		f.test.IDP.ServeNameIDMapping(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, el))

		result := nameIDMappingResult{RequestID: request.ID, Response: &NameIDMappingResponse{}}
		result.Element = nameIDTestSOAPMessage(t, w, "NameIDMappingResponse")
		require.NoError(t, unmarshalElement(result.Element, result.Response))

		return result
	}

	signed := signTestElement(t, f.a, request.Element())

	serve(request.Element()).checkNoIdentifier(t, StatusRequester, StatusRequestDenied)
	assert.Equal(t, store.calls(), 0)

	result := serve(signed.Copy())
	checkStatus(t, result.Response.Status, StatusSuccess, "")
	assert.NotNil(t, result.Element.FindElement("./EncryptedID"))
	require.Equal(t, store.calls(), 1)
	assert.True(t, strings.HasPrefix(store.keys[0], replayKindNameIDMappingRequest+":"))
	assert.Len(t, f.provider.calls, 1)

	result = serve(signed.Copy())
	result.checkNoIdentifier(t, StatusRequester, StatusRequestDenied)
	assert.Equal(t, result.Response.InResponseTo, request.ID)
	assert.Len(t, f.provider.calls, 1)

	store.err = errors.New("store down")
	request.ID = "id-another-request"

	serve(signTestElement(t, f.a, request.Element())).checkNoIdentifier(t, StatusResponder, "")
	assert.Len(t, f.provider.calls, 1)
}

type nameIDMappingProvider struct {
	DefaultNameIDProvider

	mapped map[string]map[string]NameID
	calls  []IdpNameIDMappingRequest
	err    error
}

func (p *nameIDMappingProvider) MapNameID(_ context.Context, _ *http.Request, req *IdpNameIDMappingRequest) (*NameID, error) {
	p.calls = append(p.calls, *req)

	if p.err != nil {
		return nil, p.err
	}

	targets, ok := p.mapped[req.Request.NameID.Value]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownPrincipal, req.Request.NameID.Value)
	}

	nameID, ok := targets[req.TargetMetadata.EntityID]
	if !ok {
		return nil, fmt.Errorf("%w: no identifier for the target", ErrInvalidNameIDPolicy)
	}

	return &nameID, nil
}

type nameIDMappingFixture struct {
	test     *IdentityProviderTest
	provider *nameIDMappingProvider
	a, b, c  *ServiceProvider
}

func newNameIDMappingFixture(t *testing.T) *nameIDMappingFixture {
	t.Helper()

	test := signatureTestIDP(t)
	test.Config().Observer = logObserver(io.Discard)
	test.Config().NameIDMappingURL = mustParseURL(nameIDMappingTestURL)

	f := &nameIDMappingFixture{test: test, a: &test.SP}

	other := func(name string) *ServiceProvider {
		sp := *cloneSP(&test.SP)
		spConfig(&sp).MetadataURL = mustParseURL("https://" + name + ".example.com/saml2/metadata")
		spConfig(&sp).AcsURL = mustParseURL("https://" + name + ".example.com/saml2/acs")
		spConfig(&sp).Key, spConfig(&sp).Certificate = propagationServiceProviderKey(t)

		return &sp
	}

	f.b, f.c = other("sp-b"), other("sp-c")

	f.provider = &nameIDMappingProvider{mapped: map[string]map[string]NameID{
		"p-alice": {
			spConfig(f.a).MetadataURL.String(): {Format: string(EmailAddressNameIDFormat), Value: "alice@example.com"},
			spConfig(f.b).MetadataURL.String(): {Format: string(PersistentNameIDFormat), Value: "b-alice", SPProvidedID: "b-alias"},
			spConfig(f.c).MetadataURL.String(): {Format: string(PersistentNameIDFormat), Value: "c-alice"},
		},
	}}
	test.Config().NameIDProvider = f.provider
	test.Config().NameIDMappingPolicy = DefaultNameIDMappingPolicy{Targets: map[string][]string{
		spConfig(f.a).MetadataURL.String(): {spConfig(f.b).MetadataURL.String()},
	}}

	for _, sp := range []*ServiceProvider{f.a, f.b, f.c} {
		spStore(sp).IDPMetadata = test.IDP.Metadata(context.Background())
	}

	nameIDTestServiceProviders(test, nil, f.a, f.b, f.c)

	return f
}

type nameIDMappingOptions struct {
	mutate func(*NameIDMappingRequest)

	mutateEl func(*etree.Element)

	signer *ServiceProvider

	unsigned bool
}

type nameIDMappingResult struct {
	Response *NameIDMappingResponse

	Element *etree.Element

	RequestID string
}

func (f *nameIDMappingFixture) send(t *testing.T, opts nameIDMappingOptions) nameIDMappingResult {
	t.Helper()

	target := spConfig(f.b).MetadataURL.String()

	request := &NameIDMappingRequest{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: testNow()},
		Destination:  nameIDMappingTestURL,
		Issuer:       &Issuer{Format: string(EntityNameIDFormat), Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &NameIDPolicy{SPNameQualifier: &target},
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

	result := nameIDMappingResult{RequestID: request.ID, Response: &NameIDMappingResponse{}}

	result.Element = nameIDTestSOAPMessage(t, w, "NameIDMappingResponse")
	require.NoError(t, unmarshalElement(result.Element, result.Response))

	assert.Equal(t, result.Response.Version, "2.0")
	require.NotNil(t, result.Response.Issuer)
	assert.Equal(t, result.Response.Issuer.Value, f.test.Config().MetadataURL.String())
	assert.Equal(t, result.Response.Issuer.Format, string(EntityNameIDFormat))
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

	assert.False(t, strings.Contains(elementToString(result.Element), "alice"))
}

type recordingMappingPolicy struct {
	requester, target string
	allow             bool
}

func (p *recordingMappingPolicy) AllowNameIDMapping(_ context.Context, _ *http.Request, requester, target *EntityDescriptor) bool {
	p.requester, p.target = requester.EntityID, target.EntityID

	return p.allow
}

type alwaysMappingProvider struct {
	DefaultNameIDProvider
	calls  int
	nameID NameID
}

func (p *alwaysMappingProvider) MapNameID(context.Context, *http.Request, *IdpNameIDMappingRequest) (*NameID, error) {
	p.calls++

	if p.nameID.Value == "" {
		return &NameID{Format: string(PersistentNameIDFormat), Value: "b-alice"}, nil
	}

	nameID := p.nameID

	return &nameID, nil
}

type nilMappingProvider struct{ DefaultNameIDProvider }

func (nilMappingProvider) MapNameID(context.Context, *http.Request, *IdpNameIDMappingRequest) (*NameID, error) {
	return nil, nil
}
