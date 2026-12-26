// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestManageNameIDNewID(t *testing.T) {
	for name, send := range manageNameIDBindings {
		t.Run(name, func(t *testing.T) {
			test, provider := manageNameIDTestIDP(t)

			result := send(t, test, manageNameIDOptions{})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, StatusSuccess, "")

			assert.Equal(t, result.Response.InResponseTo, result.RequestID)
			assert.Equal(t, result.Response.Version, "2.0")
			require.NotNil(t, result.Response.Issuer)
			assert.Equal(t, result.Response.Issuer.Value, test.Config().MetadataURL.String())
			assert.Equal(t, result.Response.Issuer.Format, string(EntityNameIDFormat))

			if result.Binding == SOAPBinding {
				assert.Equal(t, result.Response.Destination, "")
			} else {
				assert.Equal(t, result.Response.Destination, manageNameIDTestSPURL)
				assert.Equal(t, result.Destination, manageNameIDTestSPURL)
				assert.Equal(t, result.RelayState, "relay")
			}

			require.Len(t, provider.calls, 1)
			assert.Equal(t, provider.calls[0].SPProvidedID, "sp-alias")
			assert.False(t, provider.calls[0].Terminate)
			assert.Equal(t, provider.calls[0].NameID, *testNameID(test, &test.SP))
			assert.Equal(t, provider.calls[0].Request.serviceProviderMetadata.EntityID, spConfig(&test.SP).MetadataURL.String())
			assert.False(t, provider.calls[0].Request.NameIDEncrypted)
			assert.False(t, provider.calls[0].Request.NewIDEncrypted)
			assert.False(t, provider.calls[0].Request.Unidentified)
		})
	}
}

func TestManageNameIDTerminate(t *testing.T) {
	for name, send := range manageNameIDBindings {
		t.Run(name, func(t *testing.T) {
			test, provider := manageNameIDTestIDP(t)

			result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
				request.NewID, request.Terminate = "", true
			}})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, StatusSuccess, "")

			require.Len(t, provider.calls, 1)
			assert.True(t, provider.calls[0].Terminate)
			assert.Equal(t, provider.calls[0].SPProvidedID, "")
			assert.Equal(t, provider.calls[0].NameID.Value, "p-alice")
		})
	}
}

func TestManageNameIDEncrypted(t *testing.T) {
	for name, send := range manageNameIDBindings {
		t.Run(name, func(t *testing.T) {
			test, provider := manageNameIDTestIDP(t)

			result := send(t, test, manageNameIDOptions{
				mutate: func(request *ManageNameIDRequest) {
					encrypter := idpEncrypter(t, test)

					var err error

					request.EncryptedID, err = encrypter.encryptNameID(request.NameID)
					require.NoError(t, err)
					request.NewEncryptedID, err = encrypter.encryptNewID("sp-secret-alias")
					require.NoError(t, err)
				},
				mutateEl: func(el *etree.Element) {
					text := elementToString(el)
					assert.False(t, strings.Contains(text, "p-alice"))
					assert.False(t, strings.Contains(text, "alias"))
					assert.NotNil(t, el.FindElement("./EncryptedID"))
					assert.NotNil(t, el.FindElement("./NewEncryptedID"))
					assert.Nil(t, el.FindElement("./NameID"))
					assert.Nil(t, el.FindElement("./NewID"))
				},
			})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, StatusSuccess, "")

			require.Len(t, provider.calls, 1)
			assert.Equal(t, provider.calls[0].SPProvidedID, "sp-secret-alias")
			assert.Equal(t, provider.calls[0].NameID, *testNameID(test, &test.SP))
			assert.True(t, provider.calls[0].Request.NameIDEncrypted)
			assert.True(t, provider.calls[0].Request.NewIDEncrypted)
			assert.False(t, provider.calls[0].Request.Unidentified)
		})
	}
}

func TestManageNameIDNewEncryptedIDRefused(t *testing.T) {
	for name, encrypt := range map[string]func(t *testing.T, test *IdentityProviderTest) *etree.Element{
		"encrypted to another key": func(t *testing.T, test *IdentityProviderTest) *etree.Element {
			el, err := otherKeyEncrypter(t, test).encryptNewID("sp-alias")
			require.NoError(t, err)

			return el
		},
		"tampered ciphertext": func(t *testing.T, test *IdentityProviderTest) *etree.Element {
			el, err := idpEncrypter(t, test).encryptNewID("sp-alias")
			require.NoError(t, err)

			value := el.FindElement("./EncryptedData/CipherData/CipherValue")
			buf, err := base64.StdEncoding.DecodeString(value.Text())
			require.NoError(t, err)

			buf[len(buf)-1] ^= 0x01
			value.SetText(base64.StdEncoding.EncodeToString(buf))

			return el
		},
		"cbc": func(t *testing.T, test *IdentityProviderTest) *etree.Element {
			encrypter := &elementEncrypter{certificate: test.Encryption.Certificate, encrypter: testElementEncrypter(t, method(aes128CBC)).encrypter}

			el, err := encrypter.encryptNewID("sp-alias")
			require.NoError(t, err)

			return el
		},
		"holds a NameID": func(t *testing.T, test *IdentityProviderTest) *etree.Element {
			el, err := idpEncrypter(t, test).encryptNameID(testNameID(test, &test.SP))
			require.NoError(t, err)

			el.Tag, el.Space = "NewEncryptedID", "samlp"

			return el
		},
		"holds a NewID with a processing instruction": func(t *testing.T, test *IdentityProviderTest) *etree.Element {
			plaintext := etree.NewElement("samlp:NewID")
			plaintext.CreateAttr("xmlns:samlp", xmlutil.SAMLProtocolNS)
			plaintext.CreateText("sp-alias")
			plaintext.CreateProcInst("x", "y")
			plaintext.CreateText("-other")

			el, err := idpEncrypter(t, test).encrypt("NewEncryptedID", plaintext)
			require.NoError(t, err)

			el.Space = "samlp"
			el.CreateAttr("xmlns:samlp", xmlutil.SAMLProtocolNS)

			return el
		},
		"holds an empty NewID": func(t *testing.T, test *IdentityProviderTest) *etree.Element {
			el, err := idpEncrypter(t, test).encryptNewID("")
			require.NoError(t, err)

			return el
		},
	} {
		for binding, send := range manageNameIDBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, provider := manageNameIDTestIDP(t)

				result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
					request.NewEncryptedID = encrypt(t, test)
				}})
				require.True(t, result.Response != nil, "HTTP status %d", result.Code)
				checkStatus(t, result.Response.Status, StatusRequester, StatusRequestDenied)
				assert.Len(t, provider.calls, 0)
			})
		}
	}
}

func TestManageNameIDUnknownPrincipal(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(t *testing.T, test *IdentityProviderTest, request *ManageNameIDRequest)

		calls int
	}{
		"unknown to the provider": {
			mutate: func(_ *testing.T, _ *IdentityProviderTest, request *ManageNameIDRequest) {
				request.NameID.Value = "p-mallory"
			},
			calls: 1,
		},
		"unknown to the provider and encrypted": {
			mutate: func(t *testing.T, test *IdentityProviderTest, request *ManageNameIDRequest) {
				request.NameID.Value = "p-mallory"

				var err error

				request.EncryptedID, err = idpEncrypter(t, test).encryptNameID(request.NameID)
				require.NoError(t, err)
			},
			calls: 1,
		},
		"encrypted to another key": {
			mutate: func(t *testing.T, test *IdentityProviderTest, request *ManageNameIDRequest) {
				var err error

				request.EncryptedID, err = otherKeyEncrypter(t, test).encryptNameID(request.NameID)
				require.NoError(t, err)
			},
		},
		"tampered ciphertext": {
			mutate: func(t *testing.T, test *IdentityProviderTest, request *ManageNameIDRequest) {
				var err error

				request.EncryptedID, err = idpEncrypter(t, test).encryptNameID(request.NameID)
				require.NoError(t, err)

				value := request.EncryptedID.FindElement("./EncryptedData/CipherData/CipherValue")
				buf, err := base64.StdEncoding.DecodeString(value.Text())
				require.NoError(t, err)

				buf[len(buf)-1] ^= 0x01
				value.SetText(base64.StdEncoding.EncodeToString(buf))
			},
		},
		"encrypted identifier of another service provider": {
			mutate: func(t *testing.T, test *IdentityProviderTest, request *ManageNameIDRequest) {
				request.NameID.SPNameQualifier = "https://sp-b.example.com/saml2/metadata"

				var err error

				request.EncryptedID, err = idpEncrypter(t, test).encryptNameID(request.NameID)
				require.NoError(t, err)
			},
		},
		"identifier of another service provider": {
			mutate: func(_ *testing.T, _ *IdentityProviderTest, request *ManageNameIDRequest) {
				request.NameID.SPNameQualifier = "https://sp-b.example.com/saml2/metadata"
			},
		},
		"identifier of another identity provider": {
			mutate: func(_ *testing.T, _ *IdentityProviderTest, request *ManageNameIDRequest) {
				request.NameID.NameQualifier = "https://other-idp.example.com/metadata"
			},
		},
		"transient": {
			mutate: func(_ *testing.T, _ *IdentityProviderTest, request *ManageNameIDRequest) {
				request.NameID.Format = string(TransientNameIDFormat)
			},
		},
		"encrypted transient": {
			mutate: func(t *testing.T, test *IdentityProviderTest, request *ManageNameIDRequest) {
				request.NameID.Format = string(TransientNameIDFormat)

				var err error

				request.EncryptedID, err = idpEncrypter(t, test).encryptNameID(request.NameID)
				require.NoError(t, err)
			},
		},
	} {
		for binding, send := range manageNameIDBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, provider := manageNameIDTestIDP(t)

				result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
					tc.mutate(t, test, request)
				}})
				require.True(t, result.Response != nil, "HTTP status %d", result.Code)
				checkStatus(t, result.Response.Status, StatusRequester, StatusUnknownPrincipal)

				require.Len(t, provider.calls, tc.calls)
				assert.Len(t, provider.lookups, 0)

				for _, call := range provider.calls {
					assert.False(t, call.Request.Unidentified)
					assert.Equal(t, call.NameID.Value, "p-mallory")
				}
			})
		}
	}
}

func TestManageNameIDUnidentifiedNeverReachesProvider(t *testing.T) {
	unidentified := func(t *testing.T, test *IdentityProviderTest, request *ManageNameIDRequest) {
		var err error

		request.EncryptedID, err = otherKeyEncrypter(t, test).encryptNameID(request.NameID)
		require.NoError(t, err)
	}

	for name, mutate := range map[string]func(*ManageNameIDRequest){
		"NewID":     func(*ManageNameIDRequest) {},
		"Terminate": func(request *ManageNameIDRequest) { request.NewID, request.Terminate = "", true },
	} {
		for binding, send := range manageNameIDBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, provider := manageNameIDTestIDP(t)

				result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
					mutate(request)
					unidentified(t, test, request)
				}})
				require.True(t, result.Response != nil, "HTTP status %d", result.Code)
				checkStatus(t, result.Response.Status, StatusRequester, StatusUnknownPrincipal)

				assert.Len(t, provider.calls, 0)
				assert.Len(t, provider.lookups, 0)
				assert.Len(t, provider.aliases, 0)
			})
		}
	}

	test, provider := manageNameIDTestIDP(t)
	provider.known = append(provider.known, "stand-in")

	for _, terminate := range []bool{false, true} {
		req := &IdpManageNameIDRequest{
			IDP:                     &test.IDP,
			Request:                 ManageNameIDRequest{NameID: &NameID{Value: "stand-in"}, NewID: "sp-alias", Terminate: terminate},
			serviceProviderMetadata: test.SP.Metadata(context.Background()),
			Unidentified:            true,
			NameIDEncrypted:         true,
		}

		err := test.IDP.manageNameID(httptest.NewRequest(http.MethodPost, "/", nil), req)
		assert.True(t, errors.Is(err, ErrUnknownPrincipal), "%v", err)
		checkStatus(t, test.IDP.ErrorStatus(nil, err), StatusRequester, StatusUnknownPrincipal)
	}

	assert.Len(t, provider.calls, 0)
}

func TestManageNameIDAffiliation(t *testing.T) {
	const affiliation = "https://affiliation.example.com/metadata"

	test, provider := manageNameIDTestIDP(t)
	known := test.Store().ServiceProviderProvider

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(ctx context.Context, id string) (RegisteredServiceProvider, error) {
			if id == affiliation {
				return &EntityDescriptor{EntityID: affiliation, AffiliationDescriptor: &AffiliationDescriptor{
					AffiliationOwnerID: "https://owner.example.com",
					AffiliateMembers:   []string{spConfig(&test.SP).MetadataURL.String()},
				}}, nil
			}

			return known.GetServiceProvider(ctx, id)
		},
	}

	result := manageNameIDBindings["soap"](t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
		request.NameID.SPNameQualifier = affiliation
	}})
	require.NotNil(t, result.Response)
	checkStatus(t, result.Response.Status, StatusSuccess, "")
	require.Len(t, provider.calls, 1)
	assert.Equal(t, provider.calls[0].NameID.SPNameQualifier, affiliation)
}

func TestManageNameIDWithoutProvider(t *testing.T) {
	for name, send := range manageNameIDBindings {
		t.Run(name, func(t *testing.T) {
			test, _ := manageNameIDTestIDP(t)
			test.Config().NameIDProvider = nil

			result := send(t, test, manageNameIDOptions{})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, StatusResponder, StatusRequestUnsupported)

			assert.Len(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].ManageNameIDServices, 0)
		})
	}
}

func TestManageNameIDProviderFailure(t *testing.T) {
	for name, send := range manageNameIDBindings {
		t.Run(name, func(t *testing.T) {
			test, provider := manageNameIDTestIDP(t)
			provider.err = errors.New("the database is down: secret detail")

			result := send(t, test, manageNameIDOptions{})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, StatusResponder, "")
		})
	}
}

func TestManageNameIDRejectsUnauthenticatedRequests(t *testing.T) {
	otherSigner := func(t *testing.T, test *IdentityProviderTest) *ServiceProvider {
		t.Helper()

		other := *cloneSP(&test.SP)
		spConfig(&other).Key, spConfig(&other).Certificate = propagationServiceProviderKey(t)

		return &other
	}

	for name, options := range map[string]func(t *testing.T, test *IdentityProviderTest) manageNameIDOptions{
		"unsigned": func(*testing.T, *IdentityProviderTest) manageNameIDOptions {
			return manageNameIDOptions{unsigned: true}
		},
		"signed with another key": func(t *testing.T, test *IdentityProviderTest) manageNameIDOptions {
			return manageNameIDOptions{signer: otherSigner(t, test)}
		},
		"unknown service provider": func(*testing.T, *IdentityProviderTest) manageNameIDOptions {
			return manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
				request.Issuer.Value = "https://unknown.example.com/metadata"
			}}
		},
		"no issuer": func(*testing.T, *IdentityProviderTest) manageNameIDOptions {
			return manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.Issuer = nil }}
		},
		"issuer of another format": func(*testing.T, *IdentityProviderTest) manageNameIDOptions {
			return manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
				request.Issuer.Format = string(PersistentNameIDFormat)
			}}
		},
		"invalid ID": func(*testing.T, *IdentityProviderTest) manageNameIDOptions {
			return manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.ID = "an id" }}
		},
	} {
		for binding, send := range manageNameIDBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, provider := manageNameIDTestIDP(t)

				result := send(t, test, options(t, test))
				assert.Len(t, provider.calls, 0)

				if binding != "soap" {
					assert.Equal(t, result.Code, http.StatusBadRequest)
					assert.Nil(t, result.Response)

					return
				}

				require.True(t, result.Response != nil, "HTTP status %d", result.Code)
				checkStatus(t, result.Response.Status, StatusRequester, StatusRequestDenied)
			})
		}
	}
}

func TestManageNameIDRejectsAlteredRequest(t *testing.T) {
	test, provider := manageNameIDTestIDP(t)

	el, _ := manageNameIDRequestElement(test, soapManageNameIDTestURL, manageNameIDOptions{})
	el = signTestElement(t, &test.SP, el)
	el.FindElement("./NewID").SetText("attacker-alias")

	w := httptest.NewRecorder()
	test.IDP.ServeSOAPManageNameID(w, nameIDTestSOAPPost(t, soapManageNameIDTestURL, el))

	response := &ManageNameIDResponse{}
	require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "ManageNameIDResponse"), response))
	checkStatus(t, response.Status, StatusRequester, StatusRequestDenied)
	assert.Len(t, provider.calls, 0)
}

func TestManageNameIDRequestStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		options     manageNameIDOptions
		top, second string
	}{
		"wrong destination": {
			options: manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
				request.Destination = "https://idp.example.com/saml/other"
			}},
			top: StatusRequester, second: StatusRequestDenied,
		},
		"version too high": {
			options: manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.Version = "3.0" }},
			top:     StatusVersionMismatch, second: StatusRequestVersionTooHigh,
		},
		"expired": {
			options: manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
				request.IssueInstant = RelaxedTime{Time: testNow().Add(-DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
			}},
			top: StatusRequester, second: StatusRequestDenied,
		},
		"issued in the future": {
			options: manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
				request.IssueInstant = RelaxedTime{Time: testNow().Add(timeutil.DefaultMaxClockSkew + time.Minute)}
			}},
			top: StatusRequester, second: StatusRequestDenied,
		},
		"empty NewID": {
			options: manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NewID = "" }},
			top:     StatusRequester, second: StatusRequestDenied,
		},
		"NewID too long": {
			options: manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
				request.NewID = strings.Repeat("a", maxSPProvidedIDLength+1)
			}},
			top: StatusRequester, second: StatusRequestDenied,
		},
		"NewID and Terminate": {
			options: manageNameIDOptions{mutateEl: func(el *etree.Element) { el.CreateElement("samlp:Terminate") }},
			top:     StatusRequester, second: StatusRequestDenied,
		},
		"two NewIDs": {
			options: manageNameIDOptions{mutateEl: func(el *etree.Element) { el.CreateElement("samlp:NewID").SetText("other") }},
			top:     StatusRequester, second: StatusRequestDenied,
		},
		"no NewID, NewEncryptedID or Terminate": {
			options: manageNameIDOptions{mutateEl: func(el *etree.Element) { el.RemoveChild(el.FindElement("./NewID")) }},
			top:     StatusRequester, second: StatusRequestDenied,
		},
		"no identifier": {
			options: manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NameID = nil }},
			top:     StatusRequester, second: StatusRequestDenied,
		},
		"NameID with no value": {
			options: manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NameID.Value = "" }},
			top:     StatusRequester, second: StatusRequestDenied,
		},
		"two identifiers": {
			options: manageNameIDOptions{mutateEl: func(el *etree.Element) {
				second := el.FindElement("./NameID").Copy()
				second.SetText("p-bob")
				el.InsertChildAt(el.FindElement("./NewID").Index(), second)
			}},
			top: StatusRequester, second: StatusRequestDenied,
		},
	} {
		for binding, send := range manageNameIDBindings {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test, provider := manageNameIDTestIDP(t)

				result := send(t, test, tc.options)
				require.True(t, result.Response != nil, "HTTP status %d", result.Code)
				checkStatus(t, result.Response.Status, tc.top, tc.second)
				assert.Len(t, provider.calls, 0)
			})
		}
	}
}

func TestManageNameIDWithoutDestination(t *testing.T) {
	for binding, send := range manageNameIDBindings {
		t.Run(binding, func(t *testing.T) {
			test, provider := manageNameIDTestIDP(t)

			result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.Destination = "" }})

			if binding != "soap" {
				assert.Equal(t, result.Code, http.StatusBadRequest)
				assert.Len(t, provider.calls, 0)

				return
			}

			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, StatusSuccess, "")
		})
	}
}

func TestManageNameIDResponseEndpoint(t *testing.T) {
	t.Run("another binding than the request", func(t *testing.T) {
		test, _ := manageNameIDTestIDP(t, HTTPRedirectBinding)

		result := manageNameIDBindings["post"](t, test, manageNameIDOptions{})
		require.True(t, result.Response != nil, "HTTP status %d", result.Code)
		assert.Equal(t, result.Binding, HTTPRedirectBinding)
		assert.Equal(t, result.Destination, manageNameIDTestSPURL)
	})

	t.Run("response location", func(t *testing.T) {
		test, _ := manageNameIDTestIDP(t)
		nameIDTestServiceProviders(test, func(metadata *EntityDescriptor) {
			metadata.SPSSODescriptors[0].ManageNameIDServices = []Endpoint{
				{Binding: HTTPPostBinding, Location: manageNameIDTestSPURL, ResponseLocation: manageNameIDTestSPURL + "/response"},
			}
		}, &test.SP)

		result := manageNameIDBindings["post"](t, test, manageNameIDOptions{})
		require.True(t, result.Response != nil, "HTTP status %d", result.Code)
		assert.Equal(t, result.Destination, manageNameIDTestSPURL+"/response")
		assert.Equal(t, result.Response.Destination, manageNameIDTestSPURL+"/response")
	})

	for name, endpoints := range map[string][]Endpoint{
		"none":               nil,
		"only SOAP":          {{Binding: SOAPBinding, Location: manageNameIDTestSPURL}},
		"insecure":           {{Binding: HTTPPostBinding, Location: "http://sp.example.com/saml2/mni"}},
		"insecure responses": {{Binding: HTTPPostBinding, Location: manageNameIDTestSPURL, ResponseLocation: "http://sp.example.com/saml2/mni"}},
	} {
		t.Run(name, func(t *testing.T) {
			test, provider := manageNameIDTestIDP(t)
			nameIDTestServiceProviders(test, func(metadata *EntityDescriptor) {
				metadata.SPSSODescriptors[0].ManageNameIDServices = endpoints
			}, &test.SP)

			result := manageNameIDBindings["post"](t, test, manageNameIDOptions{})
			assert.Equal(t, result.Code, http.StatusBadRequest)
			assert.Len(t, provider.calls, 0)
		})
	}
}

func TestServeSOAPManageNameIDEnvelope(t *testing.T) {
	test, provider := manageNameIDTestIDP(t)

	t.Run("not a POST", func(t *testing.T) {
		w := httptest.NewRecorder()
		test.IDP.ServeSOAPManageNameID(w, httptest.NewRequest(http.MethodGet, soapManageNameIDTestURL, nil))
		assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
	})

	t.Run("not an envelope", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, soapManageNameIDTestURL, strings.NewReader("<a/>"))
		r.Header.Set("Content-Type", "text/xml")

		w := httptest.NewRecorder()
		test.IDP.ServeSOAPManageNameID(w, r)
		assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")
	})

	t.Run("another message", func(t *testing.T) {
		el, id := soapLogoutRequestElement(t, &test.SP, nil)

		w := httptest.NewRecorder()
		test.IDP.ServeSOAPManageNameID(w, nameIDTestSOAPPost(t, soapManageNameIDTestURL, el))

		response := &ManageNameIDResponse{}
		require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "ManageNameIDResponse"), response))
		checkStatus(t, response.Status, StatusRequester, StatusRequestUnsupported)
		assert.Equal(t, response.InResponseTo, id)
	})

	assert.Len(t, provider.calls, 0)
}

func TestServeManageNameIDRefusesResponse(t *testing.T) {
	test, provider := manageNameIDTestIDP(t)

	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte("<a/>"))}}
	r := httptest.NewRequest(http.MethodPost, manageNameIDTestURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeManageNameID(w, r)
	assert.Equal(t, w.Code, http.StatusBadRequest)

	w = httptest.NewRecorder()
	test.IDP.ServeManageNameID(w, httptest.NewRequest(http.MethodPut, manageNameIDTestURL, nil))
	assert.Equal(t, w.Code, http.StatusBadRequest)
	assert.Len(t, provider.calls, 0)
}

func TestNameIDServiceMetadata(t *testing.T) {
	test, _ := manageNameIDTestIDP(t)

	descriptor := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0]

	assert.Equal(t, descriptor.ManageNameIDServices, []Endpoint{
		{Binding: HTTPRedirectBinding, Location: manageNameIDTestURL},
		{Binding: HTTPPostBinding, Location: manageNameIDTestURL},
		{Binding: HTTPPostSimpleSignBinding, Location: manageNameIDTestURL},
		{Binding: SOAPBinding, Location: soapManageNameIDTestURL},
	})
	assert.Len(t, descriptor.NameIDMappingServices, 0)

	test.Config().SOAPManageNameIDURL = url.URL{}
	assert.Len(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].ManageNameIDServices, 3)

	test.Config().ManageNameIDURL = url.URL{}
	assert.Len(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].ManageNameIDServices, 0)
}

func TestHandlerServesNameIDServices(t *testing.T) {
	test, provider := manageNameIDTestIDP(t)
	test.Config().SOAPManageNameIDURL = mustParseURL(manageNameIDTestURL)

	handler := test.IDP.Handler(context.Background())

	el, _ := manageNameIDRequestElement(test, manageNameIDTestURL, manageNameIDOptions{})

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, nameIDTestSOAPPost(t, manageNameIDTestURL, signTestElement(t, &test.SP, el)))
	nameIDTestSOAPMessage(t, w, "ManageNameIDResponse")
	assert.Len(t, provider.calls, 1)

	el, id := manageNameIDRequestElement(test, manageNameIDTestURL, manageNameIDOptions{})
	u, err := redirectURL(context.Background(), manageNameIDTestURL, el, "relay", &test.SP)
	require.NoError(t, err)

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u.String(), nil))

	result := frontChannelManageNameIDResult(t, w, id)
	require.True(t, result.Response != nil, "HTTP status %d", w.Code)
	checkStatus(t, result.Response.Status, StatusSuccess, "")
	assert.Len(t, provider.calls, 2)

	test.Config().LogoutURL = mustParseURL(manageNameIDTestURL)

	handler = test.IDP.Handler(context.Background())

	el, _ = manageNameIDRequestElement(test, manageNameIDTestURL, manageNameIDOptions{})

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, nameIDTestSOAPPost(t, manageNameIDTestURL, signTestElement(t, &test.SP, el)))
	nameIDTestSOAPMessage(t, w, "ManageNameIDResponse")
	assert.Len(t, provider.calls, 3)
}

func TestHandlerServesNameIDServicesAtOneSOAPPath(t *testing.T) {
	f := newNameIDMappingFixture(t)

	idp := &f.test.IDP
	idpConfig(idp).SOAPLogoutURL = idpConfig(idp).NameIDMappingURL
	idpConfig(idp).SOAPManageNameIDURL = idpConfig(idp).NameIDMappingURL
	idpConfig(idp).ManageNameIDURL = idpConfig(idp).NameIDMappingURL

	handler := idp.Handler(context.Background())
	target := spConfig(f.b).MetadataURL.String()

	mapping := &NameIDMappingRequest{
		ID:           "id-mapping-request",
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: testNow()},
		Destination:  nameIDMappingTestURL,
		Issuer:       &Issuer{Format: string(EntityNameIDFormat), Value: spConfig(f.a).MetadataURL.String()},
		NameID:       testNameID(f.test, f.a),
		NameIDPolicy: &NameIDPolicy{SPNameQualifier: &target},
	}

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, signTestElement(t, f.a, mapping.Element())))

	response := &NameIDMappingResponse{}
	require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "NameIDMappingResponse"), response))
	checkStatus(t, response.Status, StatusSuccess, "")
	assert.Equal(t, response.InResponseTo, mapping.ID)
	assert.Len(t, f.provider.calls, 1)

	el, id := manageNameIDRequestElement(f.test, nameIDMappingTestURL, manageNameIDOptions{})

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, signTestElement(t, f.a, el)))

	managed := &ManageNameIDResponse{}
	require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "ManageNameIDResponse"), managed))
	checkStatus(t, managed.Status, StatusResponder, StatusRequestUnsupported)
	assert.Equal(t, managed.InResponseTo, id)

	logout, _ := soapLogoutRequestElement(t, f.a, nil)

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, nameIDTestSOAPPost(t, nameIDMappingTestURL, logout))
	nameIDTestSOAPMessage(t, w, "LogoutResponse")

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, nameIDMappingTestURL, nil))
	assert.Equal(t, w.Code, http.StatusBadRequest)
}

func TestManageNameIDRefusesReplay(t *testing.T) {
	newID := func(value string) manageNameIDOptions {
		return manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NewID = value }}
	}

	t.Run("soap", func(t *testing.T) {
		test, provider := manageNameIDTestIDP(t)

		store := newRecordingReplayStore()
		test.Store().ReplayStore = store

		serve := func(el *etree.Element) *ManageNameIDResponse {
			w := httptest.NewRecorder()
			test.IDP.ServeSOAPManageNameID(w, nameIDTestSOAPPost(t, soapManageNameIDTestURL, el))

			response := &ManageNameIDResponse{}
			require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "ManageNameIDResponse"), response))

			return response
		}

		older, olderID := manageNameIDRequestElement(test, soapManageNameIDTestURL, newID("alias-one"))
		unsigned := older.Copy()
		older = signTestElement(t, &test.SP, older)

		checkStatus(t, serve(unsigned).Status, StatusRequester, StatusRequestDenied)
		assert.Equal(t, store.calls(), 0)

		checkStatus(t, serve(older.Copy()).Status, StatusSuccess, "")
		require.Equal(t, store.calls(), 1)
		assert.True(t, strings.HasPrefix(store.keys[0], replayKindManageNameIDRequest+":"))
		assert.True(t, store.expiries[0].Equal(testNow().Add(DefaultMaxIssueDelay+2*timeutil.DefaultMaxClockSkew)))

		newer, _ := manageNameIDRequestElement(test, soapManageNameIDTestURL, newID("alias-two"))
		checkStatus(t, serve(signTestElement(t, &test.SP, newer)).Status, StatusSuccess, "")
		require.Len(t, provider.calls, 2)

		response := serve(older.Copy())
		checkStatus(t, response.Status, StatusRequester, StatusRequestDenied)
		assert.Equal(t, response.InResponseTo, olderID)
		require.Len(t, provider.calls, 2)
		assert.Equal(t, provider.calls[1].SPProvidedID, "alias-two")

		store.err = errors.New("store down")

		another, _ := manageNameIDRequestElement(test, soapManageNameIDTestURL, newID("alias-three"))
		checkStatus(t, serve(signTestElement(t, &test.SP, another)).Status, StatusResponder, "")
		assert.Len(t, provider.calls, 2)
	})

	t.Run("redirect", func(t *testing.T) {
		test, provider := manageNameIDTestIDP(t)

		serve := func(u *url.URL, id string) manageNameIDResult {
			w := httptest.NewRecorder()
			test.IDP.ServeManageNameID(w, httptest.NewRequest(http.MethodGet, u.String(), nil))

			result := frontChannelManageNameIDResult(t, w, id)
			require.True(t, result.Response != nil, "HTTP status %d", w.Code)

			return result
		}

		el, olderID := manageNameIDRequestElement(test, manageNameIDTestURL, newID("alias-one"))
		older, err := redirectURL(context.Background(), manageNameIDTestURL, el, "relay", &test.SP)
		require.NoError(t, err)

		checkStatus(t, serve(older, olderID).Response.Status, StatusSuccess, "")

		el, newerID := manageNameIDRequestElement(test, manageNameIDTestURL, newID("alias-two"))
		newer, err := redirectURL(context.Background(), manageNameIDTestURL, el, "relay", &test.SP)
		require.NoError(t, err)

		checkStatus(t, serve(newer, newerID).Response.Status, StatusSuccess, "")

		checkStatus(t, serve(older, olderID).Response.Status, StatusRequester, StatusRequestDenied)
		require.Len(t, provider.calls, 2)
		assert.Equal(t, provider.calls[1].SPProvidedID, "alias-two")
	})
}

func TestManageNameIDUsesSignedContent(t *testing.T) {
	old := manageNameIDOptions{mutate: func(request *ManageNameIDRequest) {
		request.IssueInstant = RelaxedTime{Time: request.IssueInstant.Add(-time.Hour)}
	}}

	t.Run("post", func(t *testing.T) {
		test, provider := manageNameIDTestIDP(t)

		el, id := manageNameIDRequestElement(test, manageNameIDTestURL, old)
		body := smuggledIssueInstant(t, signTestElement(t, &test.SP, el))

		form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
		r := httptest.NewRequest(http.MethodPost, manageNameIDTestURL, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		w := httptest.NewRecorder()
		test.IDP.ServeManageNameID(w, r)

		result := frontChannelManageNameIDResult(t, w, id)
		require.True(t, result.Response != nil, "HTTP status %d", w.Code)
		checkStatus(t, result.Response.Status, StatusRequester, StatusRequestDenied)
		assert.Len(t, provider.calls, 0)
	})

	t.Run("soap", func(t *testing.T) {
		test, provider := manageNameIDTestIDP(t)

		el, _ := manageNameIDRequestElement(test, soapManageNameIDTestURL, old)
		body := smuggledIssueInstant(t, signTestElement(t, &test.SP, el))

		w := httptest.NewRecorder()
		test.IDP.ServeSOAPManageNameID(w, nameIDTestSOAPPostBytes(soapManageNameIDTestURL, body))

		response := &ManageNameIDResponse{}
		require.NoError(t, unmarshalElement(nameIDTestSOAPMessage(t, w, "ManageNameIDResponse"), response))
		checkStatus(t, response.Status, StatusRequester, StatusRequestDenied)
		assert.Len(t, provider.calls, 0)
	})
}

type managedNameID struct {
	Request      *IdpManageNameIDRequest
	NameID       NameID
	SPProvidedID string
	Terminate    bool
}

type nameIDManagementProvider struct {
	DefaultNameIDProvider
	known []string
	calls []managedNameID
	err   error

	aliases map[string]string

	lookups   []NameID
	lookupErr error
}

func aliasKey(serviceProviderEntityID, value string) string {
	return serviceProviderEntityID + " " + value
}

func (p *nameIDManagementProvider) manage(req *IdpManageNameIDRequest, call managedNameID) error {
	call.Request, call.NameID = req, *req.Request.NameID
	p.calls = append(p.calls, call)

	if !slices.Contains(p.known, req.Request.NameID.Value) {
		return fmt.Errorf("%w: %s", ErrUnknownPrincipal, req.Request.NameID.Value)
	}

	if p.err != nil {
		return p.err
	}

	if p.aliases == nil {
		p.aliases = map[string]string{}
	}

	key := aliasKey(req.serviceProviderMetadata.EntityID, req.Request.NameID.Value)

	if call.Terminate {
		delete(p.aliases, key)
	} else {
		p.aliases[key] = call.SPProvidedID
	}

	return nil
}

func (p *nameIDManagementProvider) SPProvidedID(_ context.Context, _ *http.Request, _ *IdentityProvider, serviceProviderEntityID string, nameID *NameID) (string, error) {
	p.lookups = append(p.lookups, *nameID)

	if p.lookupErr != nil {
		return "", p.lookupErr
	}

	return p.aliases[aliasKey(serviceProviderEntityID, nameID.Value)], nil
}

func (p *nameIDManagementProvider) SetSPProvidedID(_ context.Context, _ *http.Request, req *IdpManageNameIDRequest, spProvidedID string) error {
	return p.manage(req, managedNameID{SPProvidedID: spProvidedID})
}

func (p *nameIDManagementProvider) TerminateNameID(_ context.Context, _ *http.Request, req *IdpManageNameIDRequest) error {
	return p.manage(req, managedNameID{Terminate: true})
}

func nameIDTestServiceProviders(test *IdentityProviderTest, edit func(*EntityDescriptor), sps ...*ServiceProvider) {
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (RegisteredServiceProvider, error) {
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

func manageNameIDTestIDP(t *testing.T, bindings ...string) (*IdentityProviderTest, *nameIDManagementProvider) {
	t.Helper()

	if len(bindings) == 0 {
		bindings = []string{HTTPRedirectBinding, HTTPPostBinding}
	}

	test := signatureTestIDP(t)
	test.Config().Observer = logObserver(io.Discard)
	test.Config().ManageNameIDURL = mustParseURL(manageNameIDTestURL)
	test.Config().SOAPManageNameIDURL = mustParseURL(soapManageNameIDTestURL)

	provider := &nameIDManagementProvider{known: []string{"p-alice"}}
	test.Config().NameIDProvider = provider
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	nameIDTestServiceProviders(test, func(metadata *EntityDescriptor) {
		for _, binding := range bindings {
			metadata.SPSSODescriptors[0].ManageNameIDServices = append(metadata.SPSSODescriptors[0].ManageNameIDServices,
				Endpoint{Binding: binding, Location: manageNameIDTestSPURL})
		}
	}, &test.SP)

	return test, provider
}

type manageNameIDOptions struct {
	mutate func(*ManageNameIDRequest)

	mutateEl func(*etree.Element)

	signer *ServiceProvider

	unsigned bool
}

func testNameID(test *IdentityProviderTest, sp *ServiceProvider) *NameID {
	return &NameID{
		Format:          string(PersistentNameIDFormat),
		NameQualifier:   test.Config().MetadataURL.String(),
		SPNameQualifier: spConfig(sp).MetadataURL.String(),
		Value:           "p-alice",
	}
}

func manageNameIDRequestElement(test *IdentityProviderTest, destination string, opts manageNameIDOptions) (*etree.Element, string) {
	request := &ManageNameIDRequest{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: testNow()},
		Destination:  destination,
		Issuer:       &Issuer{Format: string(EntityNameIDFormat), Value: spConfig(&test.SP).MetadataURL.String()},
		NameID:       testNameID(test, &test.SP),
		NewID:        "sp-alias",
	}

	if opts.mutate != nil {
		opts.mutate(request)
	}

	el := request.Element()

	if opts.mutateEl != nil {
		opts.mutateEl(el)
	}

	return el, request.ID
}

func testSigner(sp *ServiceProvider, signer *ServiceProvider, unsigned bool) *ServiceProvider {
	switch {
	case unsigned:
		return nil
	case signer != nil:
		return signer
	default:
		return sp
	}
}

func signTestElement(t *testing.T, signer *ServiceProvider, el *etree.Element) *etree.Element {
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

	message := detachSOAPBodyChild(body.ChildElements()[0])
	require.Equal(t, message.Tag, tag)
	require.Equal(t, message.NamespaceURI(), xmlutil.SAMLProtocolNS)

	verified, err := sigverify.VerifyEnveloped(message, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)

	return verified
}

type manageNameIDResult struct {
	Code int

	Response *ManageNameIDResponse

	Destination string

	Binding string

	RelayState string

	RequestID string
}

func frontChannelManageNameIDResult(t *testing.T, w *httptest.ResponseRecorder, requestID string) manageNameIDResult {
	t.Helper()

	result := manageNameIDResult{Code: w.Code, RequestID: requestID}
	certificates := []*x509.Certificate{mustParseCertificate(golden.Get(t, "idp_cert.pem"))}

	switch w.Code {
	case http.StatusFound:
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)

		require.NoError(t, sigverify.VerifyRedirect(location.RawQuery, "SAMLResponse", sigverify.CertificateKeys(certificates), anySignaturePolicy))

		compressed, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLResponse"))
		require.NoError(t, err)
		buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
		require.NoError(t, err)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(buf))

		result.Response = &ManageNameIDResponse{}
		require.NoError(t, unmarshalElement(doc.Root(), result.Response))

		result.Binding, result.RelayState = HTTPRedirectBinding, location.Query().Get("RelayState")
		location.RawQuery = ""
		result.Destination = location.String()
	case http.StatusOK:
		body := w.Body.String()
		field := func(name string) string {
			marker := `name="` + name + `" value="`
			start := strings.Index(body, marker)
			require.True(t, start >= 0, "no %s in %q", name, body)
			value, _, _ := strings.Cut(body[start+len(marker):], `"`)

			return html.UnescapeString(value)
		}

		buf, err := base64.StdEncoding.DecodeString(field("SAMLResponse"))
		require.NoError(t, err)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(buf))

		verified, err := sigverify.VerifyEnveloped(doc.Root(), sigverify.CertificateKeys(certificates), anySignaturePolicy)
		require.NoError(t, err)

		result.Response = &ManageNameIDResponse{}
		require.NoError(t, unmarshalElement(verified, result.Response))

		marker := `action="`
		start := strings.Index(body, marker)
		require.True(t, start >= 0)
		action, _, _ := strings.Cut(body[start+len(marker):], `"`)

		result.Binding, result.RelayState, result.Destination = HTTPPostBinding, field("RelayState"), html.UnescapeString(action)
	}

	return result
}

func checkStatus(t *testing.T, status Status, top, second string) {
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

func idpEncrypter(t *testing.T, test *IdentityProviderTest) *elementEncrypter {
	t.Helper()

	encrypter, err := spIDPElementEncrypter(context.Background(), &test.SP)
	require.NoError(t, err)

	return encrypter
}

func otherKeyEncrypter(t *testing.T, test *IdentityProviderTest) *elementEncrypter {
	t.Helper()

	encrypter := *idpEncrypter(t, test)
	_, encrypter.certificate = propagationServiceProviderKey(t)

	return &encrypter
}

func smuggledIssueInstant(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el)

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	end := bytes.IndexByte(body, '>')
	now := testNow().UTC().Format(timeutil.TimeFormat)

	return append(append(append([]byte{}, body[:end]...), []byte(` xmlns:IssueInstant="`+now+`"`)...), body[end:]...)
}

func nameIDTestSOAPPostBytes(target string, message []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(soapTestEnvelope("", string(message))))
	r.Header.Set("Content-Type", "text/xml")

	return r
}
