// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
)

func TestServeECPSuccess(t *testing.T) {
	test, provider := ecpTestIDP(t, nil)

	w, id := serveECP(t, test, nil)
	response := parseECPResponse(t, w)

	assertECPResponseHeader(t, response, ecpTestPAOSURL)
	assert.True(t, response.header("RequestAuthenticated") == nil, "the request was not signed")
	assert.Len(t, response.Headers, 1)

	assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Equal(t, response.Response.InResponseTo, id)
	assert.Equal(t, response.Response.Destination, ecpTestPAOSURL)
	assert.Equal(t, response.Response.Issuer.Value, test.Config().MetadataURL.String())

	assertion := response.Response.Assertion
	require.NotNil(t, assertion)
	assert.NotNil(t, assertion.Signature)
	assert.Equal(t, assertion.Issuer.Value, test.Config().MetadataURL.String())
	assert.Equal(t, assertion.Subject.NameID.SPNameQualifier, spConfig(&test.SP).MetadataURL.String())

	require.Len(t, assertion.Subject.SubjectConfirmations, 1)
	confirmation := assertion.Subject.SubjectConfirmations[0]
	assert.Equal(t, confirmation.Method, samlcore.BearerSubjectConfirmationMethod)
	assert.Equal(t, confirmation.SubjectConfirmationData.Recipient, ecpTestPAOSURL)
	assert.Equal(t, confirmation.SubjectConfirmationData.InResponseTo, id)
	assert.True(t, confirmation.SubjectConfirmationData.NotBefore.IsZero())
	assert.False(t, confirmation.SubjectConfirmationData.NotOnOrAfter.IsZero())
	assert.Equal(t, confirmation.SubjectConfirmationData.Address, "192.0.2.1", "the address of the client")

	assert.Equal(t, assertion.Conditions.AudienceRestrictions,
		[]saml.AudienceRestriction{{Audiences: []saml.Audience{{Value: spConfig(&test.SP).MetadataURL.String()}}}})
	require.Len(t, assertion.AuthnStatements, 1)
	assert.Equal(t, assertion.AuthnStatements[0].SessionIndex, "index-one")

	require.Len(t, provider.participants, 1)
	assert.Equal(t, provider.participants[0].ServiceProviderEntityID, spConfig(&test.SP).MetadataURL.String())
	assert.Equal(t, provider.participants[0].SessionIndex, "index-one")

	require.Len(t, provider.requests, 1)
	assert.Equal(t, provider.requests[0].acsEndpoint.Location, ecpTestPAOSURL)
	assert.Equal(t, provider.requests[0].serviceProviderMetadata.EntityID, spConfig(&test.SP).MetadataURL.String())
}

func TestServeECPSignedRequestIsReportedAuthenticated(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false
	test.Config().WantAuthnRequestsSigned = true

	w, id := serveECP(t, test, func(r *saml.AuthnRequest) {
		require.Equal(t, r.Destination, "")
	})
	response := parseECPResponse(t, w)

	assertECPResponseHeader(t, response, ecpTestPAOSURL)
	assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Equal(t, response.Response.InResponseTo, id)

	header := response.header("RequestAuthenticated")
	require.True(t, header != nil, "the envelope has no ecp:RequestAuthenticated header block")
	assert.Equal(t, samlcore.SoapHeaderAttr(header, "actor"), samlcore.SoapActorNext)
	assert.Len(t, header.ChildElements(), 0)
	assert.Len(t, response.Headers, 2)
}

func TestServeECPSignedRequestErrorIsReportedAuthenticated(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false

	w, id := serveECP(t, test, func(r *saml.AuthnRequest) { r.Version = "3.0" })
	response := assertECPStatus(t, w, id, saml.StatusVersionMismatch, saml.StatusRequestVersionTooHigh)

	assert.NotNil(t, response.header("RequestAuthenticated"))
}

func TestServeECPUsesDefaultPAOSEndpoint(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)

	w, _ := serveECP(t, test, func(r *saml.AuthnRequest) {
		r.AssertionConsumerServiceURL, r.ProtocolBinding = "", ""
	})
	response := parseECPResponse(t, w)

	assertECPResponseHeader(t, response, ecpTestPAOSURL)
	assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Equal(t, response.Response.Assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient, ecpTestPAOSURL)
}

func TestServeECPUsesIndexedPAOSEndpoint(t *testing.T) {
	const second = "https://sp.example.com/saml2/paos/two"

	test, _ := ecpTestIDP(t, func(metadata *saml.EntityDescriptor) {
		descriptor := &metadata.SPSSODescriptors[0]
		descriptor.AssertionConsumerServices = append(descriptor.AssertionConsumerServices,
			saml.IndexedEndpoint{Binding: saml.PAOSBinding, Location: second, Index: 4})
	})

	w, _ := serveECP(t, test, func(r *saml.AuthnRequest) {
		r.AssertionConsumerServiceURL, r.ProtocolBinding, r.AssertionConsumerServiceIndex = "", "", "4"
	})
	response := parseECPResponse(t, w)

	assertECPResponseHeader(t, response, second)
	assert.Equal(t, response.Response.Destination, second)
}

func TestServeECPEnvelopeFailures(t *testing.T) {
	t.Run("NotAPOST", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		w := httptest.NewRecorder()
		test.IDP.ServeECP(w, httptest.NewRequest(http.MethodGet, ecpTestURL, nil))

		assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
		assert.Equal(t, w.Header().Get("Allow"), http.MethodPost)
		assert.Len(t, provider.requests, 0)
	})

	t.Run("WrongContentType", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		r := ecpPost(ecpEnvelope(t, ecpAuthnRequest(t, &test.SP, nil).Element()))
		r.Header.Set("Content-Type", "application/vnd.paos+xml")

		w := httptest.NewRecorder()
		test.IDP.ServeECP(w, r)

		assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")
		assert.Len(t, provider.requests, 0)
	})

	t.Run("NotAnEnvelope", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		doc := etree.NewDocument()
		doc.SetRoot(ecpAuthnRequest(t, &test.SP, nil).Element())
		buf, err := doc.WriteToBytes()
		require.NoError(t, err)

		w := httptest.NewRecorder()
		test.IDP.ServeECP(w, ecpPost(buf))

		assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")
		assert.Len(t, provider.requests, 0)
	})

	t.Run("NotAnAuthnRequest", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		request, err := test.SP.MakeLogoutRequest(context.Background(), ecpTestURL, "alice")
		require.NoError(t, err)

		w := httptest.NewRecorder()
		test.IDP.ServeECP(w, ecpPost(ecpEnvelope(t, request.Element())))

		assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")
		assert.Len(t, provider.requests, 0)
	})

	t.Run("HeaderBlockThatIsNotUnderstood", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		header := etree.NewElement("x:Unknown")
		header.CreateAttr("xmlns:x", "urn:example:unknown")
		header.CreateAttr("soapenv:mustUnderstand", "1")

		w, _ := serveECP(t, test, nil, header)

		assert.Equal(t, soapFaultCode(t, w), "soapenv:MustUnderstand")
		assert.Len(t, provider.requests, 0)
	})

	t.Run("RelayStateHeaderBlockThatTheClientDidNotRemove", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		header := etree.NewElement("ecp:RelayState")
		header.CreateAttr("xmlns:ecp", ecpNS)
		header.CreateAttr("soapenv:mustUnderstand", "1")
		header.CreateAttr("soapenv:actor", samlcore.SoapActorNext)
		header.SetText("state")

		w, _ := serveECP(t, test, nil, header)

		assert.Equal(t, soapFaultCode(t, w), "soapenv:MustUnderstand")
		assert.Len(t, provider.requests, 0)
	})
}

func TestServeECPTrustFailuresAreFaults(t *testing.T) {
	testCases := []struct {
		name         string
		haveMetadata func(*saml.EntityDescriptor)
		haveIDP      func(*IdentityProviderTest)
		haveRequest  func(*saml.AuthnRequest)
	}{
		{
			name:        "UnknownServiceProvider",
			haveRequest: func(r *saml.AuthnRequest) { r.Issuer.Value = "https://unknown.example.com/metadata" },
		},
		{
			name:        "NoIssuer",
			haveRequest: func(r *saml.AuthnRequest) { r.Issuer = nil },
		},
		{
			name:        "IssuerOfAnotherFormat",
			haveRequest: func(r *saml.AuthnRequest) { r.Issuer.Format = string(saml.UnspecifiedNameIDFormat) },
		},
		{
			name:        "InvalidRequestID",
			haveRequest: func(r *saml.AuthnRequest) { r.ID = "an invalid id" },
		},
		{
			name:    "UnsignedAndTheIdentityProviderRequiresSignatures",
			haveIDP: func(test *IdentityProviderTest) { test.Config().WantAuthnRequestsSigned = true },
		},
		{
			name: "UnsignedAndTheServiceProviderSignsItsRequests",
			haveMetadata: func(metadata *saml.EntityDescriptor) {
				signed := true
				metadata.SPSSODescriptors[0].AuthnRequestsSigned = &signed
			},
		},
		{
			name: "SignedByAnotherKey",
			haveIDP: func(test *IdentityProviderTest) {
				spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
				spConfig(&test.SP).SendUnsignedAuthnRequests = false
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				require.NoError(t, err)

				spConfig(&test.SP).Key = key
			},
		},
		{
			name:        "AssertionConsumerServiceURLThatTheMetadataDoesNotList",
			haveRequest: func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = "https://attacker.example.com/paos" },
		},
		{
			name:        "AssertionConsumerServiceURLOfAnHTTPPOSTEndpoint",
			haveRequest: func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = "https://sp.example.com/saml2/acs" },
		},
		{
			name: "AssertionConsumerServiceIndexOfAnHTTPPOSTEndpoint",
			haveRequest: func(r *saml.AuthnRequest) {
				r.AssertionConsumerServiceURL, r.ProtocolBinding, r.AssertionConsumerServiceIndex = "", "", "1"
			},
		},
		{
			name:        "AssertionConsumerServiceIndexAndURL",
			haveRequest: func(r *saml.AuthnRequest) { r.AssertionConsumerServiceIndex = "3" },
		},
		{
			name: "NoPAOSAssertionConsumerService",
			haveMetadata: func(metadata *saml.EntityDescriptor) {
				descriptor := &metadata.SPSSODescriptors[0]
				descriptor.AssertionConsumerServices = descriptor.AssertionConsumerServices[:2]
			},
			haveRequest: func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL, r.ProtocolBinding = "", "" },
		},
		{
			name: "InsecurePAOSAssertionConsumerService",
			haveMetadata: func(metadata *saml.EntityDescriptor) {
				metadata.SPSSODescriptors[0].AssertionConsumerServices[2].Location = "http://sp.example.com/saml2/paos"
			},
			haveRequest: func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = "http://sp.example.com/saml2/paos" },
		},
		{
			name: "UnsupportedBindingWithAnAssertionConsumerServiceURLThatTheMetadataDoesNotList",
			haveRequest: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPPostBinding, "https://attacker.example.com/acs"
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, provider := ecpTestIDP(t, tc.haveMetadata)

			if tc.haveIDP != nil {
				tc.haveIDP(test)
			}

			w, _ := serveECP(t, test, tc.haveRequest)

			assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")
			assert.Len(t, provider.requests, 0, "the principal must not be authenticated")
			assert.Len(t, provider.participants, 0)
		})
	}
}

func TestServeECPInvalidSignatureIsFault(t *testing.T) {
	test, provider := ecpTestIDP(t, nil)
	spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
	spConfig(&test.SP).SendUnsignedAuthnRequests = false

	el := ecpAuthnRequest(t, &test.SP, nil).Element()
	el.CreateAttr("ForceAuthn", "true")

	w := httptest.NewRecorder()
	test.IDP.ServeECP(w, ecpPost(ecpEnvelope(t, el)))

	assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")
	assert.Len(t, provider.requests, 0)
}

func TestServeECPRequestStatuses(t *testing.T) {
	testCases := []struct {
		name           string
		have           func(*saml.AuthnRequest)
		expectedTop    string
		expectedSecond string
	}{
		{
			name:        "VersionTooHigh",
			have:        func(r *saml.AuthnRequest) { r.Version = "3.0" },
			expectedTop: saml.StatusVersionMismatch, expectedSecond: saml.StatusRequestVersionTooHigh,
		},
		{
			name: "Expired",
			have: func(r *saml.AuthnRequest) {
				r.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name:        "IssuedInTheFuture",
			have:        func(r *saml.AuthnRequest) { r.IssueInstant = saml.RelaxedTime{Time: testNow().Add(time.Hour)} },
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name:        "DestinationIsTheBrowserSSOEndpoint",
			have:        func(r *saml.AuthnRequest) { r.Destination = "https://idp.example.com/saml/sso" },
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name:        "HTTPPOSTProtocolBinding",
			have:        func(r *saml.AuthnRequest) { r.ProtocolBinding = saml.HTTPPostBinding },
			expectedTop: saml.StatusResponder, expectedSecond: saml.StatusUnsupportedBinding,
		},
		{
			name: "HTTPPOSTProtocolBindingAndNoAssertionConsumerServiceURL",
			have: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPPostBinding, ""
			},
			expectedTop: saml.StatusResponder, expectedSecond: saml.StatusUnsupportedBinding,
		},
		{
			name:        "Passive",
			have:        func(r *saml.AuthnRequest) { r.IsPassive = new(true) },
			expectedTop: saml.StatusResponder, expectedSecond: saml.StatusNoPassive,
		},
		{
			name: "PassiveAndForced",
			have: func(r *saml.AuthnRequest) {
				r.IsPassive, r.ForceAuthn = new(true), new(true)
			},
			expectedTop: saml.StatusResponder, expectedSecond: saml.StatusNoPassive,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, provider := ecpTestIDP(t, nil)

			w, id := serveECP(t, test, tc.have)
			response := assertECPStatus(t, w, id, tc.expectedTop, tc.expectedSecond)

			assert.Nil(t, response.header("RequestAuthenticated"))
			assert.Len(t, provider.requests, 0, "the principal must not be authenticated")
			assert.Len(t, provider.participants, 0)
		})
	}
}

func TestServeECPDestinationIsECPURL(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)

	w, _ := serveECP(t, test, func(r *saml.AuthnRequest) { r.Destination = ecpTestURL })

	assert.Equal(t, parseECPResponse(t, w).Response.Status.StatusCode.Value, saml.StatusSuccess)
}

func TestServeECPChannelBindingsAreRefused(t *testing.T) {
	t.Run("HeaderBlockOfTheClient", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		w, id := serveECP(t, test, nil, ecpChannelBindingsHeader())

		assertECPStatus(t, w, id, saml.StatusRequester, saml.StatusRequestUnsupported)
		assert.Len(t, provider.requests, 0)
	})

	t.Run("HeaderBlockOfTheClientForItsChannelToTheIdentityProvider", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		header := ecpChannelBindingsHeader()
		header.RemoveAttr("soapenv:actor")
		header.RemoveAttr("soapenv:mustUnderstand")

		w, id := serveECP(t, test, nil, header)

		assertECPStatus(t, w, id, saml.StatusRequester, saml.StatusRequestUnsupported)
		assert.Len(t, provider.requests, 0)
	})

	t.Run("ExtensionOfTheServiceProvider", func(t *testing.T) {
		test, provider := ecpTestIDP(t, nil)

		request := ecpAuthnRequest(t, &test.SP, nil)
		el := request.Element()

		extensions := etree.NewElement("samlp:Extensions")
		binding := extensions.CreateElement("cb:ChannelBindings")
		binding.CreateAttr("xmlns:cb", channelBindingNS)
		binding.SetText("AAAA")

		el.InsertChildAt(1, extensions)

		w := httptest.NewRecorder()
		test.IDP.ServeECP(w, ecpPost(ecpEnvelope(t, el)))

		assertECPStatus(t, w, request.ID, saml.StatusRequester, saml.StatusRequestUnsupported)
		assert.Len(t, provider.requests, 0)
	})
}

func TestServeECPWithoutECPSessionProvider(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)

	browser := 0
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			browser++

			return &saml.Session{ID: "browser", NameID: "alice"}
		},
	}

	w, id := serveECP(t, test, nil)

	assertECPStatus(t, w, id, saml.StatusResponder, saml.StatusRequestUnsupported)
	assert.Equal(t, browser, 0, "a browser session must not be used")
}

func TestServeECPUnauthenticatedIsChallenged(t *testing.T) {
	testCases := []struct {
		name string
		have func(*http.Request)
	}{
		{"NoCredentials", func(r *http.Request) { r.Header.Del("Authorization") }},
		{"WrongPassword", func(r *http.Request) { r.SetBasicAuth("alice", "wrong") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, provider := ecpTestIDP(t, nil)

			r := ecpPost(ecpEnvelope(t, ecpAuthnRequest(t, &test.SP, nil).Element()))
			tc.have(r)

			w := httptest.NewRecorder()
			test.IDP.ServeECP(w, r)

			assert.Equal(t, w.Code, http.StatusUnauthorized)
			assert.Equal(t, w.Header().Get("WWW-Authenticate"), `Basic realm="idp"`)
			assert.Len(t, provider.requests, 1)
			assert.Len(t, provider.participants, 0)
		})
	}
}

func TestServeECPForceAuthnReachesProvider(t *testing.T) {
	test, provider := ecpTestIDP(t, nil)

	w, _ := serveECP(t, test, func(r *saml.AuthnRequest) { r.ForceAuthn = new(true) })

	assert.Equal(t, parseECPResponse(t, w).Response.Status.StatusCode.Value, saml.StatusSuccess)
	require.Len(t, provider.requests, 1)
	require.NotNil(t, provider.requests[0].Request.ForceAuthn)
	assert.True(t, *provider.requests[0].Request.ForceAuthn)
}

func TestServeECPProviderWritesErrorResponse(t *testing.T) {
	test, provider := ecpTestIDP(t, nil)
	provider.getSession = func(w http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
		assert.NoError(t, req.WriteErrorResponse(w, saml.ErrAuthnFailed))

		return nil
	}

	w, id := serveECP(t, test, nil)

	assertECPStatus(t, w, id, saml.StatusResponder, saml.StatusAuthnFailed)
}

func TestServeECPPolicyStatuses(t *testing.T) {
	persistent := "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

	testCases := []struct {
		name           string
		haveIDP        func(*IdentityProviderTest)
		haveRequest    func(*saml.AuthnRequest)
		expectedTop    string
		expectedSecond string
	}{
		{
			name:        "NameIDPolicy",
			haveRequest: func(r *saml.AuthnRequest) { r.NameIDPolicy = &saml.NameIDPolicy{Format: &persistent} },
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusInvalidNameIDPolicy,
		},
		{
			name: "RequestedAuthenticationContext",
			haveRequest: func(r *saml.AuthnRequest) {
				r.RequestedAuthnContext = &saml.RequestedAuthnContext{
					Comparison:            saml.AuthnContextComparisonExact,
					AuthnContextClassRefs: []string{"https://refeds.org/profile/mfa"},
				}
			},
			expectedTop: saml.StatusResponder, expectedSecond: saml.StatusNoAuthnContext,
		},
		{
			name: "SubjectIsAnotherPrincipal",
			haveRequest: func(r *saml.AuthnRequest) {
				r.Subject = &saml.Subject{NameID: &saml.NameID{Value: "bob"}}
			},
			expectedTop: saml.StatusResponder, expectedSecond: saml.StatusAuthnFailed,
		},
		{
			name: "AssertionMakerFails",
			haveIDP: func(test *IdentityProviderTest) {
				test.Config().AssertionMaker = failingAssertionMaker{}
			},
			expectedTop: saml.StatusResponder,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, provider := ecpTestIDP(t, nil)

			if tc.haveIDP != nil {
				tc.haveIDP(test)
			}

			w, id := serveECP(t, test, tc.haveRequest)

			assertECPStatus(t, w, id, tc.expectedTop, tc.expectedSecond)
			assert.Len(t, provider.requests, 1)
			assert.Len(t, provider.participants, 0)
		})
	}
}

func TestServeECPSigningFailureIsServerFault(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)
	test.Config().SigningKeys[0].Signer = nil

	w, _ := serveECP(t, test, nil)

	assert.Equal(t, soapFaultCode(t, w), "soapenv:Server")
}

func TestServeECPParticipantRefused(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)
	useSessionProvider(&test.IDP, &closedParticipantsECPProvider{ecpSessionProvider{session: &saml.Session{ID: "session-one", NameID: "alice"}}})

	w, id := serveECP(t, test, nil)

	assertECPStatus(t, w, id, saml.StatusResponder, "")
}

func TestECPMetadata(t *testing.T) {
	soapEndpoint := saml.Endpoint{Binding: saml.SOAPBinding, Location: ecpTestURL}

	t.Run("AdvertisedWithTheURLAndAnECPSessionProvider", func(t *testing.T) {
		test, _ := ecpTestIDP(t, nil)

		assert.Equal(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].SingleSignOnServices, []saml.Endpoint{
			{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/saml/sso"},
			{Binding: saml.HTTPPostBinding, Location: "https://idp.example.com/saml/sso"},
			{Binding: saml.HTTPPostSimpleSignBinding, Location: "https://idp.example.com/saml/sso"},
			soapEndpoint,
		})
	})

	t.Run("NotAdvertisedWithoutTheURL", func(t *testing.T) {
		test, _ := ecpTestIDP(t, nil)
		test.Config().ECPURL = mustParseURL("")

		assert.Len(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].SingleSignOnServices, 3)
	})

	t.Run("NotAdvertisedWithoutAnECPSessionProvider", func(t *testing.T) {
		test, _ := ecpTestIDP(t, nil)
		useSessionProvider(&test.IDP, &mockSessionProvider{})

		assert.Len(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].SingleSignOnServices, 3)
	})
}

func TestHandlerServesECP(t *testing.T) {
	t.Run("AtItsOwnPath", func(t *testing.T) {
		test, _ := ecpTestIDP(t, nil)

		w := httptest.NewRecorder()
		test.IDP.Handler(context.Background()).ServeHTTP(w, ecpPost(ecpEnvelope(t, ecpAuthnRequest(t, &test.SP, nil).Element())))

		assert.Equal(t, parseECPResponse(t, w).Response.Status.StatusCode.Value, saml.StatusSuccess)
	})

	t.Run("AtThePathOfTheSSOURL", func(t *testing.T) {
		test, _ := ecpTestIDP(t, nil)
		test.Config().ECPURL = test.Config().SSOURL

		r := ecpPost(ecpEnvelope(t, ecpAuthnRequest(t, &test.SP, nil).Element()))
		r.URL.Path = test.Config().SSOURL.Path

		w := httptest.NewRecorder()
		test.IDP.Handler(context.Background()).ServeHTTP(w, r)

		assert.Equal(t, parseECPResponse(t, w).Response.Status.StatusCode.Value, saml.StatusSuccess)

		w = httptest.NewRecorder()
		test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, test.Config().SSOURL.String(), nil))

		assert.Equal(t, w.Code, http.StatusBadRequest)
	})
}

func TestServeSSOIgnoresPAOSEndpoints(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)

	w, _ := serveSSOModified(t, test, func(r *saml.AuthnRequest) {
		r.AssertionConsumerServiceURL = ecpTestPAOSURL
	})

	assert.Equal(t, w.Code, http.StatusBadRequest)
}

func TestServeECPRefusesReplay(t *testing.T) {
	test, provider := ecpTestIDP(t, nil)

	store := newRecordingReplayStore()
	test.Store().ReplayStore = store

	request := ecpAuthnRequest(t, &test.SP, nil)
	body := ecpEnvelope(t, request.Element())

	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		test.IDP.ServeECP(w, r)

		return w
	}

	r := ecpPost(body)
	r.Header.Del("Authorization")

	assert.Equal(t, serve(r).Code, http.StatusUnauthorized)
	assert.Equal(t, store.calls(), 0)

	response := parseECPResponse(t, serve(ecpPost(body)))
	assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)
	require.Equal(t, store.calls(), 1)
	assert.True(t, strings.HasPrefix(store.keys[0], replayKindAuthnRequest+":"))
	assert.Len(t, provider.participants, 1)

	assertECPStatus(t, serve(ecpPost(body)), request.ID, saml.StatusRequester, saml.StatusRequestDenied)
	assert.Len(t, provider.participants, 1)

	store.err = errors.New("store down")

	w, id := serveECP(t, test, func(r *saml.AuthnRequest) { r.ID = "id-another-request" })
	assertECPStatus(t, w, id, saml.StatusResponder, "")
	assert.Len(t, provider.participants, 1)
}

func TestServeECPSavesAssertion(t *testing.T) {
	test, _ := ecpTestIDP(t, nil)

	store := &testAssertionStore{}
	test.Store().AssertionStore = store

	w, _ := serveECP(t, test, nil)
	response := parseECPResponse(t, w)

	require.NotNil(t, response.Response.Assertion)
	require.Equal(t, store.saved, []string{response.Response.Assertion.ID})
	assert.Equal(t, store.assertions[store.saved[0]].ServiceProvider, spConfig(&test.SP).MetadataURL.String())
	assert.False(t, store.assertions[store.saved[0]].Encrypted, "it was sent in plaintext")

	w, id := serveECP(t, test, func(r *saml.AuthnRequest) {
		r.ID = "id-another-request"
		r.IsPassive = new(true)
	})
	assertECPStatus(t, w, id, saml.StatusResponder, saml.StatusNoPassive)
	assert.Len(t, store.saved, 1)
}

func TestServeECPWithArtifactBinding(t *testing.T) {
	const artifactACS = "https://sp.example.com/saml2/artifact"

	isDefault := true

	test, _ := ecpTestIDP(t, func(metadata *saml.EntityDescriptor) {
		descriptor := &metadata.SPSSODescriptors[0]
		descriptor.AssertionConsumerServices = append([]saml.IndexedEndpoint{
			{Binding: saml.HTTPArtifactBinding, Location: artifactACS, Index: 9, IsDefault: &isDefault},
		}, descriptor.AssertionConsumerServices...)
	})

	artifacts := newTestArtifactStore(0)
	test.Config().ArtifactResolutionURL = mustParseURL(artifactTestURL)
	test.Store().ArtifactStore = artifacts

	w, _ := serveECP(t, test, func(r *saml.AuthnRequest) {
		r.ID = "id-default-endpoint"
		r.AssertionConsumerServiceURL, r.ProtocolBinding = "", ""
	})
	response := parseECPResponse(t, w)

	assertECPResponseHeader(t, response, ecpTestPAOSURL)
	assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Equal(t, response.Response.Destination, ecpTestPAOSURL)
	assert.Equal(t, artifacts.Len(), 0)

	testCases := []struct {
		name string
		have func(*saml.AuthnRequest)
	}{
		{name: "ProtocolBinding", have: func(r *saml.AuthnRequest) {
			r.AssertionConsumerServiceURL, r.ProtocolBinding = "", saml.HTTPArtifactBinding
		}},
		{name: "ProtocolBindingAndEndpoint", have: func(r *saml.AuthnRequest) {
			r.AssertionConsumerServiceURL, r.ProtocolBinding = artifactACS, saml.HTTPArtifactBinding
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			w, id := serveECP(t, test, func(r *saml.AuthnRequest) {
				r.ID = "id-artifact-binding"

				tc.have(r)
			})

			assertECPStatus(t, w, id, saml.StatusResponder, saml.StatusUnsupportedBinding)
			assert.Equal(t, artifacts.Len(), 0)
		})
	}

	useSession(test)

	w, _ = serveSSOModified(t, test, func(r *saml.AuthnRequest) {
		r.ID = "id-browser"
		r.AssertionConsumerServiceURL, r.ProtocolBinding = "", ""
	})
	assert.True(t, postedArtifact(t, w).Get("SAMLart") != "")
	assert.Equal(t, artifacts.Len(), 1)
}

type ecpSessionProvider struct {
	session      *saml.Session
	requests     []*AuthnRequest
	participants []SessionParticipant
	getSession   func(w http.ResponseWriter, r *http.Request, req *AuthnRequest) *saml.Session
	err          error
}

func (p *ecpSessionProvider) GetSession(_ context.Context, w http.ResponseWriter, _ *http.Request, _ *AuthnRequest) (*saml.Session, error) {
	http.Error(w, "the browser login page", http.StatusTeapot)

	return nil, nil
}

func (p *ecpSessionProvider) GetECPSession(_ context.Context, w http.ResponseWriter, r *http.Request, req *AuthnRequest) (*saml.Session, error) {
	p.requests = append(p.requests, req)

	if p.err != nil {
		return nil, p.err
	}

	if p.getSession != nil {
		return p.getSession(w, r, req), nil
	}

	if username, password, ok := r.BasicAuth(); !ok || username != "alice" || password != "secret" {
		w.Header().Set("WWW-Authenticate", `Basic realm="idp"`)
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)

		return nil, nil
	}

	return p.session, nil
}

func (p *ecpSessionProvider) AddSessionParticipant(_ context.Context, _ *saml.Session, participant SessionParticipant) error {
	p.participants = append(p.participants, participant)

	return nil
}

func (p *ecpSessionProvider) CloseSessionParticipants(context.Context, *saml.Session) ([]SessionParticipant, error) {
	return p.participants, nil
}

func (p *ecpSessionProvider) SessionParticipants(context.Context, *saml.Session) ([]SessionParticipant, error) {
	return p.participants, nil
}

func ecpTestMetadata(sp *samlsp.Provider) *saml.EntityDescriptor {
	metadata := sp.Metadata(context.Background())
	descriptor := &metadata.SPSSODescriptors[0]

	descriptor.KeyDescriptors = filterKeyDescriptors(descriptor.KeyDescriptors, "signing")
	descriptor.AssertionConsumerServices = append(descriptor.AssertionConsumerServices, saml.IndexedEndpoint{
		Binding:  saml.PAOSBinding,
		Location: ecpTestPAOSURL,
		Index:    3,
	})

	return metadata
}

func filterKeyDescriptors(keyDescriptors []saml.KeyDescriptor, use string) []saml.KeyDescriptor {
	var kept []saml.KeyDescriptor

	for _, keyDescriptor := range keyDescriptors {
		if keyDescriptor.Use == use {
			kept = append(kept, keyDescriptor)
		}
	}

	return kept
}

func ecpTestIDP(t *testing.T, mutate func(*saml.EntityDescriptor)) (*IdentityProviderTest, *ecpSessionProvider) {
	t.Helper()

	test := signatureTestIDP(t)
	spConfig(&test.SP).SignatureMethod = ""
	spConfig(&test.SP).SendUnsignedAuthnRequests = true
	test.Config().ECPURL = mustParseURL(ecpTestURL)
	test.Config().Observer = logObserver(io.Discard)

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID != spConfig(&test.SP).MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := ecpTestMetadata(&test.SP)

			if mutate != nil {
				mutate(metadata)
			}

			return metadata, nil
		},
	}

	provider := &ecpSessionProvider{session: &saml.Session{
		ID:         "session-one",
		CreateTime: testNow(),
		Index:      "index-one",
		NameID:     "alice",
		UserName:   "alice",
	}}
	useSessionProvider(&test.IDP, provider)

	return test, provider
}

func ecpAuthnRequest(t *testing.T, sp *samlsp.Provider, mutate func(*saml.AuthnRequest)) *saml.AuthnRequest {
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true
	request, err := unsigned.MakeAuthenticationRequest(context.Background(), "", saml.SOAPBinding, saml.PAOSBinding)
	require.NoError(t, err)

	request.AssertionConsumerServiceURL = ecpTestPAOSURL

	if mutate != nil {
		mutate(request)
	}

	if spConfig(sp).SignatureMethod != "" {
		require.NoError(t, sp.SignAuthnRequest(context.Background(), request))
	}

	return request
}

func ecpEnvelope(t *testing.T, message *etree.Element, headers ...*etree.Element) []byte {
	t.Helper()

	doc, envelope := xmlutil.NewSOAPEnvelope()

	if len(headers) != 0 {
		header := envelope.CreateElement("soapenv:Header")

		for _, h := range headers {
			header.AddChild(h)
		}
	}

	envelope.CreateElement("soapenv:Body").AddChild(message)

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

func ecpPost(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, ecpTestURL, bytes.NewReader(body))
	r.Header.Set("Content-Type", "text/xml")
	r.SetBasicAuth("alice", "secret")

	return r
}

func serveECP(t *testing.T, test *IdentityProviderTest, mutate func(*saml.AuthnRequest), headers ...*etree.Element) (*httptest.ResponseRecorder, string) {
	t.Helper()

	request := ecpAuthnRequest(t, &test.SP, mutate)

	w := httptest.NewRecorder()
	test.IDP.ServeECP(w, ecpPost(ecpEnvelope(t, request.Element(), headers...)))

	return w, request.ID
}

type ecpResponse struct {
	Headers  []*etree.Element
	Response *saml.Response
	Element  *etree.Element
}

func (e *ecpResponse) header(tag string) *etree.Element {
	for _, header := range e.Headers {
		if header.Tag == tag && header.NamespaceURI() == ecpNS {
			return header
		}
	}

	return nil
}

func parseECPResponse(t *testing.T, w *httptest.ResponseRecorder) *ecpResponse {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	_, headers, message, err := samlcore.ParseSOAPEnvelope(w.Body.Bytes())
	require.NoError(t, err)

	soapTestParseResponse(t, w)

	require.Equal(t, message.Tag, "Response")
	require.Equal(t, message.NamespaceURI(), xmlutil.SAMLProtocolNS)

	verified, err := sigverify.VerifyEnveloped(message, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)

	response := &saml.Response{}
	require.NoError(t, samlcore.UnmarshalElement(verified, response))

	return &ecpResponse{Headers: headers, Response: response, Element: message}
}

func assertECPResponseHeader(t *testing.T, response *ecpResponse, acs string) {
	t.Helper()

	header := response.header("Response")
	require.True(t, header != nil, "the envelope has no ecp:Response header block")

	assert.Equal(t, samlcore.SoapHeaderAttr(header, "mustUnderstand"), "1")
	assert.Equal(t, samlcore.SoapHeaderAttr(header, "actor"), samlcore.SoapActorNext)
	assert.Equal(t, header.SelectAttrValue("AssertionConsumerServiceURL", ""), acs)
	assert.Len(t, header.ChildElements(), 0)
	assert.Equal(t, header.Text(), "")
}

func assertECPStatus(t *testing.T, w *httptest.ResponseRecorder, id, top, second string) *ecpResponse {
	t.Helper()

	response := parseECPResponse(t, w)
	assertECPResponseHeader(t, response, ecpTestPAOSURL)

	assert.Equal(t, response.Response.InResponseTo, id)
	assert.Equal(t, response.Response.Destination, ecpTestPAOSURL)
	assert.Equal(t, response.Response.Status.StatusCode.Value, top)

	if second == "" {
		assert.Nil(t, response.Response.Status.StatusCode.StatusCode)
	} else {
		require.NotNil(t, response.Response.Status.StatusCode.StatusCode)
		assert.Equal(t, response.Response.Status.StatusCode.StatusCode.Value, second)
	}

	assert.True(t, statusSaysNothingOfTheRequest(response.Response.Status))
	assert.Nil(t, response.Response.Assertion)
	assert.Nil(t, response.Response.EncryptedAssertion)

	return response
}

func ecpChannelBindingsHeader() *etree.Element {
	header := etree.NewElement("cb:ChannelBindings")
	header.CreateAttr("xmlns:cb", channelBindingNS)
	header.CreateAttr("Type", "tls-server-end-point")
	header.CreateAttr("soapenv:mustUnderstand", "1")
	header.CreateAttr("soapenv:actor", samlcore.SoapActorNext)
	header.SetText("AAAA")

	return header
}

type failingAssertionMaker struct{}

func (failingAssertionMaker) MakeAssertion(context.Context, *AuthnRequest, *saml.Session) error {
	return errors.New("the directory is unavailable")
}

type closedParticipantsECPProvider struct{ ecpSessionProvider }

func (*closedParticipantsECPProvider) AddSessionParticipant(context.Context, *saml.Session, SessionParticipant) error {
	return saml.ErrSessionParticipantsClosed
}
