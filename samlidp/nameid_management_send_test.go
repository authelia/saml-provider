// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
)

func TestSendManageNameIDRequestNewID(t *testing.T) {
	test, sp, server := sendManageNameIDFixture(t)

	require.NoError(t, sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), NewID: "p-alice-2"}))

	require.Len(t, sp.requests, 1)

	request := sp.requests[0]

	assert.Equal(t, request.Issuer.Value, test.Config().MetadataURL.String())
	assert.Equal(t, request.Issuer.Format, string(saml.EntityNameIDFormat))
	assert.Equal(t, request.Version, "2.0")
	assert.Equal(t, request.Destination, server.URL+"/saml2/mni")
	assert.Equal(t, *request.NameID, *testNameID(test, &test.SP))
	assert.Equal(t, request.NewID, "p-alice-2")
	assert.False(t, request.Terminate)

	assert.Equal(t, childTags(sp.elements[0]), []string{"Issuer", "NameID", "NewID"})
}

func TestSendManageNameIDRequestTerminate(t *testing.T) {
	test, sp, _ := sendManageNameIDFixture(t)

	require.NoError(t, sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true}))

	require.Len(t, sp.requests, 1)
	assert.True(t, sp.requests[0].Terminate)
	assert.NotNil(t, sp.elements[0].FindElement("./Terminate"))
	assert.Nil(t, sp.elements[0].FindElement("./NewID"))
}

func TestSendManageNameIDRequestEncrypted(t *testing.T) {
	test, sp, _ := sendManageNameIDFixture(t)

	require.NoError(t, sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), NewID: "p-alice-2", Encrypt: true}))

	require.Len(t, sp.requests, 1)

	text := samlcore.ElementToString(sp.elements[0])
	assert.False(t, strings.Contains(text, "p-alice"))
	assert.Nil(t, sp.elements[0].FindElement("./NameID"))
	assert.Nil(t, sp.elements[0].FindElement("./NewID"))

	newEncryptedID := sp.elements[0].FindElement("./NewEncryptedID")
	require.NotNil(t, newEncryptedID)
	assert.Equal(t, newEncryptedID.NamespaceURI(), xmlutil.SAMLProtocolNS)

	assert.Equal(t, *sp.nameIDs[0], *testNameID(test, &test.SP))
	assert.Equal(t, sp.newIDs[0], "p-alice-2")

	require.NoError(t, sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true, Encrypt: true}))
	assert.NotNil(t, sp.elements[1].FindElement("./EncryptedID"))
	assert.NotNil(t, sp.elements[1].FindElement("./Terminate"))
}

func TestSendManageNameIDRequestCannotEncrypt(t *testing.T) {
	test, sp, _ := sendManageNameIDFixture(t)
	test.Config().EncryptionKeyEnforcer = nil

	err := sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), NewID: "p-alice-2", Encrypt: true})
	assert.ErrorContains(t, err, "cannot encrypt the name identifier management request")
	assert.Len(t, sp.requests, 0)
}

func TestSendManageNameIDRequestInvalidChange(t *testing.T) {
	test, sp, _ := sendManageNameIDFixture(t)
	nameID := *testNameID(test, &test.SP)

	transient := nameID
	transient.Format = string(saml.TransientNameIDFormat)

	testCases := []struct {
		name     string
		have     NameIDChange
		expected string
	}{
		{"NoValue", NameIDChange{NewID: "x"}, "no value"},
		{"Neither", NameIDChange{NameID: nameID}, "exactly one"},
		{"Both", NameIDChange{NameID: nameID, NewID: "x", Terminate: true}, "exactly one"},
		{"TransientE12", NameIDChange{NameID: transient, Terminate: true}, "transient"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorContains(t, sendManageNameID(test, tc.have), tc.expected)
		})
	}

	assert.ErrorContains(t,
		test.IDP.SendManageNameIDRequest(httptest.NewRequest(http.MethodPost, "/admin", nil), "https://unknown.example.com", NameIDChange{NameID: nameID, Terminate: true}),
		"cannot find service provider")
	assert.Len(t, sp.requests, 0)
}

func TestSendManageNameIDRequestStatus(t *testing.T) {
	test, sp, _ := sendManageNameIDFixture(t)
	sp.respond = func(_ http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
		response.Status = saml.Status{
			StatusCode:    saml.StatusCode{Value: saml.StatusRequester, StatusCode: &saml.StatusCode{Value: saml.StatusUnknownPrincipal}},
			StatusMessage: &saml.StatusMessage{Value: "who is this\nFAKE LOG LINE"},
		}

		return true
	}

	err := sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true})

	statusErr, ok := errors.AsType[*saml.StatusError](err)

	require.True(t, ok, "%v", err)
	assert.True(t, errors.Is(err, saml.ErrReceivedStatus))
	assert.Equal(t, statusErr.TopLevelField, saml.StatusRequester)
	assert.Equal(t, statusErr.SecondLevelField, saml.StatusUnknownPrincipal)

	assert.Equal(t, statusErr.StatusMessageField, saml.ErrReceivedStatus.StatusMessageField)
	assert.Len(t, statusErr.StatusDetailField, 0)
	assert.Contains(t, statusErr.Debug(), "who is this\nFAKE LOG LINE")
	assert.False(t, strings.ContainsAny(fmt.Sprintf("%+v", err), "\n"))
}

func TestSendManageNameIDRequestInvalidResponse(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(w http.ResponseWriter, response *saml.ManageNameIDResponse) bool
		expected string
	}{
		{
			name: "ForAnotherRequest",
			have: func(_ http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
				response.InResponseTo = "id-other"

				return true
			},
			expected: "not to the request",
		},
		{
			name: "NoInResponseTo",
			have: func(_ http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
				response.InResponseTo = ""

				return true
			},
			expected: "not to the request",
		},
		{
			name: "FromAnotherIssuer",
			have: func(_ http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
				response.Issuer.Value = "https://other.example.com"

				return true
			},
			expected: "not from the service provider",
		},
		{
			name: "FromAnIssuerOfAnotherFormat",
			have: func(_ http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
				response.Issuer.Format = string(saml.UnspecifiedNameIDFormat)

				return true
			},
			expected: "an issuer which is not of the entity format",
		},
		{
			name: "AnotherVersion",
			have: func(_ http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
				response.Version = "1.1"

				return true
			},
			expected: "version",
		},
		{
			name: "Expired",
			have: func(_ http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
				response.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}

				return true
			},
			expected: "expired",
		},
		{
			name: "Fault",
			have: func(w http.ResponseWriter, _ *saml.ManageNameIDResponse) bool {
				samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})

				return false
			},
			expected: "HTTP status 500",
		},
		{
			name: "Redirect",
			have: func(w http.ResponseWriter, _ *saml.ManageNameIDResponse) bool {
				w.Header().Set("Location", "https://elsewhere.example.com/")
				w.WriteHeader(http.StatusFound)

				return false
			},
			expected: "HTTP status 302",
		},
		{
			name: "AnotherMessage",
			have: func(w http.ResponseWriter, _ *saml.ManageNameIDResponse) bool {
				_ = samlcore.WriteSOAPResponse(w, nil, (&saml.LogoutResponse{ID: "id-x", Version: "2.0", IssueInstant: saml.RelaxedTime{Time: testNow()}}).Element())

				return false
			},
			expected: "invalid name identifier management response",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, sp, _ := sendManageNameIDFixture(t)
			sp.respond = tc.have

			err := sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true})
			assert.ErrorContains(t, err, tc.expected)

			assert.False(t, errors.Is(err, saml.ErrReceivedStatus))
		})
	}
}

func TestSendManageNameIDRequestBadlySignedResponse(t *testing.T) {
	test, sp, _ := sendManageNameIDFixture(t)

	other := *cloneSP(&test.SP)
	spConfig(&other).Key, spConfig(&other).Certificate = propagationServiceProviderKey(t)

	sp.respond = func(w http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
		_ = samlcore.WriteSOAPResponse(w, nil, signTestElement(t, &other, response.Element()))

		return false
	}

	err := sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true})
	assert.ErrorContains(t, err, "invalid response signature")
}

func TestSendManageNameIDRequestUnsignedResponse(t *testing.T) {
	t.Run("OverTLS", func(t *testing.T) {
		test, sp, _ := sendManageNameIDFixture(t)
		sp.unsigned = true

		require.NoError(t, sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true}))
	})

	t.Run("OverHTTP", func(t *testing.T) {
		test, _ := manageNameIDTestIDP(t)
		test.Config().AllowInsecureServiceProviderEndpoints = true

		sp := &manageNameIDSP{unsigned: true}
		server := httptest.NewTestServer(t, nil)
		server.Start()
		sp.serve(t, test, server)

		err := sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true})
		assert.ErrorContains(t, err, "response is not signed")

		sp.unsigned = false

		require.NoError(t, sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true}))
	})
}

func TestSendManageNameIDRequestEndpoint(t *testing.T) {
	t.Run("PlainHTTP", func(t *testing.T) {
		test, _ := manageNameIDTestIDP(t)

		sp := &manageNameIDSP{}
		server := httptest.NewTestServer(t, nil)
		server.Start()
		sp.serve(t, test, server)

		err := sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true})
		assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), "%v", err)
		assert.Len(t, sp.requests, 0)
	})

	t.Run("NoSOAPService", func(t *testing.T) {
		test, _ := manageNameIDTestIDP(t)

		err := sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true})
		assert.ErrorContains(t, err, "no name identifier management service on the SOAP binding")
	})
}

func TestSendManageNameIDRequestUsesSignedResponse(t *testing.T) {
	test, sp, _ := sendManageNameIDFixture(t)

	sp.respond = func(w http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
		id := response.InResponseTo
		response.InResponseTo = "id-other"

		doc := etree.NewDocument()
		doc.SetRoot(signTestElement(t, &test.SP, response.Element()))

		body, err := doc.WriteToBytes()
		require.NoError(t, err)

		end := strings.IndexByte(string(body), '>')
		smuggled := string(body[:end]) + ` xmlns:InResponseTo="` + id + `"` + string(body[end:])

		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(soapTestEnvelope("", smuggled)))

		return false
	}

	err := sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true})
	assert.ErrorContains(t, err, "not to the request")
}

type manageNameIDSP struct {
	mu sync.Mutex

	requests []*saml.ManageNameIDRequest
	elements []*etree.Element

	nameIDs []*saml.NameID
	newIDs  []string

	respond func(w http.ResponseWriter, response *saml.ManageNameIDResponse) bool

	unsigned bool
}

func (m *manageNameIDSP) serve(t *testing.T, test *IdentityProviderTest, server *httptest.Server) {
	t.Helper()

	sp := &test.SP

	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, err := m.read(sp, r)
		if err != nil {
			assert.NoError(t, err, "the service provider could not read the request")
			samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Client", String: samlcore.SoapFaultStringEnvelope})

			return
		}

		response := &saml.ManageNameIDResponse{
			ID:           "id-response",
			InResponseTo: request.ID,
			Version:      "2.0",
			IssueInstant: saml.RelaxedTime{Time: testNow()},
			Issuer:       &saml.Issuer{Format: string(saml.EntityNameIDFormat), Value: spConfig(sp).MetadataURL.String()},
			Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
		}

		if m.respond != nil && !m.respond(w, response) {
			return
		}

		el := response.Element()
		if !m.unsigned {
			el = signTestElement(t, sp, el)
		}

		assert.NoError(t, samlcore.WriteSOAPResponse(w, nil, el), "the service provider could not write the response")
	})

	if server.TLS == nil && server.URL == "" {
		server.StartTLS()
	}

	test.Config().HTTPClient = server.Client()

	nameIDTestServiceProviders(test, func(metadata *saml.EntityDescriptor) {
		metadata.SPSSODescriptors[0].ManageNameIDServices = []saml.Endpoint{
			{Binding: saml.HTTPRedirectBinding, Location: manageNameIDTestSPURL},
			{Binding: saml.SOAPBinding, Location: server.URL + "/saml2/mni"},
		}
	}, sp)
}

func (m *manageNameIDSP) read(sp *samlsp.Provider, r *http.Request) (*saml.ManageNameIDRequest, error) {
	if r.Method != http.MethodPost || r.URL.Path != "/saml2/mni" {
		return nil, errors.New("not a POST to the service")
	}

	message, fault := samlcore.ReadSOAPRequest(r)
	if fault != nil {
		return nil, errors.New(fault.String)
	}

	certificates, err := spIDPSigningCerts(context.Background(), sp)
	if err != nil {
		return nil, err
	}

	verified, err := sigverify.VerifyEnveloped(message.Message, sigverify.CertificateKeys(certificates), anySignaturePolicy)
	if err != nil {
		return nil, err
	}

	request := &saml.ManageNameIDRequest{}
	if err = samlcore.UnmarshalElement(verified, request); err != nil {
		return nil, err
	}

	nameID, newID := request.NameID, request.NewID

	if encryptedID := verified.FindElement("./EncryptedID"); encryptedID != nil {
		if nameID, err = sp.DecryptNameID(context.Background(), encryptedID); err != nil {
			return nil, err
		}
	}

	if newEncryptedID := verified.FindElement("./NewEncryptedID"); newEncryptedID != nil {
		el, err := spDecryptElement(context.Background(), sp, newEncryptedID)
		if err != nil {
			return nil, err
		}

		if el.Tag != "NewID" || el.NamespaceURI() != xmlutil.SAMLProtocolNS {
			return nil, errors.New("the NewEncryptedID does not hold a NewID")
		}

		newID = el.Text()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.requests, m.elements = append(m.requests, request), append(m.elements, verified)
	m.nameIDs, m.newIDs = append(m.nameIDs, nameID), append(m.newIDs, newID)

	return request, nil
}

func sendManageNameIDFixture(t *testing.T) (*IdentityProviderTest, *manageNameIDSP, *httptest.Server) {
	t.Helper()

	test, _ := manageNameIDTestIDP(t)
	sp := &manageNameIDSP{}

	server := httptest.NewTestServer(t, nil)
	sp.serve(t, test, server)

	return test, sp, server
}

func sendManageNameID(test *IdentityProviderTest, change NameIDChange) error {
	return test.IDP.SendManageNameIDRequest(httptest.NewRequest(http.MethodPost, "/admin", nil), spConfig(&test.SP).MetadataURL.String(), change)
}
