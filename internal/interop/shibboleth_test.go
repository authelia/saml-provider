// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package interop

import (
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"crypto/sha1" //nolint:gosec // Shibboleth names the file of an entity after its SHA-1 digest.
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"html"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestInteropLiveShibbolethIDP(t *testing.T) {
	s := newShibbolethIDP(t)
	no := false

	testCases := []struct {
		name     string
		settings map[string]string
		have     func(sp *liveSP)
		metadata func(metadata *saml.EntityDescriptor)
		binding  string
		response string
		logout   string
		format   saml.NameIDFormat
		signed   []string
		expected []string
	}{
		{name: "ShouldLogInWithRedirect", binding: saml.HTTPRedirectBinding, logout: saml.HTTPRedirectBinding},
		{
			name: "ShouldLogInWithPost", signed: []string{"Response"},
			expected: []string{shibbolethRSASHA256, "http://www.w3.org/2009/xmlenc11#aes128-gcm", "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"},
		},
		{name: "ShouldLogInWithSimpleSignRequest", binding: saml.HTTPPostSimpleSignBinding, logout: saml.HTTPPostSimpleSignBinding},
		{name: "ShouldLogInWithSimpleSignResponse", response: saml.HTTPPostSimpleSignBinding, signed: []string{}},
		{name: "ShouldLogInWithArtifact", response: saml.HTTPArtifactBinding},
		{
			name: "ShouldLogInWithResponseSigned", settings: map[string]string{"encryptAssertions": "false"}, signed: []string{"Response"},
			metadata: func(metadata *saml.EntityDescriptor) { metadata.SPSSODescriptors[0].WantAssertionsSigned = &no },
		},
		{
			name: "ShouldLogInWithAssertionSigned", signed: []string{"Assertion"},
			settings: map[string]string{"encryptAssertions": "false", "saml2/sso/browser/signResponses": "false"},
		},
		{name: "ShouldLogInWithBothSigned", settings: map[string]string{"encryptAssertions": "false"}, signed: []string{"Response", "Assertion"}},
		{name: "ShouldLogInWithEncryptedAssertionSigned", settings: map[string]string{"saml2/sso/browser/signResponses": "false"}, signed: []string{}},
		{
			name: "ShouldLogInWithAES256CBC", expected: []string{shibbolethAES256CBC},
			have: func(sp *liveSP) { sp.config().ContentEncryptionMethods = []string{shibbolethAES256CBC} },
		},
		{
			name: "ShouldLogInWithAES256GCM", expected: []string{shibbolethAES256GCM},
			have: func(sp *liveSP) { sp.config().ContentEncryptionMethods = []string{shibbolethAES256GCM} },
		},
		{
			name: "ShouldLogInWithOAEPSHA256", expected: []string{shibbolethOAEP, "http://www.w3.org/2009/xmlenc11#mgf1sha256"},
			have: func(sp *liveSP) {
				sp.config().KeyTransportMethods = []string{shibbolethOAEP}
				sp.config().KeyTransportDigestMethods = []string{shibbolethSHA256}
			},
		},
		{
			name: "ShouldLogInWithRSASHA512", expected: []string{shibbolethRSASHA512, shibbolethSHA512},
			have: func(sp *liveSP) {
				sp.config().SignatureMethod = shibbolethRSASHA512
				sp.config().SignatureMethods = []string{shibbolethRSASHA512}
				sp.config().DigestMethods = []string{shibbolethSHA512}
			},
		},
		{
			name: "ShouldLogInWithECDSA", expected: []string{shibbolethECDSASHA256},
			have: func(sp *liveSP) {
				shibbolethECDSA(sp)
				sp.config().LogoutBindings = []string{saml.HTTPPostBinding}
			},
		},
		{
			name: "ShouldLogInWithECDSASimpleSignInDER", response: saml.HTTPPostSimpleSignBinding,
			have: func(sp *liveSP) {
				shibbolethECDSA(sp)
				sp.config().AcceptDERSignatures = true
			},
		},
		{name: "ShouldLogInWithEmailAddress", have: shibbolethFormat(saml.EmailAddressNameIDFormat), format: saml.EmailAddressNameIDFormat},
		{name: "ShouldLogInWithPersistent", have: shibbolethFormat(saml.PersistentNameIDFormat), format: saml.PersistentNameIDFormat},
		{name: "ShouldLogInWithTransient", have: shibbolethFormat(saml.TransientNameIDFormat), format: saml.TransientNameIDFormat},
		{name: "ShouldLogInWithUnspecified", have: shibbolethFormat(saml.UnspecifiedNameIDFormat), format: saml.TransientNameIDFormat},
		{
			name: "ShouldLogInWithEncryptedNameID", settings: map[string]string{"encryptAssertions": "false"},
			have: func(sp *liveSP) { sp.config().EncryptNameID = true }, expected: []string{"EncryptedID"},
		},
		{name: "ShouldLogInWithACSByIndex", have: func(sp *liveSP) { sp.config().RequestAcsByIndex = true }, response: saml.HTTPPostSimpleSignBinding},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := s.newSP(t, tc.settings, tc.have, tc.metadata)
			b := newLiveBrowser(sp)

			shibbolethLogin(sp, b, cmp.Or(tc.binding, saml.HTTPPostBinding), cmp.Or(tc.response, saml.HTTPPostBinding))
			b.settle(t, s.login(t))

			assertion := sp.requireLogin(b)
			assert.Equal(t, liveRelayState, sp.relayState)
			assertLiveAttribute(t, assertion, saml.MailAttributeName, "alice@example.com")
			assertLiveAttribute(t, assertion, "urn:oid:1.3.6.1.4.1.5923.1.1.1.9", "member@example.com", "staff@example.com")

			if tc.format != "" {
				assert.Equal(t, string(tc.format), assertion.Subject.NameID.Format)
			}

			if tc.signed != nil {
				assert.Equal(t, tc.signed, liveSigned(t, sp.message))
			}

			for _, expected := range tc.expected {
				assert.Contains(t, string(sp.message), expected)
			}

			shibbolethLogout(sp, b, cmp.Or(tc.logout, saml.HTTPPostBinding))
			b.settle(t, s.proceed(t))
			sp.requireLogout(b)
		})
	}
}

func TestInteropLiveShibbolethIDPECDSAInDER(t *testing.T) {
	s := newShibbolethIDP(t)

	t.Run("ShouldHaveRequestRefused", func(t *testing.T) {
		sp := s.newSP(t, nil, shibbolethECDSA, nil)
		b := newLiveBrowser(sp)

		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))

		assert.Nil(t, sp.assertion)
		assert.Equal(t, http.StatusBadRequest, b.last.StatusCode, b.where())
	})

	t.Run("ShouldRefuseResponse", func(t *testing.T) {
		sp := s.newSP(t, nil, shibbolethECDSA, nil)
		b := newLiveBrowser(sp)

		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding, nil)
		b.settle(t, s.login(t))

		require.Error(t, sp.err, b.where())
		assert.Contains(t, liveError(sp.err), "no currently valid key verifies the signature")
	})
}

func TestInteropLiveShibbolethIDPRequests(t *testing.T) {
	s := newShibbolethIDP(t)
	yes := true
	context := func(comparison, class string) *saml.RequestedAuthnContext {
		return &saml.RequestedAuthnContext{Comparison: comparison, AuthnContextClassRefs: []string{"urn:oasis:names:tc:SAML:2.0:ac:classes:" + class}}
	}

	testCases := []struct {
		name     string
		have     func(sp *liveSP)
		request  func(request *saml.AuthnRequest)
		expected string
	}{
		{name: "ShouldAnswerPassive", request: func(request *saml.AuthnRequest) { request.IsPassive = &yes }, expected: saml.StatusNoPassive},
		{name: "ShouldAnswerContext", have: func(sp *liveSP) { sp.config().RequestedAuthnContext = context("exact", "PasswordProtectedTransport") }},
		{
			name: "ShouldAnswerContextThatIsNotSupported", expected: saml.StatusNoAuthnContext,
			have: func(sp *liveSP) { sp.config().RequestedAuthnContext = context("exact", "X509") },
		},
		{
			name: "ShouldAnswerFormatThatIsNotSupported", expected: saml.StatusInvalidNameIDPolicy,
			have: shibbolethFormat("urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos"),
		},
		{
			name: "ShouldAnswerScoping", have: func(sp *liveSP) {
				sp.config().Scoping = &saml.Scoping{IDPList: &saml.IDPList{IDPEntries: []saml.IDPEntry{{ProviderID: sp.store().IDPMetadata.EntityID}}}}
			},
		},
		{
			name: "ShouldAnswerScopingToAnother", have: func(sp *liveSP) {
				sp.config().Scoping = &saml.Scoping{IDPList: &saml.IDPList{IDPEntries: []saml.IDPEntry{{ProviderID: "https://another.example.org/idp"}}}}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := s.newSP(t, nil, tc.have, nil)
			b := newLiveBrowser(sp)

			sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, tc.request)
			b.settle(t, s.login(t))

			if tc.expected == "" {
				sp.requireLogin(b)

				return
			}

			var status *saml.StatusError

			require.ErrorAs(t, sp.err, &status, b.where())
			assert.Equal(t, tc.expected, status.SecondLevelField)
			assert.Equal(t, []string{"Response"}, liveSigned(t, sp.message))
		})
	}

	t.Run("ShouldAuthenticateAgain", func(t *testing.T) {
		sp := s.newSP(t, nil, nil, nil)
		b := newLiveBrowser(sp)

		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		first := sp.requireLogin(b).AuthnStatements[0].AuthnInstant

		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.proceed(t))
		assert.Equal(t, first, sp.requireLogin(b).AuthnStatements[0].AuthnInstant)

		sp.config().ForceAuthn = &yes
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.proceed(t))
		require.Nil(t, sp.assertion)
		b.settle(t, s.login(t))
		assert.True(t, sp.requireLogin(b).AuthnStatements[0].AuthnInstant.After(first.Time))
	})

	t.Run("ShouldLogInWithoutRequest", func(t *testing.T) {
		sp := s.newSP(t, nil, func(sp *liveSP) {
			sp.config().AllowIDPInitiated = true
			sp.config().SendUnsignedAuthnRequests = true
		}, nil)
		b := newLiveBrowser(sp)

		b.get(t, s.base+"/idp/profile/SAML2/Unsolicited/SSO?"+url.Values{"providerId": {sp.config().EntityID}, "target": {liveRelayState}}.Encode())
		b.settle(t, s.login(t))
		sp.requireLogin(b)
		assert.Equal(t, liveRelayState, sp.relayState)
	})
}

func TestInteropLiveShibbolethIDPLogoutPropagation(t *testing.T) {
	s := newShibbolethIDP(t)

	testCases := []struct {
		name        string
		have        string
		unreachable bool
		started     bool
		expected    bool
	}{
		{name: "ShouldPropagateWithRedirect", have: saml.HTTPRedirectBinding, expected: true},
		{name: "ShouldPropagateWithPost", have: saml.HTTPPostBinding, expected: true},
		{name: "ShouldPropagateWithSimpleSign", have: saml.HTTPPostSimpleSignBinding, expected: true},
		{name: "ShouldPropagateWithSOAP", have: saml.SOAPBinding, expected: true},
		{name: "ShouldPropagateWithSOAPToUnreachable", have: saml.SOAPBinding, unreachable: true},
		{name: "ShouldPropagateWhenItStartsTheLogout", have: saml.HTTPPostBinding, started: true, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			one := s.newSP(t, nil, func(sp *liveSP) {
				sp.config().LogoutBindings = []string{tc.have}

				switch {
				case tc.unreachable:
					sp.config().SloURL = mustParseURL("http://127.0.0.1:9/slo")
				case tc.have == saml.SOAPBinding:
					sp.config().SloURL = mustParseURL(liveBackChannel(t, sp) + "/slo")
				}
			}, nil)
			two := s.newSP(t, nil, nil, nil)
			b := newLiveBrowser(liveSPs(one, two))

			for _, sp := range []*liveSP{one, two} {
				sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
				b.settle(t, s.login(t))
				sp.requireLogin(b)
			}

			if tc.started {
				b.get(t, s.base+"/idp/profile/Logout")
				b.settle(t, s.proceed(t))
				require.NoError(t, two.logoutErr, liveError(two.logoutErr))
				assert.Len(t, two.ended, 1, b.where())
			} else {
				two.logout(b, saml.HTTPPostBinding)
				b.settle(t, s.proceed(t))
				two.requireLogout(b)
				// SAMLCore §3.7.3.2.
				assert.NotContains(t, string(two.message), saml.StatusPartialLogout)
			}

			require.NoError(t, one.logoutErr, liveError(one.logoutErr))

			if !tc.expected {
				assert.Empty(t, one.ended)

				return
			}

			require.Len(t, one.ended, 1, b.where())
			assert.Equal(t, one.assertion.Subject.NameID.Value, one.ended[0].NameID.Value)
		})
	}
}

func TestInteropLiveShibbolethIDPAttributeQuery(t *testing.T) {
	s := newShibbolethIDP(t)

	testCases := []struct {
		name     string
		have     func(sp *liveSP)
		query    []saml.Attribute
		expected int
	}{
		{name: "ShouldAnswerWithEveryAttribute", expected: 6},
		{name: "ShouldAnswerWithOneAttribute", query: []saml.Attribute{{Name: saml.MailAttributeName, NameFormat: shibbolethURI}}, expected: 1},
		{name: "ShouldAnswerWithEncryptedNameID", have: func(sp *liveSP) { sp.config().EncryptNameID = true }, expected: 6},
		{name: "ShouldAnswerWithECDSA", have: shibbolethECDSA, expected: 6},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := s.newSP(t, nil, tc.have, nil)
			b := newLiveBrowser(sp)

			sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
			b.settle(t, s.login(t))

			result, err := sp.QueryAttributes(t.Context(), *sp.requireLogin(b).Subject.NameID, tc.query...)
			require.NoError(t, err, liveError(err))
			assert.Len(t, result.Attributes, tc.expected)
		})
	}
}

func TestInteropLiveShibbolethIDPECP(t *testing.T) {
	s := newShibbolethIDP(t)

	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "ShouldLogIn", have: shibbolethUser},
		{name: "ShouldRefuseWrongPassword", have: "wrong", expected: saml.StatusAuthnFailed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := s.newSP(t, nil, nil, func(metadata *saml.EntityDescriptor) {
				services := &metadata.SPSSODescriptors[0].AssertionConsumerServices
				*services = append(*services, saml.IndexedEndpoint{Binding: saml.PAOSBinding, Location: (*services)[0].Location, Index: 9})
			})

			request, err := sp.MakeAuthenticationRequest(context.Background(), sp.GetSSOBindingLocation(context.Background(), saml.SOAPBinding), saml.HTTPPostBinding, saml.PAOSBinding)
			require.NoError(t, err)

			status, answer := shibbolethSOAP(t, request.Destination, tc.have, request.Element())
			require.Equal(t, http.StatusOK, status, string(answer))

			response := shibbolethSOAPBody(t, answer)
			liveCapture(t, "response.xml", response)

			assertion, err := sp.ParseXMLResponse(context.Background(), response, []string{request.ID}, sp.config().AcsURL)

			if tc.expected != "" {
				var refused *saml.StatusError

				require.ErrorAs(t, err, &refused)
				assert.Equal(t, tc.expected, refused.SecondLevelField)

				return
			}

			require.NoError(t, err, liveError(err))
			assertLiveAttribute(t, assertion.Assertion(), saml.MailAttributeName, "alice@example.com")
		})
	}
}

func TestInteropLiveShibbolethSP(t *testing.T) {
	s := newShibbolethSP(t)

	testCases := []struct {
		name     string
		entity   string
		have     func(idp *liveIDP)
		metadata func(metadata *saml.EntityDescriptor)
		params   url.Values
		format   saml.NameIDFormat
		binding  string
		forced   bool
		expected string
	}{
		{name: "ShouldLogInWithRedirect", binding: saml.HTTPRedirectBinding},
		{name: "ShouldLogInWithPost", metadata: shibbolethOnly(saml.HTTPPostBinding), binding: saml.HTTPPostBinding},
		{name: "ShouldLogInWithSimpleSignRequest", metadata: shibbolethOnly(saml.HTTPPostSimpleSignBinding), binding: saml.HTTPPostSimpleSignBinding},
		{name: "ShouldLogInWithSimpleSignResponse", params: url.Values{"acsIndex": {"2"}}},
		{name: "ShouldLogInWithArtifact", params: url.Values{"acsIndex": {"3"}}, have: func(idp *liveIDP) {
			idp.config.ArtifactResolutionURL = mustParseURL(liveBackChannel(t, idp) + "/saml/artifact")
		}},
		{name: "ShouldLogInWithAssertionSignedRequired", entity: "assertions-signed"},
		{name: "ShouldLogInWithoutEncryption", have: shibbolethIssuance(saml.Issuance{AssertionEncryption: saml.NoAssertionEncryption})},
		{name: "ShouldLogInWithResponseSigned", have: shibbolethIssuance(saml.Issuance{Sign: saml.SignResponse, AssertionEncryption: saml.NoAssertionEncryption})},
		{name: "ShouldLogInWithAssertionSigned", have: shibbolethIssuance(saml.Issuance{Sign: saml.SignAssertion, AssertionEncryption: saml.NoAssertionEncryption})},
		{name: "ShouldLogInWithEncryptedNameID", have: func(idp *liveIDP) {
			idp.config.ElementEncryptionPolicy = saml.DefaultElementEncryptionPolicy{NameIDServiceProviders: []string{idp.sp.EntityID}}
		}},
		{name: "ShouldLogInWithAES256CBC", have: func(idp *liveIDP) {
			idp.config.ContentEncryptionMethods = []string{shibbolethAES256CBC}
		}},
		{name: "ShouldLogInWithECDSA", entity: "ecdsa", metadata: shibbolethOnly(saml.HTTPPostBinding), have: shibbolethSignECDSA, expected: shibbolethECDSASHA256, binding: saml.HTTPPostBinding},
		{name: "ShouldLogInWithECDSARedirect", entity: "ecdsa-redirect", have: shibbolethSignECDSA, expected: shibbolethECDSASHA256, binding: saml.HTTPRedirectBinding},
		{name: "ShouldLogInWithECDSASimpleSign", entity: "ecdsa-simple-sign", have: shibbolethSignECDSA, metadata: shibbolethOnly(saml.HTTPPostSimpleSignBinding), params: url.Values{"acsIndex": {"2"}}, expected: shibbolethECDSASHA256, binding: saml.HTTPPostSimpleSignBinding},
		{name: "ShouldLogInWithForceAuthn", params: url.Values{"forceAuthn": {"true"}}, forced: true},
		{name: "ShouldLogInWithAuthnContext", params: url.Values{
			"authnContextClassRef": {"urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"}, "authnContextComparison": {"exact"},
		}},
		{name: "ShouldLogInWithPersistent", params: url.Values{"NameIDFormat": {string(saml.PersistentNameIDFormat)}}, format: saml.PersistentNameIDFormat},
		{name: "ShouldLogInWithTransient", params: url.Values{"NameIDFormat": {string(saml.TransientNameIDFormat)}}, format: saml.TransientNameIDFormat},
		{name: "ShouldLogInWithEmailAddress", params: url.Values{"NameIDFormat": {string(saml.EmailAddressNameIDFormat)}}, format: saml.EmailAddressNameIDFormat},
		{name: "ShouldLogOutWithEncryptedNameID", entity: "encrypted-id", have: shibbolethDecrypt},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := s.newIDP(t, tc.entity, tc.have, tc.metadata)
			b := newLiveBrowser(idp)

			s.login(t, b, idp, tc.params)
			s.requireLogin(t, b, idp)

			require.Len(t, s.bindings, 1)
			assert.Equal(t, tc.forced, s.forced[0])

			if tc.binding != "" {
				assert.Equal(t, tc.binding, s.bindings[0])
			}

			if tc.format != "" {
				require.Len(t, idp.sessions.participants, 1)
				assert.Equal(t, string(tc.format), idp.sessions.participants[0].NameID.Format)
			}

			b.get(t, s.base+"/Shibboleth.sso/LogoutAndWait")
			b.settle(t, nil)

			require.Empty(t, idp.errs)
			assert.Equal(t, 1, idp.sessions.terminated, b.where())
			assert.Contains(t, b.body, "Logout completed successfully")
			assert.Equal(t, []string{cmp.Or(tc.expected, shibbolethRSASHA256), cmp.Or(tc.expected, shibbolethRSASHA256)}, s.signed)

			s.requireLogout(t, b)
		})
	}
}

func TestInteropLiveShibbolethSPRefusals(t *testing.T) {
	s := newShibbolethSP(t)

	testCases := []struct {
		name     string
		entity   string
		have     func(idp *liveIDP)
		params   url.Values
		expected string
	}{
		{name: "ShouldRefuseEncryptedAttributes", have: func(idp *liveIDP) {
			idp.config.ElementEncryptionPolicy = saml.DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{idp.sp.EntityID}}
		}, expected: "AttributeStatement must have at least one Attribute."},
		{name: "ShouldRefuseUnsignedAssertion", entity: "assertions-signed", have: func(idp *liveIDP) {
			for i := range idp.sp.SPSSODescriptors {
				idp.sp.SPSSODescriptors[i].WantAssertionsSigned = nil
			}

			shibbolethIssuance(saml.Issuance{Sign: saml.SignResponse, AssertionEncryption: saml.NoAssertionEncryption})(idp)
		}, expected: "assertion"},
		{name: "ShouldReceiveNoPassive", have: func(idp *liveIDP) { idp.config.SessionProvider = shibbolethNoSession{idp.sessions} }, params: url.Values{"isPassive": {"true"}}, expected: "NoPassive"},
		{name: "ShouldReceiveNoAuthnContext", params: url.Values{
			"authnContextClassRef": {"urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI"},
		}, expected: "NoAuthnContext"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := s.newIDP(t, tc.entity, tc.have, nil)
			b := newLiveBrowser(idp)

			s.login(t, b, idp, tc.params)
			assert.Contains(t, b.body, tc.expected)
			assert.NotContains(t, b.body, "mail=")
		})
	}
}

func TestInteropLiveShibbolethSPUnsigned(t *testing.T) {
	s := newShibbolethSP(t)

	testCases := []struct {
		name     string
		have     saml.UnsignedLogoutPolicy
		expected int
	}{
		{name: "ShouldRefuseUnsignedLogoutRequest"},
		{name: "ShouldAcceptUnsignedLogoutRequestWithPolicy", have: saml.UnsignedLogoutServiceProviders{shibbolethSPEntityID}, expected: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := s.newIDP(t, "unsigned", func(idp *liveIDP) {
				idp.config.UnsignedLogoutPolicy = tc.have
				idp.sp.SPSSODescriptors[0].AuthnRequestsSigned = nil
			}, nil)
			b := newLiveBrowser(idp)

			s.login(t, b, idp, nil)
			s.requireLogin(t, b, idp)

			b.get(t, s.base+"/Shibboleth.sso/LogoutAndWait")
			b.settle(t, nil)

			assert.Equal(t, tc.expected, idp.sessions.terminated, b.where())
			assert.Equal(t, []string{"", ""}, s.signed)
			assert.Equal(t, tc.expected == 0, len(idp.errs) != 0, idp.errs)
		})
	}
}

func TestInteropLiveShibbolethSPAsynchronousLogout(t *testing.T) {
	s := newShibbolethSP(t)
	idp := s.newIDP(t, "", nil, nil)
	b := newLiveBrowser(idp)

	s.login(t, b, idp, nil)
	s.requireLogin(t, b, idp)

	b.get(t, s.base+"/Shibboleth.sso/Logout?"+url.Values{"return": {s.base + "/after"}}.Encode())
	b.settle(t, nil)

	require.Empty(t, idp.errs)
	assert.Equal(t, 1, idp.sessions.terminated)
	s.requireLogout(t, b)
}

func TestInteropLiveShibbolethSPIDPInitiated(t *testing.T) {
	s := newShibbolethSP(t)
	idp := s.newIDP(t, "", nil, nil)

	b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start-login" {
			idp.ServeIDPInitiated(w, r, saml.IDPInitiatedRequest{ServiceProviderID: idp.sp.EntityID, RelayState: s.base + "/secure"})

			return
		}

		idp.ServeHTTP(w, r)
	}))

	b.get(t, "https://idp.example.com/start-login")
	b.settle(t, nil)
	s.requireLogin(t, b, idp)
}

func TestInteropLiveShibbolethSPIDPLogout(t *testing.T) {
	s := newShibbolethSP(t)

	testCases := []struct {
		name   string
		entity string
		have   string
		change func(idp *liveIDP)
	}{
		{name: "ShouldLogOutWithRedirect", have: saml.HTTPRedirectBinding},
		{name: "ShouldLogOutWithPost", have: saml.HTTPPostBinding},
		{name: "ShouldLogOutWithSOAP", have: saml.SOAPBinding},
		{name: "ShouldLogOutWithRedirectAndECDSA", entity: "ecdsa", have: saml.HTTPRedirectBinding, change: shibbolethSignECDSA},
		{name: "ShouldLogOutWithSOAPAndECDSA", entity: "ecdsa", have: saml.SOAPBinding, change: shibbolethSignECDSA},
		{name: "ShouldLogOutWithEncryptedNameID", have: saml.HTTPRedirectBinding, change: func(idp *liveIDP) {
			idp.config.ElementEncryptionPolicy = saml.DefaultElementEncryptionPolicy{NameIDServiceProviders: []string{idp.sp.EntityID}}
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := s.newIDP(t, tc.entity, tc.change, nil)
			role := &idp.sp.SPSSODescriptors[0]
			role.SingleLogoutServices = slices.DeleteFunc(role.SingleLogoutServices, func(endpoint saml.Endpoint) bool { return endpoint.Binding != tc.have })

			b := newLiveBrowser(idp)

			s.login(t, b, idp, nil)
			s.requireLogin(t, b, idp)

			if tc.have == saml.SOAPBinding {
				state, err := idp.BackChannelLogout(t.Context(), []*saml.Session{idp.sessions.session})
				require.NoError(t, err)
				require.Len(t, state.Participants, 1)
				assert.Equal(t, saml.LogoutOutcomeSuccess, state.Participants[0].Outcome, state.Participants[0].Reason)
			} else {
				b.get(t, "https://idp.example.com/start-logout")
				b.settle(t, nil)

				require.NotNil(t, idp.sessions.result, b.where())
				require.Len(t, idp.sessions.result.Participants, 1)
				assert.False(t, idp.sessions.result.Partial())
			}

			require.Empty(t, idp.errs)
			s.requireLogout(t, b)
		})
	}
}

func TestInteropLiveShibbolethSPAttributeQuery(t *testing.T) {
	s := newShibbolethSP(t)
	idp := s.newIDP(t, "", func(idp *liveIDP) {
		idp.config.AttributeServiceURL = mustParseURL(liveBackChannel(t, idp) + "/saml/attributes")
		idp.config.AttributeReleasePolicy = shibbolethQueryOnly{}

		store, ok := idp.Store.(*saml.IdentityProviderStore)
		require.True(t, ok)

		store.QuerySessionProvider = shibbolethQuerySessions{idp.sessions}
	}, nil)
	b := newLiveBrowser(idp)

	s.login(t, b, idp, nil)
	s.requireLogin(t, b, idp)
}

func TestInteropLiveShibbolethSPECP(t *testing.T) {
	s := newShibbolethSP(t)
	idp := s.newIDP(t, "", func(idp *liveIDP) {
		idp.config.ECPURL = mustParseURL(liveBackChannel(t, idp) + "/saml/ecp")
		idp.config.SessionProvider = shibbolethECPSessions{idp.sessions}
	}, nil)
	b := newLiveBrowser(idp)

	query := url.Values{"entityID": {idp.config.EntityID}, "target": {s.base + "/secure"}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, s.base+"/Shibboleth.sso/Login?"+query.Encode(), nil)
	r.RequestURI = ""
	r.Header.Set("Accept", "text/html, "+shibbolethPAOS)
	r.Header.Set("PAOS", `ver="urn:liberty:paos:2003-08"; "urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp"`)
	b.do(t, r)

	require.Equal(t, shibbolethPAOS, b.last.Header.Get("Content-Type"), b.where())

	request := etree.NewDocument()
	require.NoError(t, request.ReadFromString(b.body))

	consumer := request.FindElement("/Envelope/Header/Request[@responseConsumerURL]")
	require.NotNil(t, consumer, b.body)

	relayState := request.FindElement("/Envelope/Header/RelayState")
	require.NotNil(t, relayState, b.body)

	status, answer := shibbolethSOAP(t, idp.config.ECPURL.String(), shibbolethUser, etree.NewDocumentWithRoot(request.FindElement("/Envelope/Body/*").Copy()).Root())
	require.Equal(t, http.StatusOK, status, string(answer))
	require.Empty(t, idp.errs)

	response := etree.NewDocument()
	require.NoError(t, response.ReadFromBytes(answer))

	header := response.FindElement("/Envelope/Header/Response")
	require.NotNil(t, header, string(answer))

	// SAMLProf §4.2.4.4.
	require.Equal(t, consumer.SelectAttrValue("responseConsumerURL", ""), header.SelectAttrValue("AssertionConsumerServiceURL", ""))

	parent := header.Parent()
	for _, block := range parent.ChildElements() {
		parent.RemoveChild(block)
	}

	echo := parent.CreateElement("ecp:RelayState")
	echo.CreateAttr("xmlns:ecp", relayState.NamespaceURI())
	echo.CreateAttr("xmlns:S", "http://schemas.xmlsoap.org/soap/envelope/")
	echo.CreateAttr("S:mustUnderstand", "1")
	echo.CreateAttr("S:actor", "http://schemas.xmlsoap.org/soap/actor/next")
	echo.SetText(relayState.Text())

	body, err := response.WriteToBytes()
	require.NoError(t, err)

	r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, consumer.SelectAttrValue("responseConsumerURL", ""), bytes.NewReader(body))
	r.RequestURI = ""
	r.Header.Set("Content-Type", shibbolethPAOS)
	b.do(t, r)

	s.requireLogin(t, b, idp)
}

type shibbolethSP struct {
	base     string
	signed   []string
	bindings []string
	forced   []bool
}

func newShibbolethSP(t *testing.T) *shibbolethSP {
	t.Helper()

	return &shibbolethSP{base: liveServer(t, "SAML_INTEROP_SHIBBOLETH_SP")}
}

func (s *shibbolethSP) newIDP(t *testing.T, entity string, change func(idp *liveIDP), describe func(metadata *saml.EntityDescriptor)) *liveIDP {
	t.Helper()

	metadata := liveGet(t, s.base+"/Shibboleth.sso/Metadata")
	liveCapture(t, "metadata.xml", metadata)

	idp := newLiveIDP(t, shibbolethUser)
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	idp.config.EntityID = "https://" + cmp.Or(entity, "idp-"+run) + ".example.com/metadata"
	idp.sessions.session.Index = "index-" + run

	idp.config.MetadataInfo.Scopes = []string{"example.com"}

	var err error

	idp.sp, err = saml.ParseServiceProviderMetadata(metadata)
	require.NoError(t, err)

	if change != nil {
		change(idp)
	}

	own := idp.Metadata(t.Context())
	if describe != nil {
		describe(own)
	}

	shibbolethRegister(t, s.base, own)

	s.signed, s.bindings, s.forced = nil, nil, nil
	handler := idp.Handler(t.Context())
	idp.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if message := r.Form.Get("SAMLRequest"); message != "" {
			s.signed = append(s.signed, shibbolethSignature(t, r.Form, r.Method))
			s.bindings = append(s.bindings, shibbolethBinding(r.Form, r.Method))
			s.forced = append(s.forced, slices.Contains([]string{"true", "1"}, shibbolethRequest(t, message, r.Method).SelectAttrValue("ForceAuthn", "")))
		}

		handler.ServeHTTP(w, r)
	})

	return idp
}

func (s *shibbolethSP) requireLogout(t *testing.T, b *liveBrowser) {
	t.Helper()

	b.get(t, s.base+"/Shibboleth.sso/Session")
	require.Contains(t, b.body, "Session Summary")
	require.NotContains(t, b.body, "alice@example.com")
}

func (s *shibbolethSP) login(t *testing.T, b *liveBrowser, idp *liveIDP, params url.Values) {
	t.Helper()

	query := url.Values{"entityID": {idp.config.EntityID}, "target": {s.base + "/secure"}}
	maps.Copy(query, params)

	b.get(t, s.base+"/Shibboleth.sso/Login?"+query.Encode())
	b.settle(t, nil)
}

func (s *shibbolethSP) requireLogin(t *testing.T, b *liveBrowser, idp *liveIDP) {
	t.Helper()

	require.Empty(t, idp.errs)
	require.Equal(t, s.base+"/secure", b.last.Request.URL.String(), b.where())

	session := strings.Split(b.body, "\n")

	for _, expected := range []string{"mail=alice@example.com", "eppn=alice@example.com", "Shib_Identity_Provider=" + idp.config.EntityID} {
		require.Contains(t, session, expected)
	}
}

type shibbolethIDP struct {
	base string
}

func newShibbolethIDP(t *testing.T) *shibbolethIDP {
	t.Helper()

	return &shibbolethIDP{base: liveServer(t, "SAML_INTEROP_SHIBBOLETH_IDP")}
}

func (s *shibbolethIDP) metadata(t *testing.T) *saml.EntityDescriptor {
	t.Helper()

	return liveMetadata(t, liveGet(t, s.base+"/idp/shibboleth"))
}

func (s *shibbolethIDP) newSP(t *testing.T, settings map[string]string, change func(sp *liveSP), describe func(metadata *saml.EntityDescriptor)) *liveSP {
	t.Helper()

	sp := newLiveSP(t, "sp-"+strconv.FormatInt(time.Now().UnixNano(), 36), s.metadata(t))
	if change != nil {
		change(sp)
	}

	metadata := sp.Metadata(context.Background())
	if describe != nil {
		describe(metadata)
	}

	attributes := make([]saml.Attribute, 0, len(settings))

	for name, value := range settings {
		attributes = append(attributes, saml.Attribute{
			Name: shibbolethProfileSetting + name, NameFormat: shibbolethURI,
			Values: []saml.AttributeValue{{Value: value}},
		})
	}

	if len(attributes) != 0 {
		if metadata.Extensions == nil {
			metadata.Extensions = &saml.Extensions{}
		}

		metadata.Extensions.EntityAttributes = &saml.EntityAttributes{Attributes: attributes}
	}

	shibbolethRegister(t, s.base, metadata)

	return sp
}

func (s *shibbolethIDP) login(t *testing.T) func(b *liveBrowser) bool {
	proceed := s.proceed(t)

	return func(b *liveBrowser) bool {
		action, values := liveFormFields(b.body)
		if !values.Has("j_username") {
			return proceed(b)
		}

		values.Set("j_username", shibbolethUser)
		values.Set("j_password", shibbolethUser)
		values.Set("_eventId_proceed", "")
		values.Del("donotcache")
		values.Del("_shib_idp_revokeConsent")
		b.submit(t, action, values)

		return true
	}
}

func (s *shibbolethIDP) proceed(t *testing.T) func(b *liveBrowser) bool {
	return func(b *liveBrowser) bool {
		action, values := liveFormFields(b.body)

		switch {
		case values.Has("_eventId_proceed"):
		case strings.Contains(b.body, `name="_eventId" value="propagate"`):
			values.Set("_eventId", "propagate")
		default:
			return s.frames(t, b)
		}

		b.submit(t, action, values)

		return true
	}
}

func (s *shibbolethIDP) frames(t *testing.T, b *liveBrowser) bool {
	t.Helper()

	page := b.last.Request.URL
	sources := shibbolethFrame.FindAllStringSubmatch(b.body, -1)

	for _, source := range sources {
		target, err := page.Parse(html.UnescapeString(source[1]))
		require.NoError(t, err)

		b.get(t, target.String())
		b.settle(t, s.proceed(t))
	}

	return len(sources) != 0
}

func shibbolethRegister(t *testing.T, base string, metadata *saml.EntityDescriptor) {
	t.Helper()

	data, err := xml.Marshal(metadata)
	require.NoError(t, err)

	liveCapture(t, "own-metadata.xml", data)

	digest := sha1.Sum([]byte(metadata.EntityID)) //nolint:gosec // See the import.
	(&liveAPI{base: base}).call(t, http.MethodPut, "/metadata/"+hex.EncodeToString(digest[:])+".xml", "application/samlmetadata+xml", data)
}

func shibbolethLogin(sp *liveSP, b *liveBrowser, binding, responseBinding string) {
	sp.t.Helper()

	if binding != saml.HTTPPostSimpleSignBinding {
		sp.login(b, binding, responseBinding, nil)

		return
	}

	request, err := sp.MakeAuthenticationRequest(context.Background(), sp.GetSSOBindingLocation(context.Background(), binding), binding, responseBinding)
	require.NoError(sp.t, err)

	sp.requestIDs, sp.assertion, sp.err = []string{request.ID}, nil, nil

	page, err := request.PostSimpleSign(context.Background(), liveRelayState, "", sp.ServiceProvider)
	require.NoError(sp.t, err)

	action, values := liveFormFields(string(page))
	b.submit(sp.t, action, values)
}

func shibbolethLogout(sp *liveSP, b *liveBrowser, binding string) {
	sp.t.Helper()

	if binding != saml.HTTPPostSimpleSignBinding {
		sp.logout(b, binding)

		return
	}

	request, err := sp.MakeSessionLogoutRequest(context.Background(), sp.GetSLOBindingLocation(context.Background(), binding), *sp.assertion.Subject.NameID, sp.assertion.AuthnStatements[0].SessionIndex)
	require.NoError(sp.t, err)

	sp.requestIDs, sp.answered, sp.logoutErr = []string{request.ID}, false, nil

	page, err := request.PostSimpleSign(context.Background(), "logout", "", sp.ServiceProvider)
	require.NoError(sp.t, err)

	action, values := liveFormFields(string(page))
	b.submit(sp.t, action, values)
}

func shibbolethECDSA(sp *liveSP) {
	sp.config().EncryptionCertificate, sp.config().EncryptionKey = sp.config().Certificate, sp.config().Key
	sp.config().Key, sp.config().Certificate = interopKey(sp.t, "sp-ec")
	sp.config().SignatureMethods = []string{shibbolethECDSASHA256}
}

func shibbolethFormat(format saml.NameIDFormat) func(sp *liveSP) {
	return func(sp *liveSP) { sp.config().AuthnNameIDFormat = format }
}

func shibbolethSOAP(t *testing.T, location, password string, message *etree.Element) (status int, answer []byte) {
	t.Helper()

	doc := etree.NewDocument()
	envelope := doc.CreateElement("S:Envelope")
	envelope.CreateAttr("xmlns:S", "http://schemas.xmlsoap.org/soap/envelope/")
	envelope.CreateElement("S:Body").AddChild(message)

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, location, bytes.NewReader(body))
	require.NoError(t, err)

	r.Header.Set("Content-Type", "text/xml")

	if password != "" {
		r.SetBasicAuth(shibbolethUser, password)
	}

	resp, err := (&http.Client{Transport: liveNetwork()}).Do(r)
	require.NoError(t, err)

	defer resp.Body.Close()

	answer, err = io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, answer
}

func shibbolethSOAPBody(t *testing.T, envelope []byte) []byte {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(envelope))

	body := doc.FindElement("/Envelope/Body/*")
	require.NotNil(t, body, string(envelope))

	message := etree.NewDocument()
	message.SetRoot(body.Copy())

	data, err := message.WriteToBytes()
	require.NoError(t, err)

	return data
}

func shibbolethOnly(binding string) func(metadata *saml.EntityDescriptor) {
	return func(metadata *saml.EntityDescriptor) {
		role := &metadata.IDPSSODescriptors[0]
		others := func(endpoint saml.Endpoint) bool { return endpoint.Binding != binding }

		role.SingleSignOnServices = slices.DeleteFunc(role.SingleSignOnServices, others)
		role.SingleLogoutServices = slices.DeleteFunc(role.SingleLogoutServices, others)
	}
}

func shibbolethSignECDSA(idp *liveIDP) {
	key, certificate := interopKey(idp.t, "idp-ec")
	idp.config.SigningKeys = []saml.SigningKey{{ID: "ec", Signer: key, Certificate: certificate}}
}

func shibbolethIssuance(issuance saml.Issuance) func(idp *liveIDP) {
	return func(idp *liveIDP) { idp.config.IssuancePolicy = shibbolethPolicy(issuance) }
}

func shibbolethDecrypt(idp *liveIDP) {
	key, certificate := interopKey(idp.t, "idp-rsa")
	idp.config.EncryptionKey, idp.config.EncryptionCertificate = key, certificate
}

func shibbolethSignature(t *testing.T, form url.Values, method string) string {
	t.Helper()

	if algorithm := form.Get("SigAlg"); algorithm != "" || method == http.MethodGet {
		return algorithm
	}

	signature := shibbolethRequest(t, form.Get("SAMLRequest"), method).FindElement("./Signature/SignedInfo/SignatureMethod")
	if signature == nil {
		return ""
	}

	return signature.SelectAttrValue("Algorithm", "")
}

func shibbolethBinding(form url.Values, method string) string {
	switch {
	case method == http.MethodGet:
		return saml.HTTPRedirectBinding
	case form.Has("SigAlg"):
		return saml.HTTPPostSimpleSignBinding
	default:
		return saml.HTTPPostBinding
	}
}

func shibbolethRequest(t *testing.T, encoded, method string) *etree.Element {
	t.Helper()

	message, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)

	if method == http.MethodGet {
		message, err = io.ReadAll(flate.NewReader(bytes.NewReader(message)))
		require.NoError(t, err)
	}

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(message))

	return doc.Root()
}

type shibbolethPolicy saml.Issuance

func (p shibbolethPolicy) Issuance(_ context.Context, req saml.IssuanceRequest) (saml.Issuance, error) {
	issuance := req.Defaults
	issuance.Sign, issuance.AssertionEncryption = p.Sign, p.AssertionEncryption

	return issuance, nil
}

type shibbolethNoSession struct {
	*liveSessions
}

func (s shibbolethNoSession) GetSession(_ context.Context, w http.ResponseWriter, _ *http.Request, req *saml.IdpAuthnRequest) *saml.Session {
	if err := req.WriteErrorResponse(w, saml.ErrNoPassive); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}

	return nil
}

type shibbolethECPSessions struct {
	*liveSessions
}

func (s shibbolethECPSessions) GetECPSession(_ context.Context, w http.ResponseWriter, r *http.Request, _ *saml.IdpAuthnRequest) *saml.Session {
	if user, password, ok := r.BasicAuth(); !ok || user != s.session.UserName || password != shibbolethUser {
		w.WriteHeader(http.StatusUnauthorized)

		return nil
	}

	return s.session
}

type shibbolethQuerySessions struct {
	*liveSessions
}

func (s shibbolethQuerySessions) GetQuerySubject(_ context.Context, _ *http.Request, _ *saml.IdpQueryRequest, nameID *saml.NameID) (*saml.Session, error) {
	if nameID.Value != s.session.NameID {
		return nil, nil
	}

	return s.session, nil
}

func (s shibbolethQuerySessions) GetAuthnSessions(context.Context, *http.Request, *saml.IdpQueryRequest, *saml.NameID) ([]*saml.Session, error) {
	return []*saml.Session{s.session}, nil
}

type shibbolethQueryOnly struct {
	saml.DefaultAttributeReleasePolicy
}

func (p shibbolethQueryOnly) ReleaseAttributes(ctx context.Context, req saml.AttributeReleaseRequest, session *saml.Session, candidates []saml.Attribute) ([]saml.Attribute, error) {
	if req.AuthnRequest != nil {
		return nil, nil
	}

	return p.DefaultAttributeReleasePolicy.ReleaseAttributes(ctx, req, session, candidates)
}

var (
	_ saml.IssuancePolicy         = shibbolethPolicy{}
	_ saml.SessionProvider        = shibbolethNoSession{}
	_ saml.ECPSessionProvider     = shibbolethECPSessions{}
	_ saml.QuerySessionProvider   = shibbolethQuerySessions{}
	_ saml.AttributeReleasePolicy = shibbolethQueryOnly{}
)
