// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package interop

import (
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestInteropLiveSimpleSAMLphpIDP(t *testing.T) {
	testCases := []struct {
		name      string
		idp       map[string]any
		sp        map[string]any
		configure func(sp *liveSP)
		binding   string
		response  string
		logout    string
		format    saml.NameIDFormat
		expected  string
	}{
		{name: "ShouldLogInWithRedirect"},
		{name: "ShouldLogInWithPost", binding: saml.HTTPPostBinding, logout: saml.HTTPPostBinding},
		{name: "ShouldLogInWithArtifact", response: saml.HTTPArtifactBinding, idp: map[string]any{"saml20.sendartifact": true}},
		{name: "ShouldAcceptOnlyResponseSigned", sp: map[string]any{"saml20.sign.assertion": false}},
		{name: "ShouldAcceptOnlyAssertionSigned", sp: map[string]any{"saml20.sign.response": false}},
		{name: "ShouldAcceptRSASHA512", sp: map[string]any{"signature.algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"}},
		{name: "ShouldDecryptAssertion", sp: map[string]any{"assertion.encryption": true}},
		{name: "ShouldDecryptNameID", sp: map[string]any{"nameid.encryption": true}},
		{
			// SAMLCore §6.2 with errata E93.
			name: "ShouldRefuseCBCUnsigned", sp: map[string]any{"assertion.encryption": true, "saml20.sign.response": false}, expected: "GCM",
		},
		{name: "ShouldGetEmail", format: saml.EmailAddressNameIDFormat},
		{name: "ShouldGetPersistent", format: saml.PersistentNameIDFormat},
		{name: "ShouldGetTransient", format: saml.TransientNameIDFormat},
		{name: "ShouldGetUnspecified", format: saml.UnspecifiedNameIDFormat},
		{name: "ShouldUseACSByIndex", configure: func(sp *liveSP) { sp.config().RequestAcsByIndex = true }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSimpleSAMLphp(t)
			maps.Copy(s.idp, tc.idp)

			sp := newLiveSP(t, "sp", s.idpMetadata(t))
			sp.config().AuthnNameIDFormat = tc.format

			if tc.configure != nil {
				tc.configure(sp)
			}

			s.addSP(t, sp, tc.sp)

			b := newLiveBrowser(liveSPs(sp))
			sp.login(b, cmp.Or(tc.binding, saml.HTTPRedirectBinding), cmp.Or(tc.response, saml.HTTPPostBinding), nil)
			b.settle(t, s.login(t))

			if tc.expected != "" {
				require.Contains(t, liveError(sp.err), tc.expected)

				return
			}

			assertion := sp.requireLogin(b)
			assert.Equal(t, liveRelayState, sp.relayState)
			assertLiveAttribute(t, assertion, saml.MailAttributeName, "alice@example.com")

			if tc.format != "" {
				assert.Equal(t, string(tc.format), assertion.Subject.NameID.Format)
			}

			sp.logout(b, cmp.Or(tc.logout, saml.HTTPRedirectBinding))
			b.settle(t, nil)
			sp.requireLogout(b)
		})
	}
}

func TestInteropLiveSimpleSAMLphpIDPRequests(t *testing.T) {
	yes := true

	setup := func(t *testing.T, idp, change map[string]any) (*simpleSAMLphp, *liveSP, *liveBrowser) {
		s := newSimpleSAMLphp(t)
		maps.Copy(s.idp, idp)

		sp := newLiveSP(t, "sp", s.idpMetadata(t))
		s.addSP(t, sp, change)

		return s, sp, newLiveBrowser(liveSPs(sp))
	}

	t.Run("ShouldAnswerPassiveWithError", func(t *testing.T) {
		s, sp, b := setup(t, nil, nil)
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, func(request *saml.AuthnRequest) { request.IsPassive = &yes })
		b.settle(t, s.login(t))

		var status *saml.StatusError

		require.ErrorAs(t, sp.err, &status, b.where())
		assert.Equal(t, saml.StatusResponder, status.TopLevelField)
		assert.Empty(t, status.SecondLevelField)
	})

	t.Run("ShouldAuthenticateAgain", func(t *testing.T) {
		s, sp, b := setup(t, nil, nil)
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		sp.requireLogin(b)

		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		sp.requireLogin(b)

		sp.config().ForceAuthn = &yes
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		assert.Nil(t, sp.assertion, "the user must be asked again")
		b.settle(t, s.login(t))
		sp.requireLogin(b)
	})

	t.Run("ShouldIgnoreRequestedAuthnContext", func(t *testing.T) {
		// SAMLCore §3.3.2.2.1.
		s, sp, b := setup(t, nil, nil)
		sp.config().RequestedAuthnContext = &saml.RequestedAuthnContext{
			Comparison: "exact", AuthnContextClassRefs: []string{"urn:oasis:names:tc:SAML:2.0:ac:classes:X509"},
		}
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		require.ErrorIs(t, sp.err, saml.ErrAuthnContextMismatch)
	})

	t.Run("ShouldIgnoreNameIDPolicy", func(t *testing.T) {
		// SAMLCore §3.4.1.1.
		s, sp, b := setup(t, nil, nil)
		sp.config().AuthnNameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName"
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		require.ErrorIs(t, sp.err, saml.ErrNameIDPolicyNotMet)

		sp.config().AllowOtherNameIDFormat = true
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		assert.Equal(t, string(saml.TransientNameIDFormat), sp.requireLogin(b).Subject.NameID.Format)
	})

	t.Run("ShouldIgnoreEncryptedNameIDPolicy", func(t *testing.T) {
		// SAMLCore §3.4.1.1.
		s, sp, b := setup(t, nil, nil)
		sp.config().EncryptNameID = true
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		require.ErrorIs(t, sp.err, saml.ErrNameIDPolicyNotMet)

		sp.config().AllowPlaintextNameID = true
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		sp.requireLogin(b)
	})

	t.Run("ShouldEncryptNameIDBothWays", func(t *testing.T) {
		s, sp, b := setup(t, nil, map[string]any{"nameid.encryption": true})
		sp.config().EncryptNameID = true
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		sp.requireLogin(b)
		sp.logout(b, saml.HTTPRedirectBinding)
		b.settle(t, nil)
		sp.requireLogout(b)
	})

	t.Run("ShouldIgnoreDestination", func(t *testing.T) {
		// SAMLBind §3.5.5.2.
		s, sp, b := setup(t, nil, map[string]any{"validate.authnrequest": true})
		request, err := sp.MakeAuthenticationRequest(context.Background(), "https://other.example.com/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
		require.NoError(t, err)

		sp.requestIDs = []string{request.ID}
		form, err := sp.PostForm(context.Background(), request, liveRelayState, "")
		require.NoError(t, err)

		_, values := liveFormFields(string(form))
		b.submit(t, sp.GetSSOBindingLocation(context.Background(), saml.HTTPPostBinding), values)
		b.settle(t, s.login(t))
		sp.requireLogin(b)
	})

	t.Run("ShouldSendAttributesByShortNameByDefault", func(t *testing.T) {
		s, sp, b := setup(t, map[string]any{"authproc": map[string]any{}}, nil)
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))

		assertion := sp.requireLogin(b)
		assertLiveAttribute(t, assertion, "mail", "alice@example.com")
		assert.Equal(t, "urn:oasis:names:tc:SAML:2.0:attrname-format:uri", assertion.AttributeStatements[0].Attributes[0].NameFormat)
	})

	t.Run("ShouldRefuseUnsignedRequest", func(t *testing.T) {
		s, sp, b := setup(t, nil, nil)
		sp.config().SendUnsignedAuthnRequests = true
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		assert.Nil(t, sp.assertion)
		assert.Equal(t, http.StatusInternalServerError, b.last.StatusCode)
	})

	t.Run("ShouldLogInUnsolicited", func(t *testing.T) {
		s, sp, b := setup(t, nil, nil)
		sp.config().AllowIDPInitiated = true
		b.get(t, s.base+"/module.php/saml/idp/singleSignOnService?"+url.Values{"spentityid": {sp.config().EntityID}, "RelayState": {"start"}}.Encode())
		b.settle(t, s.login(t))
		sp.requireLogin(b)
		assert.Equal(t, "start", sp.relayState)
	})

	t.Run("ShouldNotSignLogoutByDefault", func(t *testing.T) {
		// SAMLProf §4.4.3.5.
		s, sp, b := setup(t, map[string]any{"sign.logout": nil}, nil)
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		sp.requireLogin(b)
		sp.logout(b, saml.HTTPRedirectBinding)
		b.settle(t, nil)
		require.True(t, sp.answered, b.where())
		require.ErrorIs(t, sp.logoutErr, saml.ErrSignatureRequired)

		sp.config().AllowUnsignedLogoutResponse = true
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		sp.requireLogin(b)
		sp.logout(b, saml.HTTPRedirectBinding)
		b.settle(t, nil)
		sp.requireLogout(b)
	})

	t.Run("ShouldAcceptUnsignedLogoutByDefault", func(t *testing.T) {
		// SAMLCore §3.7.3.2.
		s, sp, b := setup(t, map[string]any{"validate.logout": nil}, nil)
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))

		request, err := sp.MakeSessionLogoutRequest(context.Background(), sp.GetSLOBindingLocation(context.Background(), saml.HTTPRedirectBinding), *sp.requireLogin(b).Subject.NameID, "any")
		require.NoError(t, err)

		target, err := sp.RedirectURL(context.Background(), request, "logout")
		require.NoError(t, err)

		sp.requestIDs = []string{request.ID}

		b.get(t, liveUnsigned(target))
		b.settle(t, nil)
		sp.requireLogout(b)
	})

	t.Run("ShouldLogOutAnyone", func(t *testing.T) {
		// SAMLCore §3.7.3.2.
		s, sp, b := setup(t, nil, nil)
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, s.login(t))
		sp.requireLogin(b).Subject.NameID.Value = "somebody-else"
		sp.logout(b, saml.HTTPRedirectBinding)
		b.settle(t, nil)
		sp.requireLogout(b)

		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		assert.Nil(t, sp.assertion)
	})
}

func TestInteropLiveSimpleSAMLphpIDPLogout(t *testing.T) {
	testCases := []struct {
		name            string
		haveBinding     string
		haveIDP         map[string]any
		expectedFail    bool
		expectedStatus  string
		expectedRefused error
	}{
		{name: "ShouldPropagateWithRedirect", haveBinding: saml.HTTPRedirectBinding},
		{name: "ShouldPropagateWithPost", haveBinding: saml.HTTPPostBinding},
		{name: "ShouldSendRedirectToSOAPEndpoint", haveBinding: saml.SOAPBinding},
		{name: "ShouldPropagateEncryptedNameID", haveBinding: saml.HTTPRedirectBinding, haveIDP: map[string]any{"nameid.encryption": true}},
		{name: "ShouldReportPartialLogout", haveBinding: saml.HTTPRedirectBinding, expectedFail: true, expectedStatus: saml.StatusPartialLogout},
		{
			// SAMLProf §4.4.4.1.
			name: "ShouldRefuseUnsigned", haveBinding: saml.HTTPRedirectBinding, haveIDP: map[string]any{"sign.logout": nil}, expectedRefused: saml.ErrSignatureRequired,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSimpleSAMLphp(t)
			maps.Copy(s.idp, tc.haveIDP)

			one, two := newLiveSP(t, "one", s.idpMetadata(t)), newLiveSP(t, "two", s.idpMetadata(t))
			one.config().LogoutBindings = []string{tc.haveBinding}

			s.addSP(t, one, nil)
			s.addSP(t, two, nil)

			b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.expectedFail && r.URL.Host == one.config().SloURL.Host && r.URL.Path == one.config().SloURL.Path {
					_, err := one.HandleLogoutRequest(w, r, func(*saml.LogoutRequest) error { return assert.AnError })
					assert.ErrorIs(t, err, assert.AnError)

					return
				}

				liveSPs(one, two).ServeHTTP(w, r)
			}))

			for _, sp := range []*liveSP{one, two} {
				sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
				b.settle(t, s.login(t))
				sp.requireLogin(b)
			}

			two.logout(b, saml.HTTPRedirectBinding)
			b.settle(t, nil)

			if tc.expectedRefused != nil {
				require.ErrorIs(t, one.logoutErr, tc.expectedRefused)
				assert.False(t, two.answered)

				return
			}

			if tc.expectedStatus == saml.StatusPartialLogout {
				require.ErrorIs(t, two.logoutErr, saml.ErrPartialLogout)
			} else {
				two.requireLogout(b)
			}

			status := simpleSAMLphpLogoutStatus(t, b)
			require.Equal(t, saml.StatusSuccess, status.StatusCode.Value)

			if tc.expectedStatus != "" {
				require.NotNil(t, status.StatusCode.StatusCode)
				assert.Equal(t, tc.expectedStatus, status.StatusCode.StatusCode.Value)

				return
			}

			assert.Nil(t, status.StatusCode.StatusCode)
			require.NoError(t, one.logoutErr, liveError(one.logoutErr))
			require.Len(t, one.ended, 1)
			assert.Equal(t, one.assertion.Subject.NameID.Value, one.ended[0].NameID.Value)
		})
	}
}

func TestInteropLiveSimpleSAMLphpIDPInitiatedLogout(t *testing.T) {
	s := newSimpleSAMLphp(t)
	sp := newLiveSP(t, "sp", s.idpMetadata(t))
	s.addSP(t, sp, nil)

	b := newLiveBrowser(liveSPs(sp))
	sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
	b.settle(t, s.login(t))
	sp.requireLogin(b)

	b.get(t, s.base+"/module.php/saml/idp/singleLogout?ReturnTo="+url.QueryEscape(s.base+"/interop.php?show=users"))
	b.settle(t, nil)
	require.NoError(t, sp.logoutErr, liveError(sp.logoutErr))
	require.Len(t, sp.ended, 1)
	assert.Contains(t, b.body, `"authenticated":false`)
}

func TestInteropLiveSimpleSAMLphpSP(t *testing.T) {
	post := func(location string) []map[string]any {
		return []map[string]any{{"Binding": saml.HTTPPostBinding, "Location": "https://idp.example.com/saml/" + location}}
	}

	artifact := func(t *testing.T, idp *liveIDP) {
		idp.config.ArtifactResolutionURL = mustParseURL(liveBackChannel(t, idp) + "/saml/artifact")
	}

	issue := func(issuance samlidp.ServiceProviderIssuance) func(*testing.T, *liveIDP) {
		return func(_ *testing.T, idp *liveIDP) {
			idp.config.IssuancePolicy = samlidp.DefaultIssuancePolicy{ServiceProviders: map[string]samlidp.ServiceProviderIssuance{simpleSAMLphpEntityID + ":sp": issuance}}
		}
	}

	testCases := []struct {
		name              string
		haveSource        map[string]any
		haveRemote        map[string]any
		haveOptions       string
		haveConfigure     func(t *testing.T, idp *liveIDP)
		expectedFormat    saml.NameIDFormat
		expectedRefused   string
		expectedFailure   string
		expectedLong      bool
		expectedLogoutErr string
	}{
		{name: "ShouldLogInWithRedirect"},
		{name: "ShouldLogInWithPost", haveRemote: map[string]any{"SingleSignOnService": post("sso"), "SingleLogoutService": post("slo")}},
		{name: "ShouldGetEmail", haveSource: map[string]any{"NameIDPolicy": map[string]any{"Format": string(saml.EmailAddressNameIDFormat), "AllowCreate": true}}, expectedFormat: saml.EmailAddressNameIDFormat},
		{name: "ShouldGetPersistent", haveSource: map[string]any{"NameIDPolicy": map[string]any{"Format": string(saml.PersistentNameIDFormat), "AllowCreate": true}}, expectedFormat: saml.PersistentNameIDFormat},
		{name: "ShouldGetTransient", haveSource: map[string]any{"NameIDPolicy": map[string]any{"Format": string(saml.TransientNameIDFormat)}}, expectedFormat: saml.TransientNameIDFormat},
		{name: "ShouldGetUnspecified", haveSource: map[string]any{"NameIDPolicy": map[string]any{"Format": string(saml.UnspecifiedNameIDFormat)}}},
		{name: "ShouldSendNoNameIDPolicy", haveSource: map[string]any{"NameIDPolicy": []any{}}},
		{name: "ShouldGetEncryptedNameID", haveSource: map[string]any{"nameid.encryption": true, "NameIDPolicy": map[string]any{"Format": string(saml.EncryptedNameIDFormat), "AllowCreate": true}}, haveConfigure: func(t *testing.T, idp *liveIDP) {
			key, certificate := interopKey(t, "idp-rsa")
			idp.config.EncryptionKey, idp.config.EncryptionCertificate = key, certificate
		}},
		{name: "ShouldRequireEncryptedAssertion", haveSource: map[string]any{"assertion.encryption": true}},
		{name: "ShouldWantAssertionsSigned", haveSource: map[string]any{"WantAssertionsSigned": true}},
		{name: "ShouldAcceptRSASHA512", haveSource: map[string]any{"signature.algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"}},
		{name: "ShouldRefuseRSASHA1", haveSource: map[string]any{"signature.algorithm": "http://www.w3.org/2000/09/xmldsig#rsa-sha1"}, expectedRefused: "rsa-sha1"},
		{name: "ShouldForceAuthn", haveOptions: `{"ForceAuthn": true}`},
		{name: "ShouldRequestAuthnContext", haveSource: map[string]any{"AuthnContextClassRef": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"}},
		{name: "ShouldSendScoping", haveSource: map[string]any{"ProxyCount": 2, "IDPList": []string{"https://idp.example.com/saml/metadata"}}},
		{name: "ShouldSendACSIndex", haveSource: map[string]any{"AssertionConsumerServiceIndex": 0}},
		{name: "ShouldUseArtifactByIndex", haveSource: map[string]any{"AssertionConsumerServiceIndex": 1}, haveConfigure: artifact},
		{name: "ShouldFailWithArtifactProtocolBinding", haveSource: map[string]any{"ProtocolBinding": saml.HTTPArtifactBinding}, haveConfigure: artifact, expectedFailure: "Could not find a supported SingleSignOnService endpoint"},
		{name: "ShouldSendPassive", haveOptions: `{"isPassive": true}`, haveConfigure: func(_ *testing.T, idp *liveIDP) { idp.sessions.session = nil }, expectedFailure: "NoPassive"},
		{
			// SAMLBind §3.4.3.
			name: "ShouldSendLongRelayState", haveOptions: `{"ReturnTo": "RETURN"}`, expectedLong: true,
		},
		{name: "ShouldAcceptOnlyResponseSigned", haveConfigure: issue(samlidp.ServiceProviderIssuance{Sign: saml.SignResponse})},
		{name: "ShouldAcceptOnlyAssertionSigned", haveConfigure: issue(samlidp.ServiceProviderIssuance{Sign: saml.SignAssertion})},
		{name: "ShouldDecryptCBC", haveConfigure: issue(samlidp.ServiceProviderIssuance{ContentEncryptionMethod: "http://www.w3.org/2001/04/xmlenc#aes256-cbc"})},
		{name: "ShouldDecryptGCM", haveConfigure: issue(samlidp.ServiceProviderIssuance{ContentEncryptionMethod: "http://www.w3.org/2009/xmlenc11#aes256-gcm"})},
		{name: "ShouldFailWithECDSA", expectedFailure: "Unable to validate certificate signature", haveConfigure: func(t *testing.T, idp *liveIDP) {
			key, certificate := interopKey(t, "idp-ec")
			idp.config.SigningKeys = []saml.SigningKey{{ID: "ec", Signer: key, Certificate: certificate}}
		}},
		{
			// SAMLProf §4.4.3.1.
			name: "ShouldNotSignByDefault", haveSource: map[string]any{"sign.authnrequest": nil, "sign.logout": nil}, expectedLogoutErr: "request is not signed",
		},
		{name: "ShouldAllowUnsignedLogout", haveSource: map[string]any{"sign.logout": nil}, haveConfigure: func(_ *testing.T, idp *liveIDP) {
			idp.config.UnsignedLogoutPolicy = samlidp.UnsignedLogoutServiceProviders{simpleSAMLphpEntityID + ":sp"}
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSimpleSAMLphp(t)
			idp := newLiveIDP(t, "alice")

			if tc.haveConfigure != nil {
				tc.haveConfigure(t, idp)
			}

			s.addIDP(t, idp, tc.haveSource, tc.haveRemote)

			options := strings.ReplaceAll(cmp.Or(tc.haveOptions, "{}"), "RETURN", s.base+"/interop.php?show=sp&page="+strings.Repeat("a", 80))

			var relayState string

			b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/saml/sso" {
					relayState = r.FormValue("RelayState")
				}

				idp.ServeHTTP(w, r)
			}))
			b.get(t, s.base+"/interop.php?"+url.Values{"login": {"sp"}, "options": {options}}.Encode())
			b.settle(t, nil)

			if tc.expectedFailure != "" {
				require.Contains(t, b.body, tc.expectedFailure, b.where())

				return
			}

			if tc.expectedRefused != "" {
				require.Contains(t, strings.Join(idp.errs, "\n"), tc.expectedRefused)

				return
			}

			require.Empty(t, idp.errs)
			assert.Equal(t, tc.expectedLong, len(relayState) > saml.MaxRelayStateLength)

			var user simpleSAMLphpUser

			require.NoError(t, json.Unmarshal([]byte(b.body), &user), b.where())
			assert.True(t, user.Authenticated)
			assert.Equal(t, []string{"alice@example.com"}, user.Attributes[saml.MailAttributeName])

			if tc.expectedFormat != "" {
				assert.Equal(t, string(tc.expectedFormat), user.Format)
			}

			b.get(t, s.base+"/interop.php?logout=sp")
			b.settle(t, nil)

			if tc.expectedLogoutErr != "" {
				require.Contains(t, idp.errs[0], tc.expectedLogoutErr)
				assert.Zero(t, idp.sessions.terminated)

				return
			}

			require.Empty(t, idp.errs)
			assert.Equal(t, 1, idp.sessions.terminated)
			assert.Contains(t, b.body, `"authenticated":false,"logout":{"Code":"`+saml.StatusSuccess+`"`)
		})
	}
}

func TestInteropLiveSimpleSAMLphpSPArtifactTLS(t *testing.T) {
	testCases := []struct {
		name     string
		publish  string
		expected string
	}{
		{name: "ShouldTrustAuthorityInMetadata", publish: "authority", expected: `"authenticated":true`},
		{name: "ShouldNotTrustServerInMetadata", publish: "server", expected: "Unhandled exception"},
		{name: "ShouldNotTrustOthers", expected: "Unhandled exception"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSimpleSAMLphp(t)
			idp := newLiveIDP(t, "alice")
			plain := mustParseURL(liveBackChannel(t, idp))
			location, keys := simpleSAMLphpBackChannelTLS(t, idp, plain.Hostname())
			idp.config.ArtifactResolutionURL = mustParseURL(location + "/saml/artifact")

			for _, key := range keys {
				if key.ID == tc.publish {
					idp.config.SigningKeys = append(idp.config.SigningKeys, key)
				}
			}

			s.addIDP(t, idp, map[string]any{"AssertionConsumerServiceIndex": 1}, nil)

			b := newLiveBrowser(idp)
			b.get(t, s.base+"/interop.php?login=sp")
			b.settle(t, nil)
			assert.Contains(t, b.body, tc.expected, b.where())
		})
	}
}

func TestInteropLiveSimpleSAMLphpSPLogout(t *testing.T) {
	testCases := []struct {
		name     string
		source   map[string]any
		unsigned bool
		expected saml.LogoutOutcome
	}{
		{name: "ShouldLogOutWithRedirect", expected: saml.LogoutOutcomeSuccess},
		{name: "ShouldLogOutWithPost", source: map[string]any{"SingleLogoutServiceBinding": []string{saml.HTTPPostBinding}}, expected: saml.LogoutOutcomeSuccess},
		{name: "ShouldLogOutWithSOAP", source: map[string]any{"SingleLogoutServiceBinding": []string{saml.SOAPBinding}}, expected: saml.LogoutOutcomeSuccess},
		{
			// SAMLProf §4.4.3.4.
			name: "ShouldNotSignByDefault", source: map[string]any{"sign.logout": nil}, expected: saml.LogoutOutcomeFailed,
		},
		{
			// SAMLCore §3.7.3.1.
			name: "ShouldAcceptUnsignedByDefault", source: map[string]any{"validate.logout": nil}, unsigned: true, expected: saml.LogoutOutcomeSuccess,
		},
		{name: "ShouldRefuseUnsignedWithSetting", unsigned: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSimpleSAMLphp(t)
			idp := newLiveIDP(t, "alice")
			s.addIDP(t, idp, tc.source, nil)

			var handler http.Handler = idp
			if tc.unsigned {
				handler = liveUnsign(idp)
			}

			b := newLiveBrowser(handler)
			b.get(t, s.base+"/interop.php?login=sp")
			b.settle(t, nil)
			require.Contains(t, b.body, `"authenticated":true`)

			b.get(t, "https://idp.example.com/start-logout")
			b.settle(t, nil)

			if tc.expected == "" {
				assert.Contains(t, b.last.Request.URL.String(), s.base+"/module.php/saml/sp/saml2-logout.php/sp?")
				assert.Contains(t, b.body, "no signature found on message")
				assert.Nil(t, idp.sessions.result)
				b.get(t, s.base+"/interop.php?show=sp")
				assert.Contains(t, b.body, `"authenticated":true`)

				return
			}

			require.NotNil(t, idp.sessions.result, b.where())
			require.Len(t, idp.sessions.result.Participants, 1)
			assert.Equal(t, tc.expected, idp.sessions.result.Participants[0].Outcome, idp.errs)

			b.get(t, s.base+"/interop.php?show=sp")
			assert.Contains(t, b.body, `"authenticated":false`)
		})
	}
}

func TestInteropLiveSimpleSAMLphpSPUnsolicited(t *testing.T) {
	s := newSimpleSAMLphp(t)
	idp := newLiveIDP(t, "alice")
	s.addIDP(t, idp, nil, nil)

	b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idp.ServeIDPInitiated(w, r, samlidp.IDPInitiatedRequest{ServiceProviderID: idp.sp.EntityID, RelayState: s.base + "/interop.php?show=sp"})
	}))
	b.get(t, "https://idp.example.com/start")
	b.settle(t, nil)
	require.Empty(t, idp.errs)
	assert.Contains(t, b.body, `"authenticated":true`)
}

func simpleSAMLphpBackChannelTLS(t *testing.T, handler http.Handler, host string) (location string, keys []saml.SigningKey) {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}

	for _, id := range []string{"authority", "server"} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		parent := saml.SigningKey{Signer: key, Certificate: template}

		if len(keys) != 0 {
			parent = keys[0]
			template = &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: id}, NotBefore: template.NotBefore, NotAfter: template.NotAfter,
				IPAddresses: []net.IP{net.ParseIP(host)}, KeyUsage: x509.KeyUsageDigitalSignature,
			}
		}

		der, err := x509.CreateCertificate(rand.Reader, template, parent.Certificate, key.Public(), parent.Signer)
		require.NoError(t, err)

		certificate, err := x509.ParseCertificate(der)
		require.NoError(t, err)

		keys = append(keys, saml.SigningKey{ID: id, Signer: key, Certificate: certificate, PublishOnly: true})
	}

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(host, "0"))
	require.NoError(t, err)

	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{
		Certificate: [][]byte{keys[1].Certificate.Raw, keys[0].Certificate.Raw}, PrivateKey: keys[1].Signer,
	}}}
	server.StartTLS()
	t.Cleanup(server.Close)

	return server.URL, keys
}

func simpleSAMLphpLogoutStatus(t *testing.T, b *liveBrowser) saml.Status {
	t.Helper()

	message, err := base64.StdEncoding.DecodeString(b.last.Request.URL.Query().Get("SAMLResponse"))
	require.NoError(t, err)

	message, err = io.ReadAll(flate.NewReader(bytes.NewReader(message)))
	require.NoError(t, err)

	var response saml.LogoutResponse

	require.NoError(t, xml.Unmarshal(message, &response))

	return response.Status
}

type simpleSAMLphpUser struct {
	Authenticated bool                `json:"authenticated"`
	Attributes    map[string][]string `json:"attributes"`
	NameID        string              `json:"nameID"`
	Format        string              `json:"format"`
}

type simpleSAMLphp struct {
	*liveAPI

	config, idp, idps, sps, sources map[string]any
}

func newSimpleSAMLphp(t *testing.T) *simpleSAMLphp {
	t.Helper()

	s := &simpleSAMLphp{
		liveAPI: &liveAPI{base: liveServer(t, "SAML_INTEROP_SIMPLESAMLPHP") + "/simplesaml"},
		config:  map[string]any{},
		idps:    map[string]any{},
		sps:     map[string]any{},
		sources: map[string]any{"users": map[string]any{"0": "exampleauth:UserPass", "users": map[string]any{"alice:alice": map[string]any{
			"uid": "alice", "mail": "alice@example.com", "cn": "Alice Example", "givenName": "Alice", "sn": "Example",
		}}}},
	}

	s.config["baseurlpath"] = s.base + "/"
	s.idp = map[string]any{
		"host": "__DEFAULT__", "auth": "users", "privatekey": "idp-signing-rsa.key", "certificate": "idp-signing-rsa.crt",
		"sign.logout": true, "validate.logout": true,
		"SingleSignOnServiceBinding": []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
		"SingleLogoutServiceBinding": []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
		"authproc": map[string]any{
			"10": map[string]any{"class": "saml:AttributeNameID", "identifyingAttribute": "mail", "Format": string(saml.EmailAddressNameIDFormat)},
			"11": map[string]any{"class": "saml:AttributeNameID", "identifyingAttribute": "uid", "Format": string(saml.UnspecifiedNameIDFormat)},
			"12": map[string]any{"class": "saml:PersistentNameID", "identifyingAttribute": "uid"},
			"13": map[string]any{"class": "saml:TransientNameID"},
			"90": map[string]any{"class": "core:AttributeMap", "0": "name2oid"},
		},
	}

	return s
}

func (s *simpleSAMLphp) apply(t *testing.T) {
	t.Helper()

	cert := map[string]string{}
	for _, name := range []string{"idp-signing-rsa.key", "idp-signing-rsa.crt", "sp-rsa.key", "sp-rsa.crt"} {
		cert[name] = interopKeyPEM(t, name)
	}

	s.json(t, http.MethodPost, "/interop.php", map[string]any{
		"cert": cert, "config": s.config, "authsources": s.sources, "saml20-idp-hosted": map[string]any{simpleSAMLphpEntityID: s.idp},
		"saml20-idp-remote": s.idps, "saml20-sp-remote": s.sps,
	}, nil)
}

func (s *simpleSAMLphp) convert(t *testing.T, set string, metadata []byte, change map[string]any) map[string]any {
	t.Helper()

	var converted map[string]any

	require.NoError(t, json.Unmarshal(s.call(t, http.MethodPost, "/interop.php?convert="+set, "application/xml", metadata), &converted))
	maps.Copy(converted, change)

	return converted
}

func (s *simpleSAMLphp) idpMetadata(t *testing.T) *saml.EntityDescriptor {
	t.Helper()

	artifact := s.idp["saml20.sendartifact"]
	delete(s.idp, "saml20.sendartifact")
	s.apply(t)

	descriptor := liveMetadata(t, liveGet(t, s.base+"/module.php/saml/idp/metadata"))

	if artifact != nil {
		s.idp["saml20.sendartifact"] = artifact
		descriptor.IDPSSODescriptors[0].ArtifactResolutionServices = []saml.IndexedEndpoint{{
			Binding: saml.SOAPBinding, Location: s.base + "/module.php/saml/idp/artifactResolutionService",
		}}
	}

	return descriptor
}

func (s *simpleSAMLphp) addSP(t *testing.T, sp *liveSP, change map[string]any) {
	t.Helper()

	s.sps[sp.config().EntityID] = s.convert(t, "saml20-sp-remote", sp.metadata(), change)
	s.apply(t)
}

func (s *simpleSAMLphp) login(t *testing.T) func(b *liveBrowser) bool {
	return func(b *liveBrowser) bool {
		action, values := liveFormFields(b.body)
		if !values.Has("password") {
			return false
		}

		values.Set("username", "alice")
		values.Set("password", "alice")
		b.submit(t, action, values)

		return true
	}
}

func (s *simpleSAMLphp) addIDP(t *testing.T, idp *liveIDP, source, remote map[string]any) {
	t.Helper()
	s.apply(t)

	entityID := "https://idp.example.com/saml/metadata"
	s.idps[entityID] = s.convert(t, "saml20-idp-remote", idp.metadata(), remote)
	configured := map[string]any{
		"0": "saml:SP", "entityID": simpleSAMLphpEntityID + ":sp", "idp": entityID, "privatekey": "sp-rsa.key", "certificate": "sp-rsa.crt",
		"sign.authnrequest": true, "sign.logout": true, "validate.logout": true,
		"name": map[string]any{"en": "Interop"}, "attributes": []string{saml.MailAttributeName},
	}
	maps.Copy(configured, source)
	s.sources["sp"] = configured
	s.apply(t)

	metadata := liveGet(t, s.base+"/module.php/saml/sp/metadata/sp")
	liveCapture(t, "sp-metadata.xml", metadata)

	var err error

	idp.sp, err = samlidp.ParseServiceProviderMetadata(metadata)
	require.NoError(t, err)
}
