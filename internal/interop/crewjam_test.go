// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package interop

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestInteropLiveCrewjamIDP(t *testing.T) {
	testCases := []struct {
		name     string
		settings map[string]any
		have     func(sp *liveSP)
		binding  string
		response string
		logout   string
		signed   []string
		format   saml.NameIDFormat
		expected string
	}{
		{name: "ShouldLogInWithRedirect"},
		{name: "ShouldLogInWithPost", binding: saml.HTTPPostBinding, logout: saml.HTTPPostBinding},
		{name: "ShouldLogInWithArtifact", response: saml.HTTPArtifactBinding, signed: []string{}},
		{name: "ShouldLogInWithArtifactForm", response: saml.HTTPArtifactBinding, settings: map[string]any{"artifact_form": true}, signed: []string{}},
		{name: "ShouldAcceptOnlyResponseSigned", settings: map[string]any{"response_signing": "response"}, signed: []string{"Response"}},
		{name: "ShouldAcceptOnlyAssertionSigned", settings: map[string]any{"response_signing": "assertion", "encryption": "off"}, signed: []string{"Assertion"}},
		{name: "ShouldAcceptRSASHA384", settings: map[string]any{"signature_method": "sha384"}},
		{name: "ShouldAcceptRSASHA512", settings: map[string]any{"signature_method": "sha512"}},
		{name: "ShouldAcceptPlaintext", settings: map[string]any{"encryption": "off"}, signed: []string{"Response", "Assertion"}},
		{name: "ShouldDecryptAES256GCM", settings: map[string]any{"encryption": "gcm"}},
		{name: "ShouldDecryptAES128GCM", settings: map[string]any{"encryption": "gcm128"}},
		{name: "ShouldDecryptAES256CBC", settings: map[string]any{"encryption": "cbc256"}},
		{name: "ShouldDecryptAES128CBC", settings: map[string]any{"encryption": "cbc"}},
		{
			// SAMLCore §6.2 with errata E93.
			name: "ShouldRefuseCBCUnsigned", settings: map[string]any{"encryption": "cbc", "response_signing": "assertion"}, expected: "GCM",
		},
		{name: "ShouldRequireSignedRequests", settings: map[string]any{"require_signed_requests": true}},
		{name: "ShouldGetEmail", format: saml.EmailAddressNameIDFormat},
		{name: "ShouldGetPersistent", format: saml.PersistentNameIDFormat},
		{name: "ShouldGetTransient", format: saml.TransientNameIDFormat},
		{name: "ShouldUseACSByIndex", have: func(sp *liveSP) { sp.config().RequestAcsByIndex = true }},
		{name: "ShouldSignWithECDSA", have: func(sp *liveSP) {
			sp.config().EncryptionCertificate, sp.config().EncryptionKey = sp.config().Certificate, sp.config().Key
			sp.config().Key, sp.config().Certificate = interopKey(sp.t, "sp-ec")
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := newCrewjam(t, "idps", tc.settings)
			sp := c.newSP(t, "sp", tc.have)
			sp.config().AuthnNameIDFormat = tc.format

			b := newLiveBrowser(sp)
			sp.login(b, cmp.Or(tc.binding, saml.HTTPRedirectBinding), cmp.Or(tc.response, saml.HTTPPostBinding), nil)
			b.settle(t, crewjamLogin(t, nil))

			if tc.expected != "" {
				require.Contains(t, liveError(sp.err), tc.expected)

				return
			}

			assertion := sp.requireLogin(b)
			assert.Equal(t, liveRelayState, sp.relayState)
			assertLiveAttribute(t, assertion, saml.MailAttributeName, "alice@example.com")

			if len(tc.signed) != 0 {
				assert.Equal(t, tc.signed, liveSigned(t, sp.message))
			}

			if tc.format != "" {
				assert.Equal(t, string(tc.format), assertion.Subject.NameID.Format)
			}

			sp.logout(b, cmp.Or(tc.logout, saml.HTTPRedirectBinding))
			b.settle(t, nil)
			sp.requireLogout(b)
		})
	}
}

func TestInteropLiveCrewjamIDPProfiles(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		settings map[string]any
		format   saml.NameIDFormat
		mail     string
		expected string
	}{
		{name: "ShouldLogInLikeOkta", have: "okta", format: saml.UnspecifiedNameIDFormat, mail: "email"},
		{name: "ShouldLogInLikeShibboleth", have: "shibboleth", format: saml.TransientNameIDFormat, mail: saml.MailAttributeName},
		{
			// SAMLCore §6.2 with errata E93.
			name: "ShouldRefuseEntraIDEncrypted", have: "entra", expected: "GCM",
		},
		{name: "ShouldLogInLikeEntraIDSigned", have: "entra", settings: map[string]any{"response_signing": "both"}, format: saml.EmailAddressNameIDFormat, mail: crewjamEntraMail},
		{name: "ShouldLogInLikeEntraID", have: "entra", settings: map[string]any{"encryption": "off"}, format: saml.EmailAddressNameIDFormat, mail: crewjamEntraMail},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := newCrewjam(t, "idps", map[string]any{"profile": tc.have})
			c.change(t, tc.settings)

			sp := c.newSP(t, "sp", nil)
			b := newLiveBrowser(sp)
			sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
			b.settle(t, crewjamLogin(t, nil))

			if tc.expected != "" {
				require.Contains(t, liveError(sp.err), tc.expected)

				return
			}

			assertion := sp.requireLogin(b)
			assert.Equal(t, string(tc.format), assertion.Subject.NameID.Format)
			assert.Contains(t, crewjamAttribute(assertion, tc.mail), "alice@")
			// SAMLCore §2.7.2.
			assert.Equal(t, tc.have == "entra", assertion.ID == assertion.AuthnStatements[0].SessionIndex)

			sp.logout(b, saml.HTTPRedirectBinding)
			b.settle(t, nil)
			sp.requireLogout(b)
		})
	}
}

func TestInteropLiveCrewjamIDPRequests(t *testing.T) {
	yes := true

	setup := func(t *testing.T, settings map[string]any, have func(sp *liveSP)) (*crewjam, *liveSP, *liveBrowser) {
		c := newCrewjam(t, "idps", settings)
		sp := c.newSP(t, "sp", have)

		return c, sp, newLiveBrowser(sp)
	}

	login := func(sp *liveSP, b *liveBrowser, change func(request *saml.AuthnRequest), choice url.Values) {
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, change)
		b.settle(sp.t, crewjamLogin(sp.t, choice))
	}

	requireStatus := func(t *testing.T, sp *liveSP, b *liveBrowser, top, second string) {
		var status *saml.StatusError

		require.ErrorAs(t, sp.err, &status, b.where())
		assert.Equal(t, top, status.TopLevelField)
		assert.Equal(t, second, status.SecondLevelField)
	}

	t.Run("ShouldAnswerPassiveWithNoPassive", func(t *testing.T) {
		_, sp, b := setup(t, nil, nil)
		login(sp, b, func(request *saml.AuthnRequest) { request.IsPassive = &yes }, nil)
		requireStatus(t, sp, b, saml.StatusResponder, saml.StatusNoPassive)
	})

	t.Run("ShouldAnswerPassiveFromSession", func(t *testing.T) {
		_, sp, b := setup(t, nil, nil)
		login(sp, b, nil, nil)
		index := sp.requireLogin(b).AuthnStatements[0].SessionIndex

		login(sp, b, func(request *saml.AuthnRequest) { request.IsPassive = &yes }, nil)
		assert.Equal(t, index, sp.requireLogin(b).AuthnStatements[0].SessionIndex)
	})

	t.Run("ShouldAuthenticateAgain", func(t *testing.T) {
		_, sp, b := setup(t, nil, func(sp *liveSP) { sp.config().ForceAuthn = &yes })
		login(sp, b, nil, nil)
		index := sp.requireLogin(b).AuthnStatements[0].SessionIndex

		login(sp, b, nil, nil)
		assert.NotEqual(t, index, sp.requireLogin(b).AuthnStatements[0].SessionIndex)
	})

	t.Run("ShouldGetRequestedAuthnContext", func(t *testing.T) {
		// SAMLCore §3.3.2.2.1.
		_, sp, b := setup(t, nil, func(sp *liveSP) {
			sp.config().RequestedAuthnContext = &saml.RequestedAuthnContext{Comparison: "exact", AuthnContextClassRefs: []string{crewjamX509}}
		})
		login(sp, b, nil, url.Values{"authn_context": {crewjamX509}})
		sp.requireLogin(b)

		sp.config().RequestedAuthnContext.AuthnContextClassRefs = []string{crewjamKerberos}
		login(sp, b, nil, nil)
		requireStatus(t, sp, b, saml.StatusResponder, saml.StatusNoAuthnContext)
	})

	t.Run("ShouldGetEncryptedNameID", func(t *testing.T) {
		// SAMLCore §3.4.1.1.
		_, sp, b := setup(t, map[string]any{"encryption": "gcm"}, func(sp *liveSP) { sp.config().EncryptNameID = true })
		login(sp, b, nil, nil)

		nameID := *sp.requireLogin(b).Subject.NameID
		assert.Equal(t, "alice@example.com", nameID.Value)

		_, err := sp.MakeSessionLogoutRequest(context.Background(), sp.GetSLOBindingLocation(context.Background(), saml.HTTPRedirectBinding), nameID)
		require.ErrorContains(t, err, "has no encryption key")
	})

	t.Run("ShouldGetSameIdentifiersAsOthers", func(t *testing.T) {
		// SAMLCore §8.3.7 and §2.7.2.
		c := newCrewjam(t, "idps", nil)
		persistent := func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.PersistentNameIDFormat }
		one, two := c.newSP(t, "one", persistent), c.newSP(t, "two", persistent)

		b := newLiveBrowser(liveSPs(one, two))
		login(one, b, nil, nil)
		login(two, b, nil, nil)
		assert.Equal(t, "alice@example.com", one.requireLogin(b).Subject.NameID.Value)
		assert.Equal(t, "alice@example.com", two.requireLogin(b).Subject.NameID.Value)
		assert.Equal(t, one.assertion.AuthnStatements[0].SessionIndex, two.assertion.AuthnStatements[0].SessionIndex)
	})

	t.Run("ShouldGetShortTransient", func(t *testing.T) {
		// SAMLCore §8.3.8 and §1.3.4.
		_, sp, b := setup(t, nil, func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.TransientNameIDFormat })
		login(sp, b, nil, nil)
		assert.LessOrEqual(t, len(sp.requireLogin(b).Subject.NameID.Value), 16)
	})

	t.Run("ShouldRefuseOtherNameIDFormat", func(t *testing.T) {
		// SAMLCore §3.4.1.1.
		_, sp, b := setup(t, nil, func(sp *liveSP) {
			sp.config().AuthnNameIDFormat = saml.PersistentNameIDFormat
		})
		login(sp, b, nil, url.Values{"nameid_format": {"user"}})
		requireStatus(t, sp, b, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)
	})

	t.Run("ShouldAssertUnknownNameIDFormat", func(t *testing.T) {
		// SAMLCore §8.3.3.
		_, sp, b := setup(t, nil, func(sp *liveSP) {
			sp.config().AuthnNameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName"
		})
		login(sp, b, nil, nil)
		assert.Equal(t, "alice@example.com", sp.requireLogin(b).Subject.NameID.Value)
	})

	t.Run("ShouldAnswerWithError", func(t *testing.T) {
		_, sp, b := setup(t, nil, nil)
		login(sp, b, nil, url.Values{"action": {"error"}, "error_status": {"RequestDenied"}, "status_message": {"no"}})
		requireStatus(t, sp, b, saml.StatusResponder, saml.StatusRequestDenied)
	})

	t.Run("ShouldLimitSession", func(t *testing.T) {
		_, sp, b := setup(t, nil, nil)
		login(sp, b, nil, url.Values{"session_hours": {"2"}})

		until := sp.requireLogin(b).AuthnStatements[0].SessionNotOnOrAfter
		require.NotNil(t, until)
		assert.WithinDuration(t, time.Now().Add(2*time.Hour), until.Time, time.Minute)
	})

	t.Run("ShouldLogInUnsolicited", func(t *testing.T) {
		c, sp, b := setup(t, nil, func(sp *liveSP) { sp.config().AllowIDPInitiated = true })
		b.submit(t, c.ManageURL+"/initiate", url.Values{"entity_id": {sp.config().EntityID}, "relay_state": {"start"}})
		b.settle(t, crewjamLogin(t, nil))
		sp.requireLogin(b)
		assert.Equal(t, "start", sp.relayState)
	})

	t.Run("ShouldAcceptUnsignedRequestByDefault", func(t *testing.T) {
		_, sp, b := setup(t, nil, func(sp *liveSP) { sp.config().SendUnsignedAuthnRequests = true })
		login(sp, b, nil, nil)
		sp.requireLogin(b)
	})

	refused := []struct {
		name     string
		settings map[string]any
		have     func(sp *liveSP)
		change   func(request *saml.AuthnRequest)
		expected string
	}{
		{name: "ShouldRefuseUnsignedRequest", settings: map[string]any{"require_signed_requests": true}, have: func(sp *liveSP) { sp.config().SendUnsignedAuthnRequests = true }, expected: "sign"},
		{
			// SAMLBind §3.4.5.2.
			name: "ShouldRefuseOtherDestination", change: func(request *saml.AuthnRequest) { request.Destination = "https://other.example.com/sso" }, expected: "expected destination to be",
		},
		{name: "ShouldRefuseOtherACS", change: func(request *saml.AuthnRequest) {
			request.AssertionConsumerServiceURL = "https://other.example.com/acs"
		}, expected: "ssertion"},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			_, sp, b := setup(t, tc.settings, tc.have)
			request, err := sp.MakeAuthenticationRequest(context.Background(), sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
			require.NoError(t, err)

			target := mustParseURL(request.Destination)

			if tc.change != nil {
				tc.change(request)
			}

			sent, err := sp.RedirectURL(context.Background(), request, liveRelayState)
			require.NoError(t, err)

			target.RawQuery = sent.RawQuery
			b.get(t, target.String())
			assert.Equal(t, http.StatusBadRequest, b.last.StatusCode)
			assert.Contains(t, b.body, tc.expected, b.where())
		})
	}
}

func TestInteropLiveCrewjamIDPLogout(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		settings map[string]any
		encrypt  bool
		fail     bool
		started  bool
	}{
		{name: "ShouldPropagateWithRedirect", have: saml.HTTPRedirectBinding},
		{name: "ShouldPropagateWithPost", have: saml.HTTPPostBinding},
		{name: "ShouldPropagateWithSOAP", have: saml.SOAPBinding, settings: map[string]any{"back_channel_logout": true}},
		{name: "ShouldPropagateEncryptedNameID", have: saml.HTTPPostBinding, encrypt: true},
		{
			// SAMLCore §3.7.3.2.
			name: "ShouldReportPartialLogout", have: saml.HTTPRedirectBinding, fail: true,
		},
		{name: "ShouldStart", have: saml.HTTPRedirectBinding, started: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := newCrewjam(t, "idps", tc.settings)
			one := c.newSP(t, "one", func(sp *liveSP) {
				sp.config().LogoutBindings, sp.config().EncryptNameID = []string{tc.have}, tc.encrypt

				if tc.have == saml.SOAPBinding {
					sp.config().SloURL = mustParseURL(liveBackChannel(t, sp) + "/slo")
				}
			})
			two := c.newSP(t, "two", nil)

			b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.fail && r.URL.Host == one.config().SloURL.Host && r.URL.Path == one.config().SloURL.Path {
					_, err := one.HandleLogoutRequest(w, r, func(*saml.LogoutRequest) error { return assert.AnError })
					assert.ErrorIs(t, err, assert.AnError)

					return
				}

				liveSPs(one, two).ServeHTTP(w, r)
			}))

			for _, sp := range []*liveSP{one, two} {
				sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
				b.settle(t, crewjamLogin(t, nil))
				sp.requireLogin(b)
			}

			if tc.started {
				b.submit(t, c.base()+"/logout", nil)
				b.settle(t, nil)
				assert.Contains(t, b.body, "Logged out of 2 of 2")
				require.Len(t, two.ended, 1)
			} else {
				two.logout(b, saml.HTTPRedirectBinding)
				b.settle(t, nil)

				if tc.fail {
					require.ErrorIs(t, two.logoutErr, saml.ErrPartialLogout)

					return
				}

				two.requireLogout(b)
			}

			require.NoError(t, one.logoutErr, liveError(one.logoutErr))
			require.Len(t, one.ended, 1)
			assert.Equal(t, one.assertion.Subject.NameID.Value, one.ended[0].NameID.Value)
		})
	}

	t.Run("ShouldRefuseUnsigned", func(t *testing.T) {
		// SAMLCore §3.7.3.2.
		c := newCrewjam(t, "idps", nil)
		sp := c.newSP(t, "sp", nil)
		b := newLiveBrowser(sp)
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, crewjamLogin(t, nil))

		request, err := sp.MakeSessionLogoutRequest(context.Background(), sp.GetSLOBindingLocation(context.Background(), saml.HTTPRedirectBinding), *sp.requireLogin(b).Subject.NameID)
		require.NoError(t, err)

		target, err := sp.RedirectURL(context.Background(), request, "logout")
		require.NoError(t, err)

		b.get(t, liveUnsigned(target))
		assert.Equal(t, http.StatusBadRequest, b.last.StatusCode)
		b.get(t, c.base()+"/session")
		assert.Contains(t, b.body, "Logged in as alice")
	})

	t.Run("ShouldLeaveSessionOfAnother", func(t *testing.T) {
		// SAMLCore §3.7.3.2.
		c := newCrewjam(t, "idps", nil)
		sp := c.newSP(t, "sp", nil)
		b := newLiveBrowser(sp)
		sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, nil)
		b.settle(t, crewjamLogin(t, nil))
		sp.requireLogin(b).Subject.NameID.Value = "somebody-else"
		sp.logout(b, saml.HTTPRedirectBinding)
		b.settle(t, nil)
		sp.requireLogout(b)
		assert.Equal(t, 1, strings.Count(c.events(t), "Ended no IdP session"))
	})
}

func TestInteropLiveCrewjamSP(t *testing.T) {
	artifact := func(t *testing.T, idp *liveIDP) {
		idp.config.ArtifactResolutionURL = mustParseURL(liveBackChannel(t, idp) + "/saml/artifact")
	}

	issue := func(issuance samlidp.ServiceProviderIssuance) func(*testing.T, *liveIDP) {
		return func(_ *testing.T, idp *liveIDP) {
			idp.config.IssuancePolicy = samlidp.DefaultIssuancePolicy{ServiceProviders: map[string]samlidp.ServiceProviderIssuance{idp.sp.EntityID: issuance}}
		}
	}

	testCases := []struct {
		name     string
		settings map[string]any
		params   url.Values
		have     func(t *testing.T, idp *liveIDP)
		format   saml.NameIDFormat
		signed   []string
		expected string
	}{
		{name: "ShouldLogInWithRedirect", settings: map[string]any{"binding": "redirect"}},
		{name: "ShouldLogInWithPost", settings: map[string]any{"binding": "post"}},
		{name: "ShouldLogInWithSimpleSign", settings: map[string]any{"binding": "simplesign"}},
		{name: "ShouldGetArtifact", settings: map[string]any{"response_binding": "artifact"}, have: artifact},
		{name: "ShouldSendUnsignedRequest", settings: map[string]any{"sign_authn_requests": false}},
		{name: "ShouldAcceptPlaintext", settings: map[string]any{"publish_encryption_key": false}},
		{name: "ShouldGetEmail", settings: map[string]any{"nameid_format": saml.EmailAddressNameIDFormat}, format: saml.EmailAddressNameIDFormat},
		{name: "ShouldGetPersistent", settings: map[string]any{"nameid_format": saml.PersistentNameIDFormat}, format: saml.PersistentNameIDFormat},
		{name: "ShouldGetTransient", settings: map[string]any{"nameid_format": saml.TransientNameIDFormat}, format: saml.TransientNameIDFormat},
		{name: "ShouldForceAuthn", params: url.Values{"force_authn": {"on"}}},
		{name: "ShouldSendPassive", params: url.Values{"is_passive": {"on"}}, have: func(_ *testing.T, idp *liveIDP) { idp.sessions.session = nil }, expected: "NoPassive"},
		{name: "ShouldRequestAuthnContext", params: url.Values{"authn_context": {crewjamProtected}}},
		{name: "ShouldRefuseAuthnContext", params: url.Values{"authn_context": {crewjamX509}}, expected: "NoAuthnContext"},
		{name: "ShouldAcceptOnlyResponseSigned", settings: map[string]any{"publish_encryption_key": false}, have: func(t *testing.T, idp *liveIDP) {
			idp.sp.SPSSODescriptors[0].WantAssertionsSigned = nil
			issue(samlidp.ServiceProviderIssuance{Sign: saml.SignResponse})(t, idp)
		}, signed: []string{"Response"}},
		{name: "ShouldAcceptOnlyAssertionSigned", settings: map[string]any{"publish_encryption_key": false}, have: issue(samlidp.ServiceProviderIssuance{Sign: saml.SignAssertion}), signed: []string{"Assertion"}},
		{name: "ShouldDecryptAES256GCM", have: issue(samlidp.ServiceProviderIssuance{ContentEncryptionMethod: crewjamAES256GCM})},
		{name: "ShouldDecryptAES256CBC", have: issue(samlidp.ServiceProviderIssuance{ContentEncryptionMethod: crewjamAES256CBC})},
		{
			// SAMLCore §6.2 with errata E93.
			name: "ShouldRefuseCBCUnsigned", have: issue(samlidp.ServiceProviderIssuance{ContentEncryptionMethod: crewjamAES256CBC, Sign: saml.SignAssertion, AllowUnsignedCBC: true}), expected: "CBC",
		},
		{name: "ShouldAcceptECDSA", have: func(t *testing.T, idp *liveIDP) {
			key, certificate := interopKey(t, "idp-ec")
			idp.config.SigningKeys = []saml.SigningKey{{ID: "ec", Signer: key, Certificate: certificate}}
		}},
		{name: "ShouldDecryptNameID", have: func(_ *testing.T, idp *liveIDP) {
			idp.config.ElementEncryptionPolicy = samlidp.DefaultElementEncryptionPolicy{NameIDServiceProviders: []string{idp.sp.EntityID}}
		}},
		{
			// SAMLConformance §3.4.
			name: "ShouldDecryptAttributes", have: func(_ *testing.T, idp *liveIDP) {
				idp.config.ElementEncryptionPolicy = samlidp.DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{idp.sp.EntityID}}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := newCrewjam(t, "sps", tc.settings)
			idp := c.newIDP(t, tc.have)

			b := newLiveBrowser(idp)
			b.get(t, c.base()+"/login?"+tc.params.Encode())
			b.settle(t, nil)

			if tc.expected != "" {
				assert.Equal(t, http.StatusForbidden, b.last.StatusCode)
				assert.Contains(t, c.events(t), tc.expected, b.where())

				return
			}

			require.Empty(t, idp.errs)
			require.Equal(t, http.StatusOK, b.last.StatusCode, b.where())

			if tc.signed != nil {
				response, err := base64.StdEncoding.DecodeString(b.response)
				require.NoError(t, err)
				assert.Equal(t, tc.signed, liveSigned(t, response))
			}

			b.get(t, c.base()+"/")
			assert.Contains(t, b.body, "Alice Example")

			if tc.format != "" {
				assert.Contains(t, b.body, string(tc.format))
			}

			b.submit(t, c.base()+"/logout", nil)
			b.settle(t, nil)
			require.Empty(t, idp.errs)
			assert.Contains(t, b.body, "Logged out everywhere", b.where())
			assert.Equal(t, 1, idp.sessions.terminated)
		})
	}
}

func TestInteropLiveCrewjamSPUnsolicited(t *testing.T) {
	testCases := []struct {
		name     string
		have     bool
		expected int
	}{
		{name: "ShouldAcceptByDefault", have: true, expected: http.StatusOK},
		{name: "ShouldRefuseIfOff", expected: http.StatusForbidden},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := newCrewjam(t, "sps", map[string]any{"allow_unsolicited": tc.have})
			idp := c.newIDP(t, nil)

			b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				idp.ServeIDPInitiated(w, r, samlidp.IDPInitiatedRequest{ServiceProviderID: idp.sp.EntityID, RelayState: "start"})
			}))
			b.get(t, "https://idp.example.com/start")
			b.settle(t, nil)
			assert.Equal(t, tc.expected, b.last.StatusCode, b.where())
		})
	}
}

func TestInteropLiveCrewjamSPLogout(t *testing.T) {
	testCases := []struct {
		name     string
		settings map[string]any
		have     string
		encrypt  bool
		unsigned bool
		expected saml.LogoutOutcome
	}{
		{name: "ShouldLogOutWithRedirect", have: saml.HTTPRedirectBinding, expected: saml.LogoutOutcomeSuccess},
		{name: "ShouldLogOutWithPost", have: saml.HTTPPostBinding, expected: saml.LogoutOutcomeSuccess},
		{name: "ShouldLogOutWithSOAP", have: saml.SOAPBinding, settings: map[string]any{"back_channel_logout": true}, expected: saml.LogoutOutcomeSuccess},
		{name: "ShouldLogOutWithEncryptedNameID", have: saml.HTTPPostBinding, encrypt: true, expected: saml.LogoutOutcomeSuccess},
		{
			// SAMLCore §3.7.3.1.
			name: "ShouldRefuseUnsigned", have: saml.HTTPRedirectBinding, unsigned: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := newCrewjam(t, "sps", tc.settings)
			idp := c.newIDP(t, func(_ *testing.T, idp *liveIDP) {
				crewjamOnlyLogout(idp.sp, tc.have)

				if tc.encrypt {
					idp.config.ElementEncryptionPolicy = samlidp.DefaultElementEncryptionPolicy{NameIDServiceProviders: []string{idp.sp.EntityID}}
				}
			})

			var handler http.Handler = idp
			if tc.unsigned {
				handler = liveUnsign(idp)
			}

			b := newLiveBrowser(handler)
			b.get(t, c.base()+"/login")
			b.settle(t, nil)
			require.Equal(t, http.StatusOK, b.last.StatusCode, b.where())

			b.get(t, "https://idp.example.com/start-logout")
			b.settle(t, nil)

			if tc.unsigned {
				assert.Equal(t, http.StatusBadRequest, b.last.StatusCode)
				b.get(t, c.base()+"/")
				assert.Contains(t, b.body, "Log out everywhere")

				return
			}

			require.NotNil(t, idp.sessions.result, b.where())
			require.Len(t, idp.sessions.result.Participants, 1)
			assert.Equal(t, tc.expected, idp.sessions.result.Participants[0].Outcome, idp.errs)
			b.get(t, c.base()+"/")
			assert.Contains(t, b.body, "Not logged in")
		})
	}
}

func TestInteropLiveCrewjamSPResponses(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(values url.Values)
		expected string
	}{
		{name: "ShouldRefuseReplay", expected: "already been used"},
		{name: "ShouldRefuseChanged", have: func(values url.Values) {
			message, err := base64.StdEncoding.DecodeString(values.Get("SAMLResponse"))
			require.NoError(t, err)
			values.Set("SAMLResponse", base64.StdEncoding.EncodeToString(bytes.Replace(message, []byte("alice@"), []byte("admin@"), 1)))
		}, expected: "signature"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// SAMLProf §4.1.4.3 and §4.1.4.5.
			c := newCrewjam(t, "sps", map[string]any{"publish_encryption_key": false})
			idp := c.newIDP(t, nil)
			b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				idp.ServeIDPInitiated(w, r, samlidp.IDPInitiatedRequest{ServiceProviderID: idp.sp.EntityID})
			}))
			b.get(t, "https://idp.example.com/start")

			action, values := liveFormFields(b.body)
			require.NotEmpty(t, values.Get("SAMLResponse"), b.where())

			if tc.have == nil {
				b.submit(t, action, values)
				require.Equal(t, http.StatusOK, b.last.StatusCode)
			} else {
				tc.have(values)
			}

			b.submit(t, action, values)
			assert.Equal(t, http.StatusForbidden, b.last.StatusCode)
			assert.Contains(t, c.events(t), tc.expected)
		})
	}
}

func TestInteropLiveCrewjamSPMetadata(t *testing.T) {
	c := newCrewjam(t, "sps", nil)
	metadata, err := samlidp.ParseServiceProviderMetadata(liveGet(t, c.MetadataURL))
	require.NoError(t, err)
	require.Len(t, metadata.SPSSODescriptors, 1)
	assert.Empty(t, metadata.SPSSODescriptors[0].AttributeConsumingServices)
	// SAMLMeta §2.3.2.
	assert.NotNil(t, metadata.SPSSODescriptors[0].ValidUntil)
}

type crewjam struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	APIURL      string `json:"api_url"`
	ManageURL   string `json:"manage_url"`
	MetadataURL string `json:"metadata_url"`
}

func newCrewjam(t *testing.T, kind string, settings map[string]any) *crewjam {
	t.Helper()

	c := &crewjam{}
	(&liveAPI{base: liveServer(t, "SAML_INTEROP_CREWJAM")}).json(t, http.MethodPost, "/api/"+kind, settings, c)
	t.Cleanup(func() {
		r, err := http.NewRequest(http.MethodDelete, c.APIURL, http.NoBody) //nolint:noctx // The context of the test is done.
		if err == nil {
			if resp, err := http.DefaultClient.Do(r); err == nil {
				resp.Body.Close()
			}
		}
	})

	return c
}

func (c *crewjam) base() string {
	return strings.TrimSuffix(c.MetadataURL, "/metadata")
}

func (c *crewjam) change(t *testing.T, settings map[string]any) {
	t.Helper()

	(&liveAPI{base: c.APIURL}).json(t, http.MethodPatch, "", settings, nil)
}

func (c *crewjam) events(t *testing.T) string {
	t.Helper()

	return string(liveGet(t, c.APIURL+"/events"))
}

func (c *crewjam) newSP(t *testing.T, name string, have func(sp *liveSP)) *liveSP {
	t.Helper()

	sp := newLiveSP(t, name, liveMetadata(t, liveGet(t, c.MetadataURL)))
	if have != nil {
		have(sp)
	}

	(&liveAPI{base: c.APIURL}).json(t, http.MethodPost, "/service-providers", map[string]any{"metadata_xml": string(sp.metadata())}, nil)

	return sp
}

func (c *crewjam) newIDP(t *testing.T, have func(t *testing.T, idp *liveIDP)) *liveIDP {
	t.Helper()

	metadata := liveGet(t, c.MetadataURL)
	liveCapture(t, "sp-metadata.xml", metadata)

	idp := newLiveIDP(t, "alice")

	var err error

	idp.sp, err = samlidp.ParseServiceProviderMetadata(metadata)
	require.NoError(t, err)

	idp.sp.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{{
		ServiceNames:        []saml.LocalizedName{{Lang: "en", Value: "crewjam"}},
		RequestedAttributes: []saml.RequestedAttribute{{Attribute: saml.Attribute{Name: crewjamCommonName, NameFormat: shibbolethURI}}},
	}}

	if have != nil {
		have(t, idp)
	}

	(&liveAPI{base: c.APIURL}).json(t, http.MethodPut, "/idp", map[string]any{"metadata_xml": string(idp.metadata())}, nil)

	return idp
}

func crewjamLogin(t *testing.T, choice url.Values) func(b *liveBrowser) bool {
	t.Helper()

	return func(b *liveBrowser) bool {
		if !strings.Contains(b.body, "data-login-picker") {
			return false
		}

		action, values := liveFormFields(b.body)
		values.Set("user", "alice")
		values.Set("action", "login")

		for name := range choice {
			values.Set(name, choice.Get(name))
		}

		b.submit(t, action, values)

		return true
	}
}

func crewjamAttribute(assertion *saml.Assertion, name string) string {
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			if attribute.Name == name && len(attribute.Values) != 0 {
				return attribute.Values[0].Value
			}
		}
	}

	return ""
}

func crewjamOnlyLogout(sp *saml.EntityDescriptor, binding string) {
	for i := range sp.SPSSODescriptors {
		var kept []saml.Endpoint

		for _, endpoint := range sp.SPSSODescriptors[i].SingleLogoutServices {
			if endpoint.Binding == binding {
				kept = append(kept, endpoint)
			}
		}

		sp.SPSSODescriptors[i].SingleLogoutServices = kept
	}
}
