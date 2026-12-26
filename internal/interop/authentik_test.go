// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package interop

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestInteropLiveAuthentikIDP(t *testing.T) {
	ak := newAuthentik(t)

	type have struct {
		settings  map[string]any
		configure func(sp *liveSP)
		binding   string
	}

	type expected struct {
		format    saml.NameIDFormat
		nameID    string
		err       string
		signed    []string
		logoutErr error
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{
			name: "ShouldLogInAndOutWithRedirect",
			have: have{binding: saml.HTTPRedirectBinding, settings: map[string]any{"sls_binding": "redirect"}},
		},
		{
			name: "ShouldLogInAndOutWithPost",
			have: have{},
		},
		{
			name: "ShouldLogOutInAFrame",
			have: have{settings: map[string]any{"logout_method": "frontchannel_iframe"}},
		},
		{
			name: "ShouldLogOutInAFrameWithRedirect",
			have: have{settings: map[string]any{"logout_method": "frontchannel_iframe", "sls_binding": "redirect"}},
		},
		{
			name:     "ShouldAcceptOnlyTheAssertionSigned",
			have:     have{settings: map[string]any{"encryption_kp": nil}},
			expected: expected{signed: []string{"Assertion"}},
		},
		{
			name:     "ShouldAcceptOnlyTheResponseSigned",
			have:     have{settings: map[string]any{"encryption_kp": nil, "sign_assertion": false, "sign_response": true}},
			expected: expected{signed: []string{"Response"}},
		},
		{
			name:     "ShouldAcceptBothSigned",
			have:     have{settings: map[string]any{"encryption_kp": nil, "sign_response": true}},
			expected: expected{signed: []string{"Response", "Assertion"}},
		},
		{
			name: "ShouldDecryptGCM",
			have: have{settings: map[string]any{"encryption_algorithm": authentikAES256GCM, "sign_response": true}},
		},
		{
			name: "ShouldDecryptCBCWithTheResponseSigned",
			have: have{settings: map[string]any{"encryption_algorithm": keycloakAES256CBC, "sign_response": true}},
		},
		{
			// SAMLErrata E93.
			name:     "ShouldRefuseCBCWithOnlyTheAssertionSigned",
			have:     have{settings: map[string]any{"encryption_algorithm": keycloakAES256CBC}},
			expected: expected{err: "is not encrypted with a block cipher in GCM mode"},
		},
		{
			name: "ShouldVerifyRSASHA512",
			have: have{binding: saml.HTTPRedirectBinding, settings: map[string]any{
				"signature_algorithm": authentikRSASHA512, "digest_algorithm": authentikSHA512, "sls_binding": "redirect",
			}},
		},
		{
			name: "ShouldVerifyECDSASHA256",
			have: have{settings: map[string]any{"signing_kp": ak.key(t, "idp-ec", true), "signature_algorithm": authentikECDSASHA256}},
		},
		{
			name: "ShouldVerifyECDSASHA256WithRedirect",
			have: have{binding: saml.HTTPRedirectBinding, settings: map[string]any{
				"signing_kp": ak.key(t, "idp-ec", true), "signature_algorithm": authentikECDSASHA256, "sls_binding": "redirect",
			}},
		},
		{
			name:     "ShouldGetAnEmailAddress",
			have:     have{configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.EmailAddressNameIDFormat }},
			expected: expected{format: saml.EmailAddressNameIDFormat, nameID: "alice@example.com"},
		},
		{
			name:     "ShouldGetAPersistentIdentifier",
			have:     have{configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.PersistentNameIDFormat }},
			expected: expected{format: saml.PersistentNameIDFormat},
		},
		{
			name:     "ShouldGetATransientIdentifier",
			have:     have{configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.TransientNameIDFormat }},
			expected: expected{format: saml.TransientNameIDFormat},
		},
		{
			name:     "ShouldGetTheDefaultFormatOfTheProvider",
			have:     have{settings: map[string]any{"default_name_id_policy": saml.EmailAddressNameIDFormat}},
			expected: expected{format: saml.EmailAddressNameIDFormat, nameID: "alice@example.com"},
		},
		{
			name: "ShouldNameTheAssertionConsumerServiceByIndex",
			have: have{configure: func(sp *liveSP) { sp.config().RequestAcsByIndex = true }},
		},
		{
			// SAMLProf §4.4.4.2.
			name:     "ShouldRefuseAnUnsignedLogoutResponse",
			have:     have{settings: map[string]any{"sign_logout_response": false}},
			expected: expected{logoutErr: saml.ErrSignatureRequired},
		},
		{
			name: "ShouldAllowAnUnsignedLogoutResponse",
			have: have{
				settings:  map[string]any{"sign_logout_response": false},
				configure: func(sp *liveSP) { sp.config().AllowUnsignedLogoutResponse = true },
			},
		},
		{
			// SAMLProf §4.1.2.
			name:     "ShouldRefuseTheRedirectBindingForAResponse",
			have:     have{settings: map[string]any{"sp_binding": "redirect"}},
			expected: expected{err: "invalid xml: no root"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, b := ak.newSP(t, tc.name, tc.have.settings)
			if tc.have.configure != nil {
				tc.have.configure(sp)
			}

			binding := cmp.Or(tc.have.binding, saml.HTTPPostBinding)
			sp.login(b, binding, saml.HTTPPostBinding, nil)
			b.settle(t, ak.browse(t, "alice"))

			if tc.expected.err != "" {
				require.Contains(t, liveError(sp.err), tc.expected.err)

				return
			}

			assertion := sp.requireLogin(b)
			assert.Equal(t, liveRelayState, sp.relayState)
			assertLiveAttribute(t, assertion, authentikUsername, "alice")

			if tc.expected.signed != nil {
				assert.ElementsMatch(t, tc.expected.signed, liveSigned(t, sp.message))
			}

			if tc.expected.format != "" {
				assert.Equal(t, string(tc.expected.format), assertion.Subject.NameID.Format)
			}

			if tc.expected.nameID != "" {
				assert.Equal(t, tc.expected.nameID, assertion.Subject.NameID.Value)
			}

			sp.logout(b, binding)
			b.settle(t, ak.browse(t, ""))

			if tc.expected.logoutErr != nil {
				require.True(t, sp.answered, b.where())
				require.ErrorIs(t, sp.logoutErr, tc.expected.logoutErr)

				return
			}

			sp.requireLogout(b)
		})
	}
}

func TestInteropLiveAuthentikRequests(t *testing.T) {
	ak := newAuthentik(t)
	yes := true

	type have struct {
		username  string
		configure func(sp *liveSP)
		change    func(request *saml.AuthnRequest)
	}

	type expected struct {
		path string
		page string
		err  string
	}

	format := func(format saml.NameIDFormat) func(sp *liveSP) {
		return func(sp *liveSP) { sp.config().AuthnNameIDFormat = format }
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{
			// SAMLCore §3.4.1.
			name:     "ShouldAskForAPasswordWithIsPassive",
			have:     have{change: func(request *saml.AuthnRequest) { request.IsPassive = &yes }},
			expected: expected{path: "/if/flow/default-authentication-flow/"},
		},
		{
			// SAMLCore §3.3.2.2.1.
			name: "ShouldRefuseAnotherAuthnContext",
			have: have{username: "alice", configure: func(sp *liveSP) {
				sp.config().RequestedAuthnContext = &saml.RequestedAuthnContext{
					Comparison: "exact", AuthnContextClassRefs: []string{"urn:oasis:names:tc:SAML:2.0:ac:classes:X509"},
				}
			}},
			expected: expected{err: `doesn't satisfy the "exact" comparison`},
		},
		{
			// SAMLCore §3.4.1.4.
			name: "ShouldGetAnotherSubjectThanRequested",
			have: have{username: "alice", change: func(request *saml.AuthnRequest) {
				request.Subject = &saml.Subject{NameID: &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "bob@example.com"}}
			}},
		},
		{
			// SAMLCore §3.4.1.1.
			name:     "ShouldGetNoResponseForTheKerberosFormat",
			have:     have{username: "alice", configure: format(authentikKerberos)},
			expected: expected{page: "Failed to process SAML assertion."},
		},
		{
			// SAMLCore §3.4.1.1.
			name:     "ShouldGetNoResponseForTheEncryptedFormat",
			have:     have{username: "alice", configure: func(sp *liveSP) { sp.config().EncryptNameID = true }},
			expected: expected{page: "Failed to process SAML assertion."},
		},
		{
			// SAMLCore §8.3.4.
			name:     "ShouldGetNoResponseForTheWindowsFormat",
			have:     have{username: "alice", configure: format(authentikWindows)},
			expected: expected{page: "Failed to process SAML assertion."},
		},
		{
			name:     "ShouldGetNoResponseForAnUnsignedRequest",
			have:     have{username: "alice", configure: func(sp *liveSP) { sp.config().SendUnsignedAuthnRequests = true }},
			expected: expected{page: "request is not signed"},
		},
		{
			name: "ShouldGetNoResponseAtAnotherURL",
			have: have{username: "alice", change: func(request *saml.AuthnRequest) {
				request.AssertionConsumerServiceURL += "/other"
			}},
			expected: expected{page: "The ACS URL in the request does not match"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, b := ak.newSP(t, tc.name, nil)
			if tc.have.configure != nil {
				tc.have.configure(sp)
			}

			sp.login(b, saml.HTTPRedirectBinding, saml.HTTPPostBinding, tc.have.change)
			b.settle(t, ak.browse(t, tc.have.username))

			switch {
			case tc.expected.err != "":
				require.Contains(t, liveError(sp.err), tc.expected.err)
			case tc.expected.path != "":
				require.Nil(t, sp.message)
				assert.Equal(t, tc.expected.path, b.last.Request.URL.Path)
			case tc.expected.page != "":
				require.Nil(t, sp.message)
				assert.Equal(t, http.StatusBadRequest, b.last.StatusCode)
				assert.Contains(t, b.body, tc.expected.page)
			default:
				assertLiveAttribute(t, sp.requireLogin(b), authentikUsername, "alice")
			}
		})
	}
}

func TestInteropLiveAuthentikForceAuthn(t *testing.T) {
	ak := newAuthentik(t)
	yes := true
	sp, b := ak.newSP(t, "ShouldForceAuthn", nil)

	login := func() (asked bool) {
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)

		asked = sp.message == nil

		b.settle(t, ak.browse(t, "alice"))

		return asked
	}

	require.True(t, login())
	sp.requireLogin(b)

	sp.config().ForceAuthn = &yes

	require.True(t, login())

	forced := sp.requireLogin(b).AuthnStatements[0].AuthnInstant

	// SAMLCore §3.4.1.
	require.False(t, login())
	assert.Equal(t, forced, sp.requireLogin(b).AuthnStatements[0].AuthnInstant)

	sp.config().MaxAuthnAge, sp.config().MaxClockSkew = time.Second, time.Millisecond

	time.Sleep(3 * time.Second)

	require.False(t, login())
	require.ErrorIs(t, sp.err, saml.ErrAuthnTooOld)
}

func TestInteropLiveAuthentikIDPInitiated(t *testing.T) {
	ak := newAuthentik(t)
	sp, b := ak.newSP(t, "ShouldStartAtAuthentik", map[string]any{"default_relay_state": liveRelayState})
	sp.config().AllowIDPInitiated = true

	b.get(t, sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding)+"init/")
	b.settle(t, ak.browse(t, "alice"))
	sp.requireLogin(b)
	assert.Equal(t, liveRelayState, sp.relayState)
}

func TestInteropLiveAuthentikPersistentIdentifier(t *testing.T) {
	ak := newAuthentik(t)
	ak.remove(t, "/propertymappings/provider/saml/", "name", "interop pairwise")

	var mapping struct {
		PK string `json:"pk"`
	}

	ak.json(t, http.MethodPost, "/propertymappings/provider/saml/", map[string]string{
		"name": "interop pairwise", "saml_name": "interop-pairwise", "expression": authentikPairwise,
	}, &mapping)

	testCases := []struct {
		name     string
		have     map[string]any
		expected bool
	}{
		{
			// SAMLCore §8.3.7.
			name:     "ShouldBeTheSameByDefault",
			expected: true,
		},
		{
			name: "ShouldDifferWithAMapping",
			have: map[string]any{"name_id_mapping": mapping.PK},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			one, _ := ak.newSP(t, tc.name+"One", tc.have)
			two, _ := ak.newSP(t, tc.name+"Two", tc.have)
			b := newLiveBrowser(liveSPs(one, two))

			for _, sp := range []*liveSP{one, two} {
				sp.config().AuthnNameIDFormat = saml.PersistentNameIDFormat
				sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
				b.settle(t, ak.browse(t, "alice"))
				sp.requireLogin(b)
			}

			assert.Equal(t, tc.expected, one.assertion.Subject.NameID.Value == two.assertion.Subject.NameID.Value)
			// SAMLCore §2.7.2.
			assert.Equal(t, one.assertion.AuthnStatements[0].SessionIndex, two.assertion.AuthnStatements[0].SessionIndex)
		})
	}
}

func TestInteropLiveAuthentikLogoutPropagation(t *testing.T) {
	ak := newAuthentik(t)
	global := ak.flows["default-invalidation-flow"]

	type have struct {
		atIDP       bool
		unreachable bool
		settings    map[string]any
	}

	type expected struct {
		one      int
		two      int
		answered bool
		session  string
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{
			name:     "ShouldEndAllFromAuthentikWithNativePost",
			have:     have{atIDP: true},
			expected: expected{one: 1, two: 1},
		},
		{
			name:     "ShouldEndAllFromAuthentikWithNativeRedirect",
			have:     have{atIDP: true, settings: map[string]any{"sls_binding": "redirect"}},
			expected: expected{one: 1, two: 1},
		},
		{
			name:     "ShouldEndAllFromAuthentikWithFramePost",
			have:     have{atIDP: true, settings: map[string]any{"logout_method": "frontchannel_iframe"}},
			expected: expected{one: 1, two: 1},
		},
		{
			name:     "ShouldEndAllFromAuthentikWithFrameRedirect",
			have:     have{atIDP: true, settings: map[string]any{"logout_method": "frontchannel_iframe", "sls_binding": "redirect"}},
			expected: expected{one: 1, two: 1},
		},
		{
			name:     "ShouldEndAllFromAuthentikWithBackChannel",
			have:     have{atIDP: true, settings: map[string]any{"logout_method": "backchannel"}},
			expected: expected{one: 1, two: 1},
		},
		{
			// SAMLCore §3.7.3.2.
			name:     "ShouldEndNoOtherWithNative",
			expected: expected{answered: true, session: "alice"},
		},
		{
			// SAMLCore §3.7.3.2.
			name:     "ShouldEndNoOtherWithFrame",
			have:     have{settings: map[string]any{"logout_method": "frontchannel_iframe"}},
			expected: expected{answered: true, session: "alice"},
		},
		{
			// SAMLCore §3.7.3.2.
			name:     "ShouldEndNoOtherWithBackChannel",
			have:     have{settings: map[string]any{"logout_method": "backchannel"}},
			expected: expected{answered: true, session: "alice"},
		},
		{
			// SAMLProf §4.4.3.5.
			name:     "ShouldEndAllWithoutAnAnswerWithNative",
			have:     have{settings: map[string]any{"invalidation_flow": global}},
			expected: expected{one: 1},
		},
		{
			// SAMLProf §4.4.3.5.
			name:     "ShouldEndAllWithoutAnAnswerWithFrame",
			have:     have{settings: map[string]any{"logout_method": "frontchannel_iframe", "invalidation_flow": global}},
			expected: expected{one: 1},
		},
		{
			name:     "ShouldEndAllWithBackChannel",
			have:     have{settings: map[string]any{"logout_method": "backchannel", "invalidation_flow": global}},
			expected: expected{one: 1, answered: true},
		},
		{
			// SAMLCore §3.7.3.2.
			name:     "ShouldReportSuccessWithAnUnreachableOne",
			have:     have{unreachable: true, settings: map[string]any{"logout_method": "backchannel", "invalidation_flow": global}},
			expected: expected{answered: true},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			one, two := newLiveSP(t, authentikName(tc.name+"One"), nil), newLiveSP(t, authentikName(tc.name+"Two"), nil)

			if tc.have.settings["logout_method"] == "backchannel" {
				one.config().SloURL, two.config().SloURL = mustParseURL(liveBackChannel(t, one)+"/slo"), mustParseURL(liveBackChannel(t, two)+"/slo")
			}

			if tc.have.unreachable {
				one.config().SloURL = mustParseURL("http://127.0.0.1:9/slo")
			}

			b := newLiveBrowser(liveSPs(one, two))

			for _, sp := range []*liveSP{one, two} {
				sp.store().IDPMetadata = ak.addSP(t, sp, tc.have.settings)
				sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
				b.settle(t, ak.browse(t, "alice"))
				sp.requireLogin(b)
			}

			if tc.have.atIDP {
				b.get(t, ak.server+"/flows/-/default/invalidation/")
			} else {
				two.logout(b, saml.HTTPPostBinding)
			}

			b.settle(t, ak.browse(t, ""))

			assert.Eventually(t, func() bool {
				one.mu.Lock()
				defer one.mu.Unlock()

				two.mu.Lock()
				defer two.mu.Unlock()

				return len(one.ended) == tc.expected.one && len(two.ended) == tc.expected.two && two.answered == tc.expected.answered
			}, 15*time.Second, 100*time.Millisecond)

			require.NoError(t, one.logoutErr, liveError(one.logoutErr))
			require.NoError(t, two.logoutErr, liveError(two.logoutErr))
			assert.Equal(t, tc.expected.session, ak.whoami(t, b).Username)

			if tc.expected.answered {
				assert.NotContains(t, string(two.message), saml.StatusPartialLogout)
			}

			for _, request := range one.ended {
				assert.Equal(t, one.assertion.Subject.NameID.Value, request.NameID.Value)
				// SAMLCore §3.7.3.2.
				assert.Nil(t, request.NotOnOrAfter)
			}
		})
	}
}

func TestInteropLiveAuthentikLogoutRequests(t *testing.T) {
	ak := newAuthentik(t)

	t.Run("ShouldRefuseAnUnsignedRequest", func(t *testing.T) {
		sp, b := ak.newSP(t, "ShouldRefuseAnUnsignedRequest", map[string]any{"sign_logout_request": false})
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, ak.browse(t, "alice"))
		sp.requireLogin(b)

		b.get(t, ak.server+"/flows/-/default/invalidation/")
		b.settle(t, ak.browse(t, ""))

		// SAMLProf §4.4.4.1.
		require.ErrorIs(t, sp.logoutErr, saml.ErrSignatureRequired)
		assert.Empty(t, sp.ended)
	})

	t.Run("ShouldGetSuccessForAnotherPrincipal", func(t *testing.T) {
		sp, b := ak.newSP(t, "ShouldGetSuccessForAnotherPrincipal", nil)
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, ak.browse(t, "alice"))
		sp.requireLogin(b)

		// SAMLProf §4.4.3.2.
		sp.assertion.Subject.NameID.Value, sp.assertion.AuthnStatements[0].SessionIndex = "bob", "other"
		sp.logout(b, saml.HTTPPostBinding)
		b.settle(t, ak.browse(t, ""))
		sp.requireLogout(b)
	})

	type have struct {
		override bool
		binding  string
	}

	type expected struct {
		page string
		err  string
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{
			// SAMLProf §4.4.3.5.
			name:     "ShouldGetNoResponseWithoutASessionWithPost",
			have:     have{binding: saml.HTTPPostBinding},
			expected: expected{page: "request is not signed"},
		},
		{
			// SAMLProf §4.4.4.2.
			name:     "ShouldRefuseTheIssuerWithoutASession",
			have:     have{binding: saml.HTTPRedirectBinding},
			expected: expected{err: "issuer does not match the IDP metadata"},
		},
		{
			// SAMLProf §4.4.3.5.
			name:     "ShouldGetNoResponseWithAnOverriddenIssuerWithPost",
			have:     have{binding: saml.HTTPPostBinding, override: true},
			expected: expected{page: "request is not signed"},
		},
		{
			name: "ShouldAcceptAnOverriddenIssuerWithoutASession",
			have: have{binding: saml.HTTPRedirectBinding, override: true},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, b := ak.newSP(t, tc.name, nil)
			if tc.have.override {
				sp.store().IDPMetadata = ak.addSP(t, sp, map[string]any{"issuer_override": sp.store().IDPMetadata.EntityID})
			}

			sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
			b.settle(t, ak.browse(t, "alice"))
			sp.requireLogin(b)

			b = newLiveBrowser(liveSPs(sp))
			sp.logout(b, tc.have.binding)
			assert.Equal(t, "/if/flow/default-authentication-flow/", b.last.Request.URL.Path)
			b.settle(t, ak.browse(t, "alice"))

			switch {
			case tc.expected.page != "":
				require.False(t, sp.answered)
				assert.Contains(t, b.body, tc.expected.page)
			case tc.expected.err != "":
				require.Contains(t, liveError(sp.logoutErr), tc.expected.err)
			default:
				sp.requireLogout(b)
			}
		})
	}
}

func TestInteropLiveAuthentikSP(t *testing.T) {
	ak := newAuthentik(t)
	encryption := ak.key(t, "sp-rsa", true)

	type have struct {
		settings  map[string]any
		configure func(idp *liveIDP)
	}

	type expected struct {
		page    string
		again   string
		refused string
	}

	sign := func(signing saml.ResponseSigning) func(idp *liveIDP) {
		return func(idp *liveIDP) {
			idp.config.IssuancePolicy = authentikIssuance(func(issuance *samlidp.Issuance) { issuance.Sign = signing })
		}
	}

	otherKey := func(idp *liveIDP) {
		key, certificate := interopKey(t, "idp-rsa")
		idp.config.SigningKeys = []saml.SigningKey{{ID: "other", Signer: key, Certificate: certificate}}
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{
			name: "ShouldLogInWithRedirect",
		},
		{
			name: "ShouldLogInWithPost",
			have: have{settings: map[string]any{"binding_type": "POST_AUTO"}},
		},
		{
			name: "ShouldLogInWithPostAfterAPrompt",
			have: have{settings: map[string]any{"binding_type": "POST"}},
		},
		{
			name: "ShouldAnswerAnUnsignedRequest",
			have: have{settings: map[string]any{"signing_kp": nil}},
		},
		{
			name: "ShouldAcceptOnlyTheAssertionSigned",
			have: have{settings: map[string]any{"signed_response": false}, configure: sign(saml.SignAssertion)},
		},
		{
			name: "ShouldAcceptOnlyTheResponseSigned",
			have: have{settings: map[string]any{"signed_assertion": false}, configure: sign(saml.SignResponse)},
		},
		{
			name: "ShouldDecryptGCM",
			have: have{settings: map[string]any{"encryption_kp": encryption}},
		},
		{
			name: "ShouldDecryptCBC",
			have: have{settings: map[string]any{"encryption_kp": encryption}, configure: func(idp *liveIDP) {
				idp.config.ContentEncryptionMethods = []string{keycloakAES256CBC}
			}},
		},
		{
			// SAMLConf §3.4.
			name: "ShouldNotDecryptANameID",
			have: have{settings: map[string]any{"encryption_kp": encryption}, configure: func(idp *liveIDP) {
				idp.config.ElementEncryptionPolicy = samlidp.DefaultElementEncryptionPolicy{NameIDServiceProviders: []string{idp.sp.EntityID}}
			}},
			expected: expected{page: "The SAML assertion does not contain a NameID."},
		},
		{
			// SAMLConf §3.4.
			name: "ShouldNotDecryptAnAttribute",
			have: have{settings: map[string]any{"encryption_kp": encryption}, configure: func(idp *liveIDP) {
				idp.config.ElementEncryptionPolicy = samlidp.DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{idp.sp.EntityID}}
			}},
			expected: expected{page: "Server Error"},
		},
		{
			name: "ShouldGetAnEmailAddress",
			have: have{settings: map[string]any{"name_id_policy": saml.EmailAddressNameIDFormat}},
		},
		{
			name: "ShouldGetAnUnspecifiedIdentifier",
			have: have{settings: map[string]any{"name_id_policy": saml.UnspecifiedNameIDFormat}},
		},
		{
			name:     "ShouldGetATransientIdentifierOnce",
			have:     have{settings: map[string]any{"name_id_policy": saml.TransientNameIDFormat}},
			expected: expected{again: "Server Error"},
		},
		{
			// SAMLCore §8.3.4.
			name:     "ShouldRefuseItsWindowsFormat",
			have:     have{settings: map[string]any{"name_id_policy": authentikWrongWindows}},
			expected: expected{refused: "the NameIDPolicy cannot be satisfied"},
		},
		{
			name: "ShouldVerifyRSASHA512",
			have: have{settings: map[string]any{"signature_algorithm": authentikRSASHA512, "digest_algorithm": authentikSHA512, "binding_type": "POST_AUTO"}},
		},
		{
			name: "ShouldVerifyRSASHA512WithRedirect",
			have: have{settings: map[string]any{"signature_algorithm": authentikRSASHA512}},
		},
		{
			name: "ShouldVerifyECDSASHA256",
			have: have{settings: map[string]any{"signing_kp": ak.key(t, "sp-ec", true), "signature_algorithm": authentikECDSASHA256, "binding_type": "POST_AUTO"}},
		},
		{
			name: "ShouldVerifyECDSASHA256WithRedirect",
			have: have{settings: map[string]any{"signing_kp": ak.key(t, "sp-ec", true), "signature_algorithm": authentikECDSASHA256}},
		},
		{
			name:     "ShouldRefuseRSASHA1",
			have:     have{settings: map[string]any{"signature_algorithm": authentikRSASHA1}},
			expected: expected{refused: "rsa-sha1"},
		},
		{
			name:     "ShouldRefuseAnotherKey",
			have:     have{configure: otherKey},
			expected: expected{page: "The signature of the SAML object is either missing or invalid."},
		},
		{
			// SAMLProf §4.1.4.3.
			name: "ShouldAcceptAnotherKeyWithoutACertificate",
			have: have{settings: map[string]any{"verification_kp": nil}, configure: otherKey},
		},
		{
			// SAMLProf §4.1.4.2.
			name: "ShouldRefuseAnAssertionWithoutAttributes",
			have: have{configure: func(idp *liveIDP) {
				idp.sp.SPSSODescriptors[0].AttributeConsumingServices = nil
			}},
			expected: expected{page: "Failed to process the SAML response."},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := newLiveIDP(t, authentikName(tc.name))
			login := ak.addIDP(t, idp, tc.name, tc.have.settings)

			if tc.have.configure != nil {
				tc.have.configure(idp)
			}

			for _, page := range []string{tc.expected.page, cmp.Or(tc.expected.again, tc.expected.page)} {
				b := newLiveBrowser(idp)
				b.get(t, login)
				b.settle(t, ak.browse(t, ""))

				user := ak.whoami(t, b)

				if tc.expected.refused != "" {
					require.Contains(t, strings.Join(idp.errs, "\n"), tc.expected.refused)
					assert.Empty(t, user.Username)

					continue
				}

				require.Empty(t, idp.errs)

				if page != "" {
					assert.Contains(t, b.body, page)
					assert.Empty(t, user.Username)

					continue
				}

				require.NotEmpty(t, idp.sessions.participants, b.where())

				nameID := idp.sessions.participants[len(idp.sessions.participants)-1].NameID
				if nameID.Format == string(saml.TransientNameIDFormat) {
					assert.Equal(t, "ak-"+nameID.Value+"-transient", user.Username)

					continue
				}

				assert.Equal(t, authentikUser{Username: nameID.Value, Name: "Alice", Email: authentikName(tc.name) + "@example.com"}, user)
			}
		})
	}
}

func TestInteropLiveAuthentikSPForceAuthn(t *testing.T) {
	ak := newAuthentik(t)
	idp := newLiveIDP(t, "ak-force")
	login := ak.addIDP(t, idp, "ShouldForce", map[string]any{"force_authn": true})
	earlier := time.Now().Add(-10 * time.Minute)
	idp.sessions.session.CreateTime = earlier

	b := newLiveBrowser(idp)
	b.get(t, login)
	b.settle(t, ak.browse(t, ""))

	require.Empty(t, idp.errs)
	assert.NotEmpty(t, ak.whoami(t, b).Username)
	assert.True(t, idp.sessions.session.CreateTime.After(earlier))
}

func TestInteropLiveAuthentikSPInitiated(t *testing.T) {
	ak := newAuthentik(t)

	testCases := []struct {
		name     string
		have     bool
		expected string
	}{
		{name: "ShouldAllowItOnce", have: true},
		{name: "ShouldRefuseItByDefault", expected: "The SAML Response ID does not match the original request ID."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := newLiveIDP(t, authentikName(tc.name))
			ak.addIDP(t, idp, tc.name, map[string]any{"allow_idp_initiated": tc.have})

			b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				idp.ServeIDPInitiated(w, r, samlidp.IDPInitiatedRequest{ServiceProviderID: idp.sp.EntityID})
			}))
			b.get(t, "https://idp.example.com/initiate")
			action, values := liveFormFields(b.body)
			b.settle(t, ak.browse(t, ""))
			require.Empty(t, idp.errs)

			if tc.expected != "" {
				assert.Contains(t, b.body, tc.expected)

				return
			}

			assert.NotEmpty(t, ak.whoami(t, b).Username)

			b = newLiveBrowser(idp)
			b.submit(t, action, values)
			assert.Equal(t, http.StatusBadRequest, b.last.StatusCode)
			assert.Empty(t, ak.whoami(t, b).Username)
		})
	}
}

func TestInteropLiveAuthentikSPLogout(t *testing.T) {
	ak := newAuthentik(t)

	type have struct {
		slo   string
		start string
	}

	type expected struct {
		refused    string
		terminated int
		session    bool
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{
			// SAMLProf §4.4.3.1.
			name:     "ShouldSendNoLogoutRequest",
			have:     have{slo: "https://idp.example.com/saml/slo", start: "slo/"},
			expected: expected{refused: "failed to parse logout request"},
		},
		{
			name:     "ShouldEndTheSessionAtAPageOfTheApplication",
			have:     have{slo: "https://idp.example.com/start-logout", start: "slo/"},
			expected: expected{terminated: 1},
		},
		{
			name: "ShouldLogOutOnlyOfAuthentik",
			have: have{slo: "https://idp.example.com/saml/slo", start: "/flows/-/default/invalidation/"},
		},
		{
			name:     "ShouldLogOutOnlyOfTheIdentityProvider",
			have:     have{slo: "https://idp.example.com/saml/slo", start: "https://idp.example.com/start-logout"},
			expected: expected{terminated: 1, session: true},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := newLiveIDP(t, authentikName(tc.name))
			login := ak.addIDP(t, idp, tc.name, map[string]any{"slo_url": tc.have.slo})

			b := newLiveBrowser(idp)
			b.get(t, login)
			b.settle(t, ak.browse(t, ""))
			require.Empty(t, idp.errs)
			require.NotEmpty(t, ak.whoami(t, b).Username)

			source := mustParseURL(login)
			start, err := source.Parse(tc.have.start)
			require.NoError(t, err)

			b.get(t, start.String())
			b.settle(t, ak.browse(t, ""))

			if tc.expected.refused != "" {
				require.Contains(t, strings.Join(idp.errs, "\n"), tc.expected.refused)
			}

			assert.Equal(t, tc.expected.terminated, idp.sessions.terminated)
			assert.Equal(t, tc.expected.session, ak.whoami(t, b).Username != "")

			if tc.expected.terminated != 0 {
				require.NotNil(t, idp.sessions.result)
				require.Len(t, idp.sessions.result.Participants, 1)
				assert.Equal(t, saml.LogoutOutcomeSkipped, idp.sessions.result.Participants[0].Outcome)
			}
		})
	}
}

type authentik struct {
	*liveAPI

	server string
	flows  map[string]string
	keys   map[string]string
}

type authentikIssuance func(issuance *samlidp.Issuance)

func (f authentikIssuance) Issuance(_ context.Context, request samlidp.IssuanceRequest) (samlidp.Issuance, error) {
	issued := request.Defaults
	f(&issued)

	return issued, nil
}

type authentikList struct {
	Results []struct {
		PK   any    `json:"pk"`
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"results"`
}

type authentikUser struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	Email    string `json:"email"`
}

type authentikChallenge struct {
	Component    string            `json:"component"`
	To           string            `json:"to"`
	URL          string            `json:"url"`
	Attrs        map[string]string `json:"attrs"`
	Token        string            `json:"token"`
	Complete     bool              `json:"is_complete"`
	PostURL      string            `json:"post_url"`
	RedirectURL  string            `json:"redirect_url"`
	SAMLRequest  string            `json:"saml_request"`
	SAMLResponse string            `json:"saml_response"`
	RelayState   string            `json:"saml_relay_state"`
	LogoutURLs   []struct {
		URL          string `json:"url"`
		Binding      string `json:"binding"`
		SAMLRequest  string `json:"saml_request"`
		SAMLResponse string `json:"saml_response"`
		RelayState   string `json:"saml_relay_state"`
	} `json:"logout_urls"`
}

func newAuthentik(t *testing.T) *authentik {
	t.Helper()

	server := liveServer(t, "SAML_INTEROP_AUTHENTIK")

	token := os.Getenv("SAML_INTEROP_AUTHENTIK_TOKEN")
	if token == "" {
		token = "interop-token"
	}

	ak := &authentik{server: server, flows: map[string]string{}, keys: map[string]string{}, liveAPI: &liveAPI{
		base: server + "/api/v3", header: http.Header{"Authorization": {"Bearer " + token}},
	}}

	var flows authentikList

	ak.json(t, http.MethodGet, "/flows/instances/?page_size=100", nil, &flows)

	for _, flow := range flows.Results {
		ak.flows[flow.Slug] = flow.PK.(string)
	}

	ak.remove(t, "/core/users/", "username", "alice")

	var user struct {
		PK int `json:"pk"`
	}

	ak.json(t, http.MethodPost, "/core/users/", map[string]any{"username": "alice", "name": "Alice Example", "email": "alice@example.com", "is_active": true}, &user)
	ak.json(t, http.MethodPost, "/core/users/"+authentikID(user.PK)+"/set_password/", map[string]string{"password": "alice"}, nil)

	return ak
}

func authentikName(name string) string {
	return "ak-" + strings.ToLower(strings.TrimPrefix(name, "Should"))
}

func authentikID(value any) string {
	data, _ := json.Marshal(value)

	return strings.Trim(string(data), `"`)
}

func (ak *authentik) remove(t *testing.T, path, field, value string) {
	t.Helper()

	var found authentikList

	ak.json(t, http.MethodGet, path+"?"+url.Values{field: {value}}.Encode(), nil, &found)

	for _, object := range found.Results {
		id := authentikID(object.PK)
		if object.Slug != "" {
			id = object.Slug
		}

		if field == "username" || field == "path" || object.Slug == value || object.Name == value {
			ak.json(t, http.MethodDelete, path+id+"/", nil, nil)
		}
	}
}

func (ak *authentik) key(t *testing.T, name string, private bool) string {
	t.Helper()

	label := "interop " + name
	if private {
		label += " private"
	}

	if ak.keys[label] == "" {
		ak.remove(t, "/crypto/certificatekeypairs/", "name", label)

		pair := map[string]string{"name": label, "certificate_data": interopKeyPEM(t, name+".crt")}
		if private {
			pair["key_data"] = interopKeyPEM(t, name+".key")
		}

		var created struct {
			PK string `json:"pk"`
		}

		ak.json(t, http.MethodPost, "/crypto/certificatekeypairs/", pair, &created)
		ak.keys[label] = created.PK
	}

	return ak.keys[label]
}

func (ak *authentik) newSP(t *testing.T, name string, settings map[string]any) (*liveSP, *liveBrowser) {
	t.Helper()

	sp := newLiveSP(t, authentikName(name), nil)
	sp.store().IDPMetadata = ak.addSP(t, sp, settings)

	return sp, newLiveBrowser(liveSPs(sp))
}

func (ak *authentik) addSP(t *testing.T, sp *liveSP, settings map[string]any) *saml.EntityDescriptor {
	t.Helper()

	name := strings.TrimSuffix(sp.config().AcsURL.Host, ".example.com")
	ak.remove(t, "/core/applications/", "slug", name)
	ak.remove(t, "/providers/saml/", "name", name)
	ak.remove(t, "/crypto/certificatekeypairs/", "name", "Provider "+name+" - SAML Signing Certificate")
	ak.remove(t, "/crypto/certificatekeypairs/", "name", "Provider "+name+" - SAML Encryption Certificate")

	var body bytes.Buffer

	w := multipart.NewWriter(&body)
	require.NoError(t, w.WriteField("name", name))
	require.NoError(t, w.WriteField("authorization_flow", ak.flows["default-provider-authorization-implicit-consent"]))
	require.NoError(t, w.WriteField("invalidation_flow", ak.flows["default-provider-invalidation-flow"]))

	file, err := w.CreateFormFile("file", "metadata.xml")
	require.NoError(t, err)

	_, err = file.Write(sp.metadata())
	require.NoError(t, err)
	require.NoError(t, w.Close())

	var provider map[string]any

	imported := ak.call(t, http.MethodPost, "/providers/saml/import_metadata/", w.FormDataContentType(), body.Bytes())
	require.NoError(t, json.Unmarshal(imported, &provider))

	id := authentikID(provider["pk"])
	change := map[string]any{"signing_kp": ak.key(t, "idp-signing-rsa", true), "sign_assertion": true, "sign_logout_request": true, "sign_logout_response": true, "logout_method": "frontchannel_native"}
	maps.Copy(change, settings)
	ak.json(t, http.MethodPatch, "/providers/saml/"+id+"/", change, nil)
	ak.json(t, http.MethodPost, "/core/applications/", map[string]any{"name": name, "slug": name, "provider": provider["pk"]}, nil)

	b := newLiveBrowser(nil)
	b.get(t, ak.server+"/application/saml/"+name+"/metadata/")

	return liveMetadata(t, []byte(b.body))
}

func (ak *authentik) addIDP(t *testing.T, idp *liveIDP, name string, settings map[string]any) (login string) {
	t.Helper()

	name = authentikName(name)

	ak.remove(t, "/sources/saml/", "slug", name)
	ak.remove(t, "/core/users/", "path", "goauthentik.io/sources/"+name)
	ak.remove(t, "/propertymappings/source/saml/", "name", name)

	var mapping struct {
		PK string `json:"pk"`
	}

	ak.json(t, http.MethodPost, "/propertymappings/source/saml/", map[string]string{"name": name, "expression": authentikMapping}, &mapping)

	source := map[string]any{
		"name": name, "slug": name, "enabled": true,
		"pre_authentication_flow": ak.flows["default-source-pre-authentication"],
		"authentication_flow":     ak.flows["default-source-authentication"],
		"enrollment_flow":         ak.flows["default-source-enrollment"],
		"user_property_mappings":  []string{mapping.PK},
		"sso_url":                 idp.config.SSOURL.String(),
		"slo_url":                 idp.config.LogoutURL.String(),
		"verification_kp":         ak.key(t, "idp-signing-rsa", false),
		"signing_kp":              ak.key(t, "sp-rsa", true),
		"signed_assertion":        true,
		"signed_response":         true,
	}
	maps.Copy(source, settings)
	ak.json(t, http.MethodPost, "/sources/saml/", source, nil)

	metadata := liveGet(t, ak.server+"/source/saml/"+name+"/metadata/")
	liveCapture(t, "sp-metadata.xml", metadata)

	var err error

	idp.sp, err = samlidp.ParseServiceProviderMetadata(metadata)
	require.NoError(t, err)

	idp.sp.SPSSODescriptors[0].AttributeConsumingServices = []saml.AttributeConsumingService{{
		Index: 1, ServiceNames: []saml.LocalizedName{{Lang: "en", Value: "authentik"}}, RequestedAttributes: []saml.RequestedAttribute{
			{Attribute: saml.Attribute{Name: saml.MailAttributeName, NameFormat: authentikURI}},
			{Attribute: saml.Attribute{Name: saml.GivenNameAttributeName, NameFormat: authentikURI}},
		},
	}}

	return ak.server + "/source/saml/" + name + "/"
}

func (ak *authentik) challenge(t *testing.T, b *liveBrowser, answer map[string]string) *authentikChallenge {
	t.Helper()

	page := b.last.Request.URL
	slug := strings.Trim(strings.TrimPrefix(page.Path, "/if/flow/"), "/")
	target := ak.base + "/flows/executor/" + slug + "/?query=" + url.QueryEscape(page.RawQuery)
	method := http.MethodGet

	var body io.Reader = http.NoBody

	if answer != nil {
		data, err := json.Marshal(answer)
		require.NoError(t, err)

		method, body = http.MethodPost, bytes.NewReader(data)
	}

	r, err := http.NewRequestWithContext(t.Context(), method, target, body)
	require.NoError(t, err)

	r.Header.Set("Content-Type", "application/json")

	for _, cookie := range b.client.Jar.Cookies(page) {
		if cookie.Name == "authentik_csrf" {
			r.Header.Set("X-authentik-CSRF", cookie.Value)
		}
	}

	resp, err := b.client.Do(r)
	require.NoError(t, err)

	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	challenge := &authentikChallenge{}
	require.NoError(t, json.Unmarshal(data, challenge), string(data))

	b.body = string(data)

	return challenge
}

func (ak *authentik) browse(t *testing.T, username string) func(b *liveBrowser) bool {
	return func(b *liveBrowser) bool {
		if !strings.HasPrefix(b.last.Request.URL.Path, "/if/flow/") {
			return false
		}

		var answer map[string]string

		for range 10 {
			challenge := ak.challenge(t, b, answer)

			switch answer = map[string]string{"component": challenge.Component}; challenge.Component {
			case "ak-stage-identification":
				if username == "" {
					return false
				}

				answer["uid_field"] = username
			case "ak-stage-password":
				answer["password"] = username
			case "ak-stage-consent":
				answer["token"] = challenge.Token
			case "xak-flow-redirect":
				target, err := b.last.Request.URL.Parse(challenge.To)
				require.NoError(t, err)
				b.get(t, target.String())

				return true
			case "ak-stage-autosubmit":
				values := url.Values{}
				for name, value := range challenge.Attrs {
					values.Set(name, value)
				}

				b.submit(t, challenge.URL, values)

				return true
			case "ak-provider-saml-native-logout":
				if challenge.Complete {
					continue
				}

				ak.send(t, b, challenge.PostURL, challenge.RedirectURL, challenge.SAMLRequest, challenge.SAMLResponse, challenge.RelayState)

				return true
			case "ak-provider-iframe-logout":
				for _, logout := range challenge.LogoutURLs {
					frame := &liveBrowser{client: b.client}
					if logout.Binding == "post" {
						ak.send(t, frame, logout.URL, "", logout.SAMLRequest, logout.SAMLResponse, logout.RelayState)
					} else {
						ak.send(t, frame, "", logout.URL, "", "", "")
					}

					frame.settle(t, nil)
				}
			default:
				return false
			}
		}

		return false
	}
}

func (ak *authentik) whoami(t *testing.T, b *liveBrowser) authentikUser {
	t.Helper()

	visitor := &liveBrowser{client: b.client}
	visitor.get(t, ak.base+"/core/users/me/")

	var me struct {
		User authentikUser `json:"user"`
	}

	require.NoError(t, json.Unmarshal([]byte(visitor.body), &me), visitor.body)

	return me.User
}

func (ak *authentik) send(t *testing.T, b *liveBrowser, post, redirect, request, response, relayState string) {
	t.Helper()

	if redirect != "" {
		b.get(t, redirect)

		return
	}

	values := url.Values{}

	for name, value := range map[string]string{"SAMLRequest": request, "SAMLResponse": response, "RelayState": relayState} {
		if value != "" {
			values.Set(name, value)
		}
	}

	b.submit(t, post, values)
}

var _ samlidp.IssuancePolicy = authentikIssuance(nil)
