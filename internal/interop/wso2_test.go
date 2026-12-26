// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package interop

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestInteropLiveWSO2IDP(t *testing.T) {
	w := newWSO2(t)

	type have struct {
		config      map[string]any
		application map[string]any
		configure   func(sp *liveSP)
		binding     string
		logout      string
	}

	type expected struct {
		format    saml.NameIDFormat
		nameID    string
		signed    []string
		mail      bool
		err       string
		logoutErr error
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{
			name:     "ShouldLogInWithRedirect",
			have:     have{config: wso2Signed(nil), binding: saml.HTTPRedirectBinding},
			expected: expected{signed: []string{"Response", "Assertion"}},
		},
		{
			name:     "ShouldLogInWithPost",
			have:     have{config: wso2Signed(nil)},
			expected: expected{signed: []string{"Response", "Assertion"}},
		},
		{
			name: "ShouldLogInWithRSASHA512",
			have: have{config: wso2Signed(map[string]any{
				"responseSigning.signingAlgorithm":              "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
				"singleSignOnProfile.assertion.digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha512",
			})},
		},
		{
			// SAMLProf §4.4.4.2.
			name:     "ShouldRefuseUnsignedLogoutResponse",
			expected: expected{signed: []string{"Assertion"}, logoutErr: saml.ErrSignatureRequired},
		},
		{
			name:     "ShouldAllowUnsignedLogoutResponse",
			have:     have{configure: func(sp *liveSP) { sp.config().AllowUnsignedLogoutResponse = true }},
			expected: expected{signed: []string{"Assertion"}},
		},
		{
			name:     "ShouldLogInWithAssertionEncryptedWithGCM",
			have:     have{config: wso2Encrypted(true, wso2AES256GCM, keycloakRSAOAEP)},
			expected: expected{signed: []string{"Response"}},
		},
		{
			name:     "ShouldLogInWithAssertionEncryptedWithGCMAndOAEP11",
			have:     have{config: wso2Encrypted(true, wso2AES128GCM, wso2RSAOAEP11)},
			expected: expected{signed: []string{"Response"}},
		},
		{
			name:     "ShouldLogInWithAssertionEncryptedWithCBC",
			have:     have{config: wso2Encrypted(true, keycloakAES256CBC, keycloakRSAOAEP)},
			expected: expected{signed: []string{"Response"}},
		},
		{
			// SAMLProf §4.1.4.3 with errata E93.
			name:     "ShouldRefuseAssertionEncryptedWithCBCInUnsignedResponse",
			have:     have{config: wso2Encrypted(false, keycloakAES256CBC, keycloakRSAOAEP)},
			expected: expected{err: "is not encrypted with a block cipher in GCM mode"},
		},
		{
			name:     "ShouldLogInWithEmailAddress",
			have:     have{config: wso2Signed(nil), application: wso2Claims("emailaddress")},
			expected: expected{nameID: "alice@example.com"},
		},
		{
			name:     "ShouldLogInWithPersistentNameID",
			have:     have{config: wso2Signed(nil), configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.PersistentNameIDFormat }},
			expected: expected{format: saml.PersistentNameIDFormat},
		},
		{
			name:     "ShouldLogInWithTransientNameID",
			have:     have{config: wso2Signed(nil), configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.TransientNameIDFormat }},
			expected: expected{format: saml.TransientNameIDFormat},
		},
		{
			name:     "ShouldLogInWithUnspecifiedNameID",
			have:     have{config: wso2Signed(nil), configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.UnspecifiedNameIDFormat }},
			expected: expected{format: saml.UnspecifiedNameIDFormat},
		},
		{
			name: "ShouldLogInWithAttributes",
			have: have{
				config:      wso2Signed(map[string]any{"attributeProfile.enabled": true, "attributeProfile.alwaysIncludeAttributesInResponse": true}),
				application: wso2Claims("username"),
			},
			expected: expected{nameID: "alice", mail: true},
		},
		{
			name: "ShouldLogInWithAssertionConsumerServiceIndex",
			have: have{config: wso2Signed(nil), configure: func(sp *liveSP) { sp.config().RequestAcsByIndex = true }},
		},
		{
			name: "ShouldLogOutWithRedirect",
			have: have{config: wso2Signed(nil), logout: saml.HTTPRedirectBinding},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := newLiveSP(t, "wso2-"+strings.ToLower(tc.name), w.metadata(t))
			if tc.have.configure != nil {
				tc.have.configure(sp)
			}

			w.addSP(t, sp, tc.have.config, tc.have.application)

			b := newLiveBrowser(liveSPs(sp))
			sp.login(b, cmp.Or(tc.have.binding, saml.HTTPPostBinding), saml.HTTPPostBinding, nil)
			b.settle(t, w.login(t))

			if tc.expected.err != "" {
				require.Contains(t, liveError(sp.err), tc.expected.err)
				require.Nil(t, sp.assertion)

				return
			}

			assertion := sp.requireLogin(b)
			assert.Equal(t, liveRelayState, sp.relayState)
			assert.Equal(t, string(cmp.Or(tc.expected.format, saml.EmailAddressNameIDFormat)), assertion.Subject.NameID.Format)

			if tc.expected.nameID != "" {
				assert.Equal(t, tc.expected.nameID, assertion.Subject.NameID.Value)
			}

			if tc.expected.mail {
				assertLiveAttribute(t, assertion, "http://wso2.org/claims/emailaddress", "alice@example.com")
			}

			if tc.expected.signed != nil {
				assert.Equal(t, tc.expected.signed, liveSigned(t, sp.message))
			}

			sp.logout(b, cmp.Or(tc.have.logout, saml.HTTPPostBinding))
			b.settle(t, nil)

			if tc.expected.logoutErr != nil {
				require.True(t, sp.answered, b.where())
				require.ErrorIs(t, sp.logoutErr, tc.expected.logoutErr)

				return
			}

			sp.requireLogout(b)
		})
	}
}

func TestInteropLiveWSO2Artifact(t *testing.T) {
	w := newWSO2(t)

	type have struct {
		index    bool
		signed   bool
		response string
	}

	testCases := []struct {
		name     string
		have     have
		expected string
	}{
		{
			// SAMLBind §3.6.4.
			name:     "ShouldRefuseIndexThatIsNotInTheMetadata",
			have:     have{response: saml.HTTPArtifactBinding},
			expected: "ArtifactResolutionService with the index 0",
		},
		{name: "ShouldLogInWithIndexOfTheArtifact", have: have{index: true, response: saml.HTTPArtifactBinding}},
		{name: "ShouldLogInWithSignedResolve", have: have{index: true, signed: true, response: saml.HTTPArtifactBinding}},
		// SAMLProf §4.1.3.5.
		{name: "ShouldBeAnsweredWithArtifactForPost", have: have{index: true, response: saml.HTTPPostBinding}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, b := w.newSP(t, tc.name, map[string]any{
				"singleSignOnProfile.bindings":                                    []string{"HTTP_POST", "HTTP_REDIRECT", "ARTIFACT"},
				"singleSignOnProfile.enableSignatureValidationForArtifactBinding": tc.have.signed,
			})

			if tc.have.index {
				sp.store().IDPMetadata.IDPSSODescriptors[0].ArtifactResolutionServices[0].Index = 0
			}

			sp.login(b, saml.HTTPPostBinding, tc.have.response, nil)
			b.settle(t, w.login(t))
			require.True(t, b.last.Request.URL.Query().Has("SAMLart"), b.where())

			if tc.expected != "" {
				require.Contains(t, liveError(sp.err), tc.expected)

				return
			}

			sp.requireLogin(b)

			// SAMLBind §3.6.3.1.
			relayState, err := url.QueryUnescape(sp.relayState)
			require.NoError(t, err)
			assert.NotEqual(t, liveRelayState, sp.relayState)
			assert.Equal(t, liveRelayState, relayState)
		})
	}
}

func TestInteropLiveWSO2Requests(t *testing.T) {
	w := newWSO2(t)
	yes := true

	t.Run("ShouldAnswerPassiveRequestWithNoPassive", func(t *testing.T) {
		sp, b := w.newSP(t, "passive", nil)
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, func(request *saml.AuthnRequest) { request.IsPassive = &yes })
		b.settle(t, nil)

		var status *saml.StatusError

		require.ErrorAs(t, sp.err, &status, b.where())
		assert.Equal(t, saml.StatusNoPassive, status.SecondLevelField)
	})

	t.Run("ShouldLogInAgainWithForceAuthn", func(t *testing.T) {
		sp, b := w.newSP(t, "force", nil)
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, w.login(t))
		sp.requireLogin(b)

		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		sp.requireLogin(b)

		sp.config().ForceAuthn = &yes
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		require.Nil(t, sp.assertion)

		b.settle(t, w.login(t))
		sp.requireLogin(b)
	})

	t.Run("ShouldLogInWithAuthnContext", func(t *testing.T) {
		sp, b := w.newSP(t, "context", nil)
		sp.config().RequestedAuthnContext = &saml.RequestedAuthnContext{Comparison: "exact", AuthnContextClassRefs: []string{wso2ClassRef + "Password"}}
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, w.login(t))
		sp.requireLogin(b)
	})

	t.Run("ShouldRefuseAnotherAuthnContext", func(t *testing.T) {
		// SAMLCore §3.3.2.2.1.
		sp, b := w.newSP(t, "othercontext", nil)
		sp.config().RequestedAuthnContext = &saml.RequestedAuthnContext{Comparison: "exact", AuthnContextClassRefs: []string{wso2ClassRef + "PasswordProtectedTransport"}}
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, w.login(t))

		require.ErrorIs(t, sp.err, saml.ErrAuthnContextMismatch)
		assert.Contains(t, string(sp.message), saml.StatusSuccess)
		assert.Contains(t, string(sp.message), wso2ClassRef+"Password<")
	})

	t.Run("ShouldRefuseAnotherFormatThanRequested", func(t *testing.T) {
		// SAMLCore §3.4.1.1 with errata E15.
		sp, b := w.newSP(t, "policy", nil)
		sp.config().AuthnNameIDFormat = saml.PersistentNameIDFormat
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, w.login(t))
		require.ErrorIs(t, sp.err, saml.ErrNameIDPolicyNotMet)

		sp.config().AllowOtherNameIDFormat = true
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		assert.Equal(t, string(saml.EmailAddressNameIDFormat), sp.requireLogin(b).Subject.NameID.Format)
	})

	t.Run("ShouldNotBeAnsweredForUnsignedRequest", func(t *testing.T) {
		// SAMLCore §3.4.1.4.
		sp, b := w.newSP(t, "unsigned", nil)
		request, err := sp.MakeAuthenticationRequest(context.Background(), sp.GetSSOBindingLocation(context.Background(), saml.HTTPPostBinding), saml.HTTPPostBinding, saml.HTTPPostBinding)
		require.NoError(t, err)

		request.Signature = nil
		form, err := sp.PostForm(context.Background(), request, liveRelayState, "")
		require.NoError(t, err)

		action, values := liveFormFields(string(form))
		b.submit(t, action, values)
		b.settle(t, nil)

		assert.Contains(t, b.last.Request.URL.Path, "samlsso_notification.do", b.where())
		assert.NoError(t, sp.err)
		assert.Nil(t, sp.assertion)
	})

	t.Run("ShouldUseAliasOfTheEntityID", func(t *testing.T) {
		const alias = "https://wso2.example.com/idp"

		sp, b := w.newSP(t, "alias", map[string]any{"idpEntityIdAlias": alias})
		sp.store().IDPMetadata.EntityID = alias
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, w.login(t))
		assert.Equal(t, alias, sp.requireLogin(b).Issuer.Value)

		sp.logout(b, saml.HTTPPostBinding)
		b.settle(t, nil)
		sp.requireLogout(b)
	})
}

func TestInteropLiveWSO2NameIDOfTwoServiceProviders(t *testing.T) {
	w := newWSO2(t)

	testCases := []struct {
		name string
		have saml.NameIDFormat
	}{
		// SAMLCore §8.3.7.
		{name: "ShouldGiveTheSamePersistentNameID", have: saml.PersistentNameIDFormat},
		// SAMLCore §8.3.8.
		{name: "ShouldGiveTheSameTransientNameID", have: saml.TransientNameIDFormat},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			names := []string{"nameid-one", "nameid-two"}
			values := make([]string, 0, len(names))

			for _, name := range names {
				sp := newLiveSP(t, "wso2-"+name, w.metadata(t))
				sp.config().AuthnNameIDFormat = tc.have
				w.addSP(t, sp, wso2Signed(nil), nil)

				b := newLiveBrowser(liveSPs(sp))
				sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
				b.settle(t, w.login(t))

				nameID := sp.requireLogin(b).Subject.NameID
				assert.Equal(t, string(tc.have), nameID.Format)

				values = append(values, nameID.Value)
			}

			assert.Equal(t, values[0], values[1])
		})
	}
}

func TestInteropLiveWSO2Initiated(t *testing.T) {
	w := newWSO2(t)

	const back = "https://wso2-initiated.example.com/bye"

	sp, b := w.newSP(t, "initiated", map[string]any{
		"singleSignOnProfile.enableIdpInitiatedSingleSignOn": true,
		"singleLogoutProfile.idpInitiatedSingleLogout":       map[string]any{"enabled": true, "returnToUrls": []string{back}},
	})
	sp.config().AllowIDPInitiated = true

	b.get(t, w.base+"/samlsso?spEntityID="+url.QueryEscape(sp.config().EntityID))
	b.settle(t, w.login(t))
	sp.requireLogin(b)

	b.get(t, w.base+"/samlsso?slo=true&spEntityID="+url.QueryEscape(sp.config().EntityID)+"&returnTo="+url.QueryEscape(back))
	b.settle(t, nil)
	require.NoError(t, sp.logoutErr, liveError(sp.logoutErr))
	require.Len(t, sp.ended, 1)
	assert.Equal(t, sp.assertion.Subject.NameID.Value, sp.ended[0].NameID.Value)
	assert.Equal(t, back, b.last.Request.URL.String())
}

func TestInteropLiveWSO2LogoutPropagation(t *testing.T) {
	w := newWSO2(t)

	type have struct {
		method string
		claim  string
	}

	testCases := []struct {
		name     string
		have     have
		expected bool
	}{
		{name: "ShouldPropagateWithPost", have: have{method: "FRONTCHANNEL_HTTP_POST"}, expected: true},
		{name: "ShouldPropagateWithRedirect", have: have{method: "FRONTCHANNEL_HTTP_REDIRECT"}, expected: true},
		{name: "ShouldPropagateFromTheServer", have: have{method: "BACKCHANNEL"}, expected: true},
		{name: "ShouldPropagateFromTheServerWithAnotherSubject", have: have{method: "BACKCHANNEL", claim: "emailaddress"}, expected: true},
		// SAMLProf §4.4.4.1.
		{name: "ShouldPropagateNameIDOfAnotherWithPost", have: have{method: "FRONTCHANNEL_HTTP_POST", claim: "emailaddress"}},
		{name: "ShouldPropagateNameIDOfAnotherWithRedirect", have: have{method: "FRONTCHANNEL_HTTP_REDIRECT", claim: "emailaddress"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			name := "wso2-" + strings.ToLower(tc.name)
			one, two := newLiveSP(t, name+"-one", w.metadata(t)), newLiveSP(t, name+"-two", w.metadata(t))

			if tc.have.method == "BACKCHANNEL" {
				one.config().SloURL = mustParseURL(liveBackChannel(t, one) + "/slo")
			}

			config := wso2Signed(map[string]any{"singleLogoutProfile.logoutMethod": tc.have.method})

			var application map[string]any
			if tc.have.claim != "" {
				application = wso2Claims(tc.have.claim)
			}

			w.addSP(t, one, config, application)
			w.addSP(t, two, config, nil)

			b := newLiveBrowser(liveSPs(one, two))

			for _, sp := range []*liveSP{one, two} {
				sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
				b.settle(t, w.login(t))
				sp.requireLogin(b)
			}

			// SAMLCore §2.7.2.
			assert.Equal(t, one.assertion.AuthnStatements[0].SessionIndex, two.assertion.AuthnStatements[0].SessionIndex)

			two.logout(b, saml.HTTPPostBinding)
			b.settle(t, nil)
			two.requireLogout(b)

			require.EventuallyWithT(t, func(c *assert.CollectT) {
				one.mu.Lock()
				defer one.mu.Unlock()

				require.NoError(c, one.logoutErr, liveError(one.logoutErr))
				require.Len(c, one.ended, 1)
			}, 5*time.Second, 50*time.Millisecond)

			from := two
			if tc.expected {
				from = one
			}

			assert.Equal(t, from.assertion.Subject.NameID.Value, one.ended[0].NameID.Value)
			assert.Equal(t, []saml.SessionIndex{{Value: one.assertion.AuthnStatements[0].SessionIndex}}, one.ended[0].SessionIndexes)
		})
	}
}

func TestInteropLiveWSO2LogoutWithoutSession(t *testing.T) {
	w := newWSO2(t)

	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		// SAMLProf §4.4.3.5.
		{name: "ShouldNotBeAnsweredWithLogoutFromTheServer", have: "BACKCHANNEL"},
		{name: "ShouldBeAnsweredWithLogoutByPost", have: "FRONTCHANNEL_HTTP_POST", expected: true},
		{name: "ShouldBeAnsweredWithLogoutByRedirect", have: "FRONTCHANNEL_HTTP_REDIRECT", expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, b := w.newSP(t, tc.name, map[string]any{"singleLogoutProfile.logoutMethod": tc.have})
			sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
			b.settle(t, w.login(t))
			sp.requireLogin(b)

			sp.logout(b, saml.HTTPPostBinding)
			b.settle(t, nil)
			sp.requireLogout(b)

			sp.logout(b, saml.HTTPPostBinding)
			b.settle(t, nil)

			if tc.expected {
				sp.requireLogout(b)

				return
			}

			assert.False(t, sp.answered)
			assert.Contains(t, b.last.Request.URL.Path, "samlsso_logout.do", b.where())
		})
	}
}

func TestInteropLiveWSO2SP(t *testing.T) {
	w := newWSO2(t)

	type have struct {
		config    map[string]string
		configure func(idp *liveIDP)
		register  func(sp *saml.SPSSODescriptor)
	}

	type expected struct {
		format    saml.NameIDFormat
		force     bool
		resolved  bool
		refused   bool
		logoutErr string
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{name: "ShouldLogInWithRedirect"},
		{name: "ShouldLogInWithPost", have: have{config: map[string]string{"RequestMethod": "post"}}},
		{
			name: "ShouldLogInWithRSASHA512",
			have: have{config: map[string]string{"RequestMethod": "post", "SignatureAlgorithm": "RSA with SHA512", "DigestAlgorithm": "SHA512"}},
		},
		{name: "ShouldLogInWithResponseSigned", have: have{config: map[string]string{"IsAuthnRespSigned": "true"}}},
		{
			name: "ShouldLogInWithAssertionEncrypted",
			have: have{config: map[string]string{"IsAssertionEncrypted": "true"}, register: wso2Encrypting},
		},
		{
			// SAMLConform §3.4.
			name: "ShouldFailWithNameIDEncrypted",
			have: have{config: map[string]string{"IsAssertionEncrypted": "true"}, register: wso2Encrypting, configure: func(idp *liveIDP) {
				idp.config.ElementEncryptionPolicy = samlidp.DefaultElementEncryptionPolicy{NameIDServiceProviders: []string{wso2ServiceProvider}}
			}},
			expected: expected{refused: true},
		},
		{
			name:     "ShouldLogInWithPersistentNameID",
			have:     have{config: map[string]string{"IncludeNameIDPolicy": "true", "NameIDType": string(saml.PersistentNameIDFormat)}},
			expected: expected{format: saml.PersistentNameIDFormat},
		},
		{
			name:     "ShouldLogInWithTransientNameID",
			have:     have{config: map[string]string{"IncludeNameIDPolicy": "true", "NameIDType": string(saml.TransientNameIDFormat)}},
			expected: expected{format: saml.TransientNameIDFormat},
		},
		{
			name:     "ShouldLogInWithForceAuthn",
			have:     have{config: map[string]string{"ForceAuthentication": "yes"}},
			expected: expected{force: true},
		},
		{
			name: "ShouldLogInWithArtifact",
			have: have{
				config: map[string]string{
					"ISArtifactBindingEnabled": "true", "ISArtifactResolveReqSigned": "true", "ISArtifactResponseSigned": "true", "IncludeProtocolBinding": "no",
				},
				register: func(sp *saml.SPSSODescriptor) { sp.AssertionConsumerServices[0].Binding = saml.HTTPArtifactBinding },
			},
			expected: expected{resolved: true},
		},
		{
			// SAMLProf §4.4.3.1.
			name:     "ShouldRefuseUnsignedLogoutRequest",
			have:     have{config: map[string]string{"IsLogoutReqSigned": "false"}},
			expected: expected{logoutErr: "request is not signed"},
		},
		{
			name: "ShouldAllowUnsignedLogoutRequest",
			have: have{config: map[string]string{"IsLogoutReqSigned": "false"}, configure: func(idp *liveIDP) {
				idp.config.UnsignedLogoutPolicy = samlidp.UnsignedLogoutServiceProviders{wso2ServiceProvider}
			}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp, sp := newLiveIDP(t, "bob"), newLiveSP(t, "wso2-federated", w.metadata(t))
			if tc.have.configure != nil {
				tc.have.configure(idp)
			}

			var resolved atomic.Int32

			config := map[string]string{"ISAuthnReqSigned": "true", "IsLogoutReqSigned": "true"}
			maps.Copy(config, tc.have.config)

			if tc.expected.resolved {
				idp.config.ArtifactResolutionURL = mustParseURL(liveBackChannel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					resolved.Add(1)
					idp.ServeHTTP(w, r)
				})) + "/saml/artifact")
				config["ArtifactResolveUrl"] = idp.config.ArtifactResolutionURL.String()
			}

			w.addIDP(t, idp, sp, config)

			if tc.have.register != nil {
				tc.have.register(&idp.sp.SPSSODescriptors[0])
			}

			var requests []*saml.AuthnRequest

			b := newLiveBrowser(wso2Hosts(idp, sp, func(r *http.Request) {
				if request, err := samlidp.NewAuthnRequest(idp.Provider, r); err == nil && request.Validate() == nil {
					requests = append(requests, &request.Request)
				}
			}))
			sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
			b.settle(t, nil)
			require.Empty(t, idp.errs)

			if tc.expected.refused {
				require.Nil(t, sp.assertion)
				assert.Contains(t, b.last.Request.URL.Path, "samlsso_notification.do", b.where())

				return
			}

			sp.requireLogin(b)
			assert.Equal(t, tc.expected.resolved, resolved.Load() != 0)

			require.Len(t, requests, 1)
			assert.Equal(t, tc.expected.force, requests[0].ForceAuthn != nil && *requests[0].ForceAuthn)

			if tc.expected.format != "" {
				require.NotNil(t, requests[0].NameIDPolicy)
				require.NotNil(t, requests[0].NameIDPolicy.Format)
				assert.Equal(t, string(tc.expected.format), *requests[0].NameIDPolicy.Format)
			}

			sp.logout(b, saml.HTTPPostBinding)
			b.settle(t, nil)

			if tc.expected.logoutErr != "" {
				require.Contains(t, strings.Join(idp.errs, "\n"), tc.expected.logoutErr)
				assert.Zero(t, idp.sessions.terminated)

				return
			}

			require.Empty(t, idp.errs)
			sp.requireLogout(b)
			assert.Equal(t, 1, idp.sessions.terminated)
		})
	}
}

func TestInteropLiveWSO2SPLogout(t *testing.T) {
	w := newWSO2(t)

	type have struct {
		config   map[string]string
		register func(sp *saml.SPSSODescriptor)
	}

	type expected struct {
		status   int
		response bool
		ended    bool
		partial  bool
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{name: "ShouldFailByDefault", expected: expected{status: http.StatusInternalServerError}},
		{
			// SAMLProf §4.4.3.4.
			name:     "ShouldAnswerAtTheSingleSignOnService",
			have:     have{config: map[string]string{"IsSLORequestAccepted": "true", "IsAuthnRespSigned": "true"}},
			expected: expected{status: http.StatusBadRequest, response: true, ended: true},
		},
		{
			name:     "ShouldBePartialWithoutSingleLogoutService",
			have:     have{register: func(sp *saml.SPSSODescriptor) { sp.SingleLogoutServices = nil }},
			expected: expected{status: http.StatusNoContent, partial: true},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp, sp := newLiveIDP(t, "bob"), newLiveSP(t, "wso2-federated", w.metadata(t))
			w.addIDP(t, idp, sp, tc.have.config)

			if tc.have.register != nil {
				tc.have.register(&idp.sp.SPSSODescriptors[0])
			}

			var requests, responses int

			b := newLiveBrowser(wso2Hosts(idp, sp, func(r *http.Request) {
				if r.Form.Has("SAMLResponse") {
					responses++
				} else {
					requests++
				}
			}))
			sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
			b.settle(t, nil)
			sp.requireLogin(b)
			require.Equal(t, 1, requests)

			b.get(t, "https://idp.example.com/start-logout")
			b.settle(t, nil)
			assert.Equal(t, tc.expected.status, b.last.StatusCode, b.where())
			assert.Equal(t, tc.expected.response, responses == 1)

			if tc.expected.partial {
				require.NotNil(t, idp.sessions.result, b.where())
				assert.True(t, idp.sessions.result.Partial())
			} else {
				assert.Nil(t, idp.sessions.result)
			}

			sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
			b.settle(t, nil)
			sp.requireLogin(b)
			assert.Equal(t, tc.expected.ended, requests == 2)
		})
	}
}

func TestInteropLiveWSO2SPResponses(t *testing.T) {
	w := newWSO2(t)

	type have struct {
		config map[string]string
		change func(t *testing.T, response string) string
	}

	unsigned := func(t *testing.T, response string) string {
		t.Helper()

		data, err := base64.StdEncoding.DecodeString(response)
		require.NoError(t, err)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(data))

		for _, signature := range doc.FindElements("//Signature") {
			signature.Parent().RemoveChild(signature)
		}

		data, err = doc.WriteToBytes()
		require.NoError(t, err)

		return base64.StdEncoding.EncodeToString(bytes.ReplaceAll(data, []byte("bob@example.com"), []byte("mallory@example.com")))
	}

	testCases := []struct {
		name     string
		have     have
		expected bool
	}{
		{name: "ShouldRefuseUnsignedAssertion", have: have{change: unsigned}},
		{
			name: "ShouldRefuseUnsignedResponse",
			have: have{config: map[string]string{"isAssertionSigned": "false", "IsAuthnRespSigned": "true"}, change: unsigned},
		},
		// SAMLProf §4.1.4.5.
		{name: "ShouldAcceptForgedAssertion", have: have{config: map[string]string{"isAssertionSigned": "false"}, change: unsigned}, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp, sp := newLiveIDP(t, "bob"), newLiveSP(t, "wso2-federated", w.metadata(t))
			w.addIDP(t, idp, sp, tc.have.config)

			handler := wso2Hosts(idp, sp, nil)
			b := newLiveBrowser(handler)

			sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
			action, fields := liveFormFields(b.body)
			require.True(t, fields.Has("SAMLResponse"), b.where())

			fields.Set("SAMLResponse", tc.have.change(t, fields.Get("SAMLResponse")))
			b.submit(t, action, fields)
			b.settle(t, nil)

			if tc.expected {
				sp.requireLogin(b)
			} else {
				require.Nil(t, sp.assertion, b.where())
			}
		})
	}
}

type wso2 struct {
	*liveAPI
}

func newWSO2(t *testing.T) *wso2 {
	t.Helper()

	w := &wso2{liveAPI: &liveAPI{base: liveServer(t, "SAML_INTEROP_WSO2"), header: http.Header{
		"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin"))},
		"Accept":        {"application/json"},
	}}}

	w.json(t, http.MethodPost, "/scim2/Users", map[string]any{
		"userName": "alice", "password": wso2Password,
		"name":   map[string]any{"givenName": "Alice", "familyName": "Example"},
		"emails": []any{map[string]any{"value": "alice@example.com", "primary": true}},
	}, nil, http.StatusConflict)

	return w
}

func (w *wso2) metadata(t *testing.T) *saml.EntityDescriptor {
	t.Helper()

	return liveMetadata(t, liveGet(t, w.base+"/identity/metadata/saml2"))
}

func (w *wso2) remove(t *testing.T, collection, list, name string) {
	t.Helper()

	var found map[string]json.RawMessage

	w.json(t, http.MethodGet, collection+"?filter="+url.QueryEscape("name eq "+name), nil, &found)

	var entries []struct {
		ID string `json:"id"`
	}

	if found[list] != nil {
		require.NoError(t, json.Unmarshal(found[list], &entries))
	}

	for _, entry := range entries {
		w.call(t, http.MethodDelete, collection+"/"+entry.ID, "application/json", nil)
	}
}

func (w *wso2) newSP(t *testing.T, name string, config map[string]any) (*liveSP, *liveBrowser) {
	t.Helper()

	sp := newLiveSP(t, "wso2-"+strings.ToLower(name), w.metadata(t))
	w.addSP(t, sp, wso2Signed(config), nil)

	return sp, newLiveBrowser(liveSPs(sp))
}

func (w *wso2) addSP(t *testing.T, sp *liveSP, config, application map[string]any) {
	t.Helper()

	name := sp.config().AcsURL.Hostname()
	w.remove(t, wso2Applications, "applications", name)

	body := map[string]any{
		"name":                         name,
		"inboundProtocolConfiguration": map[string]any{"saml": map[string]any{"metadataFile": base64.StdEncoding.EncodeToString(sp.metadata())}},
		"advancedConfigurations":       map[string]any{"skipLoginConsent": true, "skipLogoutConsent": true},
	}
	maps.Copy(body, application)

	data, err := json.Marshal(body)
	require.NoError(t, err)

	location := mustParseURL(string(w.call(t, http.MethodPost, wso2Applications, "application/json", data)))

	if config == nil {
		return
	}

	var inbound map[string]any

	path := location.Path + "/inbound-protocols/saml"
	w.json(t, http.MethodGet, path, nil, &inbound)
	wso2Set(inbound, config)
	w.json(t, http.MethodPut, path, map[string]any{"manualConfiguration": inbound}, nil)
}

func (w *wso2) addIDP(t *testing.T, idp *liveIDP, sp *liveSP, config map[string]string) {
	t.Helper()

	name := sp.config().AcsURL.Hostname()
	w.remove(t, wso2Applications, "applications", name)
	w.remove(t, wso2Providers, "identityProviders", name)

	type property struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}

	authenticator := map[string]any{"authenticatorId": wso2Authenticator, "isEnabled": true, "isDefault": true, "properties": []property{
		{Key: "SelectMode", Value: "Metadata File Configuration"},
		{Key: "meta_data_saml", Value: base64.StdEncoding.EncodeToString(idp.metadata())},
		{Key: "SPEntityId", Value: wso2ServiceProvider},
	}}

	var created struct {
		ID string `json:"id"`
	}

	w.json(t, http.MethodPost, wso2Providers, map[string]any{
		"name":                    name,
		"federatedAuthenticators": map[string]any{"defaultAuthenticatorId": wso2Authenticator, "authenticators": []any{authenticator}},
	}, &created)

	if config != nil {
		var imported struct {
			Properties []property `json:"properties"`
		}

		path := wso2Providers + "/" + created.ID + "/federated-authenticators/" + wso2Authenticator
		w.json(t, http.MethodGet, path, nil, &imported)

		values := map[string]string{}
		for _, p := range imported.Properties {
			values[p.Key] = p.Value
		}

		maps.Copy(values, config)

		values["SelectMode"] = "Manual Configuration"
		properties := make([]property, 0, len(values))

		for key, value := range values {
			if value != "" {
				properties = append(properties, property{Key: key, Value: value})
			}
		}

		authenticator["properties"] = properties
		w.json(t, http.MethodPut, path, authenticator, nil)
	}

	w.addSP(t, sp, wso2Signed(nil), map[string]any{"authenticationSequence": map[string]any{
		"type": "USER_DEFINED", "subjectStepId": 1, "attributeStepId": 1,
		"steps": []any{map[string]any{"id": 1, "options": []any{map[string]any{"idp": name, "authenticator": "SAMLSSOAuthenticator"}}}},
	}})

	slo := w.base + "/identity/saml/slo"
	acs := w.base + "/commonauth"

	idp.sp = &saml.EntityDescriptor{EntityID: wso2ServiceProvider, SPSSODescriptors: []saml.SPSSODescriptor{{
		SSODescriptor: saml.SSODescriptor{
			RoleDescriptor: saml.RoleDescriptor{
				ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
				KeyDescriptors:             w.metadata(t).IDPSSODescriptors[0].KeyDescriptors,
			},
			SingleLogoutServices: []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: slo, ResponseLocation: acs}},
		},
		AssertionConsumerServices: []saml.IndexedEndpoint{{Binding: saml.HTTPPostBinding, Location: acs, Index: 1}},
	}}}
}

func (w *wso2) login(t *testing.T) func(b *liveBrowser) bool {
	return func(b *liveBrowser) bool {
		action, values := liveFormFields(b.body)
		if !values.Has("password") {
			return false
		}

		values.Set("username", "alice")
		values.Set("password", wso2Password)
		b.submit(t, action, values)

		return true
	}
}

func wso2Hosts(idp *liveIDP, sp *liveSP, observe func(r *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "idp.example.com" {
			sp.ServeHTTP(w, r)

			return
		}

		if observe != nil && r.URL.Path == "/saml/sso" {
			var body []byte
			if r.Body != nil {
				body, _ = io.ReadAll(r.Body)
			}

			seen := r.Clone(r.Context())
			seen.Body = io.NopCloser(bytes.NewReader(body))
			_ = seen.ParseForm()
			observe(seen)

			r.Body = io.NopCloser(bytes.NewReader(body))
		}

		idp.ServeHTTP(w, r)
	})
}

func wso2Encrypting(sp *saml.SPSSODescriptor) {
	sp.KeyDescriptors = append(sp.KeyDescriptors, saml.KeyDescriptor{Use: "encryption", KeyInfo: sp.KeyDescriptors[0].KeyInfo})
}

func wso2Signed(changes map[string]any) map[string]any {
	config := map[string]any{"responseSigning.enabled": true, "singleLogoutProfile.logoutMethod": "FRONTCHANNEL_HTTP_POST"}
	maps.Copy(config, changes)

	return config
}

func wso2Encrypted(signed bool, block, key string) map[string]any {
	return map[string]any{"responseSigning.enabled": signed, "singleSignOnProfile.assertion.encryption": map[string]any{
		"enabled": true, "assertionEncryptionAlgorithm": block, "keyEncryptionAlgorithm": key,
	}}
}

func wso2Claims(subject string) map[string]any {
	claim := func(name string) map[string]any { return map[string]any{"uri": "http://wso2.org/claims/" + name} }

	return map[string]any{"claimConfiguration": map[string]any{
		"dialect":         "LOCAL",
		"subject":         map[string]any{"claim": claim(subject)},
		"requestedClaims": []any{map[string]any{"claim": claim("emailaddress"), "mandatory": true}},
	}}
}

func wso2Set(config, changes map[string]any) {
	for path, value := range changes {
		set := config

		for {
			name, rest, nested := strings.Cut(path, ".")
			if !nested {
				set[name] = value

				break
			}

			next, ok := set[name].(map[string]any)
			if !ok {
				next = map[string]any{}
				set[name] = next
			}

			set, path = next, rest
		}
	}
}
