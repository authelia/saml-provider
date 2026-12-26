// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package interop

import (
	"bytes"
	"cmp"
	"encoding/json"
	"maps"
	"mime/multipart"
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

func TestInteropLiveKeycloakIDP(t *testing.T) {
	k := newKeycloak(t, "interop-idp")

	type have struct {
		attributes map[string]string
		configure  func(sp *liveSP)
		binding    string
		response   string
		logout     string
	}

	type expected struct {
		format    saml.NameIDFormat
		signed    []string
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
			have:     have{attributes: keycloakPlain(nil), binding: saml.HTTPRedirectBinding},
			expected: expected{signed: []string{"Response", "Assertion"}},
		},
		{
			name:     "ShouldLogInWithPost",
			have:     have{attributes: keycloakPlain(nil)},
			expected: expected{signed: []string{"Response", "Assertion"}},
		},
		{
			name: "ShouldLogInWithArtifact",
			have: have{attributes: map[string]string{"saml.artifact.binding": "true"}, response: saml.HTTPArtifactBinding},
		},
		{
			name: "ShouldLogInWithRSASHA512",
			have: have{attributes: map[string]string{"saml.signature.algorithm": "RSA_SHA512"}},
		},
		{
			name:     "ShouldLogInWithOnlyTheResponseSigned",
			have:     have{attributes: keycloakPlain(map[string]string{"saml.assertion.signature": "false"})},
			expected: expected{signed: []string{"Response"}},
		},
		{
			name: "ShouldLogInWithOnlyTheAssertionSigned",
			have: have{
				attributes: keycloakPlain(map[string]string{"saml.server.signature": "false"}),
				configure:  func(sp *liveSP) { sp.config().AllowUnsignedLogoutResponse = true },
			},
			expected: expected{signed: []string{"Assertion"}},
		},
		{
			name:     "ShouldLogInWithAssertionEncryptedWithGCM",
			expected: expected{signed: []string{"Response"}},
		},
		{
			name: "ShouldLogInWithAssertionEncryptedWithCBC",
			have: have{attributes: map[string]string{
				"saml.encryption.algorithm": keycloakAES256CBC, "saml.encryption.keyAlgorithm": keycloakRSAOAEP,
			}},
			expected: expected{signed: []string{"Response"}},
		},
		{
			// SAMLProf §4.1.4.3 with errata E93.
			name: "ShouldRefuseAssertionEncryptedWithCBCInUnsignedResponse",
			have: have{attributes: map[string]string{
				"saml.server.signature": "false", "saml.encryption.algorithm": keycloakAES256CBC, "saml.encryption.keyAlgorithm": keycloakRSAOAEP,
			}},
			expected: expected{err: "is not encrypted with a block cipher in GCM mode"},
		},
		{
			name:     "ShouldLogInWithEmailAddress",
			have:     have{configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.EmailAddressNameIDFormat }},
			expected: expected{format: saml.EmailAddressNameIDFormat},
		},
		{
			name:     "ShouldLogInWithPersistentNameID",
			have:     have{configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.PersistentNameIDFormat }},
			expected: expected{format: saml.PersistentNameIDFormat},
		},
		{
			name:     "ShouldLogInWithTransientNameID",
			have:     have{configure: func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.TransientNameIDFormat }},
			expected: expected{format: saml.TransientNameIDFormat},
		},
		{
			name:     "ShouldLogInWithFormatOfTheClient",
			have:     have{attributes: map[string]string{keycloakFormat: "email"}},
			expected: expected{format: saml.EmailAddressNameIDFormat},
		},
		{
			// SAMLCore §3.4.1.1 with errata E15.
			name: "ShouldRefuseAnotherFormatThanRequested",
			have: have{
				attributes: map[string]string{keycloakFormat: "email", "saml_force_name_id_format": "true"},
				configure:  func(sp *liveSP) { sp.config().AuthnNameIDFormat = saml.PersistentNameIDFormat },
			},
			expected: expected{err: "the Format of the NameID is"},
		},
		{
			name: "ShouldLogInWithAnotherFormatWhenAllowed",
			have: have{
				attributes: map[string]string{keycloakFormat: "email", "saml_force_name_id_format": "true"},
				configure: func(sp *liveSP) {
					sp.config().AuthnNameIDFormat, sp.config().AllowOtherNameIDFormat = saml.PersistentNameIDFormat, true
				},
			},
			expected: expected{format: saml.EmailAddressNameIDFormat},
		},
		{
			name: "ShouldLogInWithAssertionConsumerServiceIndex",
			have: have{configure: func(sp *liveSP) { sp.config().RequestAcsByIndex = true }},
		},
		{
			name: "ShouldLogOutWithRedirect",
			have: have{logout: saml.HTTPRedirectBinding},
		},
		{
			// SAMLProf §4.4.4.2.
			name:     "ShouldRefuseUnsignedLogoutResponse",
			have:     have{attributes: map[string]string{"saml.server.signature": "false"}},
			expected: expected{logoutErr: saml.ErrSignatureRequired},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := newLiveSP(t, strings.ToLower(tc.name), k.metadata(t))
			if tc.have.configure != nil {
				tc.have.configure(sp)
			}

			k.addSP(t, sp, true, tc.have.attributes)

			b := newLiveBrowser(liveSPs(sp))
			sp.login(b, cmp.Or(tc.have.binding, saml.HTTPPostBinding), cmp.Or(tc.have.response, saml.HTTPPostBinding), nil)
			b.settle(t, k.login(t))

			if tc.expected.err != "" {
				require.Contains(t, liveError(sp.err), tc.expected.err)
				require.Nil(t, sp.assertion)

				return
			}

			assertion := sp.requireLogin(b)
			assert.Equal(t, liveRelayState, sp.relayState)
			assert.Equal(t, string(cmp.Or(tc.expected.format, saml.UnspecifiedNameIDFormat)), assertion.Subject.NameID.Format)
			assertLiveAttribute(t, assertion, saml.MailAttributeName, "alice@example.com")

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

func TestInteropLiveKeycloakRequests(t *testing.T) {
	k := newKeycloak(t, "interop-requests")
	yes := true

	newSP := func(t *testing.T, name string, attributes map[string]string) (*liveSP, *liveBrowser) {
		t.Helper()

		sp := newLiveSP(t, name, k.metadata(t))
		k.addSP(t, sp, true, attributes)

		return sp, newLiveBrowser(liveSPs(sp))
	}

	t.Run("ShouldAnswerPassiveRequestWithNoPassive", func(t *testing.T) {
		sp, b := newSP(t, "passive", nil)
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, func(request *saml.AuthnRequest) { request.IsPassive = &yes })
		b.settle(t, nil)

		var status *saml.StatusError

		require.ErrorAs(t, sp.err, &status, b.where())
		assert.Equal(t, saml.StatusNoPassive, status.SecondLevelField)
	})

	t.Run("ShouldLogInAgainWithForceAuthn", func(t *testing.T) {
		sp, b := newSP(t, "force", nil)
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, k.login(t))
		sp.requireLogin(b)

		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		sp.requireLogin(b)

		sp.config().ForceAuthn = &yes
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, nil)
		require.Nil(t, sp.assertion)

		b.settle(t, k.login(t))
		sp.requireLogin(b)
	})

	t.Run("ShouldNotBeAnsweredForEncryptedNameID", func(t *testing.T) {
		// SAMLCore §3.4.1.1.
		sp, b := newSP(t, "encrypted", nil)
		sp.config().EncryptNameID = true
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, k.login(t))

		assert.Equal(t, http.StatusBadRequest, b.last.StatusCode)
		assert.Contains(t, b.where(), "Unsupported NameIDFormat")
		assert.NoError(t, sp.err)
		assert.Nil(t, sp.assertion)
	})

	t.Run("ShouldRefuseAnotherAuthnContext", func(t *testing.T) {
		// SAMLCore §3.3.2.2.1.
		sp, b := newSP(t, "context", keycloakPlain(nil))
		sp.config().RequestedAuthnContext = &saml.RequestedAuthnContext{
			Comparison: "exact", AuthnContextClassRefs: []string{"urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"},
		}
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, k.login(t))

		require.ErrorIs(t, sp.err, saml.ErrAuthnContextMismatch)
		assert.Contains(t, string(sp.message), saml.StatusSuccess)
		assert.Contains(t, string(sp.message), "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified")
	})

	t.Run("ShouldLogInWithoutRequest", func(t *testing.T) {
		sp, b := newSP(t, "initiated", map[string]string{"saml_idp_initiated_sso_url_name": "initiated"})
		sp.config().AllowIDPInitiated = true

		b.get(t, k.realm+"/protocol/saml/clients/initiated")
		b.settle(t, k.login(t))
		sp.requireLogin(b)
	})
}

func TestInteropLiveKeycloakLogoutPropagation(t *testing.T) {
	k := newKeycloak(t, "interop-logout")

	type have struct {
		attribute   string
		unreachable bool
	}

	testCases := []struct {
		name     string
		have     have
		expected int
	}{
		{name: "ShouldPropagateThroughTheBrowser", expected: 1},
		{name: "ShouldPropagateWithPostFromTheServer", have: have{attribute: "saml_single_logout_service_url_post"}, expected: 1},
		{name: "ShouldPropagateWithSOAP", have: have{attribute: "saml_single_logout_service_url_soap"}, expected: 1},
		{
			// SAMLCore §3.7.3.2.
			name: "ShouldNotSayThatOneIsUnreachable",
			have: have{attribute: "saml_single_logout_service_url_soap", unreachable: true},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.ToLower(tc.name)
			one, two := newLiveSP(t, name+"-one", k.metadata(t)), newLiveSP(t, name+"-two", k.metadata(t))

			var attributes map[string]string

			if tc.have.attribute != "" {
				back := "http://127.0.0.1:9"
				if !tc.have.unreachable {
					back = liveBackChannel(t, one)
				}

				one.config().SloURL = mustParseURL(back + "/slo")
				attributes = map[string]string{tc.have.attribute: back + "/slo"}
			}

			k.addSP(t, one, tc.have.attribute == "", attributes)
			k.addSP(t, two, true, nil)

			b := k.loginAll(t, one, two)

			two.logout(b, saml.HTTPPostBinding)
			b.settle(t, nil)
			two.requireLogout(b)
			assert.NotContains(t, string(two.message), saml.StatusPartialLogout)

			require.NoError(t, one.logoutErr, liveError(one.logoutErr))
			require.Len(t, one.ended, tc.expected)

			for _, request := range one.ended {
				assert.Equal(t, one.assertion.Subject.NameID.Value, request.NameID.Value)
				assert.Equal(t, []saml.SessionIndex{{Value: one.assertion.AuthnStatements[0].SessionIndex}}, request.SessionIndexes)
			}
		})
	}

	t.Run("ShouldRefuseUnsignedLogoutRequest", func(t *testing.T) {
		// SAMLProf §4.4.4.1.
		one, two := newLiveSP(t, "unsigned-one", k.metadata(t)), newLiveSP(t, "unsigned-two", k.metadata(t))
		k.addSP(t, one, true, map[string]string{"saml.server.signature": "false"})
		k.addSP(t, two, true, nil)

		b := k.loginAll(t, one, two)

		two.logout(b, saml.HTTPPostBinding)
		b.settle(t, nil)

		require.ErrorIs(t, one.logoutErr, saml.ErrSignatureRequired, liveError(one.logoutErr))
		assert.Empty(t, one.ended)
		assert.False(t, two.answered)
	})
}

func TestInteropLiveKeycloakSP(t *testing.T) {
	k := newKeycloak(t, "interop-sp")

	type have struct {
		config    map[string]string
		configure func(idp *liveIDP)
		friendly  bool
	}

	type expected struct {
		err        string
		status     int
		incomplete bool
		logoutErr  string
	}

	testCases := []struct {
		name     string
		have     have
		expected expected
	}{
		{name: "ShouldLogInWithPost", have: have{config: map[string]string{"postBindingAuthnRequest": "true"}}},
		{name: "ShouldLogInWithRedirect", have: have{config: map[string]string{"postBindingAuthnRequest": "false", "postBindingLogout": "false"}}},
		{
			name: "ShouldLogInWithArtifact",
			have: have{config: map[string]string{"artifactBindingResponse": "true"}, configure: func(idp *liveIDP) {
				idp.config.ArtifactResolutionURL = mustParseURL(liveBackChannel(t, idp) + "/saml/artifact")
			}},
		},
		{name: "ShouldLogInWithAssertionSigned", have: have{config: map[string]string{"wantAssertionsSigned": "true"}}},
		{name: "ShouldLogInWithAssertionEncrypted", have: have{config: map[string]string{"wantAssertionsEncrypted": "true"}}},
		{
			name: "ShouldLogInWithNameIDEncrypted",
			have: have{config: map[string]string{"wantAssertionsEncrypted": "true"}, configure: func(idp *liveIDP) {
				idp.config.ElementEncryptionPolicy = samlidp.DefaultElementEncryptionPolicy{NameIDServiceProviders: []string{k.realm}}
			}},
		},
		{
			// SAMLConform §3.4.
			name: "ShouldFailWithAttributesEncrypted",
			have: have{config: map[string]string{"wantAssertionsEncrypted": "true"}, configure: func(idp *liveIDP) {
				idp.config.ElementEncryptionPolicy = samlidp.DefaultElementEncryptionPolicy{AttributeServiceProviders: []string{k.realm}}
			}},
			expected: expected{status: http.StatusInternalServerError},
		},
		{
			name: "ShouldLogInWithEmailAddress",
			have: have{config: map[string]string{"nameIDPolicyFormat": string(saml.EmailAddressNameIDFormat)}},
		},
		{
			name: "ShouldLogInWithTransientNameID",
			have: have{config: map[string]string{
				"nameIDPolicyFormat": string(saml.TransientNameIDFormat), "principalType": "FRIENDLY_ATTRIBUTE", "principalAttribute": "mail",
			}},
		},
		{name: "ShouldLogInWithRSASHA512", have: have{config: map[string]string{"signatureAlgorithm": "RSA_SHA512"}}},
		{
			name:     "ShouldRefuseRSASHA1",
			have:     have{config: map[string]string{"signatureAlgorithm": "RSA_SHA1"}},
			expected: expected{err: "rsa-sha1 is not allowed"},
		},
		{
			// SAMLProf §4.1.2.
			name:     "ShouldRefuseToRespondWithRedirect",
			have:     have{config: map[string]string{"postBindingResponse": "false"}},
			expected: expected{err: "the response can't be sent with the requested binding"},
		},
		{name: "ShouldLogInWithForceAuthn", have: have{config: map[string]string{"forceAuthn": "true"}}},
		{
			name: "ShouldLogInWithAuthnContext",
			have: have{config: map[string]string{
				"authnContextClassRefs": `["urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"]`, "authnContextComparisonType": "exact",
			}},
		},
		{
			// SAMLCore §2.7.3.1.
			name:     "ShouldNotReleaseAttributesWithoutName",
			have:     have{friendly: true},
			expected: expected{incomplete: true},
		},
		{
			name: "ShouldReleaseAttributesByFriendlyName",
			have: have{friendly: true, configure: func(idp *liveIDP) {
				idp.config.AttributeReleasePolicy = samlidp.DefaultAttributeReleasePolicy{MatchFriendlyName: true}
			}},
		},
		{
			// SAMLProf §4.4.3.1.
			name:     "ShouldRefuseUnsignedLogoutRequest",
			have:     have{config: map[string]string{"wantAuthnRequestsSigned": "false"}},
			expected: expected{logoutErr: "request is not signed"},
		},
		{
			name: "ShouldAllowUnsignedLogoutRequest",
			have: have{config: map[string]string{"wantAuthnRequestsSigned": "false"}, configure: func(idp *liveIDP) {
				idp.config.UnsignedLogoutPolicy = samlidp.UnsignedLogoutServiceProviders{k.realm}
			}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			alias := strings.ToLower(tc.name)

			idp := newLiveIDP(t, alias)
			if tc.have.configure != nil {
				tc.have.configure(idp)
			}

			k.addIDP(t, idp, alias, tc.have.friendly, tc.have.config)

			b := newLiveBrowser(idp)
			k.loginWith(t, b, alias)

			if tc.expected.err != "" {
				require.Contains(t, strings.Join(idp.errs, "\n"), tc.expected.err)
				assert.Empty(t, k.users(t, idp))

				return
			}

			require.Empty(t, idp.errs)

			if tc.expected.incomplete || tc.expected.status != 0 {
				require.Equal(t, cmp.Or(tc.expected.status, http.StatusOK), b.last.StatusCode, b.where())
				require.Equal(t, tc.expected.incomplete, strings.HasSuffix(b.last.Request.URL.Path, "/first-broker-login"), b.where())
				assert.Empty(t, k.users(t, idp))

				return
			}

			k.requireLogin(t, b, idp)

			b.get(t, k.realm+"/protocol/openid-connect/logout?client_id=account")

			action, values := liveFormFields(b.body)
			b.submit(t, action, values)
			b.settle(t, nil)

			if tc.expected.logoutErr != "" {
				require.Contains(t, strings.Join(idp.errs, "\n"), tc.expected.logoutErr)
				assert.Zero(t, idp.sessions.terminated)

				return
			}

			require.Empty(t, idp.errs)
			assert.Equal(t, 1, idp.sessions.terminated)
			assert.Contains(t, b.where(), "You are logged out")
		})
	}
}

func TestInteropLiveKeycloakSPLogout(t *testing.T) {
	k := newKeycloak(t, "interop-sp-logout")

	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "ShouldLogOut", have: "true"},
		// SAMLProf §4.4.3.4.
		{name: "ShouldRefuseUnsignedLogoutResponse", have: "false", expected: "response is not signed"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			alias := strings.ToLower(tc.name)

			idp := newLiveIDP(t, alias)
			k.addIDP(t, idp, alias, false, map[string]string{"wantAuthnRequestsSigned": tc.have})

			b := newLiveBrowser(idp)
			k.loginWith(t, b, alias)
			require.Empty(t, idp.errs)
			k.requireLogin(t, b, idp)

			b.get(t, "https://idp.example.com/start-logout")
			b.settle(t, nil)

			require.NotNil(t, idp.sessions.result, b.where())
			require.Len(t, idp.sessions.result.Participants, 1)
			assert.Equal(t, tc.expected != "", idp.sessions.result.Partial())

			if tc.expected == "" {
				require.Empty(t, idp.errs)
			} else {
				require.Contains(t, strings.Join(idp.errs, "\n"), tc.expected)
			}

			k.loginWith(t, b, "")
			assert.True(t, strings.Contains(b.body, `name="password"`), b.where())
		})
	}
}

func TestInteropLiveKeycloakSPInitiated(t *testing.T) {
	k := newKeycloak(t, "interop-sp-initiated")

	idp := newLiveIDP(t, "initiated")
	k.addIDP(t, idp, "initiated", false, nil)

	sp := newLiveSP(t, "initiated", k.metadata(t))
	sp.config().AllowIDPInitiated = true
	k.addSP(t, sp, true, map[string]string{"saml_idp_initiated_sso_url_name": "initiated"})

	endpoint := k.realm + "/broker/initiated/endpoint"

	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{name: "ShouldRefuseAtTheEndpointOfTheMetadata", have: endpoint},
		{name: "ShouldLogInAtTheEndpointOfAClient", have: endpoint + "/clients/initiated", expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp.sp.SPSSODescriptors[0].AssertionConsumerServices[0].Location = tc.have

			b := newLiveBrowser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					idp.ServeIDPInitiated(w, r, samlidp.IDPInitiatedRequest{ServiceProviderID: k.realm})

					return
				}

				liveSPs(sp).ServeHTTP(w, r)
			}))

			b.get(t, "https://idp.example.com/start")
			b.settle(t, nil)
			require.Empty(t, idp.errs)

			if !tc.expected {
				assert.Equal(t, http.StatusBadRequest, b.last.StatusCode, b.where())
				assert.Nil(t, sp.assertion)

				return
			}

			assertLiveAttribute(t, sp.requireLogin(b), saml.MailAttributeName, "initiated@example.com")
		})
	}
}

type keycloak struct {
	*liveAPI

	realm string
}

type keycloakAccount struct {
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
}

func newKeycloak(t *testing.T, realm string) *keycloak {
	t.Helper()

	base := liveServer(t, "SAML_INTEROP_KEYCLOAK")

	var (
		header  http.Header
		expires time.Time
	)

	k := &keycloak{realm: base + "/realms/" + realm, liveAPI: &liveAPI{
		base: base + "/admin/realms",
		authorize: func(t *testing.T) http.Header {
			t.Helper()

			if time.Now().Before(expires) {
				return header
			}

			var token struct {
				AccessToken string `json:"access_token"`
				ExpiresIn   int    `json:"expires_in"`
			}

			data := (&liveAPI{base: base}).call(t, http.MethodPost, "/realms/master/protocol/openid-connect/token",
				"application/x-www-form-urlencoded", []byte(url.Values{
					"client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin"}, "grant_type": {"password"},
				}.Encode()))
			require.NoError(t, json.Unmarshal(data, &token))

			header = http.Header{"Authorization": {"Bearer " + token.AccessToken}}
			expires = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second / 2)

			return header
		},
	}}

	provider := func(id, algorithm, name string) map[string]any {
		return map[string]any{"name": id, "providerId": id, "config": map[string][]string{
			"priority": {"100"}, "algorithm": {algorithm},
			"privateKey": {interopKeyPEM(t, name+".key")}, "certificate": {interopKeyPEM(t, name+".crt")},
		}}
	}

	k.json(t, http.MethodDelete, "/"+realm, nil, nil, http.StatusNotFound)
	k.json(t, http.MethodPost, "", map[string]any{
		"realm": realm, "enabled": true, "sslRequired": "none",
		"components": map[string]any{"org.keycloak.keys.KeyProvider": []any{
			provider("rsa", "RS256", "idp-signing-rsa"),
			provider("rsa-enc", "RSA-OAEP", "idp-rsa"),
			map[string]any{"name": "hmac", "providerId": "hmac-generated", "config": map[string][]string{"algorithm": {"HS512"}}},
			map[string]any{"name": "aes", "providerId": "aes-generated"},
		}},
		"users": []any{map[string]any{
			"username": "alice", "enabled": true, "email": "alice@example.com", "emailVerified": true, "firstName": "Alice", "lastName": "Example",
			"credentials": []any{map[string]any{"type": "password", "value": "alice"}},
		}},
	}, nil)

	k.base += "/" + realm

	return k
}

func keycloakPlain(attributes map[string]string) map[string]string {
	plain := map[string]string{"saml.encrypt": "false"}
	maps.Copy(plain, attributes)

	return plain
}

func (k *keycloak) metadata(t *testing.T) *saml.EntityDescriptor {
	t.Helper()

	return liveMetadata(t, liveGet(t, k.realm+"/protocol/saml/descriptor"))
}

func (k *keycloak) addSP(t *testing.T, sp *liveSP, frontChannel bool, attributes map[string]string) {
	t.Helper()

	var client map[string]any

	require.NoError(t, json.Unmarshal(k.call(t, http.MethodPost, "/client-description-converter", "application/xml", sp.metadata()), &client))

	set := client["attributes"].(map[string]any)
	for name, value := range attributes {
		set[name] = value
	}

	client["frontchannelLogout"] = frontChannel
	client["protocolMappers"] = []any{map[string]any{
		"name": "mail", "protocol": "saml", "protocolMapper": "saml-user-property-mapper", "config": map[string]string{
			"user.attribute": "email", "attribute.name": saml.MailAttributeName, "attribute.nameformat": "URI Reference", "friendly.name": "mail",
		},
	}}

	k.json(t, http.MethodPost, "/clients", client, nil)
}

func (k *keycloak) login(t *testing.T) func(b *liveBrowser) bool {
	t.Helper()

	return func(b *liveBrowser) bool {
		action, values := liveFormFields(b.body)
		if !values.Has("password") {
			return false
		}

		b.submit(t, action, url.Values{"username": {"alice"}, "password": {"alice"}})

		return true
	}
}

func (k *keycloak) loginAll(t *testing.T, sps ...*liveSP) *liveBrowser {
	t.Helper()

	b := newLiveBrowser(liveSPs(sps...))

	for _, sp := range sps {
		sp.login(b, saml.HTTPPostBinding, saml.HTTPPostBinding, nil)
		b.settle(t, k.login(t))
		sp.requireLogin(b)
	}

	return b
}

func (k *keycloak) addIDP(t *testing.T, idp *liveIDP, alias string, friendly bool, config map[string]string) {
	t.Helper()

	var body bytes.Buffer

	w := multipart.NewWriter(&body)
	require.NoError(t, w.WriteField("providerId", "saml"))

	file, err := w.CreateFormFile("file", "metadata.xml")
	require.NoError(t, err)

	_, err = file.Write(idp.metadata())
	require.NoError(t, err)
	require.NoError(t, w.Close())

	imported := map[string]string{}
	require.NoError(t, json.Unmarshal(k.call(t, http.MethodPost, "/identity-provider/import-config", w.FormDataContentType(), body.Bytes()), &imported))

	imported["wantAuthnRequestsSigned"] = "true"
	maps.Copy(imported, config)

	k.json(t, http.MethodPost, "/identity-provider/instances", map[string]any{
		"alias": alias, "providerId": "saml", "enabled": true, "trustEmail": true, "config": imported,
	}, nil)

	for _, attribute := range [][3]string{
		{"email", "mail", saml.MailAttributeName}, {"firstName", "givenName", saml.GivenNameAttributeName}, {"lastName", "sn", saml.SurnameAttributeName},
	} {
		mapper := map[string]string{"syncMode": "INHERIT", "user.attribute": attribute[0]}
		if friendly {
			mapper["attribute.friendly.name"] = attribute[1]
		} else {
			mapper["attribute.name"], mapper["attribute.name.format"] = attribute[2], "ATTRIBUTE_FORMAT_URI"
		}

		k.json(t, http.MethodPost, "/identity-provider/instances/"+alias+"/mappers", map[string]any{
			"name": attribute[0], "identityProviderAlias": alias, "identityProviderMapper": "saml-user-attribute-idp-mapper", "config": mapper,
		}, nil)
	}

	metadata := liveGet(t, k.realm+"/broker/"+alias+"/endpoint/descriptor")
	liveCapture(t, "sp-metadata.xml", metadata)

	idp.sp, err = samlidp.ParseServiceProviderMetadata(metadata)
	require.NoError(t, err)
}

func (k *keycloak) loginWith(t *testing.T, b *liveBrowser, alias string) {
	t.Helper()

	query := url.Values{
		"client_id": {"account"}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {k.realm + "/account/"},
	}
	if alias != "" {
		query.Set("kc_idp_hint", alias)
	}

	b.get(t, k.realm+"/protocol/openid-connect/auth?"+query.Encode())
	b.settle(t, nil)
}

func (k *keycloak) requireLogin(t *testing.T, b *liveBrowser, idp *liveIDP) {
	t.Helper()

	require.Equal(t, k.realm+"/account/", strings.Split(b.last.Request.URL.String(), "?")[0], b.where())
	require.Equal(t, []keycloakAccount{{Email: idp.sessions.session.UserEmail, FirstName: "Alice", LastName: "Example"}}, k.users(t, idp))
}

func (k *keycloak) users(t *testing.T, idp *liveIDP) []keycloakAccount {
	t.Helper()

	var users []keycloakAccount

	k.json(t, http.MethodGet, "/users?"+url.Values{"exact": {"true"}, "email": {idp.sessions.session.UserEmail}}.Encode(), nil, &users)

	return users
}
