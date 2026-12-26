// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlsp"
)

func TestIDPAllowsClockSkewOnIssueInstant(t *testing.T) {
	status := func(s saml.Status) bool { return s.StatusCode.Value == saml.StatusSuccess }

	sites := map[string]func(t *testing.T, issueInstant time.Time) bool{
		"AuthnRequest": func(t *testing.T, issueInstant time.Time) bool {
			_, err := hardeningValidate(NewIdentityProviderTest(t, applyKey), hardeningRequest(`ID="id-1"`, issueInstant, hardeningIssuer))

			return err == nil
		},
		"AuthnRequestOverECP": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := ecpTestIDP(t, nil)
			w, _ := serveECP(t, test, func(r *saml.AuthnRequest) { r.IssueInstant = saml.RelaxedTime{Time: issueInstant} })

			return status(parseECPResponse(t, w).Response.Status)
		},
		"LogoutRequest": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := logoutTestIDP(t)
			r, _ := redirectLogoutRequest(t, &test.SP, func(r *saml.LogoutRequest) { r.IssueInstant = saml.RelaxedTime{Time: issueInstant} })
			_, response := redirectedLogoutResponse(t, serveSLO(test, r))

			return status(response.Status)
		},
		"LogoutRequestOverSOAP": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := soapLogoutTestIDP(t)
			r, _ := soapLogoutRequest(t, &test.SP, func(r *saml.LogoutRequest) { r.IssueInstant = saml.RelaxedTime{Time: issueInstant} })

			return status(soapLogoutResponse(t, serveSOAPLogout(test, r)).Status)
		},
		"LogoutResponse": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := logoutTestIDP(t)
			r := signedLogoutResponse(t, saml.HTTPPostBinding, &test.SP, &test.SP, func(r *saml.LogoutResponse) { r.IssueInstant = saml.RelaxedTime{Time: issueInstant} })
			_, err := validateLogoutResponse(test, r, logoutResponseState(test))

			return err == nil
		},
		"ArtifactResolve": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := artifactTestIDP(t)
			artifact, _ := issueTestArtifact(t, test, &test.SP)
			r, _ := artifactResolvePost(t, &test.SP, artifact, func(r *saml.ArtifactResolve) { r.IssueInstant = saml.RelaxedTime{Time: issueInstant} })
			_, message := artifactResponse(t, serveArtifactResolution(test, r))

			return message != nil
		},
		"ManageNameIDRequest": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := manageNameIDTestIDP(t)
			result := manageNameIDBindings["SOAP"](t, test, manageNameIDOptions{mutate: func(r *saml.ManageNameIDRequest) { r.IssueInstant = saml.RelaxedTime{Time: issueInstant} }})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)

			return status(result.Response.Status)
		},
		"ManageNameIDResponse": func(t *testing.T, issueInstant time.Time) bool {
			test, sp, _ := sendManageNameIDFixture(t)
			sp.respond = func(_ http.ResponseWriter, response *saml.ManageNameIDResponse) bool {
				response.IssueInstant = saml.RelaxedTime{Time: issueInstant}

				return true
			}

			return sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true}) == nil
		},
		"NameIDMappingRequest": func(t *testing.T, issueInstant time.Time) bool {
			result := newNameIDMappingFixture(t).send(t, nameIDMappingOptions{mutate: func(r *saml.NameIDMappingRequest) { r.IssueInstant = saml.RelaxedTime{Time: issueInstant} }})

			return status(result.Response.Status)
		},
	}

	for _, service := range queryServices {
		sites[service.name] = func(t *testing.T, issueInstant time.Time) bool {
			f := newQueryFixture(t)
			message := service.message(f)
			message.CreateAttr("IssueInstant", issueInstant.Format(timeutil.TimeFormat))

			return status(f.query(t, service, message).Response.Status)
		}
	}

	for name, accepted := range sites {
		for _, tc := range issueInstantBounds {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				NewIdentityProviderTest(t, applyKey)

				assert.Equal(t, accepted(t, testNow().Add(tc.offset(timeutil.DefaultMaxClockSkew))), tc.accepted)
			})
		}
	}
}

func TestIDPRecordsRequestForTheClockSkewOfAcceptance(t *testing.T) {
	test, _ := soapLogoutTestIDP(t)
	store := newRecordingReplayStore()
	test.Store().ReplayStore = store

	issued := testNow().Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew + time.Second)

	r, _ := soapLogoutRequest(t, &test.SP, func(r *saml.LogoutRequest) { r.IssueInstant = saml.RelaxedTime{Time: issued} })
	assertLogoutStatus(t, soapLogoutResponse(t, serveSOAPLogout(test, r)), saml.StatusSuccess, "")

	require.Equal(t, store.calls(), 1)
	assert.True(t, store.expiries[0].Equal(issued.Add(saml.DefaultMaxIssueDelay+2*timeutil.DefaultMaxClockSkew)))
	assert.True(t, store.expiries[0].After(testNow().Add(timeutil.DefaultMaxClockSkew)))
}

func TestSPAllowsClockSkewOnResponse(t *testing.T) {
	for _, tc := range issueInstantBounds {
		t.Run(tc.name, func(t *testing.T) {
			test, body := signedResponseForSP(t)

			now := testNow().Add(-tc.offset(timeutil.DefaultMaxClockSkew))
			setTestNow(t, now)

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			if tc.accepted {
				assert.NoError(t, err)
				return
			}

			assert.ErrorContains(t, privateError(err), "response "+tc.err)
		})
	}
}

func TestSPAllowsClockSkewOnLogoutResponse(t *testing.T) {
	for _, tc := range issueInstantBounds {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)

			issued := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)
			setTestNow(t, issued)

			form := signedLogoutResponseForm(t, f, "id-request")

			setTestNow(t, issued.Add(-tc.offset(timeutil.DefaultMaxClockSkew)))

			err := f.sp.ValidateLogoutResponseForm(context.Background(), form, []string{"id-request"})
			if tc.accepted {
				assert.NoError(t, err)
				return
			}

			assert.ErrorContains(t, privateError(err), "response "+tc.err)
		})
	}
}

func TestMetadataValidUntilAllowsClockSkew(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)
	within, ago := now.Add(-timeutil.DefaultMaxClockSkew+time.Second), now.Add(-timeutil.DefaultMaxClockSkew)

	metadata := func(entity time.Time, role *time.Time) *saml.EntityDescriptor {
		descriptor := saml.SPSSODescriptor{AssertionConsumerServices: []saml.IndexedEndpoint{{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/acs", Index: 1}}}
		if role != nil {
			descriptor.ValidUntil = saml.RelaxedTime{Time: *role}
		}

		return &saml.EntityDescriptor{EntityID: "https://sp.example.com/metadata", ValidUntil: saml.RelaxedTime{Time: entity}, SPSSODescriptors: []saml.SPSSODescriptor{descriptor}}
	}

	assert.True(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata(within, nil), now) != nil)
	assert.True(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata(ago, nil), now) == nil)
	assert.True(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata(time.Time{}, &within), now) != nil)
	assert.True(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata(time.Time{}, &ago), now) == nil)

	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}
	assert.NoError(t, idp.CheckServiceProviderMetadata(context.Background(), metadata(within, nil), now))
	assert.ErrorContains(t, idp.CheckServiceProviderMetadata(context.Background(), metadata(ago, nil), now), "expired")
}

func TestIDPMaxClockSkew(t *testing.T) {
	for name, tc := range clockSkewSettings {
		t.Run(name, func(t *testing.T) {
			newTest := func() *IdentityProviderTest {
				test := NewIdentityProviderTest(t, applyKey)
				test.Config().MaxClockSkew = tc.setting

				return test
			}

			for _, bound := range issueInstantBounds {
				if tc.skew == 0 && bound.name == "OlderWithinTheClockSkew" {
					continue
				}

				_, err := hardeningValidate(newTest(), hardeningRequest(`ID="id-1"`, testNow().Add(bound.offset(tc.skew)), hardeningIssuer))
				assert.Equal(t, bound.accepted, err == nil, "%s: %v", bound.name, err)
			}

			test := newTest()
			store := newRecordingReplayStore()
			test.Store().ReplayStore = store

			req, err := lifetimeAssertion(t, test)
			require.NoError(t, err)
			assert.True(t, req.Assertion.Conditions.NotBefore.Equal(req.Now.Add(-tc.skew)), "%s", req.Assertion.Conditions.NotBefore)

			now := testNow()
			require.NoError(t, test.IDP.checkReplay(t.Context(), "AuthnRequest", "issuer", "id", now.Add(time.Minute)))
			assert.True(t, store.expiries[len(store.expiries)-1].Equal(now.Add(time.Minute+2*tc.skew)))

			metadata := &saml.EntityDescriptor{ValidUntil: saml.RelaxedTime{Time: now.Add(-tc.skew)}, SPSSODescriptors: []saml.SPSSODescriptor{{}}}
			assert.Nil(t, test.IDP.CurrentMetadata(context.Background(), metadata, now))

			metadata.ValidUntil = saml.RelaxedTime{Time: metadata.ValidUntil.Add(time.Second)}
			assert.NotNil(t, test.IDP.CurrentMetadata(context.Background(), metadata, now))
		})
	}
}

func TestMetadataMaxClockSkew(t *testing.T) {
	testCases := []struct {
		name                         string
		resolver, verifier, expected time.Duration
	}{
		{"Neither", 0, 0, 0},
		{"Resolver", time.Minute, 0, time.Minute},
		{"None", -1, 0, -1},
		{"Verifier", time.Minute, time.Hour, time.Hour},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			verifier := &saml.MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{{}}, MaxClockSkew: tc.verifier}

			r, err := NewServiceProviderMetadataResolver(ServiceProviderMetadataResolverOptions{
				Sources:      []saml.MetadataSource{{File: "metadata.xml", Verifier: verifier}},
				MaxClockSkew: tc.resolver,
			})
			require.NoError(t, err)

			assert.Equal(t, timeutil.NewSkew(tc.resolver), r.loader.Skew)
			assert.Equal(t, timeutil.NewSkew(tc.resolver), r.loader.Sources[0].Skew)
			assert.Equal(t, tc.expected, r.loader.Sources[0].Verifier.MaxClockSkew)
			assert.Equal(t, tc.verifier, verifier.MaxClockSkew)
		})
	}
}

func clockSkewAssertion(now time.Time) (*samlsp.Provider, *saml.Assertion) {
	sp := &samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata: &saml.EntityDescriptor{EntityID: "https://idp.example.com/metadata"},
	}, Config: &samlsp.Config{
		Clock:    testClock{},
		EntityID: "https://sp.example.com/metadata",
		AcsURL:   mustParseURL("https://sp.example.com/acs"),
	}}

	return sp, &saml.Assertion{
		ID:           "id-assertion",
		IssueInstant: saml.RelaxedTime{Time: now},
		Issuer:       saml.Issuer{Value: spStore(sp).IDPMetadata.EntityID},
		Subject: &saml.Subject{SubjectConfirmations: []saml.SubjectConfirmation{{
			Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
			SubjectConfirmationData: &saml.SubjectConfirmationData{
				InResponseTo: "id-request",
				Recipient:    spConfig(sp).AcsURL.String(),
				NotOnOrAfter: saml.RelaxedTime{Time: now.Add(time.Hour)},
			},
		}}},
		Conditions: &saml.Conditions{
			NotBefore:            saml.RelaxedTime{Time: now.Add(-time.Hour)},
			NotOnOrAfter:         saml.RelaxedTime{Time: now.Add(time.Hour)},
			AudienceRestrictions: []saml.AudienceRestriction{{Audiences: []saml.Audience{{Value: spConfig(sp).EntityID}}}},
		},
	}
}

func mustWriteDocument(t *testing.T, doc *etree.Document) []byte {
	t.Helper()

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}
