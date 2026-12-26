// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/timeutil"
)

func TestClockSkewValidity(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	for name, skew := range map[string]time.Duration{"none": 0, "default": timeutil.DefaultMaxClockSkew, "five minutes": 5 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			s := timeutil.Skew(skew)

			assert.False(t, s.BeforeValidity(now, now))
			assert.False(t, s.BeforeValidity(now.Add(skew), now), "at the clock skew")
			assert.True(t, s.BeforeValidity(now.Add(skew+time.Millisecond), now), "beyond the clock skew")
			assert.False(t, s.BeforeValidity(time.Time{}, now), "no NotBefore")

			assert.False(t, s.PastValidity(now.Add(time.Millisecond), now))
			assert.False(t, s.PastValidity(now.Add(-skew+time.Millisecond), now), "within the clock skew")
			assert.True(t, s.PastValidity(now.Add(-skew), now), "at the clock skew")
			assert.True(t, s.PastValidity(time.Time{}, now), "the zero time is in the past")

			assert.False(t, s.ExpiredAt(now.Add(-skew+time.Millisecond), now), "within the clock skew")
			assert.True(t, s.ExpiredAt(now.Add(-skew), now), "at the clock skew")
			assert.False(t, s.ExpiredAt(time.Time{}, now), "no validUntil")

			assert.False(t, s.ValidBeyond(now.Add(time.Hour), now, time.Hour))
			assert.False(t, s.ValidBeyond(now.Add(time.Hour+skew), now, time.Hour), "at the clock skew")
			assert.True(t, s.ValidBeyond(now.Add(time.Hour+skew+time.Millisecond), now, time.Hour), "beyond the clock skew")
		})
	}
}

func TestCheckIssueInstant(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	for name, skew := range map[string]time.Duration{"none": 0, "default": timeutil.DefaultMaxClockSkew, "five minutes": 5 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			s := timeutil.Skew(skew)

			for _, tc := range issueInstantBounds {
				err := s.CheckIssueInstant("request", now.Add(tc.offset(skew)), now, DefaultMaxIssueDelay)
				if tc.accepted {
					assert.NoError(t, err, tc.name)
					continue
				}

				assert.ErrorContains(t, err, "request "+tc.err, tc.name)
			}

			err := s.CheckIssueInstant("response", now.Add(-time.Hour), now, DefaultMaxIssueDelay)
			assert.EqualError(t, err, "response expired at "+now.Add(-time.Hour+DefaultMaxIssueDelay).String())
		})
	}
}

func TestIDPAllowsClockSkewOnIssueInstant(t *testing.T) {
	status := func(s Status) bool { return s.StatusCode.Value == StatusSuccess }

	sites := map[string]func(t *testing.T, issueInstant time.Time) bool{
		"AuthnRequest": func(t *testing.T, issueInstant time.Time) bool {
			_, err := hardeningValidate(NewIdentityProviderTest(t, applyKey), hardeningRequest(`ID="id-1"`, issueInstant, hardeningIssuer))

			return err == nil
		},
		"AuthnRequest over ECP": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := ecpTestIDP(t, nil)
			w, _ := serveECP(t, test, func(r *AuthnRequest) { r.IssueInstant = RelaxedTime{Time: issueInstant} })

			return status(parseECPResponse(t, w).Response.Status)
		},
		"LogoutRequest": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := logoutTestIDP(t)
			r, _ := redirectLogoutRequest(t, &test.SP, func(r *LogoutRequest) { r.IssueInstant = RelaxedTime{Time: issueInstant} })
			_, response := redirectedLogoutResponse(t, serveSLO(test, r))

			return status(response.Status)
		},
		"LogoutRequest over SOAP": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := soapLogoutTestIDP(t)
			r, _ := soapLogoutRequest(t, &test.SP, func(r *LogoutRequest) { r.IssueInstant = RelaxedTime{Time: issueInstant} })

			return status(soapLogoutResponse(t, serveSOAPLogout(test, r)).Status)
		},
		"LogoutResponse": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := logoutTestIDP(t)
			r := signedLogoutResponse(t, HTTPPostBinding, &test.SP, &test.SP, func(r *LogoutResponse) { r.IssueInstant = RelaxedTime{Time: issueInstant} })
			_, err := validateLogoutResponse(test, r, logoutResponseState(test))

			return err == nil
		},
		"ArtifactResolve": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := artifactTestIDP(t)
			artifact, _ := issueTestArtifact(t, test, &test.SP)
			r, _ := artifactResolvePost(t, &test.SP, artifact, func(r *ArtifactResolve) { r.IssueInstant = RelaxedTime{Time: issueInstant} })
			_, message := artifactResponse(t, serveArtifactResolution(test, r))

			return message != nil
		},
		"ManageNameIDRequest": func(t *testing.T, issueInstant time.Time) bool {
			test, _ := manageNameIDTestIDP(t)
			result := manageNameIDBindings["soap"](t, test, manageNameIDOptions{mutate: func(r *ManageNameIDRequest) { r.IssueInstant = RelaxedTime{Time: issueInstant} }})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)

			return status(result.Response.Status)
		},
		"ManageNameIDResponse": func(t *testing.T, issueInstant time.Time) bool {
			test, sp, _ := sendManageNameIDFixture(t)
			sp.respond = func(_ http.ResponseWriter, response *ManageNameIDResponse) bool {
				response.IssueInstant = RelaxedTime{Time: issueInstant}

				return true
			}

			return sendManageNameID(test, NameIDChange{NameID: *testNameID(test, &test.SP), Terminate: true}) == nil
		},
		"NameIDMappingRequest": func(t *testing.T, issueInstant time.Time) bool {
			result := newNameIDMappingFixture(t).send(t, nameIDMappingOptions{mutate: func(r *NameIDMappingRequest) { r.IssueInstant = RelaxedTime{Time: issueInstant} }})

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

	issued := testNow().Add(-DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew + time.Second)

	r, _ := soapLogoutRequest(t, &test.SP, func(r *LogoutRequest) { r.IssueInstant = RelaxedTime{Time: issued} })
	assertLogoutStatus(t, soapLogoutResponse(t, serveSOAPLogout(test, r)), StatusSuccess, "")

	require.Equal(t, store.calls(), 1)
	assert.True(t, store.expiries[0].Equal(issued.Add(DefaultMaxIssueDelay+2*timeutil.DefaultMaxClockSkew)))
	assert.True(t, store.expiries[0].After(testNow().Add(timeutil.DefaultMaxClockSkew)))
}

func TestSPAllowsClockSkewOnAssertion(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	for name, tc := range map[string]struct {
		mutate func(*Assertion)
		err    string
	}{
		"valid": {mutate: func(*Assertion) {}},
		"IssueInstant older, within the clock skew": {
			mutate: func(a *Assertion) {
				a.IssueInstant = RelaxedTime{Time: now.Add(-DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew + time.Second)}
			},
		},
		"IssueInstant older by the clock skew": {
			mutate: func(a *Assertion) {
				a.IssueInstant = RelaxedTime{Time: now.Add(-DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
			},
			err: "assertion expired at",
		},
		"IssueInstant in the future, at the clock skew": {
			mutate: func(a *Assertion) { a.IssueInstant = RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew)} },
		},
		"IssueInstant in the future, beyond the clock skew": {
			mutate: func(a *Assertion) {
				a.IssueInstant = RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew + time.Second)}
			},
			err: "assertion issued in the future at",
		},
		"NotBefore at the clock skew": {
			mutate: func(a *Assertion) { a.Conditions.NotBefore = RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew)} },
		},
		"NotBefore beyond the clock skew": {
			mutate: func(a *Assertion) {
				a.Conditions.NotBefore = RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew + time.Second)}
			},
			err: "assertion Conditions is not yet valid",
		},
		"Conditions NotOnOrAfter within the clock skew": {
			mutate: func(a *Assertion) {
				a.Conditions.NotOnOrAfter = RelaxedTime{Time: now.Add(-timeutil.DefaultMaxClockSkew + time.Second)}
			},
		},
		"Conditions NotOnOrAfter the clock skew ago": {
			mutate: func(a *Assertion) {
				a.Conditions.NotOnOrAfter = RelaxedTime{Time: now.Add(-timeutil.DefaultMaxClockSkew)}
			},
			err: "assertion Conditions is expired",
		},
		"SubjectConfirmationData NotOnOrAfter within the clock skew": {
			mutate: func(a *Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = RelaxedTime{Time: now.Add(-timeutil.DefaultMaxClockSkew + time.Second)}
			},
		},
		"SubjectConfirmationData NotOnOrAfter the clock skew ago": {
			mutate: func(a *Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = RelaxedTime{Time: now.Add(-timeutil.DefaultMaxClockSkew)}
			},
			err: "assertion SubjectConfirmationData is expired",
		},
	} {
		t.Run(name, func(t *testing.T) {
			sp, assertion := clockSkewAssertion(now)
			tc.mutate(assertion)

			err := sp.validateAssertion(context.Background(), assertion, []string{"id-request"}, now)
			if tc.err == "" {
				assert.NoError(t, err)
				return
			}

			assert.ErrorContains(t, err, tc.err)
		})
	}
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

func TestSPAllowsClockSkewOnArtifactResponse(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	for _, tc := range issueInstantBounds {
		t.Run(tc.name, func(t *testing.T) {
			sp, _ := clockSkewAssertion(now)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><samlp:ArtifactResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-response" InResponseTo="id-resolve" Version="2.0" IssueInstant="`+
				now.Add(tc.offset(timeutil.DefaultMaxClockSkew)).Format(timeutil.TimeFormat)+`"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://other.example.com</saml:Issuer></samlp:ArtifactResponse></soapenv:Body></soapenv:Envelope>`))

			setTestNow(t, now)

			_, err := sp.ParseXMLArtifactResponse(context.Background(), mustWriteDocument(t, doc), []string{"id-request"}, "id-resolve", spConfig(sp).AcsURL)

			if tc.accepted {
				assert.ErrorContains(t, privateError(err), "response Issuer does not match")
				return
			}

			assert.ErrorContains(t, privateError(err), "response "+tc.err)
		})
	}
}

func TestMetadataValidUntilAllowsClockSkew(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)
	within, ago := now.Add(-timeutil.DefaultMaxClockSkew+time.Second), now.Add(-timeutil.DefaultMaxClockSkew)

	metadata := func(entity time.Time, role *time.Time) *EntityDescriptor {
		descriptor := SPSSODescriptor{AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: "https://sp.example.com/acs", Index: 1}}}
		if role != nil {
			descriptor.ValidUntil = RelaxedTime{Time: *role}
		}

		return &EntityDescriptor{EntityID: "https://sp.example.com/metadata", ValidUntil: RelaxedTime{Time: entity}, SPSSODescriptors: []SPSSODescriptor{descriptor}}
	}

	assert.True(t, (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata(within, nil), now) != nil)
	assert.True(t, (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata(ago, nil), now) == nil)
	assert.True(t, (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata(time.Time{}, &within), now) != nil)
	assert.True(t, (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata(time.Time{}, &ago), now) == nil)

	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}
	assert.NoError(t, idp.CheckServiceProviderMetadata(context.Background(), metadata(within, nil), now))
	assert.ErrorContains(t, idp.CheckServiceProviderMetadata(context.Background(), metadata(ago, nil), now), "expired")
}

func TestNewClockSkew(t *testing.T) {
	assert.Equal(t, timeutil.Skew(timeutil.DefaultMaxClockSkew), timeutil.NewSkew(0))
	assert.Equal(t, timeutil.Skew(time.Minute), timeutil.NewSkew(time.Minute))
	assert.Equal(t, timeutil.Skew(0), timeutil.NewSkew(-1))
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
				if tc.skew == 0 && bound.name == "older, within the clock skew" {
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

			metadata := &EntityDescriptor{ValidUntil: RelaxedTime{Time: now.Add(-tc.skew)}, SPSSODescriptors: []SPSSODescriptor{{}}}
			assert.Nil(t, test.IDP.CurrentMetadata(context.Background(), metadata, now))

			metadata.ValidUntil = RelaxedTime{Time: metadata.ValidUntil.Add(time.Second)}
			assert.NotNil(t, test.IDP.CurrentMetadata(context.Background(), metadata, now))
		})
	}
}

func TestSPMaxClockSkew(t *testing.T) {
	now := testNow()

	for name, tc := range clockSkewSettings {
		t.Run(name, func(t *testing.T) {
			sp := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, MaxClockSkew: tc.setting, AllowIDPInitiated: true}}

			confirmation := SubjectConfirmation{SubjectConfirmationData: &SubjectConfirmationData{NotOnOrAfter: RelaxedTime{Time: now.Add(-tc.skew + time.Second)}}}
			assert.NoError(t, sp.validateBearerSubjectConfirmation(context.Background(), confirmation, nil, now))

			confirmation.SubjectConfirmationData.NotOnOrAfter = RelaxedTime{Time: now.Add(-tc.skew)}
			assert.ErrorContains(t, sp.validateBearerSubjectConfirmation(context.Background(), confirmation, nil, now), "expired")
		})
	}
}

func TestMetadataMaxClockSkew(t *testing.T) {
	for name, tc := range map[string]struct{ resolver, verifier, expected time.Duration }{
		"neither":  {0, 0, 0},
		"resolver": {time.Minute, 0, time.Minute},
		"none":     {-1, 0, -1},
		"verifier": {time.Minute, time.Hour, time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			verifier := &MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{{}}, MaxClockSkew: tc.verifier}

			r, err := NewServiceProviderMetadataResolver(ServiceProviderMetadataResolverOptions{
				Sources:      []MetadataSource{{File: "metadata.xml", Verifier: verifier}},
				MaxClockSkew: tc.resolver,
			})
			require.NoError(t, err)

			assert.Equal(t, timeutil.NewSkew(tc.resolver), r.loader.skew)
			assert.Equal(t, timeutil.NewSkew(tc.resolver), r.loader.sources[0].skew)
			assert.Equal(t, tc.expected, r.loader.sources[0].Verifier.MaxClockSkew)
			assert.Equal(t, tc.verifier, verifier.MaxClockSkew)
		})
	}
}

func TestMetadataVerifierMaxClockSkew(t *testing.T) {
	for name, tc := range clockSkewSettings {
		t.Run(name, func(t *testing.T) {
			setTestNow(t, fixtureNow)

			v := &MetadataVerifier{Clock: testClock{}, MaxValidity: time.Hour, MaxClockSkew: tc.setting}

			check := func(offset time.Duration) error {
				el := etree.NewElement("EntityDescriptor")
				el.CreateAttr("validUntil", RelaxedTime{Time: testNow().Add(offset)}.String())

				return v.checkValidUntil(el, testNow())
			}

			assert.NoError(t, check(-tc.skew+time.Second))
			assert.ErrorContains(t, check(-tc.skew), "expired")
			assert.NoError(t, check(time.Hour+tc.skew))
			assert.ErrorContains(t, check(time.Hour+tc.skew+time.Second), "longer")
		})
	}
}

func clockSkewAssertion(now time.Time) (*ServiceProvider, *Assertion) {
	sp := &ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{EntityID: "https://idp.example.com/metadata"},
	}, Config: &ServiceProviderConfig{
		Clock:    testClock{},
		EntityID: "https://sp.example.com/metadata",
		AcsURL:   mustParseURL("https://sp.example.com/acs"),
	}}

	return sp, &Assertion{
		ID:           "id-assertion",
		IssueInstant: RelaxedTime{Time: now},
		Issuer:       Issuer{Value: spStore(sp).IDPMetadata.EntityID},
		Subject: &Subject{SubjectConfirmations: []SubjectConfirmation{{
			Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
			SubjectConfirmationData: &SubjectConfirmationData{
				InResponseTo: "id-request",
				Recipient:    spConfig(sp).AcsURL.String(),
				NotOnOrAfter: RelaxedTime{Time: now.Add(time.Hour)},
			},
		}}},
		Conditions: &Conditions{
			NotBefore:            RelaxedTime{Time: now.Add(-time.Hour)},
			NotOnOrAfter:         RelaxedTime{Time: now.Add(time.Hour)},
			AudienceRestrictions: []AudienceRestriction{{Audiences: []Audience{{Value: spConfig(sp).EntityID}}}},
		},
	}
}

func mustWriteDocument(t *testing.T, doc *etree.Document) []byte {
	t.Helper()

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}
