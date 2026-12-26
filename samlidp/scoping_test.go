// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServeSSOExposesScoping(t *testing.T) {
	for _, binding := range scopingBindings {
		t.Run(binding, func(t *testing.T) {
			test := issuanceTestIDP(t)
			sent := scopingEverything(test)

			var toSessionProvider, toIssuancePolicy *saml.Scoping

			test.Config().SessionProvider = &mockSessionProvider{
				GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
					toSessionProvider = req.Request.Scoping

					return &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice"}
				},
			}
			test.Config().IssuancePolicy = issuancePolicyFunc(func(req IssuanceRequest) (Issuance, error) {
				if req.AuthnRequest != nil {
					toIssuancePolicy = req.AuthnRequest.Request.Scoping
				}

				return req.Defaults, nil
			})

			scopingSSO(t, test, binding, sent)

			assert.Equal(t, toSessionProvider, sent)
			assert.Equal(t, toIssuancePolicy, sent)
			assert.True(t, toSessionProvider.IDPList.Contains(test.IDP.entityID(context.Background())))
		})
	}
}

func TestServeSSOWithoutScoping(t *testing.T) {
	test := issuanceTestIDP(t)

	called := false

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
			called = true

			assert.Nil(t, req.Request.Scoping)

			return &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice"}
		},
	}

	assertion := scopingSSO(t, test, saml.HTTPPostBinding, nil)
	assert.True(t, called)
	assert.Nil(t, assertion.Conditions.ProxyRestriction)
}

func TestServeSSOAuthenticatesWhateverTheScoping(t *testing.T) {
	testCases := []struct {
		name    string
		scoping func(test *IdentityProviderTest) *saml.Scoping
	}{
		{"ProxyCount 0", func(*IdentityProviderTest) *saml.Scoping { return &saml.Scoping{ProxyCount: scopingInt(0)} }},
		{"ProxyCount 3", func(*IdentityProviderTest) *saml.Scoping { return &saml.Scoping{ProxyCount: scopingInt(3)} }},
		{"IDPList with the identity provider", func(test *IdentityProviderTest) *saml.Scoping {
			return &saml.Scoping{IDPList: &saml.IDPList{IDPEntries: []saml.IDPEntry{{ProviderID: scopingOtherIDP}, {ProviderID: test.IDP.entityID(context.Background())}}}}
		}},
		{"IDPList without the identity provider", func(*IdentityProviderTest) *saml.Scoping {
			return &saml.Scoping{IDPList: &saml.IDPList{IDPEntries: []saml.IDPEntry{{ProviderID: scopingOtherIDP}}}}
		}},
		{"incomplete IDPList without the identity provider", func(*IdentityProviderTest) *saml.Scoping {
			return &saml.Scoping{IDPList: &saml.IDPList{IDPEntries: []saml.IDPEntry{{ProviderID: scopingOtherIDP}}, GetComplete: "http://127.0.0.1:1/idplist"}}
		}},
		{"RequesterID", func(*IdentityProviderTest) *saml.Scoping {
			return &saml.Scoping{ProxyCount: scopingInt(0), RequesterIDs: []string{scopingBehindSP}}
		}},
	}

	for _, tc := range testCases {
		for _, binding := range scopingBindings {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				test := issuanceTestIDP(t)

				assertion := scopingSSO(t, test, binding, tc.scoping(test))
				assert.Equal(t, assertion.Issuer.Value, test.IDP.entityID(context.Background()))
				assert.Nil(t, assertion.Conditions.ProxyRestriction)
			})
		}
	}
}

func TestValidateVerifiesSignatureOverScoping(t *testing.T) {
	test := signatureTestIDP(t)

	body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) {
		request.Scoping = &saml.Scoping{ProxyCount: scopingInt(0), RequesterIDs: []string{scopingBehindSP}}
	})
	require.NoError(t, validatePost(t, test, body))

	for _, altered := range [][2]string{
		{`ProxyCount="0"`, `ProxyCount="5"`},
		{scopingBehindSP, "https://someone-else.example.com/metadata"},
	} {
		require.True(t, bytes.Contains(body, []byte(altered[0])))

		err := validatePost(t, test, bytes.Replace(body, []byte(altered[0]), []byte(altered[1]), 1))
		assert.ErrorContains(t, err, "signature", "%s", altered[1])
	}
}

func TestSessionProviderRefusesIDPList(t *testing.T) {
	test := issuanceTestIDP(t)

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(w http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
			scoping := req.Request.Scoping
			if scoping != nil && scoping.IDPList != nil && scoping.IDPList.GetComplete == "" && !scoping.IDPList.Contains(req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest))) {
				assert.NoError(t, req.WriteErrorResponse(w, saml.ErrNoSupportedIDP))

				return nil
			}

			return &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice"}
		},
	}

	r, id := scopingRequest(t, test, saml.HTTPPostBinding, &saml.Scoping{IDPList: &saml.IDPList{IDPEntries: []saml.IDPEntry{{ProviderID: scopingOtherIDP}}}})
	assertRequestStatus(t, serveSSO(test, r), id, saml.StatusResponder, saml.StatusNoSupportedIDP)

	scopingSSO(t, test, saml.HTTPPostBinding, &saml.Scoping{IDPList: &saml.IDPList{IDPEntries: []saml.IDPEntry{{ProviderID: test.IDP.entityID(context.Background())}}}})
}

func TestIssuanceProxyRestriction(t *testing.T) {
	testCases := []struct {
		name        string
		restriction saml.ProxyRestriction
	}{
		{"must not be proxied", saml.ProxyRestriction{Count: scopingInt(0)}},
		{"one hop to named audiences", saml.ProxyRestriction{Count: scopingInt(1), Audiences: []saml.Audience{{Value: scopingBehindSP}, {Value: "https://second.example.com/metadata"}}}},
		{"named audiences", saml.ProxyRestriction{Audiences: []saml.Audience{{Value: scopingBehindSP}}}},
	}

	for _, tc := range testCases {
		for _, binding := range scopingBindings {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				test := issuanceTestIDP(t)
				configured := tc.restriction

				issuanceFor(test, ServiceProviderIssuance{ProxyRestriction: &configured})

				assertion := scopingSSO(t, test, binding, &saml.Scoping{ProxyCount: scopingInt(7)})
				require.NotNil(t, assertion.Conditions.ProxyRestriction)
				assert.Equal(t, *assertion.Conditions.ProxyRestriction, tc.restriction)
			})
		}
	}
}

func TestIssuanceProxyRestrictionIsForOneServiceProvider(t *testing.T) {
	test := issuanceTestIDP(t)

	test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
		"https://another.example.com/metadata": {ProxyRestriction: &saml.ProxyRestriction{Count: scopingInt(0)}},
	}}

	assert.True(t, scopingSSO(t, test, saml.HTTPPostBinding, nil).Conditions.ProxyRestriction == nil)
}

func TestIssuanceProxyRestrictionIsCopied(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	configured := &saml.ProxyRestriction{Count: scopingInt(1), Audiences: []saml.Audience{{Value: scopingBehindSP}}}

	issuanceFor(test, ServiceProviderIssuance{ProxyRestriction: configured})

	req := issuanceAssertion(t, test, &saml.Session{ID: "f00f00", NameID: "alice"})

	issued := req.Assertion.Conditions.ProxyRestriction
	require.NotNil(t, issued)
	assert.Equal(t, issued, configured)

	*issued.Count = 9
	issued.Audiences[0].Value = "https://changed.example.com/"

	assert.Equal(t, configured, &saml.ProxyRestriction{Count: scopingInt(1), Audiences: []saml.Audience{{Value: scopingBehindSP}}})
}

func TestIssuanceRefusesProxyRestrictionThatCannotBeStated(t *testing.T) {
	testCases := []struct {
		name        string
		restriction saml.ProxyRestriction
		err         string
	}{
		{"negative count", saml.ProxyRestriction{Count: scopingInt(-1)}, "ProxyRestriction Count must not be negative"},
		{"empty audience", saml.ProxyRestriction{Audiences: []saml.Audience{{Value: scopingBehindSP}, {}}}, "a ProxyRestriction Audience is empty"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)

			issuanceFor(test, ServiceProviderIssuance{ProxyRestriction: &tc.restriction})

			logs := &bytes.Buffer{}
			test.Config().Observer = logObserver(logs)

			r, _ := scopingRequest(t, test, saml.HTTPPostBinding, nil)

			w := serveSSO(test, r)
			assert.Equal(t, w.Code, http.StatusInternalServerError)
			assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
			assert.Contains(t, logs.String(), "IssuancePolicy: "+tc.err)
		})
	}
}

func TestIssuanceProxyRestrictionOnQueryAssertion(t *testing.T) {
	e := newQueryE2E(t)
	f, sp := e.f, &e.f.test.SP

	restriction := saml.ProxyRestriction{Count: scopingInt(0)}

	issuanceFor(f.test, ServiceProviderIssuance{ProxyRestriction: &restriction})

	issued := e.sso(t)
	require.NotNil(t, issued.Conditions.ProxyRestriction)
	assert.Equal(t, *issued.Conditions.ProxyRestriction, restriction)

	query := f.attributeQuery()
	query.Destination, query.Subject = e.attributeService, &saml.Subject{NameID: issued.Subject.NameID}

	response := e.post(t, sp, e.attributeService, query.Element())
	assertQueryStatus(t, response, saml.StatusSuccess, "")
	require.Len(t, response.Assertions, 1)
	require.NotNil(t, response.Assertions[0].Conditions.ProxyRestriction)
	assert.Equal(t, *response.Assertions[0].Conditions.ProxyRestriction, restriction)
}

func TestServeSSORefusesMalformedScoping(t *testing.T) {
	for _, scoping := range []string{
		`<Scoping ProxyCount="-1"/>`,
		`<Scoping ProxyCount="many"/>`,
		`<Scoping><IDPList/></Scoping>`,
		`<Scoping><IDPList><IDPEntry/></IDPList></Scoping>`,
		`<Scoping><IDPList><IDPEntry ProviderID="https://a.example.com/"/></IDPList><IDPList><IDPEntry ProviderID="https://b.example.com/"/></IDPList></Scoping>`,
		`<Scoping><RequesterID></RequesterID></Scoping>`,
	} {
		t.Run(scoping, func(t *testing.T) {
			test := hardeningIDPWithSessionCheck(t)

			w := serveSSO(test, replayPostRequest(hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer+scoping), nil))
			assert.Equal(t, w.Code, http.StatusBadRequest)
			assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))
		})
	}

	test := NewIdentityProviderTest(t, applyKey)

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer+`<Scoping ProxyCount="1"><RequesterID>`+scopingBehindSP+`</RequesterID></Scoping>`))
	require.NoError(t, err)
	assert.Equal(t, req.Request.Scoping, &saml.Scoping{ProxyCount: scopingInt(1), RequesterIDs: []string{scopingBehindSP}})
}

func TestScopingIsBoundedByRequestSize(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	fill := func(open, element, closing string) []byte {
		empty := hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer+open+closing)
		count := (samlcore.MaxAuthnRequestSize - len(empty)) / len(element)

		return hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer+open+strings.Repeat(element, count)+closing)
	}

	req, err := hardeningValidate(test, fill(`<Scoping>`, `<RequesterID>a</RequesterID>`, `</Scoping>`))
	require.NoError(t, err)
	assert.True(t, len(req.Request.Scoping.RequesterIDs) > 750)
	assert.True(t, len(req.Request.Scoping.RequesterIDs) < 900)

	req, err = hardeningValidate(test, fill(`<Scoping><IDPList>`, `<IDPEntry ProviderID="a"/>`, `</IDPList></Scoping>`))
	require.NoError(t, err)
	assert.True(t, len(req.Request.Scoping.IDPList.IDPEntries) > 750)
	assert.True(t, len(req.Request.Scoping.IDPList.IDPEntries) < 960)

	oversized := hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer+`<Scoping>`+strings.Repeat(`<RequesterID>a</RequesterID>`, 900)+`</Scoping>`)

	_, err = hardeningValidate(test, oversized)
	assert.Contains(t, errorText(err), "exceeds")
}

func TestServiceProviderSendsScoping(t *testing.T) {
	test := signatureTestIDP(t)
	sp := *cloneSP(&test.SP)

	request, err := sp.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	assert.Nil(t, request.Scoping)

	spConfig(&sp).Scoping = &saml.Scoping{ProxyCount: scopingInt(1), IDPList: &saml.IDPList{IDPEntries: []saml.IDPEntry{{ProviderID: test.IDP.entityID(context.Background())}}}}

	request, err = sp.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)
	assert.Equal(t, request.Scoping, spConfig(&sp).Scoping)
	require.NotNil(t, request.Signature)

	body := []byte(scopingXML(t, request.Element()))
	require.True(t, bytes.Contains(body, []byte(`<samlp:Scoping ProxyCount="1">`)))
	require.NoError(t, validatePost(t, test, body))

	err = validatePost(t, test, bytes.Replace(body, []byte(`ProxyCount="1"`), []byte(`ProxyCount="2"`), 1))
	assert.ErrorContains(t, err, "signature")
}

func scopingRequest(t *testing.T, test *IdentityProviderTest, binding string, scoping *saml.Scoping) (*http.Request, string) {
	t.Helper()

	sp := *cloneSP(&test.SP)
	spConfig(&sp).Scoping = scoping

	if binding == saml.HTTPPostBinding {
		body := signedPostBody(t, &sp, nil)

		return replayPostRequest(body, nil), authnRequestID(t, body)
	}

	request, err := sp.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	u, err := sp.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)
	require.True(t, u.Query().Get("Signature") != "")

	return httptest.NewRequest(http.MethodGet, u.String(), nil), request.ID
}

func scopingSSO(t *testing.T, test *IdentityProviderTest, binding string, scoping *saml.Scoping) *saml.Assertion {
	t.Helper()

	r, id := scopingRequest(t, test, binding, scoping)

	w := serveSSO(test, r)
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	doc, response := postedResponse(t, w.Body.String())
	require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return issuanceAccept(t, &test.SP, buf, []string{id})
}

func scopingEverything(test *IdentityProviderTest) *saml.Scoping {
	return &saml.Scoping{
		ProxyCount: scopingInt(2),
		IDPList: &saml.IDPList{
			IDPEntries: []saml.IDPEntry{
				{ProviderID: test.IDP.entityID(context.Background()), Name: "This one", Loc: signatureTestSSOURL},
				{ProviderID: scopingOtherIDP},
			},
			GetComplete: "https://sp.example.com/idplist",
		},
		RequesterIDs: []string{scopingBehindSP, "https://second.example.com/metadata"},
	}
}
