// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServeSSOKeepsLittleOfLongUntrustedValues(t *testing.T) {
	testCases := []struct {
		name            string
		haveIssuer      func(*IdentityProviderTest) string
		haveDestination string
		haveStoreErr    error
	}{
		{
			name:            "Destination",
			haveIssuer:      func(test *IdentityProviderTest) string { return spConfig(&test.SP).MetadataURL.String() },
			haveDestination: strings.Repeat("a", 15000),
		},
		{
			name:            "UnknownIssuer",
			haveIssuer:      func(*IdentityProviderTest) string { return strings.Repeat("b", 15000) },
			haveDestination: "https://idp.example.com/saml/sso",
		},
		{
			name:            "IssuerWhenTheStoreFails",
			haveIssuer:      func(*IdentityProviderTest) string { return strings.Repeat("c", 15000) },
			haveDestination: "https://idp.example.com/saml/sso",
			haveStoreErr:    errors.New("store unavailable"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			if tc.haveStoreErr != nil {
				test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
					GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return nil, tc.haveStoreErr },
				}
			}

			var events []saml.Event

			test.Config().Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

			r := compressedAuthnRequest(t, test, tc.haveIssuer(test), tc.haveDestination)
			require.Less(t, len(r.URL.RawQuery), 512)

			test.IDP.ServeSSO(httptest.NewRecorder(), r)

			require.Len(t, events, 1)
			require.NotNil(t, events[0].Err)
			assert.Equal(t, events[0].Outcome, saml.OutcomeFailure)
			assert.Contains(t, events[0].Err.DebugField, "... (15000 bytes)")
			assert.Less(t, len(events[0].Err.DebugField), 2*samlcore.MaxUntrustedValueLength)
			assert.LessOrEqual(t, len(events[0].ServiceProvider), samlcore.MaxUntrustedValueLength+len("... (15000 bytes)"))
		})
	}
}

func compressedAuthnRequest(t *testing.T, test *IdentityProviderTest, issuer, destination string) *http.Request {
	t.Helper()

	request := fmt.Sprintf(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-untrusted-value" Version="2.0" IssueInstant="%s" Destination="%s" AssertionConsumerServiceURL="%s"><saml:Issuer>%s</saml:Issuer></samlp:AuthnRequest>`,
		test.IDP.now(context.Background()).UTC().Format(time.RFC3339), destination, spConfig(&test.SP).AcsURL.String(), issuer)

	var buf bytes.Buffer

	w, err := flate.NewWriter(&buf, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write([]byte(request))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	query := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}}

	return httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso?"+query.Encode(), nil)
}
