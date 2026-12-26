// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUntrustedValue(t *testing.T) {
	assert.Equal(t, untrustedValue("https://sp.example.com/saml2/metadata"), "https://sp.example.com/saml2/metadata")
	assert.Equal(t, untrustedValue(strings.Repeat("a", maxUntrustedValueLength)), strings.Repeat("a", maxUntrustedValueLength))
	assert.Equal(t, untrustedValue(strings.Repeat("a", maxUntrustedValueLength+1)), strings.Repeat("a", maxUntrustedValueLength)+fmt.Sprintf("... (%d bytes)", maxUntrustedValueLength+1))

	cut := untrustedValue("a" + strings.Repeat("é", maxUntrustedValueLength))
	assert.True(t, utf8.ValidString(cut))
	assert.True(t, strings.HasSuffix(cut, fmt.Sprintf("... (%d bytes)", 1+2*maxUntrustedValueLength)))
}

func TestServeSSOKeepsLittleOfLongUntrustedValues(t *testing.T) {
	for name, tc := range map[string]struct {
		issuer      func(*IdentityProviderTest) string
		destination string
		storeErr    error
	}{
		"destination": {
			issuer:      func(test *IdentityProviderTest) string { return spConfig(&test.SP).MetadataURL.String() },
			destination: strings.Repeat("a", 15000),
		},
		"unknown issuer": {
			issuer:      func(*IdentityProviderTest) string { return strings.Repeat("b", 15000) },
			destination: "https://idp.example.com/saml/sso",
		},
		"issuer when the store fails": {
			issuer:      func(*IdentityProviderTest) string { return strings.Repeat("c", 15000) },
			destination: "https://idp.example.com/saml/sso",
			storeErr:    errors.New("store unavailable"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			if tc.storeErr != nil {
				test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
					GetServiceProviderFunc: func(context.Context, string) (RegisteredServiceProvider, error) { return nil, tc.storeErr },
				}
			}

			var events []Event

			test.Config().Observer = ObserverFunc(func(_ context.Context, event Event) { events = append(events, event) })

			r := compressedAuthnRequest(t, test, tc.issuer(test), tc.destination)
			require.Less(t, len(r.URL.RawQuery), 512)

			test.IDP.ServeSSO(httptest.NewRecorder(), r)

			require.Len(t, events, 1)
			require.NotNil(t, events[0].Err)
			assert.Equal(t, events[0].Outcome, OutcomeFailure)
			assert.Contains(t, events[0].Err.DebugField, "... (15000 bytes)")
			assert.Less(t, len(events[0].Err.DebugField), 2*maxUntrustedValueLength)
			assert.LessOrEqual(t, len(events[0].ServiceProvider), maxUntrustedValueLength+len("... (15000 bytes)"))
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
