package samlsp

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
)

// The middleware accepts an assertion once (SAMLProf §4.1.4.5), also when the browser still has the cookie of the
// request that it answers, as whoever replays the response with the cookie does.
func TestMiddlewareRefusesReplayedResponse(t *testing.T) {
	const index = "KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6"

	test := NewMiddlewareTest(t)
	form := url.Values{
		"SAMLResponse": {base64.StdEncoding.EncodeToString(test.SamlResponse)},
		"RelayState":   {index},
	}

	post := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/saml2/acs", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Cookie", "saml_"+index+"="+test.makeTrackedRequest("id-9e61753d64e928af5a7a341a97f420c9"))

		w := httptest.NewRecorder()
		test.Middleware.ServeHTTP(w, r)

		return w
	}

	assert.Equal(t, http.StatusFound, post().Code)

	replayed := post()
	assert.Equal(t, http.StatusForbidden, replayed.Code)
	assert.Empty(t, replayed.Header().Values("Set-Cookie"), "no session is made")
}

func TestDefaultServiceProviderReplayStore(t *testing.T) {
	store := saml.NewMemoryReplayStore(1)

	assert.True(t, DefaultServiceProvider(Options{ReplayStore: store}).ReplayStore == saml.ReplayStore(store))

	// The service provider makes its own when there is none.
	assert.Nil(t, DefaultServiceProvider(Options{}).ReplayStore)
}
