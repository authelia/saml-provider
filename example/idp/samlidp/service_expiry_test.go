package samlidp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestPutServiceRejectsExpiredMetadata(t *testing.T) {
	for name, tc := range map[string]struct {
		entity, role, group string
		code                int
	}{
		"no expiry":            {code: http.StatusNoContent},
		"entity not expired":   {entity: afterNow, code: http.StatusNoContent},
		"role not expired":     {role: afterNow, code: http.StatusNoContent},
		"group not expired":    {group: afterNow, code: http.StatusNoContent},
		"entity expired":       {entity: beforeNow, code: http.StatusBadRequest},
		"entity expires now":   {entity: atNow, code: http.StatusBadRequest},
		"role expired":         {entity: afterNow, role: beforeNow, code: http.StatusBadRequest},
		"group expired":        {entity: afterNow, group: beforeNow, code: http.StatusBadRequest},
		"group expires first":  {group: atNow, entity: afterNow, code: http.StatusBadRequest},
		"entity expires first": {entity: beforeNow, group: afterNow, code: http.StatusBadRequest},
		"zero time":            {entity: zeroTime, role: zeroTime, group: zeroTime, code: http.StatusNoContent},
		"zero group":           {entity: beforeNow, group: zeroTime, code: http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewServerTest(t)
			hardeningAddUser(t, test)
			cookie := loggedInCookie(t, test)
			assert.Equal(t, putExpiryService(test, expiryMetadata(tc.entity, tc.role, tc.group)), tc.code)

			w := idpInitiated(test.Server, cookie)
			if tc.code == http.StatusNoContent {
				assert.Equal(t, w.Code, http.StatusOK, w.Body.String())
			} else {
				assert.Equal(t, w.Code, http.StatusNotFound, w.Body.String())
			}
		})
	}
}

func TestServiceStopsBeingTrustedWhenMetadataExpires(t *testing.T) {
	for name, metadata := range map[string]string{
		"entity": expiryMetadata(afterNow, "", ""),
		"role":   expiryMetadata("", afterNow, ""),
		"group":  expiryMetadata("", "", afterNow),
	} {
		t.Run(name, func(t *testing.T) {
			test := NewServerTest(t)
			hardeningAddUser(t, test)
			cookie := loggedInCookie(t, test)
			require.Equal(t, putExpiryService(test, metadata), http.StatusNoContent)
			assert.Equal(t, idpInitiated(test.Server, cookie).Code, http.StatusOK)

			now := testNow().Add(time.Second)
			testNow = func() time.Time { return now }

			assert.Equal(t, idpInitiated(test.Server, cookie).Code, http.StatusNotFound)
		})
	}
}

func TestStoredExpiredServiceIsNotTrusted(t *testing.T) {
	test := NewServerTest(t)
	hardeningAddUser(t, test)
	cookie := loggedInCookie(t, test)
	require.Equal(t, putExpiryService(test, expiryMetadata(afterNow, "", "")), http.StatusNoContent)

	now := testNow().Add(time.Second)
	testNow = func() time.Time { return now }
	server, err := New(Options{
		Clock:       testClock{},
		SigningKeys: testSigningKeys(test),
		Store:       &test.Store,
		URL:         test.Server.Config.MetadataURL,
	})
	require.NoError(t, err)
	assert.Equal(t, idpInitiated(server, cookie).Code, http.StatusNotFound)
}

func TestExpiredDescriptorIsLeftOut(t *testing.T) {
	test := NewServerTest(t)
	hardeningAddUser(t, test)
	cookie := loggedInCookie(t, test)
	descriptor := func(validUntil, acs string) string {
		return `<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="` + validUntil + `">` +
			`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="` + acs + `" index="1"/>` +
			`</SPSSODescriptor>`
	}
	metadata := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + expiryEntityID + `">` +
		descriptor(beforeNow, "https://expiry.example.com/expired") + descriptor(afterNow, "https://expiry.example.com/current") +
		`</EntityDescriptor>`
	require.Equal(t, putExpiryService(test, metadata), http.StatusNoContent)

	w := idpInitiated(test.Server, cookie)
	assert.Equal(t, w.Code, http.StatusOK, w.Body.String())
	assert.Contains(t, w.Body.String(), "https://expiry.example.com/current")
	assert.False(t, strings.Contains(w.Body.String(), "https://expiry.example.com/expired"))

	assert.Len(t, test.Server.serviceProviders[expiryEntityID].SPSSODescriptors, 2)

	now := testNow().Add(time.Second)
	testNow = func() time.Time { return now }

	assert.Equal(t, idpInitiated(test.Server, cookie).Code, http.StatusNotFound)
}

func expiryMetadata(entity, role, group string) string {
	attr := func(value string) string {
		if value == "" {
			return ""
		}

		return ` validUntil="` + value + `"`
	}

	metadata := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + expiryEntityID + `"` + attr(entity) + `>` +
		`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"` + attr(role) + `>` +
		`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://expiry.example.com/acs" index="1"/>` +
		`</SPSSODescriptor></EntityDescriptor>`
	if group != "" {
		metadata = `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"` + attr(group) + `>` + metadata + `</EntitiesDescriptor>`
	}

	return metadata
}

func putExpiryService(test *ServerTest, metadata string) int {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "https://idp.example.com/services/expiry", strings.NewReader(metadata))
	test.Server.ServeHTTP(w, r)

	return w.Code
}

func idpInitiated(server *Server, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/login/expiry", nil)
	r.AddCookie(cookie)

	w := httptest.NewRecorder()
	server.IDP.ServeIDPInitiated(w, r, saml.IDPInitiatedRequest{ServiceProviderID: expiryEntityID})

	return w
}
