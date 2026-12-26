// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/testcert"
)

func TestServeSLOWithoutPropagationInterfacesUnchanged(t *testing.T) {
	test, provider := logoutTestIDP(t)

	r, id := redirectLogoutRequest(t, &test.SP, nil)
	location, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(&test.SP).SloURL.String())
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.NoError(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.Len(t, provider.terminated, 1)
}

func propagationServiceProviderKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key := testcert.RSA(t)

	return key, testcert.New(t, key, testcert.CommonName("sp-b"), testcert.Validity(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)))
}
