// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

type expiringIDPTest struct {
	sp       samlsp.Provider
	metadata *saml.EntityDescriptor
	response string
	now      time.Time
}

func newExpiringIDPTest(t *testing.T) *expiringIDPTest {
	t.Helper()

	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	setTestNow(t, now)

	key, cert := negotiationKey()

	metadata := &saml.EntityDescriptor{
		EntityID: "https://idp.example.org",
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{
				RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: []saml.KeyDescriptor{{
					Use:     "signing",
					KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}}},
				}}},
				SingleLogoutServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.org/slo"}},
			},
			SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.org/sso"}},
		}},
	}

	test := &expiringIDPTest{metadata: metadata, now: now}
	test.sp = samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata: metadata,
	}, Config: &samlsp.Config{
		Clock:       testClock{},
		Key:         key,
		Certificate: cert,
		MetadataURL: mustParseURL("https://sp.example.org/saml/metadata"),
		AcsURL:      mustParseURL("https://sp.example.org/saml/acs"),
		SloURL:      mustParseURL("https://sp.example.org/saml/slo"),
	}}

	response := saml.LogoutResponse{
		ID:           "id-response",
		InResponseTo: "id-request",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: now},
		Destination:  spConfig(&test.sp).SloURL.String(),
		Issuer:       &saml.Issuer{Value: metadata.EntityID},
		Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}

	signer := samlsp.Provider{Store: &samlsp.Store{}, Config: &samlsp.Config{Clock: testClock{}, Key: key, Certificate: cert, SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}}
	require.NoError(t, signer.SignLogoutResponse(context.Background(), &response))

	buf, err := samlcore.ElementToBytes(response.Element())
	require.NoError(t, err)

	test.response = base64.StdEncoding.EncodeToString(buf)

	return test
}

func (test *expiringIDPTest) validate() error {
	err := test.sp.ValidateLogoutResponseForm(context.Background(), test.response, []string{"id-request"})

	if invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err); ok {
		return invalid.PrivateErr
	}

	return err
}

type idpMetadataProviderFunc func() (*saml.EntityDescriptor, error)

func (f idpMetadataProviderFunc) IdentityProviderMetadata() (*saml.EntityDescriptor, error) {
	return f()
}
