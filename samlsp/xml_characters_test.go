package samlsp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSPDoesNotMakeUnsignedMessageWithInvalidXMLCharacter(t *testing.T) {
	testCases := []struct {
		name string
		have func(sp *Provider, value string) error
	}{
		{name: "LogoutRequest", have: func(sp *Provider, value string) error {
			_, err := spPostLogoutRequest(context.Background(), sp, value, "")

			return err
		}},
		{name: "LogoutRequestWithASessionIndex", have: func(sp *Provider, value string) error {
			_, err := sp.MakeSessionLogoutRequest(context.Background(), "https://idp.example.com/slo", saml.NameID{Value: "bob"}, value)

			return err
		}},
		{name: "LogoutResponse", have: func(sp *Provider, value string) error {
			_, err := spPostLogoutResponse(context.Background(), sp, value, "")

			return err
		}},
		{name: "AuthnRequest", have: func(sp *Provider, value string) error {
			spConfig(sp).RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{value}}
			_, err := spPostAuthenticationRequest(context.Background(), sp, "")

			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := &Provider{Store: &Store{
				IDPMetadata: &saml.EntityDescriptor{EntityID: "https://idp.example.com", IDPSSODescriptors: []saml.IDPSSODescriptor{{
					SingleLogoutServices: []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: "https://idp.example.com/slo"}},
					SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: "https://idp.example.com/sso"}},
				}}},
			}, Config: &Config{
				EntityID: "https://sp.example.com",
			}}

			require.NoError(t, tc.have(sp, "bob"))

			for _, value := range []string{"bob\x01", "bob\xff"} {
				assert.ErrorContains(t, tc.have(sp, value), invalidXMLCharacter)
			}
		})
	}
}
