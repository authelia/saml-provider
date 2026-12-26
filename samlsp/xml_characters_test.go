package samlsp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

const invalidXMLCharacter = "has a character that XML does not allow, or is not valid UTF-8"

func TestSPDoesNotMakeUnsignedMessageWithInvalidXMLCharacter(t *testing.T) {
	for name, send := range map[string]func(sp *Provider, value string) error{
		"LogoutRequest": func(sp *Provider, value string) error {
			_, err := spPostLogoutRequest(context.Background(), sp, value, "")

			return err
		},
		"LogoutRequest with a session index": func(sp *Provider, value string) error {
			_, err := sp.MakeSessionLogoutRequest(context.Background(), "https://idp.example.com/slo", saml.NameID{Value: "bob"}, value)

			return err
		},
		"LogoutResponse": func(sp *Provider, value string) error {
			_, err := spPostLogoutResponse(context.Background(), sp, value, "")

			return err
		},
		"AuthnRequest": func(sp *Provider, value string) error {
			spConfig(sp).RequestedAuthnContext = &saml.RequestedAuthnContext{AuthnContextClassRefs: []string{value}}
			_, err := spPostAuthenticationRequest(context.Background(), sp, "")

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			sp := &Provider{Store: &Store{
				IDPMetadata: &saml.EntityDescriptor{IDPSSODescriptors: []saml.IDPSSODescriptor{{
					SSODescriptor:        saml.SSODescriptor{SingleLogoutServices: []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: "https://idp.example.com/slo"}}},
					SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPPostBinding, Location: "https://idp.example.com/sso"}},
				}}},
			}, Config: &Config{
				EntityID: "https://sp.example.com",
			}}

			require.NoError(t, send(sp, "bob"))

			for _, value := range []string{"bob\x01", "bob\xff"} {
				assert.ErrorContains(t, send(sp, value), invalidXMLCharacter)
			}
		})
	}
}
