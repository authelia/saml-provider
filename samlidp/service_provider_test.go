// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/url"
	"sync"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestServiceProviderMissingDestinationWithSignaturePresent(t *testing.T) {
	test, response := unsignedResponseOfSignedAssertion(t)
	response.RemoveAttr("Destination")

	_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"\", requested \"https://sp.example.com/saml2/acs\", acs \"https://sp.example.com/saml2/acs\")")
}

func TestSPMismatchedDestinationsWithSignaturePresent(t *testing.T) {
	test, response := unsignedResponseOfSignedAssertion(t)
	response.CreateAttr("Destination", "https://wrong/saml2/acs")

	_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"https://wrong/saml2/acs\", requested \"https://sp.example.com/saml2/acs\", acs \"https://sp.example.com/saml2/acs\")")
}

func TestSPMissingDestinationWithSignaturePresent(t *testing.T) {
	test, response := unsignedResponseOfSignedAssertion(t)
	response.CreateAttr("Destination", "")

	_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.EqualError(t, privateError(err),
		"`Destination` does not match requested URL or AcsURL (destination \"\", requested \"https://sp.example.com/saml2/acs\", acs \"https://sp.example.com/saml2/acs\")")
}

type testRandomReader struct {
	mu   sync.Mutex
	Next byte
}

func (tr *testRandomReader) Read(p []byte) (n int, err error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	for i := 0; i < len(p); i++ {
		p[i] = tr.Next
		tr.Next += 2
	}

	return len(p), nil
}

func spConfig(sp *samlsp.Provider) *samlsp.Config {
	return sp.Config.(*samlsp.Config)
}

func spStore(sp *samlsp.Provider) *samlsp.Store {
	return sp.Store.(*samlsp.Store)
}

func cloneSP(sp *samlsp.Provider) *samlsp.Provider {
	store, config := *spStore(sp), *spConfig(sp)

	return samlsp.New(&store, &config)
}

func spRedirectAuthenticationRequest(ctx context.Context, sp *samlsp.Provider, relayState string) (*url.URL, error) {
	req, err := sp.MakeAuthenticationRequestForBinding(ctx, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, req, relayState)
}

func spPostAuthenticationRequest(ctx context.Context, sp *samlsp.Provider, relayState string) ([]byte, error) {
	req, err := sp.MakeAuthenticationRequestForBinding(ctx, saml.HTTPPostBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return sp.PostForm(ctx, req, relayState, "")
}

func spRedirectLogoutRequest(ctx context.Context, sp *samlsp.Provider, nameID, relayState string) (*url.URL, error) {
	req, err := sp.MakeLogoutRequestForBinding(ctx, saml.HTTPRedirectBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, req, relayState)
}

func spPostLogoutRequest(ctx context.Context, sp *samlsp.Provider, nameID, relayState string) ([]byte, error) {
	req, err := sp.MakeLogoutRequestForBinding(ctx, saml.HTTPPostBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.PostForm(ctx, req, relayState, "")
}

func spPostSimpleSignLogoutRequest(ctx context.Context, sp *samlsp.Provider, nameID, relayState string) ([]byte, error) {
	req, err := sp.MakeLogoutRequestForBinding(ctx, saml.HTTPPostSimpleSignBinding, nameID)
	if err != nil {
		return nil, err
	}

	return sp.PostSimpleSignForm(ctx, req, relayState, "")
}

func spRedirectLogoutResponse(ctx context.Context, sp *samlsp.Provider, logoutRequestID, relayState string) (*url.URL, error) {
	resp, err := sp.MakeLogoutResponseForBinding(ctx, saml.HTTPRedirectBinding, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return sp.RedirectURL(ctx, resp, relayState)
}

func spPostSimpleSignLogoutResponse(ctx context.Context, sp *samlsp.Provider, logoutRequestID, relayState string) ([]byte, error) {
	resp, err := sp.MakeLogoutResponseForBinding(ctx, saml.HTTPPostSimpleSignBinding, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return sp.PostSimpleSignForm(ctx, resp, relayState, "")
}

func messagePostForm(message samlsp.BrowserMessage, relayState string) []byte {
	parameter, destination := "SAMLRequest", ""

	switch message := message.(type) {
	case *saml.AuthnRequest:
		destination = message.Destination
	case *saml.LogoutRequest:
		destination = message.Destination
	case *saml.LogoutResponse:
		parameter, destination = "SAMLResponse", message.Destination
	}

	return samlcore.PostMessageForm(parameter, destination, message.Element(), relayState, "")
}

func redirectURL(ctx context.Context, destination string, message *etree.Element, relayState string, sp *samlsp.Provider) (*url.URL, error) { //nolint:unparam // The helper is as it is in the tests of package samlsp, which use all of it.
	var signingContext *dsig.SigningContext

	if sp != nil && spSignsAuthnRequests(ctx, sp) {
		var err error
		if signingContext, err = spMessageSigningContext(ctx, sp, destination); err != nil {
			return nil, err
		}
	}

	return samlcore.RedirectURLWithContext(destination, "SAMLRequest", message, relayState, signingContext)
}
