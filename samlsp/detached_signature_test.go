// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestSignatureVerifierVerifiesDetachedSignatures(t *testing.T) {
	refuse := errors.New("the certificate is revoked")
	verify := (*DetachedSignature).Verify

	testCases := []struct {
		name          string
		have          SignatureVerifier
		haveMethods   []string
		haveChanged   bool
		expected      string
		expectedCalls bool
	}{
		{name: "None"},
		{name: "NoneAndChanged", haveChanged: true, expected: "no currently valid key"},
		{name: "OnlyXMLSignatures", have: recordingVerifier{}, expected: "not a DetachedSignatureVerifier"},
		{name: "Verifies", have: &detachedVerifier{verify: verify}, expectedCalls: true},
		{name: "VerifiesChanged", have: &detachedVerifier{verify: verify}, haveChanged: true, expected: "no currently valid key", expectedCalls: true},
		{name: "Refuses", have: &detachedVerifier{verify: func(*DetachedSignature) error { return refuse }}, expected: refuse.Error(), expectedCalls: true},
		{name: "Replaces", have: &detachedVerifier{verify: func(*DetachedSignature) error { return nil }}, haveChanged: true, expectedCalls: true},
		{
			name: "AlgorithmIsNotAllowed", have: &detachedVerifier{verify: verify},
			haveMethods: []string{dsig.RSASHA512SignatureMethod}, expected: "is not allowed",
		},
	}

	for _, tc := range testCases {
		for name, receive := range detachedSignatureMessages() {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				verifier, ok := tc.have.(*detachedVerifier)
				if ok {
					verifier.calls = nil
				}

				err := privateError(receive(t, tc.haveChanged, func(config *Config) {
					config.SignatureVerifier, config.SignatureMethods = tc.have, tc.haveMethods
				}))

				if tc.expected == "" {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, saml.ErrInvalidSignature)
					assert.Contains(t, saml.ToStatusError(err).Debug(), tc.expected)
					assert.Equal(t, tc.name == "Refuses", errors.Is(err, refuse))
				}

				if !ok {
					return
				}

				assert.Equal(t, tc.expectedCalls, len(verifier.calls) != 0)

				for _, call := range verifier.calls {
					assert.Equal(t, dsig.RSASHA256SignatureMethod, call.Algorithm)
					assert.Contains(t, string(call.Signed), "RelayState=")
					assert.NotEmpty(t, call.Value)
					assert.NotEmpty(t, call.Certificates)
				}
			})
		}
	}
}

func TestDetachedSignatureOfNoProvider(t *testing.T) {
	assert.Error(t, (&DetachedSignature{}).Verify())
}

func detachedSignatureMessages() map[string]func(t *testing.T, changed bool, configure func(*Config)) error {
	change := func(changed bool, values url.Values) {
		if changed {
			values.Set("RelayState", "changed")
		}
	}

	request := func(binding string) func(t *testing.T, changed bool, configure func(*Config)) error {
		return func(t *testing.T, changed bool, configure func(*Config)) error {
			t.Helper()

			test, peer := logoutReceiver(t)
			configure(spConfig(&test.SP))

			var r *http.Request

			if binding == saml.HTTPPostSimpleSignBinding {
				form := simpleSignedForm(t, peer, "SAMLRequest", elementXML(t, idpLogoutRequest(test).Element()), "relay")
				change(changed, form)
				r = postForm(spConfig(&test.SP).SloURL.String(), form)
			} else {
				r = sendLogoutRequest(t, peer, binding, idpLogoutRequest(test))
				if changed {
					r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "RelayState=relay", "RelayState=changed", 1)
				}
			}

			_, _, err := receiveLogoutRequest(t, test, r, nil)

			return err
		}
	}

	return map[string]func(t *testing.T, changed bool, configure func(*Config)) error{
		"RedirectLogoutRequest":   request(saml.HTTPRedirectBinding),
		"SimpleSignLogoutRequest": request(saml.HTTPPostSimpleSignBinding),
		"SimpleSignLogoutResponse": func(t *testing.T, changed bool, configure func(*Config)) error {
			t.Helper()

			test, peer := logoutReceiver(t)
			configure(spConfig(&test.SP))

			response, err := withoutSignatures(*peer).MakeLogoutResponse(context.Background(), spConfig(&test.SP).SloURL.String(), "id-request")
			require.NoError(t, err)

			form := simpleSignedForm(t, peer, "SAMLResponse", elementXML(t, response.Element()), "relay")
			change(changed, form)

			return test.SP.ValidateLogoutResponseRequest(postForm(spConfig(&test.SP).SloURL.String(), form), []string{"id-request"})
		},
		"RedirectLogoutResponse": func(t *testing.T, changed bool, configure func(*Config)) error {
			t.Helper()

			test, peer := logoutReceiver(t)
			configure(spConfig(&test.SP))

			response, err := withoutSignatures(*peer).MakeLogoutResponse(context.Background(), spConfig(&test.SP).SloURL.String(), "id-request")
			require.NoError(t, err)

			u, err := peer.RedirectURL(context.Background(), response, "relay")
			require.NoError(t, err)

			if changed {
				u.RawQuery = strings.Replace(u.RawQuery, "RelayState=relay", "RelayState=changed", 1)
			}

			return test.SP.ValidateLogoutResponseRedirect(context.Background(), u, []string{"id-request"})
		},
	}
}

type detachedVerifier struct {
	verify func(signature *DetachedSignature) error
	calls  []*DetachedSignature
}

func (v *detachedVerifier) VerifySignature(*ValidationContext, *etree.Element) (*etree.Element, error) {
	return nil, errors.New("not an XML signature")
}

func (v *detachedVerifier) VerifyDetachedSignature(_ context.Context, signature *DetachedSignature) error {
	v.calls = append(v.calls, signature)

	return v.verify(signature)
}
