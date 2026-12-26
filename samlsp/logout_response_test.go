// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestSPChecksInResponseToOfRedirectLogoutResponse(t *testing.T) {
	testCases := []struct {
		name             string
		haveInResponseTo string
		havePossible     []string
		expected         bool
	}{
		{"Matches", ` InResponseTo="id-request"`, []string{"id-request"}, true},
		{"MatchesOneOfMany", ` InResponseTo="id-request"`, []string{"id-other", "id-request"}, true},
		{"AnotherRequest", ` InResponseTo="id-other"`, []string{"id-request"}, false},
		{"NoneArePending", ` InResponseTo="id-request"`, nil, false},
		{"EmptyList", ` InResponseTo="id-request"`, []string{}, false},
		{"Missing", ``, []string{"id-request"}, false},
		{"MissingWithNothingPending", ``, nil, false},
		{"Empty", ` InResponseTo=""`, []string{""}, false},
		{"CaseDiffers", ` InResponseTo="ID-REQUEST"`, []string{"id-request"}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)
			f.setMessageInResponseTo(t, spConfig(&f.sp).SloURL.String(), tc.haveInResponseTo)

			err := f.sp.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: f.signed(t, "")}, tc.havePossible)
			if tc.expected {
				assert.NoError(t, err)
				return
			}

			require.NotNil(t, err)
			assert.ErrorContains(t, privateError(err), inResponseToError)
		})
	}
}

func TestSPChecksInResponseToOfPostLogoutResponse(t *testing.T) {
	f := newLogoutResponseFixture(t)
	assert.NoError(t, f.sp.ValidateLogoutResponseForm(context.Background(), signedLogoutResponseForm(t, f, "id-request"), []string{"id-request"}))

	err := f.sp.ValidateLogoutResponseForm(context.Background(), signedLogoutResponseForm(t, f, "id-other"), []string{"id-request"})
	require.NotNil(t, err)
	assert.ErrorContains(t, privateError(err), inResponseToError)

	err = f.sp.ValidateLogoutResponseForm(context.Background(), signedLogoutResponseForm(t, f, ""), []string{"id-request"})
	require.NotNil(t, err)
	assert.ErrorContains(t, privateError(err), inResponseToError)
}

func TestValidateLogoutResponseRequestPassesPossibleRequestIDs(t *testing.T) {
	f := newLogoutResponseFixture(t)

	redirect, err := http.NewRequest(http.MethodGet, "https://sp.example.com/saml2/slo?"+f.signed(t, ""), nil)
	require.NoError(t, err)
	assert.NoError(t, f.sp.ValidateLogoutResponseRequest(redirect, []string{"id-request"}))
	assert.ErrorContains(t, privateError(f.sp.ValidateLogoutResponseRequest(redirect, []string{"id-other"})), inResponseToError)

	form := url.Values{"SAMLResponse": {signedLogoutResponseForm(t, f, "id-request")}}.Encode()
	newPost := func() *http.Request {
		post, err := http.NewRequest(http.MethodPost, "https://sp.example.com/saml2/slo", strings.NewReader(form))
		require.NoError(t, err)
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		return post
	}
	assert.NoError(t, f.sp.ValidateLogoutResponseRequest(newPost(), []string{"id-request"}))
	assert.ErrorContains(t, privateError(f.sp.ValidateLogoutResponseRequest(newPost(), []string{"id-other"})), inResponseToError)
}

func TestLogoutRequestIDCanBeTrackedAcrossBindings(t *testing.T) {
	f := newLogoutResponseFixture(t)
	sp := f.sp
	spConfig(&sp).SignatureMethod = ""
	spConfig(&sp).SendUnsignedAuthnRequests = true

	request, err := sp.MakeLogoutRequest(context.Background(), "https://idp.example.com/slo", "alice")
	require.NoError(t, err)
	require.True(t, request.ID != "")
	_, err = sp.RedirectURL(context.Background(), request, "")
	require.NoError(t, err)

	f.setMessageInResponseTo(t, spConfig(&sp).SloURL.String(), ` InResponseTo="`+request.ID+`"`)
	assert.NoError(t, sp.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: f.signed(t, "")}, []string{request.ID}))
}

func TestLogoutResponseExpiryUsesTimeNow(t *testing.T) {
	f := newLogoutResponseFixture(t)
	query := f.signed(t, "")
	u := &url.URL{RawQuery: query}
	assert.NoError(t, f.sp.ValidateLogoutResponseRedirect(context.Background(), u, []string{"id-request"}))

	setTestNow(t, time.Now().Add(saml.DefaultMaxIssueDelay+time.Hour))

	err := f.sp.ValidateLogoutResponseRedirect(context.Background(), u, []string{"id-request"})
	require.NotNil(t, err)
	assert.ErrorContains(t, privateError(err), "expired")
}

func TestSPRejectsLogoutResponseWithoutIssuer(t *testing.T) {
	f := newLogoutResponseFixture(t)
	f.setMessageWithoutIssuer(t)
	err := f.sp.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: f.signed(t, "")}, []string{"id-request"})
	require.NotNil(t, err)
	assert.ErrorContains(t, privateError(err), "issuer")
}

func privateError(err error) error {
	if invalid, ok := errors.AsType[*InvalidResponseError](err); ok {
		return invalid.PrivateErr
	}

	return err
}

func signedLogoutResponseForm(t *testing.T, f *logoutResponseFixture, inResponseTo string) string {
	t.Helper()

	idp := Provider{Store: &Store{
		IDPMetadata: spStore(&f.sp).IDPMetadata,
	}, Config: &Config{
		Clock:           testClock{},
		EntityID:        spStore(&f.sp).IDPMetadata.EntityID,
		Key:             f.key,
		Certificate:     f.cert,
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	}}
	response, err := idp.MakeLogoutResponse(context.Background(), spConfig(&f.sp).SloURL.String(), inResponseTo)
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(response.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString(body)
}
