// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // The tests are of signatures with SHA-1.
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestSPRefusesSHA1LogoutResponseUnlessListed(t *testing.T) {
	t.Run("Post", func(t *testing.T) {
		f := newLogoutResponseFixture(t)

		idp := Provider{Store: &Store{
			IDPMetadata: spStore(&f.sp).IDPMetadata,
		}, Config: &Config{
			Clock:           testClock{},
			EntityID:        spStore(&f.sp).IDPMetadata.EntityID,
			Key:             f.key,
			Certificate:     f.cert,
			SignatureMethod: dsig.RSASHA1SignatureMethod,
		}}
		response, err := idp.MakeLogoutResponse(context.Background(), spConfig(&f.sp).SloURL.String(), "id-request")
		require.NoError(t, err)

		doc := etree.NewDocument()
		doc.SetRoot(response.Element())
		body, err := doc.WriteToBytes()
		require.NoError(t, err)

		form := base64.StdEncoding.EncodeToString(body)

		err = f.sp.ValidateLogoutResponseForm(context.Background(), form, []string{"id-request"})
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "is not allowed")

		sha1Accepted(&f.sp)
		assert.NoError(t, f.sp.ValidateLogoutResponseForm(context.Background(), form, []string{"id-request"}))
	})

	t.Run("Redirect", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		query := "SAMLResponse=" + url.QueryEscape(f.message) + "&RelayState=relay&SigAlg=" + url.QueryEscape(dsig.RSASHA1SignatureMethod)
		digest := sha1.Sum([]byte(query)) //nolint:gosec // The test is of a signature with SHA-1.
		signature, err := f.key.Sign(rand.Reader, digest[:], crypto.SHA1)
		require.NoError(t, err)

		query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))

		err = f.sp.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: query}, []string{"id-request"})
		require.Error(t, err)
		assert.ErrorContains(t, privateError(err), "is not allowed")

		spConfig(&f.sp).SignatureMethods = []string{dsig.RSASHA1SignatureMethod}
		assert.NoError(t, f.sp.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: query}, []string{"id-request"}))
	})
}

func sha1Accepted(sp *Provider) {
	spConfig(sp).SignatureMethods = sha1SignatureFixtureMethods
	spConfig(sp).DigestMethods = sha1DigestFixtureMethods
}
