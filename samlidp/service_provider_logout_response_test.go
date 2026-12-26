// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlsp"
)

func privateError(err error) error {
	if invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err); ok {
		return invalid.PrivateErr
	}

	return err
}

func signedLogoutResponseForm(t *testing.T, f *logoutResponseFixture, inResponseTo string) string {
	t.Helper()

	idp := samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata: spStore(&f.sp).IDPMetadata,
	}, Config: &samlsp.Config{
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
