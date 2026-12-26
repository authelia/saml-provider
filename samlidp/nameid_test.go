// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestDefaultAssertionMakerNeverAssertsEmptyNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", UserName: "alice"}))
	assert.Equal(t, req.Assertion.Subject.NameID.Format, string(saml.TransientNameIDFormat))
	assert.True(t, req.Assertion.Subject.NameID.Value != "")

	req.Assertion = nil
	err = DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", UserName: "alice", NameIDFormat: string(saml.EmailAddressNameIDFormat)})
	assert.NotNil(t, err)
	assert.Nil(t, req.Assertion)
}
