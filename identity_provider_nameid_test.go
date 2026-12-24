// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultAssertionMakerNeverAssertsEmptyNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", UserName: "alice"}))
	assert.Equal(t, req.Assertion.Subject.NameID.Format, string(TransientNameIDFormat))
	assert.True(t, req.Assertion.Subject.NameID.Value != "")

	req.Assertion = nil
	err = DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &Session{ID: "f00d", UserName: "alice", NameIDFormat: string(EmailAddressNameIDFormat)})
	assert.NotNil(t, err)
	assert.Nil(t, req.Assertion)
}
