// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestIDPAssertionLifetimeDefault(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	req, err := lifetimeAssertion(t, test)
	require.NoError(t, err)

	confirmation := req.Assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData
	assert.True(t, req.Assertion.Conditions.NotBefore.Equal(testNow().Add(-timeutil.DefaultMaxClockSkew)))
	assert.True(t, req.Assertion.Conditions.NotOnOrAfter.Equal(testNow().Add(saml.DefaultMaxIssueDelay)))
	assert.True(t, confirmation.NotOnOrAfter.Equal(testNow().Add(saml.DefaultMaxIssueDelay)))
}

func TestIDPAssertionLifetime(t *testing.T) {
	for _, lifetime := range []time.Duration{time.Second, 30 * time.Second, 10 * time.Minute} {
		t.Run(lifetime.String(), func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().AssertionLifetime = lifetime
			req, err := lifetimeAssertion(t, test)
			require.NoError(t, err)

			confirmation := req.Assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData
			assert.True(t, req.Assertion.Conditions.NotOnOrAfter.Equal(testNow().Add(lifetime)),
				"Conditions NotOnOrAfter=%s", req.Assertion.Conditions.NotOnOrAfter)
			assert.True(t, confirmation.NotOnOrAfter.Equal(testNow().Add(lifetime)),
				"SubjectConfirmationData NotOnOrAfter=%s", confirmation.NotOnOrAfter)
			assert.True(t, req.Assertion.Conditions.NotBefore.Equal(testNow().Add(-timeutil.DefaultMaxClockSkew)),
				"the lifetime must not move NotBefore")
		})
	}
}

func TestIDPAssertionLifetimeNegative(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AssertionLifetime = -time.Second
	_, err := lifetimeAssertion(t, test)
	assert.ErrorContains(t, err, "AssertionLifetime")
}

func TestIDPAssertionLifetimeDoesNotChangeRequestAge(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().AssertionLifetime = 10 * time.Minute
	old := hardeningRequest(`ID="id-1"`, testNow().Add(-saml.DefaultMaxIssueDelay-timeutil.DefaultMaxClockSkew), hardeningIssuer)

	_, err := hardeningValidate(test, old)
	assert.ErrorContains(t, err, "expired", "MaxAuthnRequestAge must not default to AssertionLifetime")
}

func TestIDPAssertionLifetimeShorterThanItsPrecision(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().MaxClockSkew = -1
	now := testNow().Add(600 * time.Microsecond)
	setTestNow(t, now)

	test.Config().AssertionLifetime = 500 * time.Microsecond
	_, err := lifetimeAssertion(t, test)
	assert.ErrorContains(t, err, "millisecond")
}

func TestIDPAssertionLifetimeOfItsPrecision(t *testing.T) {
	testCases := []struct {
		name                   string
		haveSkew, haveLifetime time.Duration
	}{
		{"AMillisecondNoSkew", -1, time.Millisecond},
		{"UnderAMillisecondSkewed", 0, 500 * time.Microsecond},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().MaxClockSkew = tc.haveSkew
			now := testNow().Add(600 * time.Microsecond)
			setTestNow(t, now)

			test.Config().AssertionLifetime = tc.haveLifetime
			req, err := lifetimeAssertion(t, test)
			require.NoError(t, err)

			conditions := req.Assertion.Conditions.Element()
			assert.Less(t, conditions.SelectAttrValue("NotBefore", ""), conditions.SelectAttrValue("NotOnOrAfter", ""))
		})
	}
}

func lifetimeAssertion(t *testing.T, test *IdentityProviderTest) (*AuthnRequest, error) {
	t.Helper()

	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	return req, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"})
}
