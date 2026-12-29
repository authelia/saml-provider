// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestServeSSOForceAuthnNeedsAFreshSession(t *testing.T) {
	yes := true

	testCases := []struct {
		name           string
		have           *time.Duration
		force, passive *bool
		expected       *saml.StatusError
	}{
		{name: "AfterTheRequest", have: new(time.Second), force: &yes},
		{name: "BeforeTheRequestWithinTheClockSkew", have: new(-time.Minute), force: &yes},
		{name: "BeforeTheRequest", have: new(-time.Hour), force: &yes, expected: saml.ErrAuthnFailed},
		{name: "NoCreateTime", force: &yes, expected: saml.ErrAuthnFailed},
		{name: "PassiveAfterTheRequest", have: new(time.Second), force: &yes, passive: &yes},
		{name: "PassiveBeforeTheRequest", have: new(-time.Hour), force: &yes, passive: &yes, expected: saml.ErrNoPassive},
		{name: "NotForced", have: new(-time.Hour)},
		{name: "NotForcedPassive", have: new(-time.Hour), passive: &yes},
		{name: "ForceAuthnIsFalse", have: new(-time.Hour), force: new(bool)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			var observer saml.RecordingObserver

			test.Config().Observer = &observer

			base := &constraintSessionProvider{session: &saml.Session{ID: "s", NameID: "alice"}}
			if tc.have != nil {
				base.session.CreateTime = testNow().Add(*tc.have)
			}

			w := serveConstrainedSSO(t, test, fullProvider{passiveProvider{base}, forceProvider{base}}, tc.force, tc.passive)

			if tc.expected == nil {
				assertSuccessStatus(t, w)
				return
			}

			assertErrorStatus(t, w, tc.expected.SecondLevelField)

			events := eventsOfKind(&observer, saml.EventSSO)
			require.Len(t, events, 1)
			require.ErrorIs(t, events[0].Err, tc.expected)
			assert.Contains(t, saml.ToStatusError(events[0].Err).Debug(), "ForceAuthn")
		})
	}
}

func TestServeECPForceAuthnNeedsAFreshSession(t *testing.T) {
	test, provider := ecpTestIDP(t, nil)
	force := func(r *saml.AuthnRequest) { r.ID, r.ForceAuthn = "id-forced", new(true) }

	provider.session.CreateTime = testNow().Add(-time.Hour)

	w, id := serveECP(t, test, force)
	assertECPStatus(t, w, id, saml.StatusResponder, saml.StatusAuthnFailed)

	provider.session.CreateTime = testNow()

	w, _ = serveECP(t, test, force)
	assert.Equal(t, saml.StatusSuccess, parseECPResponse(t, w).Response.Status.StatusCode.Value)
}
