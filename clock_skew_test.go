// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml/internal/timeutil"
)

func TestClockSkewValidity(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	for name, skew := range map[string]time.Duration{"none": 0, "default": timeutil.DefaultMaxClockSkew, "five minutes": 5 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			s := timeutil.Skew(skew)

			assert.False(t, s.BeforeValidity(now, now))
			assert.False(t, s.BeforeValidity(now.Add(skew), now), "at the clock skew")
			assert.True(t, s.BeforeValidity(now.Add(skew+time.Millisecond), now), "beyond the clock skew")
			assert.False(t, s.BeforeValidity(time.Time{}, now), "no NotBefore")

			assert.False(t, s.PastValidity(now.Add(time.Millisecond), now))
			assert.False(t, s.PastValidity(now.Add(-skew+time.Millisecond), now), "within the clock skew")
			assert.True(t, s.PastValidity(now.Add(-skew), now), "at the clock skew")
			assert.True(t, s.PastValidity(time.Time{}, now), "the zero time is in the past")

			assert.False(t, s.ExpiredAt(now.Add(-skew+time.Millisecond), now), "within the clock skew")
			assert.True(t, s.ExpiredAt(now.Add(-skew), now), "at the clock skew")
			assert.False(t, s.ExpiredAt(time.Time{}, now), "no validUntil")

			assert.False(t, s.ValidBeyond(now.Add(time.Hour), now, time.Hour))
			assert.False(t, s.ValidBeyond(now.Add(time.Hour+skew), now, time.Hour), "at the clock skew")
			assert.True(t, s.ValidBeyond(now.Add(time.Hour+skew+time.Millisecond), now, time.Hour), "beyond the clock skew")
		})
	}
}

func TestCheckIssueInstant(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	for name, skew := range map[string]time.Duration{"none": 0, "default": timeutil.DefaultMaxClockSkew, "five minutes": 5 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			s := timeutil.Skew(skew)

			for _, tc := range issueInstantBounds {
				err := s.CheckIssueInstant("request", now.Add(tc.offset(skew)), now, DefaultMaxIssueDelay)
				if tc.accepted {
					assert.NoError(t, err, tc.name)
					continue
				}

				assert.ErrorContains(t, err, "request "+tc.err, tc.name)
			}

			err := s.CheckIssueInstant("response", now.Add(-time.Hour), now, DefaultMaxIssueDelay)
			assert.EqualError(t, err, "response expired at "+now.Add(-time.Hour+DefaultMaxIssueDelay).String())
		})
	}
}

func TestNewClockSkew(t *testing.T) {
	assert.Equal(t, timeutil.Skew(timeutil.DefaultMaxClockSkew), timeutil.NewSkew(0))
	assert.Equal(t, timeutil.Skew(time.Minute), timeutil.NewSkew(time.Minute))
	assert.Equal(t, timeutil.Skew(0), timeutil.NewSkew(-1))
}

func TestMetadataVerifierMaxClockSkew(t *testing.T) {
	for name, tc := range clockSkewSettings {
		t.Run(name, func(t *testing.T) {
			setTestNow(t, fixtureNow)

			v := &MetadataVerifier{Clock: testClock{}, MaxValidity: time.Hour, MaxClockSkew: tc.setting}

			check := func(offset time.Duration) error {
				el := etree.NewElement("EntityDescriptor")
				el.CreateAttr("validUntil", RelaxedTime{Time: testNow().Add(offset)}.String())

				return v.checkValidUntil(el, testNow())
			}

			assert.NoError(t, check(-tc.skew+time.Second))
			assert.ErrorContains(t, check(-tc.skew), "expired")
			assert.NoError(t, check(time.Hour+tc.skew))
			assert.ErrorContains(t, check(time.Hour+tc.skew+time.Second), "longer")
		})
	}
}
