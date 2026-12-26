// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"
	"time"
)

type testClock struct{}

func (testClock) Now() time.Time {
	return testNow()
}

func newTestReplayStore(capacity int) *MemoryReplayStore {
	store := NewMemoryReplayStore(capacity)
	store.Clock = testClock{}

	return store
}

func newTestArtifactStore(capacity int) *MemoryArtifactStore {
	store := NewMemoryArtifactStore(capacity)
	store.Clock = testClock{}

	return store
}

func holdCertificatesToValidity(test *IdentityProviderTest) {
	testNow = FixedClock(test.Certificate.NotBefore.Add(time.Hour)).Now
	test.Config().IgnoreSigningCertificateValidityPeriod = false
	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = false
}

func setTestNow(t testing.TB, now time.Time) {
	t.Helper()

	setTestClock(t, FixedClock(now).Now)
}

func setTestClock(t testing.TB, now func() time.Time) {
	t.Helper()

	previous := testNow

	t.Cleanup(func() { testNow = previous })

	testNow = now
}
