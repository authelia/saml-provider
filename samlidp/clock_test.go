// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"
	"time"

	"authelia.com/provider/saml"
)

type testClock struct{}

func (testClock) Now() time.Time {
	return testNow()
}

type forgetfulReplayStore struct{}

func (forgetfulReplayStore) Consume(context.Context, string, time.Time) error {
	return nil
}

func (forgetfulReplayStore) ConsumeAll(context.Context, []saml.ReplayEntry) error {
	return nil
}

func newTestReplayStore(capacity int) *saml.MemoryReplayStore {
	store := saml.NewMemoryReplayStore(capacity)
	store.Clock = testClock{}

	return store
}

func newTestArtifactStore(capacity int) *MemoryArtifactStore {
	store := NewMemoryArtifactStore(capacity)
	store.Clock = testClock{}

	return store
}

func holdCertificatesToValidity(test *IdentityProviderTest) {
	testNow = saml.FixedClock(test.Certificate.NotBefore.Add(time.Hour)).Now
	test.Config().IgnoreSigningCertificateValidityPeriod = false
	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = false
}

func setTestNow(t testing.TB, now time.Time) {
	t.Helper()

	setTestClock(t, saml.FixedClock(now).Now)
}

func setTestClock(t testing.TB, now func() time.Time) {
	t.Helper()

	previous := testNow

	t.Cleanup(func() { testNow = previous })

	testNow = now
}
