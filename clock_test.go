package saml

import "time"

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
	test.SP.IgnoreSigningCertificateValidityPeriod = false
}
