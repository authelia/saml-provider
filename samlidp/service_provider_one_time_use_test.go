// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSPUsesAQueriedOneTimeUseAssertionOnce(t *testing.T) {
	for kind, query := range oneTimeUseQueries() {
		t.Run(kind, func(t *testing.T) {
			f, a := query.fixture(t)
			a.assertion.Conditions.OneTimeUse = &saml.OneTimeUse{}

			require.NoError(t, query.parse(t, f, a))
			require.ErrorIs(t, query.parse(t, f, a), saml.ErrReplayed)

			a.assertion.ID = "id-assertion-two"
			require.NoError(t, query.parse(t, f, a))
		})
	}
}

func TestSPUsesAQueriedOneTimeUseAssertionOnceAtTheSameTime(t *testing.T) {
	for name, copies := range map[string]int{"OneAssertion": 1, "TwoAssertions": 2} {
		t.Run(name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			a := f.newAnswer(t)
			a.copies, a.assertion.Conditions.OneTimeUse = copies, &saml.OneTimeUse{}
			answer := a.bytes(t, f)

			var wg sync.WaitGroup

			start, errs := make(chan struct{}), make([]error, 8)
			for i := range errs {
				wg.Go(func() {
					<-start

					_, errs[i] = f.parse(t, answer)
				})
			}

			close(start)
			wg.Wait()

			accepted := 0

			for _, err := range errs {
				if err == nil {
					accepted++

					continue
				}

				assert.ErrorIs(t, err, saml.ErrReplayed)
			}

			assert.Equal(t, 1, accepted)
		})
	}
}

func TestSPUsesAOneTimeUseAssertionOnceForEveryKindOfQuery(t *testing.T) {
	queries := oneTimeUseQueries()
	f, a := queries["AttributeQuery"].fixture(t)
	a.assertion.Conditions.OneTimeUse = &saml.OneTimeUse{}

	require.NoError(t, queries["AttributeQuery"].parse(t, f, a))
	require.ErrorIs(t, queries["AssertionIDRequest"].parse(t, f, a), saml.ErrReplayed)
}

func TestSPRefusedAnswerDoesNotUseAOneTimeUseAssertion(t *testing.T) {
	f := newAttributeQueryFixture(t)
	a := f.newAnswer(t)
	a.assertion.Conditions.OneTimeUse = &saml.OneTimeUse{}
	a.copies, a.last = 2, func(assertion *saml.Assertion) {
		conditions := *assertion.Conditions
		conditions.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
		assertion.Conditions = &conditions
	}

	_, err := f.parse(t, a.bytes(t, f))
	require.ErrorIs(t, err, saml.ErrResponseExpired)

	a = f.newAnswer(t)
	a.assertion.Conditions.OneTimeUse = &saml.OneTimeUse{}

	_, err = f.parse(t, a.bytes(t, f))
	require.NoError(t, err)
}

func TestSPRecordsTheOneTimeUseAssertionsOfAnAnswerTogether(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(t *testing.T, f *attributeQueryFixture, store *recordingReplayStore)
		after    func(store *recordingReplayStore)
		expected error
	}{
		{
			name: "OneWasUsedBefore",
			have: func(t *testing.T, f *attributeQueryFixture, _ *recordingReplayStore) {
				t.Helper()

				a := f.newAnswer(t)
				a.assertion.ID, a.assertion.Conditions.OneTimeUse = "id-assertion-again", &saml.OneTimeUse{}

				_, err := f.parse(t, a.bytes(t, f))
				require.NoError(t, err)
			},
			expected: saml.ErrReplayed,
		},
		{
			name: "StoreFails",
			have: func(_ *testing.T, _ *attributeQueryFixture, store *recordingReplayStore) {
				store.err = errors.New("the store is down")
			},
			after:    func(store *recordingReplayStore) { store.err = nil },
			expected: saml.ErrServerError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAttributeQueryFixture(t)
			store := newRecordingReplayStore()
			spStore(f.sp).ReplayStore = store
			tc.have(t, f, store)

			a := f.newAnswer(t)
			a.copies, a.assertion.Conditions.OneTimeUse = 2, &saml.OneTimeUse{}

			_, err := f.parse(t, a.bytes(t, f))
			require.ErrorIs(t, err, tc.expected)

			if tc.after != nil {
				tc.after(store)
			}

			a = f.newAnswer(t)
			a.assertion.Conditions.OneTimeUse = &saml.OneTimeUse{}

			_, err = f.parse(t, a.bytes(t, f))
			require.NoError(t, err)
		})
	}
}

func TestSPRemembersAOneTimeUseAssertionUntilItExpires(t *testing.T) {
	testCases := []struct {
		name     string
		have     time.Duration
		expected time.Duration
	}{
		{name: "NotOnOrAfter", have: 8 * time.Hour, expected: 8 * time.Hour},
		{name: "NoNotOnOrAfter", expected: saml.DefaultMaxIssueDelay},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &expiryStore{}
			query := oneTimeUseQueries()["AssertionIDRequest"]
			f, a := query.fixture(t)
			spStore(f.sp).ReplayStore = store
			a.assertion.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
			a.assertion.Conditions.OneTimeUse = &saml.OneTimeUse{}
			a.assertion.Conditions.NotOnOrAfter = saml.RelaxedTime{}

			if tc.have != 0 {
				a.assertion.Conditions.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(tc.have)}
			}

			require.NoError(t, query.parse(t, f, a))
			require.Len(t, store.expires, 1)
			assert.WithinRange(t, store.expires[0], testNow().Add(tc.expected), testNow().Add(tc.expected+time.Hour))
		})
	}
}

func TestSPRefusesAQueriedOneTimeUseAssertionThatIsNotRecorded(t *testing.T) {
	failure := errors.New("the store is down")

	testCases := []struct {
		name          string
		have          *saml.OneTimeUse
		haveID        string
		expected      error
		expectedCalls int
	}{
		{name: "OneTimeUse", have: &saml.OneTimeUse{}, haveID: "id-assertion", expected: saml.ErrServerError, expectedCalls: 1},
		{name: "NoID", have: &saml.OneTimeUse{}, expected: saml.ErrInvalidResponse},
		{name: "NotOneTimeUse", haveID: "id-assertion"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &expiryStore{err: failure}
			f := newAttributeQueryFixture(t)
			spStore(f.sp).ReplayStore = store
			a := f.newAnswer(t)
			a.assertion.ID, a.assertion.Conditions.OneTimeUse = tc.haveID, tc.have

			if tc.haveID == "" {
				a.assertionKey = nil
			}

			_, err := f.parse(t, a.bytes(t, f))
			require.ErrorIs(t, err, tc.expected)
			assert.Len(t, store.expires, tc.expectedCalls)
		})
	}
}

func TestSPQueriesAOneTimeUseAssertionOfSingleSignOn(t *testing.T) {
	e := newQueryE2E(t)
	sp := &e.f.test.SP
	spConfig(sp).HTTPClient = e.server.Client()
	issuanceFor(e.f.test, ServiceProviderIssuance{IncludeOneTimeUse: true})

	issued := e.sso(t)
	require.NotNil(t, issued.Conditions.OneTimeUse)

	_, err := sp.RequestAssertions(context.Background(), issued.ID)
	require.ErrorIs(t, err, saml.ErrReplayed)

	for range 2 {
		result, err := sp.QueryAttributes(context.Background(), *issued.Subject.NameID)
		require.NoError(t, err)
		require.Len(t, result.Assertions, 1)
		require.NotNil(t, result.Assertions[0].Conditions.OneTimeUse)
	}
}

type oneTimeUseQuery struct {
	fixture func(t *testing.T) (*attributeQueryFixture, *attributeAnswer)
	parse   func(t *testing.T, f *attributeQueryFixture, a *attributeAnswer) error
}

func oneTimeUseQueries() map[string]oneTimeUseQuery {
	return map[string]oneTimeUseQuery{
		"AttributeQuery": {
			fixture: func(t *testing.T) (*attributeQueryFixture, *attributeAnswer) {
				t.Helper()

				f := newAttributeQueryFixture(t)

				return f, f.newAnswer(t)
			},
			parse: func(t *testing.T, f *attributeQueryFixture, a *attributeAnswer) error {
				t.Helper()

				_, err := f.parse(t, a.bytes(t, f))

				return err
			},
		},
		"AuthnQuery": {
			fixture: func(t *testing.T) (*attributeQueryFixture, *attributeAnswer) {
				t.Helper()

				f := newAuthnQueryFixture(t)

				return f, f.newAuthnAnswer(t)
			},
			parse: func(t *testing.T, f *attributeQueryFixture, a *attributeAnswer) error {
				t.Helper()

				_, err := f.parseAuthn(t, a.bytes(t, f), "", nil)

				return err
			},
		},
		"AssertionIDRequest": {
			fixture: func(t *testing.T) (*attributeQueryFixture, *attributeAnswer) {
				t.Helper()

				f := newAssertionIDRequestFixture(t)

				return f, f.newAnswer(t)
			},
			parse: func(t *testing.T, f *attributeQueryFixture, a *attributeAnswer) error {
				t.Helper()

				role := &spStore(f.sp).IDPMetadata.IDPSSODescriptors[0]
				if len(role.AssertionIDRequestServices) == 0 {
					role.AssertionIDRequestServices = []saml.Endpoint{{Binding: saml.SOAPBinding, Location: attributeServiceTestURL}}
				}

				_, err := f.sp.ParseXMLAssertionIDRequestResponse(context.Background(), a.bytes(t, f), &saml.AssertionIDRequest{
					ID: a.response.InResponseTo, Destination: role.AssertionIDRequestServices[0].Location,
					AssertionIDRefs: []saml.AssertionIDRef{{Value: a.assertion.ID}},
				})

				return err
			},
		},
	}
}

type expiryStore struct {
	err     error
	expires []time.Time
}

func (s *expiryStore) Consume(_ context.Context, _ string, expires time.Time) error {
	s.expires = append(s.expires, expires)

	return s.err
}

func (s *expiryStore) ConsumeAll(_ context.Context, entries []saml.ReplayEntry) error {
	for _, entry := range entries {
		s.expires = append(s.expires, entry.Expires)
	}

	return s.err
}

var (
	_ saml.ReplayStore = (*expiryStore)(nil)
)
