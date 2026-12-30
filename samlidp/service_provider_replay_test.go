// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/xmlenc"
)

func TestSPRefusesReplayedAssertion(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{{name: "Solicited", have: "id-request"}, {name: "Unsolicited", have: ""}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			body := f.response(t, tc.have, nil)

			assertion, err := f.parse(body, "id-request")
			require.NoError(t, err)
			require.NotNil(t, assertion)

			assertion, err = f.parse(body, "id-request")
			assertReplayed(t, assertion, err)

			_, err = f.parse(f.response(t, tc.have, nil), "id-request")
			assert.NoError(t, err)
		})
	}
}

func TestSPRefusesReplayedAssertionInAnotherResponse(t *testing.T) {
	f := newSPReplayFixture(t)

	req := f.request(t, "", nil)
	require.NoError(t, req.MakeResponse())

	_, err := f.parse(elementDocument(t, req.responseEl))
	require.NoError(t, err)

	f.advance(time.Minute)

	forgedEl := mustElement((&saml.Response{
		ID:           "id-forged",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: testNow()},
		Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}).Element())
	forgedEl.AddChild(req.assertionEl.Copy())

	body := elementDocument(t, forgedEl)

	assertion, err := f.parse(body)
	assertReplayed(t, assertion, err)

	spStore(f.sp).ReplayStore = newTestReplayStore(0)
	_, err = f.parse(body)
	assert.NoError(t, err)
}

func TestSPRefusesReplayUntilLastConfirmationExpires(t *testing.T) {
	f := newSPReplayFixture(t)
	spConfig(f.sp).MaxClockSkew = -1

	body := f.response(t, "", func(a *saml.Assertion) {
		confirmation := a.Subject.SubjectConfirmations[0]
		data := *confirmation.SubjectConfirmationData
		data.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(10 * time.Second)}
		sooner := confirmation
		sooner.SubjectConfirmationData = &data
		other := sooner
		other.Method = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"

		a.Subject.SubjectConfirmations = []saml.SubjectConfirmation{sooner, confirmation, other}
	})

	_, err := f.parse(body)
	require.NoError(t, err)

	f.advance(30 * time.Second)

	assertion, err := f.parse(body)
	assertReplayed(t, assertion, err)

	spStore(f.sp).ReplayStore = newTestReplayStore(0)
	_, err = f.parse(body)
	assert.NoError(t, err)
}

func TestSPRecordsAssertionUntilItExpires(t *testing.T) {
	testCases := []struct {
		name         string
		haveSkew     time.Duration
		haveNotAfter time.Duration
		expected     time.Duration
	}{
		{name: "SoonerNotOnOrAfter", haveSkew: time.Minute, haveNotAfter: 30 * time.Second, expected: 30*time.Second + 2*time.Minute},
		{name: "LaterNotOnOrAfter", haveSkew: time.Minute, haveNotAfter: 24 * time.Hour, expected: saml.DefaultMaxIssueDelay + 2*time.Minute},
		{name: "NoClockSkew", haveSkew: -1, haveNotAfter: 30 * time.Second, expected: 30 * time.Second},
		{name: "DefaultClockSkew", haveNotAfter: 30 * time.Second, expected: 30*time.Second + 2*timeutil.DefaultMaxClockSkew},
		{name: "NotOnOrAfterInPast", haveNotAfter: -time.Second, expected: -time.Second + 2*timeutil.DefaultMaxClockSkew},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			spConfig(f.sp).MaxClockSkew = tc.haveSkew

			store := newRecordingReplayStore()
			spStore(f.sp).ReplayStore = store

			issued := testNow()
			body := f.response(t, "", func(a *saml.Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = saml.RelaxedTime{Time: issued.Add(tc.haveNotAfter)}
			})

			f.advance(10 * time.Second)

			_, err := f.parse(body)
			require.NoError(t, err)
			require.Len(t, store.expiries, 1)
			assert.Equal(t, tc.expected, store.expiries[0].Sub(issued))
			assert.True(t, strings.HasPrefix(store.keys[0], "assertion:"), store.keys[0])
		})
	}
}

func TestSPRefusesReplayWhenRecordExpiresDuringParse(t *testing.T) {
	const validity = 10 * time.Second

	testCases := []struct {
		name        string
		haveSetting time.Duration
		haveSkew    time.Duration
	}{
		{name: "NoClockSkew", haveSetting: -1},
		{name: "DefaultClockSkew", haveSkew: timeutil.DefaultMaxClockSkew},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			spConfig(f.sp).MaxClockSkew = tc.haveSetting

			store := &delayedReplayStore{ReplayStore: newTestReplayStore(0), delay: func() {}}
			spStore(f.sp).ReplayStore = store

			body := f.response(t, "", func(a *saml.Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = saml.RelaxedTime{Time: testNow().Add(validity)}
			})

			_, err := f.parse(body)
			require.NoError(t, err)

			f.advance(validity + tc.haveSkew - time.Second)

			store.delay = func() { f.advance(tc.haveSkew + time.Second) }

			assertion, err := f.parse(body)
			require.Error(t, err, "the assertion was accepted twice")
			assert.Nil(t, assertion)
			assert.ErrorIs(t, err, saml.ErrRequestNotCurrent)
			assert.ErrorIs(t, err, saml.ErrResponseExpired)
			assert.NotErrorIs(t, err, saml.ErrReplayed)
		})
	}
}

func TestSPDoesNotRecordRefusedAssertion(t *testing.T) {
	f := newSPReplayFixture(t)
	store := newRecordingReplayStore()
	spStore(f.sp).ReplayStore = store

	body := f.response(t, "id-request", func(a *saml.Assertion) { a.Subject.NameID.Value = "alice" })

	_, err := f.parse(body, "id-other")
	require.Error(t, err)

	tampered := []byte(strings.ReplaceAll(string(body), "alice", "mallory"))
	require.NotEqual(t, body, tampered)

	_, err = f.parse(tampered, "id-request")
	require.Error(t, err)
	assert.Equal(t, 0, store.calls())

	_, err = f.parse(body, "id-request")
	require.NoError(t, err)
	assert.Equal(t, 1, store.calls())
}

func TestSPFailsClosedWhenReplayStoreFails(t *testing.T) {
	testCases := []struct {
		name string
		have error
	}{{name: "Backend", have: errors.New("connection refused")}, {name: "Full", have: saml.ErrReplayStoreFull}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			store := newRecordingReplayStore()
			store.err = tc.have
			spStore(f.sp).ReplayStore = store

			assertion, err := f.parse(f.response(t, "", nil))
			require.Error(t, err)
			assert.Nil(t, assertion)
			assert.ErrorIs(t, err, tc.have)
			assert.NotErrorIs(t, err, saml.ErrReplayed)
		})
	}
}

func TestSPRefusesAssertionWithoutID(t *testing.T) {
	f := newSPReplayFixture(t)
	store := newRecordingReplayStore()
	spStore(f.sp).ReplayStore = store

	_, assertion := clockSkewAssertion(testNow())
	assertion.ID = ""

	assert.EqualError(t, spCheckReplay(context.Background(), f.sp, assertion), "the assertion has no ID")
	assert.Equal(t, 0, store.calls())
}

func TestSPConcurrentReplayIsAcceptedOnce(t *testing.T) {
	f := newSPReplayFixture(t)
	body := f.response(t, "", nil)

	var (
		wg       sync.WaitGroup
		accepted atomic.Int32
	)

	for range 16 {
		wg.Go(func() {
			if _, err := f.parse(body); err == nil {
				accepted.Add(1)
			}
		})
	}

	wg.Wait()
	assert.Equal(t, int32(1), accepted.Load())
}

func TestSPConcurrentFirstUseSharesDefaultReplayStore(t *testing.T) {
	f := newSPReplayFixture(t)

	for range 500 {
		sp := &samlsp.Provider{Store: &samlsp.Store{IDPMetadata: spStore(f.sp).IDPMetadata}, Config: &samlsp.Config{Clock: spConfig(f.sp).Clock}}

		var wg sync.WaitGroup

		start := make(chan struct{})
		stores := make([]saml.ReplayStore, 16)

		for i := range stores {
			wg.Go(func() {
				<-start

				if store, err := spCurrentReplayStore(context.Background(), sp); err == nil {
					stores[i] = store
				}
			})
		}

		close(start)
		wg.Wait()

		for _, store := range stores {
			require.NotNil(t, store)
			require.True(t, stores[0] == store)
		}
	}
}

func TestSPParseResponseGivesReplayStoreContext(t *testing.T) {
	f := newSPReplayFixture(t)
	store := newRecordingReplayStore()
	spStore(f.sp).ReplayStore = store

	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(f.response(t, "", nil))}}
	r := httptest.NewRequest(http.MethodPost, spConfig(f.sp).AcsURL.String(), strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(context.WithValue(r.Context(), replayTestContextKey{}, "value"))
	require.NoError(t, r.ParseForm())

	_, err := f.sp.ParseResponse(r, nil)
	require.NoError(t, err)
	require.Len(t, store.contexts, 1)
	assert.Equal(t, "value", store.contexts[0].Value(replayTestContextKey{}))
}

type acceptingReplayStore struct{}

func (acceptingReplayStore) Consume(context.Context, string, time.Time) error { return nil }

func (acceptingReplayStore) ConsumeAll(context.Context, []saml.ReplayEntry) error { return nil }

type delayedReplayStore struct {
	saml.ReplayStore
	delay func()
}

func (s *delayedReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	s.delay()

	return s.ReplayStore.Consume(ctx, key, expires)
}

type spReplayFixture struct {
	idp     *Provider
	sp      *samlsp.Provider
	advance func(time.Duration)
}

func newSPReplayFixture(t *testing.T) *spReplayFixture {
	t.Helper()

	test := NewIdentityProviderTest(t, applyKey)
	spConfig(&test.SP).AllowIDPInitiated = true

	advance := replayTestClock(t)

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	previousRand, previousEncryptionRand := saml.RandReader, xmlenc.RandReader

	t.Cleanup(func() { saml.RandReader, xmlenc.RandReader = previousRand, previousEncryptionRand })

	saml.RandReader, xmlenc.RandReader = rand.Reader, rand.Reader

	return &spReplayFixture{idp: &test.IDP, sp: &test.SP, advance: advance}
}

func (f *spReplayFixture) request(t *testing.T, requestID string, mutate func(*saml.Assertion)) *AuthnRequest {
	t.Helper()

	metadata := f.sp.Metadata(context.Background())
	descriptor := &metadata.SPSSODescriptors[0]
	descriptor.KeyDescriptors = nil
	req := &AuthnRequest{
		IDP:                     f.idp,
		HTTPRequest:             httptest.NewRequest(http.MethodGet, "/", nil),
		Now:                     testNow(),
		serviceProviderMetadata: metadata,
		spSSODescriptor:         descriptor,
		acsEndpoint:             &descriptor.AssertionConsumerServices[0],
	}
	req.Request.ID = requestID
	req.Request.Issuer = &saml.Issuer{Value: spConfig(f.sp).MetadataURL.String()}

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "session", NameID: "alice"}))

	if mutate != nil {
		mutate(req.Assertion)
	}

	return req
}

func (f *spReplayFixture) response(t *testing.T, requestID string, mutate func(*saml.Assertion)) []byte {
	t.Helper()

	req := f.request(t, requestID, mutate)
	require.NoError(t, req.MakeResponse())

	return elementDocument(t, req.responseEl)
}

func elementDocument(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())

	return mustWriteDocument(t, doc)
}

func (f *spReplayFixture) parse(body []byte, requestIDs ...string) (*saml.Assertion, error) {
	assertion, err := f.sp.ParseXMLResponse(context.Background(), body, requestIDs, spConfig(f.sp).AcsURL)

	return assertion.Assertion(), err
}

func assertReplayed(t *testing.T, assertion *saml.Assertion, err error) {
	t.Helper()

	require.Error(t, err, "the assertion was accepted twice")
	assert.Nil(t, assertion)
	assert.ErrorIs(t, err, saml.ErrReplayed)

	var invalid *samlsp.InvalidResponseError

	require.ErrorAs(t, err, &invalid)
	assert.EqualError(t, err, "Authentication failed")
}
