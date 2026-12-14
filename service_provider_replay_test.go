package saml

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

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/xmlenc"
)

// acceptingReplayStore is a ReplayStore that takes nothing for a replay, for a test of another check that presents the
// same assertion more than once, so that it isn't refused for being a replay instead.
type acceptingReplayStore struct{}

func (acceptingReplayStore) Consume(context.Context, string, time.Time) error { return nil }

// spReplayFixture is a service provider with no ReplayStore of its own, which accepts unsolicited responses, and the
// identity provider it trusts. The clock moves by advance.
type spReplayFixture struct {
	idp     *IdentityProvider
	sp      *ServiceProvider
	advance func(time.Duration)
}

func newSPReplayFixture(t *testing.T) *spReplayFixture {
	t.Helper()

	test := NewIdentityProviderTest(t, applyKey)
	test.SP.IDPMetadata = test.IDP.Metadata()
	test.SP.AllowIDPInitiated = true

	advance := replayTestClock(t)

	previousClock := Clock

	t.Cleanup(func() { Clock = previousClock })

	Clock = dsig.NewFakeClockAt(test.Certificate.NotBefore)

	// Each assertion needs an ID of its own.
	previousRand, previousEncryptionRand := RandReader, xmlenc.RandReader

	t.Cleanup(func() { RandReader, xmlenc.RandReader = previousRand, previousEncryptionRand })

	RandReader, xmlenc.RandReader = rand.Reader, rand.Reader

	return &spReplayFixture{idp: &test.IDP, sp: &test.SP, advance: advance}
}

// request returns the request that the identity provider answers, which is unsolicited if requestID is empty, with an
// assertion for it that mutate has changed, before it is signed.
func (f *spReplayFixture) request(t *testing.T, requestID string, mutate func(*Assertion)) *IdpAuthnRequest {
	t.Helper()

	metadata := f.sp.Metadata()
	descriptor := &metadata.SPSSODescriptors[0]
	descriptor.KeyDescriptors = nil
	req := &IdpAuthnRequest{
		IDP:                     f.idp,
		HTTPRequest:             httptest.NewRequest(http.MethodGet, "/", nil),
		Now:                     TimeNow(),
		ServiceProviderMetadata: metadata,
		SPSSODescriptor:         descriptor,
		ACSEndpoint:             &descriptor.AssertionConsumerServices[0],
	}
	req.Request.ID = requestID
	req.Request.Issuer = &Issuer{Value: f.sp.MetadataURL.String()}

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(req, &Session{ID: "session", NameID: "alice"}))

	if mutate != nil {
		mutate(req.Assertion)
	}

	return req
}

// response returns a signed Response with a signed assertion.
func (f *spReplayFixture) response(t *testing.T, requestID string, mutate func(*Assertion)) []byte {
	t.Helper()

	req := f.request(t, requestID, mutate)
	require.NoError(t, req.MakeResponse())

	return elementDocument(t, req.ResponseEl)
}

func elementDocument(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())

	return mustWriteDocument(t, doc)
}

func (f *spReplayFixture) parse(body []byte, requestIDs ...string) (*Assertion, error) {
	return f.sp.ParseXMLResponse(body, requestIDs, f.sp.AcsURL)
}

// assertReplayed checks that a response was refused as a replay, and that its error discloses nothing.
func assertReplayed(t *testing.T, assertion *Assertion, err error) {
	t.Helper()

	require.Error(t, err, "the assertion was accepted twice")
	assert.Nil(t, assertion)
	assert.ErrorIs(t, err, ErrReplayed)

	var invalid *InvalidResponseError

	require.ErrorAs(t, err, &invalid)
	assert.EqualError(t, err, "Authentication failed")
}

// SAMLProf §4.1.4.5: the service provider MUST ensure that bearer assertions are not replayed. That holds without any
// configuration, and for a solicited response too, as its request ID may still be one of those that are possible.
func TestSPRefusesReplayedAssertion(t *testing.T) {
	for name, requestID := range map[string]string{"solicited": "id-request", "unsolicited": ""} {
		t.Run(name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			body := f.response(t, requestID, nil)

			assertion, err := f.parse(body, "id-request")
			require.NoError(t, err)
			require.NotNil(t, assertion)

			assertion, err = f.parse(body, "id-request")
			assertReplayed(t, assertion, err)

			// Another assertion about the same subject is not a replay.
			_, err = f.parse(f.response(t, requestID, nil), "id-request")
			assert.NoError(t, err)
		})
	}
}

// The assertion is what is used once, and not the message that delivers it: whoever captured a signed assertion can
// put it in a Response of their own, which needs no signature, with another ID and a later IssueInstant.
func TestSPRefusesReplayedAssertionInAnotherResponse(t *testing.T) {
	f := newSPReplayFixture(t)

	req := f.request(t, "", nil)
	require.NoError(t, req.MakeResponse())

	_, err := f.parse(elementDocument(t, req.ResponseEl))
	require.NoError(t, err)

	f.advance(time.Minute)

	forgedEl := mustElement((&Response{
		ID:           "id-forged",
		Version:      "2.0",
		IssueInstant: TimeNow(),
		Status:       Status{StatusCode: StatusCode{Value: StatusSuccess}},
	}).Element())
	forgedEl.AddChild(req.AssertionEl.Copy())

	body := elementDocument(t, forgedEl)

	assertion, err := f.parse(body)
	assertReplayed(t, assertion, err)

	// It is refused for nothing else: a service provider that hasn't seen the assertion accepts the same Response.
	f.sp.ReplayStore = NewMemoryReplayStore(0)
	_, err = f.parse(body)
	assert.NoError(t, err)
}

// The set of used IDs is kept for as long as the assertion would be considered valid (SAMLProf §4.1.4.5). One valid
// bearer confirmation is enough to confirm it (errata E26), so that is until the last of them expires, and a
// confirmation that expires sooner must not shorten it.
func TestSPRefusesReplayUntilLastConfirmationExpires(t *testing.T) {
	f := newSPReplayFixture(t)
	f.sp.MaxClockSkew = -1

	body := f.response(t, "", func(a *Assertion) {
		confirmation := a.Subject.SubjectConfirmations[0]
		data := *confirmation.SubjectConfirmationData
		data.NotOnOrAfter = TimeNow().Add(10 * time.Second)
		sooner := confirmation
		sooner.SubjectConfirmationData = &data
		// A holder-of-key confirmation isn't one that confirms a bearer, so it has no say either.
		other := sooner
		other.Method = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"

		a.Subject.SubjectConfirmations = []SubjectConfirmation{sooner, confirmation, other}
	})

	_, err := f.parse(body)
	require.NoError(t, err)

	f.advance(30 * time.Second)

	assertion, err := f.parse(body)
	assertReplayed(t, assertion, err)

	// The assertion is valid in itself at this time.
	f.sp.ReplayStore = NewMemoryReplayStore(0)
	_, err = f.parse(body)
	assert.NoError(t, err)
}

// The ID is kept until the assertion would be refused for its age, and the clock skew longer, for instances that share
// the store and whose clocks differ. A NotOnOrAfter in the far future doesn't keep it longer than that.
func TestSPRecordsAssertionUntilItExpires(t *testing.T) {
	for name, tc := range map[string]struct {
		skew      time.Duration
		notAfter  time.Duration
		remaining time.Duration
	}{
		"sooner NotOnOrAfter":  {skew: time.Minute, notAfter: 30 * time.Second, remaining: 30*time.Second + 2*time.Minute},
		"later NotOnOrAfter":   {skew: time.Minute, notAfter: 24 * time.Hour, remaining: MaxIssueDelay + 2*time.Minute},
		"no clock skew":        {skew: -1, notAfter: 30 * time.Second, remaining: 30 * time.Second},
		"default clock skew":   {notAfter: 30 * time.Second, remaining: 30*time.Second + 2*defaultMaxClockSkew},
		"NotOnOrAfter in past": {notAfter: -time.Second, remaining: -time.Second + 2*defaultMaxClockSkew},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			f.sp.MaxClockSkew = tc.skew

			store := newRecordingReplayStore()
			f.sp.ReplayStore = store

			issued := TimeNow()
			body := f.response(t, "", func(a *Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = issued.Add(tc.notAfter)
			})

			f.advance(10 * time.Second)

			_, err := f.parse(body)
			require.NoError(t, err)
			require.Len(t, store.expiries, 1)
			assert.Equal(t, tc.remaining, store.expiries[0].Sub(issued))
			assert.True(t, strings.HasPrefix(store.keys[0], "assertion:"), store.keys[0])
		})
	}
}

// An ID is unique to the party that assigned it (SAMLCore §1.3.4), so it is recorded for the identity provider that
// issued the assertion and the service provider that used it, which may share a store with others.
func TestSPRecordsAssertionForIssuerAndServiceProvider(t *testing.T) {
	replayTestClock(t)

	store := NewMemoryReplayStore(0)
	consume := func(sp, idp, id string) error {
		provider, assertion := clockSkewAssertion(TimeNow())
		provider.EntityID, provider.ReplayStore = sp, store
		assertion.Issuer.Value, assertion.ID = idp, id

		return provider.checkReplay(context.Background(), assertion)
	}

	require.NoError(t, consume("https://sp.example.com", "https://idp.example.com", "id-1"))
	require.ErrorIs(t, consume("https://sp.example.com", "https://idp.example.com", "id-1"), ErrReplayed)
	assert.NoError(t, consume("https://sp.example.com", "https://idp.example.com", "id-2"))
	assert.NoError(t, consume("https://sp.example.com", "https://other.example.com", "id-1"))
	assert.NoError(t, consume("https://other.example.com", "https://idp.example.com", "id-1"))
}

// A response that is refused uses nothing up, or whoever can't make a valid response could still fill the store, or
// use up an assertion that its user has yet to deliver.
func TestSPDoesNotRecordRefusedAssertion(t *testing.T) {
	f := newSPReplayFixture(t)
	store := newRecordingReplayStore()
	f.sp.ReplayStore = store

	body := f.response(t, "id-request", func(a *Assertion) { a.Subject.NameID.Value = "alice" })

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

// A store that can't tell whether the assertion was used refuses it.
func TestSPFailsClosedWhenReplayStoreFails(t *testing.T) {
	for name, storeErr := range map[string]error{"backend": errors.New("connection refused"), "full": ErrReplayStoreFull} {
		t.Run(name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			store := newRecordingReplayStore()
			store.err = storeErr
			f.sp.ReplayStore = store

			assertion, err := f.parse(f.response(t, "", nil))
			require.Error(t, err)
			assert.Nil(t, assertion)
			assert.ErrorIs(t, err, storeErr)
			assert.NotErrorIs(t, err, ErrReplayed)
		})
	}
}

// The ID of an assertion is required (SAMLCore §2.3.3). Without one there is nothing to tell a replay by.
func TestSPRefusesAssertionWithoutID(t *testing.T) {
	f := newSPReplayFixture(t)
	store := newRecordingReplayStore()
	f.sp.ReplayStore = store

	_, assertion := clockSkewAssertion(TimeNow())
	assertion.ID = ""

	assert.EqualError(t, f.sp.checkReplay(context.Background(), assertion), "the assertion has no ID")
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
		wg.Add(1)

		go func() {
			defer wg.Done()

			if _, err := f.parse(body); err == nil {
				accepted.Add(1)
			}
		}()
	}

	wg.Wait()
	assert.Equal(t, int32(1), accepted.Load())
}

// ParseResponse gives the store the context of the request.
func TestSPParseResponseGivesReplayStoreContext(t *testing.T) {
	f := newSPReplayFixture(t)
	store := newRecordingReplayStore()
	f.sp.ReplayStore = store

	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(f.response(t, "", nil))}}
	r := httptest.NewRequest(http.MethodPost, f.sp.AcsURL.String(), strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(context.WithValue(r.Context(), replayTestContextKey{}, "value"))
	require.NoError(t, r.ParseForm())

	_, err := f.sp.ParseResponse(r, nil)
	require.NoError(t, err)
	require.Len(t, store.contexts, 1)
	assert.Equal(t, "value", store.contexts[0].Value(replayTestContextKey{}))
}

// An assertion is a bearer assertion whatever the binding, so one that was resolved from an artifact can't then be
// posted either.
func TestSPRefusesAssertionReplayedAcrossBindings(t *testing.T) {
	test, _ := artifactTestIDP(t)
	sp := &test.SP

	artifact, id := issueTestArtifact(t, test, sp)
	r, resolveID := artifactResolvePost(t, sp, artifact, nil)
	w := serveArtifactResolution(test, r)
	resolved := w.Body.Bytes()
	message := assertResolvedArtifactResponse(t, w, resolveID, id)

	_, err := sp.ParseXMLArtifactResponse(resolved, []string{id}, resolveID, sp.AcsURL)
	require.NoError(t, err)

	assertion, err := sp.ParseXMLArtifactResponse(resolved, []string{id}, resolveID, sp.AcsURL)
	assertReplayed(t, assertion, err)

	// The namespace was declared around the message.
	message.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")

	assertion, err = sp.ParseXMLResponse(elementDocument(t, message), []string{id}, sp.AcsURL)
	assertReplayed(t, assertion, err)
}

func TestServiceProviderDefaultReplayStore(t *testing.T) {
	sp := &ServiceProvider{}

	store := sp.replayStore()
	require.NotNil(t, store)
	assert.True(t, store == sp.replayStore())

	// A copy shares the store that was already made, and a service provider of its own doesn't.
	duplicate := *sp
	assert.True(t, duplicate.replayStore() == store)
	assert.True(t, (&ServiceProvider{}).replayStore() != store)

	custom := newRecordingReplayStore()
	sp.ReplayStore = custom
	assert.True(t, sp.replayStore() == ReplayStore(custom))
}

type delayedReplayStore struct {
	ReplayStore
	delay func()
}

func (s *delayedReplayStore) Consume(ctx context.Context, key string, expires time.Time) error {
	s.delay()

	return s.ReplayStore.Consume(ctx, key, expires)
}

func TestSPRefusesReplayWhenRecordExpiresDuringParse(t *testing.T) {
	const validity = 10 * time.Second

	for name, tc := range map[string]struct {
		setting time.Duration
		skew    time.Duration
	}{
		"no clock skew":      {setting: -1},
		"default clock skew": {skew: defaultMaxClockSkew},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSPReplayFixture(t)
			f.sp.MaxClockSkew = tc.setting

			store := &delayedReplayStore{ReplayStore: NewMemoryReplayStore(0), delay: func() {}}
			f.sp.ReplayStore = store

			body := f.response(t, "", func(a *Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = TimeNow().Add(validity)
			})

			_, err := f.parse(body)
			require.NoError(t, err)

			f.advance(validity + tc.skew - time.Second)

			store.delay = func() { f.advance(tc.skew + time.Second) }

			assertion, err := f.parse(body)
			require.Error(t, err, "the assertion was accepted twice")
			assert.Nil(t, assertion)
			assert.ErrorIs(t, err, ErrRequestNotCurrent)
			assert.NotErrorIs(t, err, ErrReplayed)
		})
	}
}
