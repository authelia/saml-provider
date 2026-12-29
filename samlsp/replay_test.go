// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSPRecordsAssertionForIssuerAndServiceProvider(t *testing.T) {
	replayTestClock(t)

	store := newTestReplayStore(0)
	consume := func(sp, idp, id string) error {
		provider, assertion := clockSkewAssertion(testNow())
		spConfig(provider).EntityID, spStore(provider).ReplayStore = sp, store
		assertion.Issuer.Value, assertion.ID = idp, id

		return provider.checkReplay(context.Background(), assertion)
	}

	require.NoError(t, consume("https://sp.example.com", "https://idp.example.com", "id-1"))
	require.ErrorIs(t, consume("https://sp.example.com", "https://idp.example.com", "id-1"), saml.ErrReplayed)
	assert.NoError(t, consume("https://sp.example.com", "https://idp.example.com", "id-2"))
	assert.NoError(t, consume("https://sp.example.com", "https://other.example.com", "id-1"))
	assert.NoError(t, consume("https://other.example.com", "https://idp.example.com", "id-1"))
}

func TestSPRefusesAssertionReplayedAcrossBindings(t *testing.T) {
	test, _ := artifactTestIDP(t)
	sp := &test.SP

	artifact, id := issueTestArtifact(t, test, sp)
	r, resolveID := artifactResolvePost(t, sp, artifact, nil)
	w := serveArtifactResolution(test, r)
	resolved := w.Body.Bytes()
	message := assertResolvedArtifactResponse(t, w, resolveID, id)

	_, err := sp.ParseXMLArtifactResponse(context.Background(), resolved, []string{id}, resolveID, spConfig(sp).AcsURL)
	require.NoError(t, err)

	assertion, err := sp.ParseXMLArtifactResponse(context.Background(), resolved, []string{id}, resolveID, spConfig(sp).AcsURL)
	assertReplayed(t, assertion.Assertion(), err)

	message.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")

	assertion, err = sp.ParseXMLResponse(context.Background(), elementDocument(t, message), []string{id}, spConfig(sp).AcsURL)
	assertReplayed(t, assertion.Assertion(), err)
}

func TestServiceProviderDefaultReplayStore(t *testing.T) {
	sp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}

	store := sp.replayStore(context.Background())
	require.NotNil(t, store)
	assert.True(t, store == sp.replayStore(context.Background()))

	duplicate := *sp
	assert.True(t, duplicate.replayStore(context.Background()) == store)
	assert.True(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).replayStore(context.Background()) != store)

	custom := newRecordingReplayStore()
	spStore(sp).ReplayStore = custom
	assert.True(t, sp.replayStore(context.Background()) == saml.ReplayStore(custom))
}

type acceptingReplayStore struct{}

func (acceptingReplayStore) Consume(context.Context, string, time.Time) error { return nil }

func (acceptingReplayStore) ConsumeAll(context.Context, []saml.ReplayEntry) error { return nil }

func elementDocument(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())

	return mustWriteDocument(t, doc)
}

func assertReplayed(t *testing.T, assertion *saml.Assertion, err error) {
	t.Helper()

	require.Error(t, err, "the assertion was accepted twice")
	assert.Nil(t, assertion)
	assert.ErrorIs(t, err, saml.ErrReplayed)

	var invalid *InvalidResponseError

	require.ErrorAs(t, err, &invalid)
	assert.EqualError(t, err, "Authentication failed")
}
