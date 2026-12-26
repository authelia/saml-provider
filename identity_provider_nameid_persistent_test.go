// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPersistentNameIDIsStableAndQualified(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	first, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(&Session{ID: "one", Index: "i1", UserName: "alice", UserEmail: "alice@example.com"})
	require.NoError(t, err)

	second, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(&Session{ID: "two", Index: "i2", UserName: "alice", UserEmail: "alice@example.org"})
	require.NoError(t, err)

	assert.Equal(t, first, second)
	assert.Equal(t, first.Format, string(PersistentNameIDFormat))
	assert.Equal(t, first.NameQualifier, persistentTestIDP)
	assert.Equal(t, first.SPNameQualifier, persistentTestSP)
	assert.Equal(t, first.SPProvidedID, "")

	assert.True(t, persistentValue.MatchString(first.Value), first.Value)
	assert.False(t, strings.Contains(first.Value, "alice"))
}

func TestPersistentNameIDKnownAnswer(t *testing.T) {
	provider, store := managedTestProvider()
	alice := &Session{UserName: "alice"}

	first, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
	require.NoError(t, err)
	assert.Equal(t, first.Value, "m7gc2dz7n2xz56d2h6dwa5oqt4exvqgayhr3ypq3roachqp3ttka")

	require.NoError(t, provider.TerminateNameID(context.Background(), nil, &IdpManageNameIDRequest{
		IDP:                     persistentTestIdentityProvider(store),
		serviceProviderMetadata: &EntityDescriptor{EntityID: persistentTestSP},
		Request:                 ManageNameIDRequest{NameID: first, Terminate: true},
	}))

	second, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
	require.NoError(t, err)
	assert.Equal(t, second.Value, "5shklk6ovey5fwl4w53cuaiq7437drgedu4blmvucdm67r3numyq")
}

func TestPersistentNameIDDiffers(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	alice := &Session{ID: "s", UserName: "alice"}

	base, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
	require.NoError(t, err)

	t.Run("for each service provider", func(t *testing.T) {
		other, err := nameIDTestRequestFrom(test, persistentTestOther, persistentPolicy(true)).resolveNameID(alice)
		require.NoError(t, err)
		assert.True(t, other.Value != base.Value)
		assert.Equal(t, other.SPNameQualifier, persistentTestOther)
	})

	t.Run("for each principal", func(t *testing.T) {
		other, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(&Session{ID: "s", UserName: "bob"})
		require.NoError(t, err)
		assert.True(t, other.Value != base.Value)
	})

	t.Run("for each identity provider", func(t *testing.T) {
		idp := *cloneIDP(&test.IDP)
		idpConfig(&idp).EntityID = "https://login.example.com"

		req := nameIDTestRequest(test, persistentPolicy(true))
		req.IDP = &idp

		other, err := req.resolveNameID(alice)
		require.NoError(t, err)
		assert.True(t, other.Value != base.Value)
		assert.Equal(t, other.NameQualifier, "https://login.example.com")
	})

	t.Run("for each secret", func(t *testing.T) {
		test.Config().NameIDProvider = PersistentNameIDProvider{Secret: []byte("another secret of thirty-two byte")}

		other, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
		require.NoError(t, err)
		assert.True(t, other.Value != base.Value)
	})

	t.Run("for a boundary that moves", func(t *testing.T) {
		provider := persistentTestProvider()

		a, err := provider.NameID(context.Background(), nil, persistentRequest("https://sp.example.com/a", true), &Session{UserName: "lice"})
		require.NoError(t, err)

		b, err := provider.NameID(context.Background(), nil, persistentRequest("https://sp.example.com/", true), &Session{UserName: "alice"})
		require.NoError(t, err)
		assert.True(t, a.Value != b.Value)
	})
}

func TestPersistentNameIDAffiliation(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	withAffiliation(test, func(entity *EntityDescriptor) {
		entity.AffiliationDescriptor.AffiliateMembers = append(entity.AffiliationDescriptor.AffiliateMembers, persistentTestOther)
	})

	alice := &Session{ID: "s", UserName: "alice"}
	affiliation := testAffiliationID
	policy := persistentPolicy(true)
	policy.SPNameQualifier = &affiliation

	first, err := nameIDTestRequest(test, policy).resolveNameID(alice)
	require.NoError(t, err)

	second, err := nameIDTestRequestFrom(test, persistentTestOther, policy).resolveNameID(alice)
	require.NoError(t, err)

	assert.Equal(t, first, second)
	assert.Equal(t, first.SPNameQualifier, testAffiliationID)
	assert.Equal(t, first.NameQualifier, persistentTestIDP)

	own, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
	require.NoError(t, err)
	assert.True(t, own.Value != first.Value)
}

func TestPersistentNameIDPrincipal(t *testing.T) {
	provider := persistentTestProvider()
	req := persistentRequest(persistentTestSP, true)

	byName, err := provider.NameID(context.Background(), nil, req, &Session{UserName: "alice"})
	require.NoError(t, err)

	t.Run("the subject identifier comes first", func(t *testing.T) {
		bySubject, err := provider.NameID(context.Background(), nil, req, &Session{UserName: "alice", SubjectID: "u1234@example.com"})
		require.NoError(t, err)
		assert.True(t, bySubject.Value != byName.Value)

		renamed, err := provider.NameID(context.Background(), nil, req, &Session{UserName: "alicia", SubjectID: "u1234@example.com"})
		require.NoError(t, err)
		assert.Equal(t, renamed.Value, bySubject.Value)
	})

	t.Run("the principal key comes before the subject identifier", func(t *testing.T) {
		bySubject, err := provider.NameID(context.Background(), nil, req, &Session{UserName: "alice", SubjectID: "u1234@example.com"})
		require.NoError(t, err)

		byKey, err := provider.NameID(context.Background(), nil, req, &Session{UserName: "alice", SubjectID: "u1234@example.com", PrincipalKey: "u1234"})
		require.NoError(t, err)
		assert.True(t, byKey.Value != bySubject.Value)
		assert.True(t, byKey.Value != byName.Value)

		rescoped, err := provider.NameID(context.Background(), nil, req, &Session{UserName: "alicia", SubjectID: "u1234@example.org", PrincipalKey: "u1234"})
		require.NoError(t, err)
		assert.Equal(t, rescoped.Value, byKey.Value)

		keyOnly, err := persistentTestProvider().NameID(context.Background(), nil, req, &Session{PrincipalKey: "u1234"})
		require.NoError(t, err)
		assert.Equal(t, keyOnly.Value, byKey.Value)
	})

	t.Run("custom", func(t *testing.T) {
		provider.Principal = func(session *Session) string { return session.UserEmail }

		byEmail, err := provider.NameID(context.Background(), nil, req, &Session{UserName: "alice", UserEmail: "alice@example.com"})
		require.NoError(t, err)
		assert.True(t, byEmail.Value != byName.Value)
	})

	t.Run("none", func(t *testing.T) {
		_, err := persistentTestProvider().NameID(context.Background(), nil, req, &Session{ID: "s", NameID: "alice", UserEmail: "alice@example.com"})
		assert.ErrorContains(t, err, "principal")
		assert.False(t, errors.Is(err, ErrInvalidNameIDPolicy))
	})
}

func TestPersistentNameIDConfiguration(t *testing.T) {
	req := persistentRequest(persistentTestSP, true)
	alice := &Session{UserName: "alice"}

	t.Run("short secret", func(t *testing.T) {
		provider := PersistentNameIDProvider{Secret: []byte("short")}
		assert.ErrorContains(t, provider.Validate(), "Secret")

		_, err := provider.NameID(context.Background(), nil, req, alice)
		assert.ErrorContains(t, err, "Secret")
		assert.False(t, errors.Is(err, ErrInvalidNameIDPolicy))
	})

	t.Run("no name qualifier", func(t *testing.T) {
		req := req
		req.NameQualifier = ""

		_, err := persistentTestProvider().NameID(context.Background(), nil, req, alice)
		assert.ErrorContains(t, err, "NameQualifier")
	})

	t.Run("scope", func(t *testing.T) {
		provider := persistentTestProvider()
		assert.NoError(t, provider.Validate())

		provider.Scope = "example.com"
		assert.NoError(t, provider.Validate())

		provider.Scope = "example com"
		assert.ErrorContains(t, provider.Validate(), "Scope")
	})

	t.Run("managed without a store", func(t *testing.T) {
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}
		idp := persistentTestIdentityProvider(nil)

		for _, idp := range []*IdentityProvider{nil, idp} {
			req := req
			req.IDP = idp

			_, err := provider.NameID(context.Background(), nil, req, alice)
			assert.ErrorContains(t, err, "PersistentNameIDStore")
			assert.False(t, errors.Is(err, ErrInvalidNameIDPolicy))
		}

		manage := &IdpManageNameIDRequest{
			IDP:                     idp,
			serviceProviderMetadata: &EntityDescriptor{EntityID: persistentTestSP},
			Request:                 ManageNameIDRequest{NameID: &NameID{Value: "value"}},
		}
		assert.ErrorContains(t, provider.SetSPProvidedID(context.Background(), nil, manage, "alias"), "PersistentNameIDStore")
		assert.ErrorContains(t, provider.TerminateNameID(context.Background(), nil, manage), "PersistentNameIDStore")

		_, err := provider.SPProvidedID(context.Background(), nil, idp, persistentTestSP, &NameID{NameQualifier: persistentTestIDP, Value: "value"})
		assert.ErrorContains(t, err, "PersistentNameIDStore")
	})

	t.Run("managed", func(t *testing.T) {
		provider, _ := managedTestProvider()
		assert.NoError(t, provider.Validate())
	})
}

func TestPersistentNameIDProviderFallback(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	transient, email := string(TransientNameIDFormat), string(EmailAddressNameIDFormat)
	session := &Session{ID: "s", UserName: "alice", NameID: "alice@example.com", NameIDFormat: email}

	t.Run("transient", func(t *testing.T) {
		first, err := nameIDTestRequest(test, &NameIDPolicy{Format: &transient}).resolveNameID(session)
		require.NoError(t, err)
		second, err := nameIDTestRequest(test, &NameIDPolicy{Format: &transient}).resolveNameID(session)
		require.NoError(t, err)

		assert.Equal(t, first.Format, transient)
		assert.True(t, first.Value != second.Value)
	})

	t.Run("session format", func(t *testing.T) {
		nameID, err := nameIDTestRequest(test, &NameIDPolicy{Format: &email}).resolveNameID(session)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, email)
		assert.Equal(t, nameID.Value, "alice@example.com")
	})

	t.Run("open format prefers the metadata of the service provider", func(t *testing.T) {
		withSPNameIDFormats(test, PersistentNameIDFormat)

		req := nameIDTestRequest(test, nil)
		req.serviceProviderMetadata.SPSSODescriptors[0].NameIDFormats = []NameIDFormat{PersistentNameIDFormat}

		nameID, err := req.resolveNameID(session)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, string(PersistentNameIDFormat))
	})

	t.Run("unknown format", func(t *testing.T) {
		kerberos := "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos"

		_, err := nameIDTestRequest(test, &NameIDPolicy{Format: &kerberos}).resolveNameID(session)
		assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "%v", err)
	})

	t.Run("persistent session", func(t *testing.T) {
		nameID, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(&Session{
			ID: "s", UserName: "alice", NameID: "alice-everywhere", NameIDFormat: string(PersistentNameIDFormat),
		})
		require.NoError(t, err)
		assert.True(t, persistentValue.MatchString(nameID.Value), nameID.Value)
	})

	t.Run("custom fallback", func(t *testing.T) {
		provider := persistentTestProvider()
		provider.Fallback = DefaultNameIDProvider{Formats: []string{email, transient}}

		assert.Equal(t, provider.NameIDFormats(context.Background()), []string{string(PersistentNameIDFormat), email, transient})
	})
}

func TestPersistentNameIDMetadata(t *testing.T) {
	persistent, transient := PersistentNameIDFormat, TransientNameIDFormat

	t.Run("derived", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = persistentTestProvider()

		assert.Equal(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDFormats, []NameIDFormat{persistent, transient})
	})

	t.Run("managed", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider, test.Store().PersistentNameIDStore = managedTestProvider()

		assert.Equal(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDFormats, []NameIDFormat{persistent, transient})
	})

	t.Run("no duplicates", func(t *testing.T) {
		provider := persistentTestProvider()
		provider.Fallback = DefaultNameIDProvider{Formats: []string{string(PersistentNameIDFormat), string(TransientNameIDFormat)}}

		assert.Equal(t, provider.NameIDFormats(context.Background()), []string{string(PersistentNameIDFormat), string(TransientNameIDFormat)})
	})
}

func TestPersistentNameIDDerivedIgnoresAllowCreate(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	alice := &Session{ID: "s", UserName: "alice"}
	persistent := string(PersistentNameIDFormat)

	for name, policy := range map[string]*NameIDPolicy{
		"false":  persistentPolicy(false),
		"absent": {Format: &persistent},
	} {
		t.Run(name, func(t *testing.T) {
			nameID, err := nameIDTestRequest(test, policy).resolveNameID(alice)
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, persistent)
		})
	}
}

func TestManagedPersistentNameIDAllowCreate(t *testing.T) {
	alice := &Session{ID: "s", UserName: "alice"}

	t.Run("refused until allowed", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider, store := managedTestProvider()
		test.Config().NameIDProvider = provider
		test.Store().PersistentNameIDStore = store

		_, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
		assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "%v", err)
		assert.Equal(t, store.Len(), 0, "nothing is created by a refusal")

		created, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
		require.NoError(t, err)
		assert.Equal(t, store.Len(), 1)

		again, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
		require.NoError(t, err)
		assert.Equal(t, again, created)

		_, err = nameIDTestRequestFrom(test, persistentTestOther, persistentPolicy(false)).resolveNameID(alice)
		assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "%v", err)
	})

	t.Run("same as derived", func(t *testing.T) {
		managed, store := managedTestProvider()

		stored, err := managed.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
		require.NoError(t, err)

		derived, err := persistentTestProvider().NameID(context.Background(), nil, persistentRequest(persistentTestSP, true), alice)
		require.NoError(t, err)
		assert.Equal(t, stored, derived)
	})

	t.Run("open format falls back to transient", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider, test.Store().PersistentNameIDStore = managedTestProvider()

		req := nameIDTestRequest(test, nil)
		req.serviceProviderMetadata.SPSSODescriptors[0].NameIDFormats = []NameIDFormat{PersistentNameIDFormat}

		nameID, err := req.resolveNameID(alice)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, string(TransientNameIDFormat))
	})

	t.Run("ignored", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider, store := managedTestProvider()
		provider.IgnoreAllowCreate = true
		test.Config().NameIDProvider = provider
		test.Store().PersistentNameIDStore = store

		nameID, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, string(PersistentNameIDFormat))
		assert.Equal(t, store.Len(), 1)
	})

	t.Run("stored value survives another secret", func(t *testing.T) {
		provider, store := managedTestProvider()

		before, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
		require.NoError(t, err)

		provider.Secret = []byte("another secret of thirty-two byte")

		after, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, false, store), alice)
		require.NoError(t, err)
		assert.Equal(t, after, before)

		created, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestOther, true, store), alice)
		require.NoError(t, err)
		assert.Equal(t, store.Len(), 2)

		derived, err := persistentTestProvider().NameID(context.Background(), nil, persistentRequest(persistentTestOther, true), alice)
		require.NoError(t, err)
		assert.True(t, created.Value != derived.Value)
	})

	t.Run("store failure", func(t *testing.T) {
		boom := errors.New("boom")
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}
		store := failingPersistentNameIDStore{boom}

		_, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
		assert.True(t, errors.Is(err, boom))
		assert.False(t, errors.Is(err, ErrInvalidNameIDPolicy))
	})
}

func TestManagedPersistentNameIDLookupNameID(t *testing.T) {
	alice := &Session{ID: "s", UserName: "alice"}
	ctx := context.Background()

	t.Run("derived when none is stored", func(t *testing.T) {
		provider, store := managedTestProvider()

		nameID, stored, err := provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", alice)
		require.NoError(t, err)
		assert.False(t, stored)
		assert.Equal(t, store.Len(), 0)

		derived, err := persistentTestProvider().NameID(ctx, nil, persistentRequest(persistentTestSP, true), alice)
		require.NoError(t, err)
		assert.Equal(t, nameID, derived)
	})

	t.Run("stored", func(t *testing.T) {
		provider, store := managedTestProvider()
		require.NoError(t, store.SavePersistentNameID(ctx, PersistentNameIDRecord{
			NameQualifier:   persistentTestIDP,
			SPNameQualifier: persistentTestSP,
			Principal:       "alice",
			Value:           "stored-value",
			Revision:        1,
			SPProvidedIDs:   map[string]string{persistentTestSP: "sp-alias"},
		}))

		nameID, stored, err := provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", alice)
		require.NoError(t, err)
		assert.True(t, stored)
		assert.Equal(t, nameID, persistentNameID(persistentTestIDP, persistentTestSP, "stored-value", "sp-alias"))

		other, stored, err := provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestOther, "", alice)
		require.NoError(t, err)
		assert.False(t, stored)
		assert.True(t, other.Value != "stored-value")
		assert.Equal(t, store.Len(), 1)
	})

	t.Run("alias of a member of an affiliation", func(t *testing.T) {
		provider, store := managedTestProvider()
		require.NoError(t, store.SavePersistentNameID(ctx, PersistentNameIDRecord{
			NameQualifier:   persistentTestIDP,
			SPNameQualifier: persistentTestAffiliation,
			Principal:       "alice",
			Value:           "affiliation-value",
			Revision:        1,
			SPProvidedIDs:   map[string]string{persistentTestSP: "member-alias"},
		}))

		nameID, stored, err := provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestAffiliation, persistentTestSP, alice)
		require.NoError(t, err)
		assert.True(t, stored)
		assert.Equal(t, nameID, persistentNameID(persistentTestIDP, persistentTestAffiliation, "affiliation-value", "member-alias"))

		nameID, _, err = provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestAffiliation, "", alice)
		require.NoError(t, err)
		assert.Empty(t, nameID.SPProvidedID)
	})

	t.Run("same as issued", func(t *testing.T) {
		provider, store := managedTestProvider()

		issued, err := provider.NameID(ctx, nil, persistentRequest(persistentTestSP, true, store), alice)
		require.NoError(t, err)

		nameID, stored, err := provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", alice)
		require.NoError(t, err)
		assert.True(t, stored)
		assert.Equal(t, nameID, issued)
	})

	t.Run("terminated", func(t *testing.T) {
		provider, store := managedTestProvider()
		require.NoError(t, store.SavePersistentNameID(ctx, PersistentNameIDRecord{
			NameQualifier:   persistentTestIDP,
			SPNameQualifier: persistentTestSP,
			Principal:       "alice",
			Value:           "terminated-value",
			Terminated:      true,
			Revision:        1,
		}))

		nameID, stored, err := provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", alice)
		require.NoError(t, err)
		assert.False(t, stored)
		assert.Equal(t, store.Len(), 1)

		next, err := provider.NameID(ctx, nil, persistentRequest(persistentTestSP, true, store), alice)
		require.NoError(t, err)
		assert.Equal(t, nameID, next)
		assert.True(t, next.Value != "terminated-value")
	})

	t.Run("errors", func(t *testing.T) {
		provider, store := managedTestProvider()
		boom := errors.New("boom")

		_, _, err := provider.LookupNameID(ctx, failingPersistentNameIDStore{boom}, persistentTestIDP, persistentTestSP, "", alice)
		assert.True(t, errors.Is(err, boom))

		_, _, err = provider.LookupNameID(ctx, nil, persistentTestIDP, persistentTestSP, "", alice)
		assert.ErrorContains(t, err, "PersistentNameIDStore")

		_, _, err = provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", &Session{ID: "s"})
		assert.ErrorContains(t, err, "principal")

		_, _, err = provider.LookupNameID(ctx, store, "", persistentTestSP, "", alice)
		assert.ErrorContains(t, err, "NameQualifier")

		provider.Secret = nil
		_, _, err = provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", alice)
		assert.ErrorContains(t, err, "Secret")
		assert.Equal(t, store.Len(), 0)
	})
}

func TestMemoryPersistentNameIDStore(t *testing.T) {
	store := &MemoryPersistentNameIDStore{}

	_, err := store.GetPersistentNameID(context.Background(), "idp", "sp", "alice")
	assert.True(t, errors.Is(err, os.ErrNotExist))

	_, err = store.FindPersistentNameID(context.Background(), "idp", "sp", "v1")
	assert.True(t, errors.Is(err, os.ErrNotExist))

	record := PersistentNameIDRecord{NameQualifier: "idp", SPNameQualifier: "sp", Principal: "alice", Value: "v1", Revision: 1, SPProvidedIDs: map[string]string{"sp": "a"}}
	require.NoError(t, store.SavePersistentNameID(context.Background(), record))

	record.SPProvidedIDs["sp"] = "changed"

	got, err := store.GetPersistentNameID(context.Background(), "idp", "sp", "alice")
	require.NoError(t, err)
	assert.Equal(t, got.SPProvidedIDs["sp"], "a")

	got.SPProvidedIDs["sp"] = "changed"

	found, err := store.FindPersistentNameID(context.Background(), "idp", "sp", "v1")
	require.NoError(t, err)
	assert.Equal(t, found.Principal, "alice")
	assert.Equal(t, found.SPProvidedIDs["sp"], "a")

	_, err = store.FindPersistentNameID(context.Background(), "idp", "other", "v1")
	assert.True(t, errors.Is(err, os.ErrNotExist))

	require.NoError(t, store.SavePersistentNameID(context.Background(), PersistentNameIDRecord{NameQualifier: "idp", SPNameQualifier: "sp", Principal: "alice", Value: "v2", Generation: 1, Revision: 2}))
	assert.Equal(t, store.Len(), 1)

	_, err = store.FindPersistentNameID(context.Background(), "idp", "sp", "v1")
	assert.True(t, errors.Is(err, os.ErrNotExist))
}

func TestMemoryPersistentNameIDStoreConflict(t *testing.T) {
	store := &MemoryPersistentNameIDStore{}
	record := PersistentNameIDRecord{NameQualifier: "idp", SPNameQualifier: "sp", Principal: "alice", Value: "v1"}

	for _, step := range []struct {
		revision uint64
		conflict bool
	}{{0, true}, {2, true}, {1, false}, {1, true}, {3, true}, {2, false}, {1, true}} {
		record.Revision = step.revision
		err := store.SavePersistentNameID(context.Background(), record)
		assert.Equal(t, step.conflict, errors.Is(err, ErrPersistentNameIDConflict), "revision %d: %v", step.revision, err)
	}

	got, err := store.GetPersistentNameID(context.Background(), "idp", "sp", "alice")
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Revision)
}

func TestManagedPersistentNameIDConcurrentChanges(t *testing.T) {
	setup := func(t *testing.T) (ManagedPersistentNameIDProvider, *racingPersistentNameIDStore, *IdpManageNameIDRequest) {
		store := &racingPersistentNameIDStore{}
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}

		nameID, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), &Session{NameID: "alice", UserName: "alice"})
		require.NoError(t, err)

		return provider, store, &IdpManageNameIDRequest{
			IDP:                     persistentTestIdentityProvider(store),
			serviceProviderMetadata: &EntityDescriptor{EntityID: persistentTestSP},
			Request:                 ManageNameIDRequest{NameID: nameID},
		}
	}

	stored := func(t *testing.T, store *racingPersistentNameIDStore, req *IdpManageNameIDRequest) *PersistentNameIDRecord {
		record, err := store.FindPersistentNameID(context.Background(), req.Request.NameID.NameQualifier, persistentTestSP, req.Request.NameID.Value)
		require.NoError(t, err)

		return record
	}

	t.Run("an alias does not undo a termination", func(t *testing.T) {
		provider, store, req := setup(t)
		store.beforeSave = func() { require.NoError(t, provider.TerminateNameID(context.Background(), nil, req)) }

		assert.ErrorIs(t, provider.SetSPProvidedID(context.Background(), nil, req, "alias"), ErrUnknownPrincipal)
		assert.True(t, stored(t, store, req).Terminated)
	})

	t.Run("a termination is repeated after an alias", func(t *testing.T) {
		provider, store, req := setup(t)
		store.beforeSave = func() { require.NoError(t, provider.SetSPProvidedID(context.Background(), nil, req, "alias")) }

		require.NoError(t, provider.TerminateNameID(context.Background(), nil, req))

		record := stored(t, store, req)
		assert.True(t, record.Terminated)
		assert.Empty(t, record.SPProvidedIDs)
	})

	t.Run("two first logins get one identifier", func(t *testing.T) {
		store := &racingPersistentNameIDStore{}
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}
		other := provider
		other.Secret = bytes.Repeat([]byte("x"), len(provider.Secret))

		login := func(p ManagedPersistentNameIDProvider) *NameID {
			nameID, err := p.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), &Session{NameID: "alice", UserName: "alice"})
			require.NoError(t, err)

			return nameID
		}

		var first *NameID

		store.beforeSave = func() { first = login(other) }
		second := login(provider)

		require.NotNil(t, first)
		assert.Equal(t, first, second)
	})

	t.Run("gives up", func(t *testing.T) {
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}
		store := conflictingPersistentNameIDStore{&MemoryPersistentNameIDStore{}}

		_, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), &Session{NameID: "alice", UserName: "alice"})
		assert.ErrorIs(t, err, ErrPersistentNameIDConflict)
	})
}

func TestPersistentNameIDEncrypted(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	test.Config().NameIDProvider = persistentTestProvider()

	withSPNameIDFormats(test, PersistentNameIDFormat)
	req.serviceProviderMetadata.SPSSODescriptors[0].NameIDFormats = []NameIDFormat{PersistentNameIDFormat}
	requestEncryptedID(req)

	body := respond(t, req)

	want, err := persistentTestProvider().NameID(context.Background(), nil, persistentRequest(persistentTestSP, true), encryptedPartsSession)
	require.NoError(t, err)

	sent := sentAssertionElement(t, test, body)
	assert.Nil(t, sent.FindElement("./Subject/NameID"))
	assert.NotNil(t, sent.FindElement("./Subject/EncryptedID"))
	assert.False(t, strings.Contains(elementToString(sent.FindElement("./Subject")), want.Value))

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	require.True(t, assertion.Assertion().Subject != nil && assertion.Assertion().Subject.NameID != nil)
	assert.Equal(t, *assertion.Assertion().Subject.NameID, *want)
}

func TestPersistentNameIDLogoutMatchesSession(t *testing.T) {
	session := &Session{ID: "s", Index: "i1", UserName: "alice"}
	test, provider, capture := newParticipantTest(t, session)
	test.Config().NameIDProvider = persistentTestProvider()

	w := serveParticipantSSO(t, test, persistentPolicy(true))
	require.Equal(t, w.Code, http.StatusOK, w.Body.String())
	require.Len(t, provider.added, 1)

	asserted := *capture.assertion.Subject.NameID
	assert.Equal(t, asserted.Format, string(PersistentNameIDFormat))
	assert.Equal(t, provider.added[0].participant.NameID, asserted)

	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil)
	logout := func(nameID NameID) error {
		req := &IdpLogoutRequest{IDP: &test.IDP, serviceProviderMetadata: test.SP.Metadata(context.Background()), Request: LogoutRequest{NameID: &nameID}}

		return req.MatchesSession(r, session)
	}

	assert.NoError(t, logout(asserted))

	later := &Session{ID: "later", Index: "i2", UserName: "alice"}
	provider.GetSessionFunc = func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return later }

	serveParticipantSSO(t, test, persistentPolicy(true))
	require.Len(t, provider.added, 2)
	assert.Equal(t, provider.added[1].participant.NameID, asserted)

	other := asserted
	other.Value = strings.Repeat("a", 52)
	assert.NotNil(t, logout(other))
}

func TestManagedPersistentNameIDSetSPProvidedID(t *testing.T) {
	for name, send := range manageNameIDBindings {
		t.Run(name, func(t *testing.T) {
			test, provider, _, issued := managedManageNameIDTest(t)

			result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NameID = issued }})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, StatusSuccess, "")

			again, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(&Session{ID: "s2", UserName: "alice"})
			require.NoError(t, err)
			assert.Equal(t, again.Value, issued.Value)
			assert.Equal(t, again.SPProvidedID, "sp-alias")

			alias, err := provider.SPProvidedID(context.Background(), nil, &test.IDP, persistentTestSP, issued)
			require.NoError(t, err)
			assert.Equal(t, alias, "sp-alias")

			alias, err = provider.SPProvidedID(context.Background(), nil, &test.IDP, persistentTestOther, issued)
			require.NoError(t, err)
			assert.Equal(t, alias, "")

			unknown := *issued
			unknown.Value = strings.Repeat("a", 52)

			alias, err = provider.SPProvidedID(context.Background(), nil, &test.IDP, persistentTestSP, &unknown)
			assert.True(t, err == nil || errors.Is(err, ErrUnknownPrincipal), "%v", err)
			assert.Equal(t, alias, "")
		})
	}
}

func TestManagedPersistentNameIDTerminate(t *testing.T) {
	test, provider, _, issued := managedManageNameIDTest(t)
	send := manageNameIDBindings["soap"]
	alice := &Session{ID: "s2", UserName: "alice"}

	result := send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NameID = issued }})
	checkStatus(t, result.Response.Status, StatusSuccess, "")

	terminate := func(request *ManageNameIDRequest) {
		request.NameID, request.NewID, request.Terminate = issued, "", true
	}

	result = send(t, test, manageNameIDOptions{mutate: terminate})
	checkStatus(t, result.Response.Status, StatusSuccess, "")

	alias, err := provider.SPProvidedID(context.Background(), nil, &test.IDP, persistentTestSP, issued)
	assert.True(t, err == nil || errors.Is(err, ErrUnknownPrincipal), "%v", err)
	assert.Equal(t, alias, "")

	result = send(t, test, manageNameIDOptions{mutate: terminate})
	checkStatus(t, result.Response.Status, StatusRequester, StatusUnknownPrincipal)

	_, err = nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
	assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "%v", err)

	replacement, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
	require.NoError(t, err)
	assert.True(t, replacement.Value != issued.Value)
	assert.True(t, persistentValue.MatchString(replacement.Value), replacement.Value)
	assert.Equal(t, replacement.SPProvidedID, "")

	again, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
	require.NoError(t, err)
	assert.Equal(t, again, replacement)

	result = send(t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NameID = replacement }})
	checkStatus(t, result.Response.Status, StatusSuccess, "")
}

func TestManagedPersistentNameIDManagementUnknown(t *testing.T) {
	testCases := map[string]func(*NameID){
		"never issued":           func(n *NameID) { n.Value = strings.Repeat("a", 52) },
		"email format":           func(n *NameID) { n.Format = string(EmailAddressNameIDFormat) },
		"of another principal":   func(n *NameID) { n.Value = "p-alice" },
		"sp name qualifier gone": func(n *NameID) { n.SPNameQualifier = "" },
	}

	for name, change := range testCases {
		t.Run(name, func(t *testing.T) {
			test, _, store, issued := managedManageNameIDTest(t)

			nameID := *issued
			change(&nameID)

			result := manageNameIDBindings["soap"](t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NameID = &nameID }})

			if name == "sp name qualifier gone" {
				checkStatus(t, result.Response.Status, StatusSuccess, "")
			} else {
				checkStatus(t, result.Response.Status, StatusRequester, StatusUnknownPrincipal)
			}

			assert.Equal(t, store.Len(), 1)
		})
	}

	t.Run("of another service provider", func(t *testing.T) {
		test, provider, store, _ := managedManageNameIDTest(t)

		other, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestOther, true, store), &Session{UserName: "alice"})
		require.NoError(t, err)

		other.SPNameQualifier = persistentTestSP

		result := manageNameIDBindings["soap"](t, test, manageNameIDOptions{mutate: func(request *ManageNameIDRequest) { request.NameID = other }})
		checkStatus(t, result.Response.Status, StatusRequester, StatusUnknownPrincipal)
		assert.Equal(t, store.Len(), 2)
	})
}

func TestManagedPersistentNameIDManagementAffiliation(t *testing.T) {
	provider, store := managedTestProvider()
	alice := &Session{UserName: "alice"}

	idp := persistentTestIdentityProvider(store)

	request := func(serviceProvider string) NameIDRequest {
		req := persistentRequest(serviceProvider, true, store)
		req.SPNameQualifier = testAffiliationID

		return req
	}

	manage := func(serviceProvider string, nameID *NameID, terminate bool) *IdpManageNameIDRequest {
		return &IdpManageNameIDRequest{
			IDP:                     idp,
			serviceProviderMetadata: &EntityDescriptor{EntityID: serviceProvider},
			Request:                 ManageNameIDRequest{NameID: nameID, Terminate: terminate},
		}
	}

	issued, err := provider.NameID(context.Background(), nil, request(persistentTestSP), alice)
	require.NoError(t, err)
	assert.Equal(t, issued.SPNameQualifier, testAffiliationID)

	require.NoError(t, provider.SetSPProvidedID(context.Background(), nil, manage(persistentTestSP, issued, false), "alias-one"))
	require.NoError(t, provider.SetSPProvidedID(context.Background(), nil, manage(persistentTestOther, issued, false), "alias-two"))

	one, err := provider.NameID(context.Background(), nil, request(persistentTestSP), alice)
	require.NoError(t, err)
	assert.Equal(t, one.SPProvidedID, "alias-one")

	two, err := provider.NameID(context.Background(), nil, request(persistentTestOther), alice)
	require.NoError(t, err)
	assert.Equal(t, two.SPProvidedID, "alias-two")
	assert.Equal(t, two.Value, one.Value)

	require.NoError(t, provider.TerminateNameID(context.Background(), nil, manage(persistentTestSP, issued, true)))

	one, err = provider.NameID(context.Background(), nil, request(persistentTestSP), alice)
	require.NoError(t, err)
	assert.Equal(t, one.SPProvidedID, "")
	assert.Equal(t, one.Value, issued.Value)

	two, err = provider.NameID(context.Background(), nil, request(persistentTestOther), alice)
	require.NoError(t, err)
	assert.Equal(t, two.SPProvidedID, "alias-two")
	assert.Equal(t, two.Value, issued.Value)
	assert.Equal(t, store.Len(), 1)
}

func TestManagedPersistentNameIDMapping(t *testing.T) {
	allow := true
	target := func(f *nameIDMappingFixture) *string {
		id := spConfig(f.b).MetadataURL.String()

		return &id
	}

	t.Run("creates the identifier of the target when allowed", func(t *testing.T) {
		f, provider, issued := managedMappingFixture(t)

		result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
			request.NameID = issued
		}})
		result.checkNoIdentifier(t, StatusRequester, StatusInvalidNameIDPolicy)

		result = f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
			request.NameID = issued
			request.NameIDPolicy = &NameIDPolicy{SPNameQualifier: target(f), AllowCreate: &allow}
		}})
		checkStatus(t, result.Response.Status, StatusSuccess, "")

		mapped, err := f.b.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
		require.NoError(t, err)

		want, err := provider.NameID(context.Background(), nil, persistentRequest(spConfig(f.b).MetadataURL.String(), false, f.test.Store().PersistentNameIDStore), &Session{UserName: "alice"})
		require.NoError(t, err)
		assert.Equal(t, mapped, want)
		assert.True(t, mapped.Value != issued.Value)

		require.NoError(t, provider.SetSPProvidedID(context.Background(), nil, &IdpManageNameIDRequest{
			IDP:                     &f.test.IDP,
			serviceProviderMetadata: f.b.Metadata(context.Background()),
			Request:                 ManageNameIDRequest{NameID: mapped},
		}, "b-alias"))

		result = f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) { request.NameID = issued }})
		checkStatus(t, result.Response.Status, StatusSuccess, "")

		mapped, err = f.b.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
		require.NoError(t, err)
		assert.Equal(t, mapped.Value, want.Value)
		assert.Equal(t, mapped.SPProvidedID, "b-alias")
	})

	t.Run("unknown principal", func(t *testing.T) {
		f, _, issued := managedMappingFixture(t)

		for name, change := range map[string]func(*NameID){
			"never issued": func(n *NameID) { n.Value = strings.Repeat("a", 52) },
			"transient":    func(n *NameID) { n.Format = string(TransientNameIDFormat) },
		} {
			t.Run(name, func(t *testing.T) {
				nameID := *issued
				change(&nameID)

				result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
					request.NameID = &nameID
					request.NameIDPolicy = &NameIDPolicy{SPNameQualifier: target(f), AllowCreate: &allow}
				}})
				result.checkNoIdentifier(t, StatusRequester, StatusUnknownPrincipal)
			})
		}
	})

	t.Run("terminated", func(t *testing.T) {
		f, provider, issued := managedMappingFixture(t)

		require.NoError(t, provider.TerminateNameID(context.Background(), nil, &IdpManageNameIDRequest{
			IDP:                     &f.test.IDP,
			serviceProviderMetadata: f.a.Metadata(context.Background()),
			Request:                 ManageNameIDRequest{NameID: issued, Terminate: true},
		}))

		result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
			request.NameID = issued
			request.NameIDPolicy = &NameIDPolicy{SPNameQualifier: target(f), AllowCreate: &allow}
		}})
		result.checkNoIdentifier(t, StatusRequester, StatusUnknownPrincipal)
	})

	t.Run("another format", func(t *testing.T) {
		f, _, issued := managedMappingFixture(t)
		email := string(EmailAddressNameIDFormat)

		result := f.send(t, nameIDMappingOptions{mutate: func(request *NameIDMappingRequest) {
			request.NameID = issued
			request.NameIDPolicy = &NameIDPolicy{SPNameQualifier: target(f), AllowCreate: &allow, Format: &email}
		}})
		result.checkNoIdentifier(t, StatusRequester, StatusInvalidNameIDPolicy)
	})
}

func TestPersistentNameIDProviderInterfaces(t *testing.T) {
	var derived NameIDProvider = persistentTestProvider()

	_, ok := derived.(NameIDManagementProvider)
	assert.False(t, ok)

	_, ok = derived.(NameIDMappingProvider)
	assert.False(t, ok)

	_, ok = derived.(PairwiseIDProvider)
	assert.True(t, ok)

	managed, _ := managedTestProvider()

	var provider NameIDProvider = managed

	_, ok = provider.(NameIDManagementProvider)
	assert.True(t, ok)

	_, ok = provider.(NameIDMappingProvider)
	assert.True(t, ok)

	_, ok = provider.(PairwiseIDProvider)
	assert.True(t, ok)
}

func TestValidateSubjectIdentifier(t *testing.T) {
	long := strings.Repeat("a", 127)

	valid := []string{
		"alice@example.com",
		"a@b",
		"0=-=-@0-.",
		"ABC123@EXAMPLE.ORG",
		long + "@" + long,
	}

	invalid := []string{
		"",
		"alice",
		"@example.com",
		"alice@",
		"alice@example.com@example.com",
		"-alice@example.com",
		"=alice@example.com",
		"alice@-example.com",
		"alice@.example.com",
		"al ice@example.com",
		"alice.smith@example.com",
		"alice_smith@example.com",
		"alice+x@example.com",
		"alice@example_com",
		"alice@example.com\n",
		"älice@example.com",
		"alice@exämple.com",
		long + "a@example.com",
		"alice@" + long + "a",
	}

	for _, value := range valid {
		assert.NoError(t, ValidateSubjectIdentifier(value), value)
	}

	for _, value := range invalid {
		assert.True(t, ValidateSubjectIdentifier(value) != nil, "%q", value)
	}
}

func TestPairwiseIDRelease(t *testing.T) {
	session := &Session{ID: "s", UserName: "alice", UserEmail: "alice@example.com"}

	t.Run("requested", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat)))
		attributes := releasedAttributes(t, req, session)
		require.Len(t, attributes, 1)

		attribute := attributes[0]
		assert.Equal(t, attribute.Name, "urn:oasis:names:tc:SAML:attribute:pairwise-id")
		assert.Equal(t, attribute.NameFormat, "urn:oasis:names:tc:SAML:2.0:attrname-format:uri")
		require.Len(t, attribute.Values, 1)
		assert.Equal(t, attribute.Values[0].Type, "xs:string")

		value := attribute.Values[0].Value
		assert.NoError(t, ValidateSubjectIdentifier(value), value)

		uniqueID, scope, _ := strings.Cut(value, "@")
		assert.Equal(t, scope, "example.com")
		assert.True(t, persistentValue.MatchString(uniqueID), uniqueID)
		assert.False(t, strings.Contains(value, "alice"))

		nameID, err := pairwiseTestProvider().NameID(context.Background(), nil, persistentRequest(persistentTestSP, true), session)
		require.NoError(t, err)
		assert.Equal(t, uniqueID, nameID.Value)

		again := releasedAttributes(t, req, &Session{ID: "later", UserName: "alice"})
		require.Len(t, again, 1)
		assert.Equal(t, again[0].Values[0].Value, value)
	})

	t.Run("not requested", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		assert.Len(t, releasedAttributes(t, attributeReleaseRequest(t, test, ""), session), 0)

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(mailAttributeName, uriAttrNameFormat)))
		assert.Equal(t, attributeNames(releasedAttributes(t, req, session)), []string{mailAttributeName})
	})

	t.Run("differs for each service provider", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		wanted := service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat))

		one := releasedAttributes(t, attributeReleaseRequest(t, test, "", wanted), session)
		require.Len(t, one, 1)

		req := attributeReleaseRequest(t, test, "", wanted)
		req.serviceProviderMetadata.EntityID = persistentTestOther

		two := releasedAttributes(t, req, session)
		require.Len(t, two, 1)
		assert.True(t, one[0].Values[0].Value != two[0].Values[0].Value)
	})

	t.Run("a custom policy decides", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		var candidates []string

		test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *Session, attributes []Attribute) ([]Attribute, error) {
			candidates = attributeNames(attributes)

			return nil, nil
		})

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat)))
		assert.Len(t, releasedAttributes(t, req, session), 0)
		assert.Contains(t, candidates, PairwiseIDAttributeName)
	})

	t.Run("no scope", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = persistentTestProvider()

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat)))
		assert.Len(t, releasedAttributes(t, req, session), 0)
	})

	t.Run("default provider", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat)))
		assert.Len(t, releasedAttributes(t, req, session), 0)
	})

	t.Run("no principal", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		transient := string(TransientNameIDFormat)
		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat)))
		req.Request.NameIDPolicy = &NameIDPolicy{Format: &transient}

		assert.Len(t, releasedAttributes(t, req, &Session{ID: "s"}), 0)
	})

	t.Run("invalid scope", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider := pairwiseTestProvider()
		provider.Scope = "not a scope"
		test.Config().NameIDProvider = provider

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat)))
		assert.ErrorContains(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, session), "pairwise-id")
	})

	t.Run("managed provider derives it without the store", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider, store := managedTestProvider()
		provider.Scope = "example.com"
		provider.IgnoreAllowCreate = true
		test.Config().NameIDProvider = provider

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat)))
		transient := string(TransientNameIDFormat)
		req.Request.NameIDPolicy = &NameIDPolicy{Format: &transient}

		attributes := releasedAttributes(t, req, session)
		require.Len(t, attributes, 1)
		assert.NoError(t, ValidateSubjectIdentifier(attributes[0].Values[0].Value))
		assert.Equal(t, store.Len(), 0)
	})
}

func TestPairwiseIDProviderResult(t *testing.T) {
	session := &Session{ID: "s", UserName: "alice"}
	wanted := service(0, nil, requested(PairwiseIDAttributeName, uriAttrNameFormat))

	t.Run("valid", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseIDProviderFunc{value: "abc@example.com"}

		attributes := releasedAttributes(t, attributeReleaseRequest(t, test, "", wanted), session)
		require.Len(t, attributes, 1)
		assert.Equal(t, attributes[0].Values[0].Value, "abc@example.com")
	})

	t.Run("invalid", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseIDProviderFunc{value: "abc"}

		err := DefaultAssertionMaker{}.MakeAssertion(context.Background(), attributeReleaseRequest(t, test, "", wanted), session)
		assert.ErrorContains(t, err, "pairwise-id")
	})

	t.Run("error", func(t *testing.T) {
		boom := errors.New("boom")
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseIDProviderFunc{err: boom}

		err := DefaultAssertionMaker{}.MakeAssertion(context.Background(), attributeReleaseRequest(t, test, "", wanted), session)
		assert.True(t, errors.Is(err, boom))
	})
}

func TestSubjectIDRelease(t *testing.T) {
	wanted := service(0, nil, requested(SubjectIDAttributeName, uriAttrNameFormat))

	t.Run("valid", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		attributes := releasedAttributes(t, attributeReleaseRequest(t, test, "", wanted), &Session{ID: "s", NameID: "alice", SubjectID: "u1234@example.com"})
		require.Len(t, attributes, 1)
		assert.Equal(t, attributes[0].Name, "urn:oasis:names:tc:SAML:attribute:subject-id")
		assert.Equal(t, attributes[0].NameFormat, uriAttrNameFormat)
		require.Len(t, attributes[0].Values, 1)
		assert.Equal(t, attributes[0].Values[0].Value, "u1234@example.com")
	})

	t.Run("not requested", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		attributes := releasedAttributes(t, attributeReleaseRequest(t, test, ""), &Session{ID: "s", NameID: "alice", SubjectID: "u1234@example.com"})
		assert.Len(t, attributes, 0)
	})

	t.Run("invalid is left out", func(t *testing.T) {
		for _, value := range []string{"alice", "alice smith@example.com", "alice@example.com@example.com"} {
			test := NewIdentityProviderTest(t, applyKey)

			var logged bytes.Buffer

			test.Config().Observer = logObserver(&logged)

			attributes := releasedAttributes(t, attributeReleaseRequest(t, test, "", wanted), &Session{ID: "s", NameID: "alice", SubjectID: value})
			assert.Len(t, attributes, 0, value)
			assert.Contains(t, logged.String(), "subject-id")
			assert.False(t, strings.Contains(logged.String(), value), "the value is not logged")
		}
	})
}

func TestServeAttributeQueryPairwiseID(t *testing.T) {
	f := newQueryFixture(t)
	f.test.Config().NameIDProvider = pairwiseTestProvider()

	t.Run("requested", func(t *testing.T) {
		f.requestAttributes(requested(PairwiseIDAttributeName, uriAttrNameFormat), requested(SubjectIDAttributeName, uriAttrNameFormat))

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, StatusSuccess, "")
		require.Len(t, response.Assertions, 1)

		attributes := response.Assertions[0].AttributeStatements[0].Attributes

		pairwise := attributeNamed(attributes, PairwiseIDAttributeName)
		require.NotNil(t, pairwise)

		want, err := pairwiseTestProvider().PairwiseID(context.Background(), nil, f.test.Config().MetadataURL.String(), f.test.SP.Metadata(context.Background()), f.provider.subject)
		require.NoError(t, err)
		assert.Equal(t, queryAttributeValues(*pairwise), []string{want})

		subject := attributeNamed(attributes, SubjectIDAttributeName)
		require.NotNil(t, subject)
		assert.Equal(t, queryAttributeValues(*subject), []string{"alice@example.com"})
	})

	t.Run("not requested", func(t *testing.T) {
		f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, StatusSuccess, "")
		require.Len(t, response.Assertions, 1)
		assert.True(t, attributeNamed(response.Assertions[0].AttributeStatements[0].Attributes, PairwiseIDAttributeName) == nil)
	})
}

func persistentTestProvider() PersistentNameIDProvider {
	return PersistentNameIDProvider{Secret: persistentTestSecret}
}

func managedTestProvider() (ManagedPersistentNameIDProvider, *MemoryPersistentNameIDStore) {
	store := &MemoryPersistentNameIDStore{}

	return ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}, store
}

func persistentPolicy(allowCreate bool) *NameIDPolicy {
	format := string(PersistentNameIDFormat)

	return &NameIDPolicy{Format: &format, AllowCreate: &allowCreate}
}

func persistentTestIdentityProvider(store PersistentNameIDStore) *IdentityProvider {
	return NewIdentityProvider(&IdentityProviderStore{PersistentNameIDStore: store}, &IdentityProviderConfig{Clock: testClock{}, EntityID: persistentTestIDP})
}

func persistentRequest(serviceProvider string, allowCreate bool, store ...PersistentNameIDStore) NameIDRequest {
	var idp *IdentityProvider
	if len(store) != 0 {
		idp = persistentTestIdentityProvider(store[0])
	}

	return NameIDRequest{
		IDP:             idp,
		ServiceProvider: &EntityDescriptor{EntityID: serviceProvider},
		Format:          string(PersistentNameIDFormat),
		NameQualifier:   persistentTestIDP,
		SPNameQualifier: serviceProvider,
		AllowCreate:     allowCreate,
	}
}

func nameIDTestRequestFrom(test *IdentityProviderTest, entityID string, policy *NameIDPolicy) *IdpAuthnRequest {
	req := nameIDTestRequest(test, policy)
	req.serviceProviderMetadata.EntityID = entityID

	return req
}

type racingPersistentNameIDStore struct {
	MemoryPersistentNameIDStore

	beforeSave func()
}

func (s *racingPersistentNameIDStore) SavePersistentNameID(ctx context.Context, record PersistentNameIDRecord) error {
	if race := s.beforeSave; race != nil {
		s.beforeSave = nil

		race()
	}

	return s.MemoryPersistentNameIDStore.SavePersistentNameID(ctx, record)
}

type conflictingPersistentNameIDStore struct{ *MemoryPersistentNameIDStore }

func (conflictingPersistentNameIDStore) SavePersistentNameID(context.Context, PersistentNameIDRecord) error {
	return ErrPersistentNameIDConflict
}

type failingPersistentNameIDStore struct{ err error }

func (s failingPersistentNameIDStore) GetPersistentNameID(context.Context, string, string, string) (*PersistentNameIDRecord, error) {
	return nil, s.err
}

func (s failingPersistentNameIDStore) FindPersistentNameID(context.Context, string, string, string) (*PersistentNameIDRecord, error) {
	return nil, s.err
}

func (s failingPersistentNameIDStore) SavePersistentNameID(context.Context, PersistentNameIDRecord) error {
	return s.err
}

func managedManageNameIDTest(t *testing.T) (*IdentityProviderTest, ManagedPersistentNameIDProvider, *MemoryPersistentNameIDStore, *NameID) {
	t.Helper()

	test, _ := manageNameIDTestIDP(t)
	provider, store := managedTestProvider()
	test.Config().NameIDProvider = provider
	test.Store().PersistentNameIDStore = store

	issued, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(&Session{ID: "s", UserName: "alice"})
	require.NoError(t, err)

	return test, provider, store, issued
}

func managedMappingFixture(t *testing.T) (*nameIDMappingFixture, ManagedPersistentNameIDProvider, *NameID) {
	t.Helper()

	f := newNameIDMappingFixture(t)
	provider, store := managedTestProvider()
	f.test.Config().NameIDProvider = provider
	f.test.Store().PersistentNameIDStore = store

	issued, err := provider.NameID(context.Background(), nil, persistentRequest(spConfig(f.a).MetadataURL.String(), true, store), &Session{UserName: "alice"})
	require.NoError(t, err)

	return f, provider, issued
}

func attributeNamed(attributes []Attribute, name string) *Attribute {
	for i := range attributes {
		if attributes[i].Name == name {
			return &attributes[i]
		}
	}

	return nil
}

func pairwiseTestProvider() PersistentNameIDProvider {
	provider := persistentTestProvider()
	provider.Scope = "example.com"

	return provider
}

type pairwiseIDProviderFunc struct {
	DefaultNameIDProvider

	value string
	err   error
}

func (p pairwiseIDProviderFunc) PairwiseID(context.Context, *http.Request, string, *EntityDescriptor, *Session) (string, error) {
	return p.value, p.err
}
