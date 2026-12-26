// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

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

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestPersistentNameIDIsStableAndQualified(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	first, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(&saml.Session{ID: "one", Index: "i1", UserName: "alice", UserEmail: "alice@example.com"})
	require.NoError(t, err)

	second, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(&saml.Session{ID: "two", Index: "i2", UserName: "alice", UserEmail: "alice@example.org"})
	require.NoError(t, err)

	assert.Equal(t, first, second)
	assert.Equal(t, first.Format, string(saml.PersistentNameIDFormat))
	assert.Equal(t, first.NameQualifier, persistentTestIDP)
	assert.Equal(t, first.SPNameQualifier, persistentTestSP)
	assert.Equal(t, first.SPProvidedID, "")

	assert.True(t, persistentValue.MatchString(first.Value), first.Value)
	assert.False(t, strings.Contains(first.Value, "alice"))
}

func TestPersistentNameIDKnownAnswer(t *testing.T) {
	provider, store := managedTestProvider()
	alice := &saml.Session{UserName: "alice"}

	first, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
	require.NoError(t, err)
	assert.Equal(t, first.Value, "m7gc2dz7n2xz56d2h6dwa5oqt4exvqgayhr3ypq3roachqp3ttka")

	require.NoError(t, provider.TerminateNameID(context.Background(), nil, &ManageNameIDRequest{
		IDP:                     persistentTestIdentityProvider(store),
		serviceProviderMetadata: &saml.EntityDescriptor{EntityID: persistentTestSP},
		Request:                 saml.ManageNameIDRequest{NameID: first, Terminate: true},
	}))

	second, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
	require.NoError(t, err)
	assert.Equal(t, second.Value, "5shklk6ovey5fwl4w53cuaiq7437drgedu4blmvucdm67r3numyq")
}

func TestPersistentNameIDDiffers(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	alice := &saml.Session{ID: "s", UserName: "alice"}

	base, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
	require.NoError(t, err)

	t.Run("ForEachServiceProvider", func(t *testing.T) {
		other, err := nameIDTestRequestFrom(test, persistentTestOther, persistentPolicy(true)).resolveNameID(alice)
		require.NoError(t, err)
		assert.True(t, other.Value != base.Value)
		assert.Equal(t, other.SPNameQualifier, persistentTestOther)
	})

	t.Run("ForEachPrincipal", func(t *testing.T) {
		other, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(&saml.Session{ID: "s", UserName: "bob"})
		require.NoError(t, err)
		assert.True(t, other.Value != base.Value)
	})

	t.Run("ForEachIdentityProvider", func(t *testing.T) {
		idp := *cloneIDP(&test.IDP)
		idpConfig(&idp).EntityID = "https://login.example.com"

		req := nameIDTestRequest(test, persistentPolicy(true))
		req.IDP = &idp

		other, err := req.resolveNameID(alice)
		require.NoError(t, err)
		assert.True(t, other.Value != base.Value)
		assert.Equal(t, other.NameQualifier, "https://login.example.com")
	})

	t.Run("ForEachSecret", func(t *testing.T) {
		test.Config().NameIDProvider = PersistentNameIDProvider{Secret: []byte("another secret of thirty-two byte")}

		other, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
		require.NoError(t, err)
		assert.True(t, other.Value != base.Value)
	})

	t.Run("ForABoundaryThatMoves", func(t *testing.T) {
		provider := persistentTestProvider()

		a, err := provider.NameID(context.Background(), nil, persistentRequest("https://sp.example.com/a", true), &saml.Session{UserName: "lice"})
		require.NoError(t, err)

		b, err := provider.NameID(context.Background(), nil, persistentRequest("https://sp.example.com/", true), &saml.Session{UserName: "alice"})
		require.NoError(t, err)
		assert.True(t, a.Value != b.Value)
	})
}

func TestPersistentNameIDAffiliation(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	withAffiliation(test, func(entity *saml.EntityDescriptor) {
		entity.AffiliationDescriptor.AffiliateMembers = append(entity.AffiliationDescriptor.AffiliateMembers, persistentTestOther)
	})

	alice := &saml.Session{ID: "s", UserName: "alice"}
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

	byName, err := provider.NameID(context.Background(), nil, req, &saml.Session{UserName: "alice"})
	require.NoError(t, err)

	t.Run("TheSubjectIdentifierComesFirst", func(t *testing.T) {
		bySubject, err := provider.NameID(context.Background(), nil, req, &saml.Session{UserName: "alice", SubjectID: "u1234@example.com"})
		require.NoError(t, err)
		assert.True(t, bySubject.Value != byName.Value)

		renamed, err := provider.NameID(context.Background(), nil, req, &saml.Session{UserName: "alicia", SubjectID: "u1234@example.com"})
		require.NoError(t, err)
		assert.Equal(t, renamed.Value, bySubject.Value)
	})

	t.Run("ThePrincipalKeyComesBeforeTheSubjectIdentifier", func(t *testing.T) {
		bySubject, err := provider.NameID(context.Background(), nil, req, &saml.Session{UserName: "alice", SubjectID: "u1234@example.com"})
		require.NoError(t, err)

		byKey, err := provider.NameID(context.Background(), nil, req, &saml.Session{UserName: "alice", SubjectID: "u1234@example.com", PrincipalKey: "u1234"})
		require.NoError(t, err)
		assert.True(t, byKey.Value != bySubject.Value)
		assert.True(t, byKey.Value != byName.Value)

		rescoped, err := provider.NameID(context.Background(), nil, req, &saml.Session{UserName: "alicia", SubjectID: "u1234@example.org", PrincipalKey: "u1234"})
		require.NoError(t, err)
		assert.Equal(t, rescoped.Value, byKey.Value)

		keyOnly, err := persistentTestProvider().NameID(context.Background(), nil, req, &saml.Session{PrincipalKey: "u1234"})
		require.NoError(t, err)
		assert.Equal(t, keyOnly.Value, byKey.Value)
	})

	t.Run("Custom", func(t *testing.T) {
		provider.Principal = func(session *saml.Session) string { return session.UserEmail }

		byEmail, err := provider.NameID(context.Background(), nil, req, &saml.Session{UserName: "alice", UserEmail: "alice@example.com"})
		require.NoError(t, err)
		assert.True(t, byEmail.Value != byName.Value)
	})

	t.Run("None", func(t *testing.T) {
		_, err := persistentTestProvider().NameID(context.Background(), nil, req, &saml.Session{ID: "s", NameID: "alice", UserEmail: "alice@example.com"})
		assert.ErrorContains(t, err, "principal")
		assert.False(t, errors.Is(err, saml.ErrInvalidNameIDPolicy))
	})
}

func TestPersistentNameIDConfiguration(t *testing.T) {
	req := persistentRequest(persistentTestSP, true)
	alice := &saml.Session{UserName: "alice"}

	t.Run("ShortSecret", func(t *testing.T) {
		provider := PersistentNameIDProvider{Secret: []byte("short")}
		assert.ErrorContains(t, provider.Validate(), "Secret")

		_, err := provider.NameID(context.Background(), nil, req, alice)
		assert.ErrorContains(t, err, "Secret")
		assert.False(t, errors.Is(err, saml.ErrInvalidNameIDPolicy))
	})

	t.Run("NoNameQualifier", func(t *testing.T) {
		req := req
		req.NameQualifier = ""

		_, err := persistentTestProvider().NameID(context.Background(), nil, req, alice)
		assert.ErrorContains(t, err, "NameQualifier")
	})

	t.Run("Scope", func(t *testing.T) {
		provider := persistentTestProvider()
		assert.NoError(t, provider.Validate())

		provider.Scope = "example.com"
		assert.NoError(t, provider.Validate())

		provider.Scope = "example com"
		assert.ErrorContains(t, provider.Validate(), "Scope")
	})

	t.Run("ManagedWithoutAStore", func(t *testing.T) {
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}
		idp := persistentTestIdentityProvider(nil)

		for _, idp := range []*Provider{nil, idp} {
			req := req
			req.IDP = idp

			_, err := provider.NameID(context.Background(), nil, req, alice)
			assert.ErrorContains(t, err, "PersistentNameIDStore")
			assert.False(t, errors.Is(err, saml.ErrInvalidNameIDPolicy))
		}

		manage := &ManageNameIDRequest{
			IDP:                     idp,
			serviceProviderMetadata: &saml.EntityDescriptor{EntityID: persistentTestSP},
			Request:                 saml.ManageNameIDRequest{NameID: &saml.NameID{Value: "value"}},
		}
		assert.ErrorContains(t, provider.SetSPProvidedID(context.Background(), nil, manage, "alias"), "PersistentNameIDStore")
		assert.ErrorContains(t, provider.TerminateNameID(context.Background(), nil, manage), "PersistentNameIDStore")

		_, err := provider.SPProvidedID(context.Background(), nil, idp, persistentTestSP, &saml.NameID{NameQualifier: persistentTestIDP, Value: "value"})
		assert.ErrorContains(t, err, "PersistentNameIDStore")
	})

	t.Run("Managed", func(t *testing.T) {
		provider, _ := managedTestProvider()
		assert.NoError(t, provider.Validate())
	})
}

func TestPersistentNameIDProviderFallback(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	transient, email := string(saml.TransientNameIDFormat), string(saml.EmailAddressNameIDFormat)
	session := &saml.Session{ID: "s", UserName: "alice", NameID: "alice@example.com", NameIDFormat: email}

	t.Run("Transient", func(t *testing.T) {
		first, err := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &transient}).resolveNameID(session)
		require.NoError(t, err)
		second, err := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &transient}).resolveNameID(session)
		require.NoError(t, err)

		assert.Equal(t, first.Format, transient)
		assert.True(t, first.Value != second.Value)
	})

	t.Run("SessionFormat", func(t *testing.T) {
		nameID, err := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &email}).resolveNameID(session)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, email)
		assert.Equal(t, nameID.Value, "alice@example.com")
	})

	t.Run("OpenFormatPrefersTheMetadataOfTheServiceProvider", func(t *testing.T) {
		withSPNameIDFormats(test, saml.PersistentNameIDFormat)

		req := nameIDTestRequest(test, nil)
		req.serviceProviderMetadata.SPSSODescriptors[0].NameIDFormats = []saml.NameIDFormat{saml.PersistentNameIDFormat}

		nameID, err := req.resolveNameID(session)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, string(saml.PersistentNameIDFormat))
	})

	t.Run("UnknownFormat", func(t *testing.T) {
		kerberos := "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos"

		_, err := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &kerberos}).resolveNameID(session)
		assert.True(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "%v", err)
	})

	t.Run("PersistentSession", func(t *testing.T) {
		nameID, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(&saml.Session{
			ID: "s", UserName: "alice", NameID: "alice-everywhere", NameIDFormat: string(saml.PersistentNameIDFormat),
		})
		require.NoError(t, err)
		assert.True(t, persistentValue.MatchString(nameID.Value), nameID.Value)
	})

	t.Run("CustomFallback", func(t *testing.T) {
		provider := persistentTestProvider()
		provider.Fallback = DefaultNameIDProvider{Formats: []string{email, transient}}

		assert.Equal(t, provider.NameIDFormats(context.Background()), []string{string(saml.PersistentNameIDFormat), email, transient})
	})
}

func TestPersistentNameIDMetadata(t *testing.T) {
	persistent, transient := saml.PersistentNameIDFormat, saml.TransientNameIDFormat

	t.Run("Derived", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = persistentTestProvider()

		assert.Equal(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDFormats, []saml.NameIDFormat{persistent, transient})
	})

	t.Run("Managed", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider, test.Store().PersistentNameIDStore = managedTestProvider()

		assert.Equal(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDFormats, []saml.NameIDFormat{persistent, transient})
	})

	t.Run("NoDuplicates", func(t *testing.T) {
		provider := persistentTestProvider()
		provider.Fallback = DefaultNameIDProvider{Formats: []string{string(saml.PersistentNameIDFormat), string(saml.TransientNameIDFormat)}}

		assert.Equal(t, provider.NameIDFormats(context.Background()), []string{string(saml.PersistentNameIDFormat), string(saml.TransientNameIDFormat)})
	})
}

func TestPersistentNameIDDerivedIgnoresAllowCreate(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = persistentTestProvider()

	alice := &saml.Session{ID: "s", UserName: "alice"}
	persistent := string(saml.PersistentNameIDFormat)

	testCases := []struct {
		name string
		have *saml.NameIDPolicy
	}{
		{name: "False", have: persistentPolicy(false)},
		{name: "Absent", have: &saml.NameIDPolicy{Format: &persistent}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			nameID, err := nameIDTestRequest(test, tc.have).resolveNameID(alice)
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, persistent)
		})
	}
}

func TestManagedPersistentNameIDAllowCreate(t *testing.T) {
	alice := &saml.Session{ID: "s", UserName: "alice"}

	t.Run("RefusedUntilAllowed", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider, store := managedTestProvider()
		test.Config().NameIDProvider = provider
		test.Store().PersistentNameIDStore = store

		_, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
		assert.True(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "%v", err)
		assert.Equal(t, store.Len(), 0, "nothing is created by a refusal")

		created, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
		require.NoError(t, err)
		assert.Equal(t, store.Len(), 1)

		again, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
		require.NoError(t, err)
		assert.Equal(t, again, created)

		_, err = nameIDTestRequestFrom(test, persistentTestOther, persistentPolicy(false)).resolveNameID(alice)
		assert.True(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "%v", err)
	})

	t.Run("SameAsDerived", func(t *testing.T) {
		managed, store := managedTestProvider()

		stored, err := managed.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
		require.NoError(t, err)

		derived, err := persistentTestProvider().NameID(context.Background(), nil, persistentRequest(persistentTestSP, true), alice)
		require.NoError(t, err)
		assert.Equal(t, stored, derived)
	})

	t.Run("OpenFormatFallsBackToTransient", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider, test.Store().PersistentNameIDStore = managedTestProvider()

		req := nameIDTestRequest(test, nil)
		req.serviceProviderMetadata.SPSSODescriptors[0].NameIDFormats = []saml.NameIDFormat{saml.PersistentNameIDFormat}

		nameID, err := req.resolveNameID(alice)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, string(saml.TransientNameIDFormat))
	})

	t.Run("Ignored", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider, store := managedTestProvider()
		provider.IgnoreAllowCreate = true
		test.Config().NameIDProvider = provider
		test.Store().PersistentNameIDStore = store

		nameID, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, string(saml.PersistentNameIDFormat))
		assert.Equal(t, store.Len(), 1)
	})

	t.Run("StoredValueSurvivesAnotherSecret", func(t *testing.T) {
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

	t.Run("StoreFailure", func(t *testing.T) {
		boom := errors.New("boom")
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}
		store := failingPersistentNameIDStore{boom}

		_, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), alice)
		assert.True(t, errors.Is(err, boom))
		assert.False(t, errors.Is(err, saml.ErrInvalidNameIDPolicy))
	})
}

func TestManagedPersistentNameIDLookupNameID(t *testing.T) {
	alice := &saml.Session{ID: "s", UserName: "alice"}
	ctx := context.Background()

	t.Run("DerivedWhenNoneIsStored", func(t *testing.T) {
		provider, store := managedTestProvider()

		nameID, stored, err := provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", alice)
		require.NoError(t, err)
		assert.False(t, stored)
		assert.Equal(t, store.Len(), 0)

		derived, err := persistentTestProvider().NameID(ctx, nil, persistentRequest(persistentTestSP, true), alice)
		require.NoError(t, err)
		assert.Equal(t, nameID, derived)
	})

	t.Run("Stored", func(t *testing.T) {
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

	t.Run("AliasOfAMemberOfAnAffiliation", func(t *testing.T) {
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

	t.Run("SameAsIssued", func(t *testing.T) {
		provider, store := managedTestProvider()

		issued, err := provider.NameID(ctx, nil, persistentRequest(persistentTestSP, true, store), alice)
		require.NoError(t, err)

		nameID, stored, err := provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", alice)
		require.NoError(t, err)
		assert.True(t, stored)
		assert.Equal(t, nameID, issued)
	})

	t.Run("Terminated", func(t *testing.T) {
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

	t.Run("Errors", func(t *testing.T) {
		provider, store := managedTestProvider()
		boom := errors.New("boom")

		_, _, err := provider.LookupNameID(ctx, failingPersistentNameIDStore{boom}, persistentTestIDP, persistentTestSP, "", alice)
		assert.True(t, errors.Is(err, boom))

		_, _, err = provider.LookupNameID(ctx, nil, persistentTestIDP, persistentTestSP, "", alice)
		assert.ErrorContains(t, err, "PersistentNameIDStore")

		_, _, err = provider.LookupNameID(ctx, store, persistentTestIDP, persistentTestSP, "", &saml.Session{ID: "s"})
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

	testCases := []struct {
		name     string
		have     uint64
		expected bool
	}{
		{"NewWithoutRevision", 0, true},
		{"NewWithALaterRevision", 2, true},
		{"New", 1, false},
		{"NewAgain", 1, true},
		{"SkippedRevision", 3, true},
		{"NextRevision", 2, false},
		{"EarlierRevision", 1, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			record.Revision = tc.have
			err := store.SavePersistentNameID(context.Background(), record)
			assert.Equal(t, tc.expected, errors.Is(err, saml.ErrPersistentNameIDConflict), "revision %d: %v", tc.have, err)
		})
	}

	got, err := store.GetPersistentNameID(context.Background(), "idp", "sp", "alice")
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Revision)
}

func TestManagedPersistentNameIDConcurrentChanges(t *testing.T) {
	setup := func(t *testing.T) (ManagedPersistentNameIDProvider, *racingPersistentNameIDStore, *ManageNameIDRequest) {
		store := &racingPersistentNameIDStore{}
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}

		nameID, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), &saml.Session{NameID: "alice", UserName: "alice"})
		require.NoError(t, err)

		return provider, store, &ManageNameIDRequest{
			IDP:                     persistentTestIdentityProvider(store),
			serviceProviderMetadata: &saml.EntityDescriptor{EntityID: persistentTestSP},
			Request:                 saml.ManageNameIDRequest{NameID: nameID},
		}
	}

	stored := func(t *testing.T, store *racingPersistentNameIDStore, req *ManageNameIDRequest) *PersistentNameIDRecord {
		record, err := store.FindPersistentNameID(context.Background(), req.Request.NameID.NameQualifier, persistentTestSP, req.Request.NameID.Value)
		require.NoError(t, err)

		return record
	}

	t.Run("AnAliasDoesNotUndoATermination", func(t *testing.T) {
		provider, store, req := setup(t)
		store.beforeSave = func() { require.NoError(t, provider.TerminateNameID(context.Background(), nil, req)) }

		assert.ErrorIs(t, provider.SetSPProvidedID(context.Background(), nil, req, "alias"), saml.ErrUnknownPrincipal)
		assert.True(t, stored(t, store, req).Terminated)
	})

	t.Run("ATerminationIsRepeatedAfterAnAlias", func(t *testing.T) {
		provider, store, req := setup(t)
		store.beforeSave = func() { require.NoError(t, provider.SetSPProvidedID(context.Background(), nil, req, "alias")) }

		require.NoError(t, provider.TerminateNameID(context.Background(), nil, req))

		record := stored(t, store, req)
		assert.True(t, record.Terminated)
		assert.Empty(t, record.SPProvidedIDs)
	})

	t.Run("TwoFirstLoginsGetOneIdentifier", func(t *testing.T) {
		store := &racingPersistentNameIDStore{}
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}
		other := provider
		other.Secret = bytes.Repeat([]byte("x"), len(provider.Secret))

		login := func(p ManagedPersistentNameIDProvider) *saml.NameID {
			nameID, err := p.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), &saml.Session{NameID: "alice", UserName: "alice"})
			require.NoError(t, err)

			return nameID
		}

		var first *saml.NameID

		store.beforeSave = func() { first = login(other) }
		second := login(provider)

		require.NotNil(t, first)
		assert.Equal(t, first, second)
	})

	t.Run("GivesUp", func(t *testing.T) {
		provider := ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}
		store := conflictingPersistentNameIDStore{&MemoryPersistentNameIDStore{}}

		_, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestSP, true, store), &saml.Session{NameID: "alice", UserName: "alice"})
		assert.ErrorIs(t, err, saml.ErrPersistentNameIDConflict)
	})
}

func TestPersistentNameIDEncrypted(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	test.Config().NameIDProvider = persistentTestProvider()

	withSPNameIDFormats(test, saml.PersistentNameIDFormat)
	req.serviceProviderMetadata.SPSSODescriptors[0].NameIDFormats = []saml.NameIDFormat{saml.PersistentNameIDFormat}
	requestEncryptedID(req)

	body := respond(t, req)

	want, err := persistentTestProvider().NameID(context.Background(), nil, persistentRequest(persistentTestSP, true), encryptedPartsSession)
	require.NoError(t, err)

	sent := sentAssertionElement(t, test, body)
	assert.Nil(t, sent.FindElement("./Subject/NameID"))
	assert.NotNil(t, sent.FindElement("./Subject/EncryptedID"))
	assert.False(t, strings.Contains(samlcore.ElementToString(sent.FindElement("./Subject")), want.Value))

	assertion, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, err)
	require.True(t, assertion.Assertion().Subject != nil && assertion.Assertion().Subject.NameID != nil)
	assert.Equal(t, *assertion.Assertion().Subject.NameID, *want)
}

func TestPersistentNameIDLogoutMatchesSession(t *testing.T) {
	session := &saml.Session{ID: "s", Index: "i1", UserName: "alice"}
	test, provider, capture := newParticipantTest(t, session)
	test.Config().NameIDProvider = persistentTestProvider()

	w := serveParticipantSSO(t, test, persistentPolicy(true))
	require.Equal(t, w.Code, http.StatusOK, w.Body.String())
	require.Len(t, provider.added, 1)

	asserted := *capture.assertion.Subject.NameID
	assert.Equal(t, asserted.Format, string(saml.PersistentNameIDFormat))
	assert.Equal(t, provider.added[0].participant.NameID, asserted)

	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil)
	logout := func(nameID saml.NameID) error {
		req := &LogoutRequest{IDP: &test.IDP, serviceProviderMetadata: test.SP.Metadata(context.Background()), Request: saml.LogoutRequest{NameID: &nameID}}

		return req.MatchesSession(r, session)
	}

	assert.NoError(t, logout(asserted))

	later := &saml.Session{ID: "later", Index: "i2", UserName: "alice"}
	provider.GetSessionFunc = func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return later }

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

			result := send(t, test, manageNameIDOptions{mutate: func(request *saml.ManageNameIDRequest) { request.NameID = issued }})
			require.True(t, result.Response != nil, "HTTP status %d", result.Code)
			checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

			again, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(&saml.Session{ID: "s2", UserName: "alice"})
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
			assert.True(t, err == nil || errors.Is(err, saml.ErrUnknownPrincipal), "%v", err)
			assert.Equal(t, alias, "")
		})
	}
}

func TestManagedPersistentNameIDTerminate(t *testing.T) {
	test, provider, _, issued := managedManageNameIDTest(t)
	send := manageNameIDBindings["SOAP"]
	alice := &saml.Session{ID: "s2", UserName: "alice"}

	result := send(t, test, manageNameIDOptions{mutate: func(request *saml.ManageNameIDRequest) { request.NameID = issued }})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

	terminate := func(request *saml.ManageNameIDRequest) {
		request.NameID, request.NewID, request.Terminate = issued, "", true
	}

	result = send(t, test, manageNameIDOptions{mutate: terminate})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

	alias, err := provider.SPProvidedID(context.Background(), nil, &test.IDP, persistentTestSP, issued)
	assert.True(t, err == nil || errors.Is(err, saml.ErrUnknownPrincipal), "%v", err)
	assert.Equal(t, alias, "")

	result = send(t, test, manageNameIDOptions{mutate: terminate})
	checkStatus(t, result.Response.Status, saml.StatusRequester, saml.StatusUnknownPrincipal)

	_, err = nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
	assert.True(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "%v", err)

	replacement, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(alice)
	require.NoError(t, err)
	assert.True(t, replacement.Value != issued.Value)
	assert.True(t, persistentValue.MatchString(replacement.Value), replacement.Value)
	assert.Equal(t, replacement.SPProvidedID, "")

	again, err := nameIDTestRequest(test, persistentPolicy(false)).resolveNameID(alice)
	require.NoError(t, err)
	assert.Equal(t, again, replacement)

	result = send(t, test, manageNameIDOptions{mutate: func(request *saml.ManageNameIDRequest) { request.NameID = replacement }})
	checkStatus(t, result.Response.Status, saml.StatusSuccess, "")
}

func TestManagedPersistentNameIDManagementUnknown(t *testing.T) {
	testCases := []struct {
		name string
		have func(*saml.NameID)
	}{
		{name: "NeverIssued", have: func(n *saml.NameID) { n.Value = strings.Repeat("a", 52) }},
		{name: "EmailFormat", have: func(n *saml.NameID) { n.Format = string(saml.EmailAddressNameIDFormat) }},
		{name: "OfAnotherPrincipal", have: func(n *saml.NameID) { n.Value = "p-alice" }},
		{name: "SPNameQualifierGone", have: func(n *saml.NameID) { n.SPNameQualifier = "" }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _, store, issued := managedManageNameIDTest(t)

			nameID := *issued
			tc.have(&nameID)

			result := manageNameIDBindings["SOAP"](t, test, manageNameIDOptions{mutate: func(request *saml.ManageNameIDRequest) { request.NameID = &nameID }})

			if tc.name == "SPNameQualifierGone" {
				checkStatus(t, result.Response.Status, saml.StatusSuccess, "")
			} else {
				checkStatus(t, result.Response.Status, saml.StatusRequester, saml.StatusUnknownPrincipal)
			}

			assert.Equal(t, store.Len(), 1)
		})
	}

	t.Run("OfAnotherServiceProvider", func(t *testing.T) {
		test, provider, store, _ := managedManageNameIDTest(t)

		other, err := provider.NameID(context.Background(), nil, persistentRequest(persistentTestOther, true, store), &saml.Session{UserName: "alice"})
		require.NoError(t, err)

		other.SPNameQualifier = persistentTestSP

		result := manageNameIDBindings["SOAP"](t, test, manageNameIDOptions{mutate: func(request *saml.ManageNameIDRequest) { request.NameID = other }})
		checkStatus(t, result.Response.Status, saml.StatusRequester, saml.StatusUnknownPrincipal)
		assert.Equal(t, store.Len(), 2)
	})
}

func TestManagedPersistentNameIDManagementAffiliation(t *testing.T) {
	provider, store := managedTestProvider()
	alice := &saml.Session{UserName: "alice"}

	idp := persistentTestIdentityProvider(store)

	request := func(serviceProvider string) NameIDRequest {
		req := persistentRequest(serviceProvider, true, store)
		req.SPNameQualifier = testAffiliationID

		return req
	}

	manage := func(serviceProvider string, nameID *saml.NameID, terminate bool) *ManageNameIDRequest {
		return &ManageNameIDRequest{
			IDP:                     idp,
			serviceProviderMetadata: &saml.EntityDescriptor{EntityID: serviceProvider},
			Request:                 saml.ManageNameIDRequest{NameID: nameID, Terminate: terminate},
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

	t.Run("CreatesTheIdentifierOfTheTargetWhenAllowed", func(t *testing.T) {
		f, provider, issued := managedMappingFixture(t)

		result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
			request.NameID = issued
		}})
		result.checkNoIdentifier(t, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)

		result = f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
			request.NameID = issued
			request.NameIDPolicy = &saml.NameIDPolicy{SPNameQualifier: target(f), AllowCreate: &allow}
		}})
		checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

		mapped, err := f.b.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
		require.NoError(t, err)

		want, err := provider.NameID(context.Background(), nil, persistentRequest(spConfig(f.b).MetadataURL.String(), false, f.test.Store().PersistentNameIDStore), &saml.Session{UserName: "alice"})
		require.NoError(t, err)
		assert.Equal(t, mapped, want)
		assert.True(t, mapped.Value != issued.Value)

		require.NoError(t, provider.SetSPProvidedID(context.Background(), nil, &ManageNameIDRequest{
			IDP:                     &f.test.IDP,
			serviceProviderMetadata: f.b.Metadata(context.Background()),
			Request:                 saml.ManageNameIDRequest{NameID: mapped},
		}, "b-alias"))

		result = f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) { request.NameID = issued }})
		checkStatus(t, result.Response.Status, saml.StatusSuccess, "")

		mapped, err = f.b.DecryptNameID(context.Background(), reparse(t, result.Element.FindElement("./EncryptedID")))
		require.NoError(t, err)
		assert.Equal(t, mapped.Value, want.Value)
		assert.Equal(t, mapped.SPProvidedID, "b-alias")
	})

	t.Run("UnknownPrincipal", func(t *testing.T) {
		f, _, issued := managedMappingFixture(t)

		testCases := []struct {
			name string
			have func(*saml.NameID)
		}{
			{name: "NeverIssued", have: func(n *saml.NameID) { n.Value = strings.Repeat("a", 52) }},
			{name: "Transient", have: func(n *saml.NameID) { n.Format = string(saml.TransientNameIDFormat) }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				nameID := *issued
				tc.have(&nameID)

				result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
					request.NameID = &nameID
					request.NameIDPolicy = &saml.NameIDPolicy{SPNameQualifier: target(f), AllowCreate: &allow}
				}})
				result.checkNoIdentifier(t, saml.StatusRequester, saml.StatusUnknownPrincipal)
			})
		}
	})

	t.Run("Terminated", func(t *testing.T) {
		f, provider, issued := managedMappingFixture(t)

		require.NoError(t, provider.TerminateNameID(context.Background(), nil, &ManageNameIDRequest{
			IDP:                     &f.test.IDP,
			serviceProviderMetadata: f.a.Metadata(context.Background()),
			Request:                 saml.ManageNameIDRequest{NameID: issued, Terminate: true},
		}))

		result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
			request.NameID = issued
			request.NameIDPolicy = &saml.NameIDPolicy{SPNameQualifier: target(f), AllowCreate: &allow}
		}})
		result.checkNoIdentifier(t, saml.StatusRequester, saml.StatusUnknownPrincipal)
	})

	t.Run("AnotherFormat", func(t *testing.T) {
		f, _, issued := managedMappingFixture(t)
		email := string(saml.EmailAddressNameIDFormat)

		result := f.send(t, nameIDMappingOptions{mutate: func(request *saml.NameIDMappingRequest) {
			request.NameID = issued
			request.NameIDPolicy = &saml.NameIDPolicy{SPNameQualifier: target(f), AllowCreate: &allow, Format: &email}
		}})
		result.checkNoIdentifier(t, saml.StatusRequester, saml.StatusInvalidNameIDPolicy)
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
	session := &saml.Session{ID: "s", UserName: "alice", UserEmail: "alice@example.com"}

	t.Run("Requested", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat)))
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

		again := releasedAttributes(t, req, &saml.Session{ID: "later", UserName: "alice"})
		require.Len(t, again, 1)
		assert.Equal(t, again[0].Values[0].Value, value)
	})

	t.Run("NotRequested", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		assert.Len(t, releasedAttributes(t, attributeReleaseRequest(t, test, ""), session), 0)

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(mailAttributeName, uriAttrNameFormat)))
		assert.Equal(t, attributeNames(releasedAttributes(t, req, session)), []string{mailAttributeName})
	})

	t.Run("DiffersForEachServiceProvider", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		wanted := service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat))

		one := releasedAttributes(t, attributeReleaseRequest(t, test, "", wanted), session)
		require.Len(t, one, 1)

		req := attributeReleaseRequest(t, test, "", wanted)
		req.serviceProviderMetadata.EntityID = persistentTestOther

		two := releasedAttributes(t, req, session)
		require.Len(t, two, 1)
		assert.True(t, one[0].Values[0].Value != two[0].Values[0].Value)
	})

	t.Run("ACustomPolicyDecides", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		var candidates []string

		test.Config().AttributeReleasePolicy = attributeReleasePolicyFunc(func(_ AttributeReleaseRequest, _ *saml.Session, attributes []saml.Attribute) ([]saml.Attribute, error) {
			candidates = attributeNames(attributes)

			return nil, nil
		})

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat)))
		assert.Len(t, releasedAttributes(t, req, session), 0)
		assert.Contains(t, candidates, saml.PairwiseIDAttributeName)
	})

	t.Run("NoScope", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = persistentTestProvider()

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat)))
		assert.Len(t, releasedAttributes(t, req, session), 0)
	})

	t.Run("DefaultProvider", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat)))
		assert.Len(t, releasedAttributes(t, req, session), 0)
	})

	t.Run("NoPrincipal", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseTestProvider()

		transient := string(saml.TransientNameIDFormat)
		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat)))
		req.Request.NameIDPolicy = &saml.NameIDPolicy{Format: &transient}

		assert.Len(t, releasedAttributes(t, req, &saml.Session{ID: "s"}), 0)
	})

	t.Run("InvalidScope", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider := pairwiseTestProvider()
		provider.Scope = "not a scope"
		test.Config().NameIDProvider = provider

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat)))
		assert.ErrorContains(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, session), "pairwise-id")
	})

	t.Run("ManagedProviderDerivesItWithoutTheStore", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider, store := managedTestProvider()
		provider.Scope = "example.com"
		provider.IgnoreAllowCreate = true
		test.Config().NameIDProvider = provider

		req := attributeReleaseRequest(t, test, "", service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat)))
		transient := string(saml.TransientNameIDFormat)
		req.Request.NameIDPolicy = &saml.NameIDPolicy{Format: &transient}

		attributes := releasedAttributes(t, req, session)
		require.Len(t, attributes, 1)
		assert.NoError(t, ValidateSubjectIdentifier(attributes[0].Values[0].Value))
		assert.Equal(t, store.Len(), 0)
	})
}

func TestPairwiseIDProviderResult(t *testing.T) {
	session := &saml.Session{ID: "s", UserName: "alice"}
	wanted := service(0, nil, requested(saml.PairwiseIDAttributeName, uriAttrNameFormat))

	t.Run("Valid", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseIDProviderFunc{value: "abc@example.com"}

		attributes := releasedAttributes(t, attributeReleaseRequest(t, test, "", wanted), session)
		require.Len(t, attributes, 1)
		assert.Equal(t, attributes[0].Values[0].Value, "abc@example.com")
	})

	t.Run("Invalid", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseIDProviderFunc{value: "abc"}

		err := DefaultAssertionMaker{}.MakeAssertion(context.Background(), attributeReleaseRequest(t, test, "", wanted), session)
		assert.ErrorContains(t, err, "pairwise-id")
	})

	t.Run("Error", func(t *testing.T) {
		boom := errors.New("boom")
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = pairwiseIDProviderFunc{err: boom}

		err := DefaultAssertionMaker{}.MakeAssertion(context.Background(), attributeReleaseRequest(t, test, "", wanted), session)
		assert.True(t, errors.Is(err, boom))
	})
}

func TestSubjectIDRelease(t *testing.T) {
	wanted := service(0, nil, requested(saml.SubjectIDAttributeName, uriAttrNameFormat))

	t.Run("Valid", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		attributes := releasedAttributes(t, attributeReleaseRequest(t, test, "", wanted), &saml.Session{ID: "s", NameID: "alice", SubjectID: "u1234@example.com"})
		require.Len(t, attributes, 1)
		assert.Equal(t, attributes[0].Name, "urn:oasis:names:tc:SAML:attribute:subject-id")
		assert.Equal(t, attributes[0].NameFormat, uriAttrNameFormat)
		require.Len(t, attributes[0].Values, 1)
		assert.Equal(t, attributes[0].Values[0].Value, "u1234@example.com")
	})

	t.Run("NotRequested", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		attributes := releasedAttributes(t, attributeReleaseRequest(t, test, ""), &saml.Session{ID: "s", NameID: "alice", SubjectID: "u1234@example.com"})
		assert.Len(t, attributes, 0)
	})

	t.Run("InvalidIsLeftOut", func(t *testing.T) {
		for _, value := range []string{"alice", "alice smith@example.com", "alice@example.com@example.com"} {
			test := NewIdentityProviderTest(t, applyKey)

			var logged bytes.Buffer

			test.Config().Observer = logObserver(&logged)

			attributes := releasedAttributes(t, attributeReleaseRequest(t, test, "", wanted), &saml.Session{ID: "s", NameID: "alice", SubjectID: value})
			assert.Len(t, attributes, 0, value)
			assert.Contains(t, logged.String(), "subject-id")
			assert.False(t, strings.Contains(logged.String(), value), "the value is not logged")
		}
	})
}

func TestServeAttributeQueryPairwiseID(t *testing.T) {
	f := newQueryFixture(t)
	f.test.Config().NameIDProvider = pairwiseTestProvider()

	t.Run("Requested", func(t *testing.T) {
		f.requestAttributes(requested(saml.PairwiseIDAttributeName, uriAttrNameFormat), requested(saml.SubjectIDAttributeName, uriAttrNameFormat))

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		require.Len(t, response.Assertions, 1)

		attributes := response.Assertions[0].AttributeStatements[0].Attributes

		pairwise := attributeNamed(attributes, saml.PairwiseIDAttributeName)
		require.NotNil(t, pairwise)

		want, err := pairwiseTestProvider().PairwiseID(context.Background(), nil, f.test.Config().MetadataURL.String(), f.test.SP.Metadata(context.Background()), f.provider.subject)
		require.NoError(t, err)
		assert.Equal(t, queryAttributeValues(*pairwise), []string{want})

		subject := attributeNamed(attributes, saml.SubjectIDAttributeName)
		require.NotNil(t, subject)
		assert.Equal(t, queryAttributeValues(*subject), []string{"alice@example.com"})
	})

	t.Run("NotRequested", func(t *testing.T) {
		f.requestAttributes(requested(mailAttributeName, uriAttrNameFormat))

		response := f.queryAttributes(t, f.attributeQuery())
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		require.Len(t, response.Assertions, 1)
		assert.True(t, attributeNamed(response.Assertions[0].AttributeStatements[0].Attributes, saml.PairwiseIDAttributeName) == nil)
	})
}

func persistentTestProvider() PersistentNameIDProvider {
	return PersistentNameIDProvider{Secret: persistentTestSecret}
}

func managedTestProvider() (ManagedPersistentNameIDProvider, *MemoryPersistentNameIDStore) {
	store := &MemoryPersistentNameIDStore{}

	return ManagedPersistentNameIDProvider{PersistentNameIDProvider: persistentTestProvider()}, store
}

func persistentPolicy(allowCreate bool) *saml.NameIDPolicy {
	format := string(saml.PersistentNameIDFormat)

	return &saml.NameIDPolicy{Format: &format, AllowCreate: &allowCreate}
}

func persistentTestIdentityProvider(store PersistentNameIDStore) *Provider {
	return New(&Store{PersistentNameIDStore: store}, &Config{Clock: testClock{}, EntityID: persistentTestIDP})
}

func persistentRequest(serviceProvider string, allowCreate bool, store ...PersistentNameIDStore) NameIDRequest {
	var idp *Provider
	if len(store) != 0 {
		idp = persistentTestIdentityProvider(store[0])
	}

	return NameIDRequest{
		IDP:             idp,
		ServiceProvider: &saml.EntityDescriptor{EntityID: serviceProvider},
		Format:          string(saml.PersistentNameIDFormat),
		NameQualifier:   persistentTestIDP,
		SPNameQualifier: serviceProvider,
		AllowCreate:     allowCreate,
	}
}

func nameIDTestRequestFrom(test *IdentityProviderTest, entityID string, policy *saml.NameIDPolicy) *AuthnRequest {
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
	return saml.ErrPersistentNameIDConflict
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

func managedManageNameIDTest(t *testing.T) (*IdentityProviderTest, ManagedPersistentNameIDProvider, *MemoryPersistentNameIDStore, *saml.NameID) {
	t.Helper()

	test, _ := manageNameIDTestIDP(t)
	provider, store := managedTestProvider()
	test.Config().NameIDProvider = provider
	test.Store().PersistentNameIDStore = store

	issued, err := nameIDTestRequest(test, persistentPolicy(true)).resolveNameID(&saml.Session{ID: "s", UserName: "alice"})
	require.NoError(t, err)

	return test, provider, store, issued
}

func managedMappingFixture(t *testing.T) (*nameIDMappingFixture, ManagedPersistentNameIDProvider, *saml.NameID) {
	t.Helper()

	f := newNameIDMappingFixture(t)
	provider, store := managedTestProvider()
	f.test.Config().NameIDProvider = provider
	f.test.Store().PersistentNameIDStore = store

	issued, err := provider.NameID(context.Background(), nil, persistentRequest(spConfig(f.a).MetadataURL.String(), true, store), &saml.Session{UserName: "alice"})
	require.NoError(t, err)

	return f, provider, issued
}

func attributeNamed(attributes []saml.Attribute, name string) *saml.Attribute {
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

func (p pairwiseIDProviderFunc) PairwiseID(context.Context, *http.Request, string, *saml.EntityDescriptor, *saml.Session) (string, error) {
	return p.value, p.err
}
