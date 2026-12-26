// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultNameIDProviderTransientIsRandom(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	transient := string(TransientNameIDFormat)
	req := nameIDTestRequest(test, &NameIDPolicy{Format: &transient})
	session := &Session{ID: "s", NameID: "alice"}

	first, err := req.resolveNameID(session)
	require.NoError(t, err)
	second, err := req.resolveNameID(session)
	require.NoError(t, err)

	for _, nameID := range []*NameID{first, second} {
		value, err := base64.RawURLEncoding.DecodeString(nameID.Value)
		require.NoError(t, err)

		// SAMLCore §1.3.4.
		assert.Len(t, value, 20)
		assert.True(t, nameID.Value != session.NameID)
		assert.Equal(t, nameID.Format, transient)
		assert.Equal(t, nameID.NameQualifier, "https://idp.example.com/saml/metadata")
		assert.Equal(t, nameID.SPNameQualifier, "https://sp.example.com/saml2/metadata")
	}

	assert.True(t, first.Value != second.Value)
}

func TestDefaultNameIDProviderSessionFormat(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	email := string(EmailAddressNameIDFormat)
	req := nameIDTestRequest(test, &NameIDPolicy{Format: &email})

	nameID, err := req.resolveNameID(&Session{ID: "s", NameID: "alice@example.com", NameIDFormat: email})
	require.NoError(t, err)
	assert.Equal(t, nameID, &NameID{
		Format:          email,
		NameQualifier:   "https://idp.example.com/saml/metadata",
		SPNameQualifier: "https://sp.example.com/saml2/metadata",
		Value:           "alice@example.com",
	})
}

func TestResolveNameIDEntityHasNoQualifiers(t *testing.T) {
	entity := string(EntityNameIDFormat)
	want := &NameID{Format: entity, Value: "https://principal.example.com"}

	t.Run("session format", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := nameIDTestRequest(test, &NameIDPolicy{Format: &entity})

		nameID, err := req.resolveNameID(&Session{ID: "s", NameID: want.Value, NameIDFormat: entity})
		require.NoError(t, err)
		assert.Equal(t, nameID, want)
	})

	t.Run("provider sets qualifiers", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = nameIDProviderFunc{
			formats: []string{entity},
			f: func(*http.Request, NameIDRequest, *Session) (*NameID, error) {
				return &NameID{
					Format: entity, Value: want.Value,
					NameQualifier: "https://idp.example.com/saml/metadata", SPNameQualifier: "https://sp.example.com/saml2/metadata", SPProvidedID: "x",
				}, nil
			},
		}
		req := nameIDTestRequest(test, &NameIDPolicy{Format: &entity})

		nameID, err := req.resolveNameID(&Session{ID: "s", NameID: "alice"})
		require.NoError(t, err)
		assert.Equal(t, nameID, want)
	})
}

func TestDefaultNameIDProviderRefusesPersistent(t *testing.T) {
	persistent := string(PersistentNameIDFormat)
	session := &Session{ID: "s", NameID: "alice@example.com", NameIDFormat: persistent}

	t.Run("requested", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := nameIDTestRequest(test, &NameIDPolicy{Format: &persistent})

		_, err := req.resolveNameID(session)
		assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "error: %v", err)
	})

	t.Run("open format falls back to transient", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := nameIDTestRequest(test, nil)

		nameID, err := req.resolveNameID(session)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, string(TransientNameIDFormat))
		assert.True(t, nameID.Value != session.NameID)
	})
}

func TestResolveNameIDSessionWithoutNameID(t *testing.T) {
	transient, email := string(TransientNameIDFormat), string(EmailAddressNameIDFormat)

	t.Run("transient", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		nameID, err := nameIDTestRequest(test, &NameIDPolicy{Format: &transient}).resolveNameID(&Session{ID: "s"})
		require.NoError(t, err)
		assert.True(t, nameID.Value != "")
	})

	t.Run("session format", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		_, err := nameIDTestRequest(test, nil).resolveNameID(&Session{ID: "s", NameIDFormat: email})
		assert.ErrorContains(t, err, "no NameID")

		assert.False(t, errors.Is(err, ErrInvalidNameIDPolicy), "error: %v", err)
	})

	t.Run("provider returns an empty value", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = nameIDProviderFunc{
			formats: []string{transient},
			f: func(*http.Request, NameIDRequest, *Session) (*NameID, error) {
				return &NameID{}, nil
			},
		}

		_, err := nameIDTestRequest(test, &NameIDPolicy{Format: &transient}).resolveNameID(&Session{ID: "s", NameID: "alice"})
		assert.ErrorContains(t, err, "returned no NameID")
	})
}

func TestDefaultNameIDProviderRefusesOtherFormat(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil)
	req := NameIDRequest{Format: string(PersistentNameIDFormat), SPNameQualifier: "https://sp.example.com/saml2/metadata"}

	nameID, err := DefaultNameIDProvider{}.NameID(context.Background(), r, req, &Session{ID: "s", NameID: "alice@example.com", NameIDFormat: string(EmailAddressNameIDFormat)})
	assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "%v", err)
	assert.Nil(t, nameID)
}

func TestDefaultNameIDProviderFormats(t *testing.T) {
	assert.Equal(t, DefaultNameIDProvider{}.NameIDFormats(context.Background()), []string{string(TransientNameIDFormat)})

	formats := []string{string(EmailAddressNameIDFormat), string(TransientNameIDFormat)}
	assert.Equal(t, DefaultNameIDProvider{Formats: formats}.NameIDFormats(context.Background()), formats)
}

func TestResolveNameID(t *testing.T) {
	transient := string(TransientNameIDFormat)
	email := string(EmailAddressNameIDFormat)
	persistent := string(PersistentNameIDFormat)
	encrypted := encryptedNameIDFormat
	requester := "https://sp.example.com/saml2/metadata"
	affiliation := testAffiliationID
	other := "https://other.example.com/affiliation"

	emailSession := &Session{ID: "s", NameID: "alice@example.com", NameIDFormat: email}
	plainSession := &Session{ID: "s", NameID: "alice"}

	type expected struct {
		invalid         bool
		format          string
		value           string
		spNameQualifier string
	}

	for name, tc := range map[string]struct {
		setup    func(*IdentityProviderTest)
		session  *Session
		policy   *NameIDPolicy
		expected expected
	}{
		"no policy": {
			session:  plainSession,
			expected: expected{format: transient, spNameQualifier: requester},
		},
		"explicit email, session email": {
			session:  emailSession,
			policy:   &NameIDPolicy{Format: &email},
			expected: expected{format: email, value: "alice@example.com", spNameQualifier: requester},
		},
		"explicit persistent, session email": {
			session:  emailSession,
			policy:   &NameIDPolicy{Format: &persistent},
			expected: expected{invalid: true},
		},
		"encrypted asks for no particular format": {
			session:  plainSession,
			policy:   &NameIDPolicy{Format: &encrypted},
			expected: expected{format: transient, spNameQualifier: requester},
		},
		"encrypted uses the formats of the SP metadata": {
			setup: func(test *IdentityProviderTest) {
				withSPNameIDFormats(test, EmailAddressNameIDFormat)
				test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{email, transient}}
			},
			session:  emailSession,
			policy:   &NameIDPolicy{Format: &encrypted},
			expected: expected{format: email, value: "alice@example.com", spNameQualifier: requester},
		},
		"open format, SP metadata lists email": {
			setup: func(test *IdentityProviderTest) {
				withSPNameIDFormats(test, EmailAddressNameIDFormat)
				test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{email, transient}}
			},
			session:  emailSession,
			expected: expected{format: email, value: "alice@example.com", spNameQualifier: requester},
		},
		"SPNameQualifier is the SP entity ID": {
			session:  plainSession,
			policy:   &NameIDPolicy{SPNameQualifier: &requester},
			expected: expected{format: transient, spNameQualifier: requester},
		},
		"affiliation member": {
			setup:    func(test *IdentityProviderTest) { withAffiliation(test, nil) },
			session:  plainSession,
			policy:   &NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{format: transient, spNameQualifier: affiliation},
		},
		"not a member": {
			setup: func(test *IdentityProviderTest) {
				inner := test.Store().ServiceProviderProvider
				test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
					GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (RegisteredServiceProvider, error) {
						if serviceProviderID == other {
							return &EntityDescriptor{
								EntityID:              other,
								AffiliationDescriptor: &AffiliationDescriptor{AffiliateMembers: []string{"https://another.example.com"}},
							}, nil
						}

						return inner.GetServiceProvider(ctx, serviceProviderID)
					},
				}
			},
			session:  plainSession,
			policy:   &NameIDPolicy{SPNameQualifier: &other},
			expected: expected{invalid: true},
		},
		"expired affiliation": {
			setup: func(test *IdentityProviderTest) {
				withAffiliation(test, func(entity *EntityDescriptor) { entity.ValidUntil = RelaxedTime{Time: testNow().Add(-time.Hour)} })
			},
			session:  plainSession,
			policy:   &NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{invalid: true},
		},
		"expired affiliation descriptor": {
			setup: func(test *IdentityProviderTest) {
				withAffiliation(test, func(entity *EntityDescriptor) {
					expired := RelaxedTime{Time: testNow().Add(-time.Hour)}
					entity.AffiliationDescriptor.ValidUntil = expired
				})
			},
			session:  plainSession,
			policy:   &NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{invalid: true},
		},
		"not an affiliation": {
			setup: func(test *IdentityProviderTest) {
				withAffiliation(test, func(entity *EntityDescriptor) { entity.AffiliationDescriptor = nil })
			},
			session:  plainSession,
			policy:   &NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{invalid: true},
		},
		"unknown affiliation": {
			session:  plainSession,
			policy:   &NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{invalid: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			if tc.setup != nil {
				tc.setup(test)
			}

			captured := captureNameID(test)

			response := serveSSOWithPolicy(t, test, tc.session, tc.policy)
			if tc.expected.invalid {
				assertInvalidNameIDPolicy(t, response)
				return
			}

			require.Equal(t, response.Status.StatusCode.Value, StatusSuccess)

			nameID := *captured
			require.NotNil(t, nameID)
			assert.Equal(t, nameID.Format, tc.expected.format)
			assert.Equal(t, nameID.SPNameQualifier, tc.expected.spNameQualifier)
			assert.Equal(t, nameID.NameQualifier, "https://idp.example.com/saml/metadata")

			if tc.expected.value != "" {
				assert.Equal(t, nameID.Value, tc.expected.value)
			} else {
				assert.True(t, nameID.Value != tc.session.NameID)
				assert.True(t, len(nameID.Value) >= 22, nameID.Value)
			}
		})
	}
}

func TestResolveNameIDAffiliationLookupFailure(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	withAffiliationResult(test, func() (*EntityDescriptor, error) { return nil, errors.New("the store is down") })

	affiliation := testAffiliationID

	response := serveSSOWithPolicy(t, test, &Session{ID: "s", NameID: "alice"}, &NameIDPolicy{SPNameQualifier: &affiliation})
	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

func TestResolveNameIDCompletesProviderNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	withAffiliation(test, nil)

	provided := &NameID{Value: "opaque"}
	test.Config().NameIDProvider = nameIDProviderFunc{
		formats: []string{string(TransientNameIDFormat)},
		f: func(*http.Request, NameIDRequest, *Session) (*NameID, error) {
			return provided, nil
		},
	}

	affiliation := testAffiliationID
	req := nameIDTestRequest(test, &NameIDPolicy{SPNameQualifier: &affiliation})

	nameID, err := req.resolveNameID(&Session{ID: "s", NameID: "alice"})
	require.NoError(t, err)
	assert.Equal(t, nameID, &NameID{
		Format:          string(TransientNameIDFormat),
		NameQualifier:   "https://idp.example.com/saml/metadata",
		SPNameQualifier: affiliation,
		Value:           "opaque",
	})
	assert.Equal(t, provided, &NameID{Value: "opaque"})
}

func TestResolveNameIDPrefersServiceProviderFormats(t *testing.T) {
	email := string(EmailAddressNameIDFormat)
	persistent := string(PersistentNameIDFormat)
	transient := string(TransientNameIDFormat)

	for name, tc := range map[string]struct {
		spFormats []NameIDFormat
		expected  string
	}{
		"SP lists email":                {[]NameIDFormat{EmailAddressNameIDFormat}, email},
		"SP lists transient then email": {[]NameIDFormat{TransientNameIDFormat, EmailAddressNameIDFormat}, transient},
		"SP lists email then transient": {[]NameIDFormat{EmailAddressNameIDFormat, TransientNameIDFormat}, email},
		"SP lists nothing supported":    {[]NameIDFormat{UnspecifiedNameIDFormat}, persistent},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			withSPNameIDFormats(test, tc.spFormats...)

			formats := []string{email, persistent, transient}
			test.Config().NameIDProvider = nameIDProviderFunc{
				formats: formats,
				f: func(_ *http.Request, req NameIDRequest, _ *Session) (*NameID, error) {
					if !slices.Contains(formats, req.Format) {
						return nil, ErrInvalidNameIDPolicy
					}

					return &NameID{Format: req.Format, SPNameQualifier: req.SPNameQualifier, Value: "id-" + req.Format}, nil
				},
			}
			captured := captureNameID(test)

			response := serveSSOWithPolicy(t, test, &Session{ID: "s", NameID: "alice", NameIDFormat: persistent}, nil)
			require.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
			require.NotNil(t, *captured)
			assert.Equal(t, (*captured).Format, tc.expected)
		})
	}
}

func TestResolveNameIDFallsBackWhenSPFormatUnavailable(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	withSPNameIDFormats(test, PersistentNameIDFormat)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(PersistentNameIDFormat), string(TransientNameIDFormat)}}

	captured := captureNameID(test)

	response := serveSSOWithPolicy(t, test, &Session{ID: "s", NameID: "alice"}, nil)
	require.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	require.NotNil(t, *captured)
	assert.Equal(t, (*captured).Format, string(TransientNameIDFormat))
	assert.True(t, (*captured).Value != "alice")
}

func TestResolveNameIDUnspecifiedFormat(t *testing.T) {
	unspecified := string(UnspecifiedNameIDFormat)
	unspecified20 := unspecifiedNameIDFormat20
	transient := string(TransientNameIDFormat)
	email := string(EmailAddressNameIDFormat)
	issues := DefaultNameIDProvider{Formats: []string{transient, unspecified}}

	for name, tc := range map[string]struct {
		provider      NameIDProvider
		spFormats     []NameIDFormat
		registered    []string
		sessionFormat string
		policy        *NameIDPolicy
		expected      string
	}{
		"SP lists unspecified":                   {issues, []NameIDFormat{UnspecifiedNameIDFormat}, nil, unspecified, nil, unspecified},
		"SP lists the 2.0 unspecified":           {issues, []NameIDFormat{NameIDFormat(unspecified20)}, nil, unspecified, nil, unspecified},
		"SP registered with unspecified":         {issues, []NameIDFormat{TransientNameIDFormat}, []string{unspecified}, unspecified, nil, unspecified},
		"session format":                         {issues, nil, nil, unspecified, nil, unspecified},
		"session format 2.0":                     {issues, nil, nil, unspecified20, nil, unspecified},
		"policy unspecified is open":             {issues, []NameIDFormat{UnspecifiedNameIDFormat}, nil, unspecified, &NameIDPolicy{Format: &unspecified}, unspecified},
		"policy 2.0 unspecified is open":         {issues, []NameIDFormat{UnspecifiedNameIDFormat}, nil, unspecified, &NameIDPolicy{Format: &unspecified20}, unspecified},
		"SP prefers transient":                   {issues, []NameIDFormat{TransientNameIDFormat, UnspecifiedNameIDFormat}, nil, unspecified, nil, transient},
		"provider does not list unspecified":     {DefaultNameIDProvider{}, []NameIDFormat{UnspecifiedNameIDFormat}, nil, unspecified, nil, transient},
		"session of another format":              {issues, []NameIDFormat{UnspecifiedNameIDFormat}, nil, email, nil, email},
		"session without a format":               {issues, []NameIDFormat{UnspecifiedNameIDFormat}, nil, "", nil, transient},
		"policy names the format of the session": {issues, []NameIDFormat{UnspecifiedNameIDFormat}, nil, unspecified, &NameIDPolicy{Format: &transient}, transient},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().NameIDProvider = tc.provider

			req := nameIDTestRequest(test, tc.policy)
			req.ServiceProviderMetadata.SPSSODescriptors[0].NameIDFormats = tc.spFormats

			if tc.registered != nil {
				req.ServiceProviderMetadata.registration = &registeredTestServiceProvider{metadata: req.ServiceProviderMetadata, formats: tc.registered}
			}

			nameID, err := req.resolveNameID(&Session{ID: "s", NameID: "alice", NameIDFormat: tc.sessionFormat})
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, tc.expected)

			if tc.expected == transient {
				assert.True(t, nameID.Value != "alice")
			} else {
				assert.Equal(t, nameID, &NameID{
					Format:          tc.expected,
					NameQualifier:   "https://idp.example.com/saml/metadata",
					SPNameQualifier: "https://sp.example.com/saml2/metadata",
					Value:           "alice",
				})
			}
		})
	}
}

func TestResolveNameIDNamedFormatIsNeverUnspecified(t *testing.T) {
	email := string(EmailAddressNameIDFormat)

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(UnspecifiedNameIDFormat)}}

	req := nameIDTestRequest(test, &NameIDPolicy{Format: &email})
	req.ServiceProviderMetadata.SPSSODescriptors[0].NameIDFormats = []NameIDFormat{UnspecifiedNameIDFormat}

	_, err := req.resolveNameID(&Session{ID: "s", NameID: "alice", NameIDFormat: string(UnspecifiedNameIDFormat)})
	assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "%v", err)
}

func TestResolveNameIDUnspecifiedSubjectFormat(t *testing.T) {
	for name, tc := range map[string]struct {
		formats  []string
		expected string
	}{
		"listed":     {[]string{string(TransientNameIDFormat), string(UnspecifiedNameIDFormat)}, string(UnspecifiedNameIDFormat)},
		"not listed": {[]string{string(TransientNameIDFormat)}, string(TransientNameIDFormat)},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().NameIDProvider = DefaultNameIDProvider{Formats: tc.formats}

			req := nameIDTestRequest(test, nil)
			req.Request.Subject = &Subject{NameID: &NameID{Format: string(UnspecifiedNameIDFormat), Value: "alice"}}

			nameID, err := req.resolveNameID(&Session{ID: "s", NameID: "alice", NameIDFormat: string(UnspecifiedNameIDFormat)})
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, tc.expected)
		})
	}
}

func TestServeSSOIssuesUnspecifiedNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	withSPNameIDFormats(test, UnspecifiedNameIDFormat)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(TransientNameIDFormat), string(UnspecifiedNameIDFormat)}}

	captured := captureNameID(test)

	unspecified := string(UnspecifiedNameIDFormat)
	response := serveSSOWithPolicy(t, test, &Session{ID: "s", NameID: "alice", NameIDFormat: unspecified}, &NameIDPolicy{Format: &unspecified})
	require.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	require.NotNil(t, *captured)
	assert.Equal(t, (*captured).Format, unspecified)
	assert.Equal(t, (*captured).Value, "alice")
}

func TestDefaultNameIDProviderUnspecifiedFormat(t *testing.T) {
	unspecified := string(UnspecifiedNameIDFormat)
	req := NameIDRequest{Format: unspecified, SPNameQualifier: "https://sp.example.com/saml2/metadata"}

	for name, tc := range map[string]struct {
		sessionFormat string
		err           bool
	}{
		"1.1":     {unspecified, false},
		"2.0":     {unspecifiedNameIDFormat20, false},
		"none":    {"", true},
		"another": {string(EmailAddressNameIDFormat), true},
	} {
		t.Run(name, func(t *testing.T) {
			nameID, err := DefaultNameIDProvider{}.NameID(context.Background(), nil, req, &Session{NameID: "alice", NameIDFormat: tc.sessionFormat})

			if tc.err {
				assert.True(t, errors.Is(err, ErrInvalidNameIDPolicy), "%v", err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, nameID, &NameID{Format: unspecified, SPNameQualifier: "https://sp.example.com/saml2/metadata", Value: "alice"})
		})
	}
}

func TestResolveNameIDPassesAllowCreate(t *testing.T) {
	yes := true

	for name, tc := range map[string]struct {
		policy   *NameIDPolicy
		expected bool
	}{
		"allow create":     {&NameIDPolicy{AllowCreate: &yes}, true},
		"attribute absent": {&NameIDPolicy{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			var seen *bool

			test.Config().NameIDProvider = nameIDProviderFunc{
				formats: []string{string(TransientNameIDFormat)},
				f: func(_ *http.Request, req NameIDRequest, _ *Session) (*NameID, error) {
					allowCreate := req.AllowCreate
					seen = &allowCreate

					return &NameID{Format: req.Format, SPNameQualifier: req.SPNameQualifier, Value: "opaque"}, nil
				},
			}

			response := serveSSOWithPolicy(t, test, &Session{ID: "s", NameID: "alice"}, tc.policy)
			assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
			require.NotNil(t, seen)
			assert.Equal(t, *seen, tc.expected)
		})
	}
}

func TestMetadataAdvertisesProviderFormats(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(EmailAddressNameIDFormat), string(TransientNameIDFormat)}}

	assert.Equal(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDFormats,
		[]NameIDFormat{EmailAddressNameIDFormat, TransientNameIDFormat})
}

func TestDefaultNameIDProviderTransientSessionFormat(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	transient := string(TransientNameIDFormat)

	for name, tc := range map[string]struct {
		policy *NameIDPolicy
	}{
		"explicit transient": {&NameIDPolicy{Format: &transient}},
		"open format":        {nil},
	} {
		t.Run(name, func(t *testing.T) {
			req := nameIDTestRequest(test, tc.policy)

			nameID, err := req.resolveNameID(&Session{ID: "s", NameID: "opaque-session-id", NameIDFormat: transient})
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, transient)
			assert.True(t, nameID.Value != "opaque-session-id")
		})
	}

	req := nameIDTestRequest(test, &NameIDPolicy{Format: &transient})
	nameID, err := req.resolveNameID(&Session{ID: "s", NameID: "alice@example.com", NameIDFormat: string(EmailAddressNameIDFormat)})
	require.NoError(t, err)
	assert.True(t, nameID.Value != "alice@example.com")
}

func TestResolveNameIDReusesTransientParticipant(t *testing.T) {
	transient := string(TransientNameIDFormat)
	persistent := string(PersistentNameIDFormat)
	requester := "https://sp.example.com/saml2/metadata"
	idpEntityID := "https://idp.example.com/saml/metadata"
	affiliation := testAffiliationID
	start := testNow()

	participant := func(entityID, format, spNameQualifier, value string, issued time.Duration) SessionParticipant {
		return SessionParticipant{
			ServiceProviderEntityID: entityID,
			NameID:                  NameID{Format: format, NameQualifier: idpEntityID, SPNameQualifier: spNameQualifier, Value: value},
			IssueInstant:            start.Add(issued),
		}
	}

	for name, tc := range map[string]struct {
		participants []SessionParticipant
		policy       *NameIDPolicy
		expected     string
	}{
		"no participants": {},
		"same service provider": {
			participants: []SessionParticipant{participant(requester, transient, requester, "earlier", 0)},
			expected:     "earlier",
		},
		"most recent": {
			participants: []SessionParticipant{
				participant(requester, transient, requester, "latest", 2*time.Second),
				participant(requester, transient, requester, "earlier", time.Second),
			},
			expected: "latest",
		},
		"explicit transient": {
			participants: []SessionParticipant{participant(requester, transient, requester, "earlier", 0)},
			policy:       &NameIDPolicy{Format: &transient},
			expected:     "earlier",
		},
		"another service provider": {
			participants: []SessionParticipant{participant("https://other-sp.example.com", transient, requester, "other", 0)},
		},
		"another format": {
			participants: []SessionParticipant{participant(requester, persistent, requester, "persistent", 0)},
		},
		"another SPNameQualifier": {
			participants: []SessionParticipant{participant(requester, transient, affiliation, "affiliated", 0)},
		},
		"affiliation": {
			participants: []SessionParticipant{
				participant(requester, transient, requester, "plain", 0),
				participant(requester, transient, affiliation, "affiliated", 0),
			},
			policy:   &NameIDPolicy{SPNameQualifier: &affiliation},
			expected: "affiliated",
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			withAffiliation(test, nil)
			useSessionProvider(&test.IDP, &fixedParticipantProvider{participants: tc.participants})

			req := nameIDTestRequest(test, tc.policy)
			session := &Session{ID: "s", NameID: "alice"}

			nameID, err := req.resolveNameID(session)
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, transient)

			if tc.expected != "" {
				assert.Equal(t, nameID.Value, tc.expected)
				return
			}

			for _, p := range tc.participants {
				assert.True(t, nameID.Value != p.NameID.Value)
			}

			assert.True(t, nameID.Value != session.NameID)
			assert.True(t, len(nameID.Value) >= 22, nameID.Value)
		})
	}

	t.Run("participants error", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		boom := errors.New("boom")
		useSessionProvider(&test.IDP, &fixedParticipantProvider{err: boom})

		_, err := nameIDTestRequest(test, nil).resolveNameID(&Session{ID: "s", NameID: "alice"})
		assert.True(t, errors.Is(err, boom), "%v", err)
		assert.False(t, errors.Is(err, ErrInvalidNameIDPolicy), "%v", err)
	})

	t.Run("participants error is a Responder status", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider := &fixedParticipantProvider{err: errors.New("boom")}
		provider.GetSessionFunc = func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
			return &Session{ID: "s", NameID: "alice"}
		}

		useSessionProvider(&test.IDP, provider)

		response := postSSOWithPolicy(t, test, nil)
		assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
		assert.Nil(t, response.Status.StatusCode.StatusCode)
		assert.Nil(t, response.EncryptedAssertion)
	})
}

func withAffiliation(test *IdentityProviderTest, modify func(*EntityDescriptor)) {
	withAffiliationResult(test, func() (*EntityDescriptor, error) {
		entity := &EntityDescriptor{
			EntityID: testAffiliationID,
			AffiliationDescriptor: &AffiliationDescriptor{
				AffiliateMembers: []string{"https://sp.example.com/saml2/metadata"},
			},
		}
		if modify != nil {
			modify(entity)
		}

		return entity, nil
	})
}

func withAffiliationResult(test *IdentityProviderTest, get func() (*EntityDescriptor, error)) {
	inner := test.Store().ServiceProviderProvider
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (RegisteredServiceProvider, error) {
			if serviceProviderID == testAffiliationID {
				return get()
			}

			return inner.GetServiceProvider(ctx, serviceProviderID)
		},
	}
}

func withSPNameIDFormats(test *IdentityProviderTest, formats ...NameIDFormat) {
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (RegisteredServiceProvider, error) {
			if serviceProviderID != test.SP.MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := test.SP.Metadata()
			metadata.SPSSODescriptors[0].NameIDFormats = formats

			return metadata, nil
		},
	}
}

func captureNameID(test *IdentityProviderTest) **NameID {
	var nameID *NameID

	test.Config().AssertionMaker = assertionMakerFunc(func(req *IdpAuthnRequest, session *Session) error {
		err := DefaultAssertionMaker{}.MakeAssertion(requestContext(req.HTTPRequest), req, session)
		if err == nil {
			nameID = req.Assertion.Subject.NameID
		}

		return err
	})

	return &nameID
}

type nameIDProviderFunc struct {
	formats []string
	f       func(*http.Request, NameIDRequest, *Session) (*NameID, error)
}

func (p nameIDProviderFunc) NameIDFormats(_ context.Context) []string {
	return p.formats
}

func (p nameIDProviderFunc) NameID(_ context.Context, r *http.Request, req NameIDRequest, session *Session) (*NameID, error) {
	return p.f(r, req, session)
}

func nameIDTestRequest(test *IdentityProviderTest, policy *NameIDPolicy) *IdpAuthnRequest {
	return &IdpAuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil),
		Request:                 AuthnRequest{NameIDPolicy: policy},
		ServiceProviderMetadata: test.SP.Metadata(),
		Now:                     testNow(),
	}
}
