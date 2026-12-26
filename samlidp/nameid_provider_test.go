// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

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

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestDefaultNameIDProviderTransientIsRandom(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	transient := string(saml.TransientNameIDFormat)
	req := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &transient})
	session := &saml.Session{ID: "s", NameID: "alice"}

	first, err := req.resolveNameID(session)
	require.NoError(t, err)
	second, err := req.resolveNameID(session)
	require.NoError(t, err)

	for _, nameID := range []*saml.NameID{first, second} {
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
	email := string(saml.EmailAddressNameIDFormat)
	req := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &email})

	nameID, err := req.resolveNameID(&saml.Session{ID: "s", NameID: "alice@example.com", NameIDFormat: email})
	require.NoError(t, err)
	assert.Equal(t, nameID, &saml.NameID{
		Format: email,
		Value:  "alice@example.com",
	})
}

func TestResolveNameIDEntityHasNoQualifiers(t *testing.T) {
	entity := string(saml.EntityNameIDFormat)
	want := &saml.NameID{Format: entity, Value: "https://principal.example.com"}

	t.Run("session format", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &entity})

		nameID, err := req.resolveNameID(&saml.Session{ID: "s", NameID: want.Value, NameIDFormat: entity})
		require.NoError(t, err)
		assert.Equal(t, nameID, want)
	})

	t.Run("provider sets qualifiers", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = nameIDProviderFunc{
			formats: []string{entity},
			f: func(*http.Request, NameIDRequest, *saml.Session) (*saml.NameID, error) {
				return &saml.NameID{
					Format: entity, Value: want.Value,
					NameQualifier: "https://idp.example.com/saml/metadata", SPNameQualifier: "https://sp.example.com/saml2/metadata", SPProvidedID: "x",
				}, nil
			},
		}
		req := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &entity})

		nameID, err := req.resolveNameID(&saml.Session{ID: "s", NameID: "alice"})
		require.NoError(t, err)
		assert.Equal(t, nameID, want)
	})
}

func TestDefaultNameIDProviderRefusesPersistent(t *testing.T) {
	persistent := string(saml.PersistentNameIDFormat)
	session := &saml.Session{ID: "s", NameID: "alice@example.com", NameIDFormat: persistent}

	t.Run("requested", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &persistent})

		_, err := req.resolveNameID(session)
		assert.True(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "error: %v", err)
	})

	t.Run("open format falls back to transient", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		req := nameIDTestRequest(test, nil)

		nameID, err := req.resolveNameID(session)
		require.NoError(t, err)
		assert.Equal(t, nameID.Format, string(saml.TransientNameIDFormat))
		assert.True(t, nameID.Value != session.NameID)
	})
}

func TestResolveNameIDSessionWithoutNameID(t *testing.T) {
	transient, email := string(saml.TransientNameIDFormat), string(saml.EmailAddressNameIDFormat)

	t.Run("transient", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		nameID, err := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &transient}).resolveNameID(&saml.Session{ID: "s"})
		require.NoError(t, err)
		assert.True(t, nameID.Value != "")
	})

	t.Run("session format", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		_, err := nameIDTestRequest(test, nil).resolveNameID(&saml.Session{ID: "s", NameIDFormat: email})
		assert.ErrorContains(t, err, "no NameID")

		assert.False(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "error: %v", err)
	})

	t.Run("provider returns an empty value", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().NameIDProvider = nameIDProviderFunc{
			formats: []string{transient},
			f: func(*http.Request, NameIDRequest, *saml.Session) (*saml.NameID, error) {
				return &saml.NameID{}, nil
			},
		}

		_, err := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &transient}).resolveNameID(&saml.Session{ID: "s", NameID: "alice"})
		assert.ErrorContains(t, err, "returned no NameID")
	})
}

func TestDefaultNameIDProviderRefusesOtherFormat(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil)
	req := NameIDRequest{Format: string(saml.PersistentNameIDFormat), SPNameQualifier: "https://sp.example.com/saml2/metadata"}

	nameID, err := DefaultNameIDProvider{}.NameID(context.Background(), r, req, &saml.Session{ID: "s", NameID: "alice@example.com", NameIDFormat: string(saml.EmailAddressNameIDFormat)})
	assert.True(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "%v", err)
	assert.Nil(t, nameID)
}

func TestDefaultNameIDProviderFormats(t *testing.T) {
	assert.Equal(t, DefaultNameIDProvider{}.NameIDFormats(context.Background()), []string{string(saml.TransientNameIDFormat)})

	formats := []string{string(saml.EmailAddressNameIDFormat), string(saml.TransientNameIDFormat)}
	assert.Equal(t, DefaultNameIDProvider{Formats: formats}.NameIDFormats(context.Background()), formats)
}

func TestResolveNameID(t *testing.T) {
	transient := string(saml.TransientNameIDFormat)
	email := string(saml.EmailAddressNameIDFormat)
	persistent := string(saml.PersistentNameIDFormat)
	encrypted := encryptedNameIDFormat
	requester := "https://sp.example.com/saml2/metadata"
	affiliation := testAffiliationID
	other := "https://other.example.com/affiliation"

	emailSession := &saml.Session{ID: "s", NameID: "alice@example.com", NameIDFormat: email}
	plainSession := &saml.Session{ID: "s", NameID: "alice"}

	type expected struct {
		invalid         bool
		format          string
		value           string
		spNameQualifier string
	}

	for name, tc := range map[string]struct {
		setup    func(*IdentityProviderTest)
		session  *saml.Session
		policy   *saml.NameIDPolicy
		expected expected
	}{
		"no policy": {
			session:  plainSession,
			expected: expected{format: transient, spNameQualifier: requester},
		},
		"explicit email, session email": {
			session:  emailSession,
			policy:   &saml.NameIDPolicy{Format: &email},
			expected: expected{format: email, value: "alice@example.com"},
		},
		"explicit persistent, session email": {
			session:  emailSession,
			policy:   &saml.NameIDPolicy{Format: &persistent},
			expected: expected{invalid: true},
		},
		"encrypted asks for no particular format": {
			session:  plainSession,
			policy:   &saml.NameIDPolicy{Format: &encrypted},
			expected: expected{format: transient, spNameQualifier: requester},
		},
		"encrypted uses the formats of the SP metadata": {
			setup: func(test *IdentityProviderTest) {
				withSPNameIDFormats(test, saml.EmailAddressNameIDFormat)
				test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{email, transient}}
			},
			session:  emailSession,
			policy:   &saml.NameIDPolicy{Format: &encrypted},
			expected: expected{format: email, value: "alice@example.com"},
		},
		"open format, SP metadata lists email": {
			setup: func(test *IdentityProviderTest) {
				withSPNameIDFormats(test, saml.EmailAddressNameIDFormat)
				test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{email, transient}}
			},
			session:  emailSession,
			expected: expected{format: email, value: "alice@example.com"},
		},
		"ShouldQualifyEmailWhenRequested": {
			session:  emailSession,
			policy:   &saml.NameIDPolicy{Format: &email, SPNameQualifier: &requester},
			expected: expected{format: email, value: "alice@example.com", spNameQualifier: requester},
		},
		"SPNameQualifier is the SP entity ID": {
			session:  plainSession,
			policy:   &saml.NameIDPolicy{SPNameQualifier: &requester},
			expected: expected{format: transient, spNameQualifier: requester},
		},
		"affiliation member": {
			setup:    func(test *IdentityProviderTest) { withAffiliation(test, nil) },
			session:  plainSession,
			policy:   &saml.NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{format: transient, spNameQualifier: affiliation},
		},
		"not a member": {
			setup: func(test *IdentityProviderTest) {
				inner := test.Store().ServiceProviderProvider
				test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
					GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
						if serviceProviderID == other {
							return &saml.EntityDescriptor{
								EntityID:              other,
								AffiliationDescriptor: &saml.AffiliationDescriptor{AffiliateMembers: []string{"https://another.example.com"}},
							}, nil
						}

						return inner.GetServiceProvider(ctx, serviceProviderID)
					},
				}
			},
			session:  plainSession,
			policy:   &saml.NameIDPolicy{SPNameQualifier: &other},
			expected: expected{invalid: true},
		},
		"expired affiliation": {
			setup: func(test *IdentityProviderTest) {
				withAffiliation(test, func(entity *saml.EntityDescriptor) {
					entity.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
				})
			},
			session:  plainSession,
			policy:   &saml.NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{invalid: true},
		},
		"expired affiliation descriptor": {
			setup: func(test *IdentityProviderTest) {
				withAffiliation(test, func(entity *saml.EntityDescriptor) {
					expired := saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
					entity.AffiliationDescriptor.ValidUntil = expired
				})
			},
			session:  plainSession,
			policy:   &saml.NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{invalid: true},
		},
		"not an affiliation": {
			setup: func(test *IdentityProviderTest) {
				withAffiliation(test, func(entity *saml.EntityDescriptor) { entity.AffiliationDescriptor = nil })
			},
			session:  plainSession,
			policy:   &saml.NameIDPolicy{SPNameQualifier: &affiliation},
			expected: expected{invalid: true},
		},
		"unknown affiliation": {
			session:  plainSession,
			policy:   &saml.NameIDPolicy{SPNameQualifier: &affiliation},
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

			require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

			nameID := *captured
			require.NotNil(t, nameID)
			assert.Equal(t, nameID.Format, tc.expected.format)
			assert.Equal(t, nameID.SPNameQualifier, tc.expected.spNameQualifier)

			if tc.expected.value != "" {
				// SAMLCore §2.2.2.
				assert.Empty(t, nameID.NameQualifier)
				assert.Equal(t, nameID.Value, tc.expected.value)
			} else {
				assert.Equal(t, nameID.NameQualifier, "https://idp.example.com/saml/metadata")
				assert.True(t, nameID.Value != tc.session.NameID)
				assert.True(t, len(nameID.Value) >= 22, nameID.Value)
			}
		})
	}
}

func TestResolveNameIDAffiliationLookupFailure(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	withAffiliationResult(test, func() (*saml.EntityDescriptor, error) { return nil, errors.New("the store is down") })

	affiliation := testAffiliationID

	response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice"}, &saml.NameIDPolicy{SPNameQualifier: &affiliation})
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

func TestResolveNameIDCompletesProviderNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	withAffiliation(test, nil)

	provided := &saml.NameID{Value: "opaque"}
	test.Config().NameIDProvider = nameIDProviderFunc{
		formats: []string{string(saml.TransientNameIDFormat)},
		f: func(*http.Request, NameIDRequest, *saml.Session) (*saml.NameID, error) {
			return provided, nil
		},
	}

	affiliation := testAffiliationID
	req := nameIDTestRequest(test, &saml.NameIDPolicy{SPNameQualifier: &affiliation})

	nameID, err := req.resolveNameID(&saml.Session{ID: "s", NameID: "alice"})
	require.NoError(t, err)
	assert.Equal(t, nameID, &saml.NameID{
		Format:          string(saml.TransientNameIDFormat),
		NameQualifier:   "https://idp.example.com/saml/metadata",
		SPNameQualifier: affiliation,
		Value:           "opaque",
	})
	assert.Equal(t, provided, &saml.NameID{Value: "opaque"})
}

func TestResolveNameIDPrefersServiceProviderFormats(t *testing.T) {
	email := string(saml.EmailAddressNameIDFormat)
	persistent := string(saml.PersistentNameIDFormat)
	transient := string(saml.TransientNameIDFormat)

	for name, tc := range map[string]struct {
		spFormats []saml.NameIDFormat
		expected  string
	}{
		"SP lists email":                {[]saml.NameIDFormat{saml.EmailAddressNameIDFormat}, email},
		"SP lists transient then email": {[]saml.NameIDFormat{saml.TransientNameIDFormat, saml.EmailAddressNameIDFormat}, transient},
		"SP lists email then transient": {[]saml.NameIDFormat{saml.EmailAddressNameIDFormat, saml.TransientNameIDFormat}, email},
		"SP lists nothing supported":    {[]saml.NameIDFormat{saml.UnspecifiedNameIDFormat}, persistent},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			withSPNameIDFormats(test, tc.spFormats...)

			formats := []string{email, persistent, transient}
			test.Config().NameIDProvider = nameIDProviderFunc{
				formats: formats,
				f: func(_ *http.Request, req NameIDRequest, _ *saml.Session) (*saml.NameID, error) {
					if !slices.Contains(formats, req.Format) {
						return nil, saml.ErrInvalidNameIDPolicy
					}

					return &saml.NameID{Format: req.Format, SPNameQualifier: req.SPNameQualifier, Value: "id-" + req.Format}, nil
				},
			}
			captured := captureNameID(test)

			response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice", NameIDFormat: persistent}, nil)
			require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
			require.NotNil(t, *captured)
			assert.Equal(t, (*captured).Format, tc.expected)
		})
	}
}

func TestResolveNameIDFallsBackWhenSPFormatUnavailable(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	withSPNameIDFormats(test, saml.PersistentNameIDFormat)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(saml.PersistentNameIDFormat), string(saml.TransientNameIDFormat)}}

	captured := captureNameID(test)

	response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice"}, nil)
	require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.NotNil(t, *captured)
	assert.Equal(t, (*captured).Format, string(saml.TransientNameIDFormat))
	assert.True(t, (*captured).Value != "alice")
}

func TestResolveNameIDUnspecifiedFormat(t *testing.T) {
	unspecified := string(saml.UnspecifiedNameIDFormat)
	unspecified20 := unspecifiedNameIDFormat20
	transient := string(saml.TransientNameIDFormat)
	email := string(saml.EmailAddressNameIDFormat)
	issues := DefaultNameIDProvider{Formats: []string{transient, unspecified}}

	for name, tc := range map[string]struct {
		provider      NameIDProvider
		spFormats     []saml.NameIDFormat
		registered    []string
		sessionFormat string
		policy        *saml.NameIDPolicy
		expected      string
	}{
		"SP lists unspecified":                   {issues, []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}, nil, unspecified, nil, unspecified},
		"SP lists the 2.0 unspecified":           {issues, []saml.NameIDFormat{saml.NameIDFormat(unspecified20)}, nil, unspecified, nil, unspecified},
		"SP registered with unspecified":         {issues, []saml.NameIDFormat{saml.TransientNameIDFormat}, []string{unspecified}, unspecified, nil, unspecified},
		"session format":                         {issues, nil, nil, unspecified, nil, unspecified},
		"session format 2.0":                     {issues, nil, nil, unspecified20, nil, unspecified},
		"policy unspecified is open":             {issues, []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}, nil, unspecified, &saml.NameIDPolicy{Format: &unspecified}, unspecified},
		"policy 2.0 unspecified is open":         {issues, []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}, nil, unspecified, &saml.NameIDPolicy{Format: &unspecified20}, unspecified},
		"SP prefers transient":                   {issues, []saml.NameIDFormat{saml.TransientNameIDFormat, saml.UnspecifiedNameIDFormat}, nil, unspecified, nil, transient},
		"provider does not list unspecified":     {DefaultNameIDProvider{}, []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}, nil, unspecified, nil, transient},
		"session of another format":              {issues, []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}, nil, email, nil, email},
		"session without a format":               {issues, []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}, nil, "", nil, transient},
		"policy names the format of the session": {issues, []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}, nil, unspecified, &saml.NameIDPolicy{Format: &transient}, transient},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().NameIDProvider = tc.provider

			req := nameIDTestRequest(test, tc.policy)
			req.serviceProviderMetadata.SPSSODescriptors[0].NameIDFormats = tc.spFormats

			if tc.registered != nil {
				req.serviceProviderMetadata = req.serviceProviderMetadata.WithRegistration(&registeredTestServiceProvider{metadata: req.serviceProviderMetadata, formats: tc.registered})
			}

			nameID, err := req.resolveNameID(&saml.Session{ID: "s", NameID: "alice", NameIDFormat: tc.sessionFormat})
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, tc.expected)

			if tc.expected == transient {
				assert.True(t, nameID.Value != "alice")
			} else {
				assert.Equal(t, nameID, &saml.NameID{
					Format: tc.expected,
					Value:  "alice",
				})
			}
		})
	}
}

func TestResolveNameIDNamedFormatIsNeverUnspecified(t *testing.T) {
	email := string(saml.EmailAddressNameIDFormat)

	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(saml.UnspecifiedNameIDFormat)}}

	req := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &email})
	req.serviceProviderMetadata.SPSSODescriptors[0].NameIDFormats = []saml.NameIDFormat{saml.UnspecifiedNameIDFormat}

	_, err := req.resolveNameID(&saml.Session{ID: "s", NameID: "alice", NameIDFormat: string(saml.UnspecifiedNameIDFormat)})
	assert.True(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "%v", err)
}

func TestResolveNameIDUnspecifiedSubjectFormat(t *testing.T) {
	for name, tc := range map[string]struct {
		formats  []string
		expected string
	}{
		"listed":     {[]string{string(saml.TransientNameIDFormat), string(saml.UnspecifiedNameIDFormat)}, string(saml.UnspecifiedNameIDFormat)},
		"not listed": {[]string{string(saml.TransientNameIDFormat)}, string(saml.TransientNameIDFormat)},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().NameIDProvider = DefaultNameIDProvider{Formats: tc.formats}

			req := nameIDTestRequest(test, nil)
			req.Request.Subject = &saml.Subject{NameID: &saml.NameID{Format: string(saml.UnspecifiedNameIDFormat), Value: "alice"}}

			nameID, err := req.resolveNameID(&saml.Session{ID: "s", NameID: "alice", NameIDFormat: string(saml.UnspecifiedNameIDFormat)})
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, tc.expected)
		})
	}
}

func TestServeSSOIssuesUnspecifiedNameID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	withSPNameIDFormats(test, saml.UnspecifiedNameIDFormat)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(saml.TransientNameIDFormat), string(saml.UnspecifiedNameIDFormat)}}

	captured := captureNameID(test)

	unspecified := string(saml.UnspecifiedNameIDFormat)
	response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice", NameIDFormat: unspecified}, &saml.NameIDPolicy{Format: &unspecified})
	require.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.NotNil(t, *captured)
	assert.Equal(t, (*captured).Format, unspecified)
	assert.Equal(t, (*captured).Value, "alice")
}

func TestDefaultNameIDProviderUnspecifiedFormat(t *testing.T) {
	unspecified := string(saml.UnspecifiedNameIDFormat)
	req := NameIDRequest{Format: unspecified, SPNameQualifier: "https://sp.example.com/saml2/metadata"}

	for name, tc := range map[string]struct {
		sessionFormat string
		err           bool
	}{
		"1.1":     {unspecified, false},
		"2.0":     {unspecifiedNameIDFormat20, false},
		"none":    {"", true},
		"another": {string(saml.EmailAddressNameIDFormat), true},
	} {
		t.Run(name, func(t *testing.T) {
			nameID, err := DefaultNameIDProvider{}.NameID(context.Background(), nil, req, &saml.Session{NameID: "alice", NameIDFormat: tc.sessionFormat})

			if tc.err {
				assert.True(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "%v", err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, nameID, &saml.NameID{Format: unspecified, Value: "alice"})
		})
	}
}

func TestResolveNameIDPassesAllowCreate(t *testing.T) {
	yes := true

	for name, tc := range map[string]struct {
		policy   *saml.NameIDPolicy
		expected bool
	}{
		"allow create":     {&saml.NameIDPolicy{AllowCreate: &yes}, true},
		"attribute absent": {&saml.NameIDPolicy{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)

			var seen *bool

			test.Config().NameIDProvider = nameIDProviderFunc{
				formats: []string{string(saml.TransientNameIDFormat)},
				f: func(_ *http.Request, req NameIDRequest, _ *saml.Session) (*saml.NameID, error) {
					allowCreate := req.AllowCreate
					seen = &allowCreate

					return &saml.NameID{Format: req.Format, SPNameQualifier: req.SPNameQualifier, Value: "opaque"}, nil
				},
			}

			response := serveSSOWithPolicy(t, test, &saml.Session{ID: "s", NameID: "alice"}, tc.policy)
			assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
			require.NotNil(t, seen)
			assert.Equal(t, *seen, tc.expected)
		})
	}
}

func TestMetadataAdvertisesProviderFormats(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().NameIDProvider = DefaultNameIDProvider{Formats: []string{string(saml.EmailAddressNameIDFormat), string(saml.TransientNameIDFormat)}}

	assert.Equal(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].NameIDFormats,
		[]saml.NameIDFormat{saml.EmailAddressNameIDFormat, saml.TransientNameIDFormat})
}

func TestDefaultNameIDProviderTransientSessionFormat(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	transient := string(saml.TransientNameIDFormat)

	for name, tc := range map[string]struct {
		policy *saml.NameIDPolicy
	}{
		"explicit transient": {&saml.NameIDPolicy{Format: &transient}},
		"open format":        {nil},
	} {
		t.Run(name, func(t *testing.T) {
			req := nameIDTestRequest(test, tc.policy)

			nameID, err := req.resolveNameID(&saml.Session{ID: "s", NameID: "opaque-session-id", NameIDFormat: transient})
			require.NoError(t, err)
			assert.Equal(t, nameID.Format, transient)
			assert.True(t, nameID.Value != "opaque-session-id")
		})
	}

	req := nameIDTestRequest(test, &saml.NameIDPolicy{Format: &transient})
	nameID, err := req.resolveNameID(&saml.Session{ID: "s", NameID: "alice@example.com", NameIDFormat: string(saml.EmailAddressNameIDFormat)})
	require.NoError(t, err)
	assert.True(t, nameID.Value != "alice@example.com")
}

func TestResolveNameIDReusesTransientParticipant(t *testing.T) {
	transient := string(saml.TransientNameIDFormat)
	persistent := string(saml.PersistentNameIDFormat)
	requester := "https://sp.example.com/saml2/metadata"
	idpEntityID := "https://idp.example.com/saml/metadata"
	affiliation := testAffiliationID
	start := testNow()

	participant := func(entityID, format, spNameQualifier, value string, issued time.Duration) SessionParticipant {
		return SessionParticipant{
			ServiceProviderEntityID: entityID,
			NameID:                  saml.NameID{Format: format, NameQualifier: idpEntityID, SPNameQualifier: spNameQualifier, Value: value},
			IssueInstant:            start.Add(issued),
		}
	}

	for name, tc := range map[string]struct {
		participants []SessionParticipant
		policy       *saml.NameIDPolicy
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
			policy:       &saml.NameIDPolicy{Format: &transient},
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
			policy:   &saml.NameIDPolicy{SPNameQualifier: &affiliation},
			expected: "affiliated",
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			withAffiliation(test, nil)
			useSessionProvider(&test.IDP, &fixedParticipantProvider{participants: tc.participants})

			req := nameIDTestRequest(test, tc.policy)
			session := &saml.Session{ID: "s", NameID: "alice"}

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

		_, err := nameIDTestRequest(test, nil).resolveNameID(&saml.Session{ID: "s", NameID: "alice"})
		assert.True(t, errors.Is(err, boom), "%v", err)
		assert.False(t, errors.Is(err, saml.ErrInvalidNameIDPolicy), "%v", err)
	})

	t.Run("participants error is a Responder status", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		provider := &fixedParticipantProvider{err: errors.New("boom")}
		provider.GetSessionFunc = func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			return &saml.Session{ID: "s", NameID: "alice"}
		}

		useSessionProvider(&test.IDP, provider)

		response := postSSOWithPolicy(t, test, nil)
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
		assert.Nil(t, response.Status.StatusCode.StatusCode)
		assert.Nil(t, response.EncryptedAssertion)
	})
}

func withAffiliation(test *IdentityProviderTest, modify func(*saml.EntityDescriptor)) {
	withAffiliationResult(test, func() (*saml.EntityDescriptor, error) {
		entity := &saml.EntityDescriptor{
			EntityID: testAffiliationID,
			AffiliationDescriptor: &saml.AffiliationDescriptor{
				AffiliateMembers: []string{"https://sp.example.com/saml2/metadata"},
			},
		}
		if modify != nil {
			modify(entity)
		}

		return entity, nil
	})
}

func withAffiliationResult(test *IdentityProviderTest, get func() (*saml.EntityDescriptor, error)) {
	inner := test.Store().ServiceProviderProvider
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID == testAffiliationID {
				return get()
			}

			return inner.GetServiceProvider(ctx, serviceProviderID)
		},
	}
}

func withSPNameIDFormats(test *IdentityProviderTest, formats ...saml.NameIDFormat) {
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID != spConfig(&test.SP).MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := test.SP.Metadata(context.Background())
			metadata.SPSSODescriptors[0].NameIDFormats = formats

			return metadata, nil
		},
	}
}

func captureNameID(test *IdentityProviderTest) **saml.NameID {
	var nameID *saml.NameID

	test.Config().AssertionMaker = assertionMakerFunc(func(req *AuthnRequest, session *saml.Session) error {
		err := DefaultAssertionMaker{}.MakeAssertion(samlcore.RequestContext(req.HTTPRequest), req, session)
		if err == nil {
			nameID = req.Assertion.Subject.NameID
		}

		return err
	})

	return &nameID
}

type nameIDProviderFunc struct {
	formats []string
	f       func(*http.Request, NameIDRequest, *saml.Session) (*saml.NameID, error)
}

func (p nameIDProviderFunc) NameIDFormats(_ context.Context) []string {
	return p.formats
}

func (p nameIDProviderFunc) NameID(_ context.Context, r *http.Request, req NameIDRequest, session *saml.Session) (*saml.NameID, error) {
	return p.f(r, req, session)
}

func nameIDTestRequest(test *IdentityProviderTest, policy *saml.NameIDPolicy) *AuthnRequest {
	return &AuthnRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil),
		Request:                 saml.AuthnRequest{NameIDPolicy: policy},
		serviceProviderMetadata: test.SP.Metadata(context.Background()),
		Now:                     testNow(),
	}
}
