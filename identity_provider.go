// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Session represents a user session. It is returned by the
// SessionProvider implementation's GetSession method. Fields here
// are used to set fields in the SAML assertion.
type Session struct {
	ID         string
	CreateTime time.Time
	ExpireTime time.Time
	Index      string

	NameID       string
	NameIDFormat string

	// SubjectID is the value of the subject-id attribute of the principal, of the form uniqueID@scope,
	// which must never change or be given to another principal. One that samlidp.ValidateSubjectIdentifier
	// refuses is not stated. samlidp.PersistentNameIDProvider derives its identifiers from it when it is set and
	// PrincipalKey is not.
	SubjectID string

	// PrincipalKey is an opaque key of the principal of the application's own, such as the ID of the user in a
	// directory, which is never stated. It must never change for a principal and never be given to another.
	// samlidp.PersistentNameIDProvider derives its identifiers from it when it is set, before SubjectID, so that the
	// scope of the subject-id can change without changing a persistent NameID (SAMLCore §8.3.7).
	//
	// It is also what the limits of a samlidp.PrincipalReplayStore and a samlidp.MemoryArtifactStore are counted by. If
	// it is empty that is the first of SubjectID, UserName, NameID and ID that is set, and the application is
	// responsible for that being the same at every login.
	PrincipalKey string

	Groups                []string
	UserName              string
	UserEmail             string
	UserCommonName        string
	UserSurname           string
	UserGivenName         string
	UserScopedAffiliation string

	// UserDisplayName is the name of the principal to show to others, which is stated as the displayName
	// attribute. The attribute bundles of the REFEDS entity categories hold it, see
	// samlidp.DefaultAttributeReleasePolicy.EntityCategoryAttributes.
	UserDisplayName string `json:",omitempty"`

	EduPersonPrincipalName string `json:",omitempty"`

	CustomAttributes []Attribute

	// AuthnContextClassRef is the authentication context class of the session, such as
	// https://refeds.org/profile/mfa, which samlidp.DefaultAssertionMaker asserts. If the session sets neither
	// a class nor a declaration reference, the assertion states PasswordProtectedTransport.
	AuthnContextClassRef string `json:",omitempty"`

	// AuthnContextDeclRef is a URI that identifies the authentication context declaration of the
	// session, which is stated beside the class, or alone when the session sets no class (SAMLCore
	// §2.7.2.2).
	AuthnContextDeclRef string `json:",omitempty"`

	// AuthenticatingAuthorities are the entity IDs of the other identity providers that authenticated
	// the principal, such as the one an application proxied the request to, which are stated as
	// AuthenticatingAuthority elements (SAMLCore §2.7.2.2). They must not include this identity
	// provider.
	AuthenticatingAuthorities []string `json:",omitempty"`

	// ClientAddress is the IP address of the user, which assertions state. Set it when the identity
	// provider is behind a proxy, as the address of the HTTP request is then the proxy's. If it is
	// empty the address of the HTTP request is used. An address which isn't an IP address is left
	// out of the assertion.
	//
	// ASVS v5.0.0-4.1.3, v5.0.0-15.3.4: a user must not be able to override the address that a proxy reports. No header
	// of the request is read for it: only the application, which knows its proxy, can state another than that of the
	// connection.
	ClientAddress string `json:",omitempty"`
}

// RegisteredServiceProvider is a service provider that a ServiceProviderProvider has. An *EntityDescriptor is one, for
// an application that keeps nothing but the metadata.
type RegisteredServiceProvider interface {
	// GetEntityID returns the entity ID of the service provider.
	GetEntityID() string

	// GetMetadata returns the metadata of the service provider, whose EntityID is that of GetEntityID, or nil if it has
	// none that can be used, when it is taken for unknown. The metadata is not changed.
	GetMetadata() *EntityDescriptor
}

// AuthnContextEnforcer is an interface used by samlidp.Provider to decide whether the authentication of a session
// satisfies a RequestedAuthnContext, for single sign-on and for an AuthnQuery alike, which allows the decision to
// differ for each service provider. samlsp.Provider uses it to decide whether an assertion satisfies its own
// RequestedAuthnContext. The default implementation is DefaultAuthnContextEnforcer, which is used if no
// AuthnContextEnforcer is specified.
type AuthnContextEnforcer interface {
	// SatisfiesAuthnContext returns an error if the authentication of session, whose class is
	// session.AuthnContextClassRef or PasswordProtectedTransport when it sets neither a class nor a
	// declaration reference, and whose declaration reference is session.AuthnContextDeclRef, doesn't
	// satisfy requested, which is not nil. serviceProvider is the metadata of the service provider whose
	// AuthnRequest or AuthnQuery has requested in it, which is never nil. SAMLCore §3.3.2.2.1 leaves what is
	// stronger to be "deemed by the responder", so the ranking may be that of the service provider.
	//
	// ServeSSO calls it once for each AuthnStatement of the assertion, with a copy of the session whose
	// AuthnContextClassRef, AuthnContextDeclRef and AuthenticatingAuthorities are those that the
	// statement asserts, empty where it asserts none, so that a custom AssertionMaker is held to what it
	// asserts. The service provider receives a NoAuthnContext status, not the error.
	// ServeAuthnQuery calls it for each session of the principal, and leaves out those that return an
	// error.
	//
	// samlsp.Provider calls it for the AuthnStatements of an assertion that it received, with its own metadata and a
	// Session that has nothing but what the statement asserts: those three fields, its AuthnInstant as CreateTime and
	// its SessionIndex as Index. The assertion is refused if it returns an error for each of them.
	SatisfiesAuthnContext(ctx context.Context, serviceProvider *EntityDescriptor, requested *RequestedAuthnContext, session *Session) error
}

// DefaultAuthnContextEnforcer applies the comparison rules of SAMLCore §3.3.2.2.1 to the kind of
// reference that the request lists: the class of the session when it lists classes, and the declaration
// reference of the session when it lists declaration references, which are compared by the same rules.
// The two kinds are never compared with each other, and a request that lists both is refused.
type DefaultAuthnContextEnforcer struct {
	// Strength ranks authentication context classes and declaration references, where a greater value
	// is stronger. It is needed for the minimum, maximum and better comparisons, as the specification
	// leaves the ordering to the identity provider. References that share a value are
	// equally strong. A reference that isn't listed is only equal to itself.
	Strength map[string]int

	// ServiceProviderStrength ranks the references for the service provider with the entity ID, as Strength
	// does, in place of Strength. A service provider that isn't listed is ranked by Strength, and one that is
	// listed with an empty map has nothing ranked.
	ServiceProviderStrength map[string]map[string]int
}

// SatisfiesAuthnContext implements AuthnContextEnforcer.
// With minimum and maximum the reference of the session must be at least as strong as, or no stronger
// than, one of the requested references, and with better it must be stronger than one of them. They are
// ranked by the ServiceProviderStrength of the service provider if it has one, and otherwise by Strength.
//
// ASVS v5.0.0-6.8.4: when a certain authentication strength is expected, what the identity provider states must be
// verified. A reference that is not ranked satisfies nothing but itself, and an unknown Comparison is refused.
func (e DefaultAuthnContextEnforcer) SatisfiesAuthnContext(_ context.Context, serviceProvider *EntityDescriptor, requested *RequestedAuthnContext, session *Session) error {
	strength := e.Strength

	if serviceProvider != nil {
		if ranking, ok := e.ServiceProviderStrength[serviceProvider.EntityID]; ok {
			strength = ranking
		}
	}

	var satisfies func(asserted, class string) bool

	switch requested.Comparison {
	case "", AuthnContextComparisonExact:
		satisfies = func(asserted, class string) bool { return asserted == class }
	case AuthnContextComparisonMinimum:
		satisfies = func(asserted, class string) bool {
			return asserted == class || strengthRanks(strength, asserted, class) && compareStrength(strength, asserted, class) >= 0
		}
	case AuthnContextComparisonMaximum:
		satisfies = func(asserted, class string) bool {
			return asserted == class || strengthRanks(strength, asserted, class) && compareStrength(strength, asserted, class) <= 0
		}
	case AuthnContextComparisonBetter:
		satisfies = func(asserted, class string) bool { return compareStrength(strength, asserted, class) > 0 }
	default:
		return fmt.Errorf("unknown comparison %q", requested.Comparison)
	}

	asserted, wanted, err := e.requestedReferences(requested, session)
	if err != nil {
		return err
	}

	if !slices.ContainsFunc(wanted, func(reference string) bool { return satisfies(asserted, reference) }) {
		return fmt.Errorf("the reference %q doesn't satisfy the %q comparison", asserted, requested.Comparison)
	}

	return nil
}

// requestedReferences returns the reference of session that is compared, and the references of requested
// that it is compared with, which are both declaration references if requested lists declaration
// references and both classes otherwise. SAMLCore §3.3.2.2.1 allows a set of either kind, not both.
func (e DefaultAuthnContextEnforcer) requestedReferences(requested *RequestedAuthnContext, session *Session) (asserted string, wanted []string, err error) {
	switch {
	case len(requested.AuthnContextClassRefs) != 0 && len(requested.AuthnContextDeclRefs) != 0:
		return "", nil, fmt.Errorf("the request lists both an AuthnContextClassRef and an AuthnContextDeclRef, which SAMLCore §3.3.2.2.1 does not allow")
	case len(requested.AuthnContextDeclRefs) != 0:
		asserted, wanted = strings.TrimSpace(session.AuthnContextDeclRef), requested.AuthnContextDeclRefs
	default:
		asserted, wanted = session.AuthnContextClass(), requested.AuthnContextClassRefs
	}

	if asserted == "" {
		return "", nil, fmt.Errorf("the session states no reference of the kind that the request lists")
	}

	return asserted, wanted, nil
}

// AuthnContextClass returns the authentication context class that is stated for the session, which an
// AuthnContextEnforcer compares with the classes that a request lists. That is PasswordProtectedTransport when the
// session sets neither a class nor a declaration reference, and empty when it sets only a declaration reference. A
// class or declaration reference that is blank is absent.
//
// ASVS v5.0.0-6.8.4: if the identity provider states no strength, the documented fallback must assume the weakest
// mechanism, which is a password here.
func (s *Session) AuthnContextClass() string {
	class, declRef := strings.TrimSpace(s.AuthnContextClassRef), strings.TrimSpace(s.AuthnContextDeclRef)
	if class != "" || declRef != "" {
		return class
	}

	return AuthnContextClassPasswordProtectedTransport
}

// compareStrength returns a positive number if a is stronger than b by strength, a negative number if it is
// weaker, and zero if they are equally strong or either is not ranked.
func compareStrength(strength map[string]int, a, b string) int {
	if !strengthRanks(strength, a, b) {
		return 0
	}

	return cmp.Compare(strength[a], strength[b])
}

// strengthRanks reports whether strength ranks both a and b, so that compareStrength returning zero means they are
// equally strong.
func strengthRanks(strength map[string]int, a, b string) bool {
	_, okA := strength[a]
	_, okB := strength[b]

	return okA && okB
}

// Clone returns a copy of a which shares none of its values with it, for one that is given the attribute of another,
// such as an entity that inherits the attributes of its group, and may change it.
func (a Attribute) Clone() Attribute {
	a.Attrs = slices.Clone(a.Attrs)

	a.Values = slices.Clone(a.Values)
	for i, value := range a.Values {
		if value.NameID != nil {
			nameID := *value.NameID
			a.Values[i].NameID = &nameID
		}
	}

	return a
}
