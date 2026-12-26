// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/xmlenc"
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
	// which must never change or be given to another principal. One that ValidateSubjectIdentifier
	// refuses is not stated. PersistentNameIDProvider derives its identifiers from it when it is set and
	// PrincipalKey is not.
	SubjectID string

	// PrincipalKey is an opaque key of the principal of the application's own, such as the ID of the user in a
	// directory, which is never stated. It must never change for a principal and never be given to another.
	// PersistentNameIDProvider derives its identifiers from it when it is set, before SubjectID, so that the scope
	// of the subject-id can change without changing a persistent NameID (SAMLCore §8.3.7).
	//
	// It is also what the limits of a PrincipalReplayStore and a MemoryArtifactStore are counted by. If it is empty that
	// is the first of SubjectID, UserName, NameID and ID that is set, and the application is responsible for that being
	// the same at every login.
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
	// DefaultAttributeReleasePolicy.EntityCategoryAttributes.
	UserDisplayName string `json:",omitempty"`

	EduPersonPrincipalName string `json:",omitempty"`

	CustomAttributes []Attribute

	// AuthnContextClassRef is the authentication context class of the session, such as
	// https://refeds.org/profile/mfa, which DefaultAssertionMaker asserts. If the session sets neither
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
	ClientAddress string `json:",omitempty"`
}

// SessionProvider is an interface used by IdentityProvider to determine the
// Session associated with a request. See the example of [NewIdentityProvider].
type SessionProvider interface {
	// GetSession returns the remote user session associated with the http.Request.
	//
	// If the request is not associated with a session, GetSession either completes the HTTP request itself, such as
	// with a login page, and returns no session and no error, or returns an error, and writes nothing. The identity
	// provider answers an error: a request of ServeSSO with a signed response that has the status of the StatusError
	// in it, such as ErrAuthnFailed or ErrRequestDenied, and one of ServeIDPInitiated, which has no request to
	// answer, with its HTTP status. Any other error is ErrServerError, and its text is not sent. The failure is
	// reported to the Observer.
	GetSession(ctx context.Context, w http.ResponseWriter, r *http.Request, req *IdpAuthnRequest) (*Session, error)
}

// PassiveSessionProvider is an optional interface of a SessionProvider, which is required to serve
// a request with IsPassive set. Without it those requests receive a NoPassive status, because
// GetSession is allowed to interact with the user.
type PassiveSessionProvider interface {
	// GetPassiveSession returns the session of the remote user without any interaction, or no session and no
	// error if that isn't possible, which is answered with a NoPassive status. It has no http.ResponseWriter
	// because it must not write a response. If req.Request.ForceAuthn is also set, it must return no session unless
	// it can authenticate the user directly with no interaction. An error is for when it can't tell, such as a
	// session store that failed, and is answered as that of GetSession is.
	GetPassiveSession(ctx context.Context, r *http.Request, req *IdpAuthnRequest) (*Session, error)
}

// ForceAuthnSessionProvider is an optional interface of a SessionProvider, which is required to serve
// a request with ForceAuthn set. Without it those requests receive an AuthnFailed status, because
// GetSession is allowed to rely on an existing session.
type ForceAuthnSessionProvider interface {
	// GetForcedSession authenticates the remote user directly and returns the resulting session. It
	// must not rely on an existing session. Otherwise it follows the rules of GetSession: if it has
	// no session yet, it completes the HTTP request and returns no session and no error, or returns an
	// error. That includes when a login form re-presents the request, which arrives here again.
	GetForcedSession(ctx context.Context, w http.ResponseWriter, r *http.Request, req *IdpAuthnRequest) (*Session, error)
}

// ECPSessionProvider is an optional interface of a SessionProvider, which is required to serve the Enhanced Client
// or Proxy profile with ServeECP. That profile has no browser to show a login page to, and leaves how the client
// authenticates the principal to the identity provider (ECP v2.0 §2.3.5), so GetSession is never used for it.
type ECPSessionProvider interface {
	// GetECPSession authenticates the principal from r, which is the SOAP request of the client, and returns the
	// session, or completes the HTTP request and returns no session and no error. The usual means is HTTP Basic
	// credentials, for which the response to a request without valid ones is a 401 with a WWW-Authenticate header,
	// which the client answers by sending the request again (ECP v2.0 §2.3.4). A session cookie that the client
	// kept from an earlier exchange may also be relied on, unless req.Request.ForceAuthn is true, when the
	// principal must be authenticated freshly from the credentials in r.
	//
	// To refuse the principal with a SAML status that the service provider receives, such as for a disabled
	// account, return ErrAuthnFailed and write nothing. An error is answered as that of GetSession is, and
	// reported to the Observer as the EventECP.
	//
	// It is called once req is valid, so req.ServiceProviderMetadata is the service provider that the assertion is
	// for. The client is not the service provider and r isn't authenticated by req, even when req is signed: the
	// credentials in r are the only evidence of who the principal is. The assertion is returned to the client in
	// the response to r, so credentials must only be accepted over a channel that protects them, such as TLS.
	// The body of r has been read.
	GetECPSession(ctx context.Context, w http.ResponseWriter, r *http.Request, req *IdpAuthnRequest) (*Session, error)
}

// ServiceProviderProvider is an interface used by IdentityProvider to look up
// service provider metadata for a request.
type ServiceProviderProvider interface {
	// GetServiceProvider returns the Service Provider metadata for the
	// service provider ID, which is typically the service provider's
	// metadata URL. If an appropriate service provider cannot be found then
	// the returned error must be or wrap os.ErrNotExist. If it is not found because the metadata that the provider
	// has for it has expired, the error may also wrap ErrServiceProviderMetadataExpired, which the identity
	// provider then wraps in the ErrUnknownServiceProvider that it fails with.
	//
	// The EntityID of the metadata must be exactly serviceProviderID. IdentityProvider takes the service provider
	// for unknown otherwise.
	//
	// IdentityProvider drops expired metadata and descriptors itself (see CurrentMetadata), so a provider
	// may return the stored metadata as is. ParseServiceProviderMetadata and
	// IdentityProvider.CheckServiceProviderMetadata are there for registering metadata.
	GetServiceProvider(ctx context.Context, serviceProviderID string) (RegisteredServiceProvider, error)
}

// RegisteredServiceProvider is a service provider that a ServiceProviderProvider has. An *EntityDescriptor is one, for an
// application that keeps nothing but the metadata.
type RegisteredServiceProvider interface {
	// GetEntityID returns the entity ID of the service provider.
	GetEntityID() string

	// GetMetadata returns the metadata of the service provider, whose EntityID is that of GetEntityID, or nil if it has
	// none that can be used, when it is taken for unknown. The metadata is not changed.
	GetMetadata() *EntityDescriptor
}

// IssuanceServiceProvider is a RegisteredServiceProvider that has settings of its own for how messages are signed and
// encrypted for it and how long its assertions are valid, which the DefaultIssuancePolicy uses.
type IssuanceServiceProvider interface {
	RegisteredServiceProvider

	// GetIssuance returns the settings. A field that is zero leaves the setting of the identity provider as it is. An
	// entry for the service provider in DefaultIssuancePolicy.ServiceProviders is used in its place.
	GetIssuance() ServiceProviderIssuance
}

// NameIDFormatsServiceProvider is a RegisteredServiceProvider that has NameID formats of its own.
type NameIDFormatsServiceProvider interface {
	RegisteredServiceProvider

	// GetNameIDFormats returns the formats of the NameID for a request that leaves the format open, in order of
	// preference, in place of those that the metadata lists. None leaves those of the metadata. A format that the
	// NameIDProvider doesn't support is skipped.
	GetNameIDFormats() []string
}

// AssertionMaker is an interface used by IdentityProvider to construct the
// assertion for a request. The default implementation is DefaultAssertionMaker,
// which is used if not AssertionMaker is specified.
type AssertionMaker interface {
	// MakeAssertion constructs an assertion from session and the request and
	// assigns it to req.Assertion.
	MakeAssertion(ctx context.Context, req *IdpAuthnRequest, session *Session) error
}

// NameIDPolicyEnforcer is an interface used by IdentityProvider to decide whether an assertion
// satisfies the NameIDPolicy of its request, which allows the decision to differ for each service
// provider. The default implementation is DefaultNameIDPolicyEnforcer, which is used if no
// NameIDPolicyEnforcer is specified.
type NameIDPolicyEnforcer interface {
	// EnforceNameIDPolicy returns an error if req.Assertion doesn't satisfy req.Request.NameIDPolicy,
	// which is not nil. The service provider receives an InvalidNameIDPolicy status, not the error.
	//
	// This is where to check AllowCreate, which the default implementation can't: only the identity
	// provider knows whether an identifier has already been established for this principal.
	EnforceNameIDPolicy(ctx context.Context, req *IdpAuthnRequest, session *Session) error
}

// AuthnContextEnforcer is an interface used by IdentityProvider to decide whether the authentication of
// a session satisfies a RequestedAuthnContext, for single sign-on and for an AuthnQuery alike, which allows the
// decision to differ for each service provider. ServiceProvider uses it to decide whether an assertion satisfies its own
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
	// ServiceProvider calls it for the AuthnStatements of an assertion that it received, with its own metadata and a
	// Session that has nothing but what the statement asserts: those three fields, its AuthnInstant as CreateTime and
	// its SessionIndex as Index. The assertion is refused if it returns an error for each of them.
	SatisfiesAuthnContext(ctx context.Context, serviceProvider *EntityDescriptor, requested *RequestedAuthnContext, session *Session) error
}

// SubjectEnforcer is an interface used by IdentityProvider to decide whether an assertion is about
// the principal that its request names. The default implementation is DefaultSubjectEnforcer, which
// is used if no SubjectEnforcer is specified.
type SubjectEnforcer interface {
	// EnforceSubject returns an error if req.Assertion doesn't strongly match req.Request.Subject,
	// which is not nil, as SAMLCore §3.4.1 requires. The service provider receives an AuthnFailed
	// status, not the error.
	//
	// If the request named the principal with an EncryptedID, which req.SubjectEncrypted reports, the NameID
	// of req.Request.Subject is the identifier that it held, and req.Assertion has the NameID that is then
	// sent as an EncryptedID. It is not called for an EncryptedID that doesn't identify a principal, which
	// always gets the AuthnFailed status.
	//
	// This is where to accept an identifier in another format which refers to the same principal,
	// which the default implementation can't recognise.
	EnforceSubject(ctx context.Context, req *IdpAuthnRequest, session *Session) error
}

// ServiceProviderEncryptionKey is a key of a service provider that the identity provider is about to encrypt to,
// as its metadata gives it. The Metadata Interoperability Profile has a KeyDescriptor give its key as a
// certificate, as a bare key in a ds:KeyValue, or as both (MetaIOP §2.5.1), and requires a consumer of metadata
// to support each (MetaIOP §2.6.1).
type ServiceProviderEncryptionKey struct {
	// Certificate is the certificate that the KeyDescriptor holds, or nil when it gives the key only as a
	// ds:KeyValue or a dsig11:DEREncodedKeyValue. There is then no validity period and no key usage to check.
	Certificate *x509.Certificate

	// PublicKey is the key that is encrypted to: that of Certificate, or else of the ds:RSAKeyValue. It is an
	// *rsa.PublicKey, whose key is transported with RSA-OAEP, or an *ecdsa.PublicKey on P-256, P-384 or P-521, with
	// which a key is agreed by ECDH-ES (XML Encryption 1.1 §5.6.4), or an *mlkem.EncapsulationKey768 or
	// *mlkem.EncapsulationKey1024, which a key is encapsulated to with ML-KEM. It is never nil when an
	// EncryptionKeyEnforcer is asked.
	PublicKey crypto.PublicKey
}

// EncryptionKeyEnforcer is an interface used by IdentityProvider to decide whether the key in the metadata of a
// service provider may be used to encrypt assertions to it, which allows the decision to differ for each service
// provider. The default implementation is DefaultEncryptionKeyEnforcer, which is used if no EncryptionKeyEnforcer
// is specified. It is asked about every key before anything is encrypted to it, whichever form the metadata gives
// the key in.
type EncryptionKeyEnforcer interface {
	// EnforceEncryptionKey returns an error if key, which was taken from the selected SPSSODescriptor of
	// req.ServiceProviderMetadata, must not be used to encrypt the assertion. The login then fails without a
	// response: the assertion is never sent in plaintext, and no other key of the service provider is tried in
	// its place.
	//
	// It is also asked before an assertion is encrypted in answer to a request of the assertion query
	// and request protocol. There is then no AuthnRequest, and req holds only the IDP, HTTPRequest,
	// ServiceProviderMetadata, SPSSODescriptor and Now. A refusal there is a Responder status.
	//
	// It is also asked before the NameID of a LogoutRequest is encrypted to a service provider that
	// was sent an EncryptedID, and before the identifier of a NameIDMappingResponse is encrypted to the service
	// provider it is mapped for. There is then no AuthnRequest, and req only has its IDP,
	// ServiceProviderMetadata, SPSSODescriptor and Now, and as HTTPRequest a request of the identity
	// provider's own making to its logout URL. A refusal skips that service provider, or refuses the mapping.
	EnforceEncryptionKey(ctx context.Context, req *IdpAuthnRequest, key ServiceProviderEncryptionKey) error
}

// ElementEncryptionPolicy is an interface used by IdentityProvider to decide which parts of an assertion are
// encrypted on their own, as an EncryptedID or an EncryptedAttribute, which allows the decision to differ for each
// service provider. The default implementation is DefaultElementEncryptionPolicy, which is used if no
// ElementEncryptionPolicy is specified.
//
// It applies to the assertion of any AssertionMaker, when MakeAssertionEl encrypts and signs it. The parts are
// encrypted to the key that the assertion is encrypted to, with the same algorithms, so if the service provider
// has no encryption key and a part must be encrypted, no assertion is sent. The whole assertion is still
// encrypted afterwards, unless the IssuancePolicy gives NoAssertionEncryption for the service provider, and it is
// then sent signed, with those parts as the only ciphertext in it.
type ElementEncryptionPolicy interface {
	// EncryptNameID reports whether the NameID of req.Assertion is sent as an EncryptedID although the request
	// didn't ask for the encrypted format, which SAMLCore §3.4.1.1 allows the policies of an identity provider
	// to require. It isn't asked when the request did.
	EncryptNameID(ctx context.Context, req *IdpAuthnRequest) bool

	// EncryptAttribute reports whether attribute, which is one of req.Assertion, is sent as an
	// EncryptedAttribute (SAMLCore §2.7.3.2).
	EncryptAttribute(ctx context.Context, req *IdpAuthnRequest, attribute Attribute) bool
}

// DefaultElementEncryptionPolicy is the default ElementEncryptionPolicy. With no options set it encrypts no part
// of an assertion on its own, so an EncryptedID is only sent to a service provider that requests one.
type DefaultElementEncryptionPolicy struct {
	// NameIDServiceProviders lists the entity IDs of the service providers that are always sent an EncryptedID.
	NameIDServiceProviders []string

	// AttributeServiceProviders lists the entity IDs of the service providers that are sent every attribute as
	// an EncryptedAttribute.
	AttributeServiceProviders []string
}

// EncryptNameID implements ElementEncryptionPolicy.
func (p DefaultElementEncryptionPolicy) EncryptNameID(_ context.Context, req *IdpAuthnRequest) bool {
	return req.serviceProviderMetadata != nil && slices.Contains(p.NameIDServiceProviders, req.serviceProviderMetadata.EntityID)
}

// EncryptAttribute implements ElementEncryptionPolicy.
func (p DefaultElementEncryptionPolicy) EncryptAttribute(_ context.Context, req *IdpAuthnRequest, _ Attribute) bool {
	return req.serviceProviderMetadata != nil && slices.Contains(p.AttributeServiceProviders, req.serviceProviderMetadata.EntityID)
}

// AttributeReleaseRequest describes what an AttributeReleasePolicy is asked to release attributes for:
// an assertion of single sign-on, or the answer to an AttributeQuery.
type AttributeReleaseRequest struct {
	// HTTPRequest is the request being served. For an AttributeQuery it comes from the server of the
	// service provider, not the browser of the principal.
	HTTPRequest *http.Request

	// ServiceProviderMetadata is the metadata of the service provider that receives the attributes.
	ServiceProviderMetadata *EntityDescriptor

	// Ceiling is the AttributeConsumingService of the metadata of the service provider that describes
	// the attributes it wants, or nil if there is none. For single sign-on it is the service that
	// IdpAuthnRequest.AttributeConsumingService returns. For an AttributeQuery it is the default
	// service, which single sign-on uses for a request without an index, so that a query is never
	// answered with more than single sign-on would state.
	Ceiling *AttributeConsumingService

	// Requested lists the attributes that an AttributeQuery names (SAMLCore §3.3.2.3). It is empty for
	// single sign-on and for a query that names none, which asks for every attribute that policy
	// allows. The candidates are not narrowed to these, so that the policy decides as it does for single
	// sign-on, and what the policy returns is narrowed to them.
	Requested []Attribute

	// AuthnRequest is the request, for single sign-on, and nil for an AttributeQuery.
	AuthnRequest *IdpAuthnRequest

	// Query is the query, for an AttributeQuery, and nil for single sign-on.
	Query *IdpQueryRequest
}

// AttributeReleasePolicy is an interface used by DefaultAssertionMaker and ServeAttributeQuery to decide
// which attributes of the principal are stated to a service provider, which allows the decision to
// differ for each service provider. The default implementation is DefaultAttributeReleasePolicy, which
// is used if no AttributeReleasePolicy is specified.
type AttributeReleasePolicy interface {
	// ReleaseAttributes returns the attributes of candidates that are stated to the service provider of
	// req. candidates holds every attribute that can be stated about the principal of session, and may
	// be modified or returned. req.Ceiling is the service that describes the attributes the service
	// provider wants, if any.
	//
	// If no attributes are returned the assertion has no AttributeStatement, because SAMLCore
	// §2.7.3 requires every AttributeStatement to hold at least one attribute, and an AttributeQuery is
	// answered with no assertion. If an error is returned no assertion is made, and the request
	// receives a Responder status.
	ReleaseAttributes(ctx context.Context, req AttributeReleaseRequest, session *Session, candidates []Attribute) ([]Attribute, error)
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
// session sets neither a class nor a declaration reference, and empty when it sets only a declaration reference. A class
// or declaration reference that is blank is absent.
func (s *Session) AuthnContextClass() string {
	class, declRef := strings.TrimSpace(s.AuthnContextClassRef), strings.TrimSpace(s.AuthnContextDeclRef)
	if class != "" || declRef != "" {
		return class
	}

	return AuthnContextClassPasswordProtectedTransport
}

// sessionAuthnContext returns the authentication context that is stated for session: its class, its
// declaration reference, and its authenticating authorities without those that are blank, leaving out
// whatever is empty (SAMLCore §2.7.2.2).
func sessionAuthnContext(session *Session) AuthnContext {
	var authn AuthnContext

	if class := session.AuthnContextClass(); class != "" {
		authn.AuthnContextClassRef = &AuthnContextClassRef{Value: class}
	}

	if declRef := strings.TrimSpace(session.AuthnContextDeclRef); declRef != "" {
		authn.AuthnContextDeclRef = &AuthnContextDeclRef{Value: declRef}
	}

	for _, authority := range session.AuthenticatingAuthorities {
		if strings.TrimSpace(authority) != "" {
			authn.AuthenticatingAuthorities = append(authn.AuthenticatingAuthorities, authority)
		}
	}

	return authn
}

// satisfiesAuthnContext returns an error unless every AuthnStatement of assertion satisfies requested of the
// service provider with that metadata, by asking the AuthnContextEnforcer about a copy of session with the class,
// declaration reference and authorities that the statement asserts.
func (idp *IdentityProvider) satisfiesAuthnContext(ctx context.Context, serviceProvider *EntityDescriptor, requested *RequestedAuthnContext, assertion *Assertion, session *Session) error {
	if assertion == nil || len(assertion.AuthnStatements) == 0 {
		return fmt.Errorf("assertion has no AuthnStatement")
	}

	enforcer := idp.authnContextEnforcer(ctx)

	for _, statement := range assertion.AuthnStatements {
		asserted, err := assertedSession(*session, statement.AuthnContext)
		if err != nil {
			return err
		}

		if err := enforcer.SatisfiesAuthnContext(ctx, serviceProvider, requested, asserted); err != nil {
			return err
		}
	}

	return nil
}

// assertedSession returns session with the class, declaration reference and authorities that authn, the AuthnContext of
// an AuthnStatement, asserts in place of its own. It returns an error if authn has neither reference: the default class
// belongs to sessions, not statements, so a blank reference is absent.
func assertedSession(session Session, authn AuthnContext) (*Session, error) {
	session.AuthnContextClassRef, session.AuthnContextDeclRef = "", ""
	session.AuthenticatingAuthorities = slices.Clone(authn.AuthenticatingAuthorities)

	if authn.AuthnContextClassRef != nil && strings.TrimSpace(authn.AuthnContextClassRef.Value) != "" {
		session.AuthnContextClassRef = authn.AuthnContextClassRef.Value
	}

	if authn.AuthnContextDeclRef != nil && strings.TrimSpace(authn.AuthnContextDeclRef.Value) != "" {
		session.AuthnContextDeclRef = authn.AuthnContextDeclRef.Value
	}

	if session.AuthnContextClassRef == "" && session.AuthnContextDeclRef == "" {
		return nil, errors.New("an AuthnStatement has neither an AuthnContextClassRef nor an AuthnContextDeclRef")
	}

	return &session, nil
}

// authnContextEnforcer returns the AuthnContextEnforcer of idp, or DefaultAuthnContextEnforcer if there
// is none.
func (idp *IdentityProvider) authnContextEnforcer(ctx context.Context) AuthnContextEnforcer {
	if idp.Config.GetAuthnContextEnforcer(ctx) != nil {
		return idp.Config.GetAuthnContextEnforcer(ctx)
	}

	return DefaultAuthnContextEnforcer{}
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

// IdentityProvider implements the SAML Identity Provider role (IDP).
//
// An identity provider receives SAML assertion requests and responds
// with SAML Assertions.
//
// Nothing is logged by the identity provider. Every request that it has finished with, and everything that
// goes wrong on the way, is reported to the Observer as an Event.
type IdentityProvider struct {
	// Store has the registered service providers, and what the identity provider records. It is asked like Config, and is
	// required. IdentityProviderStore is the implementation with a field for each store.
	Store IdentityProviderStorage

	// Config is asked for each setting whenever it is needed, with the context of the request that is served, so one
	// that depends on the context can configure each request differently. It is required. IdentityProviderConfig is the
	// implementation with a field for each setting.
	Config IdentityProviderConfigurator
}

// NewIdentityProvider returns an IdentityProvider with the store and the config.
func NewIdentityProvider(store IdentityProviderStorage, config IdentityProviderConfigurator) *IdentityProvider {
	return &IdentityProvider{Store: store, Config: config}
}

// CheckServiceProviderEndpoint returns an error that wraps ErrInsecureEndpoint if the identity
// provider would refuse to send a response to location, which must be an absolute https URL or an
// http URL on a loopback host, unless AllowInsecureServiceProviderEndpoints allows any http URL.
// A ServiceProviderProvider can use it to refuse unusable metadata when it is registered.
func (idp *IdentityProvider) CheckServiceProviderEndpoint(ctx context.Context, location string) error {
	if isSecureEndpointLocation(location) {
		return nil
	}

	if idp.Config.GetAllowInsecureServiceProviderEndpoints(ctx) && endpointScheme(location) == "http" {
		return nil
	}

	return fmt.Errorf("cannot send a response to %q: %w", location, ErrInsecureEndpoint)
}

// CheckServiceProviderBackChannelEndpoint returns an error that wraps ErrInsecureEndpoint if the
// identity provider would refuse to send a back-channel message, such as a LogoutRequest over SOAP,
// to location, which must pass CheckServiceProviderEndpoint and be an absolute https URL, unless
// AllowInsecureServiceProviderEndpoints allows any http URL. Unlike CheckServiceProviderEndpoint, an
// http URL on a loopback host is not exempt: that exemption is for messages the browser delivers,
// whereas a back-channel message is sent by the identity provider itself, and a loopback URL would
// reach services on its own host. A ServiceProviderProvider can use it to refuse unusable metadata
// when it is registered.
func (idp *IdentityProvider) CheckServiceProviderBackChannelEndpoint(ctx context.Context, location string) error {
	if err := idp.CheckServiceProviderEndpoint(ctx, location); err != nil {
		return err
	}

	if idp.Config.GetAllowInsecureServiceProviderEndpoints(ctx) || endpointScheme(location) == "https" {
		return nil
	}

	return fmt.Errorf("cannot send a back-channel message to %q: %w", location, ErrInsecureEndpoint)
}

// checkServiceProviderBindingEndpoint checks location with CheckServiceProviderBackChannelEndpoint if
// binding is a back-channel binding, which the identity provider sends itself, and otherwise with
// CheckServiceProviderEndpoint.
func (idp *IdentityProvider) checkServiceProviderBindingEndpoint(ctx context.Context, binding, location string) error {
	if binding == SOAPBinding {
		return idp.CheckServiceProviderBackChannelEndpoint(ctx, location)
	}

	return idp.CheckServiceProviderEndpoint(ctx, location)
}

// endpointScheme returns the lower case scheme of location if it is an absolute URL with a host, or
// otherwise the empty string. The scheme is case-insensitive, RFC 3986 §3.1.
func endpointScheme(location string) string {
	u, err := url.Parse(location)
	if err != nil || u.Opaque != "" || u.Hostname() == "" {
		return ""
	}

	return strings.ToLower(u.Scheme)
}

// isSecureEndpointLocation returns true if location is an absolute https URL, or an http URL whose
// host is loopback. Browsers treat both as secure contexts, W3C Secure Contexts §3.2, and so does
// this identity provider.
func isSecureEndpointLocation(location string) bool {
	switch endpointScheme(location) {
	case "https":
		return true
	case "http":
		u, _ := url.Parse(location)
		return isLoopbackHost(u.Hostname())
	default:
		return false
	}
}

// isLoopbackHost returns true if host is localhost or a name within it, RFC 6761 §6.3, or a loopback
// IP address, which includes an IPv4 loopback address mapped to IPv6.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}

	addr, err := netip.ParseAddr(host)

	return err == nil && addr.Unmap().IsLoopback()
}

// ClockSkew returns the clock skew that MaxClockSkew allows.
func (idp *IdentityProvider) clockSkew(ctx context.Context) timeutil.Skew {
	return timeutil.NewSkew(idp.Config.GetMaxClockSkew(ctx))
}

// now returns the time of the Clock.
func (idp *IdentityProvider) now(ctx context.Context) time.Time {
	return timeutil.Now(idp.Config.GetClock(ctx))
}

// maxIssueDelay returns MaxIssueDelay, or DefaultMaxIssueDelay if it is not set.
func (idp *IdentityProvider) maxIssueDelay(ctx context.Context) time.Duration {
	if idp.Config.GetMaxIssueDelay(ctx) == 0 {
		return DefaultMaxIssueDelay
	}

	return idp.Config.GetMaxIssueDelay(ctx)
}

// maxAuthnRequestAge returns MaxAuthnRequestAge, or MaxIssueDelay if it is not set.
func (idp *IdentityProvider) maxAuthnRequestAge(ctx context.Context) time.Duration {
	if idp.Config.GetMaxAuthnRequestAge(ctx) == 0 {
		return idp.maxIssueDelay(ctx)
	}

	return idp.Config.GetMaxAuthnRequestAge(ctx)
}

// Metadata returns the metadata structure for this identity provider.
func (idp *IdentityProvider) Metadata(ctx context.Context) *EntityDescriptor {
	return idp.metadata(ctx, idp.Config.GetSigningKeys(ctx))
}

// metadata returns the Metadata with the certificates of keys, which are SigningKeys.
func (idp *IdentityProvider) metadata(ctx context.Context, keys []SigningKey) *EntityDescriptor {
	var validDuration time.Duration
	if idp.Config.GetValidDuration(ctx) != nil {
		validDuration = *idp.Config.GetValidDuration(ctx)
	} else {
		validDuration = DefaultValidDuration
	}

	published := publishedSigningCertificates(keys)
	keyDescriptors := make([]KeyDescriptor, 0, len(published)+1)

	// The Metadata Interoperability Profile §2.5.1 requires each key to be placed in its own KeyDescriptor, with a
	// single certificate.
	for _, cert := range published {
		keyDescriptors = append(keyDescriptors, signingKeyDescriptor(base64.StdEncoding.EncodeToString(cert.Raw)))
	}

	// What is encrypted to the identity provider is the EncryptedID or NewEncryptedID of a request (SAMLProfiles
	// §4.4.5), which it can only decrypt with a private key it holds: EncryptionKey. A signing key is not advertised
	// for encryption. The authorities that answer queries accept an EncryptedID too, so they publish the same keys
	// (SAMLMeta §2.4.1).
	if keyDescriptor, ok := idp.encryptionKeyDescriptor(ctx); ok {
		keyDescriptors = append(keyDescriptors, keyDescriptor)
	}

	formats := idp.nameIDProvider(ctx).NameIDFormats(ctx)

	nameIDFormats := make([]NameIDFormat, 0, len(formats))
	for _, format := range formats {
		nameIDFormats = append(nameIDFormats, NameIDFormat(format))
	}

	ed := &EntityDescriptor{
		EntityID:      idp.entityID(ctx),
		ValidUntil:    RelaxedTime{Time: idp.now(ctx).Add(validDuration)},
		CacheDuration: newXSDDuration(validDuration),
		IDPSSODescriptors: []IDPSSODescriptor{
			{
				SSODescriptor: SSODescriptor{
					RoleDescriptor: RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
						KeyDescriptors:             keyDescriptors,
					},
					NameIDFormats: nameIDFormats,
				},
				SingleSignOnServices: []Endpoint{
					{
						Binding:  HTTPRedirectBinding,
						Location: urlString(idp.Config.GetSSOURL(ctx)),
					},
					{
						Binding:  HTTPPostBinding,
						Location: urlString(idp.Config.GetSSOURL(ctx)),
					},
					{
						Binding:  HTTPPostSimpleSignBinding,
						Location: urlString(idp.Config.GetSSOURL(ctx)),
					},
				},
			},
		},
	}

	// ECP v2.0 §2.3.10: the endpoint that a client relays requests to has the SOAP binding.
	if _, ok := idp.Config.GetSessionProvider(ctx).(ECPSessionProvider); ok && urlString(idp.Config.GetECPURL(ctx)) != "" {
		ed.IDPSSODescriptors[0].SingleSignOnServices = append(ed.IDPSSODescriptors[0].SingleSignOnServices, Endpoint{
			Binding:  SOAPBinding,
			Location: urlString(idp.Config.GetECPURL(ctx)),
		})
	}

	if idp.Config.GetWantAuthnRequestsSigned(ctx) {
		ed.IDPSSODescriptors[0].WantAuthnRequestsSigned = new(true)
	}

	if urlString(idp.Config.GetLogoutURL(ctx)) != "" {
		ed.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{
			{
				Binding:  HTTPRedirectBinding,
				Location: urlString(idp.Config.GetLogoutURL(ctx)),
			},
			{
				Binding:  HTTPPostBinding,
				Location: urlString(idp.Config.GetLogoutURL(ctx)),
			},
			{
				Binding:  HTTPPostSimpleSignBinding,
				Location: urlString(idp.Config.GetLogoutURL(ctx)),
			},
		}
	}

	if idp.Store.GetLogoutSessionProvider(ctx) != nil && urlString(idp.Config.GetSOAPLogoutURL(ctx)) != "" {
		ed.IDPSSODescriptors[0].SingleLogoutServices = append(ed.IDPSSODescriptors[0].SingleLogoutServices, Endpoint{
			Binding:  SOAPBinding,
			Location: urlString(idp.Config.GetSOAPLogoutURL(ctx)),
		})
	}

	// SAMLBind §3.6.7 as changed by errata E2: an entity that sends messages with the HTTP-Artifact binding
	// lists the indexed endpoints at which its artifacts are resolved. The index is the EndpointIndex of the
	// artifacts (SAMLProf §5.5).
	if idp.artifactEnabled(ctx) {
		ed.IDPSSODescriptors[0].ArtifactResolutionServices = []IndexedEndpoint{
			{
				Binding:  SOAPBinding,
				Location: urlString(idp.Config.GetArtifactResolutionURL(ctx)),
				Index:    artifactResolutionServiceIndex,
			},
		}
	}

	idp.addQueryMetadata(ctx, ed, slices.Clone(keyDescriptors), nameIDFormats)

	idp.nameIDServiceMetadata(ctx, &ed.IDPSSODescriptors[0])

	idp.describeMetadata(ctx, ed)

	return ed
}

// signingKeyDescriptor returns a KeyDescriptor which publishes the base64 encoded certificate for signing.
func signingKeyDescriptor(cert string) KeyDescriptor {
	return KeyDescriptor{
		Use: "signing",
		KeyInfo: KeyInfo{
			X509Data: X509Data{
				X509Certificates: []X509Certificate{
					{Data: cert},
				},
			},
		},
	}
}

// nameIDServiceMetadata lists the name identifier management and mapping services in descriptor: each one
// whose URL is set and which the NameIDProvider can serve (SAMLMeta §2.4.2, §2.4.3). The mapping service is
// only listed with a NameIDMappingPolicy, as without one it refuses every request, and has no
// ResponseLocation, which SAMLMeta §2.4.3 requires to be omitted.
func (idp *IdentityProvider) nameIDServiceMetadata(ctx context.Context, descriptor *IDPSSODescriptor) {
	provider := idp.nameIDProvider(ctx)

	if _, ok := provider.(NameIDManagementProvider); ok {
		if location := urlString(idp.Config.GetManageNameIDURL(ctx)); location != "" {
			descriptor.ManageNameIDServices = append(descriptor.ManageNameIDServices,
				Endpoint{Binding: HTTPRedirectBinding, Location: location},
				Endpoint{Binding: HTTPPostBinding, Location: location},
				Endpoint{Binding: HTTPPostSimpleSignBinding, Location: location})
		}

		if location := urlString(idp.Config.GetSOAPManageNameIDURL(ctx)); location != "" {
			descriptor.ManageNameIDServices = append(descriptor.ManageNameIDServices,
				Endpoint{Binding: SOAPBinding, Location: location})
		}
	}

	if _, ok := provider.(NameIDMappingProvider); ok && idp.Config.GetNameIDMappingPolicy(ctx) != nil {
		if location := urlString(idp.Config.GetNameIDMappingURL(ctx)); location != "" {
			descriptor.NameIDMappingServices = append(descriptor.NameIDMappingServices,
				Endpoint{Binding: SOAPBinding, Location: location})
		}
	}
}

// entityID returns the entity identifier of the identity provider, which is EntityID, or MetadataURL if that is
// empty.
func (idp *IdentityProvider) entityID(ctx context.Context) string {
	if idp.Config.GetEntityID(ctx) != "" {
		return idp.Config.GetEntityID(ctx)
	}

	return urlString(idp.Config.GetMetadataURL(ctx))
}

// checkEntityID returns an error unless the entity identifier is an absolute URI, as SAMLCore §1.3.2 requires, of
// no more than 256 characters, as SAML2Int SDP-G04 requires.
func (idp *IdentityProvider) checkEntityID(ctx context.Context) error {
	entityID := idp.entityID(ctx)
	if utf8.RuneCountInString(entityID) > maxEntityIDLength {
		return fmt.Errorf("the entity ID is longer than %d characters", maxEntityIDLength)
	}

	if strings.ContainsFunc(entityID, unicode.IsSpace) {
		return fmt.Errorf("the entity ID %q contains whitespace", entityID)
	}

	if u, err := url.Parse(entityID); err != nil || !u.IsAbs() {
		return fmt.Errorf("the entity ID %q is not an absolute URI", entityID)
	}

	return nil
}

// checkSigningKeySize returns an error if public is an ECDSA key on a curve of fewer than 256 bits, such as
// P-224, which SAML2Int SDP-MD07 does not allow, or an RSA key longer than MaximumRSAKeySize. An RSA key is not
// checked for being too short.
func checkSigningKeySize(public crypto.PublicKey) error {
	if err := rsakey.Check(public); err != nil {
		return fmt.Errorf("the signing key of the identity provider can't be used: %w", err)
	}

	if key, ok := public.(*ecdsa.PublicKey); ok && key.Curve != nil {
		if size := key.Curve.Params().BitSize; size < minimumECKeySize {
			return fmt.Errorf("the ECDSA signing key of the identity provider has %d bits, which is shorter than %d bits", size, minimumECKeySize)
		}
	}

	return nil
}

// ServeMetadata is an [http.HandlerFunc] that serves the IDP metadata, signed by the key of the identity provider
// (see SignedMetadata). It responds with StatusInternalServerError if the entity ID is not valid, or if the
// encryption keys are not (see CheckEncryptionKeys), which is reported to the Observer as an EventMetadata.
func (idp *IdentityProvider) ServeMetadata(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, EventMetadata, idp.serveMetadata)
}

func (idp *IdentityProvider) serveMetadata(w http.ResponseWriter, r *http.Request) {
	fail := func(err error) {
		idp.observe(r, requestState{}.event(EventMetadata, err))
		idp.writeHTTPError(w, r, err)
	}

	if err := idp.checkEntityID(requestContext(r)); err != nil {
		fail(ErrServerError.WithDebugError(err))

		return
	}

	if err := idp.CheckEncryptionKeys(requestContext(r)); err != nil {
		fail(ErrServerError.WithDebugError(err))

		return
	}

	buf, err := idp.SignedMetadata(requestContext(r))
	if err != nil {
		fail(ErrServerError.WithDebugf("cannot sign the metadata: %s", err).WithWrap(err))

		return
	}

	w.Header().Set("Content-Type", "application/samlmetadata+xml")

	if _, err := w.Write(buf); err != nil {
		// The body may have started, so nothing more is written.
		idp.observe(r, requestState{}.event(EventMetadata, ErrServerError.WithDebugError(err)))
	}
}

// ServeSSO handles SAML auth requests.
//
// When it gets a request for a user that does not have a valid session,
// then it prompts the user via XXX.
//
// If the session already exists, then it produces a SAML assertion and
// returns an HTTP response according to the binding of the assertion
// consumer service. That is the HTTP-POST binding, which returns
// an HTML form in the appropriate format with Javascript to automatically
// submit that form the to service provider's Assertion Customer Service
// endpoint, or, if ArtifactResolutionURL is set, the HTTP-Artifact binding,
// which sends the browser there with an artifact that the service provider
// resolves with ServeArtifactResolution.
//
// If the SAML request is invalid or cannot be verified, the response is the HTTP status of the
// error, which is StatusBadRequest, or StatusInternalServerError if the service provider could
// not be looked up, written by the HTTPErrorHandler if there is one. Once the ACS endpoint has
// been resolved from the metadata of the service provider, a request with an unsupported version,
// that is too old or new, or that has the wrong destination is answered with a SAML error status
// instead. IdpAuthnRequest.Respondable describes the rule.
//
// The Subject of the request may name the principal that the assertion must be about (SAMLCore §3.4.1), which the
// SubjectEnforcer decides, and a request for another principal is answered with AuthnFailed once there is a
// session. A Subject with more than one identifier is answered with Requester and RequestDenied, and one with a
// BaseID with Requester and RequestUnsupported. The identifier may be an EncryptedID (SAMLCore §2.2.4) if the
// request is signed and the service provider has an encryption key, and is otherwise answered with Requester and
// RequestUnsupported without being decrypted. It is decrypted with the encryption key of the identity provider,
// from the content that the signature covers, and the assertion then carries the identifier of the principal as
// an EncryptedID to the service provider. An EncryptedID that can't be decrypted, or that holds an identifier
// which the identity provider doesn't share with the service provider, is answered exactly as a Subject that
// names another principal is, with AuthnFailed once there is a session, and the reason is only reported to the
// Observer as EventPrincipalUnidentified, so that the answer says nothing about the ciphertext (errata E93).
//
// A request is used up once it is answered for a session: its ID is recorded in the ReplayStore until
// the request expires, and the same request presented again is answered with Requester and
// RequestDenied, without an assertion (SAMLSec §6.1.2). A request that a login form re-presents before
// then is not a replay. If the store fails the request is answered with Responder.
//
// If the assertion cannot be created or encrypted, the status of the error is sent: that of the
// StatusError which the AssertionMaker returned, such as Requester with InvalidNameIDPolicy for
// ErrInvalidNameIDPolicy, and Responder for any other error. A failure after the body has started
// is only reported.
//
// Each request that is answered, with an assertion or with an error, is reported to the Observer
// as one EventSSO. That includes a request that the SessionProvider refuses with WriteErrorResponse,
// which is reported with the error that it was answered with. A request for which the SessionProvider
// completes the HTTP request in any other way, such as with a login form, reports nothing.
func (idp *IdentityProvider) ServeSSO(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, EventSSO, idp.serveSSO)
}

func (idp *IdentityProvider) serveSSO(w http.ResponseWriter, r *http.Request) {
	req, err := NewIdpAuthnRequest(idp, r)
	if err != nil {
		idp.observe(r, requestState{}.event(EventSSO, err))

		if ToStatusError(err).HTTPStatus() == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", "GET, POST")
		}

		idp.writeHTTPError(w, r, err)

		return
	}

	if err := req.Validate(); err != nil {
		req.fail(w, EventSSO, err)

		return
	}

	session := req.getSession(w, r, EventSSO)
	if session == nil {
		return
	}

	req.respond(w, session, EventSSO)
}

// Respondable reports whether a failure of the request may be answered with a SAML response, which is once
// ACSEndpoint is set: the service provider was found, the signature of the request was verified if it has one
// or must have one, and the endpoint for the response was chosen from the metadata of the service provider.
//
// This is the rule for how a failure is reported, and it depends on how far the request got and not on the
// error, as the same error can occur before and after. If Validate returns an error and the request is not
// respondable, it must not be answered with a SAML response at all, as there is nowhere that one may be sent:
// the answer is an HTTP error, with the HTTPStatus of the error. If it is respondable, that error and any later
// one, such as of CheckReplay or of an AssertionMaker, is answered with WriteErrorResponse, which sends the
// status of the error to the service provider. ServeSSO and ServeECP do this.
func (req *IdpAuthnRequest) Respondable() bool {
	return req.acsEndpoint != nil
}

// state returns what is established of the request. The requester is established once the signature of the
// request is verified, or once the metadata is found of a service provider that the identity provider chose.
func (req *IdpAuthnRequest) state() requestState {
	state := requestState{
		respondable: req.Respondable(),
		verified:    req.requestAuthenticated || (req.serviceProviderChosen && req.serviceProviderMetadata != nil),
	}

	if isValidAuthnRequestID(req.Request.ID) {
		state.requestID = req.Request.ID
	}

	switch {
	case req.serviceProviderMetadata != nil:
		state.serviceProvider = req.serviceProviderMetadata.EntityID
	case req.Request.Issuer != nil:
		state.serviceProvider = req.Request.Issuer.Value
	}

	state.signingKeyID = req.signing.signedWith()

	if req.Session != nil {
		state.subject = req.Session.UserName
	}

	return state
}

// issued returns state, for the successful answer to the request, with what the assertion that it issued says of its
// subject.
func (req *IdpAuthnRequest) issued(state requestState) requestState {
	if req.Assertion == nil {
		return state
	}

	if req.Assertion.Subject != nil && req.Assertion.Subject.NameID != nil {
		state.nameIDFormat = req.Assertion.Subject.NameID.Format
	}

	if len(req.Assertion.AuthnStatements) != 0 {
		state.sessionIndex = req.Assertion.AuthnStatements[0].SessionIndex
	}

	return state
}

// fail completes the HTTP request for a request that failed with err, as writeError describes, and reports the
// failure as the one event of the operation.
func (req *IdpAuthnRequest) fail(w http.ResponseWriter, kind EventKind, err error) {
	state := req.state()

	if writeErr := req.writeError(w, err); writeErr != nil {
		err = ErrServerError.WithDebugf("cannot answer the request: %s", writeErr).WithWrap(ToStatusError(err))
	}

	state.signingKeyID = req.signing.signedWith()

	req.IDP.observe(req.HTTPRequest, state.event(kind, err))
}

// warn reports something that went wrong for the request without failing it.
func (req *IdpAuthnRequest) warn(kind EventKind, err error) {
	if req.IDP != nil {
		req.IDP.observe(req.HTTPRequest, req.state().warning(kind, err))
	}
}

// respond answers a valid request with an assertion about the principal of session, or with the error status of
// the request that the assertion can't satisfy. It is the same for every binding the request can arrive on; the
// binding decides how WriteResponse delivers the Response.
func (req *IdpAuthnRequest) respond(w http.ResponseWriter, session *Session, kind EventKind) {
	idp := req.IDP

	req.Session = session

	// The request is used up here, once it is about to be answered for a session, and not when it is
	// validated: a SessionProvider that shows a login form re-presents the same request (SAMLSec §6.1.2).
	if err := req.CheckReplay(); err != nil {
		req.fail(w, kind, err)

		return
	}

	if err := req.makeAssertion(session); err != nil {
		req.fail(w, kind, err)

		return
	}

	if err := req.WriteResponse(w); err != nil {
		err = ErrServerError.WithDebugf("failed to write response: %s", err).WithWrap(err)

		// Once the body has started there is nothing sensible left to send.
		if !errors.Is(err, ErrResponseNotBuilt) {
			idp.observe(req.HTTPRequest, req.state().event(kind, err))

			return
		}

		req.fail(w, kind, err)

		return
	}

	idp.observe(req.HTTPRequest, req.issued(req.state()).event(kind, nil))
}

// makeAssertion has the AssertionMaker make the assertion for session, and checks that it satisfies the Subject,
// the NameIDPolicy and the RequestedAuthnContext of the request. The error is the StatusError that the request
// is answered with. An error of an enforcer that is not a StatusError is AuthnFailed for the Subject,
// InvalidNameIDPolicy for the NameIDPolicy and NoAuthnContext for the RequestedAuthnContext.
func (req *IdpAuthnRequest) makeAssertion(session *Session) error {
	idp := req.IDP

	assertionMaker := idp.Config.GetAssertionMaker(requestContext(req.HTTPRequest))
	if assertionMaker == nil {
		assertionMaker = DefaultAssertionMaker{}
	}

	if err := assertionMaker.MakeAssertion(requestContext(req.HTTPRequest), req, session); err != nil {
		return ToStatusError(err)
	}

	// No assertion matches a Subject whose EncryptedID doesn't identify a principal, so the SubjectEnforcer is
	// not asked, and the request fails here as one that names another principal does (errata E93).
	if req.subjectUnidentified {
		return ErrAuthnFailed.WithDebug("the EncryptedID of the request Subject does not identify a principal")
	}

	if req.Request.Subject != nil {
		subjectEnforcer := idp.Config.GetSubjectEnforcer(requestContext(req.HTTPRequest))
		if subjectEnforcer == nil {
			subjectEnforcer = DefaultSubjectEnforcer{}
		}

		if err := subjectEnforcer.EnforceSubject(requestContext(req.HTTPRequest), req, session); err != nil {
			return statusErrorOr(err, ErrAuthnFailed)
		}
	}

	if req.Request.NameIDPolicy != nil {
		nameIDPolicyEnforcer := idp.Config.GetNameIDPolicyEnforcer(requestContext(req.HTTPRequest))
		if nameIDPolicyEnforcer == nil {
			nameIDPolicyEnforcer = DefaultNameIDPolicyEnforcer{}
		}

		if err := nameIDPolicyEnforcer.EnforceNameIDPolicy(requestContext(req.HTTPRequest), req, session); err != nil {
			return statusErrorOr(err, ErrInvalidNameIDPolicy)
		}
	}

	if req.Request.RequestedAuthnContext != nil {
		if err := idp.satisfiesAuthnContext(requestContext(req.HTTPRequest), req.serviceProviderMetadata, req.Request.RequestedAuthnContext, req.Assertion, session); err != nil {
			return statusErrorOr(err, ErrNoAuthnContext)
		}
	}

	return nil
}

// getSession returns the session for the request, following its IsPassive and ForceAuthn attributes.
// If it returns nil then the HTTP request has been completed. IsPassive comes first, as SAMLCore
// §3.4.1 requires that ForceAuthn doesn't cause any authentication that it would forbid.
func (req *IdpAuthnRequest) getSession(w http.ResponseWriter, r *http.Request, kind EventKind) *Session {
	session, err := req.sessionOf(w, r)
	if err != nil {
		req.fail(w, kind, err)

		return nil
	}

	return session
}

// sessionOf returns the session that the SessionProvider has for the request, following its IsPassive and ForceAuthn
// attributes. Without a session and an error, the SessionProvider completed the HTTP request.
func (req *IdpAuthnRequest) sessionOf(w http.ResponseWriter, r *http.Request) (*Session, error) {
	ctx := requestContext(r)
	sessions := req.IDP.Config.GetSessionProvider(ctx)

	if req.Request.IsPassive != nil && *req.Request.IsPassive {
		provider, ok := sessions.(PassiveSessionProvider)
		if !ok {
			return nil, ErrNoPassive
		}

		session, err := provider.GetPassiveSession(ctx, r, req)
		if err != nil {
			return nil, sessionFailure(err)
		}

		if session == nil {
			return nil, ErrNoPassive
		}

		return session, nil
	}

	if req.Request.ForceAuthn != nil && *req.Request.ForceAuthn {
		provider, ok := sessions.(ForceAuthnSessionProvider)
		if !ok {
			return nil, ErrAuthnFailed.WithDebug("the request has ForceAuthn and the session provider does not implement ForceAuthnSessionProvider")
		}

		session, err := provider.GetForcedSession(ctx, w, r, req)

		return session, sessionFailure(err)
	}

	session, err := sessions.GetSession(ctx, w, r, req)

	return session, sessionFailure(err)
}

// sessionFailure returns err, which a SessionProvider returned, as the failure that is answered: the StatusError in
// it, or ErrServerError for any other error, whose text is then only in the debug message. It returns nil for nil.
func sessionFailure(err error) error {
	if err == nil {
		return nil
	}

	return ToStatusError(err)
}

// writeError completes the HTTP request for a request that failed with err. This is where the failure of an
// AuthnRequest is given its form, by how far the request got.
//
// A request that is not Respondable is never answered with a SAML response: on a browser binding it gets the
// HTTP status of the error, from the HTTPErrorHandler if there is one, and for the Enhanced Client or Proxy
// profile a SOAP fault, as SAMLBind §3.2.2 has a responder that can't process a request do, which is a Client
// fault unless the error is a failure of the identity provider. A request that is Respondable gets a signed
// Response with the status of the error.
//
// If that Response can't be written, the request is completed with an internal server error, or with a Server
// fault on the SOAP binding, and the reason is returned. Nothing more is written if the body had already started.
func (req *IdpAuthnRequest) writeError(w http.ResponseWriter, err error) error {
	if !req.Respondable() {
		switch e := ToStatusError(err); {
		case req.binding != SOAPBinding:
			req.IDP.writeHTTPError(w, req.HTTPRequest, e)
		case e.HTTPStatus() >= http.StatusInternalServerError:
			writeSOAPFault(w, &soapFault{Code: "Server", String: soapFaultStringProcessing})
		default:
			writeSOAPFault(w, &soapFault{Code: "Client", String: soapFaultStringAuthnRequest})
		}

		return nil
	}

	writeErr := req.MakeErrorResponse(err)
	started := false

	if writeErr == nil {
		if writeErr = req.WriteResponse(w); writeErr == nil {
			return nil
		}

		started = !errors.Is(writeErr, ErrResponseNotBuilt)
	}

	switch {
	case started:
	case req.binding != SOAPBinding:
		req.IDP.writeHTTPError(w, req.HTTPRequest, ErrServerError.WithDebugError(writeErr))
	default:
		writeSOAPFault(w, &soapFault{Code: "Server", String: soapFaultStringProcessing})
	}

	return writeErr
}

// IDPInitiatedRequest is what the identity provider is asked to send by ServeIDPInitiated: an assertion for the
// service provider with ServiceProviderID, delivered to one of its assertion consumer services.
type IDPInitiatedRequest struct {
	// ServiceProviderID is the entity ID of the registered service provider.
	ServiceProviderID string

	// RelayState is passed to the service provider with the Response, and may be empty. One that is longer than
	// MaxRelayStateLength is refused with 400 Bad Request, unless AllowLongRelayState is set.
	RelayState string

	// AssertionConsumerServiceIndex, AssertionConsumerServiceURL and ProtocolBinding choose the assertion consumer
	// service of the metadata that the Response is sent to, as the attributes of the same names do in an
	// AuthnRequest (SAMLCore §3.4.1), for a service provider with several endpoints, such as one for each tenant
	// behind one entity ID. They are all optional, and with none the default endpoint is used (SAMLMeta §2.2.3).
	//
	// The index names the endpoint with that index, and can't be given with either of the others. The URL names the
	// first endpoint at that location, and the binding limits the endpoints to those of that binding, which must be
	// one that the identity provider can send the Response with: HTTP-POST, HTTP-POST-SimpleSign, or HTTP-Artifact
	// if it has an ArtifactResolutionURL. A binding alone means the default endpoint among those of the binding. An
	// endpoint that is chosen is still refused if it is insecure (see AllowInsecureServiceProviderEndpoints). If no
	// endpoint matches, nothing is sent, and the request fails with 400 Bad Request.
	AssertionConsumerServiceIndex *int
	AssertionConsumerServiceURL   string
	ProtocolBinding               string
}

// ServeIDPInitiated handles an IDP-initiated authorization request: it sends an assertion for the principal of the
// session to the service provider and endpoint that request names, with its RelayState. The session is that of the
// SessionProvider, which is asked for it only once the service provider and its endpoint are found. The Response is
// made as MakeIDPInitiatedResponse makes it, and written with WriteResponse, so it is delivered by the
// ResponseFormWriter or the ResponseFormTemplate, or by an artifact if the endpoint has the HTTP-Artifact binding.
func (idp *IdentityProvider) ServeIDPInitiated(w http.ResponseWriter, r *http.Request, request IDPInitiatedRequest) {
	idp.serve(w, r, EventIDPInitiatedSSO, func(w http.ResponseWriter, r *http.Request) { idp.serveIDPInitiated(w, r, request) })
}

func (idp *IdentityProvider) serveIDPInitiated(w http.ResponseWriter, r *http.Request, request IDPInitiatedRequest) {
	issue, err := idp.startIDPInitiated(r, request, false)
	if err != nil {
		idp.writeHTTPError(w, r, err)

		return
	}

	req := issue.req

	// The session is looked up only for a service provider that can be answered, so that no one is asked to
	// log in for a login that would then fail.
	session, err := idp.Config.GetSessionProvider(requestContext(r)).GetSession(requestContext(r), w, r, req)
	if err != nil {
		idp.writeHTTPError(w, r, issue.fail(ToStatusError(err)))

		return
	}

	if session == nil {
		// Without a session and an error, GetSession has written an HTTP response, per the interface
		// (this is probably because it drew a login form or something).
		return
	}

	if err = issue.makeAssertion(session); err != nil {
		idp.writeHTTPError(w, r, err)

		return
	}

	if err = req.WriteResponse(w); err != nil {
		e := issue.fail(ErrServerError.WithDebugf("failed to write response: %s", err).WithWrap(err))

		// Once the body has started there is nothing sensible left to send.
		if errors.Is(err, ErrResponseNotBuilt) {
			idp.writeHTTPError(w, r, e)
		}

		return
	}

	issue.issued()
}

// MakeIDPInitiatedResponse makes the unsolicited Response of IDP-initiated single sign-on (SAMLProf §4.1.5) for the
// principal of session, and returns the form that delivers it to the service provider, for an application that issues
// a Response without a browser, such as one that exchanges a token for an assertion. It is ServeIDPInitiated without
// the HTTP request: request is checked in the same way, the endpoint is chosen in the same way, and the assertion is
// made by the AssertionMaker, with the same NameID, attribute release, signing and encryption. The Response has no
// InResponseTo, and neither does the SubjectConfirmationData of its assertion (SAMLProf §4.1.5, SAMLCore §3.2.2),
// whose Recipient is the location of the endpoint and whose NotOnOrAfter is the end of the lifetime of the assertion
// (SAMLProf §4.1.4.2). The form has the RelayState of request (SAMLBind §3.5.3), and the signature of the
// HTTP-POST-SimpleSign binding if the endpoint has it.
//
// The service provider is recorded as a participant of the session before the form is returned, as PublishResponse
// does, so the caller must deliver the form and nothing else: if a logout of the session has begun, no form is
// returned and the error wraps the error of the SessionParticipantProvider. The MessageObserver is shown the Response,
// and the Observer is told of the outcome as one event of EventIDPInitiatedSSO, as for ServeIDPInitiated. An error
// other than ErrNoSession or one of making the HTTP request is a *StatusError, with the HTTP status that
// ServeIDPInitiated would answer it with.
//
// The SessionProvider is not asked for a session, so session must not be nil, or ErrNoSession is returned and no
// event is observed. The ResponseFormWriter and ResponseFormTemplate are not used.
//
// A Response that is sent by an artifact must be kept until the service provider resolves it (SAMLBind §3.6), which
// only happens through a browser, so it is never sent by one: the HTTP-Artifact binding is left out of the bindings
// that the endpoint is chosen among, as if the identity provider had no ArtifactResolutionURL. A request that names an
// endpoint with that binding is refused as one that names an endpoint of a binding which is not supported, and the
// default endpoint (SAMLMeta §2.2.3) is the one among those with HTTP-POST or HTTP-POST-SimpleSign.
//
// The hooks that take an HTTP request, such as the NameIDProvider, the AttributeReleasePolicy and the IssuancePolicy,
// are given a GET request to the SSOURL that the identity provider makes itself, whose context is ctx, and which has
// no client address, headers or cookies. Everything the configuration and the hooks are asked is asked with ctx. The
// Address of the SubjectConfirmationData is the ClientAddress of session, and is left out if it has none, as SAMLProf
// §4.1.4.2 allows.
func (idp *IdentityProvider) MakeIDPInitiatedResponse(ctx context.Context, request IDPInitiatedRequest, session *Session) (IdpAuthnRequestForm, error) {
	var form IdpAuthnRequestForm

	err := operate(ctx, idp.Config.GetObserver(ctx), Operation{Kind: EventIDPInitiatedSSO}, func(ctx context.Context) error {
		var err error

		form, err = idp.makeIDPInitiatedResponse(ctx, request, session)

		return err
	})

	return form, err
}

func (idp *IdentityProvider) makeIDPInitiatedResponse(ctx context.Context, request IDPInitiatedRequest, session *Session) (IdpAuthnRequestForm, error) {
	if session == nil {
		return IdpAuthnRequestForm{}, ErrNoSession
	}

	r, err := http.NewRequestWithContext(ctx, http.MethodGet, urlString(idp.Config.GetSSOURL(ctx)), nil)
	if err != nil {
		return IdpAuthnRequestForm{}, err
	}

	issue, err := idp.startIDPInitiated(r, request, true)
	if err != nil {
		return IdpAuthnRequestForm{}, err
	}

	if err = issue.makeAssertion(session); err != nil {
		return IdpAuthnRequestForm{}, err
	}

	form, err := issue.req.PostBinding()
	if err == nil {
		err = issue.req.PublishResponse(func() error { return nil })
	}

	if err != nil {
		return IdpAuthnRequestForm{}, issue.fail(ErrServerError.WithDebugf("failed to make response: %s", err).WithWrap(err))
	}

	issue.issued()

	return form, nil
}

// idpInitiated is a Response of IDP-initiated single sign-on that is being made, by ServeIDPInitiated or
// MakeIDPInitiatedResponse, which share every step but how the session is found and how the Response is delivered.
// There is no request to answer, so every failure is an HTTP error and nothing is sent to the service provider. The
// service provider is the choice of the identity provider, so it is established once its metadata is found.
type idpInitiated struct {
	req               *IdpAuthnRequest
	serviceProviderID string
}

// startIDPInitiated checks request and finds the metadata of its service provider and the endpoint that the Response is
// for, before any assertion is made. An error is a *StatusError, which the Observer has been told of. If returnsForm is
// set, the Response is for MakeIDPInitiatedResponse, and the endpoint is not one with the HTTP-Artifact binding.
func (idp *IdentityProvider) startIDPInitiated(r *http.Request, request IDPInitiatedRequest, returnsForm bool) (*idpInitiated, error) {
	serviceProviderID := request.ServiceProviderID

	issue := &idpInitiated{
		req: &IdpAuthnRequest{
			IDP:                   idp,
			HTTPRequest:           r,
			RelayState:            request.RelayState,
			Now:                   idp.now(requestContext(r)),
			serviceProviderChosen: true,
			returnsForm:           returnsForm,
		},
		serviceProviderID: serviceProviderID,
	}

	req := issue.req

	var err error

	if !idp.Config.GetAllowLongRelayState(requestContext(r)) {
		if err = checkRelayStateLength(request.RelayState); err != nil {
			return nil, issue.fail(ErrMalformedRequest.WithDebugError(err).WithWrap(err))
		}
	}

	req.serviceProviderMetadata, err = idp.serviceProvider(r, serviceProviderID)
	if errors.Is(err, os.ErrNotExist) {
		return nil, issue.fail(ErrUnknownServiceProvider.WithHTTPStatus(http.StatusNotFound).
			WithDebugf("cannot find service provider: %s", serviceProviderID).WithWrap(err))
	} else if err != nil {
		return nil, issue.fail(ErrServerError.WithDebugf("cannot find service provider %s: %v", serviceProviderID, err).WithWrap(err))
	}

	// An endpoint that the request names is refused if it is insecure, whereas insecure endpoints are skipped in
	// choosing the default.
	if request.choosesEndpoint() {
		if err = req.useChosenACSEndpoint(request); err != nil {
			return nil, issue.fail(ErrNoResponseEndpoint.WithHTTPStatus(http.StatusBadRequest).
				WithDebugf("cannot find the chosen assertion consumer service for %s: %v", serviceProviderID, err).WithWrap(err))
		}
	} else if err = req.useDefaultACSEndpoint(req.acsBindings()); err != nil {
		return nil, issue.fail(ErrNoResponseEndpoint.WithHTTPStatus(http.StatusInternalServerError).
			WithDebugf("cannot find assertion consumer service for %s: %v", serviceProviderID, err).WithWrap(err))
	}

	return issue, nil
}

// makeAssertion has the AssertionMaker make the assertion for session. An error is a *StatusError, which the Observer
// has been told of.
func (issue *idpInitiated) makeAssertion(session *Session) error {
	issue.req.Session = session

	if err := issue.req.makeAssertion(session); err != nil {
		return issue.fail(ToStatusError(err).WithHTTPStatus(http.StatusInternalServerError))
	}

	return nil
}

// state returns what is established of the Response.
func (issue *idpInitiated) state() requestState {
	state := requestState{serviceProvider: issue.serviceProviderID, verified: issue.req.serviceProviderMetadata != nil}

	if issue.req.Session != nil {
		state.subject = issue.req.Session.UserName
	}

	return state
}

// fail tells the Observer that the Response failed with err, and returns err.
func (issue *idpInitiated) fail(err *StatusError) error {
	issue.req.IDP.observe(issue.req.HTTPRequest, issue.state().event(EventIDPInitiatedSSO, err))

	return err
}

// issued tells the Observer that the Response was issued.
func (issue *idpInitiated) issued() {
	issue.req.IDP.observe(issue.req.HTTPRequest, issue.req.issued(issue.state()).event(EventIDPInitiatedSSO, nil))
}

// IdpAuthnRequest is used by IdentityProvider to handle a single authentication request.
type IdpAuthnRequest struct {
	IDP           *IdentityProvider
	HTTPRequest   *http.Request
	RelayState    string
	RequestBuffer []byte
	Request       AuthnRequest

	// serviceProviderMetadata, spSSODescriptor and acsEndpoint are what Validate establishes of the requester: its
	// metadata, the role in it that the request is for, and the endpoint that the response is sent to. Nothing else
	// sets them, so that a response can only be sent where the metadata of a service provider that was found says.
	serviceProviderMetadata *EntityDescriptor
	spSSODescriptor         *SPSSODescriptor
	acsEndpoint             *IndexedEndpoint

	// Assertion is the assertion that the AssertionMaker made, as it is before it is signed and encrypted.
	Assertion *Assertion

	// assertionEl and responseEl are what MakeAssertionEl and MakeResponse make of Assertion: the element of the
	// assertion as it is sent, signed and encrypted as the Issuance says, and the Response that holds it. Nothing else
	// sets them, so that what WriteResponse sends is what the identity provider signed.
	assertionEl *etree.Element
	responseEl  *etree.Element

	Now time.Time

	// Session is the session the assertion is for. ServeSSO and ServeIDPInitiated set it once the
	// SessionProvider has returned it.
	Session *Session

	// nameIDEncrypted is whether AssertionEl carries the NameID of the Subject as an EncryptedID.
	nameIDEncrypted bool

	// SubjectEncrypted is whether the Subject of the request names the principal with an EncryptedID (SAMLCore
	// §3.4.1, §2.2.4), which Validate sets. Request.Subject.NameID is then the identifier that it held, and the
	// assertion carries the identifier of the principal as an EncryptedID to the service provider. If it could
	// not be decrypted, or held an identifier that the identity provider doesn't share with the service
	// provider, Request.Subject.NameID is nil, and the request is answered with AuthnFailed once there is a
	// session, as a request that names another principal is.
	SubjectEncrypted bool

	// subjectUnidentified is whether the EncryptedID of the Subject of the request doesn't identify a principal,
	// so that no assertion matches the Subject.
	subjectUnidentified bool

	// encryptedIDRequested is whether the NameID of the Subject must be sent as an EncryptedID although there is
	// no NameIDPolicy that asks for one: the request, or the query that the assertion answers, named the
	// principal with one.
	encryptedIDRequested bool

	// requestEl is the element of the request, which verifyAuthnRequestSignature sets. It is the content that
	// the signature covers if requestAuthenticated.
	requestEl *etree.Element

	// responseParticipant is the participant that the assertion in ResponseEl makes of the service
	// provider, which PublishResponse records each time the response is sent.
	responseParticipant *SessionParticipant

	// RedirectQuery is the raw query string of a signed HTTP-Redirect request, which is what the
	// signature covers. A SessionProvider which shows a login form and re-presents the request as a
	// POST must send this value in the RedirectQueryFormField field, otherwise the signature is lost
	// and a service provider that requires one is refused.
	RedirectQuery string

	// SimpleSignature is the signature of a request on the HTTP-POST-SimpleSign binding, or nil. A SessionProvider which
	// shows a login form must send it in the fields SigAlg and Signature, as ResumeFormValues has it, for the reason
	// given at RedirectQuery.
	SimpleSignature *SimpleSignature

	// binding is SOAPBinding for a request of the Enhanced Client or Proxy profile, which ServeECP received in a
	// SOAP envelope and whose Response goes back on the same connection, for the PAOS endpoint of the service
	// provider. It is empty for a request on a browser binding, whose Response is for an HTTP-POST endpoint.
	binding string

	// requestAuthenticated is set by Validate if the request has a signature, which was verified.
	requestAuthenticated bool

	// returnsForm is set when the Response is returned by MakeIDPInitiatedResponse rather than sent through a browser,
	// so it can't be sent by an artifact, which only a browser delivers.
	returnsForm bool

	// serviceProviderChosen is set when there is no AuthnRequest and the service provider was not chosen by
	// the sender of one: by the identity provider for ServeIDPInitiated, or by the authenticated requester of a
	// query that the assertion answers.
	serviceProviderChosen bool

	// algorithmFallbackLogged is set by Issuance once it has reported that an algorithm was not negotiated with the
	// service provider, so that it is reported once for the response and not for each of its parts.
	algorithmFallbackLogged bool

	// signing holds the keys that each part of the response is signed with. See signingExchange.
	signing *signingExchange
}

// ServiceProviderMetadata returns the metadata of the service provider that the request is from, which is nil until
// Validate has found it. It is what the storage returned and not a copy, so it must not be changed.
func (req *IdpAuthnRequest) ServiceProviderMetadata() *EntityDescriptor {
	return req.serviceProviderMetadata
}

// SPSSODescriptor returns the SPSSODescriptor in the metadata of the service provider that the response is for, which
// is nil until Validate has chosen the endpoint. It is part of ServiceProviderMetadata, so it must not be changed.
func (req *IdpAuthnRequest) SPSSODescriptor() *SPSSODescriptor {
	return req.spSSODescriptor
}

// ACSEndpoint returns the assertion consumer service that the response is sent to, which is nil until Validate has
// chosen it from the metadata of the service provider. It is a copy, so changing it doesn't change where the response is
// sent. See Respondable.
func (req *IdpAuthnRequest) ACSEndpoint() *IndexedEndpoint {
	if req.acsEndpoint == nil {
		return nil
	}

	endpoint := *req.acsEndpoint
	endpoint.IsDefault = cloneBool(endpoint.IsDefault)

	if endpoint.ResponseLocation != nil {
		endpoint.ResponseLocation = new(*endpoint.ResponseLocation)
	}

	return &endpoint
}

// AssertionEl returns the element of the assertion as it is sent, which is nil until MakeAssertionEl has made it. It
// must not be changed.
func (req *IdpAuthnRequest) AssertionEl() *etree.Element {
	return req.assertionEl
}

// ResponseEl returns the Response that is sent, which is nil until MakeResponse or MakeErrorResponse has made it. It
// must not be changed.
func (req *IdpAuthnRequest) ResponseEl() *etree.Element {
	return req.responseEl
}

// ResumeFormValues returns the hidden form fields a SessionProvider which shows a login form must
// include so that posting the form back to the SSO endpoint resumes this request.
func (req *IdpAuthnRequest) ResumeFormValues() url.Values {
	values := url.Values{
		"SAMLRequest": {base64.StdEncoding.EncodeToString(req.RequestBuffer)},
		"RelayState":  {req.RelayState},
	}

	if req.RedirectQuery != "" {
		values.Set(RedirectQueryFormField, req.RedirectQuery)
	}

	if req.SimpleSignature != nil {
		values.Set(sigAlgFormField, req.SimpleSignature.SigAlg)
		values.Set(signatureFormField, req.SimpleSignature.Signature)
	}

	return values
}

// NewIdpAuthnRequest returns a new IdpAuthnRequest for the given HTTP request to the authorization
// service. The error is ErrMalformedRequest, and such a request is never answered with a SAML response.
func NewIdpAuthnRequest(idp *IdentityProvider, r *http.Request) (*IdpAuthnRequest, error) {
	req, err := newIdpAuthnRequest(idp, r)
	if err != nil {
		return nil, statusErrorOr(err, ErrMalformedRequest)
	}

	return req, nil
}

// newIdpAuthnRequest is NewIdpAuthnRequest with the errors of what it reads.
func newIdpAuthnRequest(idp *IdentityProvider, r *http.Request) (*IdpAuthnRequest, error) {
	req := &IdpAuthnRequest{
		IDP:         idp,
		HTTPRequest: r,
		Now:         idp.now(requestContext(r)),
	}

	switch r.Method {
	case "GET":
		if err := req.readRedirectQuery(r.URL.RawQuery); err != nil {
			return nil, err
		}

		idp.traceReceived(r, HTTPRedirectBinding, req.RequestBuffer)
	case "POST":
		if err := parsePostedForm(r); err != nil {
			return nil, err
		}

		// A signed HTTP-Redirect request that was re-presented by a login form. The signature covers
		// this query, so the unsigned SAMLRequest and RelayState fields are not used.
		if rawQuery := r.PostForm.Get(RedirectQueryFormField); rawQuery != "" {
			if err := req.readRedirectQuery(rawQuery); err != nil {
				return nil, err
			}

			idp.traceReceived(r, HTTPRedirectBinding, req.RequestBuffer)

			return req, nil
		}

		posted, err := readPostedMessage(r, "SAMLRequest")
		if err != nil {
			return nil, err
		}

		req.RequestBuffer, req.RelayState, req.SimpleSignature = posted.buf, posted.relayState, posted.signature

		idp.traceReceived(r, posted.binding(), req.RequestBuffer)
	default:
		return nil, ErrMalformedRequest.WithHTTPStatus(http.StatusMethodNotAllowed).
			WithDebugf("the method %q is not GET or POST", r.Method)
	}

	return req, nil
}

// readRedirectQuery reads the request from the query string of the HTTP-Redirect binding.
func (req *IdpAuthnRequest) readRedirectQuery(rawQuery string) error {
	buf, relayState, signedQuery, err := readRedirectRequest(rawQuery)
	if err != nil {
		return err
	}

	req.RequestBuffer, req.RelayState, req.RedirectQuery = buf, relayState, signedQuery

	return nil
}

// readRedirectRequest returns the decoded request and the RelayState from the query string of the
// HTTP-Redirect binding, and the query string itself if it carries a signature.
func readRedirectRequest(rawQuery string) (buf []byte, relayState, signedQuery string, err error) {
	return readRedirectMessage(rawQuery, "SAMLRequest")
}

// readRedirectMessage returns the decoded message of the parameter and the RelayState from the query string of the
// HTTP-Redirect binding, and the query string itself if it carries a signature.
func readRedirectMessage(rawQuery, parameter string) (buf []byte, relayState, signedQuery string, err error) {
	// The parameters are split as sigverify.VerifyRedirect splits them, so that what is used is what is signed.
	// url.ParseQuery drops a pair with a semicolon, which a URL may have unencoded, and with it a RelayState that must be
	// returned exactly (SAMLBind §3.1.1).
	parameters, err := sigverify.RedirectParameters(rawQuery)
	if err != nil {
		return nil, "", "", err
	}

	encodedRequest, err := url.QueryUnescape(parameters[parameter])
	if err != nil {
		return nil, "", "", fmt.Errorf("malformed %s parameter", parameter)
	}

	if relayState, err = url.QueryUnescape(parameters["RelayState"]); err != nil {
		return nil, "", "", errors.New("malformed RelayState parameter")
	}

	compressedRequest, err := base64.StdEncoding.DecodeString(encodedRequest)
	if err != nil {
		return nil, "", "", fmt.Errorf("cannot decode request: %s", err)
	}
	// Read one byte past the limit so that an oversized request can be told apart from one
	// that is exactly at the limit, without inflating any more of it.
	buf, err = io.ReadAll(io.LimitReader(newSaferFlateReader(bytes.NewReader(compressedRequest)), maxAuthnRequestSize+1))
	if err != nil {
		return nil, "", "", fmt.Errorf("cannot decompress request: %s", err)
	}

	if err := checkAuthnRequestSize(buf); err != nil {
		return nil, "", "", err
	}

	_, hasSignature := parameters["Signature"]
	if _, hasSigAlg := parameters["SigAlg"]; hasSignature || hasSigAlg {
		signedQuery = rawQuery
	}

	return buf, relayState, signedQuery, nil
}

// Validate checks that the authentication request is valid and assigns
// the AuthnRequest and Metadata properties. Returns a non-nil error if the
// request is not valid.
//
// The error is a StatusError: ErrMalformedRequest for a request that can't be read,
// ErrUnknownServiceProvider, ErrSignatureRequired or ErrInvalidSignature, ErrNoResponseEndpoint, and
// ErrServerError if the service provider could not be looked up, and then the errors of the content of
// the request, such as ErrRequestNotCurrent. How it must be answered depends on whether the request
// is Respondable, and not on which error it is.
func (req *IdpAuthnRequest) Validate() error {
	// This must come first: this code runs before any authentication, and the cost of the XML
	// parsing below is proportional to the size of the request.
	if err := checkAuthnRequestSize(req.RequestBuffer); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if err := xmlrv.Validate(req.RequestBuffer); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	//nolint:gosec // The request is size limited and passed XML round trip validation above.
	if err := xml.Unmarshal(req.RequestBuffer, &req.Request); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	if err := req.checkTrust(); err != nil {
		return ErrMalformedRequest.WithDebugError(err)
	}

	// find the service provider.
	serviceProviderID := req.Request.Issuer.Value

	serviceProvider, err := req.IDP.serviceProvider(req.HTTPRequest, serviceProviderID)
	if errors.Is(err, os.ErrNotExist) {
		return ErrUnknownServiceProvider.WithDebugf("cannot handle request from unknown service provider %s", untrustedValue(serviceProviderID)).WithWrap(err)
	} else if err != nil {
		return ErrServerError.WithDebugf("cannot find service provider %s: %v", untrustedValue(serviceProviderID), err).WithWrap(err)
	}

	req.serviceProviderMetadata = serviceProvider

	if err := req.verifyAuthnRequestSignature(); err != nil {
		return statusErrorOr(err, ErrInvalidSignature)
	}

	// Check that the ACS URL matches an ACS endpoint in the SP metadata.
	if err := req.getACSEndpoint(); err != nil {
		return ErrNoResponseEndpoint.WithDebugf("cannot find assertion consumer service: %s", err).WithWrap(err)
	}

	if err := req.checkRequestStage(); err != nil {
		return err
	}

	return req.identifySubject()
}

// identifySubject checks the identifier of the Subject of the request, and decrypts it if it is an EncryptedID
// (SAMLCore §3.4.1, §2.2.4). It must only run once the signature is verified and the endpoint for the response is
// resolved. The error is a StatusError.
//
// A Subject with more than one identifier gets RequestDenied, and one with a BaseID, which is not supported,
// RequestUnsupported. So does one with an EncryptedID in a request that is not signed: SAMLCore §6.2 has the
// requester encrypt and then sign, and errata E93 has the receiver require integrity protection before it
// processes encrypted data, so nothing is decrypted that the service provider is not known to have sent. The
// EncryptedID is taken from the content that the signature covers. It is also RequestUnsupported for a service
// provider with no encryption key, before anything is decrypted, as the identifier is sent back encrypted.
//
// The decrypted NameID replaces the identifier of Request.Subject, so that the SubjectEnforcer compares the
// assertion with it. An EncryptedID that can't be decrypted, or that holds an identifier which the identity
// provider doesn't share with the service provider, is not an error here: the reason is only reported to the
// Observer, and makeAssertion then fails the request with AuthnFailed at the point where a Subject that names
// another principal fails. An answer which tells the requester that an EncryptedID was decrypted, or what it
// held, would let it use the identity provider to learn about a ciphertext that it didn't make (errata E93).
func (req *IdpAuthnRequest) identifySubject() error {
	req.SubjectEncrypted, req.subjectUnidentified, req.encryptedIDRequested = false, false, false

	if req.requestEl == nil {
		return nil
	}

	identifiers := subjectIdentifiers(req.requestEl)

	if len(identifiers) > 1 {
		return ErrRequestDenied.WithDebug("the Subject of the request has more than one identifier")
	}

	if len(identifiers) == 0 || identifiers[0].Tag == "NameID" {
		return nil
	}

	if identifiers[0].Tag == "BaseID" {
		return ErrRequestUnsupported.WithDebug("the Subject of the request has a BaseID, which is not supported")
	}

	if !req.requestAuthenticated {
		return ErrRequestUnsupported.WithDebug("the Subject of the request has an EncryptedID, which is only decrypted for a request that is signed")
	}

	if req.spSSODescriptor == nil || req.spEncryptionKeyDescriptor() == nil {
		return ErrRequestUnsupported.WithDebug("the Subject of the request has an EncryptedID, and the service provider has no encryption key to send it back to")
	}

	// The Subject is unmarshalled from the same content, so it is only nil if the two parsers disagree.
	if req.Request.Subject == nil {
		return ErrRequestDenied.WithDebug("the Subject of the request can't be read")
	}

	decrypter, err := req.IDP.elementDecrypter(requestContext(req.HTTPRequest))

	var nameID *NameID
	if err == nil {
		nameID, err = decrypter.decryptNameID(identifiers[0])
	}

	if err != nil {
		err = fmt.Errorf("cannot decrypt the EncryptedID: %w", err)
	} else {
		err = req.IDP.checkSubjectNameID(req.HTTPRequest, nameID, req.serviceProviderMetadata, true)
	}

	req.SubjectEncrypted, req.encryptedIDRequested = true, true

	if err != nil {
		req.warn(EventPrincipalUnidentified,
			ErrUnknownPrincipal.WithDebugf("the principal of the request is not identified: %s", err).WithWrap(err))

		req.Request.Subject.NameID, req.subjectUnidentified = nil, true

		return nil
	}

	req.Request.Subject.NameID = nameID

	return nil
}

// checkTrust makes the checks on the identity of the request that are needed before the service
// provider can be looked up. Nothing in the request is acted on before these pass, and no response is
// sent for a request that fails them.
func (req *IdpAuthnRequest) checkTrust() error {
	if !isValidAuthnRequestID(req.Request.ID) {
		// The value is not included: it is arbitrary text of a request that is not authenticated.
		return fmt.Errorf("invalid request ID")
	}

	if req.Request.Issuer == nil || req.Request.Issuer.Value == "" {
		return fmt.Errorf("request has no issuer")
	}

	// SAMLProfiles §4.1.4.1.
	return checkIssuerFormat("request", req.Request.Issuer)
}

// checkRequestStage makes the checks on the content of the request that are reported to the service
// provider as a SAML status. It must only run once the ACS endpoint has been resolved from metadata,
// and on the content that the signature covers if the request is signed. The error is a StatusError.
func (req *IdpAuthnRequest) checkRequestStage() error {
	if err := versionError(req.Request.Version); err != nil {
		return err
	}

	if err := req.IDP.clockSkew(requestContext(req.HTTPRequest)).CheckIssueInstant("request", req.Request.IssueInstant.Time, req.Now, req.IDP.maxAuthnRequestAge(requestContext(req.HTTPRequest))); err != nil {
		return ErrRequestNotCurrent.WithDebugError(err)
	}

	// In http://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf §3.4.5.2
	// we get a description of the Destination attribute:
	//
	//   If the message is signed, the Destination XML attribute in the root SAML
	//   element of the protocol message MUST contain the URL to which the sender
	//   has instructed the user agent to deliver the message. The recipient MUST
	//   then verify that the value matches the location at which the message has
	//   been received.
	//
	// We require the destination to be correct if it was provided, or if every request must be signed.
	// verifyAuthnRequestSignature requires it on any other request that is signed.
	//
	// That section is of the browser bindings. A request of the Enhanced Client or Proxy profile is issued, and
	// signed, before the client chooses the identity provider to send it to (ECP v2.0 §2.3.2 and §2.3.3), so it
	// usually has no destination, and it is only checked when it was provided.
	destination, required := urlString(req.IDP.Config.GetSSOURL(requestContext(req.HTTPRequest))), req.IDP.Config.GetWantAuthnRequestsSigned(requestContext(req.HTTPRequest))
	if req.binding == SOAPBinding {
		destination, required = urlString(req.IDP.Config.GetECPURL(requestContext(req.HTTPRequest))), false
	}

	if required || req.Request.Destination != "" {
		if req.Request.Destination != destination {
			return ErrDestinationMismatch.WithDebugf("expected destination to be %q, not %q", destination, untrustedValue(req.Request.Destination))
		}
	}

	if !req.supportedProtocolBinding() {
		return ErrUnsupportedBinding.WithDebugf("the response can't be sent with the requested binding %q", req.Request.ProtocolBinding)
	}

	return nil
}

// listsACSLocation reports whether the metadata of the service provider lists an AssertionConsumerService at
// location, with any binding.
func (req *IdpAuthnRequest) listsACSLocation(location string) bool {
	for _, spssoDescriptor := range req.serviceProviderMetadata.SPSSODescriptors {
		for _, endpoint := range spssoDescriptor.AssertionConsumerServices {
			if endpoint.Location == location {
				return true
			}
		}
	}

	return false
}

// responseBindings returns the bindings of the AssertionConsumerService that the Response to the request can be
// for. A request on a browser binding is answered through the browser with HTTP-POST or HTTP-POST-SimpleSign, or with HTTP-Artifact if the
// identity provider has an ArtifactResolutionURL at which the artifact can be resolved. A request of the Enhanced
// Client or Proxy profile is answered to the client, which delivers the Response with PAOS (SAMLProf §4.2.3.7, ECP
// v2.0 §2.3.10), and never with a browser binding.
func (req *IdpAuthnRequest) responseBindings() []string {
	switch {
	case req.binding == SOAPBinding:
		return []string{PAOSBinding}
	case !req.returnsForm && req.IDP.artifactEnabled(requestContext(req.HTTPRequest)):
		return []string{HTTPPostBinding, HTTPPostSimpleSignBinding, HTTPArtifactBinding}
	default:
		return []string{HTTPPostBinding, HTTPPostSimpleSignBinding}
	}
}

// supportedProtocolBinding reports whether the response can be sent with the ProtocolBinding of the
// request (SAMLCore §3.4.1): one of the bindings this identity provider sends the response to it with, or
// none, which leaves the binding to the endpoint.
func (req *IdpAuthnRequest) supportedProtocolBinding() bool {
	return req.Request.ProtocolBinding == "" || slices.Contains(req.responseBindings(), req.Request.ProtocolBinding)
}

// acsBindings returns the bindings of the endpoints that the response to the request may be sent to: the
// ProtocolBinding of the request, which the identity provider must honour if it can (SAMLProf §4.1.3.5), or
// every binding it sends the response with if the request names none, or one that is not supported.
func (req *IdpAuthnRequest) acsBindings() []string {
	if req.Request.ProtocolBinding != "" && req.supportedProtocolBinding() {
		return []string{req.Request.ProtocolBinding}
	}

	return req.responseBindings()
}

// checkAuthnRequestSize returns an error if the decoded request is larger than maxAuthnRequestSize.
func checkAuthnRequestSize(buf []byte) error {
	if len(buf) > maxAuthnRequestSize {
		return fmt.Errorf("request exceeds the limit of %d bytes", maxAuthnRequestSize)
	}

	return nil
}

// isValidAuthnRequestID returns true if id is non-empty, no longer than maxAuthnRequestIDLength,
// and contains only ASCII letters, digits, '_', '-' and '.'. The value is copied into the signed
// response, where anything that an XML parser or Unicode normalization might alter could break the
// signature.
//
// Unlike xs:ID this does not restrict the first character, because some service providers send IDs
// which begin with a digit, such as a bare UUID.
func isValidAuthnRequestID(id string) bool {
	if id == "" || len(id) > maxAuthnRequestIDLength {
		return false
	}

	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}

	return true
}

// getACSEndpoint finds the endpoint to deliver the response to. HTTP-POST, and HTTP-Artifact when the
// identity provider has an ArtifactResolutionURL, are the only bindings it can send a response with, so
// other endpoints are never selected, and neither are those of another binding than a ProtocolBinding
// that the request names. For a request of the Enhanced Client or Proxy profile the only binding is PAOS
// instead, here and below (see responseBindings).
//
// An endpoint that the request names, by index or URL, is refused if it is insecure, as described by
// IdentityProviderConfig.AllowInsecureServiceProviderEndpoints, rather than replaced by another endpoint.
// The response, whether an assertion or an error status, would be sent to that endpoint, so the
// request can only fail with an HTTP error.
//
// AssertionConsumerServiceIndex is mutually exclusive with AssertionConsumerServiceURL and
// ProtocolBinding (SAMLCore §3.4.1), so a request with both is refused. A request whose ProtocolBinding
// is a binding that is not supported gets the default endpoint, which only receives the UnsupportedBinding
// status that checkRequestStage reports, as long as any AssertionConsumerServiceURL it names is listed in
// the metadata with some binding.
func (req *IdpAuthnRequest) getACSEndpoint() error {
	index, location := req.Request.AssertionConsumerServiceIndex, req.Request.AssertionConsumerServiceURL

	if index != "" && (location != "" || req.Request.ProtocolBinding != "") {
		return errors.New("the request has an AssertionConsumerServiceIndex with an AssertionConsumerServiceURL or ProtocolBinding, which are mutually exclusive")
	}

	if !req.supportedProtocolBinding() {
		if location != "" && !req.listsACSLocation(location) {
			return os.ErrNotExist
		}

		return req.useDefaultACSEndpoint(req.acsBindings())
	}

	if index != "" || location != "" {
		return req.useRequestedACSEndpoint(req.acsBindings(), index, location)
	}

	// Some service providers, like the Microsoft Azure AD service provider, issue
	// assertion requests that don't specify an ACS url at all.
	return req.useDefaultACSEndpoint(req.acsBindings())
}

// choosesEndpoint reports whether the request names an assertion consumer service.
func (request IDPInitiatedRequest) choosesEndpoint() bool {
	return request.AssertionConsumerServiceIndex != nil || request.AssertionConsumerServiceURL != "" || request.ProtocolBinding != ""
}

// useChosenACSEndpoint selects the endpoint that the IDPInitiatedRequest names, as described there.
func (req *IdpAuthnRequest) useChosenACSEndpoint(request IDPInitiatedRequest) error {
	index, location, binding := request.AssertionConsumerServiceIndex, request.AssertionConsumerServiceURL, request.ProtocolBinding

	if index != nil && (location != "" || binding != "") {
		return errors.New("an AssertionConsumerServiceIndex can't be given with an AssertionConsumerServiceURL or ProtocolBinding")
	}

	bindings := req.responseBindings()

	if binding != "" {
		if !slices.Contains(bindings, binding) {
			return fmt.Errorf("the identity provider can't send the response with the binding %q", binding)
		}

		bindings = []string{binding}
	}

	switch {
	case index != nil:
		if *index < 0 || *index > math.MaxUint16 {
			return fmt.Errorf("the AssertionConsumerServiceIndex %d is not an unsigned short: %w", *index, os.ErrNotExist)
		}

		return req.useRequestedACSEndpoint(bindings, strconv.Itoa(*index), "")
	case location != "":
		return req.useRequestedACSEndpoint(bindings, "", location)
	default:
		return req.useDefaultACSEndpoint(bindings)
	}
}

// useRequestedACSEndpoint selects the endpoint that the request names by index or location, among those
// with one of bindings. Several endpoints may share a location with different bindings, in which case
// the first in the metadata is used.
func (req *IdpAuthnRequest) useRequestedACSEndpoint(bindings []string, index, location string) error {
	// The index is an xs:unsignedShort, so "01" and " 1 " name index 1.
	var number int

	if index != "" {
		var err error
		if number, err = xmlutil.ParseUnsignedShort(index); err != nil {
			return fmt.Errorf("the AssertionConsumerServiceIndex %q is not an unsigned short: %w", index, os.ErrNotExist)
		}
	}

	for _, match := range []func(endpoint IndexedEndpoint) bool{
		func(endpoint IndexedEndpoint) bool {
			return index != "" && endpoint.Index == number
		},
		func(endpoint IndexedEndpoint) bool { return location != "" && endpoint.Location == location },
	} {
		for _, spssoDescriptor := range req.serviceProviderMetadata.SPSSODescriptors {
			for _, endpoint := range spssoDescriptor.AssertionConsumerServices {
				if slices.Contains(bindings, endpoint.Binding) && match(endpoint) {
					if err := req.IDP.CheckServiceProviderEndpoint(requestContext(req.HTTPRequest), endpoint.Location); err != nil {
						return err
					}

					req.spSSODescriptor, req.acsEndpoint = &spssoDescriptor, &endpoint

					return nil
				}
			}
		}
	}

	return os.ErrNotExist
}

// useDefaultACSEndpoint selects the default endpoint among those with one of bindings, as defined by
// SAMLMetadata §2.2.3: the first with isDefault set to true, otherwise the first without isDefault set to
// false, otherwise the first.
//
// Insecure endpoints, as described by IdentityProviderConfig.AllowInsecureServiceProviderEndpoints, are
// left out of that sequence, as endpoints of a binding that this identity provider doesn't support
// are. So a service provider which lists an http endpoint as the default, alongside an https one,
// receives the response at the https endpoint. If every such endpoint is insecure it returns an
// error which wraps ErrInsecureEndpoint.
func (req *IdpAuthnRequest) useDefaultACSEndpoint(bindings []string) error {
	preference := func(endpoint IndexedEndpoint) int {
		switch {
		case endpoint.IsDefault == nil:
			return 2
		case *endpoint.IsDefault:
			return 3
		default:
			return 1
		}
	}

	best := 0

	var insecure error

	for _, spssoDescriptor := range req.serviceProviderMetadata.SPSSODescriptors {
		for _, endpoint := range spssoDescriptor.AssertionConsumerServices {
			if !slices.Contains(bindings, endpoint.Binding) || preference(endpoint) <= best {
				continue
			}

			if err := req.IDP.CheckServiceProviderEndpoint(requestContext(req.HTTPRequest), endpoint.Location); err != nil {
				insecure = err
				continue
			}

			best = preference(endpoint)
			req.spSSODescriptor, req.acsEndpoint = &spssoDescriptor, &endpoint
		}
	}

	if best == 0 {
		if insecure != nil {
			return insecure
		}

		return os.ErrNotExist
	}

	return nil
}

// DefaultSubjectEnforcer applies the strong matching rule of SAMLCore §3.3.4 to the request Subject.
type DefaultSubjectEnforcer struct {
}

// EnforceSubject implements SubjectEnforcer. The request must name the principal with a NameID, which
// must have the value of the asserted NameID. Its format, unless left unspecified, and any qualifier
// or SPProvidedID it has must also be the same. If the request has SubjectConfirmation elements, the
// assertion must have a bearer confirmation which meets the conditions of one of them.
func (DefaultSubjectEnforcer) EnforceSubject(ctx context.Context, req *IdpAuthnRequest, _ *Session) error {
	requested := req.Request.Subject.NameID
	if requested == nil || requested.Value == "" {
		return fmt.Errorf("the request Subject has no NameID")
	}

	if req.Assertion == nil || req.Assertion.Subject == nil || req.Assertion.Subject.NameID == nil {
		return fmt.Errorf("assertion has no NameID")
	}

	asserted := req.Assertion.Subject.NameID

	if asserted.Value != requested.Value {
		return fmt.Errorf("the assertion is for another principal than the request names")
	}

	if !isUnspecifiedNameIDFormat(requested.Format) && asserted.Format != requested.Format {
		return fmt.Errorf("the NameID format is %q and the request names %q", asserted.Format, requested.Format)
	}

	identityProvider, serviceProvider := req.IDP.entityID(ctx), req.serviceProviderMetadata.EntityID

	// A requested format that is left open is that of the assertion, so that the same qualifiers are implied by both.
	resolved := *requested
	resolved.Format = asserted.Format

	implied := nameIDWithoutImpliedQualifiers(resolved, identityProvider, serviceProvider)
	stated := nameIDWithoutImpliedQualifiers(*asserted, identityProvider, serviceProvider)

	for _, qualifier := range []struct{ name, named, requested, asserted string }{
		{"NameQualifier", requested.NameQualifier, implied.NameQualifier, stated.NameQualifier},
		{"SPNameQualifier", requested.SPNameQualifier, implied.SPNameQualifier, stated.SPNameQualifier},
		{"SPProvidedID", requested.SPProvidedID, requested.SPProvidedID, asserted.SPProvidedID},
	} {
		if qualifier.named != "" && qualifier.requested != qualifier.asserted {
			return fmt.Errorf("the NameID %s is %q and the request names %q", qualifier.name, qualifier.asserted, qualifier.named)
		}
	}

	if !confirmsSubject(req.Request.Subject.SubjectConfirmations, req.Assertion.Subject.SubjectConfirmations) {
		return fmt.Errorf("the assertion can't be confirmed in a manner the request accepts")
	}

	return nil
}

// confirmsSubject reports whether the assertion can be confirmed in the manner of one of the
// SubjectConfirmation elements of the request, as SAMLCore §3.3.4 requires. A request with none
// accepts any. Only a bearer confirmation is matched, because the data of the other methods, such as
// the key of holder-of-key, isn't parsed and so can't be compared.
func confirmsSubject(requested []SubjectConfirmation, asserted []SubjectConfirmation) bool {
	if len(requested) == 0 {
		return true
	}

	return slices.ContainsFunc(requested, func(want SubjectConfirmation) bool {
		return want.Method == bearerSubjectConfirmationMethod && slices.ContainsFunc(asserted, func(have SubjectConfirmation) bool {
			return have.Method == want.Method && sameNameID(want.NameID, have.NameID) && satisfiesConfirmationData(want.SubjectConfirmationData, have.SubjectConfirmationData)
		})
	})
}

// sameNameID reports whether a NameID the request gives, if any, is identical to the asserted one.
func sameNameID(requested, asserted *NameID) bool {
	return requested == nil || (asserted != nil && *requested == *asserted)
}

// satisfiesConfirmationData reports whether the asserted confirmation data meets every condition the
// requested data gives: the same recipient, request and IP address, and a validity period within the
// requested one. Addresses are compared by value, as the asserted one is written in canonical form.
func satisfiesConfirmationData(requested, asserted *SubjectConfirmationData) bool {
	if requested == nil {
		return true
	}

	if asserted == nil {
		return false
	}

	for _, value := range [][2]string{
		{requested.Recipient, asserted.Recipient},
		{requested.InResponseTo, asserted.InResponseTo},
	} {
		if value[0] != "" && value[0] != value[1] {
			return false
		}
	}

	if requested.Address != "" && !sameAddress(requested.Address, asserted.Address) {
		return false
	}

	if !requested.NotBefore.IsZero() && asserted.NotBefore.Before(requested.NotBefore.Time) {
		return false
	}

	if !requested.NotOnOrAfter.IsZero() && (asserted.NotOnOrAfter.IsZero() || asserted.NotOnOrAfter.After(requested.NotOnOrAfter.Time)) {
		return false
	}

	return true
}

// sameAddress reports whether two IP addresses are equal, however each is written, so an IPv4 address is equal to
// the IPv6 address that it is mapped to. It returns false if either isn't an IP address.
func sameAddress(a, b string) bool {
	x, err := netip.ParseAddr(a)
	if err != nil {
		return false
	}

	y, err := netip.ParseAddr(b)

	return err == nil && x.Unmap() == y.Unmap()
}

// DefaultNameIDPolicyEnforcer applies the rules of SAMLCore §3.4.1.1, as changed by errata E15.
type DefaultNameIDPolicyEnforcer struct {
}

// EnforceNameIDPolicy implements NameIDPolicyEnforcer. Unless the policy leaves the format open, the
// NameID must have that format. The encrypted format is satisfied by a NameID of any format, which
// MakeAssertionEl sends as an EncryptedID, so it only requires that the service provider has a key to
// encrypt it to (SAMLCore §3.4.1.1, errata E6). If the policy has an SPNameQualifier, the NameID must
// also have that value.
func (DefaultNameIDPolicyEnforcer) EnforceNameIDPolicy(_ context.Context, req *IdpAuthnRequest, _ *Session) error {
	policy := req.Request.NameIDPolicy
	if req.Assertion == nil || req.Assertion.Subject == nil || req.Assertion.Subject.NameID == nil {
		return fmt.Errorf("assertion has no NameID")
	}

	nameID := req.Assertion.Subject.NameID

	if policy.Format != nil {
		switch {
		case isUnspecifiedNameIDFormat(*policy.Format):
		case *policy.Format == encryptedNameIDFormat:
			if req.spSSODescriptor == nil || req.spEncryptionKeyDescriptor() == nil {
				return fmt.Errorf("the request requires an EncryptedID, and the service provider has no encryption key")
			}
		case nameID.Format != *policy.Format:
			return fmt.Errorf("the NameID format is %q and the request requires %q", nameID.Format, *policy.Format)
		}
	}

	if policy.SPNameQualifier != nil && nameID.SPNameQualifier != *policy.SPNameQualifier {
		return fmt.Errorf("the NameID SPNameQualifier is %q and the request requires %q", nameID.SPNameQualifier, *policy.SPNameQualifier)
	}

	return nil
}

// DefaultAssertionMaker produces a SAML assertion for the
// given request and assigns it to req.Assertion.
type DefaultAssertionMaker struct {
}

// MakeAssertion implements AssertionMaker. It produces a SAML assertion from the
// given request and assigns it to req.Assertion.
func (DefaultAssertionMaker) MakeAssertion(ctx context.Context, req *IdpAuthnRequest, session *Session) error {
	issuance, err := req.Issuance(session)
	if err != nil {
		return err
	}

	// SAMLCore §2.7.2 requires SessionNotOnOrAfter to be encoded in UTC.
	var sessionNotOnOrAfter *RelaxedTime

	if issuance.IncludeSessionNotOnOrAfter && !session.ExpireTime.IsZero() {
		if !req.Now.Before(session.ExpireTime) {
			return fmt.Errorf("the session expired at %s", session.ExpireTime)
		}

		expire := session.ExpireTime.UTC()
		sessionNotOnOrAfter = &RelaxedTime{Time: expire}
	}

	service := req.AttributeConsumingService()

	// The index is not included because the request may not be authenticated.
	if service == nil && req.Request.AttributeConsumingServiceIndex != "" && req.IDP != nil {
		req.warn(EventAttributeRelease, ErrInvalidRequest.WithDebug("releasing no attributes: the AttributeConsumingServiceIndex of the request names no service"))
	}

	attributes, err := req.IDP.principalAttributes(req.HTTPRequest, req.state(), req.serviceProviderMetadata, service, session)
	if err != nil {
		return fmt.Errorf("cannot collect attributes: %w", err)
	}

	attributes, err = req.IDP.attributeReleasePolicy(ctx).ReleaseAttributes(ctx, AttributeReleaseRequest{
		HTTPRequest:             req.HTTPRequest,
		ServiceProviderMetadata: req.serviceProviderMetadata,
		Ceiling:                 service,
		AuthnRequest:            req,
	}, session, attributes)
	if err != nil {
		return fmt.Errorf("cannot release attributes: %w", err)
	}

	audiences := []Audience{{Value: req.serviceProviderMetadata.EntityID}}
	for _, audience := range issuance.AdditionalAudiences {
		audiences = append(audiences, Audience{Value: audience})
	}

	// allow for some clock skew in the validity period. This uses our own clock, because the
	// request and therefore its IssueInstant are not authenticated.
	notBefore := req.Now.Add(-time.Duration(req.IDP.clockSkew(ctx)))
	notOnOrAfter := req.Now.Add(issuance.AssertionLifetime)

	// The ID is taken first so that a transient NameID doesn't change it.
	assertionID := fmt.Sprintf("id-%x", randomBytes(20))

	nameID, err := req.resolveNameID(session)
	if err != nil {
		return fmt.Errorf("cannot issue a NameID: %w", err)
	}

	address := clientAddress(req.HTTPRequest, session)

	req.Assertion = &Assertion{
		ID:           assertionID,
		IssueInstant: RelaxedTime{Time: req.IDP.now(ctx)},
		Version:      "2.0",
		Issuer: Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  req.IDP.entityID(ctx),
		},
		Subject: &Subject{
			NameID: nameID,
			SubjectConfirmations: []SubjectConfirmation{
				{
					Method: bearerSubjectConfirmationMethod,
					SubjectConfirmationData: &SubjectConfirmationData{
						Address:      address,
						InResponseTo: req.Request.ID,
						NotOnOrAfter: RelaxedTime{Time: notOnOrAfter},
						Recipient:    req.acsEndpoint.Location,
					},
				},
			},
		},
		Conditions: &Conditions{
			NotBefore:    RelaxedTime{Time: notBefore},
			NotOnOrAfter: RelaxedTime{Time: notOnOrAfter},
			AudienceRestrictions: []AudienceRestriction{
				{
					Audiences: audiences,
				},
			},
			ProxyRestriction: cloneProxyRestriction(issuance.ProxyRestriction),
			OneTimeUse:       oneTimeUse(issuance),
		},
		AuthnStatements: []AuthnStatement{
			{
				AuthnInstant:        RelaxedTime{Time: session.CreateTime},
				SessionIndex:        session.Index,
				SessionNotOnOrAfter: sessionNotOnOrAfter,
				SubjectLocality:     subjectLocality(address),
				AuthnContext:        sessionAuthnContext(session),
			},
		},
	}

	// SAMLCore §2.7.3 requires an AttributeStatement to contain at least one attribute.
	if len(attributes) != 0 {
		req.Assertion.AttributeStatements = []AttributeStatement{{Attributes: attributes}}
	}

	return nil
}

// attributeReleasePolicy returns the AttributeReleasePolicy of idp, or DefaultAttributeReleasePolicy if
// there is none.
func (idp *IdentityProvider) attributeReleasePolicy(ctx context.Context) AttributeReleasePolicy {
	if idp != nil && idp.Config.GetAttributeReleasePolicy(ctx) != nil {
		return idp.Config.GetAttributeReleasePolicy(ctx)
	}

	return DefaultAttributeReleasePolicy{}
}

// sessionAttributes returns the attributes of the fields of session, but for its SubjectID, under the
// names the identity provider gives them. They are part of what principalAttributes offers to the
// AttributeReleasePolicy. Each attribute of a field is a directory attribute of the X.500/LDAP Attribute
// Profile, made by NewX500Attribute, so it states x500:Encoding="LDAP" (X.500 profile §2.4). The custom
// attributes of the session are copies, as the policy may change its candidates.
func sessionAttributes(session *Session) []Attribute {
	var attributes []Attribute

	if session.UserName != "" {
		attributes = append(attributes, NewX500Attribute("urn:oid:0.9.2342.19200300.100.1.1", "uid", session.UserName))
	}

	if session.UserEmail != "" {
		attributes = append(attributes, NewX500Attribute(MailAttributeName, "mail", session.UserEmail))
	}

	if session.EduPersonPrincipalName != "" || session.UserEmail != "" {
		value := session.EduPersonPrincipalName
		if value == "" {
			// We used to set eduPersonPrincipalName (urn:oid:1.3.6.1.4.1.5923.1.1.1.6)
			// to the value of session.UserEmail. It is more correct to set
			// mail (urn:oid:0.9.2342.19200300.100.1.3). To avoid breaking things,
			// we preserve the former behavior.
			value = session.UserEmail
		}

		attributes = append(attributes, NewX500Attribute(EduPersonPrincipalNameAttributeName, "eduPersonPrincipalName", value))
	}

	if session.UserSurname != "" {
		attributes = append(attributes, NewX500Attribute(SurnameAttributeName, "sn", session.UserSurname))
	}

	if session.UserGivenName != "" {
		attributes = append(attributes, NewX500Attribute(GivenNameAttributeName, "givenName", session.UserGivenName))
	}

	if session.UserCommonName != "" {
		attributes = append(attributes, NewX500Attribute("urn:oid:2.5.4.3", "cn", session.UserCommonName))
	}

	if session.UserDisplayName != "" {
		attributes = append(attributes, NewX500Attribute(DisplayNameAttributeName, "displayName", session.UserDisplayName))
	}

	if session.UserScopedAffiliation != "" {
		attributes = append(attributes, NewX500Attribute(EduPersonScopedAffiliationAttributeName, "eduPersonScopedAffiliation", session.UserScopedAffiliation))
	}

	// The policy may change its candidates, so it gets copies of the custom attributes of the session.
	for _, attribute := range session.CustomAttributes {
		attributes = append(attributes, attribute.Clone())
	}

	if len(session.Groups) != 0 {
		attributes = append(attributes, NewX500Attribute("urn:oid:1.3.6.1.4.1.5923.1.1.1.1", "eduPersonAffiliation", session.Groups...))
	}

	return attributes
}

// requestedNameAttributes returns the attributes of the user which service requests under a name of
// its own choosing, such as "email", rather than under the name that DefaultAssertionMaker states
// them with. Such a name is only recognised when its NameFormat is basic or unspecified, which leave
// its interpretation to the identity provider (SAMLCore §8.2.1 and §8.2.3). It is compared without
// regard to case or punctuation, so "Email", "email_address" and "EmailAddress" are all the email
// address of the user. Each attribute has the FriendlyName, Name and NameFormat that service gives
// it, and is omitted if the session has no value for it.
func requestedNameAttributes(service *AttributeConsumingService, session *Session) []Attribute {
	attributes := []Attribute{}
	if service == nil {
		return attributes
	}

	for _, requested := range service.RequestedAttributes {
		switch requested.NameFormat {
		case "", AttributeNameFormatBasic, AttributeNameFormatUnspecified:
		default:
			continue
		}

		var value string

		switch strings.ToLower(nonAlphanumeric.ReplaceAllString(requested.Name, "")) {
		case "email", "emailaddress":
			value = session.UserEmail
		case "name", "fullname", "cn", "commonname":
			value = session.UserCommonName
		case "givenname", "firstname":
			value = session.UserGivenName
		case "surname", "lastname", "familyname":
			value = session.UserSurname
		case "uid", "user", "userid":
			value = session.UserName
		}

		if value == "" {
			continue
		}

		if slices.ContainsFunc(attributes, func(attribute Attribute) bool {
			return attribute.Name == requested.Name && attribute.NameFormat == requested.NameFormat
		}) {
			continue
		}

		attributes = append(attributes, Attribute{
			FriendlyName: requested.FriendlyName,
			Name:         requested.Name,
			NameFormat:   requested.NameFormat,
			Values:       []AttributeValue{{Type: "xs:string", Value: value}},
		})
	}

	return attributes
}

// AttributeConsumingService returns the AttributeConsumingService of req.SPSSODescriptor which
// describes the attributes the service provider wants, or nil if there is none. The result is a copy
// of the service in the metadata, but its RequestedAttributes are shared and must not be modified.
//
// If the request has an AttributeConsumingServiceIndex it names the service, as SAMLCore §3.4.1
// describes. An index that doesn't name one of the services selects none, rather than the default:
// the identity provider "MUST have a trusted means to map the index value", and the attributes of
// another service were not asked for. The request still succeeds, as attributes are optional.
//
// Otherwise the default service is selected by SAMLMeta §2.4.4, as changed by errata E87: the first
// with isDefault set to true, otherwise the first without isDefault set to false, otherwise the first.
func (req *IdpAuthnRequest) AttributeConsumingService() *AttributeConsumingService {
	if req.spSSODescriptor == nil {
		return nil
	}

	services := req.spSSODescriptor.AttributeConsumingServices

	if index := req.Request.AttributeConsumingServiceIndex; index != "" {
		// The index has the xs:unsignedShort type.
		n, err := strconv.ParseUint(index, 10, 16)
		if err != nil {
			return nil
		}

		for _, service := range services {
			if service.Index == int(n) {
				return &service
			}
		}

		return nil
	}

	return defaultAttributeConsumingService(services)
}

// defaultAttributeConsumingService returns a copy of the default service of services by SAMLMeta §2.4.4,
// as changed by errata E87, or nil if there are none.
func defaultAttributeConsumingService(services []AttributeConsumingService) *AttributeConsumingService {
	preference := func(service AttributeConsumingService) int {
		switch {
		case service.IsDefault == nil:
			return 2
		case *service.IsDefault:
			return 3
		default:
			return 1
		}
	}

	var selected *AttributeConsumingService
	for _, service := range services {
		if selected == nil || preference(service) > preference(*selected) {
			selected = &service
		}
	}

	return selected
}

// narrowAttribute returns the part of candidate which wanted asks for, and false if it asks for none of
// it. An entry of wanted asks for the candidate if it has the same Name and a compatible NameFormat. If
// every entry that does lists values, only those values of the candidate are kept.
func narrowAttribute(wanted []Attribute, candidate Attribute) (Attribute, bool) {
	matched, anyValue := false, false

	var values []AttributeValue

	for _, r := range wanted {
		if r.Name != candidate.Name || !compatibleAttrNameFormats(r.NameFormat, candidate.NameFormat) {
			continue
		}

		matched = true

		if len(r.Values) == 0 {
			anyValue = true
		}

		values = append(values, r.Values...)
	}

	if !matched {
		return Attribute{}, false
	}

	if anyValue {
		return candidate, true
	}

	attribute := candidate

	attribute.Values = nil
	for _, value := range candidate.Values {
		if slices.ContainsFunc(values, func(other AttributeValue) bool { return attributeValuesEqual(value, other) }) {
			attribute.Values = append(attribute.Values, value)
		}
	}

	return attribute, len(attribute.Values) != 0
}

// attributeValuesEqual returns true if a and b are the same value. A NameID value is compared by its content and
// qualifiers, since the text of its AttributeValue is only the whitespace around the NameID. A null value only
// equals another.
func attributeValuesEqual(a AttributeValue, b AttributeValue) bool {
	if a.Nil || b.Nil {
		return a.Nil && b.Nil
	}

	if a.NameID != nil || b.NameID != nil {
		return a.NameID != nil && b.NameID != nil && *a.NameID == *b.NameID
	}

	return a.Value == b.Value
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

// compatibleAttrNameFormats returns true if attributes with the NameFormats a and b can have the same
// name. A missing NameFormat is unspecified, which is compatible with any other.
func compatibleAttrNameFormats(a, b string) bool {
	if a == "" || a == AttributeNameFormatUnspecified || b == "" || b == AttributeNameFormatUnspecified {
		return true
	}

	return a == b
}

// clientAddress returns the IP address of the user for an assertion, which SAMLCore §2.4.1.2 and
// §2.7.2.1 require to have no port. It is the ClientAddress of the session, or else the host of the
// RemoteAddr of the HTTP request. It returns "" if that isn't an IP address.
func clientAddress(r *http.Request, session *Session) string {
	address := session.ClientAddress
	if address == "" {
		address = r.RemoteAddr
		if host, _, err := net.SplitHostPort(address); err == nil {
			address = host
		}
	}

	ip, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}

	// SAMLCore §2.4.1.2 has an IPv4 address in dotted decimal, and not as ::ffff:192.0.2.1.
	return ip.Unmap().WithZone("").String()
}

// subjectLocality returns the SubjectLocality of address, or nil if there is none: both attributes of the element are
// optional (SAMLCore §2.7.2.1), but it says nothing without one, and OpenSAML refuses an assertion that has one so.
func subjectLocality(address string) *SubjectLocality {
	if address == "" {
		return nil
	}

	return &SubjectLocality{Address: address}
}

// MakeAssertionEl sets `AssertionEl` to a signed, possibly encrypted, version of `Assertion`. The assertion is
// encrypted, as an EncryptedAssertion, if the service provider has an encryption key, unless the IssuancePolicy
// gives NoAssertionEncryption for it. If the policy gives RequireAssertionEncryption and the service provider has
// no encryption key, an error is returned. The assertion is signed unless the IssuancePolicy of the identity
// provider has only the Response signed for this service provider and its metadata doesn't set
// WantAssertionsSigned; the Signature of Assertion is then nil.
//
// The NameID of the Subject is sent as an EncryptedID when the NameIDPolicy of the request has the encrypted
// format (SAMLCore §3.4.1.1) or the ElementEncryptionPolicy requires it, and the attributes which that policy
// chooses are sent as EncryptedAttribute elements. They are encrypted before the assertion is signed, as
// SAMLCore §6.2 requires, so the signature covers the ciphertext. Assertion is not changed, apart from its
// Signature, and keeps the NameID and the attributes in plaintext. If a part must be encrypted and the service
// provider has no key to encrypt it to, an error is returned, which wraps ErrInvalidNameIDPolicy when it is the
// request that asked. That holds under NoAssertionEncryption too, which is the only case in which the encryption
// key of the service provider is not looked at, and the EncryptionKeyEnforcer not asked, unless a part is
// encrypted: a key that can't be used then doesn't stop an assertion that has nothing encrypted in it.
//
// The assertion is saved in the AssertionStore of the identity provider, if it has one, before it is encrypted as
// a whole: as it is sent, so signed if it is, and with any EncryptedID and EncryptedAttribute in place of their
// plaintext.
func (req *IdpAuthnRequest) MakeAssertionEl() error {
	if req.Assertion == nil {
		return errNoAssertion
	}

	issuance, err := req.Issuance(req.Session)
	if err != nil {
		return err
	}

	// The encrypter is resolved once, and with it the EncryptionKeyEnforcer asked once. An assertion that
	// is not encrypted as a whole only needs it for a part that is, so a key that can't be used is then only an
	// error if there is such a part, which sentAssertion finds. Everything else fails here, as the assertion is
	// never sent in plaintext because the key it should be encrypted to was refused.
	resolveEncrypter := sync.OnceValues(req.elementEncrypter)

	if issuance.AssertionEncryption != NoAssertionEncryption {
		if _, err := resolveEncrypter(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	sent, err := req.sentAssertion(resolveEncrypter)
	if err != nil {
		return err
	}

	signedAssertionEl, err := req.signAssertion(issuance, sent)
	if err != nil {
		return err
	}

	req.nameIDEncrypted = sent.Subject != nil && sent.Subject.EncryptedID != nil

	if issuance.AssertionEncryption == NoAssertionEncryption {
		req.saveAssertion(signedAssertionEl, false)
		req.assertionEl = signedAssertionEl

		return nil
	}

	// An error other than that there is no key was returned above.
	encrypter, _ := resolveEncrypter()
	if encrypter == nil {
		if err := req.checkPlaintextAssertion(issuance); err != nil {
			return err
		}
	}

	req.saveAssertion(signedAssertionEl, encrypter != nil)

	if encrypter == nil {
		req.assertionEl = signedAssertionEl
		return nil
	}

	req.assertionEl, err = encrypter.encryptAssertion(signedAssertionEl)

	return err
}

// signAssertion returns the element of sent, the assertion as it is sent, signed unless issuance only has the
// Response signed, and sets the Signature of sent and of Assertion to that signature. A signature that an
// AssertionMaker left is never sent. It returns an error if the assertion can't be canonicalized, as can happen
// when an AssertionMaker leaves an element in it that uses a namespace prefix it doesn't declare, or if it has a
// character that XML can't have, which nothing else would refuse before the assertion is saved if only the Response is
// signed.
func (req *IdpAuthnRequest) signAssertion(issuance Issuance, sent *Assertion) (*etree.Element, error) {
	req.Assertion.Signature, sent.Signature = nil, nil

	if issuance.Sign != SignResponse {
		signingContext, err := req.signingContext(issuance)
		if err != nil {
			return nil, err
		}

		assertionEl, err := sent.Element()
		if err != nil {
			return nil, err
		}

		signature, err := signEnveloped(signingContext, assertionEl)
		if err != nil {
			return nil, err
		}

		req.Assertion.Signature, sent.Signature = signature, signature
	}

	sentEl, err := sent.Element()
	if err != nil {
		return nil, err
	}

	if err = checkXMLCharacters(sentEl); err != nil {
		return nil, err
	}

	return sentEl, nil
}

// wholeAssertionEncrypter returns the encrypter that the assertion is encrypted with as a whole, or nil if it is sent
// in plaintext: when the IssuancePolicy gives NoAssertionEncryption for the service provider, or the service
// provider has no encryption key and the policy doesn't require encryption. The encryption key is not looked at
// under NoAssertionEncryption. An error is returned if the assertion can't be sent either way.
func (req *IdpAuthnRequest) wholeAssertionEncrypter() (*elementEncrypter, error) {
	issuance, err := req.Issuance(req.Session)
	if err != nil {
		return nil, err
	}

	if issuance.AssertionEncryption == NoAssertionEncryption {
		return nil, nil
	}

	encrypter, err := req.elementEncrypter()
	if errors.Is(err, os.ErrNotExist) {
		return nil, req.checkPlaintextAssertion(issuance)
	} else if err != nil {
		return nil, err
	}

	return encrypter, nil
}

// checkPlaintextAssertion returns an error if issuance, which is that of the request, doesn't allow an assertion
// to be issued to the service provider in plaintext, which it would be as the service provider has no encryption
// key.
func (req *IdpAuthnRequest) checkPlaintextAssertion(issuance Issuance) error {
	if issuance.AssertionEncryption != RequireAssertionEncryption {
		return nil
	}

	return fmt.Errorf("IssuancePolicy: the assertion must be encrypted, and the service provider %q has no encryption key", req.serviceProviderMetadata.EntityID)
}

// encryptAssertion returns the EncryptedAssertion element of the signed assertion. SAMLCore §6.2: a signed
// assertion is signed first, and then encrypted.
func (e *elementEncrypter) encryptAssertion(signedAssertionEl *etree.Element) (*etree.Element, error) {
	plain := &elementEncrypter{certificate: e.certificate, publicKey: e.publicKey, encrypter: e.encrypter}

	encryptedAssertionEl, err := plain.encrypt("EncryptedAssertion", signedAssertionEl)
	if err != nil {
		return nil, err
	}

	// The Response that holds the EncryptedAssertion declares the prefix.
	encryptedAssertionEl.RemoveAttr("xmlns:saml")

	return encryptedAssertionEl, nil
}

// elementEncrypter returns the encrypter of the assertion to the service provider and of the parts of it that
// are encrypted on their own, with the algorithms negotiated from its metadata. The error is [os.ErrNotExist] if
// the service provider has no encryption key and doesn't ask for encryption.
func (req *IdpAuthnRequest) elementEncrypter() (*elementEncrypter, error) {
	issuance, err := req.Issuance(req.Session)
	if err != nil {
		// The error isn't wrapped, as one of the IssuancePolicy that is os.ErrNotExist would be taken for there being
		// no key.
		return nil, fmt.Errorf("cannot choose the encryption key: %v", err)
	}

	key, err := req.spEncryptionKey(issuance)
	if err != nil {
		return nil, err
	}

	encrypter, err := req.assertionEncrypter(issuance, key.PublicKey)
	if err != nil {
		return nil, err
	}

	// The PublicKey of a certificate with an ML-KEM key is nil, as crypto/x509 doesn't read it.
	if _, ok := xmlenc.MLKEMAlgorithm(key.PublicKey); ok {
		key.Certificate = nil
	}

	return &elementEncrypter{
		certificate: key.Certificate,
		publicKey:   key.PublicKey,
		encrypter:   encrypter,
		recipient:   req.serviceProviderMetadata.EntityID,
	}, nil
}

// requestsEncryptedID reports whether the NameIDPolicy of the request has the encrypted format, which means the
// assertion MUST contain an EncryptedID instead of a NameID (SAMLCore §3.4.1.1), or whether the request, or the
// query that the assertion answers, named the principal with an EncryptedID.
func (req *IdpAuthnRequest) requestsEncryptedID() bool {
	if req.encryptedIDRequested {
		return true
	}

	policy := req.Request.NameIDPolicy

	return policy != nil && policy.Format != nil && *policy.Format == encryptedNameIDFormat
}

// elementEncryptionPolicy returns the ElementEncryptionPolicy of the identity provider, or
// DefaultElementEncryptionPolicy if there is none.
func (req *IdpAuthnRequest) elementEncryptionPolicy() ElementEncryptionPolicy {
	if req.IDP != nil && req.IDP.Config.GetElementEncryptionPolicy(requestContext(req.HTTPRequest)) != nil {
		return req.IDP.Config.GetElementEncryptionPolicy(requestContext(req.HTTPRequest))
	}

	return DefaultElementEncryptionPolicy{}
}

// partEncrypter returns the encrypter that resolveEncrypter gives, for a part of an assertion that must be
// encrypted. The error is missing if the service provider has no encryption key, and that of resolveEncrypter if
// its key can't be used, so that the part is never left in plaintext.
func partEncrypter(resolveEncrypter func() (*elementEncrypter, error), missing error) (*elementEncrypter, error) {
	encrypter, err := resolveEncrypter()

	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, missing
	case err != nil:
		return nil, err
	case encrypter == nil:
		return nil, missing
	}

	return encrypter, nil
}

// sentAssertion returns a copy of Assertion as it is sent: with the NameID of its Subject replaced by an
// EncryptedID, and each attribute that is to be encrypted by an EncryptedAttribute, each in the place of its
// plaintext (SAMLCore §6.1). The encrypter is what resolveEncrypter returns, as elementEncrypter does, and is only
// asked for when a part is to be encrypted. An error of it is then returned, so that no assertion is sent with a
// part in plaintext that should not be.
func (req *IdpAuthnRequest) sentAssertion(resolveEncrypter func() (*elementEncrypter, error)) (*Assertion, error) {
	sent := *req.Assertion
	policy := req.elementEncryptionPolicy()

	if subject := sent.Subject; subject != nil && subject.NameID != nil && subject.EncryptedID == nil {
		requested := req.requestsEncryptedID()

		if requested || policy.EncryptNameID(requestContext(req.HTTPRequest), req) {
			missing := errors.New("the NameID must be encrypted, and the service provider has no encryption key")
			if requested {
				missing = fmt.Errorf("%w: the request requires an EncryptedID, and the service provider has no encryption key", ErrInvalidNameIDPolicy)
			}

			encrypter, err := partEncrypter(resolveEncrypter, missing)
			if err != nil {
				return nil, err
			}

			encryptedID, err := encrypter.encryptNameID(subject.NameID)
			if err != nil {
				return nil, fmt.Errorf("cannot encrypt the NameID: %w", err)
			}

			encrypted := *subject
			encrypted.NameID, encrypted.EncryptedID = nil, encryptedID
			sent.Subject = &encrypted
		}
	}

	statements := make([]AttributeStatement, 0, len(sent.AttributeStatements))

	for _, statement := range sent.AttributeStatements {
		out := AttributeStatement{EncryptedAttributes: slices.Clone(statement.EncryptedAttributes)}

		for i := range statement.Attributes {
			attribute := &statement.Attributes[i]

			if !policy.EncryptAttribute(requestContext(req.HTTPRequest), req, attribute.Clone()) {
				out.Attributes = append(out.Attributes, *attribute)

				continue
			}

			encrypter, err := partEncrypter(resolveEncrypter, fmt.Errorf("the attribute %q must be encrypted, and the service provider has no encryption key", attribute.Name))
			if err != nil {
				return nil, err
			}

			encryptedAttribute, err := encrypter.encryptAttribute(attribute)
			if err != nil {
				return nil, fmt.Errorf("cannot encrypt the attribute %q: %w", attribute.Name, err)
			}

			out.EncryptedAttributes = append(out.EncryptedAttributes, encryptedAttribute)
		}

		statements = append(statements, out)
	}

	if len(statements) != 0 {
		sent.AttributeStatements = statements
	}

	return &sent, nil
}

// IdpAuthnRequestForm contans HTML form information to be submitted to the
// SAML HTTP POST binding ACS.
type IdpAuthnRequestForm struct {
	URL          string
	SAMLResponse string
	RelayState   string

	// SigAlg and Signature are fields that the form must have if Signature isn't empty, which it only is on the
	// HTTP-POST-SimpleSign binding. The form then has no RelayState field if RelayState is empty, as the signature
	// covers the field if it is there.
	SigAlg    string
	Signature string
}

// PostBinding creates the HTTP POST form information for this
// `IdpAuthnRequest`. If `Response` is not already set, it calls MakeResponse
// to produce it.
//
// It returns an error which wraps ErrInsecureEndpoint, before any response is made, if ACSEndpoint is
// insecure, as described by IdentityProviderConfig.AllowInsecureServiceProviderEndpoints. That only
// happens if ACSEndpoint was set other than by Validate or ServeIDPInitiated, which never select one.
// It returns an error, also before any response is made, if ACSEndpoint is not set, such as because Validate was
// not called or failed, or if it doesn't have the HTTP-POST or HTTP-POST-SimpleSign binding, so nothing is signed or encrypted for a
// response that can't be sent.
func (req *IdpAuthnRequest) PostBinding() (IdpAuthnRequestForm, error) {
	var form IdpAuthnRequestForm

	if req.acsEndpoint == nil {
		return form, errNoACSEndpoint
	}

	if binding := req.acsEndpoint.Binding; binding != HTTPPostBinding && binding != HTTPPostSimpleSignBinding {
		entityID := ""
		if req.serviceProviderMetadata != nil {
			entityID = req.serviceProviderMetadata.EntityID
		}

		return form, fmt.Errorf("%s: unsupported binding %s", entityID, req.acsEndpoint.Binding)
	}

	if err := req.IDP.CheckServiceProviderEndpoint(requestContext(req.HTTPRequest), req.acsEndpoint.Location); err != nil {
		req.responseEl, req.responseParticipant = nil, nil
		return form, err
	}

	if req.responseEl == nil {
		if err := req.MakeResponse(); err != nil {
			return form, err
		}
	}

	// The signatures in the Response and the Assertion are the same on both bindings, as the IssuancePolicy has them.
	// The one in the form doesn't replace them: an assertion that is kept after it was delivered no longer has it.
	var signingContext *dsig.SigningContext

	if req.acsEndpoint.Binding == HTTPPostSimpleSignBinding {
		issuance, err := req.Issuance(req.Session)
		if err != nil {
			return form, err
		}

		if signingContext, err = req.signingContext(issuance); err != nil {
			return form, err
		}
	}

	message, signature, err := postBindingForm(signingContext, req.acsEndpoint.Binding, "SAMLResponse", req.responseEl, req.RelayState)
	if err != nil {
		return form, err
	}

	return IdpAuthnRequestForm{
		URL:          req.acsEndpoint.Location,
		SAMLResponse: message,
		RelayState:   req.RelayState,
		SigAlg:       signature.SigAlg,
		Signature:    signature.Signature,
	}, nil
}

// WriteResponse writes the `Response` to the [http.ResponseWriter]. If
// `Response` is not already set, it calls MakeResponse to produce it. The response is written by
// PublishResponse, so if it carries an assertion nothing is written once a logout of the session has
// begun.
//
// A request of the Enhanced Client or Proxy profile, which ServeECP received, is answered with the SOAP envelope of
// that profile instead.
//
// Otherwise, if ACSEndpoint has the HTTP-Artifact binding, the response is kept in the ArtifactStore and the
// browser is sent to the endpoint with the artifact from ArtifactBinding instead, in a form or, with
// ArtifactRedirectEncoding, in the query of a redirect. The form that posts the response itself is written by the
// ResponseFormWriter if there is one.
func (req *IdpAuthnRequest) WriteResponse(w http.ResponseWriter) error {
	if req.binding == SOAPBinding {
		return req.writeECPResponse(w)
	}

	if req.acsEndpoint != nil && req.acsEndpoint.Binding == HTTPArtifactBinding {
		return req.writeArtifactResponse(w)
	}

	form, err := req.PostBinding()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
	}

	write := req.IDP.Config.GetResponseFormWriter(requestContext(req.HTTPRequest))
	if write == nil {
		if write, err = req.IDP.templateFormWriter(requestContext(req.HTTPRequest), form); err != nil {
			return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
		}
	}

	published := false

	err = req.PublishResponse(func() error {
		published = true

		setNoCacheHeaders(w)

		return write(w, req, form)
	})

	// The participant couldn't be recorded, so nothing was written.
	if err != nil && !published {
		return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
	}

	return err
}

// templateFormWriter returns a ResponseFormWriter that writes form as ResponseFormTemplate renders it, which is done
// first, so that a template that fails is an error before the response is published.
func (idp *IdentityProvider) templateFormWriter(ctx context.Context, form IdpAuthnRequestForm) (func(http.ResponseWriter, *IdpAuthnRequest, IdpAuthnRequestForm) error, error) {
	tmpl := idp.Config.GetResponseFormTemplate(ctx)
	if tmpl == nil {
		tmpl = defaultResponseFormTemplate
	}

	var page bytes.Buffer
	if err := tmpl.Execute(&page, form); err != nil {
		return nil, err
	}

	return func(w http.ResponseWriter, _ *IdpAuthnRequest, _ IdpAuthnRequestForm) error {
		_, err := w.Write(page.Bytes())

		return err
	}, nil
}

// setNoCacheHeaders stops a browser or proxy keeping a page which carries a SAML message, as
// SAMLBind §3.5.5.1 and §3.4.5.1 ask.
func setNoCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Pragma", "no-cache")
}

// spEncryptionKeyDescriptor returns the key descriptor of the key used to encrypt things to the service
// provider, or nil if it has none. See selectSPEncryptionKey. A descriptor whose key is malformed is returned
// too, so that a service provider is not taken to have no encryption key when it has one that can't be read,
// which spEncryptionKey then reports.
func (req *IdpAuthnRequest) spEncryptionKeyDescriptor() *KeyDescriptor {
	keyDescriptor, _, _ := req.selectSPEncryptionKey(Issuance{})

	return keyDescriptor
}

// selectSPEncryptionKey returns the key descriptor used to encrypt things to the service provider, and its key.
// It is the first one labeled for encryption which has a key that can be encrypted to, or if there are none the
// first one with no use which has one, as a key with no use is for both signing and encryption (SAMLMeta
// §2.4.1.1). The descriptor is nil if there is none. A descriptor with a key that is malformed is not passed over
// for the next: it is returned with the error. See keyDescriptorEncryptionKey for the keys that can be used.
//
// Of the keys of one use an ML-KEM key that the identity provider allows comes first, whatever its place: a service
// provider that registers one beside another key does so to be encrypted to with it, and MetaIOP §2.6.1 lets a consumer
// use any of them. One that isn't allowed is passed over, as a key that can't be encrypted to is, and so is one when
// issuance chooses algorithms that it isn't encrypted to with, as those are used whatever the service provider lists.
func (req *IdpAuthnRequest) selectSPEncryptionKey(issuance Issuance) (*KeyDescriptor, ServiceProviderEncryptionKey, error) {
	for _, use := range []string{"encryption", ""} {
		var (
			first    *KeyDescriptor
			firstKey ServiceProviderEncryptionKey
		)

		for i := range req.spSSODescriptor.KeyDescriptors {
			keyDescriptor := &req.spSSODescriptor.KeyDescriptors[i]
			if keyDescriptor.Use != use {
				continue
			}

			key, ok, err := keyDescriptorEncryptionKey(keyDescriptor)
			if err != nil && (first == nil || errors.Is(err, errUnreadableKey)) {
				return keyDescriptor, ServiceProviderEncryptionKey{}, err
			}

			if err != nil || !ok {
				continue
			}

			if algorithm, encapsulates := xmlenc.MLKEMAlgorithm(key.PublicKey); encapsulates {
				if encryptionChoiceOf(issuance).allowsKeyEncapsulation(algorithm) && req.allowsKeyEncapsulation(algorithm) {
					return keyDescriptor, key, nil
				}

				continue
			}

			if first == nil {
				first, firstKey = keyDescriptor, key
			}
		}

		if first != nil {
			return first, firstKey, nil
		}
	}

	return nil, ServiceProviderEncryptionKey{}, nil
}

// allowsKeyEncapsulation returns whether the identity provider allows encrypting to an ML-KEM key of the algorithm.
func (req *IdpAuthnRequest) allowsKeyEncapsulation(algorithm string) bool {
	if req.IDP == nil {
		return false
	}

	// Algorithms that are misconfigured are reported when the encrypter is made.
	policy, err := req.IDP.encryptionPolicy(requestContext(req.HTTPRequest))

	return err != nil || policy.allowsKeyEncapsulation(algorithm)
}

// keyDescriptorEncryptionKey returns the key of keyDescriptor that can be encrypted to, and whether it has one.
// MetaIOP §2.6.1 requires the two representations of a key that it reads to be supported: the first
// X509Certificate which is not empty, and if there is none the first ds:KeyValue with an RSAKeyValue. When there
// are both they must represent the same key (MetaIOP §2.5.1), and the certificate is the one used, as it tells
// the EncryptionKeyEnforcer more.
//
// A certificate may hold an RSA key, whose key is transported with RSA-OAEP, or an elliptic curve key on P-256,
// P-384 or P-521, with which a key is agreed by ECDH-ES. A descriptor has no key that can be used when its
// certificate holds a key of another type, when its KeyValue holds anything but an RSAKeyValue, such as a
// DSAKeyValue or an ECKeyValue, when its DEREncodedKeyValue holds anything but an ML-KEM key, and when it only names its key with a KeyName, which is a reference that nothing
// here can resolve. Nor has one whose X509Certificate
// elements are all empty or hold only whitespace. Such a descriptor is passed over for the next.
//
// An ML-KEM key is read from a certificate or from a dsig11:DEREncodedKeyValue, which comes after the other two.
//
// A certificate, an RSAKeyValue or a DEREncodedKeyValue which is present and can't be parsed is an error instead. The metadata is then
// broken rather than merely of no use, and to pass over it could encrypt to another key than the one its author
// meant, or send in plaintext what a readable key would have had encrypted.
func keyDescriptorEncryptionKey(keyDescriptor *KeyDescriptor) (key ServiceProviderEncryptionKey, ok bool, err error) {
	if data := firstCertificateData(*keyDescriptor); data != "" {
		der, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return key, false, fmt.Errorf("cannot decode certificate base64: %v", err)
		}

		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return key, false, fmt.Errorf("cannot parse certificate: %v", err)
		}

		if cert.PublicKey == nil {
			public, err := parseMLKEMPublicKey(cert.RawSubjectPublicKeyInfo)

			return ServiceProviderEncryptionKey{Certificate: cert, PublicKey: public}, public != nil, err
		}

		if !isEncryptableKey(cert.PublicKey) {
			return key, false, nil
		}

		return ServiceProviderEncryptionKey{Certificate: cert, PublicKey: cert.PublicKey}, true, nil
	}

	for _, keyValue := range keyDescriptor.KeyInfo.KeyValues {
		if keyValue.RSAKeyValue == nil {
			continue
		}

		public, err := keyValue.RSAKeyValue.PublicKey()
		if err != nil {
			return key, false, fmt.Errorf("cannot parse key value: %w", err)
		}

		return ServiceProviderEncryptionKey{PublicKey: public}, true, nil
	}

	public, err := mlkemKeyValueOf(keyDescriptor.KeyInfo)

	return ServiceProviderEncryptionKey{PublicKey: public}, public != nil, err
}

// spEncryptionKey returns the key which things that issuance describes are encrypted to the service provider with, once the
// EncryptionKeyEnforcer has accepted it. The error is [os.ErrNotExist] if the service provider has no encryption
// key and its metadata doesn't say that it accepts encryption, which is the only case in which an assertion may
// be sent to it in plaintext.
func (req *IdpAuthnRequest) spEncryptionKey(issuance Issuance) (*ServiceProviderEncryptionKey, error) {
	keyDescriptor, key, err := req.selectSPEncryptionKey(issuance)
	if err != nil {
		return nil, err
	}

	if keyDescriptor == nil {
		// os.ErrNotExist makes the caller send the assertion in plaintext, which is not acceptable
		// if the service provider asked for encryption with a key we are unable to use.
		if req.serviceProviderAcceptsEncryption() {
			return nil, errors.New("service provider metadata allows encryption but has no usable key in the selected descriptor: " +
				"none of its keys is a certificate with an RSA public key or an elliptic curve key on P-256, P-384 or P-521, an RSAKeyValue, or an ML-KEM key that the identity provider allows")
		}

		return nil, os.ErrNotExist
	}

	var enforcer EncryptionKeyEnforcer = DefaultEncryptionKeyEnforcer{}
	if req.IDP != nil && req.IDP.Config.GetEncryptionKeyEnforcer(requestContext(req.HTTPRequest)) != nil {
		enforcer = req.IDP.Config.GetEncryptionKeyEnforcer(requestContext(req.HTTPRequest))
	}

	if err := enforcer.EnforceEncryptionKey(requestContext(req.HTTPRequest), req, key); err != nil {
		entityID := ""
		if req.serviceProviderMetadata != nil {
			entityID = req.serviceProviderMetadata.EntityID
		}

		return nil, fmt.Errorf("refusing the encryption key of service provider %q: %w", entityID, err)
	}

	return &key, nil
}

// hasKeyUsageExtension returns true if the certificate has a KeyUsage extension, which can't be told
// from a KeyUsage field with no bits set.
func hasKeyUsageExtension(cert *x509.Certificate) bool {
	return slices.ContainsFunc(cert.Extensions, func(ext pkix.Extension) bool { return ext.Id.Equal(oidExtensionKeyUsage) })
}

// DefaultEncryptionKeyEnforcer is the default EncryptionKeyEnforcer. With no options set it refuses an RSA key
// shorter than DefaultMinimumRSAKeySize or, whatever is set, longer than MaximumRSAKeySize, an elliptic curve key on a curve of fewer than DefaultMinimumECKeySize
// bits, and a certificate which is expired or not yet valid at the time of the request, allowing the MaxClockSkew
// of the identity provider either way, or which has a KeyUsage extension that doesn't assert keyEncipherment for an
// RSA or ML-KEM key or keyAgreement for an elliptic curve key. A certificate without a KeyUsage extension is not restricted, as RFC 5280
// §4.2.1.3 describes. A key that the metadata gives only as a ds:KeyValue has no certificate, so only its size is
// checked, which is all that MetaIOP §2.6.1 would have a consumer look at in a certificate too.
//
// These checks are a local security policy, not a requirement of SAML. The SAML V2.0 Metadata
// Interoperability Profile (sstc-metadata-iop §2.5.1) treats the certificate in metadata as merely a
// matter of notational convenience to communicate a key, which may be expired, not yet valid or carry
// any usage flags, although it recommends that certificates be unexpired, and §2.6.1 forbids a
// consumer following that profile to apply criteria beyond the key itself. §2.6 does allow a consumer
// to constrain interoperability by the default policies it applies, and this is one. The options exist
// to interoperate with service providers which follow that profile: each relaxes one check only, so
// that allowing an expired certificate does not also allow a weak key.
type DefaultEncryptionKeyEnforcer struct {
	// IgnoreValidityPeriod accepts a certificate which is expired or not yet valid, as the Metadata
	// Interoperability Profile expects. Such a certificate is common where metadata is managed by
	// key rather than by certificate.
	IgnoreValidityPeriod bool

	// IgnoreKeyUsage accepts a certificate whose KeyUsage extension doesn't assert keyEncipherment for an RSA or ML-KEM key,
	// or keyAgreement for an elliptic curve key.
	IgnoreKeyUsage bool

	// MinimumRSAKeySize is the shortest RSA key accepted, in bits, whether it is in a certificate or a
	// ds:KeyValue. Defaults to DefaultMinimumRSAKeySize. It may be set lower to accept legacy keys, or higher to
	// be stricter.
	MinimumRSAKeySize int

	// MinimumECKeySize is the size in bits of the smallest curve of an elliptic curve key that is accepted.
	// Defaults to DefaultMinimumECKeySize. Only P-256, P-384 and P-521 can be encrypted to, so it may only be set
	// higher, to be stricter.
	MinimumECKeySize int
}

// EnforceEncryptionKey implements EncryptionKeyEnforcer.
func (e DefaultEncryptionKeyEnforcer) EnforceEncryptionKey(ctx context.Context, req *IdpAuthnRequest, key ServiceProviderEncryptionKey) error {
	cert := key.Certificate

	if cert != nil && !e.IgnoreValidityPeriod {
		skew := time.Duration(req.IDP.clockSkew(ctx))

		if cert.NotBefore.After(req.Now.Add(skew)) {
			return fmt.Errorf("the certificate is not yet valid: it is valid from %s", cert.NotBefore.UTC().Format(time.RFC3339))
		}

		if cert.NotAfter.Before(req.Now.Add(-skew)) {
			return fmt.Errorf("the certificate expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
		}
	}

	public := key.PublicKey
	if public == nil && cert != nil {
		public = cert.PublicKey
	}

	switch public := public.(type) {
	case *rsa.PublicKey:
		return e.enforceRSAKey(public, cert)
	case *ecdsa.PublicKey:
		return e.enforceECKey(public, cert)
	case *mlkem.EncapsulationKey768, *mlkem.EncapsulationKey1024:
		// Either parameter set is strong enough. RFC 9935 §5 has keyEncipherment be the only usage of the key.
		if cert != nil && !e.IgnoreKeyUsage && hasKeyUsageExtension(cert) && cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
			return errors.New("the certificate has a KeyUsage extension which does not assert keyEncipherment")
		}

		return nil
	default:
		return errors.New("the key is not an RSA, elliptic curve or ML-KEM public key")
	}
}

// enforceRSAKey returns an error if the RSA key, of cert if that is not nil, may not be encrypted to.
func (e DefaultEncryptionKeyEnforcer) enforceRSAKey(public *rsa.PublicKey, cert *x509.Certificate) error {
	if public == nil || public.N == nil {
		return errors.New("the key is not an RSA public key")
	}

	minimum := e.MinimumRSAKeySize
	if minimum <= 0 {
		minimum = DefaultMinimumRSAKeySize
	}

	if size := public.N.BitLen(); size < minimum {
		return fmt.Errorf("the RSA key is %d-bit, shorter than the minimum of %d bits", size, minimum)
	}

	if err := rsakey.Check(public); err != nil {
		return err
	}

	// RFC 5280 §4.2.1.3: when the extension is present, keyEncipherment is asserted when the key is
	// used to encrypt keys, which is how RSA is used to encrypt an assertion.
	if cert != nil && !e.IgnoreKeyUsage && hasKeyUsageExtension(cert) && cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		return fmt.Errorf("the certificate has a KeyUsage extension which does not assert keyEncipherment")
	}

	return nil
}

// enforceECKey returns an error if the elliptic curve key, of cert if that is not nil, may not be encrypted to.
func (e DefaultEncryptionKeyEnforcer) enforceECKey(public *ecdsa.PublicKey, cert *x509.Certificate) error {
	if public == nil || public.Curve == nil {
		return errors.New("the key is not an elliptic curve public key")
	}

	minimum := e.MinimumECKeySize
	if minimum <= 0 {
		minimum = DefaultMinimumECKeySize
	}

	if size := public.Curve.Params().BitSize; size < minimum {
		return fmt.Errorf("the elliptic curve key is on a %d-bit curve, smaller than the minimum of %d bits", size, minimum)
	}

	// RFC 5280 §4.2.1.3: when the extension is present, keyAgreement is asserted when the key is used for key
	// agreement, which is how ECDH-ES uses it.
	if cert != nil && !e.IgnoreKeyUsage && hasKeyUsageExtension(cert) && cert.KeyUsage&x509.KeyUsageKeyAgreement == 0 {
		return fmt.Errorf("the certificate has a KeyUsage extension which does not assert keyAgreement")
	}

	return nil
}

// serviceProviderAcceptsEncryption returns true if any of the service provider's key descriptors
// might be used for encryption, which includes any with an unrecognized use. This includes its other SPSSODescriptors, because the descriptor in use is
// selected by the ACS in the unauthenticated request, which must not be able to avoid encryption.
func (req *IdpAuthnRequest) serviceProviderAcceptsEncryption() bool {
	descriptors := []SPSSODescriptor{*req.spSSODescriptor}
	if req.serviceProviderMetadata != nil {
		descriptors = append(descriptors, req.serviceProviderMetadata.SPSSODescriptors...)
	}

	for _, descriptor := range descriptors {
		for _, keyDescriptor := range descriptor.KeyDescriptors {
			if keyDescriptor.Use != "signing" {
				return true
			}
		}
	}

	return false
}

// firstCertificateData returns the base64 data of the first certificate in the key descriptor which is not
// empty, with the whitespace that may wrap it removed, or an empty string if there is none. An X509Certificate
// that is empty and one that only holds whitespace are the same: neither holds a certificate.
func firstCertificateData(keyDescriptor KeyDescriptor) string {
	for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
		if data := base64binary.RemoveWhiteSpace(certificate.Data); data != "" {
			return data
		}
	}

	return ""
}

// unmarshalEtreeHack parses `el` and sets values in the structure `v`.
//
// This is a hack -- it first serializes the element, then uses [xml.Unmarshal].
func unmarshalEtreeHack(el *etree.Element, v interface{}) error {
	doc := etree.NewDocument()
	doc.SetRoot(el)

	buf, err := doc.WriteToBytes()
	if err != nil {
		return err
	}

	return xml.Unmarshal(buf, v)
}

// MakeResponse creates and assigns a new SAML response in ResponseEl. `Assertion` must
// be non-nil. If MakeAssertionEl() has not been called, this function calls it for
// you. It returns an error if ACSEndpoint is not set, such as because Validate was not called or failed.
func (req *IdpAuthnRequest) MakeResponse() error {
	if req.acsEndpoint == nil {
		return errNoACSEndpoint
	}

	if req.assertionEl == nil {
		if err := req.MakeAssertionEl(); err != nil {
			return err
		}
	}

	responseEl, err := req.signResponse(req.newResponse(Status{StatusCode: StatusCode{Value: StatusSuccess}}), req.assertionEl)
	if err != nil {
		return err
	}

	// The participant is recorded each time the response is sent, by PublishResponse, so that a response isn't sent
	// once a logout of the session has begun.
	participant, err := req.sessionParticipant()
	if err != nil {
		return err
	}

	req.responseEl, req.responseParticipant = responseEl, participant

	return nil
}

// MakeErrorResponse creates and assigns a new signed SAML response in ResponseEl which reports failure
// and carries no assertion, replacing any response made earlier. The status is that of the StatusError
// in failure, such as ErrAuthnFailed, as IdentityProvider.ErrorStatus encodes it: its status codes, its
// StatusMessage and its StatusDetail, and its debug message if ExposeDebug is set. Any other error is
// reported as ErrServerError, which is Responder, and nothing of its text is sent.
//
// It returns an error if the request is not Respondable, because a response must only be sent to an
// endpoint that has been checked against the metadata of the service provider. Requests which fail
// before that point can't be answered with a SAML response.
func (req *IdpAuthnRequest) MakeErrorResponse(failure error) error {
	req.responseEl, req.responseParticipant = nil, nil

	if !req.Respondable() {
		return fmt.Errorf("cannot make an error response without a validated assertion consumer service")
	}

	if failure == nil {
		return errors.New("cannot make an error response without an error")
	}

	if err := req.IDP.CheckServiceProviderEndpoint(requestContext(req.HTTPRequest), req.acsEndpoint.Location); err != nil {
		return err
	}

	status := req.IDP.status(req.HTTPRequest, failure, req.state())

	responseEl, err := req.signResponse(req.newResponse(status), nil)
	if err != nil {
		return err
	}

	req.responseEl = responseEl

	return nil
}

// WriteErrorResponse writes a signed SAML response which reports failure to the assertion consumer
// service of the service provider. See MakeErrorResponse for the status and when it can be used.
// Nothing is written to w if it returns an error from MakeErrorResponse. It is for an application with its own
// handler: a SessionProvider refuses a request by returning the error, which is answered and reported to the Observer.
func (req *IdpAuthnRequest) WriteErrorResponse(w http.ResponseWriter, failure error) error {
	if err := req.MakeErrorResponse(failure); err != nil {
		return err
	}

	return req.WriteResponse(w)
}

// newResponse returns the Response for this request with the given status.
func (req *IdpAuthnRequest) newResponse(status Status) *Response {
	return &Response{
		Destination:  req.acsEndpoint.Location,
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		InResponseTo: req.Request.ID,
		IssueInstant: RelaxedTime{Time: req.Now},
		Version:      "2.0",
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  req.IDP.entityID(requestContext(req.HTTPRequest)),
		},
		Status: status,
	}
}

// isEncryptedWithCBC returns whether assertionEl, which may be nil, is an EncryptedAssertion whose content is encrypted
// with a block cipher that doesn't protect the integrity of the ciphertext (SAMLProf §4.1.3.5, errata E93).
func isEncryptedWithCBC(assertionEl *etree.Element) bool {
	if assertionEl == nil || assertionEl.Tag != "EncryptedAssertion" {
		return false
	}

	encryptedDataEl := assertionEl.FindElement("./EncryptedData")

	return encryptedDataEl == nil || !isAuthenticatedEncryptionData(encryptedDataEl)
}

// signResponse returns the element for response, which contains assertionEl if it is not nil. The assertionEl is
// either an EncryptedAssertion or an Assertion element, which MakeAssertionEl has signed if it is to be.
//
// The response is signed unless the IssuancePolicy of the identity provider has only the Assertion signed for
// this service provider. A response without an assertion is always signed, as nothing else in it is: it reports
// an error, which the service provider could otherwise be sent by anyone. So is one with extensions, which the
// signature of the assertion doesn't cover, and one whose assertion is encrypted in CBC mode, unless
// Issuance.AllowUnsignedCBC is set.
func (req *IdpAuthnRequest) signResponse(response *Response, assertionEl *etree.Element) (*etree.Element, error) {
	issuance, err := req.Issuance(req.Session)
	if err != nil {
		return nil, err
	}

	response.Extensions = cloneProtocolExtensions(issuance.ResponseExtensions)

	responseEl, err := response.Element()
	if err != nil {
		return nil, err
	}

	if assertionEl != nil {
		responseEl.AddChild(assertionEl)
	}

	// The entity ID is the Issuer, and an invalid one is refused where the response is signed.
	unsignedCBC := !issuance.AllowUnsignedCBC && isEncryptedWithCBC(assertionEl)

	if assertionEl != nil && issuance.Sign == SignAssertion && response.Extensions == nil && !unsignedCBC {
		if err = req.IDP.checkEntityID(requestContext(req.HTTPRequest)); err != nil {
			return nil, err
		}

		return responseEl, nil
	}

	signingContext, err := req.signingContext(issuance)
	if err != nil {
		return nil, err
	}

	if response.Signature, err = signEnveloped(signingContext, responseEl); err != nil {
		return nil, err
	}

	if responseEl, err = response.Element(); err != nil {
		return nil, err
	}

	if assertionEl != nil {
		responseEl.AddChild(assertionEl)
	}

	return responseEl, nil
}
