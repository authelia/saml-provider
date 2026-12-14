package saml

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/xhtml"
	"authelia.com/provider/saml/internal/xmlrv"
)

// maxAuthnRequestSize is the largest decoded AuthnRequest that the identity provider will process.
// Real requests are a few kilobytes, including any signature and certificate. Requests are parsed
// before any authentication, so this limit bounds the work an anonymous client can cause.
const maxAuthnRequestSize = 16 * 1024

// maxAuthnRequestBodySize is the largest HTTP POST body that the identity provider will read. It
// allows for a request of maxAuthnRequestSize whose base64 is entirely percent-encoded, with room
// for RelayState and any login form fields.
const maxAuthnRequestBodySize = 128 * 1024

// maxAuthnRequestIDLength is the longest AuthnRequest ID that the identity provider will accept.
const maxAuthnRequestIDLength = 256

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
	// refuses is not stated. PersistentNameIDProvider derives its identifiers from it when it is set.
	SubjectID string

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
// Session associated with a request. For an example implementation, see
// GetSession in the example/idp/samlidp package.
type SessionProvider interface {
	// GetSession returns the remote user session associated with the http.Request.
	//
	// If (and only if) the request is not associated with a session then GetSession
	// must complete the HTTP request and return nil.
	GetSession(w http.ResponseWriter, r *http.Request, req *IdpAuthnRequest) *Session
}

// PassiveSessionProvider is an optional interface of a SessionProvider, which is required to serve
// a request with IsPassive set. Without it those requests receive a NoPassive status, because
// GetSession is allowed to interact with the user.
type PassiveSessionProvider interface {
	// GetPassiveSession returns the session of the remote user without any interaction, or nil if
	// that isn't possible. It has no http.ResponseWriter because it must not write a response. If
	// req.Request.ForceAuthn is also set, it must return nil unless it can authenticate the user
	// directly with no interaction.
	GetPassiveSession(r *http.Request, req *IdpAuthnRequest) *Session
}

// ForceAuthnSessionProvider is an optional interface of a SessionProvider, which is required to serve
// a request with ForceAuthn set. Without it those requests receive an AuthnFailed status, because
// GetSession is allowed to rely on an existing session.
type ForceAuthnSessionProvider interface {
	// GetForcedSession authenticates the remote user directly and returns the resulting session. It
	// must not rely on an existing session. Otherwise it follows the rules of GetSession: if it has
	// no session yet, it must complete the HTTP request and return nil. That includes when a login
	// form re-presents the request, which arrives here again.
	GetForcedSession(w http.ResponseWriter, r *http.Request, req *IdpAuthnRequest) *Session
}

// ECPSessionProvider is an optional interface of a SessionProvider, which is required to serve the Enhanced Client
// or Proxy profile with ServeECP. That profile has no browser to show a login page to, and leaves how the client
// authenticates the principal to the identity provider (ECP v2.0 §2.3.5), so GetSession is never used for it.
type ECPSessionProvider interface {
	// GetECPSession authenticates the principal from r, which is the SOAP request of the client, and returns the
	// session, or completes the HTTP request and returns nil. The usual means is HTTP Basic credentials, for which
	// the response to a request without valid ones is a 401 with a WWW-Authenticate header, which the client
	// answers by sending the request again (ECP v2.0 §2.3.4). A session cookie that the client kept from an
	// earlier exchange may also be relied on, unless req.Request.ForceAuthn is true, when the principal must be
	// authenticated freshly from the credentials in r.
	//
	// To refuse the principal with a SAML status that the service provider receives, such as for a disabled
	// account, call req.WriteErrorResponse with ErrAuthnFailed and return nil.
	//
	// It is called once req is valid, so req.ServiceProviderMetadata is the service provider that the assertion is
	// for. The client is not the service provider and r isn't authenticated by req, even when req is signed: the
	// credentials in r are the only evidence of who the principal is. The assertion is returned to the client in
	// the response to r, so credentials must only be accepted over a channel that protects them, such as TLS.
	// The body of r has been read.
	GetECPSession(w http.ResponseWriter, r *http.Request, req *IdpAuthnRequest) *Session
}

// ServiceProviderProvider is an interface used by IdentityProvider to look up
// service provider metadata for a request.
type ServiceProviderProvider interface {
	// GetServiceProvider returns the Service Provider metadata for the
	// service provider ID, which is typically the service provider's
	// metadata URL. If an appropriate service provider cannot be found then
	// the returned error must be os.ErrNotExist.
	//
	// The EntityID of the metadata must be exactly serviceProviderID. IdentityProvider takes the service provider
	// for unknown otherwise.
	//
	// IdentityProvider drops expired metadata and descriptors itself (see CurrentMetadata), so a provider
	// may return the stored metadata as is. ParseServiceProviderMetadata and
	// IdentityProvider.CheckServiceProviderMetadata are there for registering metadata.
	GetServiceProvider(r *http.Request, serviceProviderID string) (*EntityDescriptor, error)
}

// AssertionMaker is an interface used by IdentityProvider to construct the
// assertion for a request. The default implementation is DefaultAssertionMaker,
// which is used if not AssertionMaker is specified.
type AssertionMaker interface {
	// MakeAssertion constructs an assertion from session and the request and
	// assigns it to req.Assertion.
	MakeAssertion(req *IdpAuthnRequest, session *Session) error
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
	EnforceNameIDPolicy(req *IdpAuthnRequest, session *Session) error
}

// AuthnContextEnforcer is an interface used by IdentityProvider to decide whether the authentication of
// a session satisfies a RequestedAuthnContext, for single sign-on and for an AuthnQuery alike. The
// default implementation is DefaultAuthnContextEnforcer, which is used if no AuthnContextEnforcer is
// specified.
type AuthnContextEnforcer interface {
	// SatisfiesAuthnContext returns an error if the authentication of session, whose class is
	// session.AuthnContextClassRef or PasswordProtectedTransport when it sets neither a class nor a
	// declaration reference, and whose declaration reference is session.AuthnContextDeclRef, doesn't
	// satisfy requested, which is not nil.
	//
	// ServeSSO calls it once for each AuthnStatement of the assertion, with a copy of the session whose
	// AuthnContextClassRef, AuthnContextDeclRef and AuthenticatingAuthorities are those that the
	// statement asserts, empty where it asserts none, so that a custom AssertionMaker is held to what it
	// asserts. The service provider receives a NoAuthnContext status, not the error.
	// ServeAuthnQuery calls it for each session of the principal, and leaves out those that return an
	// error.
	SatisfiesAuthnContext(requested *RequestedAuthnContext, session *Session) error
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
	EnforceSubject(req *IdpAuthnRequest, session *Session) error
}

// ServiceProviderEncryptionKey is a key of a service provider that the identity provider is about to encrypt to,
// as its metadata gives it. The Metadata Interoperability Profile has a KeyDescriptor give its key as a
// certificate, as a bare key in a ds:KeyValue, or as both (MetaIOP §2.5.1), and requires a consumer of metadata
// to support each (MetaIOP §2.6.1).
type ServiceProviderEncryptionKey struct {
	// Certificate is the certificate that the KeyDescriptor holds, or nil when it gives the key only as a
	// ds:KeyValue. There is then no validity period and no key usage to check.
	Certificate *x509.Certificate

	// PublicKey is the key that is encrypted to: that of Certificate, or else of the ds:RSAKeyValue. It is an
	// *rsa.PublicKey, whose key is transported with RSA-OAEP, or an *ecdsa.PublicKey on P-256, P-384 or P-521, with
	// which a key is agreed by ECDH-ES (XML Encryption 1.1 §5.6.4). It is never nil when an EncryptionKeyEnforcer
	// is asked.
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
	EnforceEncryptionKey(req *IdpAuthnRequest, key ServiceProviderEncryptionKey) error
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
	EncryptNameID(req *IdpAuthnRequest) bool

	// EncryptAttribute reports whether attribute, which is one of req.Assertion, is sent as an
	// EncryptedAttribute (SAMLCore §2.7.3.2).
	EncryptAttribute(req *IdpAuthnRequest, attribute Attribute) bool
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
func (p DefaultElementEncryptionPolicy) EncryptNameID(req *IdpAuthnRequest) bool {
	return req.ServiceProviderMetadata != nil && slices.Contains(p.NameIDServiceProviders, req.ServiceProviderMetadata.EntityID)
}

// EncryptAttribute implements ElementEncryptionPolicy.
func (p DefaultElementEncryptionPolicy) EncryptAttribute(req *IdpAuthnRequest, _ Attribute) bool {
	return req.ServiceProviderMetadata != nil && slices.Contains(p.AttributeServiceProviders, req.ServiceProviderMetadata.EntityID)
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
	ReleaseAttributes(req AttributeReleaseRequest, session *Session, candidates []Attribute) ([]Attribute, error)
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
}

// SatisfiesAuthnContext implements AuthnContextEnforcer.
// With minimum and maximum the reference of the session must be at least as strong as, or no stronger
// than, one of the requested references, and with better it must be stronger than one of them.
func (e DefaultAuthnContextEnforcer) SatisfiesAuthnContext(requested *RequestedAuthnContext, session *Session) error {
	var satisfies func(asserted, class string) bool

	switch requested.Comparison {
	case "", AuthnContextComparisonExact:
		satisfies = func(asserted, class string) bool { return asserted == class }
	case AuthnContextComparisonMinimum:
		satisfies = func(asserted, class string) bool {
			return asserted == class || e.ranked(asserted, class) && e.compare(asserted, class) >= 0
		}
	case AuthnContextComparisonMaximum:
		satisfies = func(asserted, class string) bool {
			return asserted == class || e.ranked(asserted, class) && e.compare(asserted, class) <= 0
		}
	case AuthnContextComparisonBetter:
		satisfies = func(asserted, class string) bool { return e.compare(asserted, class) > 0 }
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
		asserted, wanted = sessionAuthnContextClassRef(session), requested.AuthnContextClassRefs
	}

	if asserted == "" {
		return "", nil, fmt.Errorf("the session states no reference of the kind that the request lists")
	}

	return asserted, wanted, nil
}

// sessionAuthnContextClassRef returns the authentication context class of session. That is
// PasswordProtectedTransport when it sets neither a class nor a declaration reference, and empty when it
// sets only a declaration reference. A class or declaration reference that is blank is absent.
func sessionAuthnContextClassRef(session *Session) string {
	class, declRef := strings.TrimSpace(session.AuthnContextClassRef), strings.TrimSpace(session.AuthnContextDeclRef)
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

	if class := sessionAuthnContextClassRef(session); class != "" {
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

// satisfiesAuthnContext returns an error unless every AuthnStatement of assertion satisfies requested,
// by asking the AuthnContextEnforcer about a copy of session with the class, declaration reference and
// authorities that the statement asserts.
func (idp *IdentityProvider) satisfiesAuthnContext(requested *RequestedAuthnContext, assertion *Assertion, session *Session) error {
	if assertion == nil || len(assertion.AuthnStatements) == 0 {
		return fmt.Errorf("assertion has no AuthnStatement")
	}

	enforcer := idp.authnContextEnforcer()

	for _, statement := range assertion.AuthnStatements {
		authn := statement.AuthnContext

		// The default class belongs to sessions, not statements, so a blank reference is absent.
		asserted := *session
		asserted.AuthnContextClassRef, asserted.AuthnContextDeclRef = "", ""
		asserted.AuthenticatingAuthorities = slices.Clone(authn.AuthenticatingAuthorities)

		if authn.AuthnContextClassRef != nil && strings.TrimSpace(authn.AuthnContextClassRef.Value) != "" {
			asserted.AuthnContextClassRef = authn.AuthnContextClassRef.Value
		}

		if authn.AuthnContextDeclRef != nil && strings.TrimSpace(authn.AuthnContextDeclRef.Value) != "" {
			asserted.AuthnContextDeclRef = authn.AuthnContextDeclRef.Value
		}

		if asserted.AuthnContextClassRef == "" && asserted.AuthnContextDeclRef == "" {
			return fmt.Errorf("an AuthnStatement has neither an AuthnContextClassRef nor an AuthnContextDeclRef")
		}

		if err := enforcer.SatisfiesAuthnContext(requested, &asserted); err != nil {
			return err
		}
	}

	return nil
}

// authnContextEnforcer returns the AuthnContextEnforcer of idp, or DefaultAuthnContextEnforcer if there
// is none.
func (idp *IdentityProvider) authnContextEnforcer() AuthnContextEnforcer {
	if idp.AuthnContextEnforcer != nil {
		return idp.AuthnContextEnforcer
	}

	return DefaultAuthnContextEnforcer{}
}

// compare returns a positive number if a is stronger than b, a negative number if it is weaker, and
// zero if they are equally strong or either is not ranked.
func (e DefaultAuthnContextEnforcer) compare(a, b string) int {
	if !e.ranked(a, b) {
		return 0
	}

	return cmp.Compare(e.Strength[a], e.Strength[b])
}

// ranked reports whether Strength ranks both a and b, so that compare returning zero means they are equally strong.
func (e DefaultAuthnContextEnforcer) ranked(a, b string) bool {
	_, okA := e.Strength[a]
	_, okB := e.Strength[b]

	return okA && okB
}

// IdentityProvider implements the SAML Identity Provider role (IDP).
//
// An identity provider receives SAML assertion requests and responds
// with SAML Assertions.
//
// You must provide a keypair that is used to
// sign assertions.
//
// You must provide an implementation of ServiceProviderProvider which
// returns
//
// You must provide an implementation of the SessionProvider which
// handles the actual authentication (i.e. prompting for a username
// and password).
//
// Nothing is logged by the identity provider. Every request that it has finished with, and everything that
// goes wrong on the way, is reported to the Observer as an Event.
type IdentityProvider struct {
	Key    crypto.PrivateKey
	Signer crypto.Signer

	// Observer is told of each operation that completes and of each warning, as Observer describes. If it is
	// nil the events are logged with [slog.Default], so that a failure is never silent.
	Observer Observer

	// ExposeDebug adds the debug message of a StatusError to the SAML response that reports it, as a Debug
	// element in the namespace StatusDetailDebugNamespace within the StatusDetail. It is off by default and is
	// for finding a fault with a service provider that is being set up, not for production: the debug message
	// holds text of the request, and the response is signed by the identity provider and carried by the
	// browser of the user, so whoever can send a request can have text of their choosing signed. The debug
	// message is never added for a requester that is not established, and is always given to the Observer.
	ExposeDebug bool

	// HTTPErrorHandler, if it is not nil, answers a request that failed and can't be answered with a SAML
	// response, because it failed before the endpoint for one was chosen from the metadata of the service
	// provider. It must write the response, for which err.HTTPStatus is the status, and is where an application
	// renders its own error page. The debug message of err is untrusted text and must not be shown as it is.
	// The default writes the HTTP status and its text, and nothing of the error. It is not used on the SOAP
	// binding, where such a request gets a SOAP fault.
	HTTPErrorHandler func(w http.ResponseWriter, r *http.Request, err *StatusError)

	Certificate   *x509.Certificate
	Intermediates []*x509.Certificate

	// RolloverCertificates are further signing certificates which the metadata publishes after Certificate, each in
	// its own KeyDescriptor, but which are never used to sign. They allow a signing key to be changed without
	// downtime: publish the next certificate here until every service provider has refreshed the metadata, then
	// make it Certificate and keep the previous one here until responses signed with it can no longer be in flight.
	// The Metadata Interoperability Profile §2.5 describes this:
	//
	//	Signing or transport authentication keys intended for future use MAY be included as a means
	//	of preparing for migration from an older to a newer key (i.e., key rollover). Once an
	//	allowable period of time has elapsed (with this period dependent on deployment-specific
	//	policies), the older key can be removed, completing the change. Expired keys (those not in
	//	use anymore by an entity, for reasons other than compromise) SHOULD be removed once the
	//	rollover process to a new key (or keys) has been completed.
	//
	// A compromised key MUST be removed at once instead. The certificates may have any key type that can sign, so
	// an RSA key can be replaced with an ECDSA key. They are only published for signing, never for encryption. A
	// certificate that is nil, equal to Certificate or repeated is left out. Intermediates are not published for
	// them, as they are only sent with a signature and the profile permits a single certificate in each
	// KeyDescriptor.
	RolloverCertificates []*x509.Certificate

	// EncryptionCertificate and EncryptionKey are the key pair that service providers encrypt to, which the
	// metadata publishes in the KeyDescriptor for encryption, with the algorithms that the identity provider
	// accepts. What is encrypted to an identity provider is the EncryptedID of a LogoutRequest, ManageNameIDRequest
	// or NameIDMappingRequest and the NewEncryptedID of a ManageNameIDRequest. The signing keys are published for
	// signing only, whatever these are.
	//
	// The key is an RSA key of at least 2048 bits, whose key is transported to it with RSA-OAEP, or an elliptic
	// curve key on P-256, P-384 or P-521, with which a key is agreed by ECDH-ES (XML Encryption 1.1 §5.6.4).
	//
	// An RSA key may be an *rsa.PrivateKey or any other crypto.Decrypter, such as a key in a hardware security
	// module, which is given *rsa.OAEPOptions with the digest and the hash of the MGF1 mask generation function
	// that the sender chose, and no label. The two hashes differ for RSA-OAEP-MGF1P with a digest other than
	// SHA-1. If the key can't decrypt with every combination, set KeyTransportMethods and
	// KeyTransportDigestMethods to those it can, so that the metadata lists no other.
	//
	// An elliptic curve key may be an *ecdsa.PrivateKey, an *ecdh.PrivateKey, or any other xmlenc.KeyAgreer, such
	// as a key in a hardware security module, which is given the ephemeral public key of the sender. The metadata
	// lists ECDH-ES and the KeyWrapMethods for it, and the identity provider accepts ConcatKDF with SHA-256,
	// SHA-384 or SHA-512, and no other key derivation.
	//
	// If they are nil, Certificate and Key are used, when Key is an RSA private key and the certificate either
	// has no key usage extension or allows key encipherment. An elliptic curve signing key is never used to
	// decrypt, so that a key is not used both to sign and to agree keys. Without a key, such as with only an ECDSA
	// signing key or a Signer, the metadata lists no encryption key, and a service provider must identify the
	// principal in plaintext. See CheckEncryptionKeys for what is required of them, and DecryptionKeys for how to
	// change them.
	EncryptionCertificate *x509.Certificate
	EncryptionKey         crypto.PrivateKey

	// DecryptionKeys are further key pairs which the identity provider decrypts with, and which the metadata never
	// publishes. They allow the encryption key to be changed without downtime, also when several instances serve
	// one entity:
	//
	//  1. Add the next key pair here, on every instance. Nothing is encrypted to it yet.
	//  2. Make it EncryptionCertificate and EncryptionKey, and move the previous pair here. What a service provider
	//     encrypts to either key is decrypted, whichever metadata it holds.
	//  3. Remove the previous pair once no service provider can still hold the metadata that published it, which
	//     is ValidDuration after the switch for those that refresh it, and no message encrypted to it can still
	//     arrive. A compromised key MUST be removed at once instead.
	//
	// The next certificate is not published ahead of the switch, as RolloverCertificates are for signing, because
	// a service provider may encrypt to any encryption key that it finds in the metadata (Metadata
	// Interoperability Profile §2.6.1), so a key must be decrypted with before it is published, not after.
	//
	// When the signing key is also the encryption key, because EncryptionCertificate is nil, and it is replaced,
	// the previous certificate and its RSA key belong here in the same way, for as long as in step 3.
	//
	// Only the keys of the type that an EncryptedKey is for are tried: elliptic curve keys for one with an
	// AgreementMethod, and RSA keys otherwise. Of those, the key is chosen by its KeyInfo, or the RecipientKeyInfo of
	// its AgreementMethod, when that identifies the certificate of one or more of these keys or of the encryption
	// key: by the certificate, its subject key identifier, its digest, its
	// subject, or its RSA key, or by a KeyName that is its subject or the common name of its subject. Otherwise
	// each key is tried. Every key that is chosen is used, also after one has decrypted, so that the time taken
	// doesn't depend on which key a message was encrypted to or on whether it was encrypted to any of them. There
	// can be four of them at most. One whose certificate is EncryptionCertificate or repeats is left out.
	DecryptionKeys []DecryptionKey

	// MaxClockSkew is how far the clock of another party may be behind or ahead of the clock of this identity
	// provider. It is allowed for, in either direction, wherever a time that another party stated is checked: an
	// IssueInstant, a NotOnOrAfter, the validUntil of metadata, and the validity of an encryption certificate
	// (SAML2Int SDP-G01). Zero means three minutes, and a negative value means none, so that every time is
	// checked exactly.
	//
	// SAML2Int SDP-G01 requires a deployment to allow between three and five minutes. The value is not held to that
	// range, as a deployment whose parties share a clock may want less, and one whose peers keep time badly may need
	// more. Outside the range the deployment is outside the profile.
	//
	// A MetadataVerifier and a ServiceProviderMetadataResolver that the identity provider is given metadata by have a
	// MaxClockSkew of their own.
	MaxClockSkew time.Duration

	// MaxIssueDelay is the longest time between the IssueInstant of a message and the time at which it is
	// received, so that an old one is not accepted. MaxClockSkew is allowed on top of it, at both ends: a message is
	// accepted from MaxClockSkew before its IssueInstant until MaxIssueDelay and MaxClockSkew after it. Defaults to
	// DefaultMaxIssueDelay, and must not be negative, as every message would be refused.
	//
	// An AuthnRequest has a limit of its own, MaxAuthnRequestAge, and an assertion AssertionLifetime, which both default
	// to it.
	MaxIssueDelay time.Duration

	// Clock gives the time of what the identity provider issues, and the time at which what it receives must
	// be valid, including the certificates that signatures are verified with. If it is nil, it is that of the system.
	// A ReplayStore or an ArtifactStore with a clock of its own must agree with it, as a MemoryReplayStore does when its Clock
	// is this one: see ReplayStore.
	//
	// A MetadataVerifier and a ServiceProviderMetadataResolver that the identity provider is given metadata by have a
	// Clock of their own.
	Clock Clock

	// MaxAuthnRequestAge is the oldest AuthnRequest that will be accepted, which must allow for a
	// SessionProvider that re-presents the request after a login form. Defaults to MaxIssueDelay. MaxClockSkew
	// is allowed on top of it, as for every other message: a request is accepted from MaxClockSkew before its
	// IssueInstant until MaxAuthnRequestAge and MaxClockSkew after it (SAML2Int SDP-G01). The ID of a request
	// that was answered stays in the ReplayStore until then, and MaxClockSkew longer.
	//
	// It is independent of AssertionLifetime: MaxAuthnRequestAge bounds the time from the issue of the request to
	// the response, and AssertionLifetime the time from the response to its delivery at the service provider. An
	// assertion always takes its validity from the clock of the identity provider when it is made, so an old
	// request does not shorten it.
	MaxAuthnRequestAge time.Duration

	// AssertionLifetime is how long after it is made that an assertion states it is valid, in both the
	// NotOnOrAfter of its Conditions and the NotOnOrAfter of its bearer SubjectConfirmationData. Defaults to
	// MaxIssueDelay, and must not be negative. NotBefore is MaxClockSkew before the assertion is made, to allow for
	// a service provider whose clock is behind. The window from NotBefore to NotOnOrAfter must be at least a
	// millisecond, the precision these times are written to, or no assertion is issued, as NotBefore could otherwise
	// be written equal to NotOnOrAfter; that can only happen when MaxClockSkew is negative.
	//
	// SAMLProf §4.1.4.2 requires the bearer SubjectConfirmationData to contain "a NotOnOrAfter attribute that limits
	// the window during which the assertion can be delivered", and SAMLSecurity §6.4.1 recommends that the
	// NotBefore and NotOnOrAfter of SSO assertions "SHOULD have the shortest possible validity period consistent
	// with successful communication of the assertion from Identity Provider to Service Provider site", which "is
	// typically on the order of a few minutes". Both are set from this one value because a Web SSO assertion is
	// only used when it is delivered, and SAMLProf §4.1.4.3 requires the service provider to check both. A service
	// provider may also refuse an assertion whose IssueInstant is older than its own limit, as this package's
	// ServiceProvider does with MaxIssueDelay, so a longer lifetime may not be honoured.
	//
	// It is only used by DefaultAssertionMaker, for the assertions of single sign-on. An assertion that answers an
	// AttributeQuery or AuthnQuery is not delivered by the browser, and is valid for MaxIssueDelay.
	AssertionLifetime time.Duration

	MetadataURL             url.URL
	SSOURL                  url.URL
	LoginURL                url.URL
	LogoutURL               url.URL
	ServiceProviderProvider ServiceProviderProvider
	SessionProvider         SessionProvider
	AssertionMaker          AssertionMaker
	SignatureMethod         string
	ValidDuration           *time.Duration

	// ResponseFormTemplate renders the form of a message that is posted to a service provider in SAMLResponse, with an
	// IdpAuthnRequestForm. It must post SAMLResponse and RelayState, and on the HTTP-POST-SimpleSign binding SigAlg and
	// Signature, as IdpAuthnRequestForm describes. Defaults to a form which does.
	ResponseFormTemplate *template.Template

	// ResponseFormWriter, if it is not nil, writes the page that posts the Response to an AuthnRequest, or one of
	// ServeIDPInitiated, in place of ResponseFormTemplate. It is for an application that renders the form in a page of its
	// own, or sets headers such as a Content-Security-Policy. The form must post what ResponseFormTemplate must, and
	// nothing in the Response may change. It is also called for a Response that reports an error, which has no assertion.
	//
	// WriteResponse calls it from PublishResponse, so it isn't called with an assertion once a logout of the session has
	// begun, and with the headers already set that stop the page from being cached (SAMLBind §3.5.5.1). It isn't called on the
	// HTTP-Artifact binding, for the SOAP envelope of the Enhanced Client or Proxy profile, or for a logout message.
	//
	// An error must wrap ErrResponseNotBuilt if nothing was written, and the request is then answered with an error
	// instead. After any other error nothing more is written.
	ResponseFormWriter func(w http.ResponseWriter, req *IdpAuthnRequest, form IdpAuthnRequestForm) error

	// LogoutRequestFormTemplate renders the HTTP-POST form of a LogoutRequest, with an IdpLogoutRequestForm.
	// It must post SAMLRequest and RelayState, and on the HTTP-POST-SimpleSign binding SigAlg and Signature. Defaults to
	// a form which does.
	LogoutRequestFormTemplate *template.Template

	// SOAPLogoutURL is the single logout service on the SOAP binding, which ServeSOAPLogout handles. When it is set
	// and the SessionProvider implements LogoutSessionProvider, the metadata lists it. It may share its path
	// with LogoutURL, as Handler tells the two apart by the Content-Type, and with the other services on the
	// SOAP binding, which Handler tells apart by the message in the envelope.
	SOAPLogoutURL url.URL

	// ECPURL is the single sign-on service on the SOAP binding, which ServeECP handles for the Enhanced Client or
	// Proxy profile. When it is set and the SessionProvider implements ECPSessionProvider, the metadata lists it.
	// It may share its path with SSOURL, as Handler tells the two apart by the Content-Type, and with the other
	// services on the SOAP binding, which Handler tells apart by the message in the envelope.
	ECPURL url.URL

	// ManageNameIDURL is the name identifier management service on the HTTP-Redirect and HTTP-POST bindings,
	// which ServeManageNameID handles. When it is set and the NameIDProvider implements
	// NameIDManagementProvider, the metadata lists it.
	ManageNameIDURL url.URL

	// SOAPManageNameIDURL is the name identifier management service on the SOAP binding, which
	// ServeSOAPManageNameID handles. When it is set and the NameIDProvider implements
	// NameIDManagementProvider, the metadata lists it. It may share its path with ManageNameIDURL, as Handler
	// tells the two apart by the Content-Type, and with the other services on the SOAP binding, which Handler
	// tells apart by the message in the envelope.
	SOAPManageNameIDURL url.URL

	// NameIDMappingURL is the name identifier mapping service, on the SOAP binding, which ServeNameIDMapping
	// handles. When it is set, the NameIDProvider implements NameIDMappingProvider and there is a
	// NameIDMappingPolicy, the metadata lists it. It may share its path with the other services on the SOAP
	// binding, which Handler tells apart by the message in the envelope.
	NameIDMappingURL url.URL

	// NameIDMappingPolicy decides which requester may obtain the identifiers that a principal has at which
	// service provider, with a NameIDMappingRequest. Without one every such request is refused.
	NameIDMappingPolicy NameIDMappingPolicy

	// HTTPClient sends back-channel messages, such as a LogoutRequest over SOAP. Defaults to a client with a
	// 10 second timeout. A client that is set is copied, and the copy never follows a redirect, whatever its
	// CheckRedirect, and has the 10 second timeout if its Timeout is 0; its Transport is kept.
	HTTPClient *http.Client

	// EntityID is the entity identifier of the identity provider, which is the entityID of its metadata, the Issuer
	// of every assertion, response, logout request and logout response, and the NameQualifier of every NameID that
	// it asserts. SAML2Int SDP-G04 requires it to be an absolute URI of no more than 256 characters, and a message
	// is refused if it is not. Defaults to MetadataURL, which remains the URL at which the metadata is served
	// whatever the entity ID is.
	EntityID string

	// MetadataInfo is what the metadata says about the identity provider for a federation and for users: its
	// UIInfo, organization, contacts, errorURL, scopes and entity attributes. Nothing of it is published by
	// default. See MetadataInfo for what SAML2Int requires. If it is not valid, SignedMetadata returns an error
	// and ServeMetadata responds with StatusInternalServerError; MetadataInfo.Validate checks it when the
	// application starts.
	MetadataInfo MetadataInfo

	// MetadataHook, if it is set, is called by Metadata with the metadata once it is complete, and may change
	// anything in it, for what has no setting: the RegistrationInfo of a federation, an extension in
	// Extensions.Other, or an endpoint that the application serves itself. SignedMetadata signs the result. The
	// hook is not checked, so it can publish metadata that the identity provider doesn't honour, and it must not
	// remove the keys or endpoints that are in use. It is called for every call of Metadata, and must be safe to
	// call from more than one goroutine.
	MetadataHook func(metadata *EntityDescriptor)

	// WantAuthnRequestsSigned requires every AuthnRequest to be signed, and is declared in the
	// metadata. A request is also required to be signed if the metadata of its service provider
	// sets AuthnRequestsSigned, and any signature that is present is always verified.
	WantAuthnRequestsSigned bool

	// NameIDPolicyEnforcer decides whether an assertion satisfies the NameIDPolicy of its request.
	// Defaults to DefaultNameIDPolicyEnforcer.
	NameIDPolicyEnforcer NameIDPolicyEnforcer

	// NameIDProvider issues the NameID of each assertion that DefaultAssertionMaker makes, and its
	// formats are advertised in the metadata. Defaults to DefaultNameIDProvider, which issues no
	// persistent identifiers: PersistentNameIDProvider and ManagedPersistentNameIDProvider do. One that
	// is a PairwiseIDProvider also supplies the pairwise-id attribute.
	NameIDProvider NameIDProvider

	// AttributeServiceURL is the attribute service on the SOAP binding, which ServeAttributeQuery handles.
	// When it is set and the SessionProvider implements QuerySessionProvider, the metadata has an
	// AttributeAuthorityDescriptor that lists it. Like AuthnQueryServiceURL and AssertionIDRequestServiceURL,
	// it may share its path with the other services on the SOAP binding, which Handler tells apart by the
	// message in the envelope.
	AttributeServiceURL url.URL

	// AuthnQueryServiceURL is the authentication query service on the SOAP binding, which ServeAuthnQuery
	// handles. When it is set and the SessionProvider implements QuerySessionProvider, the metadata has
	// an AuthnAuthorityDescriptor that lists it.
	AuthnQueryServiceURL url.URL

	// AssertionIDRequestServiceURL is the assertion ID request service on the SOAP binding, which
	// ServeAssertionIDRequest handles. When it and AssertionStore are set, the metadata lists it.
	AssertionIDRequestServiceURL url.URL

	// AssertionStore keeps every assertion that is issued, so that ServeAssertionIDRequest can return
	// it to the service provider it was issued to. Nothing is kept by default, and every
	// AssertionIDRequest is then refused.
	AssertionStore AssertionStore

	// AssertionURIURL is the endpoint of the SAML URI binding (SAMLBind §3.7), which ServeAssertionURI
	// handles: a GET with a single ID parameter returns the assertion with that ID from the AssertionStore. It
	// must have no query string of its own (SAMLBind §3.7.5.1), and may share a path with
	// AssertionIDRequestServiceURL. When it, AssertionStore and URIRequesterAuthenticator are set, the
	// metadata lists it and Handler serves it.
	AssertionURIURL url.URL

	// URIRequesterAuthenticator names the service provider that sent a request to AssertionURIURL, as the URI
	// binding carries no signed message. Without it the URI binding is not served.
	URIRequesterAuthenticator URIRequesterAuthenticator

	// AuthnContextEnforcer decides whether the authentication of a session satisfies a
	// RequestedAuthnContext. Defaults to a DefaultAuthnContextEnforcer with no Strength, which only
	// accepts a class or declaration reference that the request lists, and never satisfies the better
	// comparison.
	AuthnContextEnforcer AuthnContextEnforcer

	// SubjectEnforcer decides whether an assertion matches the Subject of its request. Defaults to
	// DefaultSubjectEnforcer.
	SubjectEnforcer SubjectEnforcer

	// IncludeSessionNotOnOrAfter makes DefaultAssertionMaker state Session.ExpireTime as the SessionNotOnOrAfter of
	// the AuthnStatement, unless it is zero. SAMLCore §2.7.2 defines it as "a time instant at which the session
	// between the principal identified by the subject and the SAML authority issuing this statement MUST be
	// considered ended", and SAMLProf §4.1.4.3 requires that a service provider's security context "SHOULD be
	// discarded once this time is reached", so a service provider that honours it ends its own session when this
	// one ends. It is off by default because that is not what every deployment wants. When it is on, a session
	// that has already expired is refused rather than asserted, because the service provider would discard it at
	// once.
	IncludeSessionNotOnOrAfter bool

	// IssuancePolicy decides, for each service provider, which of the Response and the Assertion are signed, with
	// which signature and digest algorithms every message for it is signed, how long its assertions are valid,
	// whether they state SessionNotOnOrAfter, and which further audiences they name. Defaults to a
	// DefaultIssuancePolicy with no options set, which signs both with SignatureMethod and issues every assertion
	// with AssertionLifetime and IncludeSessionNotOnOrAfter. Whatever it decides, an assertion is signed for a
	// service provider whose metadata sets WantAssertionsSigned.
	//
	// For a service provider whose metadata lists the signature or digest algorithms it supports, as
	// alg:SigningMethod or alg:DigestMethod, the first of each that the identity provider can sign with is used in
	// place of SignatureMethod, unless the policy names another. See IssuanceRequest.Defaults.
	//
	// It also decides the content encryption and key transport algorithms that everything encrypted for a service
	// provider is encrypted with, in place of those negotiated from the EncryptionMethods of its key and within
	// ContentEncryptionMethods, KeyTransportMethods and KeyTransportDigestMethods, and whether an assertion is
	// encrypted as a whole: it can be refused to a service provider that has no encryption key, or sent unencrypted
	// to one that has. See Issuance.ContentEncryptionMethod and Issuance.AssertionEncryption.
	IssuancePolicy IssuancePolicy

	// EncryptionKeyEnforcer decides whether the encryption key of a service provider may be used, whether its
	// metadata gives the key as a certificate or as a ds:KeyValue (MetaIOP §2.6.1). Defaults to a
	// DefaultEncryptionKeyEnforcer with no options set, which refuses an RSA key shorter than 2048 bits, and a
	// certificate that is expired or not yet valid or has a KeyUsage extension without keyEncipherment.
	EncryptionKeyEnforcer EncryptionKeyEnforcer

	// AttributeReleasePolicy decides which attributes DefaultAssertionMaker and ServeAttributeQuery
	// state to each service provider. Defaults to DefaultAttributeReleasePolicy{}, which only releases
	// the attributes that the AttributeConsumingService of the request lists, and none if there is no
	// such service. It is not used by any other AssertionMaker.
	AttributeReleasePolicy AttributeReleasePolicy

	// ElementEncryptionPolicy decides which service providers are sent an EncryptedID that they didn't request,
	// and which attributes are sent as an EncryptedAttribute. Defaults to a DefaultElementEncryptionPolicy with
	// no options set, which encrypts neither. A request for the encrypted NameID format is always honoured.
	ElementEncryptionPolicy ElementEncryptionPolicy

	// AllowInsecureServiceProviderEndpoints allows responses to be sent to an endpoint of a service
	// provider whose URL is plain http, on a host which is not loopback. That is an
	// AssertionConsumerService, or the SingleLogoutService that a LogoutResponse is sent to. By
	// default such an endpoint is never selected, and a request which asks for one is refused.
	//
	// Enabling this is a risk. The assertions in a response are bearer tokens, so anyone who can
	// read one in transit can use it to log in as the user until it expires. SAMLSec §6.4.1 requires
	// confidentiality whenever a response passes between a site and the browser, SAMLProf §4.1.3.5
	// recommends TLS for the delivery of a Response to the service provider, and §4.4.3.4 does so
	// for a LogoutResponse. It is only meant for testing, or for a network where something other
	// than TLS provides that confidentiality.
	//
	// Loopback hosts, which are localhost, names ending in .localhost, 127.0.0.0/8 and ::1, are
	// always allowed over http, as the traffic never leaves the machine of the user and browsers
	// treat them as secure contexts. URLs which are not absolute http or https URLs with a host are
	// always refused. To decide for each service provider, leave this unset and have the
	// ServiceProviderProvider rewrite or remove the endpoints of the metadata it returns.
	AllowInsecureServiceProviderEndpoints bool

	// AllowLongRelayState allows ServeIDPInitiated to send a RelayState that is longer than MaxRelayStateLength, which
	// SAMLBind §3.5.3 and §3.6.3.1 forbid. The RelayState of a request is returned whatever its length, as §3.1.1 requires.
	AllowLongRelayState bool

	// ContentEncryptionMethods lists the identifiers of the block ciphers the identity provider may encrypt an
	// assertion, a NameID or an attribute with, and those it accepts an EncryptedID to be encrypted with. When the service provider lists content encryption algorithms for its key, the first of them
	// in its order of preference that is also listed here is used, and when it lists none the first one listed
	// here is used (Metadata Profile for Algorithm Support §2.5). The supported ciphers are AES-128-GCM,
	// AES-192-GCM, AES-256-GCM, AES-128-CBC, AES-192-CBC and AES-256-CBC, and empty means all of them in that
	// order, so that a service provider which lists none receives AES-128-GCM, one of the two block ciphers
	// that SAML2Int SDP-ALG01 requires to be used. A service provider that can only decrypt CBC must list it in
	// the EncryptionMethods of its key, or be given it by the ContentEncryptionMethod of the IssuancePolicy, which
	// is used whatever the service provider lists but must be listed here. The metadata
	// lists them for the encryption key of the identity provider with GCM first, as CBC doesn't protect the
	// integrity of what it encrypts (errata E93). KeyTransportMethods and KeyTransportDigestMethods restrict
	// what is accepted in the same way.
	ContentEncryptionMethods []string

	// KeyTransportMethods lists the identifiers of the key transport algorithms the identity provider may encrypt
	// the key of an assertion with, and is chosen from like ContentEncryptionMethods. The supported algorithms
	// are RSA-OAEP-MGF1P (XML Encryption §5.4.2) and the RSA-OAEP of XML Encryption 1.1 (§5.5.2), and empty
	// means both in that order, so that a service provider which lists none receives RSA-OAEP-MGF1P, the key
	// transport algorithm that SAML2Int SDP-ALG01 requires.
	KeyTransportMethods []string

	// KeyTransportDigestMethods lists the identifiers of the digests the identity provider may use for RSA-OAEP,
	// and for the MGF1 mask generation function of XML Encryption 1.1 RSA-OAEP. The first one is used when the
	// service provider lists no key transport algorithm. A key transport algorithm it lists without a digest or
	// mask generation function means the default of that algorithm, SHA-1 or MGF1 with SHA-1, and can't be used
	// unless SHA-1 is allowed. The supported digests are SHA-1, SHA-256, SHA-384 and SHA-512, and empty means all of them in
	// that order, so that a service provider which lists no key transport algorithm receives SHA-1, the key
	// transport digest that SAML2Int SDP-ALG01 requires. The legacy identifiers of SHA-256 and SHA-512 are
	// accepted, and the standard ones are written. SHA-384 has two standard identifiers, and either one allows both:
	// "http://www.w3.org/2001/04/xmldsig-more#sha384" (RFC 9231 §2.1.3), which is written, and
	// "http://www.w3.org/2001/04/xmlenc#sha384" (XML Encryption 1.1 §5.8.3), which is written to a service provider
	// that lists it.
	KeyTransportDigestMethods []string

	// KeyWrapMethods lists the identifiers of the symmetric key wrap algorithms (XML Encryption §5.6) that the
	// identity provider may wrap the key of an assertion with when it agrees that key with the elliptic curve key
	// of a service provider by ECDH-ES (XML Encryption 1.1 §5.6.4), and is chosen from like
	// ContentEncryptionMethods. The supported algorithms are AES Key Wrap with a 256-bit, a 192-bit or a 128-bit
	// key, and empty means all of them in that order. The agreed key is derived with ConcatKDF and SHA-256, which
	// XML Encryption 1.1 §5.4.1 requires every implementation to support. It has no effect on an RSA key.
	KeyWrapMethods []string

	// SignatureMethods lists the identifiers of the signature algorithms that the identity provider accepts on what
	// it receives: the SigAlg of a message signed on the HTTP-Redirect binding, and the SignatureMethod of the XML
	// signature of an AuthnRequest, a LogoutRequest, a LogoutResponse, a ManageNameIDRequest or its response, and
	// every message on the SOAP binding. A message signed with an algorithm that isn't listed is refused as one
	// whose signature is invalid. The supported algorithms are RSA and ECDSA, each with SHA-1, SHA-256, SHA-384 or
	// SHA-512, and empty means all of them but those with SHA-1, which is no longer collision resistant (RFC 6194)
	// and which the SAML V2.0 Metadata Profile for Algorithm Support and SAML2Int no longer allow. To accept SHA-1
	// from a service provider that can't sign with anything else, list every algorithm to accept, with
	// "http://www.w3.org/2000/09/xmldsig#rsa-sha1" or "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1" among
	// them, and list the SHA-1 digest in DigestMethods. An identifier that isn't supported is an error, which
	// refuses every signed message. It has no effect on SignatureMethod, which is what the identity provider signs
	// with, or on a MetadataVerifier, which has lists of its own.
	//
	// The metadata lists them, or the default, as alg:SigningMethod in the Extensions of the EntityDescriptor, in
	// this order, which a service provider reads as the order of preference (Metadata Profile for Algorithm
	// Support §2.4). So list SHA-1 last if it must be accepted.
	SignatureMethods []string

	// DigestMethods lists the identifiers of the digest algorithms that the identity provider accepts in the XML
	// signature of what it receives, and is used like SignatureMethods. Every Reference of a signature must name
	// one of them. The supported digests are SHA-1, SHA-256, SHA-384 and SHA-512, and empty means all of them but
	// SHA-1, which is "http://www.w3.org/2000/09/xmldsig#sha1". It doesn't apply to a signature on the
	// HTTP-Redirect binding, which has no digest of its own, or to KeyTransportDigestMethods, which is for
	// encryption. The metadata lists them as alg:DigestMethod, as it does the SignatureMethods.
	DigestMethods []string

	// RequireExclusiveCanonicalization, when it is set, refuses an XML signature on what the identity provider
	// receives (an AuthnRequest, LogoutRequest, LogoutResponse, ArtifactResolve, AttributeQuery, AuthnQuery,
	// NameID management or mapping request, and any other message it verifies the enveloped signature of) unless
	// it uses exclusive canonicalization, with or without comments: as the CanonicalizationMethod of its SignedInfo,
	// and as the canonicalization transform of its Reference, which it must then have (SAMLCore §5.4.3 and
	// §5.4.4, which have exclusive canonicalization only as a SHOULD). It also refuses content in the Transforms
	// that the SAML profile has no use for. Unset, the inclusive canonicalizations of XML C14N 1.0 and 1.1 are also
	// accepted. What SAMLCore §5.4 requires, a single Reference to the ID of the signed element and no transforms
	// but the enveloped signature transform and canonicalization, is required whether it is set or not. It doesn't
	// apply to a signature on the HTTP-Redirect binding, which isn't an XML signature, or to a MetadataVerifier,
	// which has a field of its own.
	RequireExclusiveCanonicalization bool

	// IgnoreSigningCertificateValidityPeriod, when it is set, verifies a signature of a service provider with the
	// key of a certificate in its metadata even if that certificate is expired or not yet valid. It applies to
	// every signature the identity provider verifies: an XML signature, and one of the HTTP-Redirect and
	// HTTP-POST-SimpleSign bindings.
	//
	// Unset, such a certificate verifies nothing. That is a local policy, which SAMLMeta §2.4.1.1 (errata E69)
	// leaves to the discretion of the relying party. The Metadata Interoperability Profile has a consumer of
	// metadata not do so: a certificate is only a container for a key and may be expired (MetaIOP §2.5.1), and the
	// consumer MUST NOT make use of anything else in it (MetaIOP §2.6.1). A key is then withdrawn by removing it
	// from the metadata, so when this is set the metadata should be refreshed, or have a validUntil.
	//
	// The signature must still be made with a key of the metadata. The certificates that are encrypted to have
	// their own setting, DefaultEncryptionKeyEnforcer.IgnoreValidityPeriod.
	IgnoreSigningCertificateValidityPeriod bool

	// LogoutNameIDValueOnly makes IdpLogoutRequest.MatchesSession compare only the NameID value and the session
	// indexes of a LogoutRequest, as earlier versions did, for service providers that don't echo the Format and
	// qualifiers of the NameID they were given. The value is compared with Session.NameID when
	// Session.NameIDFormat is set, and with the NameID recorded in a SessionParticipant of the requesting service
	// provider. It is off by default, which compares the whole identifier (SAMLCore §3.7.3.2).
	LogoutNameIDValueOnly bool

	// LogoutStateLifetime is how long the state of a logout that is spread over several requests remains valid. It
	// defaults to 5 minutes.
	LogoutStateLifetime time.Duration

	// ReplayStore records the ID of every request the identity provider acts on until the request expires, so
	// that a request which is presented again is refused. Defaults to a MemoryReplayStore of
	// DefaultMemoryReplayStoreCapacity, which is private to this process: identity providers that run as
	// several instances must set a store that they share.
	ReplayStore ReplayStore

	// defaultReplayStore is the *MemoryReplayStore that replayStore makes when ReplayStore is not set. It is
	// only read and written with sync/atomic, and is not an atomic.Pointer so that an IdentityProvider may
	// still be copied: a copy shares the store if it was already made, and otherwise makes its own.
	defaultReplayStore unsafe.Pointer

	// ArtifactResolutionURL is the artifact resolution service on the SOAP binding, which
	// ServeArtifactResolution handles. It may share its path with the other services on the SOAP binding, which
	// Handler tells apart by the message in the envelope. Setting it enables the HTTP-Artifact
	// binding for responses: the metadata lists the service, an AssertionConsumerService with the
	// HTTP-Artifact binding may be selected, and a request may name that binding as its ProtocolBinding. The
	// response then waits in the ArtifactStore while the browser takes an artifact to the service provider,
	// which resolves it here. It must be served over TLS, as SAMLProf §4.1.4.4 requires the exchange to be
	// confidential.
	ArtifactResolutionURL url.URL

	// ArtifactStore keeps the responses that are delivered with the HTTP-Artifact binding until their
	// artifact is resolved. Defaults to a MemoryArtifactStore of DefaultMemoryArtifactStoreCapacity, which
	// is private to this process: identity providers that run as several instances must set a store that
	// they share, and a ReplayStore that they share, which is what makes an artifact single use.
	ArtifactStore ArtifactStore

	// ArtifactLifetime is how long an artifact can be resolved for after it is issued. Defaults to
	// DefaultArtifactLifetime.
	ArtifactLifetime time.Duration

	// ArtifactRedirectEncoding delivers an artifact in the query of a redirect to the assertion consumer
	// service (SAMLBind §3.6.3.2), instead of in a form that the browser posts to it (§3.6.3.3), which is the
	// default. An endpoint with the HTTP-Artifact binding must accept both. The form is the default because
	// it keeps the artifact out of the URL, and so out of the history of the browser, the logs of servers and
	// proxies, and the Referer header: an artifact is a bearer reference to the response until it is resolved.
	ArtifactRedirectEncoding bool

	// ArtifactFormTemplate renders the form, with an IdpAuthnRequestArtifact. Defaults to a form which
	// posts SAMLart and RelayState.
	ArtifactFormTemplate *template.Template

	// defaultArtifactStore is the *MemoryArtifactStore that artifactStore makes when ArtifactStore is not
	// set, kept like defaultReplayStore.
	defaultArtifactStore unsafe.Pointer
}

// ErrInsecureEndpoint is returned when the endpoint that a response would be sent to is not secure.
// See IdentityProvider.AllowInsecureServiceProviderEndpoints.
var ErrInsecureEndpoint = errors.New("the endpoint is not https")

// CheckServiceProviderEndpoint returns an error that wraps ErrInsecureEndpoint if the identity
// provider would refuse to send a response to location, which must be an absolute https URL or an
// http URL on a loopback host, unless AllowInsecureServiceProviderEndpoints allows any http URL.
// A ServiceProviderProvider can use it to refuse unusable metadata when it is registered.
func (idp *IdentityProvider) CheckServiceProviderEndpoint(location string) error {
	if isSecureEndpointLocation(location) {
		return nil
	}

	if idp.AllowInsecureServiceProviderEndpoints && endpointScheme(location) == "http" {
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
func (idp *IdentityProvider) CheckServiceProviderBackChannelEndpoint(location string) error {
	if err := idp.CheckServiceProviderEndpoint(location); err != nil {
		return err
	}

	if idp.AllowInsecureServiceProviderEndpoints || endpointScheme(location) == "https" {
		return nil
	}

	return fmt.Errorf("cannot send a back-channel message to %q: %w", location, ErrInsecureEndpoint)
}

// checkServiceProviderBindingEndpoint checks location with CheckServiceProviderBackChannelEndpoint if
// binding is a back-channel binding, which the identity provider sends itself, and otherwise with
// CheckServiceProviderEndpoint.
func (idp *IdentityProvider) checkServiceProviderBindingEndpoint(binding, location string) error {
	if binding == SOAPBinding {
		return idp.CheckServiceProviderBackChannelEndpoint(location)
	}

	return idp.CheckServiceProviderEndpoint(location)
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

// clockSkew returns the clock skew that MaxClockSkew allows.
func (idp *IdentityProvider) clockSkew() clockSkew {
	return newClockSkew(idp.MaxClockSkew)
}

// now returns the time of the Clock.
func (idp *IdentityProvider) now() time.Time {
	return clockTime(idp.Clock)
}

// maxIssueDelay returns MaxIssueDelay, or DefaultMaxIssueDelay if it is not set.
func (idp *IdentityProvider) maxIssueDelay() time.Duration {
	if idp.MaxIssueDelay == 0 {
		return DefaultMaxIssueDelay
	}

	return idp.MaxIssueDelay
}

// maxAuthnRequestAge returns MaxAuthnRequestAge, or MaxIssueDelay if it is not set.
func (idp *IdentityProvider) maxAuthnRequestAge() time.Duration {
	if idp.MaxAuthnRequestAge == 0 {
		return idp.maxIssueDelay()
	}

	return idp.MaxAuthnRequestAge
}

// Metadata returns the metadata structure for this identity provider.
func (idp *IdentityProvider) Metadata() *EntityDescriptor {
	certStr := base64.StdEncoding.EncodeToString(idp.Certificate.Raw)

	var validDuration time.Duration
	if idp.ValidDuration != nil {
		validDuration = *idp.ValidDuration
	} else {
		validDuration = DefaultValidDuration
	}

	keyDescriptors := []KeyDescriptor{signingKeyDescriptor(certStr)}

	// The Metadata Interoperability Profile §2.5.1 requires each key to be placed in its own KeyDescriptor, with a
	// single certificate.
	published := []*x509.Certificate{idp.Certificate}
	for _, cert := range idp.RolloverCertificates {
		if cert == nil || slices.ContainsFunc(published, cert.Equal) {
			continue
		}

		published = append(published, cert)
		keyDescriptors = append(keyDescriptors, signingKeyDescriptor(base64.StdEncoding.EncodeToString(cert.Raw)))
	}

	// What is encrypted to the identity provider is the EncryptedID or NewEncryptedID of a request (SAMLProfiles
	// §4.4.5), which it can only decrypt with a private key it holds: EncryptionKey, or else an RSA Key. A key
	// that is only a Signer, or an elliptic curve signing key, is not advertised for encryption. The authorities that
	// answer queries accept an EncryptedID too, so they publish the same keys (SAMLMeta §2.4.1).
	if keyDescriptor, ok := idp.encryptionKeyDescriptor(); ok {
		keyDescriptors = append(keyDescriptors, keyDescriptor)
	}

	formats := idp.nameIDProvider().NameIDFormats()

	nameIDFormats := make([]NameIDFormat, 0, len(formats))
	for _, format := range formats {
		nameIDFormats = append(nameIDFormats, NameIDFormat(format))
	}

	ed := &EntityDescriptor{
		EntityID:      idp.entityID(),
		ValidUntil:    idp.now().Add(validDuration),
		CacheDuration: validDuration,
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
						Location: idp.SSOURL.String(),
					},
					{
						Binding:  HTTPPostBinding,
						Location: idp.SSOURL.String(),
					},
					{
						Binding:  HTTPPostSimpleSignBinding,
						Location: idp.SSOURL.String(),
					},
				},
			},
		},
	}

	// ECP v2.0 §2.3.10: the endpoint that a client relays requests to has the SOAP binding.
	if _, ok := idp.SessionProvider.(ECPSessionProvider); ok && idp.ECPURL.String() != "" {
		ed.IDPSSODescriptors[0].SingleSignOnServices = append(ed.IDPSSODescriptors[0].SingleSignOnServices, Endpoint{
			Binding:  SOAPBinding,
			Location: idp.ECPURL.String(),
		})
	}

	if idp.WantAuthnRequestsSigned {
		wantAuthnRequestsSigned := true
		ed.IDPSSODescriptors[0].WantAuthnRequestsSigned = &wantAuthnRequestsSigned
	}

	if idp.LogoutURL.String() != "" {
		ed.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{
			{
				Binding:  HTTPRedirectBinding,
				Location: idp.LogoutURL.String(),
			},
			{
				Binding:  HTTPPostBinding,
				Location: idp.LogoutURL.String(),
			},
			{
				Binding:  HTTPPostSimpleSignBinding,
				Location: idp.LogoutURL.String(),
			},
		}
	}

	if _, ok := idp.SessionProvider.(LogoutSessionProvider); ok && idp.SOAPLogoutURL.String() != "" {
		ed.IDPSSODescriptors[0].SingleLogoutServices = append(ed.IDPSSODescriptors[0].SingleLogoutServices, Endpoint{
			Binding:  SOAPBinding,
			Location: idp.SOAPLogoutURL.String(),
		})
	}

	// SAMLBind §3.6.7 as changed by errata E2: an entity that sends messages with the HTTP-Artifact binding
	// lists the indexed endpoints at which its artifacts are resolved. The index is the EndpointIndex of the
	// artifacts (SAMLProf §5.5).
	if idp.artifactEnabled() {
		ed.IDPSSODescriptors[0].ArtifactResolutionServices = []IndexedEndpoint{
			{
				Binding:  SOAPBinding,
				Location: idp.ArtifactResolutionURL.String(),
				Index:    artifactResolutionServiceIndex,
			},
		}
	}

	idp.addQueryMetadata(ed, slices.Clone(keyDescriptors), nameIDFormats)

	idp.nameIDServiceMetadata(&ed.IDPSSODescriptors[0])

	idp.describeMetadata(ed)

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
func (idp *IdentityProvider) nameIDServiceMetadata(descriptor *IDPSSODescriptor) {
	provider := idp.nameIDProvider()

	if _, ok := provider.(NameIDManagementProvider); ok {
		if location := idp.ManageNameIDURL.String(); location != "" {
			descriptor.ManageNameIDServices = append(descriptor.ManageNameIDServices,
				Endpoint{Binding: HTTPRedirectBinding, Location: location},
				Endpoint{Binding: HTTPPostBinding, Location: location},
				Endpoint{Binding: HTTPPostSimpleSignBinding, Location: location})
		}

		if location := idp.SOAPManageNameIDURL.String(); location != "" {
			descriptor.ManageNameIDServices = append(descriptor.ManageNameIDServices,
				Endpoint{Binding: SOAPBinding, Location: location})
		}
	}

	if _, ok := provider.(NameIDMappingProvider); ok && idp.NameIDMappingPolicy != nil {
		if location := idp.NameIDMappingURL.String(); location != "" {
			descriptor.NameIDMappingServices = append(descriptor.NameIDMappingServices,
				Endpoint{Binding: SOAPBinding, Location: location})
		}
	}
}

// entityID returns the entity identifier of the identity provider, which is EntityID, or MetadataURL if that is
// empty.
func (idp *IdentityProvider) entityID() string {
	if idp.EntityID != "" {
		return idp.EntityID
	}

	return idp.MetadataURL.String()
}

// maxEntityIDLength is the longest entity identifier that SAML2Int SDP-G04 allows a deployment to be named by, in
// characters. SAMLCore §8.3.6 allows 1024, so the entity identifier of a service provider may be longer.
const maxEntityIDLength = 256

// checkEntityID returns an error unless the entity identifier is an absolute URI, as SAMLCore §1.3.2 requires, of
// no more than 256 characters, as SAML2Int SDP-G04 requires.
func (idp *IdentityProvider) checkEntityID() error {
	entityID := idp.entityID()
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

// minimumECKeySize is the shortest EC public key that SAML2Int SDP-MD07 allows, in bits.
const minimumECKeySize = 256

// checkSigningKeySize returns an error if public is an ECDSA key on a curve of fewer than 256 bits, such as
// P-224, which SAML2Int SDP-MD07 does not allow. The size of an RSA key is not checked.
func checkSigningKeySize(public crypto.PublicKey) error {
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
	fail := func(err error) {
		idp.observe(r, requestState{}.event(EventMetadata, err))
		idp.writeHTTPError(w, r, err)
	}

	if err := idp.checkEntityID(); err != nil {
		fail(ErrServerError.WithDebugError(err))

		return
	}

	if err := idp.CheckEncryptionKeys(); err != nil {
		fail(ErrServerError.WithDebugError(err))

		return
	}

	buf, err := idp.SignedMetadata()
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
	return req.ACSEndpoint != nil
}

// state returns what is established of the request. The requester is established once the signature of the
// request is verified, or once the metadata is found of a service provider that the identity provider chose.
func (req *IdpAuthnRequest) state() requestState {
	state := requestState{
		respondable: req.Respondable(),
		verified:    req.requestAuthenticated || (req.serviceProviderChosen && req.ServiceProviderMetadata != nil),
	}

	if isValidAuthnRequestID(req.Request.ID) {
		state.requestID = req.Request.ID
	}

	switch {
	case req.ServiceProviderMetadata != nil:
		state.serviceProvider = req.ServiceProviderMetadata.EntityID
	case req.Request.Issuer != nil:
		state.serviceProvider = req.Request.Issuer.Value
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

	idp.observe(req.HTTPRequest, req.state().event(kind, nil))
}

// makeAssertion has the AssertionMaker make the assertion for session, and checks that it satisfies the Subject,
// the NameIDPolicy and the RequestedAuthnContext of the request. The error is the StatusError that the request
// is answered with. An error of an enforcer that is not a StatusError is AuthnFailed for the Subject,
// InvalidNameIDPolicy for the NameIDPolicy and NoAuthnContext for the RequestedAuthnContext.
func (req *IdpAuthnRequest) makeAssertion(session *Session) error {
	idp := req.IDP

	assertionMaker := idp.AssertionMaker
	if assertionMaker == nil {
		assertionMaker = DefaultAssertionMaker{}
	}

	if err := assertionMaker.MakeAssertion(req, session); err != nil {
		return ToStatusError(err)
	}

	// No assertion matches a Subject whose EncryptedID doesn't identify a principal, so the SubjectEnforcer is
	// not asked, and the request fails here as one that names another principal does (errata E93).
	if req.subjectUnidentified {
		return ErrAuthnFailed.WithDebug("the EncryptedID of the request Subject does not identify a principal")
	}

	if req.Request.Subject != nil {
		subjectEnforcer := idp.SubjectEnforcer
		if subjectEnforcer == nil {
			subjectEnforcer = DefaultSubjectEnforcer{}
		}

		if err := subjectEnforcer.EnforceSubject(req, session); err != nil {
			return statusErrorOr(err, ErrAuthnFailed)
		}
	}

	if req.Request.NameIDPolicy != nil {
		nameIDPolicyEnforcer := idp.NameIDPolicyEnforcer
		if nameIDPolicyEnforcer == nil {
			nameIDPolicyEnforcer = DefaultNameIDPolicyEnforcer{}
		}

		if err := nameIDPolicyEnforcer.EnforceNameIDPolicy(req, session); err != nil {
			return statusErrorOr(err, ErrInvalidNameIDPolicy)
		}
	}

	if req.Request.RequestedAuthnContext != nil {
		if err := idp.satisfiesAuthnContext(req.Request.RequestedAuthnContext, req.Assertion, session); err != nil {
			return statusErrorOr(err, ErrNoAuthnContext)
		}
	}

	return nil
}

// getSession returns the session for the request, following its IsPassive and ForceAuthn attributes.
// If it returns nil then the HTTP request has been completed. IsPassive comes first, as SAMLCore
// §3.4.1 requires that ForceAuthn doesn't cause any authentication that it would forbid.
func (req *IdpAuthnRequest) getSession(w http.ResponseWriter, r *http.Request, kind EventKind) *Session {
	idp := req.IDP

	if req.Request.IsPassive != nil && *req.Request.IsPassive {
		var session *Session
		if provider, ok := idp.SessionProvider.(PassiveSessionProvider); ok {
			session = provider.GetPassiveSession(r, req)
		}

		if session == nil {
			req.fail(w, kind, ErrNoPassive)
		}

		return session
	}

	if req.Request.ForceAuthn != nil && *req.Request.ForceAuthn {
		provider, ok := idp.SessionProvider.(ForceAuthnSessionProvider)
		if !ok {
			req.fail(w, kind, ErrAuthnFailed.WithDebug("the request has ForceAuthn and the session provider does not implement ForceAuthnSessionProvider"))

			return nil
		}

		return req.observeRefusal(kind, provider.GetForcedSession(w, r, req))
	}

	return req.observeRefusal(kind, idp.SessionProvider.GetSession(w, r, req))
}

// observeRefusal returns session, which the SessionProvider returned. If it is nil and the SessionProvider
// answered the request with WriteErrorResponse, that is reported as the event of the kind with the error it
// was answered with. Any other way of completing the HTTP request, such as a login form, reports nothing.
func (req *IdpAuthnRequest) observeRefusal(kind EventKind, session *Session) *Session {
	if refusal := req.refusal; session == nil && refusal != nil {
		req.refusal = nil

		req.IDP.observe(req.HTTPRequest, req.state().event(kind, refusal))
	}

	return session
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

// ServeIDPInitiated handes an IDP-initiated authorization request. Requests of this
// type require us to know a registered service provider and (optionally) the RelayState
// that will be passed to the application. A RelayState that is longer than MaxRelayStateLength is
// refused with 400 Bad Request, unless AllowLongRelayState is set.
func (idp *IdentityProvider) ServeIDPInitiated(w http.ResponseWriter, r *http.Request, serviceProviderID string, relayState string) {
	req := &IdpAuthnRequest{
		IDP:                   idp,
		HTTPRequest:           r,
		RelayState:            relayState,
		Now:                   idp.now(),
		serviceProviderChosen: true,
	}

	// There is no request to answer, so every failure here is an HTTP error and nothing is sent to the service
	// provider, unless the SessionProvider refuses the principal with WriteErrorResponse. The service provider is
	// the choice of the identity provider, so it is established once its metadata is found.
	state := func() requestState {
		return requestState{serviceProvider: serviceProviderID, verified: req.ServiceProviderMetadata != nil}
	}

	fail := func(err *StatusError) {
		idp.observe(r, state().event(EventIDPInitiatedSSO, err))
		idp.writeHTTPError(w, r, err)
	}

	var err error

	if !idp.AllowLongRelayState {
		if err = checkRelayStateLength(relayState); err != nil {
			fail(ErrMalformedRequest.WithDebugError(err).WithWrap(err))

			return
		}
	}

	req.ServiceProviderMetadata, err = idp.serviceProvider(r, serviceProviderID)
	if errors.Is(err, os.ErrNotExist) {
		fail(ErrUnknownServiceProvider.WithHTTPStatus(http.StatusNotFound).
			WithDebugf("cannot find service provider: %s", serviceProviderID))

		return
	} else if err != nil {
		fail(ErrServerError.WithDebugf("cannot find service provider %s: %v", serviceProviderID, err).WithWrap(err))

		return
	}

	// Find an ACS endpoint that we can use. Insecure endpoints are skipped, and if there is no other
	// the request fails here, before any assertion is made.
	if err := req.useDefaultACSEndpoint(); err != nil {
		fail(ErrNoResponseEndpoint.WithHTTPStatus(http.StatusInternalServerError).
			WithDebugf("cannot find assertion consumer service for %s: %v", serviceProviderID, err).WithWrap(err))

		return
	}

	// The session is looked up only for a service provider that can be answered, so that no one is asked to
	// log in for a login that would then fail.
	session := req.observeRefusal(EventIDPInitiatedSSO, idp.SessionProvider.GetSession(w, r, req))
	if session == nil {
		// If GetSession returns nil, it must have written an HTTP response, per the interface
		// (this is probably because it drew a login form or something).
		return
	}

	req.Session = session

	assertionMaker := idp.AssertionMaker
	if assertionMaker == nil {
		assertionMaker = DefaultAssertionMaker{}
	}

	if err := assertionMaker.MakeAssertion(req, session); err != nil {
		fail(ToStatusError(err).
			WithHTTPStatus(http.StatusInternalServerError))

		return
	}

	if err := req.WriteResponse(w); err != nil {
		e := ErrServerError.WithDebugf("failed to write response: %s", err).WithWrap(err)

		// Once the body has started there is nothing sensible left to send.
		if !errors.Is(err, ErrResponseNotBuilt) {
			idp.observe(r, state().event(EventIDPInitiatedSSO, e))

			return
		}

		fail(e)

		return
	}

	idp.observe(r, state().event(EventIDPInitiatedSSO, nil))
}

// IdpAuthnRequest is used by IdentityProvider to handle a single authentication request.
type IdpAuthnRequest struct {
	IDP                     *IdentityProvider
	HTTPRequest             *http.Request
	RelayState              string
	RequestBuffer           []byte
	Request                 AuthnRequest
	ServiceProviderMetadata *EntityDescriptor
	SPSSODescriptor         *SPSSODescriptor
	ACSEndpoint             *IndexedEndpoint
	Assertion               *Assertion
	AssertionEl             *etree.Element
	ResponseEl              *etree.Element
	Now                     time.Time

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

	// serviceProviderChosen is set when there is no AuthnRequest and the service provider was not chosen by
	// the sender of one: by the identity provider for ServeIDPInitiated, or by the authenticated requester of a
	// query that the assertion answers.
	serviceProviderChosen bool

	// refusal is the error that WriteErrorResponse last answered the request with, which getSession reports if
	// the SessionProvider returns no session.
	refusal error

	// algorithmFallbackLogged is set by Issuance once it has reported that an algorithm was not negotiated with the
	// service provider, so that it is reported once for the response and not for each of its parts.
	algorithmFallbackLogged bool
}

// RedirectQueryFormField is the POST form field which re-presents a signed HTTP-Redirect request. See
// IdpAuthnRequest.RedirectQuery.
const RedirectQueryFormField = "SAMLRedirectQuery"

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
		Now:         idp.now(),
	}

	switch r.Method {
	case "GET":
		if err := req.readRedirectQuery(r.URL.RawQuery); err != nil {
			return nil, err
		}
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

			return req, nil
		}

		posted, err := readPostedMessage(r, "SAMLRequest")
		if err != nil {
			return nil, err
		}

		req.RequestBuffer, req.RelayState, req.SimpleSignature = posted.buf, posted.relayState, posted.signature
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
	// The parameters are split as verifyRedirectSignature splits them, so that what is used is what is signed.
	// url.ParseQuery drops a pair with a semicolon, which a URL may have unencoded, and with it a RelayState that must be
	// returned exactly (SAMLBind §3.1.1).
	parameters, err := redirectParameters(rawQuery)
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
		return ErrUnknownServiceProvider.WithDebugf("cannot handle request from unknown service provider %s", serviceProviderID)
	} else if err != nil {
		return ErrServerError.WithDebugf("cannot find service provider %s: %v", serviceProviderID, err).WithWrap(err)
	}

	req.ServiceProviderMetadata = serviceProvider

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

	if req.SPSSODescriptor == nil || req.spEncryptionKeyDescriptor() == nil {
		return ErrRequestUnsupported.WithDebug("the Subject of the request has an EncryptedID, and the service provider has no encryption key to send it back to")
	}

	// The Subject is unmarshalled from the same content, so it is only nil if the two parsers disagree.
	if req.Request.Subject == nil {
		return ErrRequestDenied.WithDebug("the Subject of the request can't be read")
	}

	decrypter, err := req.IDP.elementDecrypter()

	var nameID *NameID
	if err == nil {
		nameID, err = decrypter.decryptNameID(identifiers[0])
	}

	if err != nil {
		err = fmt.Errorf("cannot decrypt the EncryptedID: %w", err)
	} else {
		err = req.IDP.checkSubjectNameID(req.HTTPRequest, nameID, req.ServiceProviderMetadata, true)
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

	if err := req.IDP.clockSkew().checkIssueInstant("request", req.Request.IssueInstant, req.Now, req.IDP.maxAuthnRequestAge()); err != nil {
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
	destination, required := req.IDP.SSOURL.String(), req.IDP.WantAuthnRequestsSigned
	if req.binding == SOAPBinding {
		destination, required = req.IDP.ECPURL.String(), false
	}

	if required || req.Request.Destination != "" {
		if req.Request.Destination != destination {
			return ErrDestinationMismatch.WithDebugf("expected destination to be %q, not %q", destination, req.Request.Destination)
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
	for _, spssoDescriptor := range req.ServiceProviderMetadata.SPSSODescriptors {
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
	case req.IDP.artifactEnabled():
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
// IdentityProvider.AllowInsecureServiceProviderEndpoints, rather than replaced by another endpoint.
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

		return req.useDefaultACSEndpoint()
	}

	if index != "" || location != "" {
		return req.useRequestedACSEndpoint(index, location)
	}

	// Some service providers, like the Microsoft Azure AD service provider, issue
	// assertion requests that don't specify an ACS url at all.
	return req.useDefaultACSEndpoint()
}

// useRequestedACSEndpoint selects the endpoint that the request names by index or location, among those
// with one of acsBindings. Several endpoints may share a location with different bindings, in which case
// the first in the metadata is used.
func (req *IdpAuthnRequest) useRequestedACSEndpoint(index, location string) error {
	bindings := req.acsBindings()

	// The index is an xs:unsignedShort, so "01" and " 1 " name index 1.
	var number int

	if index != "" {
		var err error
		if number, err = parseUnsignedShort(index); err != nil {
			return fmt.Errorf("the AssertionConsumerServiceIndex %q is not an unsigned short: %w", index, os.ErrNotExist)
		}
	}

	for _, match := range []func(endpoint IndexedEndpoint) bool{
		func(endpoint IndexedEndpoint) bool {
			return index != "" && endpoint.Index == number
		},
		func(endpoint IndexedEndpoint) bool { return location != "" && endpoint.Location == location },
	} {
		for _, spssoDescriptor := range req.ServiceProviderMetadata.SPSSODescriptors {
			for _, endpoint := range spssoDescriptor.AssertionConsumerServices {
				if slices.Contains(bindings, endpoint.Binding) && match(endpoint) {
					if err := req.IDP.CheckServiceProviderEndpoint(endpoint.Location); err != nil {
						return err
					}

					req.SPSSODescriptor, req.ACSEndpoint = &spssoDescriptor, &endpoint

					return nil
				}
			}
		}
	}

	return os.ErrNotExist
}

// useDefaultACSEndpoint selects the default endpoint among those with one of acsBindings, as defined by
// SAMLMetadata §2.2.3: the first with isDefault set to true, otherwise the first without isDefault set to
// false, otherwise the first.
//
// Insecure endpoints, as described by IdentityProvider.AllowInsecureServiceProviderEndpoints, are
// left out of that sequence, as endpoints of a binding that this identity provider doesn't support
// are. So a service provider which lists an http endpoint as the default, alongside an https one,
// receives the response at the https endpoint. If every such endpoint is insecure it returns an
// error which wraps ErrInsecureEndpoint.
func (req *IdpAuthnRequest) useDefaultACSEndpoint() error {
	bindings := req.acsBindings()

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

	for _, spssoDescriptor := range req.ServiceProviderMetadata.SPSSODescriptors {
		for _, endpoint := range spssoDescriptor.AssertionConsumerServices {
			if !slices.Contains(bindings, endpoint.Binding) || preference(endpoint) <= best {
				continue
			}

			if err := req.IDP.CheckServiceProviderEndpoint(endpoint.Location); err != nil {
				insecure = err
				continue
			}

			best = preference(endpoint)
			req.SPSSODescriptor, req.ACSEndpoint = &spssoDescriptor, &endpoint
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
func (DefaultSubjectEnforcer) EnforceSubject(req *IdpAuthnRequest, _ *Session) error {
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

	for _, qualifier := range []struct{ name, requested, asserted string }{
		{"NameQualifier", requested.NameQualifier, asserted.NameQualifier},
		{"SPNameQualifier", requested.SPNameQualifier, asserted.SPNameQualifier},
		{"SPProvidedID", requested.SPProvidedID, asserted.SPProvidedID},
	} {
		if qualifier.requested != "" && qualifier.requested != qualifier.asserted {
			return fmt.Errorf("the NameID %s is %q and the request names %q", qualifier.name, qualifier.asserted, qualifier.requested)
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

	if !requested.NotBefore.IsZero() && asserted.NotBefore.Before(requested.NotBefore) {
		return false
	}

	if !requested.NotOnOrAfter.IsZero() && (asserted.NotOnOrAfter.IsZero() || asserted.NotOnOrAfter.After(requested.NotOnOrAfter)) {
		return false
	}

	return true
}

// sameAddress reports whether two IP addresses are equal, however each is written. It returns false if
// either isn't an IP address.
func sameAddress(a, b string) bool {
	x, err := netip.ParseAddr(a)
	if err != nil {
		return false
	}

	y, err := netip.ParseAddr(b)

	return err == nil && x == y
}

// bearerSubjectConfirmationMethod is the only confirmation method of the assertions made here.
const bearerSubjectConfirmationMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // A SAML method identifier, not a credential.

// DefaultNameIDPolicyEnforcer applies the rules of SAMLCore §3.4.1.1, as changed by errata E15.
type DefaultNameIDPolicyEnforcer struct {
}

// EnforceNameIDPolicy implements NameIDPolicyEnforcer. Unless the policy leaves the format open, the
// NameID must have that format. The encrypted format is satisfied by a NameID of any format, which
// MakeAssertionEl sends as an EncryptedID, so it only requires that the service provider has a key to
// encrypt it to (SAMLCore §3.4.1.1, errata E6). If the policy has an SPNameQualifier, the NameID must
// also have that value.
func (DefaultNameIDPolicyEnforcer) EnforceNameIDPolicy(req *IdpAuthnRequest, _ *Session) error {
	policy := req.Request.NameIDPolicy
	if req.Assertion == nil || req.Assertion.Subject == nil || req.Assertion.Subject.NameID == nil {
		return fmt.Errorf("assertion has no NameID")
	}

	nameID := req.Assertion.Subject.NameID

	if policy.Format != nil {
		switch {
		case isUnspecifiedNameIDFormat(*policy.Format):
		case *policy.Format == encryptedNameIDFormat:
			if req.SPSSODescriptor == nil || req.spEncryptionKeyDescriptor() == nil {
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

// unspecifiedNameIDFormat is the value that SAMLCore §3.4.1.1 gives for a format left open, which
// differs from the identifier that UnspecifiedNameIDFormat holds, as defined by SAMLCore §8.3.1.
const unspecifiedNameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified"

// encryptedNameIDFormat is the format that requests an EncryptedID, from SAMLCore §3.4.1.1.
const encryptedNameIDFormat = string(EncryptedNameIDFormat)

// DefaultAssertionMaker produces a SAML assertion for the
// given request and assigns it to req.Assertion.
type DefaultAssertionMaker struct {
}

// MakeAssertion implements AssertionMaker. It produces a SAML assertion from the
// given request and assigns it to req.Assertion.
func (DefaultAssertionMaker) MakeAssertion(req *IdpAuthnRequest, session *Session) error {
	issuance, err := req.Issuance(session)
	if err != nil {
		return err
	}

	// SAMLCore §2.7.2 requires SessionNotOnOrAfter to be encoded in UTC.
	var sessionNotOnOrAfter *time.Time

	if issuance.IncludeSessionNotOnOrAfter && !session.ExpireTime.IsZero() {
		if !req.Now.Before(session.ExpireTime) {
			return fmt.Errorf("the session expired at %s", session.ExpireTime)
		}

		expire := session.ExpireTime.UTC()
		sessionNotOnOrAfter = &expire
	}

	service := req.AttributeConsumingService()

	// The index is not included because the request may not be authenticated.
	if service == nil && req.Request.AttributeConsumingServiceIndex != "" && req.IDP != nil {
		req.warn(EventAttributeRelease, ErrInvalidRequest.WithDebug("releasing no attributes: the AttributeConsumingServiceIndex of the request names no service"))
	}

	attributes, err := req.IDP.principalAttributes(req.HTTPRequest, req.state(), req.ServiceProviderMetadata, service, session)
	if err != nil {
		return fmt.Errorf("cannot collect attributes: %w", err)
	}

	attributes, err = req.IDP.attributeReleasePolicy().ReleaseAttributes(AttributeReleaseRequest{
		HTTPRequest:             req.HTTPRequest,
		ServiceProviderMetadata: req.ServiceProviderMetadata,
		Ceiling:                 service,
		AuthnRequest:            req,
	}, session, attributes)
	if err != nil {
		return fmt.Errorf("cannot release attributes: %w", err)
	}

	audiences := []Audience{{Value: req.ServiceProviderMetadata.EntityID}}
	for _, audience := range issuance.AdditionalAudiences {
		audiences = append(audiences, Audience{Value: audience})
	}

	// allow for some clock skew in the validity period. This uses our own clock, because the
	// request and therefore its IssueInstant are not authenticated.
	notBefore := req.Now.Add(-time.Duration(req.IDP.clockSkew()))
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
		IssueInstant: req.IDP.now(),
		Version:      "2.0",
		Issuer: Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  req.IDP.entityID(),
		},
		Subject: &Subject{
			NameID: nameID,
			SubjectConfirmations: []SubjectConfirmation{
				{
					Method: bearerSubjectConfirmationMethod,
					SubjectConfirmationData: &SubjectConfirmationData{
						Address:      address,
						InResponseTo: req.Request.ID,
						NotOnOrAfter: notOnOrAfter,
						Recipient:    req.ACSEndpoint.Location,
					},
				},
			},
		},
		Conditions: &Conditions{
			NotBefore:    notBefore,
			NotOnOrAfter: notOnOrAfter,
			AudienceRestrictions: []AudienceRestriction{
				{
					Audiences: audiences,
				},
			},
			ProxyRestriction: issuance.ProxyRestriction.clone(),
		},
		AuthnStatements: []AuthnStatement{
			{
				AuthnInstant:        session.CreateTime,
				SessionIndex:        session.Index,
				SessionNotOnOrAfter: sessionNotOnOrAfter,
				SubjectLocality: &SubjectLocality{
					Address: address,
				},
				AuthnContext: sessionAuthnContext(session),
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
func (idp *IdentityProvider) attributeReleasePolicy() AttributeReleasePolicy {
	if idp != nil && idp.AttributeReleasePolicy != nil {
		return idp.AttributeReleasePolicy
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
		attributes = append(attributes, attribute.clone())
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

// nonAlphanumeric matches the characters which are ignored in a name recognised by
// requestedNameAttributes.
var nonAlphanumeric = regexp.MustCompile("[^A-Za-z0-9]+")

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
	if req.SPSSODescriptor == nil {
		return nil
	}

	services := req.SPSSODescriptor.AttributeConsumingServices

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
		if slices.ContainsFunc(values, value.equal) {
			attribute.Values = append(attribute.Values, value)
		}
	}

	return attribute, len(attribute.Values) != 0
}

// equal returns true if a and b are the same value. A NameID value is compared by its content and
// qualifiers, since the text of its AttributeValue is only the whitespace around the NameID. A null value only
// equals another.
func (a AttributeValue) equal(b AttributeValue) bool {
	if a.Nil || b.Nil {
		return a.Nil && b.Nil
	}

	if a.NameID != nil || b.NameID != nil {
		return a.NameID != nil && b.NameID != nil && *a.NameID == *b.NameID
	}

	return a.Value == b.Value
}

// clone returns a copy of a which shares none of its values.
func (a Attribute) clone() Attribute {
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

	return ip.WithZone("").String()
}

// The Canonicalizer prefix list MUST be empty. Various implementations
// (maybe ours?) do not appear to support non-empty prefix lists in XML C14N.
const canonicalizerPrefixList = ""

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
		req.AssertionEl = signedAssertionEl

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
		req.AssertionEl = signedAssertionEl
		return nil
	}

	req.AssertionEl, err = encrypter.encryptAssertion(signedAssertionEl)

	return err
}

// signAssertion returns the element of sent, the assertion as it is sent, signed unless issuance only has the
// Response signed, and sets the Signature of sent and of Assertion to that signature. A signature that an
// AssertionMaker left is never sent. It returns an error if the assertion can't be canonicalized, as can happen
// when an AssertionMaker leaves an element in it that uses a namespace prefix it doesn't declare.
func (req *IdpAuthnRequest) signAssertion(issuance Issuance, sent *Assertion) (*etree.Element, error) {
	req.Assertion.Signature, sent.Signature = nil, nil

	if issuance.Sign != SignResponse {
		signingContext, err := req.IDP.signingContextWith(issuance.SignatureMethod, issuance.DigestMethod)
		if err != nil {
			return nil, err
		}

		assertionEl, err := sent.Element()
		if err != nil {
			return nil, err
		}

		signedEl, err := signingContext.SignEnveloped(assertionEl)
		if err != nil {
			return nil, err
		}

		sigEl := signedEl.Child[len(signedEl.Child)-1]
		req.Assertion.Signature = sigEl.(*etree.Element)
		sent.Signature = req.Assertion.Signature
	}

	return sent.Element()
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

	return fmt.Errorf("IssuancePolicy: the assertion must be encrypted, and the service provider %q has no encryption key", req.ServiceProviderMetadata.EntityID)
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
	key, err := req.spEncryptionKey()
	if err != nil {
		return nil, err
	}

	encrypter, err := req.assertionEncrypter(key.PublicKey)
	if err != nil {
		return nil, err
	}

	return &elementEncrypter{
		certificate: key.Certificate,
		publicKey:   key.PublicKey,
		encrypter:   encrypter,
		recipient:   req.ServiceProviderMetadata.EntityID,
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
	if req.IDP != nil && req.IDP.ElementEncryptionPolicy != nil {
		return req.IDP.ElementEncryptionPolicy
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

		if requested || policy.EncryptNameID(req) {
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

			if !policy.EncryptAttribute(req, attribute.clone()) {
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

// errNoAssertion is returned when an assertion element or a response is to be made for an IdpAuthnRequest whose
// Assertion is not set, because no AssertionMaker was called for it.
var errNoAssertion = errors.New("the request has no assertion: call MakeAssertion first")

// errNoACSEndpoint is returned when a response is to be made for an IdpAuthnRequest whose ACSEndpoint is not set,
// typically because Validate was not called or failed.
var errNoACSEndpoint = errors.New("the request has no assertion consumer service endpoint: call Validate first")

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
// insecure, as described by IdentityProvider.AllowInsecureServiceProviderEndpoints. That only
// happens if ACSEndpoint was set other than by Validate or ServeIDPInitiated, which never select one.
// It returns an error, also before any response is made, if ACSEndpoint is not set, such as because Validate was
// not called or failed, or if it doesn't have the HTTP-POST or HTTP-POST-SimpleSign binding, so nothing is signed or encrypted for a
// response that can't be sent.
func (req *IdpAuthnRequest) PostBinding() (IdpAuthnRequestForm, error) {
	var form IdpAuthnRequestForm

	if req.ACSEndpoint == nil {
		return form, errNoACSEndpoint
	}

	if binding := req.ACSEndpoint.Binding; binding != HTTPPostBinding && binding != HTTPPostSimpleSignBinding {
		entityID := ""
		if req.ServiceProviderMetadata != nil {
			entityID = req.ServiceProviderMetadata.EntityID
		}

		return form, fmt.Errorf("%s: unsupported binding %s", entityID, req.ACSEndpoint.Binding)
	}

	if err := req.IDP.CheckServiceProviderEndpoint(req.ACSEndpoint.Location); err != nil {
		req.ResponseEl, req.responseParticipant = nil, nil
		return form, err
	}

	if req.ResponseEl == nil {
		if err := req.MakeResponse(); err != nil {
			return form, err
		}
	}

	// The signatures in the Response and the Assertion are the same on both bindings, as the IssuancePolicy has them.
	// The one in the form doesn't replace them: an assertion that is kept after it was delivered no longer has it.
	var signingContext *dsig.SigningContext

	if req.ACSEndpoint.Binding == HTTPPostSimpleSignBinding {
		issuance, err := req.Issuance(req.Session)
		if err != nil {
			return form, err
		}

		if signingContext, err = req.IDP.signingContextWith(issuance.SignatureMethod, issuance.DigestMethod); err != nil {
			return form, err
		}
	}

	message, signature, err := postBindingForm(signingContext, req.ACSEndpoint.Binding, "SAMLResponse", req.ResponseEl, req.RelayState)
	if err != nil {
		return form, err
	}

	return IdpAuthnRequestForm{
		URL:          req.ACSEndpoint.Location,
		SAMLResponse: message,
		RelayState:   req.RelayState,
		SigAlg:       signature.SigAlg,
		Signature:    signature.Signature,
	}, nil
}

var defaultResponseFormTemplate = template.Must(template.New("saml-post-form").Parse(xhtml.Head +
	`<form method="post" action="{{.URL}}" id="SAMLResponseForm"><div>` +
	`<input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}" />` +
	`{{if or .RelayState (not .Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Continue" /></div>` +
	`</form>` +
	`<script type="text/javascript">document.getElementById('SAMLSubmitButton').style.visibility='hidden';</script>` +
	`<script type="text/javascript">document.getElementById('SAMLResponseForm').submit();</script>` +
	xhtml.Foot))

var defaultLogoutRequestFormTemplate = template.Must(template.New("saml-logout-request-form").Parse(xhtml.Head +
	`<form method="post" action="{{.URL}}" id="SAMLRequestForm"><div>` +
	`<input type="hidden" name="SAMLRequest" value="{{.SAMLRequest}}" />` +
	`{{if or .RelayState (not .Signature)}}<input type="hidden" name="RelayState" value="{{.RelayState}}" />{{end}}` +
	`{{if .Signature}}<input type="hidden" name="SigAlg" value="{{.SigAlg}}" />` +
	`<input type="hidden" name="Signature" value="{{.Signature}}" />{{end}}` +
	`<input id="SAMLSubmitButton" type="submit" value="Continue" /></div>` +
	`</form>` +
	`<script type="text/javascript">document.getElementById('SAMLSubmitButton').style.visibility='hidden';</script>` +
	`<script type="text/javascript">document.getElementById('SAMLRequestForm').submit();</script>` +
	xhtml.Foot))

// ErrResponseNotBuilt is wrapped by an error of IdpAuthnRequest.WriteResponse that happened before
// anything was written, so the request can still be answered, such as with WriteErrorResponse. Any other
// error of WriteResponse may have happened after the body started.
var ErrResponseNotBuilt = errors.New("the response could not be built")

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

	if req.ACSEndpoint != nil && req.ACSEndpoint.Binding == HTTPArtifactBinding {
		return req.writeArtifactResponse(w)
	}

	form, err := req.PostBinding()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResponseNotBuilt, err)
	}

	write := req.IDP.ResponseFormWriter
	if write == nil {
		if write, err = req.IDP.templateFormWriter(form); err != nil {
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
func (idp *IdentityProvider) templateFormWriter(form IdpAuthnRequestForm) (func(http.ResponseWriter, *IdpAuthnRequest, IdpAuthnRequestForm) error, error) {
	tmpl := idp.ResponseFormTemplate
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
	keyDescriptor, _, _ := req.selectSPEncryptionKey()

	return keyDescriptor
}

// selectSPEncryptionKey returns the key descriptor used to encrypt things to the service provider, and its key.
// It is the first one labeled for encryption which has a key that can be encrypted to, or if there are none the
// first one with no use which has one, as a key with no use is for both signing and encryption (SAMLMeta
// §2.4.1.1). The descriptor is nil if there is none. A descriptor with a key that is malformed is not passed over
// for the next: it is returned with the error. See keyDescriptorEncryptionKey for the keys that can be used.
func (req *IdpAuthnRequest) selectSPEncryptionKey() (*KeyDescriptor, ServiceProviderEncryptionKey, error) {
	for _, use := range []string{"encryption", ""} {
		for i := range req.SPSSODescriptor.KeyDescriptors {
			keyDescriptor := &req.SPSSODescriptor.KeyDescriptors[i]
			if keyDescriptor.Use != use {
				continue
			}

			key, ok, err := keyDescriptorEncryptionKey(keyDescriptor)
			if err != nil {
				return keyDescriptor, ServiceProviderEncryptionKey{}, err
			}

			if ok {
				return keyDescriptor, key, nil
			}
		}
	}

	return nil, ServiceProviderEncryptionKey{}, nil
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
// DSAKeyValue or an ECKeyValue, and when it only names its key with a KeyName, which is a reference that nothing
// here can resolve. Nor has one whose X509Certificate
// elements are all empty or hold only whitespace. Such a descriptor is passed over for the next.
//
// A certificate or an RSAKeyValue which is present and can't be parsed is an error instead. The metadata is then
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

	return key, false, nil
}

// spEncryptionKey returns the key which things are encrypted to the service provider with, once the
// EncryptionKeyEnforcer has accepted it. The error is [os.ErrNotExist] if the service provider has no encryption
// key and its metadata doesn't say that it accepts encryption, which is the only case in which an assertion may
// be sent to it in plaintext.
func (req *IdpAuthnRequest) spEncryptionKey() (*ServiceProviderEncryptionKey, error) {
	keyDescriptor, key, err := req.selectSPEncryptionKey()
	if err != nil {
		return nil, err
	}

	if keyDescriptor == nil {
		// os.ErrNotExist makes the caller send the assertion in plaintext, which is not acceptable
		// if the service provider asked for encryption with a key we are unable to use.
		if req.serviceProviderAcceptsEncryption() {
			return nil, errors.New("service provider metadata allows encryption but has no usable key in the selected descriptor: " +
				"none of its keys is a certificate with an RSA public key or an elliptic curve key on P-256, P-384 or P-521, or an RSAKeyValue")
		}

		return nil, os.ErrNotExist
	}

	var enforcer EncryptionKeyEnforcer = DefaultEncryptionKeyEnforcer{}
	if req.IDP != nil && req.IDP.EncryptionKeyEnforcer != nil {
		enforcer = req.IDP.EncryptionKeyEnforcer
	}

	if err := enforcer.EnforceEncryptionKey(req, key); err != nil {
		entityID := ""
		if req.ServiceProviderMetadata != nil {
			entityID = req.ServiceProviderMetadata.EntityID
		}

		return nil, fmt.Errorf("refusing the encryption key of service provider %q: %w", entityID, err)
	}

	return &key, nil
}

// oidExtensionKeyUsage is the identifier of the KeyUsage extension, from RFC 5280 §4.2.1.3.
var oidExtensionKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// hasKeyUsageExtension returns true if the certificate has a KeyUsage extension, which can't be told
// from a KeyUsage field with no bits set.
func hasKeyUsageExtension(cert *x509.Certificate) bool {
	return slices.ContainsFunc(cert.Extensions, func(ext pkix.Extension) bool { return ext.Id.Equal(oidExtensionKeyUsage) })
}

// DefaultMinimumRSAKeySize is the shortest RSA key, in bits, that DefaultEncryptionKeyEnforcer
// accepts unless its MinimumRSAKeySize is set. It follows NIST SP 800-131A, which disallows RSA keys
// shorter than 2048 bits for key transport.
const DefaultMinimumRSAKeySize = 2048

// DefaultMinimumECKeySize is the size in bits of the smallest curve of an elliptic curve key that
// DefaultEncryptionKeyEnforcer accepts unless its MinimumECKeySize is set. It is that of P-256, the smallest curve
// that the SAML V2.0 Deployment Profile for Federation Interoperability allows (SDP-MD07).
const DefaultMinimumECKeySize = 256

// DefaultEncryptionKeyEnforcer is the default EncryptionKeyEnforcer. With no options set it refuses an RSA key
// shorter than DefaultMinimumRSAKeySize, an elliptic curve key on a curve of fewer than DefaultMinimumECKeySize
// bits, and a certificate which is expired or not yet valid at the time of the request, allowing the MaxClockSkew
// of the identity provider either way, or which has a KeyUsage extension that doesn't assert keyEncipherment for an
// RSA key or keyAgreement for an elliptic curve key. A certificate without a KeyUsage extension is not restricted, as RFC 5280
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

	// IgnoreKeyUsage accepts a certificate whose KeyUsage extension doesn't assert keyEncipherment for an RSA key,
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
func (e DefaultEncryptionKeyEnforcer) EnforceEncryptionKey(req *IdpAuthnRequest, key ServiceProviderEncryptionKey) error {
	cert := key.Certificate

	if cert != nil && !e.IgnoreValidityPeriod {
		skew := time.Duration(req.IDP.clockSkew())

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
	default:
		return errors.New("the key is neither an RSA nor an elliptic curve public key")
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
	descriptors := []SPSSODescriptor{*req.SPSSODescriptor}
	if req.ServiceProviderMetadata != nil {
		descriptors = append(descriptors, req.ServiceProviderMetadata.SPSSODescriptors...)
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
		if data := strings.Join(strings.Fields(certificate.Data), ""); data != "" {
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
	if req.ACSEndpoint == nil {
		return errNoACSEndpoint
	}

	if req.AssertionEl == nil {
		if err := req.MakeAssertionEl(); err != nil {
			return err
		}
	}

	responseEl, err := req.signResponse(req.newResponse(Status{StatusCode: StatusCode{Value: StatusSuccess}}), req.AssertionEl)
	if err != nil {
		return err
	}

	// The participant is recorded each time the response is sent, by PublishResponse, so that a response isn't sent
	// once a logout of the session has begun.
	participant, err := req.sessionParticipant()
	if err != nil {
		return err
	}

	req.ResponseEl, req.responseParticipant = responseEl, participant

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
	req.ResponseEl, req.responseParticipant = nil, nil

	if !req.Respondable() {
		return fmt.Errorf("cannot make an error response without a validated assertion consumer service")
	}

	if failure == nil {
		return errors.New("cannot make an error response without an error")
	}

	if err := req.IDP.CheckServiceProviderEndpoint(req.ACSEndpoint.Location); err != nil {
		return err
	}

	status := req.IDP.status(req.HTTPRequest, failure, req.state())

	responseEl, err := req.signResponse(req.newResponse(status), nil)
	if err != nil {
		return err
	}

	req.ResponseEl = responseEl

	return nil
}

// WriteErrorResponse writes a signed SAML response which reports failure to the assertion consumer
// service of the service provider. See MakeErrorResponse for the status and when it can be used.
// Nothing is written to w if it returns an error from MakeErrorResponse. A SessionProvider which refuses
// a request of ServeSSO with it has the refusal reported as its EventSSO, and one of ServeIDPInitiated as its
// EventIDPInitiatedSSO.
func (req *IdpAuthnRequest) WriteErrorResponse(w http.ResponseWriter, failure error) error {
	if err := req.MakeErrorResponse(failure); err != nil {
		return err
	}

	req.refusal = failure

	if err := req.WriteResponse(w); err != nil {
		req.refusal = ErrServerError.WithDebugf("failed to write error response: %s", err).WithWrap(errors.Join(err, failure))

		return err
	}

	return nil
}

// newResponse returns the Response for this request with the given status.
func (req *IdpAuthnRequest) newResponse(status Status) *Response {
	return &Response{
		Destination:  req.ACSEndpoint.Location,
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		InResponseTo: req.Request.ID,
		IssueInstant: req.Now,
		Version:      "2.0",
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  req.IDP.entityID(),
		},
		Status: status,
	}
}

// signResponse returns the element for response, which contains assertionEl if it is not nil. The assertionEl is
// either an EncryptedAssertion or an Assertion element, which MakeAssertionEl has signed if it is to be.
//
// The response is signed unless the IssuancePolicy of the identity provider has only the Assertion signed for
// this service provider. A response without an assertion is always signed, as nothing else in it is: it reports
// an error, which the service provider could otherwise be sent by anyone. So is one with extensions, which the
// signature of the assertion doesn't cover.
func (req *IdpAuthnRequest) signResponse(response *Response, assertionEl *etree.Element) (*etree.Element, error) {
	issuance, err := req.Issuance(req.Session)
	if err != nil {
		return nil, err
	}

	response.Extensions = issuance.ResponseExtensions.clone()

	responseEl, err := response.Element()
	if err != nil {
		return nil, err
	}

	if assertionEl != nil {
		responseEl.AddChild(assertionEl)
	}

	// The entity ID is the Issuer, and an invalid one is refused where the response is signed.
	if assertionEl != nil && issuance.Sign == SignAssertion && response.Extensions == nil {
		if err = req.IDP.checkEntityID(); err != nil {
			return nil, err
		}

		return responseEl, nil
	}

	signingContext, err := req.IDP.signingContextWith(issuance.SignatureMethod, issuance.DigestMethod)
	if err != nil {
		return nil, err
	}

	signedResponseEl, err := signingContext.SignEnveloped(responseEl)
	if err != nil {
		return nil, err
	}

	response.Signature = signedResponseEl.ChildElements()[len(signedResponseEl.ChildElements())-1]

	if responseEl, err = response.Element(); err != nil {
		return nil, err
	}

	if assertionEl != nil {
		responseEl.AddChild(assertionEl)
	}

	return responseEl, nil
}

// signingContext returns a context which signs with the key of the identity provider and its SignatureMethod, or
// the default for the key if that is empty. It signs what is for no service provider in particular, which is the
// metadata, and what is for one that isn't known. Every other message is signed with signingContextFor, or with
// the Issuance of its request.
func (idp *IdentityProvider) signingContext() (*dsig.SigningContext, error) {
	return idp.signingContextWith(idp.defaultSignatureMethod(), "")
}

// signingContextWith returns a context which signs with the key of the identity provider, the signature method,
// and the digest method, which is that of the signature method if it is empty. Every message that the identity
// provider signs has its entity ID as the Issuer, so this is also where an invalid entity ID is refused.
func (idp *IdentityProvider) signingContextWith(signatureMethod, digestMethod string) (*dsig.SigningContext, error) {
	if err := idp.checkEntityID(); err != nil {
		return nil, err
	}

	if idp.Certificate == nil {
		return nil, errors.New("cannot sign: IdentityProvider.Certificate is not set")
	}

	// Create a cert chain based off of the IDP cert and its intermediates.
	certificates := make([][]byte, 0, 1+len(idp.Intermediates))

	certificates = append(certificates, idp.Certificate.Raw)
	for i, cert := range idp.Intermediates {
		if cert == nil {
			return nil, fmt.Errorf("cannot sign: IdentityProvider.Intermediates[%d] is nil", i)
		}

		certificates = append(certificates, cert.Raw)
	}

	// If signer is set, use it instead of the private key.
	signer, err := idp.signer()
	if err != nil {
		return nil, err
	}

	if err = checkSigningKeySize(signer.Public()); err != nil {
		return nil, err
	}

	signingContext, err := dsig.NewSigningContext(signer, certificates)
	if err != nil {
		return nil, err
	}

	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(canonicalizerPrefixList)
	if err := signingContext.SetSignatureMethod(signatureMethod); err != nil {
		return nil, err
	}

	if digestMethod != "" {
		if err := signingContext.SetDigestMethod(digestMethod); err != nil {
			return nil, err
		}
	}

	return signingContext, nil
}
