// Package samlidp a rudimentary SAML identity provider suitable for
// testing or as a starting point for a more complex service.
package samlidp

import (
	"context"
	"crypto"
	"crypto/x509"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/saml"
)

// Options represent the parameters to New() for creating a new IDP server.
type Options struct {
	URL         url.URL
	Key         crypto.PrivateKey
	Signer      crypto.Signer
	Certificate *x509.Certificate

	// Logger is where the server logs what its own handlers do, and what the identity provider reports if
	// Observer is nil. Defaults to the standard logger.
	Logger *log.Logger

	// Observer is told of what the identity provider does. Defaults to one that logs each event to Logger on
	// one line, with the untrusted parts quoted. See saml.IdentityProviderConfig.Observer.
	Observer saml.Observer
	Store    Store

	// MaxClockSkew is how far the clock of another party may be behind or ahead. Defaults to
	// three minutes. See saml.IdentityProviderConfig.MaxClockSkew.
	MaxClockSkew time.Duration

	// MaxIssueDelay is how long after it was issued a message other than an AuthnRequest is accepted. Defaults to
	// saml.DefaultMaxIssueDelay. See saml.IdentityProviderConfig.MaxIssueDelay.
	MaxIssueDelay time.Duration

	// Clock gives the time of the identity provider, of its sessions, and of the ServiceProviderMetadataVerifier if
	// that has no Clock of its own. Defaults to that of the system. See saml.IdentityProviderConfig.Clock.
	Clock saml.Clock

	// EntityID is the entity identifier of the identity provider. Defaults to the URL of the
	// metadata, which is URL with /metadata appended. See saml.IdentityProviderConfig.EntityID.
	EntityID string

	// MetadataInfo is what the metadata says about the identity provider for a federation and for users, such
	// as its display name, logo, contacts and scopes. See saml.IdentityProviderConfig.MetadataInfo.
	MetadataInfo saml.MetadataInfo

	// RolloverCertificates are further signing certificates which the metadata publishes but which
	// are never used to sign, so that the signing key can be changed without downtime. See
	// saml.IdentityProviderConfig.RolloverCertificates.
	RolloverCertificates []*x509.Certificate

	// EncryptionCertificate and EncryptionKey are the key pair that service providers encrypt to, which must
	// not be that of Certificate: an RSA key, which is a crypto.Decrypter, or an elliptic curve key, which is an
	// *ecdsa.PrivateKey or an xmlenc.KeyAgreer. Without them the metadata lists no encryption key. See saml.IdentityProviderConfig.EncryptionCertificate.
	EncryptionCertificate *x509.Certificate
	EncryptionKey         crypto.PrivateKey

	// DecryptionKeys are further key pairs which are decrypted with but which the metadata doesn't publish, so
	// that the encryption key can be changed without downtime. See saml.IdentityProviderConfig.DecryptionKeys.
	DecryptionKeys []saml.DecryptionKey

	// LoginFormTemplate replaces the login form. It must post to {{.URL}} and include the
	// SAMLRequest and RelayState hidden fields, which resume the flow once the user has logged in. It
	// must also include {{.RedirectQuery}} in a SAMLRedirectQuery hidden field when that is not empty,
	// or a request signed over the HTTP-Redirect binding can't be verified and is refused. The same is true
	// of {{.SigAlg}} and {{.Signature}}, in hidden fields of those names, for the HTTP-POST-SimpleSign binding.
	LoginFormTemplate *template.Template

	// AdminAuthorizer decides whether a request may use the /services, /users, /sessions and
	// /shortcuts interfaces. If it is nil, every such request is refused.
	AdminAuthorizer func(r *http.Request) bool

	// AttributeReleasePolicy decides which attributes of a user each service provider receives. If it
	// is nil, saml.DefaultAttributeReleasePolicy is used, which only releases the attributes that the
	// metadata of the service provider requests, so a service registered with metadata that requests
	// none receives only the NameID.
	AttributeReleasePolicy saml.AttributeReleasePolicy

	// NameIDProvider issues the NameID of each assertion. If it is nil, saml.DefaultNameIDProvider is used,
	// which issues no persistent NameIDs. A saml.PersistentNameIDProvider derives them from the name of the
	// user, and with a Scope also the pairwise-id attribute.
	NameIDProvider saml.NameIDProvider

	// AllowInsecureServiceProviderEndpoints sets saml.IdentityProviderConfig.AllowInsecureServiceProviderEndpoints,
	// which allows assertions and logout responses to be sent to plain http endpoints of a service
	// provider on a host which is not loopback. The assertions can then be read and used by anyone on
	// the network path, so it is only meant for testing.
	AllowInsecureServiceProviderEndpoints bool

	// ServiceProviderMetadataVerifier, when it is set, refuses the metadata of a service that isn't signed by one
	// of its certificates, and registers only what the signature covers. See saml.MetadataVerifier.
	ServiceProviderMetadataVerifier *saml.MetadataVerifier

	// ServiceProviderProvider, when it is set, is asked for a service provider that no registered service has,
	// such as a saml.ServiceProviderMetadataResolver which loads the metadata of a federation and keeps it
	// fresh. The caller starts and closes it.
	ServiceProviderProvider saml.ServiceProviderProvider
}

// Server represents an IDP server. The server provides the following URLs:
//
//	/metadata     - the SAML metadata
//	/sso          - the SAML endpoint to initiate an authentication flow
//	/login        - prompt for a username and password if no session established
//	/login/:shortcut - kick off an IDP-initiated authentication flow
//	/services     - RESTful interface to Service objects
//	/users        - RESTful interface to User objects
//	/sessions     - RESTful interface to Session objects
//	/shortcuts    - RESTful interface to Shortcut objects
//
// The RESTful interfaces can create users, read session identifiers and redirect assertions, so
// they respond with 403 Forbidden unless AdminAuthorizer approves the request.
//
// Service provider metadata is refused once its validUntil has passed, including the validUntil of an
// EntitiesDescriptor around it, so a service must be registered again with fresh metadata before then.
type Server struct {
	http.Handler
	idpConfigMu       sync.RWMutex // protects calls into the IDP.
	usersMu           sync.Mutex   // serializes changes to users, so that emails stay unique.
	participantsMu    sync.Mutex   // serializes changes to the participants of a session, and its end.
	logoutStatesMu    sync.Mutex   // serializes the conditional saves of logout states.
	logger            *log.Logger
	serviceProviders  map[string]*saml.EntityDescriptor
	serviceIDs        map[string]string
	IDP               saml.IdentityProvider        // the underlying IDP.
	Config            *saml.IdentityProviderConfig // the configuration of IDP.
	Storage           *saml.IdentityProviderStore  // the storage of IDP.
	Store             Store                        // the data store.
	LoginFormTemplate *template.Template
	AdminAuthorizer   func(r *http.Request) bool // approves requests to the RESTful interfaces.

	// ServiceProviderMetadataVerifier verifies the signature of the metadata of a service before it is registered,
	// when it is set.
	ServiceProviderMetadataVerifier *saml.MetadataVerifier

	// ServiceProviderProvider is asked for a service provider that no registered service has, when it is set.
	ServiceProviderProvider saml.ServiceProviderProvider
}

// maxAdminBodySize is the largest request body that the RESTful interfaces accept, which leaves room
// for the metadata of a service provider.
const maxAdminBodySize = 1 << 20

// maxLoginDuration is how long a user has to complete the login form. The form re-presents the
// original AuthnRequest, which must still be acceptable when the credentials arrive.
const maxLoginDuration = 5 * time.Minute

// New returns a new Server.
func New(opts Options) (*Server, error) {
	ctx := context.Background()

	opts.URL.Path = strings.TrimSuffix(opts.URL.Path, "/")

	metadataURL := opts.URL
	metadataURL.Path += "/metadata"
	ssoURL := opts.URL
	ssoURL.Path += "/sso"
	loginURL := opts.URL
	loginURL.Path += "/login"
	logoutURL := opts.URL
	logoutURL.Path += "/logout"

	logr := opts.Logger
	if logr == nil {
		logr = log.Default()
	}

	observer := opts.Observer
	if observer == nil {
		// Event.String quotes whatever came from a request, so it can't forge a line of the log.
		observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) {
			logr.Printf("%s", event)
		})
	}

	s := &Server{
		serviceProviders: map[string]*saml.EntityDescriptor{},
		serviceIDs:       map[string]string{},
		Config: &saml.IdentityProviderConfig{
			Key:                  opts.Key,
			Signer:               opts.Signer,
			Observer:             observer,
			Certificate:          opts.Certificate,
			RolloverCertificates: opts.RolloverCertificates,

			EncryptionCertificate: opts.EncryptionCertificate,
			EncryptionKey:         opts.EncryptionKey,
			DecryptionKeys:        opts.DecryptionKeys,

			EntityID:     opts.EntityID,
			MetadataInfo: opts.MetadataInfo,
			MetadataURL:  metadataURL,
			SSOURL:       ssoURL,
			LoginURL:     loginURL,
			LogoutURL:    logoutURL,

			MaxClockSkew:           opts.MaxClockSkew,
			MaxIssueDelay:          opts.MaxIssueDelay,
			Clock:                  opts.Clock,
			MaxAuthnRequestAge:     maxLoginDuration,
			AttributeReleasePolicy: opts.AttributeReleasePolicy,
			NameIDProvider:         opts.NameIDProvider,

			AllowInsecureServiceProviderEndpoints: opts.AllowInsecureServiceProviderEndpoints,
		},
		logger:            logr,
		Store:             opts.Store,
		LoginFormTemplate: opts.LoginFormTemplate,
		AdminAuthorizer:   opts.AdminAuthorizer,

		ServiceProviderMetadataVerifier: opts.ServiceProviderMetadataVerifier,
		ServiceProviderProvider:         opts.ServiceProviderProvider,
	}

	s.Config.SessionProvider = s
	s.Storage = &saml.IdentityProviderStore{
		ServiceProviderProvider:    s,
		LogoutSessionProvider:      s,
		SessionParticipantProvider: s,
		LogoutStateProvider:        s,
	}
	s.IDP = *saml.NewIdentityProvider(s.Storage, s.Config)

	if err := s.IDP.CheckEncryptionKeys(ctx); err != nil {
		return nil, err
	}

	if err := s.initializeServices(ctx); err != nil {
		return nil, err
	}

	if err := s.checkUserEmails(ctx); err != nil {
		return nil, err
	}

	s.InitializeHTTP()

	return s, nil
}

// InitializeHTTP sets up the HTTP handler for the server. (This function
// is called automatically for you by New, but you may need to call it
// yourself if you don't create the object using New.)
func (s *Server) InitializeHTTP() {
	mux := http.NewServeMux()
	s.Handler = mux

	mux.HandleFunc("GET /metadata", func(w http.ResponseWriter, r *http.Request) {
		s.idpConfigMu.RLock()
		defer s.idpConfigMu.RUnlock()

		s.IDP.ServeMetadata(w, r)
	})
	mux.HandleFunc("/sso", func(w http.ResponseWriter, r *http.Request) {
		s.IDP.ServeSSO(w, r)
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		s.IDP.ServeSLO(w, r)
	})
	mux.HandleFunc("POST /logout/start", s.HandleLogout)

	mux.HandleFunc("/login", s.HandleLogin)
	mux.HandleFunc("/login/{shortcut}", s.HandleIDPInitiated)
	mux.HandleFunc("/login/{shortcut}/{suffix}", s.HandleIDPInitiated)

	admin := func(pattern string, handler http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if s.AdminAuthorizer == nil || !s.AdminAuthorizer(r) {
				http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
				return
			}

			r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodySize)
			handler(w, r)
		})
	}

	admin("GET /services/", s.HandleListServices)
	admin("GET /services/{id}", s.HandleGetService)
	admin("PUT /services/{id}", s.HandlePutService)
	admin("POST /services/{id}", s.HandlePutService)
	admin("DELETE /services/{id}", s.HandleDeleteService)

	admin("GET /users/", s.HandleListUsers)
	admin("GET /users/{id}", s.HandleGetUser)
	admin("PUT /users/{id}", s.HandlePutUser)
	admin("DELETE /users/{id}", s.HandleDeleteUser)

	admin("GET /sessions/", s.HandleListSessions)
	admin("GET /sessions/{id}", s.HandleGetSession)
	admin("DELETE /sessions/{id}", s.HandleDeleteSession)

	admin("GET /shortcuts/", s.HandleListShortcuts)
	admin("GET /shortcuts/{id}", s.HandleGetShortcut)
	admin("PUT /shortcuts/{id}", s.HandlePutShortcut)
	admin("DELETE /shortcuts/{id}", s.HandleDeleteShortcut)
}
