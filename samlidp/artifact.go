// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// ArtifactEntry is a protocol message that waits in an ArtifactStore for its artifact to be resolved.
type ArtifactEntry struct {
	// ServiceProviderEntityID is the entity ID of the service provider that the message is for, which is the
	// only one the artifact is resolved for (SAMLCore §3.5.3).
	ServiceProviderEntityID string

	// Message is the protocol message, such as a signed Response, as serialized XML. It is returned exactly as
	// it was saved.
	Message []byte

	// Expires is when the artifact can no longer be resolved.
	Expires time.Time

	// Principal is who the message is for, or empty if that isn't known: there is no session, as in an error response
	// to a request that nobody logged in for, or the session doesn't identify its principal. It is a digest, which
	// holds nothing personal, and has the form of the principal that a PrincipalReplayStore is given.
	//
	// It is for a store with a fixed capacity, which should limit how many messages it holds for one principal, and how
	// many without one, as anybody can make requests that are refused, and a user can log in any number of times. The
	// identity provider doesn't use it when the artifact is resolved.
	Principal string
}

// ArtifactStore keeps the messages that the identity provider has issued an artifact for with the HTTP-Artifact
// binding, until the service provider resolves the artifact or it expires (SAMLBind §3.6.2). It defaults to a
// MemoryArtifactStore, which is private to one process. An identity provider that runs as several instances
// must set a store they share, as the ArtifactResolve of the service provider may reach another instance than
// the one which issued the artifact.
//
// It is a plain store of values under keys. The identity provider itself checks who asks for a message and
// whether it has expired, and makes sure with its ReplayStore that a message is only given out once, so the
// store needs no atomic operation and may return an entry that has expired.
//
// A message carries an assertion, so the store holds the name and attributes of a user for as long as the
// artifact lives, which are only encrypted if the service provider publishes an encryption key. An error response is
// saved too, also when nobody has logged in.
type ArtifactStore interface {
	// SaveArtifact stores entry under key until entry.Expires, after which it may be forgotten. An error fails
	// the response that was to be delivered by artifact.
	//
	// The key is at most 96 bytes of printable ASCII without spaces: "artifact:" and a hexadecimal SHA-256
	// digest of the identity provider and the message handle of the artifact. It is not the artifact, and the
	// artifact can't be derived from it.
	SaveArtifact(ctx context.Context, key string, entry ArtifactEntry) error

	// GetArtifact returns the entry stored under key, or an error that wraps [os.ErrNotExist] if there is none or it
	// has expired. Another error is reported to the service provider as a Responder status, without consuming the
	// artifact.
	GetArtifact(ctx context.Context, key string) (*ArtifactEntry, error)

	// DeleteArtifact removes the entry stored under key, if there is one. It is called once the artifact was consumed,
	// whether or not the message was given out. An error is only reported to the Observer, as the artifact can't be
	// resolved again in any case.
	DeleteArtifact(ctx context.Context, key string) error
}

// MemoryArtifactStore is an ArtifactStore that keeps its messages in the memory of the process, which is safe for
// concurrent use. It holds at most its capacity of messages that have not expired, and SaveArtifact returns
// ErrArtifactStoreFull rather than forget one to make room. It holds at most PrincipalLimit of them for one principal,
// and AnonymousLimit without one, so that neither a single user nor somebody who isn't logged in can fill it.
//
// The store only counts by the Principal it is given, which Provider takes from the Session. The application is
// responsible for a Session that identifies the user by a value that is the same each time they log in, for which there
// is Session.PrincipalKey. Without one the store can't limit the user: every login has a PrincipalLimit of its own, or
// shares AnonymousLimit.
//
// It is not shared between processes, so an artifact can only be resolved at the instance that issued it.
type MemoryArtifactStore struct {
	// Clock gives the time that messages expire at. If it is nil, it is that of the system. It must be set before the
	// store is used, to the Clock of the identity providers that use the store if they have one.
	Clock saml.Clock

	// PrincipalLimit is the most messages that have not expired that the store holds for one principal, which must be
	// well below the capacity to be of use. One that was resolved is no longer held. Zero is
	// DefaultMemoryArtifactStorePrincipalLimit, and a negative number is no limit. It must be set before the store is
	// used.
	PrincipalLimit int

	// AnonymousLimit is the most messages that have not expired that the store holds without a Principal, together.
	// Zero is a quarter of the capacity, and a negative number is no limit. It must be set before the store is used.
	AnonymousLimit int

	// ASVS v5.0.0-15.4.1: shared objects must be accessed safely by concurrent code; every access of the entries holds
	// the lock.
	mu       sync.Mutex
	capacity int
	entries  map[string]ArtifactEntry
}

// NewMemoryArtifactStore returns a MemoryArtifactStore which holds at most capacity messages, or
// DefaultMemoryArtifactStoreCapacity if capacity is not positive.
func NewMemoryArtifactStore(capacity int) *MemoryArtifactStore {
	if capacity <= 0 {
		capacity = saml.DefaultMemoryArtifactStoreCapacity
	}

	return &MemoryArtifactStore{capacity: capacity, entries: map[string]ArtifactEntry{}}
}

// limit returns the most messages that the store holds with principal, which is not positive if there is no limit.
//
// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: excessive calls must not use up a resource; one principal, and everybody without
// one, can only hold a part of the capacity.
func (s *MemoryArtifactStore) limit(principal string) int {
	switch {
	case principal == "" && s.AnonymousLimit == 0:
		return max(s.capacity/4, 1)
	case principal == "":
		return s.AnonymousLimit
	case s.PrincipalLimit == 0:
		return saml.DefaultMemoryArtifactStorePrincipalLimit
	default:
		return s.PrincipalLimit
	}
}

// SaveArtifact implements ArtifactStore. Every call first forgets the entries that have expired. It returns
// ErrArtifactPrincipalLimit once the store holds as many messages as it allows with the Principal of entry, until one
// of them is resolved or expires.
func (s *MemoryArtifactStore) SaveArtifact(_ context.Context, key string, entry ArtifactEntry) error {
	return s.save(key, entry, timeutil.Now(s.Clock))
}

// save is SaveArtifact at now.
func (s *MemoryArtifactStore) save(key string, entry ArtifactEntry, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	held := 0

	for k, e := range s.entries {
		switch {
		// ASVS v5.0.0-14.2.7: sensitive data that is no longer needed must be deleted; a message that has expired is
		// removed by the next call.
		case !e.Expires.After(now):
			delete(s.entries, k)
		case k != key && e.Principal == entry.Principal:
			held++
		}
	}

	if limit := s.limit(entry.Principal); limit > 0 && held >= limit {
		return saml.ErrArtifactPrincipalLimit
	}

	// ASVS v5.0.0-15.2.2: functionality that is demanding of resources must be limited; the store refuses a message
	// once it is full.
	if _, ok := s.entries[key]; !ok && len(s.entries) >= s.capacity {
		return saml.ErrArtifactStoreFull
	}

	entry.Message = bytes.Clone(entry.Message)
	s.entries[key] = entry

	return nil
}

// GetArtifact implements ArtifactStore. An entry that has expired is not returned.
func (s *MemoryArtifactStore) GetArtifact(_ context.Context, key string) (*ArtifactEntry, error) {
	return s.get(key, timeutil.Now(s.Clock))
}

// get is GetArtifact at now.
func (s *MemoryArtifactStore) get(key string, now time.Time) (*ArtifactEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[key]
	if !ok {
		return nil, os.ErrNotExist
	}

	if !entry.Expires.After(now) {
		delete(s.entries, key)

		return nil, os.ErrNotExist
	}

	entry.Message = bytes.Clone(entry.Message)

	return &entry, nil
}

// DeleteArtifact implements ArtifactStore.
func (s *MemoryArtifactStore) DeleteArtifact(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.entries, key)

	return nil
}

// Len returns the number of messages that the store holds, which may include some that have expired since the
// last call of SaveArtifact.
func (s *MemoryArtifactStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.entries)
}

// artifactEnabled reports whether the identity provider delivers responses with the HTTP-Artifact binding, which it
// does when it has an ArtifactResolutionURL for the service provider to resolve the artifact at, and an ArtifactStore
// for the response to wait in.
func (idp *Provider) artifactEnabled(ctx context.Context) bool {
	return samlcore.UrlString(idp.Config.GetArtifactResolutionURL(ctx)) != "" && idp.Store.GetArtifactStore(ctx) != nil
}

// artifactStore returns the ArtifactStore of the identity provider, or one that fails if the Store has none.
func (idp *Provider) artifactStore(ctx context.Context) ArtifactStore {
	switch store := idp.Store.GetArtifactStore(ctx).(type) {
	case nil:
		return noArtifactStore{}
	case defaultArtifactStore:
		store.clock = idp.Config.GetClock(ctx)

		return store
	default:
		return store
	}
}

// noArtifactStore is the ArtifactStore of an identity provider whose Store has none.
type noArtifactStore struct{}

// SaveArtifact implements ArtifactStore.
func (noArtifactStore) SaveArtifact(context.Context, string, ArtifactEntry) error {
	return errNoArtifactStore
}

// GetArtifact implements ArtifactStore.
func (noArtifactStore) GetArtifact(context.Context, string) (*ArtifactEntry, error) {
	return nil, errNoArtifactStore
}

// DeleteArtifact implements ArtifactStore.
func (noArtifactStore) DeleteArtifact(context.Context, string) error {
	return errNoArtifactStore
}

// loadDefaultArtifactStore returns the *MemoryArtifactStore in the defaultArtifactStore field, and makes it if there is
// none.
func (s *Store) loadDefaultArtifactStore() *MemoryArtifactStore {
	return samlcore.LoadDefaultStore(&s.defaultArtifactStore, func() *MemoryArtifactStore {
		return NewMemoryArtifactStore(saml.DefaultMemoryArtifactStoreCapacity)
	})
}

// defaultArtifactStore is the MemoryArtifactStore of an identity provider that has no ArtifactStore, with the Clock of
// the identity provider.
type defaultArtifactStore struct {
	*MemoryArtifactStore

	clock saml.Clock
}

// SaveArtifact implements ArtifactStore.
func (s defaultArtifactStore) SaveArtifact(_ context.Context, key string, entry ArtifactEntry) error {
	return s.save(key, entry, timeutil.Now(s.clock))
}

// GetArtifact implements ArtifactStore.
func (s defaultArtifactStore) GetArtifact(_ context.Context, key string) (*ArtifactEntry, error) {
	return s.get(key, timeutil.Now(s.clock))
}

// storedArtifact returns the entry stored under key, or nil if there is none.
func (idp *Provider) storedArtifact(ctx context.Context, key string) (*ArtifactEntry, error) {
	entry, err := idp.artifactStore(ctx).GetArtifact(ctx, key)

	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}

	return entry, nil
}

// artifactLifetime returns ArtifactLifetime, or DefaultArtifactLifetime if it is not set.
func (idp *Provider) artifactLifetime(ctx context.Context) time.Duration {
	if idp.Config.GetArtifactLifetime(ctx) <= 0 {
		return saml.DefaultArtifactLifetime
	}

	return idp.Config.GetArtifactLifetime(ctx)
}

// artifactKey returns the key that the message of the artifact has in the ArtifactStore, and the artifact in the
// ReplayStore. It is a digest, so neither store holds a value that could be presented as an artifact.
func (idp *Provider) artifactKey(ctx context.Context, artifact saml.Artifact) string {
	return samlcore.ReplayKey(samlcore.ReplayKindArtifact, idp.entityID(ctx), string(artifact.MessageHandle[:]))
}

// issueArtifact saves message in the ArtifactStore for the service provider, which is the only one that can resolve it
// (SAMLCore §3.5.3), and returns the new artifact that stands for it and its key in the store. The MessageHandle is
// random, so it has no relationship to the message and can't be guessed (SAMLBind §3.6.4.2). The principal is that of
// replayPrincipal.
func (idp *Provider) issueArtifact(ctx context.Context, serviceProviderEntityID, principal string, message *etree.Element) (artifact saml.Artifact, key string, err error) {
	doc := etreeutils.NewDocumentWithRoot(message.Copy())

	buf, err := doc.WriteToBytes()
	if err != nil {
		return artifact, "", err
	}

	artifact = saml.Artifact{
		EndpointIndex: artifactResolutionServiceIndex,
		SourceID:      saml.ArtifactSourceID(idp.entityID(ctx)),
	}
	// ASVS v5.0.0-11.5.1: what must not be guessed must have at least 128 bits from a CSPRNG; the MessageHandle has 160
	// bits of crypto/rand.
	copy(artifact.MessageHandle[:], samlcore.RandomBytes(len(artifact.MessageHandle)))

	key = idp.artifactKey(ctx, artifact)

	entry := ArtifactEntry{
		ServiceProviderEntityID: serviceProviderEntityID,
		Message:                 buf,
		Expires:                 idp.now(ctx).Add(idp.artifactLifetime(ctx)),
		Principal:               principal,
	}

	if err = idp.artifactStore(ctx).SaveArtifact(ctx, key, entry); err != nil {
		return artifact, "", fmt.Errorf("cannot save the message of an artifact: %w", err)
	}

	return artifact, key, nil
}

// AuthnRequestArtifact is what the HTTP-Artifact binding sends to the assertion consumer service in place
// of a response: the artifact in the SAMLart parameter of a redirect to URL or of a form posted to it, and the
// RelayState of the request (SAMLBind §3.6.3).
type AuthnRequestArtifact struct {
	URL        string
	SAMLart    string
	RelayState string

	// key is the key of the message in the ArtifactStore.
	key string
}

// RedirectURL returns URL with the SAMLart and RelayState parameters added to its query, which is where the
// browser is redirected to deliver the artifact with the URL encoding (SAMLBind §3.6.3.2).
func (a AuthnRequestArtifact) RedirectURL() (*url.URL, error) {
	u, err := url.Parse(a.URL)
	if err != nil {
		return nil, err
	}

	query := u.Query()
	// ASVS v5.0.0-1.2.2: untrusted data in a URL must be encoded for its context; url.Values escapes the parameters.
	query.Set("SAMLart", a.SAMLart)

	if a.RelayState != "" {
		query.Set("RelayState", a.RelayState)
	}

	u.RawQuery = query.Encode()

	return u, nil
}

// ArtifactBinding issues an artifact for the response of this request to an ACSEndpoint with the HTTP-Artifact
// binding, and returns what to send to it. If `Response` is not already set, it calls MakeResponse to produce
// it. The response waits in the ArtifactStore of the identity provider for the service provider to resolve the
// artifact at ArtifactResolutionURL, for ArtifactLifetime. Every call issues a new artifact.
//
// Like PostBinding, it returns an error which wraps ErrInsecureEndpoint if ACSEndpoint is insecure. A caller
// which sends the artifact itself must do so from PublishResponse, as WriteResponse does.
func (req *AuthnRequest) ArtifactBinding() (AuthnRequestArtifact, error) {
	var delivery AuthnRequestArtifact

	if req.acsEndpoint == nil || req.acsEndpoint.Binding != saml.HTTPArtifactBinding {
		return delivery, errors.New("the assertion consumer service does not use the HTTP-Artifact binding")
	}

	if !req.IDP.artifactEnabled(samlcore.RequestContext(req.HTTPRequest)) {
		return delivery, errors.New("the identity provider has no ArtifactResolutionURL or no ArtifactStore")
	}

	// ASVS v5.0.0-12.2.1: the browser must only be sent to a TLS endpoint; an http one is refused, as
	// AllowInsecureServiceProviderEndpoints describes.
	if err := req.IDP.CheckServiceProviderEndpoint(samlcore.RequestContext(req.HTTPRequest), req.acsEndpoint.Location); err != nil {
		req.responseEl, req.responseParticipant = nil, nil
		return delivery, err
	}

	if req.responseEl == nil {
		if err := req.MakeResponse(); err != nil {
			return delivery, err
		}
	}

	ctx := samlcore.RequestContext(req.HTTPRequest)

	artifact, key, err := req.IDP.issueArtifact(ctx, req.serviceProviderMetadata.EntityID, req.IDP.replayPrincipal(ctx, req.Session), req.responseEl)
	if err != nil {
		return delivery, err
	}

	delivery.URL = req.acsEndpoint.Location
	delivery.SAMLart = artifact.String()
	delivery.RelayState = req.RelayState
	delivery.key = key

	return delivery, nil
}

// writeArtifactResponse is WriteResponse for an ACSEndpoint with the HTTP-Artifact binding: it sends the browser
// to the assertion consumer service with an artifact for the response, by a form that it posts (SAMLBind
// §3.6.3.3) or, if ArtifactRedirectEncoding is set, a redirect (§3.6.3.2). The form keeps the artifact out of
// URLs, and so out of logs and the Referer header. Its errors are those of WriteResponse.
func (req *AuthnRequest) writeArtifactResponse(w http.ResponseWriter) error {
	delivery, err := req.ArtifactBinding()
	if err != nil {
		return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
	}

	published := false

	// The message of an artifact that was never sent is of no use to anyone.
	discard := func(err error) error {
		if deleteErr := req.IDP.artifactStore(samlcore.RequestContext(req.HTTPRequest)).DeleteArtifact(samlcore.RequestContext(req.HTTPRequest), delivery.key); deleteErr != nil {
			req.warn(saml.EventStore, saml.ErrServerError.WithDebugf("failed to delete the message of an artifact that was not sent: %s", deleteErr).WithWrap(deleteErr))
		}

		return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
	}

	var (
		location *url.URL
		body     bytes.Buffer
	)

	if req.IDP.Config.GetArtifactRedirectEncoding(samlcore.RequestContext(req.HTTPRequest)) {
		if location, err = delivery.RedirectURL(); err != nil {
			return discard(err)
		}
	} else {
		tmpl := req.IDP.Config.GetArtifactFormTemplate(samlcore.RequestContext(req.HTTPRequest))
		if tmpl == nil {
			tmpl = defaultArtifactFormTemplate
		}

		if err = tmpl.Execute(&body, delivery); err != nil {
			return discard(err)
		}
	}

	err = req.PublishResponse(func() error {
		published = true

		// SAMLBind §3.6.5.1.
		//
		// ASVS v5.0.0-14.3.2: sensitive data must not be cached in the browser; Cache-Control has no-store.
		//
		// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.6: a page must have HSTS, a
		// Content-Security-Policy with frame-ancestors, nosniff and a referrer policy; none is set here, so the
		// application has to add them.
		samlcore.SetNoCacheHeaders(w)

		if location != nil {
			// SAMLBind §3.6.5: the status of the redirect is 302 or 303.
			w.Header().Set("Location", location.String())
			w.WriteHeader(http.StatusFound)

			return nil
		}

		// ASVS v5.0.0-4.1.1: a response must have a Content-Type with a charset; net/http derives text/html with
		// charset=utf-8 from the DOCTYPE of the default page.
		_, err := w.Write(body.Bytes())

		return err
	})

	// The participant couldn't be recorded, so nothing was written.
	if err != nil && !published {
		return discard(err)
	}

	return err
}

// errArtifactNotResolved is the error for an ArtifactResolve that is answered with an empty response: an
// ArtifactResponse with a Success status and no message (SAMLCore §3.5.3). It is a result and not a failure, so it
// is not a StatusError: the Err is the reason, which the Observer is given with a warning.
type errArtifactNotResolved struct{ Err error }

func (e *errArtifactNotResolved) Error() string { return e.Err.Error() }

func (e *errArtifactNotResolved) Unwrap() error { return e.Err }

func artifactNotResolved(format string, args ...any) error {
	return &errArtifactNotResolved{Err: fmt.Errorf(format, args...)}
}

// artifactResolveRequest is an ArtifactResolve that the identity provider received on the SOAP binding.
type artifactResolveRequest struct {
	IDP           *Provider
	HTTPRequest   *http.Request
	RequestBuffer []byte
	Request       saml.ArtifactResolve
	Now           time.Time

	// requester is the entity ID of the service provider that sent the request, once its signature is verified,
	// and metadata is its metadata.
	requester string
	metadata  *saml.EntityDescriptor

	// signing holds the keys that the answer is signed with. See signingExchange.
	signing *signingExchange
}

// ServeArtifactResolution handles a SAML ArtifactResolve from a service provider on the SOAP binding, at
// ArtifactResolutionURL, and answers on the same connection with a signed ArtifactResponse in a SOAP envelope
// (SAMLCore §3.5, SAMLProf §5). The response contains the message that the artifact was issued for, if the
// artifact was issued by this identity provider with the HTTP-Artifact binding, has not expired, has not been
// resolved before, at any instance that shares the ReplayStore, and was issued for the service provider that
// asks.
//
// The service provider must authenticate itself, as only the service provider that a response was issued to may
// be given it (SAMLProf §4.1.4.4, SAMLBind §3.6.5.2): with an enveloped signature on the ArtifactResolve, from a
// signing key in its metadata, or by the binding, such as with a TLS client certificate, which the
// SOAPRequesterAuthenticator must then accept, as SAMLProf §4.1.4.4 and §5.4.1 allow. The ArtifactResponse is
// signed in turn (SAMLProf §5.4.2). The exchange must also be confidential, so ArtifactResolutionURL must be
// served over TLS.
//
// SAMLCore §3.5.3 and SAMLBind §3.6.6 require that a request which is understood is answered with a Success status
// whether or not it is given the message. So a request whose sender can't be authenticated, that is too old or for
// another destination, or whose artifact is malformed, unknown, expired, already resolved or issued for another service
// provider gets an ArtifactResponse with Success and no message. Nothing in it says which, and the reason is reported
// to the Observer. An artifact is used up by the first authenticated request that names it, even one from another
// service provider than it was issued for, as it is then known to be in the wrong hands (SAMLSec §6.5.3).
//
// A message that is not an ArtifactResolve gets Requester/RequestUnsupported, one that can't be parsed gets Requester,
// one of another version gets VersionMismatch, and a failure to look up the service provider, of the
// SOAPRequesterAuthenticator or of either store gets Responder. A request that is not a POST gets
// StatusMethodNotAllowed, one that is not a SOAP 1.1 envelope gets a Client fault, and a failure to sign or write the
// response gets a Server fault. If ArtifactResolutionURL is not set, or there is no ArtifactStore, the answer is
// StatusNotFound.
//
// Each request is reported to the Observer as one EventArtifactResolve: OutcomeSuccess if it was given the
// message, OutcomeWarning with the reason if it was answered with success and no message, and OutcomeFailure if
// it was answered with an error status.
func (idp *Provider) ServeArtifactResolution(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, saml.EventArtifactResolve, idp.serveArtifactResolution)
}

// ASVS v5.0.0-16.3.2, v5.0.0-16.3.3: refused requests and attempts to bypass a control must be logged; each request
// ends as one event, with the reason if it got no message.
func (idp *Provider) serveArtifactResolution(w http.ResponseWriter, r *http.Request) {
	if !idp.artifactEnabled(samlcore.RequestContext(r)) {
		http.NotFound(w, r)

		return
	}

	soap, ok := idp.receiveSOAPRequest(w, r, saml.EventArtifactResolve)
	if !ok {
		return
	}

	req := &artifactResolveRequest{IDP: idp, HTTPRequest: r, RequestBuffer: soap.Body, Now: idp.now(samlcore.RequestContext(r))}

	// The response answers the request by this ID, if it is valid, when the request gets no further than this.
	req.Request.ID = soap.Message.SelectAttrValue("ID", "")

	var (
		message *etree.Element
		status  = saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}
		event   saml.Event
	)

	if soap.Message.Tag != "ArtifactResolve" || soap.Message.NamespaceURI() != xmlutil.SAMLProtocolNS {
		err := saml.ErrRequestUnsupported.WithDebug("failed to handle artifact resolution request: the message is not an ArtifactResolve")

		status, event = idp.status(r, err, req.state()), req.state().Event(saml.EventArtifactResolve, err)
	} else if resolved, err := req.resolve(); err == nil {
		message, event = resolved, req.state().Event(saml.EventArtifactResolve, nil)
	} else if _, empty := errors.AsType[*errArtifactNotResolved](err); empty {
		event = req.state().Warning(saml.EventArtifactResolve, saml.ErrRequestDenied.WithDebugf("artifact not resolved: %s", err).WithWrap(err))
	} else {
		status, event = idp.status(r, err, req.state()), req.state().Event(saml.EventArtifactResolve, err)
	}

	if err := req.writeResponse(w, status, message); err != nil {
		event = req.state().Event(saml.EventArtifactResolve, saml.ErrServerError.WithDebugf("failed to write artifact response: %s", err).WithWrap(err))

		samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})
	}

	event.SigningKeyID = req.signing.signedWith()

	idp.observe(r, event)
}

// state returns what is established of the request. The requester is established once its signature is verified.
func (req *artifactResolveRequest) state() samlcore.RequestState {
	state := samlcore.RequestState{ServiceProvider: req.requester, Verified: req.requester != "", Respondable: req.requester != ""}

	if samlcore.IsValidAuthnRequestID(req.Request.ID) {
		state.RequestID = req.Request.ID
	}

	if state.ServiceProvider == "" && req.Request.Issuer != nil {
		state.ServiceProvider = req.Request.Issuer.Value
	}

	state.SigningKeyID = req.signing.signedWith()

	return state
}

// resolve validates the request and returns the message of its artifact, which is then used up. The error is an
// *errArtifactNotResolved if the request is to be answered with an empty response, and otherwise a StatusError
// with the status that it is to be answered with: ErrMalformedRequest without its second-level status, which is
// Requester, for a request that could not be understood.
//
// ASVS v5.0.0-16.5.1: an error must not expose security-sensitive detail; the requester is not told why it gets no
// message.
func (req *artifactResolveRequest) resolve() (*etree.Element, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}

	idp, ctx := req.IDP, samlcore.RequestContext(req.HTTPRequest)

	artifact, err := saml.ParseArtifact(strings.TrimSpace(req.Request.Artifact))
	if err != nil {
		return nil, artifactNotResolved("%s sent a malformed artifact: %w", req.requester, err)
	}

	// SAMLBind §3.6.4.2: the SourceID names the issuer, and the EndpointIndex the endpoint to resolve it at.
	if artifact.SourceID != saml.ArtifactSourceID(idp.entityID(ctx)) || artifact.EndpointIndex != artifactResolutionServiceIndex {
		return nil, artifactNotResolved("%s sent an artifact that this identity provider did not issue", req.requester)
	}

	key := idp.artifactKey(ctx, artifact)

	entry, err := idp.storedArtifact(ctx, key)
	if err != nil {
		return nil, saml.ErrServerError.WithDebugf("cannot look up the artifact: %s", err).WithWrap(err)
	}

	// SAMLSec §6.5.4 asks that requests for artifacts which don't exist are noticed, which the log allows.
	if entry == nil {
		return nil, artifactNotResolved("%s sent an artifact that is unknown, expired or already resolved", req.requester)
	}

	// SAMLCore §3.5.3: once an artifact is resolved, any later request with it, by any requester, gets an empty
	// response. The ReplayStore makes that hold between concurrent requests and across instances, which the
	// ArtifactStore is not asked to. Only an authenticated service provider that holds a real artifact gets
	// this far, so nobody else can add to the store.
	//
	// ASVS v5.0.0-15.4.2: a check and the action that depends on it must be one atomic operation; the ReplayStore lets
	// only one of several concurrent requests have the message.
	switch err = idp.serviceProviderReplayStore(ctx, req.requester).Consume(ctx, key, entry.Expires.Add(time.Duration(idp.clockSkew(ctx)))); {
	case errors.Is(err, saml.ErrReplayed):
		return nil, artifactNotResolved("%s sent an artifact that is already resolved: %w", req.requester, err)
	case err != nil:
		return nil, saml.ErrServerError.WithDebugf("cannot check whether the artifact is already resolved: %s", err).WithWrap(err)
	}

	if err = idp.artifactStore(ctx).DeleteArtifact(ctx, key); err != nil {
		idp.observe(req.HTTPRequest, req.state().Warning(saml.EventStore,
			saml.ErrServerError.WithDebugf("failed to delete the message of a resolved artifact: %s", err).WithWrap(err)))
	}

	// SAMLCore §3.5.3, SAMLProf §4.1.4.4 and SAMLSec §6.5.3: only the intended recipient is given the message.
	// The artifact is already used up, as another party having it means it was stolen or misdirected.
	//
	// ASVS v5.0.0-8.2.2: data must only be given to a consumer with permission for it; only the service provider that
	// the artifact was issued for gets the message.
	if entry.ServiceProviderEntityID != req.requester {
		return nil, artifactNotResolved("%s sent an artifact that was issued for %s, which can no longer be resolved",
			req.requester, entry.ServiceProviderEntityID)
	}

	// ASVS v5.0.0-9.2.1: what has a validity time span must only be accepted within it; an artifact is not resolved
	// after it expired.
	if !entry.Expires.After(req.Now) {
		return nil, artifactNotResolved("%s sent an artifact that expired at %s", req.requester, entry.Expires)
	}

	doc := etree.NewDocument()
	if err = doc.ReadFromBytes(entry.Message); err != nil || doc.Root() == nil {
		return nil, saml.ErrServerError.WithDebug("the stored message of the artifact is not XML")
	}

	return doc.Root(), nil
}

// validate parses the ArtifactResolve, authenticates its sender by the enveloped signature or the transport, and
// checks the content that is authenticated. The errors are those of resolve. They don't include anything from the
// request until its sender is authenticated.
func (req *artifactResolveRequest) validate() error {
	// SAMLCore §3.5.3 has a request that is understood answered with success, so one that is not is Requester
	// with no second-level status, and not the RequestDenied of a requester that is refused.
	malformed := saml.ErrMalformedRequest.WithSecondLevel("")

	// This code runs before any authentication, and the cost of the XML parsing below is proportional to the
	// size of the request.
	//
	// ASVS v5.0.0-15.2.2: functionality that is demanding of resources must be limited; a request that is too large is
	// refused before it is parsed.
	if err := samlcore.CheckAuthnRequestSize(req.RequestBuffer); err != nil {
		return malformed.WithDebugError(err)
	}

	// ASVS v5.0.0-1.5.3: parsers of the same data must agree on it; XML that encoding/xml and etree could read
	// differently is refused.
	if err := xmlrv.Validate(req.RequestBuffer); err != nil {
		return malformed.WithDebugError(err)
	}

	if err := xml.Unmarshal(req.RequestBuffer, &req.Request); err != nil {
		return malformed.WithDebugError(err)
	}

	if err := req.checkTrust(); err != nil {
		return malformed.WithDebugError(err)
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(req.RequestBuffer); err != nil || doc.Root() == nil {
		return malformed.WithDebug("request has no root element")
	}

	issuer := req.Request.Issuer.Value

	// SAMLBind §3.6.5.2 and SAMLProf §4.1.4.4: the sender must be authenticated, by a valid signature by a key in
	// its metadata or by the binding. SAMLCore §3.5.3: a requester that can't authenticate itself as the intended
	// recipient gets an empty response.
	//
	// ASVS v5.0.0-13.2.1: communication between backends must be authenticated; the requester is, by its signature or
	// by the SOAPRequesterAuthenticator.
	metadata, verified, err := req.IDP.verifySOAPRequester(req.HTTPRequest, doc.Root(), issuer)
	if err != nil {
		if errors.Is(err, saml.ErrServerError) {
			return err
		}

		return &errArtifactNotResolved{Err: fmt.Errorf("the requester is not authenticated: %s", saml.ToStatusError(err).Debug())}
	}

	req.Request = saml.ArtifactResolve{}
	// ASVS v5.0.0-4.1.5: a signature must protect the message; the request is read again from only the content that the
	// signature covers.
	if err = samlcore.UnmarshalElement(verified, &req.Request); err != nil {
		return malformed.WithDebugError(err)
	}

	if err = req.checkTrust(); err != nil {
		return malformed.WithDebugError(err)
	}

	if req.Request.Issuer.Value != issuer {
		return malformed.WithDebug("signed request has a different issuer")
	}

	req.requester, req.metadata = issuer, metadata

	return req.checkRequestStage()
}

// checkRequestStage makes the checks on the content of the request that its signature covers, once its sender is
// authenticated. A version that is not supported is a StatusError, and anything else an empty response.
func (req *artifactResolveRequest) checkRequestStage() error {
	issuer := req.requester

	if err := samlcore.VersionError(req.Request.Version); err != nil {
		return err
	}

	if err := req.IDP.clockSkew(samlcore.RequestContext(req.HTTPRequest)).CheckIssueInstant("request", req.Request.IssueInstant.Time, req.Now, req.IDP.maxIssueDelay(samlcore.RequestContext(req.HTTPRequest))); err != nil {
		return artifactNotResolved("%s sent a request that is not current: %w", issuer, err)
	}

	// SAMLBind §3.2 doesn't require a Destination on SOAP, but one that is present must be this endpoint.
	if destination := samlcore.UrlString(req.IDP.Config.GetArtifactResolutionURL(samlcore.RequestContext(req.HTTPRequest))); req.Request.Destination != "" && req.Request.Destination != destination {
		return artifactNotResolved("the request of %s has the destination %q, not %q", issuer, samlcore.UntrustedValue(req.Request.Destination), destination)
	}

	return nil
}

// checkTrust makes the checks on the identity of the request that are needed before the service provider can be looked
// up, as LogoutRequest.checkTrust does. SAMLProf §5.4.1 requires the Issuer, and that it is an entity.
func (req *artifactResolveRequest) checkTrust() error {
	if !samlcore.IsValidAuthnRequestID(req.Request.ID) {
		// The value is not included: it is arbitrary text of a request that is not authenticated.
		return errors.New("invalid request ID")
	}

	if req.Request.Issuer == nil || req.Request.Issuer.Value == "" {
		return errors.New("request has no issuer")
	}

	return samlcore.CheckIssuerFormat("request", req.Request.Issuer)
}

// writeResponse answers the request on w with a signed ArtifactResponse of the status in a SOAP envelope, which
// contains message if it is not nil. The response names the identity provider as its Issuer and is signed, which is how
// it authenticates itself to the requester (SAMLProf §5.3.2, §5.4.2), so it is signed whatever the IssuancePolicy has
// signed in the message, with the algorithms that the policy gives for the requester. It has no InResponseTo when the
// ID of the request is not valid.
func (req *artifactResolveRequest) writeResponse(w http.ResponseWriter, status saml.Status, message *etree.Element) error {
	response := &saml.ArtifactResponse{
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: req.Now},
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest)),
		},
		Status: status,
	}

	if samlcore.IsValidAuthnRequestID(req.Request.ID) {
		response.InResponseTo = req.Request.ID
	}

	element := func() (*etree.Element, error) {
		el, err := response.Element()
		if err != nil {
			return nil, err
		}

		if message != nil {
			el.AddChild(message.Copy())
		}

		return el, nil
	}

	signingContext, err := req.IDP.exchangeSigningContext(req.HTTPRequest, req.metadata, exchangeOf(&req.signing))
	if err != nil {
		return err
	}

	el, err := element()
	if err != nil {
		return err
	}

	// ASVS v5.0.0-4.1.5: sensitive messages must have a signature of their own beside TLS; every ArtifactResponse is
	// signed.
	if response.Signature, err = samlcore.SignEnveloped(signingContext, el); err != nil {
		return err
	}

	if el, err = element(); err != nil {
		return err
	}

	return req.IDP.writeTracedSOAPResponse(w, req.HTTPRequest, traceEntityID(req.metadata), el, nil)
}
