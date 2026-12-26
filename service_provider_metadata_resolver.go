// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"authelia.com/provider/saml/internal/timeutil"
)

// MetadataSource is where a ServiceProviderMetadataResolver loads metadata from: a URL or a file, which holds an
// EntityDescriptor, or an EntitiesDescriptor such as the aggregate of a federation.
type MetadataSource struct {
	// URL is the http or https URL of the metadata. Either it or File is set.
	URL string

	// File is the path of a file that holds the metadata.
	File string

	// Verifier verifies the signature on the root element of the metadata, and only the element that the
	// signature covers is used. A URL must have one, unless AllowUnsigned is set. A file may have one, for a
	// file that comes from somewhere else, and is otherwise trusted as the configuration is.
	Verifier *MetadataVerifier

	// AllowUnsigned lets a URL be used without a Verifier. The URL must be https, as the certificate of the
	// server is then all that authenticates the metadata (SAML2Int SDP-MD02): whoever can answer for that
	// host, or issue a certificate for it that the HTTPClient trusts, decides which keys are trusted.
	AllowUnsigned bool

	// MaxValidity is how far in the future the validUntil of the root element may be. Metadata that is valid for
	// longer is refused (SAML2Int SDP-MD03). Zero means DefaultMetadataMaxValidity. MaxClockSkew is allowed on
	// top of it, as the clock of the publisher may be ahead (SAML2Int SDP-G01), so a publisher that issues
	// metadata for exactly MaxValidity is not refused.
	MaxValidity time.Duration

	// AllowMissingValidUntil accepts metadata whose root element has no validUntil, which SAML2Int SDP-MD03
	// requires to be refused and which is refused by default, from a URL and from a file. It is for the
	// metadata of a single service provider that is maintained by hand. Such metadata never expires: a key in
	// it is trusted until a refresh succeeds that no longer has it. A validUntil that is there must still not
	// have passed, and be no further ahead than MaxValidity, allowing for MaxClockSkew.
	AllowMissingValidUntil bool

	// Filter, when it isn't nil, is called for each service provider in the metadata, and one that it returns
	// false for is not served. The aggregate of a federation names every service provider in it.
	Filter func(metadata *EntityDescriptor) bool

	// MinRefreshInterval, MaxRefreshInterval, RefreshJitter, FetchTimeout and MaxSize are those of
	// ServiceProviderMetadataResolverOptions for this source alone, so that the aggregate of a federation can be
	// larger, and be asked for less often, than the metadata of a single service provider in the same resolver.
	// Zero means the value of the resolver. A negative RefreshJitter means none, also if the resolver has one. The
	// interval still follows the cacheDuration and the validUntil of the metadata within these bounds (SAMLMeta
	// §2.3.1, and §4.3.1 as changed by errata E94).
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration
	RefreshJitter      float64
	FetchTimeout       time.Duration
	MaxSize            int64
}

// ServiceProviderMetadataResolverOptions are the settings of a ServiceProviderMetadataResolver.
type ServiceProviderMetadataResolverOptions struct {
	// Sources are where the metadata comes from. A service provider that more than one source has is served
	// from the first that has it and has not expired.
	Sources []MetadataSource

	// HTTPClient makes the requests. If it is nil, a client with no settings of its own is used. Redirects
	// are followed as it decides.
	HTTPClient *http.Client

	// Clock gives the time and the timers. If it is nil, they are those of the system. A Verifier whose Clock is nil
	// uses this one.
	Clock MetadataClock

	// Observer is told of each refresh in the background that fails, as an EventMetadataRefresh. If it is nil
	// the failure is logged with [slog.Default].
	Observer Observer

	// MinRefreshInterval and MaxRefreshInterval bound the time between two requests to a source. The metadata
	// is refreshed when its cacheDuration has passed, and before its validUntil, within these. Zero means
	// DefaultMetadataMinRefreshInterval and DefaultMetadataMaxRefreshInterval. These, RefreshJitter, FetchTimeout
	// and MaxSize apply to each source that doesn't have its own.
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration

	// RefreshJitter is the largest part of the time until a refresh that is taken off it at random, so that
	// identity providers which start together don't all ask at once. Zero means DefaultMetadataRefreshJitter,
	// and a negative value means none.
	RefreshJitter float64

	// FetchTimeout is the time a source has to answer in full. Zero means DefaultMetadataFetchTimeout.
	FetchTimeout time.Duration

	// MaxSize is the size in bytes of the largest document that is read. Zero means DefaultMetadataMaxSize.
	MaxSize int64

	// MaxClockSkew is how far the clock of a publisher may be behind or ahead, which is allowed for wherever a
	// validUntil is checked (SAML2Int SDP-G01). Zero means three minutes, and a negative value means none. A
	// Verifier whose MaxClockSkew is zero uses this one.
	MaxClockSkew time.Duration
}

// MetadataSourceStatus is the state of a source of a ServiceProviderMetadataResolver.
type MetadataSourceStatus struct {
	// Source is the URL or the file.
	Source string

	// Entities is the number of service providers that were loaded, whether or not they have expired since.
	Entities int

	// ValidUntil is the validUntil of the metadata that was loaded, or zero if it has none.
	ValidUntil time.Time

	// LastAttempt and LastSuccess are when the source was last asked, and when that last succeeded.
	LastAttempt time.Time
	LastSuccess time.Time

	// NextRefresh is when a resolver that was started asks again.
	NextRefresh time.Time

	// Err is why the last attempt failed, or nil if it didn't.
	Err error
}

// ServiceProviderMetadataResolver is a ServiceProviderProvider which loads the metadata of service providers from
// URLs and files, and keeps it fresh. For each source it verifies the signature of the metadata, refuses metadata
// that doesn't expire or expires too late (SAML2Int SDP-MD03), and asks again when the cacheDuration of the
// metadata has passed and before its validUntil. When a refresh fails, what was loaded last is served until
// MaxClockSkew after its validUntil (SAML2Int SDP-G01). It is safe for concurrent use.
//
// Refresh loads every source once. Start refreshes them in the background, until Close.
type ServiceProviderMetadataResolver struct {
	// loader has the settings and the sources, and loads them.
	loader *metadataLoader
}

// metadataLoaderOptions are the settings of a metadataLoader, which are those of ServiceProviderMetadataResolverOptions.
type metadataLoaderOptions struct {
	Sources            []MetadataSource
	HTTPClient         *http.Client
	Clock              MetadataClock
	Observer           Observer
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration
	RefreshJitter      float64
	FetchTimeout       time.Duration
	MaxSize            int64
	MaxClockSkew       time.Duration
}

// metadataLoader loads metadata from sources and keeps it fresh, for whoever serves what it loaded: a
// ServiceProviderMetadataResolver, a ServiceProviderMetadataQuery, which adds a source for each entity that is asked for,
// and an IdentityProviderMetadataResolver, whose only source has the metadata of an identity provider.
type metadataLoader struct {
	sources  []*metadataLoaderSource
	client   *http.Client
	clock    MetadataClock
	observer Observer

	// minInterval, maxInterval, jitter, timeout and maxSize are those of a source that doesn't have its own.
	minInterval time.Duration
	maxInterval time.Duration
	jitter      float64
	timeout     time.Duration
	maxSize     int64
	skew        timeutil.Skew

	// accept is the Accept header of a request.
	accept string

	mu      sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// metadataLoaderSource is a source and what was loaded from it. Its MinRefreshInterval, MaxRefreshInterval, RefreshJitter,
// FetchTimeout and MaxSize are those that apply to it, and a RefreshJitter of zero is none.
type metadataLoaderSource struct {
	MetadataSource

	name string
	skew timeutil.Skew

	// parseDocument is used in place of parse if it isn't nil.
	parseDocument func(data []byte, now time.Time) (*metadataSnapshot, error)

	// keepExpired keeps a snapshot that has expired, for a caller that decides about that itself.
	keepExpired bool

	// identityProvider is whether the source has the metadata of an identity provider rather than of service
	// providers.
	identityProvider bool

	// snapshot is what is served, or nil.
	snapshot atomic.Pointer[metadataSnapshot]

	// mu is held for a refresh, so that there is one at a time, and guards what follows.
	mu          sync.Mutex
	validators  metadataValidators
	failures    int
	lastAttempt time.Time
	lastSuccess time.Time
	nextRefresh time.Time
	err         error

	// loadedServiceProvider is the entity ID of the service provider of the snapshot that was last loaded, if it had
	// exactly one, which is kept when that snapshot expires and is dropped.
	loadedServiceProvider string
}

// metadataSnapshot is a document that was loaded. It is never changed.
type metadataSnapshot struct {
	entities      map[string]*EntityDescriptor
	validUntil    time.Time
	cacheDuration XSDDuration
}

// metadataValidators identify the document that was loaded, to ask for it only if it has changed.
type metadataValidators struct {
	etag         string
	lastModified string
	modTime      time.Time
	size         int64
}

// MetadataClock gives a ServiceProviderMetadataResolver the time and the timers that wait for each refresh.
type MetadataClock interface {
	// Now returns the time.
	Now() time.Time

	// NewTimer returns a timer which sends the time on its channel once d has passed.
	NewTimer(d time.Duration) MetadataTimer
}

// MetadataTimer is a timer of a MetadataClock.
type MetadataTimer interface {
	// Chan returns the channel the time is sent on when the timer fires.
	Chan() <-chan time.Time

	// Stop prevents the timer from firing. It returns false if the timer had already fired or been stopped.
	Stop() bool
}

// systemClock is the MetadataClock of the time package.
type systemClock struct{}

// Now returns the time of the system.
func (systemClock) Now() time.Time {
	return timeutil.Now(nil)
}

// NewTimer returns a timer of the time package.
func (systemClock) NewTimer(d time.Duration) MetadataTimer {
	return realTimer{time.NewTimer(d)}
}

// realTimer is a MetadataTimer of the time package.
type realTimer struct {
	*time.Timer
}

// Chan returns the channel of the timer.
func (t realTimer) Chan() <-chan time.Time {
	return t.C
}

// NewServiceProviderMetadataResolver returns a resolver for the sources of opts, or an error if opts can't be
// used. It doesn't load anything: call Refresh to load the sources once, and Start to keep them fresh.
func NewServiceProviderMetadataResolver(opts ServiceProviderMetadataResolverOptions) (*ServiceProviderMetadataResolver, error) {
	loader, err := newMetadataLoader(metadataLoaderOptions(opts))
	if err != nil {
		return nil, err
	}

	return &ServiceProviderMetadataResolver{loader: loader}, nil
}

// GetServiceProvider returns the metadata of the service provider from the first source that has it and has not
// expired, which it has MaxClockSkew after its validUntil, or [os.ErrNotExist]. If only a source whose metadata has
// expired has it, which is invalid and must not be used (SAMLMeta §4.3.2, errata E94), the error also wraps
// ErrServiceProviderMetadataExpired. The metadata is shared with every other caller and must not be changed.
func (r *ServiceProviderMetadataResolver) GetServiceProvider(_ context.Context, serviceProviderID string) (RegisteredServiceProvider, error) {
	metadata, err := r.loader.entity(serviceProviderID)
	if err != nil {
		return nil, err
	}

	return metadata, nil
}

// Refresh loads every source now, whether or not it is due, and returns when all have answered. The error names
// each source that failed; the others were loaded, and what a failed source had before is still served until it
// expires. It can be used before Start to wait for the first load and to decide what to do if it fails, and
// without Start by an application that has a schedule of its own. The Observer is told of each as an operation, whose result
// has the error, and is given no event.
func (r *ServiceProviderMetadataResolver) Refresh(ctx context.Context) error {
	return r.loader.Refresh(ctx)
}

// Start begins to refresh the sources in the background, each when it is due, and a source that was never loaded
// at once. It returns without waiting for them. The refreshing ends when ctx is done or Close is called. It is an
// error to start a resolver twice, or after Close.
func (r *ServiceProviderMetadataResolver) Start(ctx context.Context) error {
	return r.loader.Start(ctx)
}

// Close ends the refreshing that Start began, including a request that is being made, and waits until it has
// ended. What was loaded is still served until it expires. Close can be called more than once, and always returns
// nil.
func (r *ServiceProviderMetadataResolver) Close() error {
	return r.loader.Close()
}

// Status returns the state of each source, in the order of the sources.
func (r *ServiceProviderMetadataResolver) Status() []MetadataSourceStatus {
	return r.loader.Status()
}

// newMetadataLoader returns a loader for the sources of opts, or an error if opts can't be used. It doesn't load
// anything.
func newMetadataLoader(opts metadataLoaderOptions) (*metadataLoader, error) {
	r := &metadataLoader{
		client:      opts.HTTPClient,
		clock:       opts.Clock,
		observer:    opts.Observer,
		minInterval: opts.MinRefreshInterval,
		maxInterval: opts.MaxRefreshInterval,
		jitter:      opts.RefreshJitter,
		timeout:     opts.FetchTimeout,
		maxSize:     opts.MaxSize,
		skew:        timeutil.NewSkew(opts.MaxClockSkew),
		accept:      "application/samlmetadata+xml, application/xml;q=0.9, text/xml;q=0.8",
	}

	if r.minInterval < 0 || r.maxInterval < 0 || r.timeout < 0 || r.maxSize < 0 {
		return nil, errors.New("MinRefreshInterval, MaxRefreshInterval, FetchTimeout and MaxSize must not be negative")
	}

	r.setDefaults()

	if r.minInterval > r.maxInterval {
		return nil, errors.New("MinRefreshInterval is longer than MaxRefreshInterval")
	}

	if r.jitter >= 1 {
		return nil, errors.New("RefreshJitter must be less than 1")
	}

	if len(opts.Sources) == 0 {
		return nil, errors.New("no metadata sources")
	}

	for i, source := range opts.Sources {
		s, err := r.newMetadataSource(i, source, opts.MaxClockSkew)
		if err != nil {
			return nil, err
		}

		r.sources = append(r.sources, s)
	}

	return r, nil
}

// setDefaults replaces each setting that is zero with its default.
func (r *metadataLoader) setDefaults() {
	if r.client == nil {
		r.client = &http.Client{}
	}

	if r.clock == nil {
		r.clock = systemClock{}
	}

	if r.minInterval == 0 {
		r.minInterval = DefaultMetadataMinRefreshInterval
	}

	if r.maxInterval == 0 {
		r.maxInterval = DefaultMetadataMaxRefreshInterval
	}

	switch {
	case r.jitter == 0:
		r.jitter = DefaultMetadataRefreshJitter
	case r.jitter < 0:
		r.jitter = 0
	}

	if r.timeout == 0 {
		r.timeout = DefaultMetadataFetchTimeout
	}

	if r.maxSize == 0 {
		r.maxSize = DefaultMetadataMaxSize
	}
}

// newMetadataSource returns the state of the source at index, or an error if the source can't be used.
func (r *metadataLoader) newMetadataSource(index int, source MetadataSource, maxClockSkew time.Duration) (*metadataLoaderSource, error) {
	if (source.URL == "") == (source.File == "") {
		return nil, fmt.Errorf("metadata source %d must have either a URL or a File", index)
	}

	s := &metadataLoaderSource{MetadataSource: source, name: metadataSourceName(index, source), skew: timeutil.NewSkew(maxClockSkew)}

	if source.MaxValidity < 0 {
		return nil, fmt.Errorf("metadata source %s has a negative MaxValidity", s.name)
	}

	if s.MaxValidity == 0 {
		s.MaxValidity = DefaultMetadataMaxValidity
	}

	if err := r.inheritSettings(s); err != nil {
		return nil, err
	}

	if source.Verifier != nil && len(source.Verifier.Certificates) == 0 {
		return nil, fmt.Errorf("metadata source %s has a Verifier with no certificates", s.name)
	}

	if source.Verifier != nil {
		s.Verifier = metadataVerifierWithDefaults(source.Verifier, maxClockSkew, r.clock)
	}

	if source.URL != "" {
		if err := checkMetadataSourceURL(source, s.name); err != nil {
			return nil, err
		}
	}

	return s, nil
}

// inheritSettings replaces each of MinRefreshInterval, MaxRefreshInterval, RefreshJitter, FetchTimeout and MaxSize of
// the source that is zero with that of the resolver, and a negative RefreshJitter with zero, or returns an error if
// what applies to the source can't be used.
func (r *metadataLoader) inheritSettings(s *metadataLoaderSource) error {
	if s.MinRefreshInterval < 0 || s.MaxRefreshInterval < 0 || s.FetchTimeout < 0 || s.MaxSize < 0 {
		return fmt.Errorf("metadata source %s has a negative MinRefreshInterval, MaxRefreshInterval, FetchTimeout or MaxSize", s.name)
	}

	if s.RefreshJitter >= 1 {
		return fmt.Errorf("metadata source %s has a RefreshJitter that is not less than 1", s.name)
	}

	if s.MinRefreshInterval == 0 {
		s.MinRefreshInterval = r.minInterval
	}

	if s.MaxRefreshInterval == 0 {
		s.MaxRefreshInterval = r.maxInterval
	}

	switch {
	case s.RefreshJitter == 0:
		s.RefreshJitter = r.jitter
	case s.RefreshJitter < 0:
		s.RefreshJitter = 0
	}

	if s.FetchTimeout == 0 {
		s.FetchTimeout = r.timeout
	}

	if s.MaxSize == 0 {
		s.MaxSize = r.maxSize
	}

	if s.MinRefreshInterval > s.MaxRefreshInterval {
		return fmt.Errorf("metadata source %s has a MinRefreshInterval longer than its MaxRefreshInterval", s.name)
	}

	return nil
}

// metadataSourceName returns what the source at index is called in an error and in its status: its file, or its URL
// without the password. A URL that isn't an absolute one is called by its index if a password in it can't be told apart.
func metadataSourceName(index int, source MetadataSource) string {
	if source.URL == "" {
		return source.File
	}

	location, err := url.Parse(source.URL)
	if err != nil || location.Opaque != "" {
		return strconv.Itoa(index)
	}

	return location.Redacted()
}

// checkMetadataSourceURL returns an error unless the URL of the source is an http or https URL, and the source
// either has a verifier, or allows unsigned metadata and is an https URL.
func checkMetadataSourceURL(source MetadataSource, name string) error {
	location, err := url.Parse(source.URL)
	if err != nil || (location.Scheme != "http" && location.Scheme != "https") || location.Host == "" {
		return fmt.Errorf("metadata source %s must be an absolute http or https URL", name)
	}

	switch {
	case source.Verifier != nil && source.AllowUnsigned:
		return fmt.Errorf("metadata source %s has both a Verifier and AllowUnsigned", name)
	case source.Verifier == nil && !source.AllowUnsigned:
		return fmt.Errorf("metadata source %s must have a Verifier, or set AllowUnsigned", name)
	case source.Verifier == nil && location.Scheme != "https":
		// SAML2Int SDP-MD02: a signature, or the certificate of the server.
		return fmt.Errorf("metadata source %s must be an https URL to be used without a signature", name)
	}

	return nil
}

// entity returns the metadata of the entity from the first source that has it and has not expired, which it has the
// clock skew after its validUntil, or [os.ErrNotExist]. If only a source whose metadata has expired has it, the error
// also wraps ErrServiceProviderMetadataExpired.
func (r *metadataLoader) entity(entityID string) (*EntityDescriptor, error) {
	now := r.clock.Now()

	err := os.ErrNotExist

	for _, s := range r.sources {
		snapshot := s.snapshot.Load()
		if snapshot == nil {
			continue
		}

		metadata, ok := snapshot.entities[entityID]

		switch {
		case !ok:
			continue
		case r.skew.ExpiredAt(snapshot.validUntil, now):
			err = &expiredMetadataError{serviceProviderID: entityID}
		default:
			return metadata, nil
		}
	}

	return nil, err
}

// Refresh loads every source now, whether or not it is due, and returns when all have answered, as
// ServiceProviderMetadataResolver.Refresh describes.
func (r *metadataLoader) Refresh(ctx context.Context) error {
	errs := make([]error, len(r.sources))

	var wg sync.WaitGroup

	for i, s := range r.sources {
		wg.Go(func() {
			errs[i] = r.operate(ctx, s, func(ctx context.Context) error { return r.refreshSource(ctx, s) })
		})
	}

	wg.Wait()

	return errors.Join(errs...)
}

// Start begins to refresh the sources in the background, as ServiceProviderMetadataResolver.Start describes.
func (r *metadataLoader) Start(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch {
	case r.closed:
		return errors.New("the metadata resolver is closed")
	case r.started:
		return errors.New("the metadata resolver is already started")
	}

	r.started = true

	ctx, r.cancel = context.WithCancel(ctx)

	for _, s := range r.sources {
		r.wg.Go(func() {
			r.run(ctx, s)
		})
	}

	return nil
}

// Close ends the refreshing that Start began, and waits until it has ended.
func (r *metadataLoader) Close() error {
	r.mu.Lock()

	r.closed = true

	if r.cancel != nil {
		r.cancel()
	}

	r.mu.Unlock()

	r.wg.Wait()

	return nil
}

// Status returns the state of each source, in the order of the sources.
func (r *metadataLoader) Status() []MetadataSourceStatus {
	status := make([]MetadataSourceStatus, 0, len(r.sources))

	for _, s := range r.sources {
		s.mu.Lock()

		entry := MetadataSourceStatus{
			Source:      s.name,
			LastAttempt: s.lastAttempt,
			LastSuccess: s.lastSuccess,
			NextRefresh: s.nextRefresh,
			Err:         s.err,
		}

		if snapshot := s.snapshot.Load(); snapshot != nil {
			entry.Entities = len(snapshot.entities)
			entry.ValidUntil = snapshot.validUntil
		}

		s.mu.Unlock()

		status = append(status, entry)
	}

	return status
}

// run refreshes the source when it is due, until ctx is done.
func (r *metadataLoader) run(ctx context.Context, s *metadataLoaderSource) {
	for ctx.Err() == nil {
		// The wait is worked out again when it is over, as a call to Refresh in the meantime moves the time
		// that the source is due.
		if wait := r.untilRefresh(s); wait > 0 {
			timer := r.clock.NewTimer(wait)

			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.Chan():
			}

			continue
		}

		r.refreshInBackground(ctx, s)
	}
}

// refreshInBackground refreshes the source, and gives a failure to the Observer, as there is nobody to return it to.
func (r *metadataLoader) refreshInBackground(ctx context.Context, s *metadataLoaderSource) {
	serviceProvider := s.serviceProvider()

	_ = r.operate(ctx, s, func(ctx context.Context) error {
		err := r.refreshSource(ctx, s)
		if err != nil && ctx.Err() == nil {
			// The text of the error has the URL or the file of the source, and what the source answered.
			event := requestState{serviceProvider: serviceProvider, verified: serviceProvider != ""}.event(EventMetadataRefresh,
				ErrServerError.WithStatusMessage("the metadata of a source could not be refreshed").WithDebugError(err))
			event.MetadataSource = s.name

			observe(ctx, r.observer, r.clock, event)
		}

		return err
	})
}

// operate does the refresh of the source with the function do, as an operation.
func (r *metadataLoader) operate(ctx context.Context, s *metadataLoaderSource, do func(ctx context.Context) error) error {
	return operate(ctx, r.observer, Operation{Kind: EventMetadataRefresh, MetadataSource: s.name}, do)
}

// serviceProvider returns the entity ID of the service provider that the source had when it was last loaded, if it
// had exactly one, as Event.MetadataSource describes, and otherwise an empty string. It is still that once what was
// loaded has expired and is no longer served.
func (s *metadataLoaderSource) serviceProvider() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.loadedServiceProvider
}

// onlyServiceProvider returns the entity ID of the only service provider of snapshot, or an empty string if it has
// another number of them or the source has the metadata of an identity provider.
func (s *metadataLoaderSource) onlyServiceProvider(snapshot *metadataSnapshot) string {
	if s.identityProvider || snapshot == nil || len(snapshot.entities) != 1 {
		return ""
	}

	for entityID := range snapshot.entities {
		return entityID
	}

	return ""
}

// untilRefresh returns how long it is until the source is due, which is not positive if it is. A source that was
// never tried is due. A refresh always schedules the next one at least the minimum interval ahead.
func (r *metadataLoader) untilRefresh(s *metadataLoaderSource) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastAttempt.IsZero() {
		return 0
	}

	return s.nextRefresh.Sub(r.clock.Now())
}

// refreshSource loads the source, replaces what it serves if that succeeds, and schedules the next refreshSource.
func (r *metadataLoader) refreshSource(ctx context.Context, s *metadataLoaderSource) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := r.clock.Now()
	s.lastAttempt = now

	snapshot, validators, err := r.load(ctx, s, now)
	if err != nil {
		s.failures++
		s.err = fmt.Errorf("metadata source %s: %w", s.name, err)
		s.nextRefresh = now.Add(s.retryInterval(s.failures))

		// What was loaded before is served until it expires. Once it has, it is dropped, unless it is to be kept,
		// and so is what would make the next request conditional on it.
		if current := s.snapshot.Load(); current != nil && r.skew.ExpiredAt(current.validUntil, now) {
			if !s.keepExpired {
				s.snapshot.Store(nil)
			}

			s.validators = metadataValidators{}
		}

		return s.err
	}

	s.snapshot.Store(snapshot)
	s.loadedServiceProvider = s.onlyServiceProvider(snapshot)
	s.validators = validators
	s.failures = 0
	s.err = nil
	s.lastSuccess = now
	s.nextRefresh = now.Add(s.refreshInterval(snapshot, now))

	return nil
}

// load returns the document of the source, which is the one that is served already if the source says that it
// has not changed, and what identifies it.
func (r *metadataLoader) load(ctx context.Context, s *metadataLoaderSource, now time.Time) (*metadataSnapshot, metadataValidators, error) {
	ctx, cancel := context.WithTimeout(ctx, s.FetchTimeout)
	defer cancel()

	// A request is only conditional on a document that is still there.
	current := s.snapshot.Load()

	previous := s.validators
	if current == nil {
		previous = metadataValidators{}
	}

	var (
		data       []byte
		validators metadataValidators
		err        error
	)

	if s.URL != "" {
		data, validators, err = r.fetchURL(ctx, s.URL, s.MaxSize, previous)
	} else {
		data, validators, err = readMetadataFile(s.File, s.MaxSize, previous)
	}

	if err != nil {
		return nil, validators, err
	}

	if data == nil {
		// Not modified. That doesn't make the document valid for any longer than it says.
		if r.skew.ExpiredAt(current.validUntil, now) {
			return nil, validators, errors.New("metadata has expired, and the source has no newer")
		}

		return current, previous, nil
	}

	parse := s.parse
	if s.parseDocument != nil {
		parse = s.parseDocument
	}

	snapshot, err := parse(data, now)

	return snapshot, validators, err
}

// fetchURL returns the document at location, which is no larger than maxSize, and what identifies it, or no document if
// previous still does.
func (r *metadataLoader) fetchURL(ctx context.Context, location string, maxSize int64, previous metadataValidators) ([]byte, metadataValidators, error) {
	none := metadataValidators{}

	// The location is configured, but for the entity ID of a metadata query, which is escaped as one segment of its path.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, none, err
	}

	req.Header.Set("Accept", r.accept)

	conditional := previous.etag != "" || previous.lastModified != ""

	if previous.etag != "" {
		req.Header.Set("If-None-Match", previous.etag)
	}

	if previous.lastModified != "" {
		req.Header.Set("If-Modified-Since", previous.lastModified)
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, none, err
	}

	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotModified && conditional:
		return nil, previous, nil
	case resp.StatusCode == http.StatusNotFound:
		return nil, none, errMetadataNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, none, fmt.Errorf("unexpected status %s", resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, none, err
	}

	if int64(len(data)) > maxSize {
		return nil, none, fmt.Errorf("metadata is larger than %d bytes", maxSize)
	}

	return data, metadataValidators{etag: resp.Header.Get("ETag"), lastModified: resp.Header.Get("Last-Modified")}, nil
}

// readMetadataFile returns the content of the file, which is no larger than maxSize, and what identifies it, or no
// content if previous still does.
func readMetadataFile(path string, maxSize int64, previous metadataValidators) ([]byte, metadataValidators, error) {
	none := metadataValidators{}

	// The path is the File of a source, which is configured.
	file, err := os.Open(path)
	if err != nil {
		return nil, none, err
	}

	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, none, err
	}

	if info.Size() > maxSize {
		return nil, none, fmt.Errorf("metadata is larger than %d bytes", maxSize)
	}

	validators := metadataValidators{modTime: info.ModTime(), size: info.Size()}
	if !previous.modTime.IsZero() && validators == previous {
		return nil, previous, nil
	}

	// The limit is applied again, as the file may have grown.
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, none, err
	}

	if int64(len(data)) > maxSize {
		return nil, none, fmt.Errorf("metadata is larger than %d bytes", maxSize)
	}

	return data, validators, nil
}

// parse verifies the signature of the document if the source has a verifier, checks the validity of what the
// signature covers, and returns the service providers in it.
func (s *metadataLoaderSource) parse(data []byte, now time.Time) (*metadataSnapshot, error) {
	if s.Verifier != nil {
		// From here on data is the element that the signature covers, and nothing else of what was received
		// is used.
		var err error
		if data, err = s.Verifier.Verify(data); err != nil {
			return nil, err
		}
	}

	snapshot := &metadataSnapshot{}

	var err error
	if snapshot.validUntil, snapshot.cacheDuration, err = metadataRootValidity(data); err != nil {
		return nil, err
	}

	if err = s.checkValidUntil(snapshot.validUntil, now); err != nil {
		return nil, err
	}

	entities, err := ParseServiceProvidersMetadata(data)
	if err != nil {
		return nil, err
	}

	snapshot.entities = make(map[string]*EntityDescriptor, len(entities))

	for _, entity := range entities {
		if _, ok := snapshot.entities[entity.EntityID]; ok {
			continue
		}

		if s.Filter != nil && !s.Filter(entity) {
			continue
		}

		snapshot.entities[entity.EntityID] = entity
	}

	return snapshot, nil
}

// checkValidUntil returns an error if the validUntil of the root element is missing, unless the source allows
// that, or has passed, or is further than MaxValidity after now if that is set (SAML2Int SDP-MD03), allowing
// for MaxClockSkew in both directions (SAML2Int SDP-G01).
func (s *metadataLoaderSource) checkValidUntil(validUntil, now time.Time) error {
	switch {
	case validUntil.IsZero():
		if s.AllowMissingValidUntil {
			return nil
		}

		return errors.New("metadata has no validUntil")
	case s.skew.ExpiredAt(validUntil, now):
		return errors.New("metadata has expired")
	case s.MaxValidity > 0 && s.skew.ValidBeyond(validUntil, now, s.MaxValidity):
		return fmt.Errorf("metadata is valid for longer than %s", s.MaxValidity)
	}

	return nil
}

// metadataRootValidity returns the validUntil and the cacheDuration of the root element of data, each zero if the
// element doesn't have it. Only an attribute in no namespace counts. A cacheDuration that can't be parsed counts as
// none, as it only decides when to ask again.
func metadataRootValidity(data []byte) (validUntil time.Time, cacheDuration XSDDuration, err error) {
	decoder := xml.NewDecoder(bytes.NewReader(data)) //nolint:gosec // G709: limited in size, and only the attributes of the root are read.

	for {
		token, err := decoder.Token()
		if err != nil {
			return time.Time{}, "", err
		}

		root, ok := token.(xml.StartElement)
		if !ok {
			continue
		}

		for _, attr := range root.Attr {
			if attr.Name.Space != "" {
				continue
			}

			switch attr.Name.Local {
			case "validUntil":
				var value RelaxedTime
				if err = value.UnmarshalText([]byte(attr.Value)); err != nil || value.IsZero() {
					return time.Time{}, "", fmt.Errorf("metadata has an invalid validUntil %q", attr.Value)
				}

				validUntil = value.Time
			case "cacheDuration":
				if value := XSDDuration(attr.Value); value.UnmarshalText([]byte(attr.Value)) == nil {
					cacheDuration = value
				}
			}
		}

		return validUntil, cacheDuration, nil
	}
}

// snapshotCacheLimit returns how long a snapshot with the cacheDuration d is kept before its source is asked again, and
// false if d states no limit, as it is absent or isn't an xsd:duration. A cacheDuration of zero is one (SAMLMeta
// §4.3.1), and one that is negative is taken as zero.
func snapshotCacheLimit(d XSDDuration) (time.Duration, bool) {
	var duration Duration
	if d == "" || duration.UnmarshalText([]byte(d)) != nil {
		return 0, false
	}

	return max(time.Duration(duration), 0), true
}

// refreshInterval returns the time until the next refresh of a document of the source that was loaded, or found not
// to have changed, at now: its cacheDuration (SAMLMeta §2.3.1, and §4.3.1 as changed by errata E94), and no more than
// three quarters of the time until its validUntil, so that a refresh that fails can be tried again before the document
// expires, less the jitter, and within the minimum and the maximum interval of the source.
func (s *metadataLoaderSource) refreshInterval(snapshot *metadataSnapshot, now time.Time) time.Duration {
	interval := s.MaxRefreshInterval

	if limit, ok := snapshotCacheLimit(snapshot.cacheDuration); ok {
		interval = min(interval, limit)
	}

	if !snapshot.validUntil.IsZero() {
		interval = min(interval, snapshot.validUntil.Sub(now)/4*3)
	}

	if s.RefreshJitter > 0 {
		// 53 random bits make a number that is evenly spread over [0, 1).
		random := float64(binary.BigEndian.Uint64(randomBytes(8))>>11) / (1 << 53)
		interval -= time.Duration(float64(interval) * s.RefreshJitter * random)
	}

	return max(interval, s.MinRefreshInterval)
}

// retryInterval returns the time until the next attempt after a number of failures in a row: the minimum
// interval of the source, doubled for each failure after the first, up to its maximum interval.
func (s *metadataLoaderSource) retryInterval(failures int) time.Duration {
	interval := s.MinRefreshInterval

	for range failures - 1 {
		if interval >= s.MaxRefreshInterval {
			break
		}

		interval *= 2
	}

	return min(interval, s.MaxRefreshInterval)
}

var (
	_ ServiceProviderProvider = (*ServiceProviderMetadataResolver)(nil)
)
