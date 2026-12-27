// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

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

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

// MetadataLoaderOptions are the settings of a metadataLoader, which are those of
// samlidp.ServiceProviderMetadataResolverOptions.
type MetadataLoaderOptions struct {
	Sources            []saml.MetadataSource
	HTTPClient         *http.Client
	Clock              saml.MetadataClock
	Observer           saml.Observer
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration
	RefreshJitter      float64
	FetchTimeout       time.Duration
	MaxSize            int64
	MaxClockSkew       time.Duration
}

// MetadataLoader loads metadata from sources and keeps it fresh, for whoever serves what it loaded: a
// samlidp.ServiceProviderMetadataResolver, a samlidp.ServiceProviderMetadataQuery, which adds a source for each entity
// that is asked for, and a samlsp.IdentityProviderMetadataResolver, whose only source has the metadata of an identity
// provider.
type MetadataLoader struct {
	Sources  []*MetadataLoaderSource
	Client   *http.Client
	Clock    saml.MetadataClock
	Observer saml.Observer

	// minInterval, maxInterval, jitter, timeout and maxSize are those of a source that doesn't have its own.
	minInterval time.Duration
	maxInterval time.Duration
	jitter      float64
	timeout     time.Duration
	maxSize     int64
	Skew        timeutil.Skew

	// accept is the Accept header of a request.
	Accept string

	// ASVS v5.0.0-15.4.1: what several goroutines share has to be accessed safely, so what follows is only used while
	// mu is held.
	mu      sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// MetadataLoaderSource is a source and what was loaded from it. Its MinRefreshInterval, MaxRefreshInterval,
// RefreshJitter, FetchTimeout and MaxSize are those that apply to it, and a RefreshJitter of zero is none.
type MetadataLoaderSource struct {
	saml.MetadataSource

	Name string
	Skew timeutil.Skew

	// parseDocument is used in place of parse if it isn't nil.
	ParseDocument func(data []byte, now time.Time) (*MetadataSnapshot, error)

	// keepExpired keeps a snapshot that has expired, for a caller that decides about that itself.
	KeepExpired bool

	// identityProvider is whether the source has the metadata of an identity provider rather than of service
	// providers.
	IdentityProvider bool

	// snapshot is what is served, or nil.
	//
	// ASVS v5.0.0-15.4.1: what several goroutines share has to be accessed safely, so a snapshot is replaced as a whole
	// and never changed.
	Snapshot atomic.Pointer[MetadataSnapshot]

	// mu is held for a refresh, so that there is one at a time, and guards what follows.
	mu          sync.Mutex
	validators  metadataValidators
	failures    int
	lastAttempt time.Time
	lastSuccess time.Time
	NextRefresh time.Time
	err         error

	// loadedServiceProvider is the entity ID of the service provider of the snapshot that was last loaded, if it had
	// exactly one, which is kept when that snapshot expires and is dropped.
	loadedServiceProvider string
}

// MetadataSnapshot is a document that was loaded. It is never changed.
type MetadataSnapshot struct {
	Entities      map[string]*saml.EntityDescriptor
	ValidUntil    time.Time
	CacheDuration saml.XSDDuration
}

// metadataValidators identify the document that was loaded, to ask for it only if it has changed.
type metadataValidators struct {
	etag         string
	lastModified string
	modTime      time.Time
	size         int64
}

// systemClock is the MetadataClock of the time package.
type systemClock struct{}

// Now returns the time of the system.
func (systemClock) Now() time.Time {
	return timeutil.Now(nil)
}

// NewTimer returns a timer of the time package.
func (systemClock) NewTimer(d time.Duration) saml.MetadataTimer {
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

// NewMetadataLoader returns a loader for the sources of opts, or an error if opts can't be used. It doesn't load
// anything.
func NewMetadataLoader(opts MetadataLoaderOptions) (*MetadataLoader, error) {
	r := &MetadataLoader{
		Client:      opts.HTTPClient,
		Clock:       opts.Clock,
		Observer:    opts.Observer,
		minInterval: opts.MinRefreshInterval,
		maxInterval: opts.MaxRefreshInterval,
		jitter:      opts.RefreshJitter,
		timeout:     opts.FetchTimeout,
		maxSize:     opts.MaxSize,
		Skew:        timeutil.NewSkew(opts.MaxClockSkew),
		Accept:      "application/samlmetadata+xml, application/xml;q=0.9, text/xml;q=0.8",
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

		r.Sources = append(r.Sources, s)
	}

	return r, nil
}

// setDefaults replaces each setting that is zero with its default.
func (r *MetadataLoader) setDefaults() {
	if r.Client == nil {
		// ASVS v5.0.0-12.1.1, v5.0.0-12.3.2: a client has to use a current version of TLS and validate the certificate
		// of the server, which are the defaults of net/http and crypto/tls.
		//
		// DEFAULT MISS ASVS v5.0.0-12.3.1, v5.0.0-15.3.2: a redirect should not be followed unless that is intended,
		// nor lead to an unencrypted protocol, and this client follows one to http. Set HTTPClient with a
		// CheckRedirect.
		r.Client = &http.Client{}
	}

	if r.Clock == nil {
		r.Clock = systemClock{}
	}

	if r.minInterval == 0 {
		r.minInterval = saml.DefaultMetadataMinRefreshInterval
	}

	if r.maxInterval == 0 {
		r.maxInterval = saml.DefaultMetadataMaxRefreshInterval
	}

	switch {
	case r.jitter == 0:
		r.jitter = saml.DefaultMetadataRefreshJitter
	case r.jitter < 0:
		r.jitter = 0
	}

	if r.timeout == 0 {
		r.timeout = saml.DefaultMetadataFetchTimeout
	}

	if r.maxSize == 0 {
		r.maxSize = saml.DefaultMetadataMaxSize
	}
}

// newMetadataSource returns the state of the source at index, or an error if the source can't be used.
func (r *MetadataLoader) newMetadataSource(index int, source saml.MetadataSource, maxClockSkew time.Duration) (*MetadataLoaderSource, error) {
	if (source.URL == "") == (source.File == "") {
		return nil, fmt.Errorf("metadata source %d must have either a URL or a File", index)
	}

	s := &MetadataLoaderSource{MetadataSource: source, Name: metadataSourceName(index, source), Skew: timeutil.NewSkew(maxClockSkew)}

	if source.MaxValidity < 0 {
		return nil, fmt.Errorf("metadata source %s has a negative MaxValidity", s.Name)
	}

	if s.MaxValidity == 0 {
		s.MaxValidity = saml.DefaultMetadataMaxValidity
	}

	if err := r.inheritSettings(s); err != nil {
		return nil, err
	}

	if source.Verifier != nil && len(source.Verifier.Certificates) == 0 {
		return nil, fmt.Errorf("metadata source %s has a Verifier with no certificates", s.Name)
	}

	if source.Verifier != nil {
		s.Verifier = MetadataVerifierWithDefaults(source.Verifier, maxClockSkew, r.Clock)
	}

	if source.URL != "" {
		if err := checkMetadataSourceURL(source, s.Name); err != nil {
			return nil, err
		}
	}

	return s, nil
}

// inheritSettings replaces each of MinRefreshInterval, MaxRefreshInterval, RefreshJitter, FetchTimeout and MaxSize of
// the source that is zero with that of the resolver, and a negative RefreshJitter with zero, or returns an error if
// what applies to the source can't be used.
func (r *MetadataLoader) inheritSettings(s *MetadataLoaderSource) error {
	if s.MinRefreshInterval < 0 || s.MaxRefreshInterval < 0 || s.FetchTimeout < 0 || s.MaxSize < 0 {
		return fmt.Errorf("metadata source %s has a negative MinRefreshInterval, MaxRefreshInterval, FetchTimeout or MaxSize", s.Name)
	}

	if s.RefreshJitter >= 1 {
		return fmt.Errorf("metadata source %s has a RefreshJitter that is not less than 1", s.Name)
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
		return fmt.Errorf("metadata source %s has a MinRefreshInterval longer than its MaxRefreshInterval", s.Name)
	}

	return nil
}

// metadataSourceName returns what the source at index is called in an error and in its status: its file, or its URL
// without the password. A URL that isn't an absolute one is called by its index if a password in it can't be told
// apart.
//
// ASVS v5.0.0-16.2.5: credentials must not be logged, so the password of a URL is masked.
func metadataSourceName(index int, source saml.MetadataSource) string {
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
//
// ASVS v5.0.0-9.1.3: the keys that verify a token have to come from a trusted source, so metadata that isn't signed has
// to be allowed explicitly and have an https URL.
//
// MISS ASVS v5.0.0-12.3.1: every outbound connection has to be encrypted, and an http URL is accepted for metadata that
// is signed. The application has to give an https URL.
func checkMetadataSourceURL(source saml.MetadataSource, name string) error {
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

// Entity returns the metadata of the entity from the first source that has it and has not expired, which it has the
// clock skew after its validUntil, or [os.ErrNotExist]. If only a source whose metadata has expired has it, the error
// also wraps ErrServiceProviderMetadataExpired.
func (r *MetadataLoader) Entity(entityID string) (*saml.EntityDescriptor, error) {
	now := r.Clock.Now()

	err := os.ErrNotExist

	for _, s := range r.Sources {
		snapshot := s.Snapshot.Load()
		if snapshot == nil {
			continue
		}

		metadata, ok := snapshot.Entities[entityID]

		switch {
		case !ok:
			continue
		case r.Skew.ExpiredAt(snapshot.ValidUntil, now):
			err = &ExpiredMetadataError{ServiceProviderID: entityID}
		default:
			return metadata, nil
		}
	}

	return nil, err
}

// Refresh loads every source now, whether or not it is due, and returns when all have answered, as
// samlidp.ServiceProviderMetadataResolver.Refresh describes.
func (r *MetadataLoader) Refresh(ctx context.Context) error {
	errs := make([]error, len(r.Sources))

	var wg sync.WaitGroup

	for i, s := range r.Sources {
		wg.Go(func() {
			errs[i] = r.operate(ctx, s, func(ctx context.Context) error { return r.RefreshSource(ctx, s) })
		})
	}

	wg.Wait()

	return errors.Join(errs...)
}

// Start begins to refresh the sources in the background, as samlidp.ServiceProviderMetadataResolver.Start describes.
func (r *MetadataLoader) Start(ctx context.Context) error {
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

	for _, s := range r.Sources {
		r.wg.Go(func() {
			r.run(ctx, s)
		})
	}

	return nil
}

// Close ends the refreshing that Start began, and waits until it has ended.
func (r *MetadataLoader) Close() error {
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
func (r *MetadataLoader) Status() []saml.MetadataSourceStatus {
	status := make([]saml.MetadataSourceStatus, 0, len(r.Sources))

	for _, s := range r.Sources {
		s.mu.Lock()

		entry := saml.MetadataSourceStatus{
			Source:      s.Name,
			LastAttempt: s.lastAttempt,
			LastSuccess: s.lastSuccess,
			NextRefresh: s.NextRefresh,
			Err:         s.err,
		}

		if snapshot := s.Snapshot.Load(); snapshot != nil {
			entry.Entities = len(snapshot.Entities)
			entry.ValidUntil = snapshot.ValidUntil
		}

		s.mu.Unlock()

		status = append(status, entry)
	}

	return status
}

// run refreshes the source when it is due, until ctx is done.
func (r *MetadataLoader) run(ctx context.Context, s *MetadataLoaderSource) {
	for ctx.Err() == nil {
		// The wait is worked out again when it is over, as a call to Refresh in the meantime moves the time
		// that the source is due.
		if wait := r.untilRefresh(s); wait > 0 {
			timer := r.Clock.NewTimer(wait)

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
//
// ASVS v5.0.0-16.3.4: an unexpected error has to be logged, so a failure that nobody would be returned is given to the
// Observer.
func (r *MetadataLoader) refreshInBackground(ctx context.Context, s *MetadataLoaderSource) {
	serviceProvider := s.serviceProvider()

	_ = r.operate(ctx, s, func(ctx context.Context) error {
		err := r.RefreshSource(ctx, s)
		if err != nil && ctx.Err() == nil {
			// The text of the error has the URL or the file of the source, and what the source answered.
			event := RequestState{ServiceProvider: serviceProvider, Verified: serviceProvider != ""}.Event(saml.EventMetadataRefresh,
				saml.ErrServerError.WithStatusMessage("the metadata of a source could not be refreshed").WithDebugError(err))
			event.MetadataSource = s.Name

			Observe(ctx, r.Observer, r.Clock, event)
		}

		return err
	})
}

// operate does the refresh of the source with the function do, as an operation.
func (r *MetadataLoader) operate(ctx context.Context, s *MetadataLoaderSource, do func(ctx context.Context) error) error {
	return Operate(ctx, r.Observer, saml.Operation{Kind: saml.EventMetadataRefresh, MetadataSource: s.Name}, do)
}

// serviceProvider returns the entity ID of the service provider that the source had when it was last loaded, if it
// had exactly one, as Event.MetadataSource describes, and otherwise an empty string. It is still that once what was
// loaded has expired and is no longer served.
func (s *MetadataLoaderSource) serviceProvider() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.loadedServiceProvider
}

// onlyServiceProvider returns the entity ID of the only service provider of snapshot, or an empty string if it has
// another number of them or the source has the metadata of an identity provider.
func (s *MetadataLoaderSource) onlyServiceProvider(snapshot *MetadataSnapshot) string {
	if s.IdentityProvider || snapshot == nil || len(snapshot.Entities) != 1 {
		return ""
	}

	for entityID := range snapshot.Entities {
		return entityID
	}

	return ""
}

// untilRefresh returns how long it is until the source is due, which is not positive if it is. A source that was
// never tried is due. A refresh always schedules the next one at least the minimum interval ahead.
func (r *MetadataLoader) untilRefresh(s *MetadataLoaderSource) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastAttempt.IsZero() {
		return 0
	}

	return s.NextRefresh.Sub(r.Clock.Now())
}

// RefreshSource loads the source, replaces what it serves if that succeeds, and schedules the next refreshSource.
func (r *MetadataLoader) RefreshSource(ctx context.Context, s *MetadataLoaderSource) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := r.Clock.Now()
	s.lastAttempt = now

	snapshot, validators, err := r.load(ctx, s, now)
	if err != nil {
		s.failures++
		s.err = fmt.Errorf("metadata source %s: %w", s.Name, err)
		s.NextRefresh = now.Add(s.retryInterval(s.failures))

		// ASVS v5.0.0-16.5.2: the application has to keep operating securely when an external resource fails.
		//
		// What was loaded before is served until it expires. Once it has, it is dropped, unless it is to be kept,
		// and so is what would make the next request conditional on it.
		if current := s.Snapshot.Load(); current != nil && r.Skew.ExpiredAt(current.ValidUntil, now) {
			if !s.KeepExpired {
				s.Snapshot.Store(nil)
			}

			s.validators = metadataValidators{}
		}

		return s.err
	}

	s.Snapshot.Store(snapshot)
	s.loadedServiceProvider = s.onlyServiceProvider(snapshot)
	s.validators = validators
	s.failures = 0
	s.err = nil
	s.lastSuccess = now
	s.NextRefresh = now.Add(s.refreshInterval(snapshot, now))

	return nil
}

// load returns the document of the source, which is the one that is served already if the source says that it
// has not changed, and what identifies it.
func (r *MetadataLoader) load(ctx context.Context, s *MetadataLoaderSource, now time.Time) (*MetadataSnapshot, metadataValidators, error) {
	// ASVS v5.0.0-13.2.6: a connection to another service has to follow its documented configuration, here how long it
	// may take.
	ctx, cancel := context.WithTimeout(ctx, s.FetchTimeout)
	defer cancel()

	// A request is only conditional on a document that is still there.
	current := s.Snapshot.Load()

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
		if r.Skew.ExpiredAt(current.ValidUntil, now) {
			return nil, validators, errors.New("metadata has expired, and the source has no newer")
		}

		return current, previous, nil
	}

	parse := s.parse
	if s.ParseDocument != nil {
		parse = s.ParseDocument
	}

	snapshot, err := parse(data, now)

	return snapshot, validators, err
}

// fetchURL returns the document at location, which is no larger than maxSize, and what identifies it, or no document if
// previous still does.
//
// ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: a request must only go to an allowed resource, so the location is one that is
// configured. Only the entity ID that a metadata query asks for is from a message, and it is escaped as one segment of
// the path.
func (r *MetadataLoader) fetchURL(ctx context.Context, location string, maxSize int64, previous metadataValidators) ([]byte, metadataValidators, error) {
	none := metadataValidators{}

	// The location is configured, but for the entity ID of a metadata query, which is escaped as one segment of its
	// path.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, none, err
	}

	req.Header.Set("Accept", r.Accept)

	conditional := previous.etag != "" || previous.lastModified != ""

	if previous.etag != "" {
		req.Header.Set("If-None-Match", previous.etag)
	}

	if previous.lastModified != "" {
		req.Header.Set("If-Modified-Since", previous.lastModified)
	}

	resp, err := r.Client.Do(req)
	if err != nil {
		return nil, none, err
	}

	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotModified && conditional:
		return nil, previous, nil
	case resp.StatusCode == http.StatusNotFound:
		return nil, none, ErrMetadataNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, none, fmt.Errorf("unexpected status %s", resp.Status)
	}

	// ASVS v5.0.0-15.2.2: what a source can make the provider read has to be bounded.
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
func (s *MetadataLoaderSource) parse(data []byte, now time.Time) (*MetadataSnapshot, error) {
	if s.Verifier != nil {
		// ASVS v5.0.0-9.1.3: the keys that verify a token have to come from a trusted source, so the metadata that has
		// them is only used once its own signature is verified.
		//
		// From here on data is the element that the signature covers, and nothing else of what was received
		// is used.
		var err error
		if data, err = s.Verifier.Verify(data); err != nil {
			return nil, err
		}
	}

	snapshot := &MetadataSnapshot{}

	var err error
	if snapshot.ValidUntil, snapshot.CacheDuration, err = MetadataRootValidity(data); err != nil {
		return nil, err
	}

	if err = s.CheckValidUntil(snapshot.ValidUntil, now); err != nil {
		return nil, err
	}

	entities, err := saml.ParseServiceProvidersMetadata(data)
	if err != nil {
		return nil, err
	}

	snapshot.Entities = make(map[string]*saml.EntityDescriptor, len(entities))

	for _, entity := range entities {
		if _, ok := snapshot.Entities[entity.EntityID]; ok {
			continue
		}

		if s.Filter != nil && !s.Filter(entity) {
			continue
		}

		snapshot.Entities[entity.EntityID] = entity
	}

	return snapshot, nil
}

// CheckValidUntil returns an error if the validUntil of the root element is missing, unless the source allows
// that, or has passed, or is further than MaxValidity after now if that is set (SAML2Int SDP-MD03), allowing
// for MaxClockSkew in both directions (SAML2Int SDP-G01).
func (s *MetadataLoaderSource) CheckValidUntil(validUntil, now time.Time) error {
	switch {
	case validUntil.IsZero():
		if s.AllowMissingValidUntil {
			return nil
		}

		return errors.New("metadata has no validUntil")
	case s.Skew.ExpiredAt(validUntil, now):
		return errors.New("metadata has expired")
	case s.MaxValidity > 0 && s.Skew.ValidBeyond(validUntil, now, s.MaxValidity):
		return fmt.Errorf("metadata is valid for longer than %s", s.MaxValidity)
	}

	return nil
}

// MetadataRootValidity returns the validUntil and the cacheDuration of the root element of data, each zero if the
// element doesn't have it. Only an attribute in no namespace counts. A cacheDuration that can't be parsed counts as
// none, as it only decides when to ask again.
func MetadataRootValidity(data []byte) (validUntil time.Time, cacheDuration saml.XSDDuration, err error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))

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
				var value saml.RelaxedTime
				if err = value.UnmarshalText([]byte(attr.Value)); err != nil || value.IsZero() {
					return time.Time{}, "", fmt.Errorf("metadata has an invalid validUntil %q", attr.Value)
				}

				validUntil = value.Time
			case "cacheDuration":
				if value := saml.XSDDuration(attr.Value); value.UnmarshalText([]byte(attr.Value)) == nil {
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
func snapshotCacheLimit(d saml.XSDDuration) (time.Duration, bool) {
	var duration saml.Duration
	if d == "" || duration.UnmarshalText([]byte(d)) != nil {
		return 0, false
	}

	return max(time.Duration(duration), 0), true
}

// refreshInterval returns the time until the next refresh of a document of the source that was loaded, or found not
// to have changed, at now: its cacheDuration (SAMLMeta §2.3.1, and §4.3.1 as changed by errata E94), and no more than
// three quarters of the time until its validUntil, so that a refresh that fails can be tried again before the document
// expires, less the jitter, and within the minimum and the maximum interval of the source.
func (s *MetadataLoaderSource) refreshInterval(snapshot *MetadataSnapshot, now time.Time) time.Duration {
	interval := s.MaxRefreshInterval

	if limit, ok := snapshotCacheLimit(snapshot.CacheDuration); ok {
		interval = min(interval, limit)
	}

	if !snapshot.ValidUntil.IsZero() {
		interval = min(interval, snapshot.ValidUntil.Sub(now)/4*3)
	}

	if s.RefreshJitter > 0 {
		// 53 random bits make a number that is evenly spread over [0, 1).
		random := float64(binary.BigEndian.Uint64(RandomBytes(8))>>11) / (1 << 53)
		interval -= time.Duration(float64(interval) * s.RefreshJitter * random)
	}

	return max(interval, s.MinRefreshInterval)
}

// retryInterval returns the time until the next attempt after a number of failures in a row: the minimum
// interval of the source, doubled for each failure after the first, up to its maximum interval.
//
// ASVS v5.0.0-13.2.6: a connection to another service has to follow a documented retry strategy, which is an
// exponential back-off with a limit.
func (s *MetadataLoaderSource) retryInterval(failures int) time.Duration {
	interval := s.MinRefreshInterval

	for range failures - 1 {
		if interval >= s.MaxRefreshInterval {
			break
		}

		interval *= 2
	}

	return min(interval, s.MaxRefreshInterval)
}
