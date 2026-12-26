// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestIdentityProviderConfigDependsOnContext(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	idp := New(test.Store(), &tenantConfig{Config: test.Config()})

	for _, tenant := range []string{"a", "b"} {
		ctx := context.WithValue(context.Background(), tenantKey{}, tenant)

		assert.Equal(t, "https://idp.example.com/"+tenant, idp.Metadata(ctx).EntityID)

		w := httptest.NewRecorder()
		idp.ServeMetadata(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/saml/metadata", nil))
		assert.Contains(t, w.Body.String(), `entityID="https://idp.example.com/`+tenant+`"`)
	}
}

func TestIdentityProviderAsksConfigWithContextOfRequest(t *testing.T) {
	test := issuanceTestIDP(t)
	config := &tenantConfig{Config: test.Config()}
	store := &tenantStore{Store: test.Store()}
	idp := New(store, config)
	ctx := context.WithValue(context.Background(), tenantKey{}, "a")

	spStore(&test.SP).IDPMetadata = idp.Metadata(ctx)
	r := replayPostRequest(signedPostBody(t, &test.SP, nil), nil).WithContext(ctx)

	w := httptest.NewRecorder()
	idp.ServeSSO(w, r)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())

	doc, _ := postedResponse(t, w.Body.String())
	assert.Equal(t, "https://idp.example.com/a", doc.Root().FindElement("./Issuer").Text())

	metadata, err := idp.serviceProvider(r, spConfig(&test.SP).MetadataURL.String())
	require.NoError(t, err)

	var tenant any

	config.EncryptionKeyEnforcer = encryptionKeyEnforcerFunc(func(req *AuthnRequest, _ ServiceProviderEncryptionKey) error {
		tenant = req.HTTPRequest.Context().Value(tenantKey{})

		return nil
	})

	_, err = idp.serviceProviderElementEncrypter(ctx, metadata)
	require.NoError(t, err)
	assert.Equal(t, "a", tenant)

	assert.Equal(t, 0, config.missing)
	assert.Equal(t, 0, store.missing)
}

func TestIdentityProvidersOfOneStoreShareDefaultStores(t *testing.T) {
	replayTestClock(t)

	store := &Store{}
	config := &Config{Clock: testClock{}, EntityID: "https://idp.example.com"}
	ctx := context.Background()
	expires := testNow().Add(time.Minute)

	require.NoError(t, New(store, config).checkReplay(ctx, replayKindAuthnRequest, "sp", "id", expires))
	assert.ErrorIs(t, New(store, config).checkReplay(ctx, replayKindAuthnRequest, "sp", "id", expires), saml.ErrReplayed)

	require.NoError(t, New(store, config).artifactStore(ctx).SaveArtifact(ctx, "key", ArtifactEntry{Expires: expires}))

	_, err := New(store, config).artifactStore(ctx).GetArtifact(ctx, "key")
	assert.NoError(t, err)
}

func TestIdentityProviderWithoutStoresFailsClosed(t *testing.T) {
	idp := New(&emptyStorage{Store: &Store{}}, &Config{Clock: testClock{}})
	ctx := context.Background()

	err := idp.checkReplay(ctx, replayKindAuthnRequest, "sp", "id", testNow().Add(time.Minute))
	require.Error(t, err)
	assert.False(t, errors.Is(err, saml.ErrReplayed))

	store := idp.artifactStore(ctx)
	assert.Error(t, store.SaveArtifact(ctx, "key", ArtifactEntry{}))
	assert.Error(t, store.DeleteArtifact(ctx, "key"))

	_, err = store.GetArtifact(ctx, "key")
	require.Error(t, err)
	assert.False(t, errors.Is(err, os.ErrNotExist))
}

func TestIdentityProviderStoreWithoutServiceProviderProvider(t *testing.T) {
	_, err := (&Store{}).GetServiceProvider(context.Background(), "https://sp.example.com")
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRegisteredServiceProviderWithoutMetadataIsUnknown(t *testing.T) {
	testCases := []struct {
		name string
		have saml.RegisteredServiceProvider
	}{
		{name: "Nil", have: nil},
		{name: "NilMetadata", have: &registeredTestServiceProvider{}},
		{name: "NilEntityPointer", have: (*saml.EntityDescriptor)(nil)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := New(&Store{ServiceProviderProvider: &mockServiceProviderProvider{
				GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return tc.have, nil },
			}}, &Config{Clock: testClock{}})

			_, err := idp.serviceProvider(httptest.NewRequest(http.MethodGet, "/", nil), "https://sp.example.com")
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestRegistrationReachesIssuancePolicy(t *testing.T) {
	test := issuanceTestIDP(t)
	registered := registerTestServiceProvider(test)

	var asked []saml.RegisteredServiceProvider

	test.Config().IssuancePolicy = issuancePolicyFunc(func(req IssuanceRequest) (Issuance, error) {
		asked = append(asked, req.ServiceProviderMetadata.Registration())

		return req.Defaults, nil
	})

	issuanceSSO(t, test)

	require.NotEmpty(t, asked)

	for _, sp := range asked {
		assert.Same(t, registered, sp)
	}

	assert.Same(t, registered.metadata, registered.metadata.Registration())
}

func TestDefaultIssuancePolicyUsesRegistration(t *testing.T) {
	test := issuanceTestIDP(t)
	registered := registerTestServiceProvider(test)
	registered.issuance = ServiceProviderIssuance{AssertionLifetime: 7 * time.Minute, AdditionalAudiences: []string{"urn:registered"}}

	metadata := mustGetServiceProvider(t, test)
	assert.Same(t, registered.metadata, metadata)

	metadata, err := test.IDP.serviceProvider(httptest.NewRequest(http.MethodGet, "/", nil), spConfig(&test.SP).MetadataURL.String())
	require.NoError(t, err)

	issuance, err := DefaultIssuancePolicy{}.Issuance(context.Background(), IssuanceRequest{ServiceProviderMetadata: metadata})
	require.NoError(t, err)
	assert.Equal(t, 7*time.Minute, issuance.AssertionLifetime)
	assert.Equal(t, []string{"urn:registered"}, issuance.AdditionalAudiences)

	policy := DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{metadata.EntityID: {AssertionLifetime: time.Minute}}}
	issuance, err = policy.Issuance(context.Background(), IssuanceRequest{ServiceProviderMetadata: metadata})
	require.NoError(t, err)
	assert.Equal(t, time.Minute, issuance.AssertionLifetime)
	assert.Empty(t, issuance.AdditionalAudiences)
}

func TestServiceProviderNameIDFormats(t *testing.T) {
	metadata := &saml.EntityDescriptor{SPSSODescriptors: []saml.SPSSODescriptor{{}}}
	metadata.SPSSODescriptors[0].NameIDFormats = []saml.NameIDFormat{saml.EmailAddressNameIDFormat}

	assert.Equal(t, []string{string(saml.EmailAddressNameIDFormat)}, serviceProviderNameIDFormats(metadata))

	registered := &registeredTestServiceProvider{metadata: metadata}
	metadata = metadata.WithRegistration(registered)
	assert.Equal(t, []string{string(saml.EmailAddressNameIDFormat)}, serviceProviderNameIDFormats(metadata))

	registered.formats = []string{string(saml.PersistentNameIDFormat)}
	assert.Equal(t, []string{string(saml.PersistentNameIDFormat)}, serviceProviderNameIDFormats(metadata))
}

func registerTestServiceProvider(test *IdentityProviderTest) *registeredTestServiceProvider {
	registered := &registeredTestServiceProvider{metadata: test.SP.Metadata(context.Background())}

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return registered, nil },
	}

	return registered
}

type registeredTestServiceProvider struct {
	metadata *saml.EntityDescriptor
	issuance ServiceProviderIssuance
	formats  []string
}

func (sp *registeredTestServiceProvider) GetEntityID() string { return sp.metadata.EntityID }

func (sp *registeredTestServiceProvider) GetMetadata() *saml.EntityDescriptor { return sp.metadata }

func (sp *registeredTestServiceProvider) GetIssuance() ServiceProviderIssuance { return sp.issuance }

func (sp *registeredTestServiceProvider) GetNameIDFormats() []string { return sp.formats }

type tenantKey struct{}

type tenantConfig struct {
	*Config
	tenantCheck
}

type tenantStore struct {
	*Store
	tenantCheck
}

type tenantCheck struct {
	missing int
}

func (c *tenantCheck) check(ctx context.Context) string {
	tenant, ok := ctx.Value(tenantKey{}).(string)
	if !ok {
		c.missing++
	}

	return tenant
}

func (c *tenantConfig) GetEntityID(ctx context.Context) string {
	return "https://idp.example.com/" + c.check(ctx)
}

func (c *tenantConfig) GetSigningKeys(ctx context.Context) []saml.SigningKey {
	c.check(ctx)

	return c.Config.GetSigningKeys(ctx)
}

func (c *tenantConfig) GetClock(ctx context.Context) saml.Clock {
	c.check(ctx)

	return c.Config.GetClock(ctx)
}

func (c *tenantConfig) GetObserver(ctx context.Context) saml.Observer {
	c.check(ctx)

	return c.Config.GetObserver(ctx)
}

func (s *tenantStore) GetReplayStore(ctx context.Context) saml.ReplayStore {
	s.check(ctx)

	return s.Store.GetReplayStore(ctx)
}

func (s *tenantStore) GetServiceProvider(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
	s.check(ctx)

	return s.Store.GetServiceProvider(ctx, serviceProviderID)
}

type emptyStorage struct {
	*Store
}

func (emptyStorage) GetReplayStore(context.Context) saml.ReplayStore { return nil }

func (emptyStorage) GetArtifactStore(context.Context) ArtifactStore { return nil }
