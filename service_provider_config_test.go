// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/ed25519"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServiceProviderConfigHasGetterForEachField(t *testing.T) {
	config := reflect.TypeFor[*ServiceProviderConfig]()
	configurator := reflect.TypeFor[ServiceProviderConfigurator]()

	for i := range config.Elem().NumField() {
		field := config.Elem().Field(i)

		t.Run(field.Name, func(t *testing.T) {
			getter, ok := configurator.MethodByName("Get" + field.Name)
			require.True(t, ok)

			assert.Equal(t, field.Type, getter.Type.Out(0))

			value := reflect.New(config.Elem())
			value.Elem().Field(i).Set(testNonZeroValue(t, field.Type))

			actual := value.MethodByName("Get" + field.Name).Call([]reflect.Value{reflect.ValueOf(context.Background())})

			assert.False(t, actual[0].IsZero())
		})
	}

	assert.Equal(t, config.Elem().NumField(), configurator.NumMethod())
}

func TestServiceProviderConfigDependsOnContext(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{
			name:     "ShouldUseSettingsAndIdentityProviderOfFirstTenant",
			have:     "a",
			expected: "https://idp.example.com/a/sso",
		},
		{
			name:     "ShouldUseSettingsAndIdentityProviderOfSecondTenant",
			have:     "b",
			expected: "https://idp.example.com/b/sso",
		},
	}

	test := NewIdentityProviderTest(t, applyKey)
	sp := NewServiceProvider(&spTenantStorage{ServiceProviderStore: spStore(&test.SP)}, &spTenantConfig{ServiceProviderConfig: spConfig(&test.SP)})

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), tenantKey{}, tc.have)

			assert.Equal(t, "https://sp.example.com/"+tc.have, sp.Metadata(ctx).EntityID)
			assert.Equal(t, tc.expected, sp.GetSSOBindingLocation(ctx, HTTPRedirectBinding))

			request, err := sp.MakeAuthenticationRequest(ctx, tc.expected, HTTPRedirectBinding, HTTPPostBinding)
			require.NoError(t, err)

			assert.Equal(t, "https://sp.example.com/"+tc.have, request.Issuer.Value)
			assert.Equal(t, tc.expected, request.Destination)
		})
	}
}

func TestServiceProvidersOfOneStoreShareDefaultReplayStores(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(sp *ServiceProvider) ReplayStore
		expected string
	}{
		{
			name:     "ShouldShareReplayStoreOfAssertions",
			have:     func(sp *ServiceProvider) ReplayStore { return sp.replayStore(context.Background()) },
			expected: "assertion:1",
		},
		{
			name:     "ShouldShareReplayStoreOfArtifacts",
			have:     func(sp *ServiceProvider) ReplayStore { return sp.artifactReplayStore(context.Background()) },
			expected: "artifact:1",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &ServiceProviderStore{}
			one := NewServiceProvider(store, &ServiceProviderConfig{Clock: testClock{}})
			two := NewServiceProvider(store, &ServiceProviderConfig{Clock: testClock{}})
			other := NewServiceProvider(&ServiceProviderStore{}, &ServiceProviderConfig{Clock: testClock{}})
			expires := testNow().Add(time.Minute)

			require.NoError(t, tc.have(one).Consume(context.Background(), tc.expected, expires))
			assert.ErrorIs(t, tc.have(two).Consume(context.Background(), tc.expected, expires), ErrReplayed)
			assert.NoError(t, tc.have(other).Consume(context.Background(), tc.expected, expires))
		})
	}
}

func TestServiceProviderWithoutStoresFailsClosed(t *testing.T) {
	testCases := []struct {
		name string
		have func(sp *ServiceProvider) ReplayStore
	}{
		{
			name: "ShouldRefuseAssertionWithoutReplayStore",
			have: func(sp *ServiceProvider) ReplayStore { return sp.replayStore(context.Background()) },
		},
		{
			name: "ShouldRefuseArtifactWithoutReplayStore",
			have: func(sp *ServiceProvider) ReplayStore { return sp.artifactReplayStore(context.Background()) },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewServiceProvider(spEmptyStorage{ServiceProviderStore: &ServiceProviderStore{}}, &ServiceProviderConfig{Clock: testClock{}})

			err := tc.have(sp).Consume(context.Background(), "id", testNow().Add(time.Minute))
			require.Error(t, err)
			assert.False(t, errors.Is(err, ErrReplayed))
		})
	}
}

func TestServiceProviderStoreUsesMetadataProviderFirst(t *testing.T) {
	static := &EntityDescriptor{EntityID: "https://static.example.com"}
	provided := &EntityDescriptor{EntityID: "https://provided.example.com"}
	errProvider := errors.New("the provider is down")

	testCases := []struct {
		name     string
		have     *ServiceProviderStore
		expected *EntityDescriptor
		err      error
	}{
		{
			name:     "ShouldReturnStaticMetadata",
			have:     &ServiceProviderStore{IDPMetadata: static},
			expected: static,
		},
		{
			name:     "ShouldReturnMetadataOfProvider",
			have:     &ServiceProviderStore{IDPMetadata: static, IDPMetadataProvider: spMetadataProvider{metadata: provided}},
			expected: provided,
		},
		{
			name: "ShouldReturnErrorOfProvider",
			have: &ServiceProviderStore{IDPMetadata: static, IDPMetadataProvider: spMetadataProvider{err: errProvider}},
			err:  errProvider,
		},
		{
			name: "ShouldReturnNoMetadata",
			have: &ServiceProviderStore{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.have.GetIdentityProviderMetadata(context.Background())

			assert.ErrorIs(t, err, tc.err)
			assert.Same(t, tc.expected, actual)
		})
	}
}

type spTenantConfig struct {
	*ServiceProviderConfig
}

func (c *spTenantConfig) GetEntityID(ctx context.Context) string {
	return "https://sp.example.com/" + ctx.Value(tenantKey{}).(string)
}

type spTenantStorage struct {
	*ServiceProviderStore
}

func (s *spTenantStorage) GetIdentityProviderMetadata(ctx context.Context) (*EntityDescriptor, error) {
	tenant := ctx.Value(tenantKey{}).(string)

	return &EntityDescriptor{
		EntityID: "https://idp.example.com/" + tenant,
		IDPSSODescriptors: []IDPSSODescriptor{{
			SingleSignOnServices: []Endpoint{{Binding: HTTPRedirectBinding, Location: "https://idp.example.com/" + tenant + "/sso"}},
		}},
	}, nil
}

type spEmptyStorage struct {
	*ServiceProviderStore
}

func (spEmptyStorage) GetReplayStore(context.Context) ReplayStore { return nil }

func (spEmptyStorage) GetArtifactReplayStore(context.Context) ReplayStore { return nil }

type spMetadataProvider struct {
	metadata *EntityDescriptor
	err      error
}

func (p spMetadataProvider) IdentityProviderMetadata() (*EntityDescriptor, error) {
	return p.metadata, p.err
}

func testNonZeroValue(t *testing.T, typ reflect.Type) reflect.Value {
	t.Helper()

	value := reflect.New(typ).Elem()

	switch typ.Kind() {
	case reflect.Bool:
		value.SetBool(true)
	case reflect.String:
		value.SetString("value")
	case reflect.Int64:
		value.SetInt(1)
	case reflect.Slice:
		value.Set(reflect.MakeSlice(typ, 1, 1))
	case reflect.Pointer:
		value.Set(reflect.New(typ.Elem()))
	case reflect.Func:
		value.Set(reflect.MakeFunc(typ, func([]reflect.Value) []reflect.Value {
			results := make([]reflect.Value, typ.NumOut())
			for i := range results {
				results[i] = reflect.Zero(typ.Out(i))
			}

			return results
		}))
	case reflect.Struct:
		for i := range typ.NumField() {
			if typ.Field(i).IsExported() && typ.Field(i).Type.Kind() == reflect.String {
				value.Field(i).SetString("value")

				return value
			}
		}

		require.Fail(t, "no field to set", typ.String())
	case reflect.Interface:
		for _, candidate := range []any{testClock{}, DefaultAuthnContextEnforcer{}, ed25519.PrivateKey{}, derSignatureVerifier{}} {
			if reflect.TypeOf(candidate).Implements(typ) {
				value.Set(reflect.ValueOf(candidate))

				return value
			}
		}

		require.Fail(t, "no value implements", typ.String())
	default:
		require.Fail(t, "unsupported kind", typ.String())
	}

	return value
}
