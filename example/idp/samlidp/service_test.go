package samlidp

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
)

func TestServicesCrud(t *testing.T) {
	test := NewServerTest(t)

	w := httptest.NewRecorder()
	r, _ := http.NewRequest("GET", "https://idp.example.com/services/", nil)
	test.Server.ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "{\"services\":[]}\n", w.Body.String())

	w = httptest.NewRecorder()
	r, _ = http.NewRequest("PUT", "https://idp.example.com/services/sp",
		bytes.NewReader(golden.Get(t, "sp_metadata.xml")))
	test.Server.ServeHTTP(w, r)
	assert.Equal(t, http.StatusNoContent, w.Code)

	w = httptest.NewRecorder()
	r, _ = http.NewRequest("GET", "https://idp.example.com/services/sp", nil)
	test.Server.ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
	golden.Assert(t, w.Body.String(), "sp_metadata.xml")

	w = httptest.NewRecorder()
	r, _ = http.NewRequest("GET", "https://idp.example.com/services/", nil)
	test.Server.ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "{\"services\":[\"sp\"]}\n", w.Body.String())

	assert.Len(t, test.Server.serviceProviders, 2)

	w = httptest.NewRecorder()
	r, _ = http.NewRequest("DELETE", "https://idp.example.com/services/sp", nil)
	test.Server.ServeHTTP(w, r)
	assert.Equal(t, http.StatusNoContent, w.Code)

	w = httptest.NewRecorder()
	r, _ = http.NewRequest("GET", "https://idp.example.com/services/", nil)
	test.Server.ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "{\"services\":[]}\n", w.Body.String())
	assert.Len(t, test.Server.serviceProviders, 1)
}

func TestServiceEntityIDOwnership(t *testing.T) {
	type step struct {
		method   string
		id       string
		entityID string
		code     int
	}

	testCases := []struct {
		name       string
		steps      []step
		registered map[string]string
	}{
		{
			name: "another service cannot take over an entity ID",
			steps: []step{
				{method: http.MethodPut, id: "victim", entityID: "https://victim.example.com/metadata", code: http.StatusNoContent},
				{method: http.MethodPut, id: "attacker", entityID: "https://victim.example.com/metadata", code: http.StatusConflict},
			},
			registered: map[string]string{"https://victim.example.com/metadata": "victim"},
		},
		{
			name: "the owning service can update its metadata",
			steps: []step{
				{method: http.MethodPut, id: "sp", entityID: "https://sp.example.org/metadata", code: http.StatusNoContent},
				{method: http.MethodPut, id: "sp", entityID: "https://sp.example.org/metadata", code: http.StatusNoContent},
			},
			registered: map[string]string{"https://sp.example.org/metadata": "sp"},
		},
		{
			name: "changing the entity ID deregisters the old one",
			steps: []step{
				{method: http.MethodPut, id: "a", entityID: "https://one.example.com/metadata", code: http.StatusNoContent},
				{method: http.MethodPut, id: "a", entityID: "https://two.example.com/metadata", code: http.StatusNoContent},
			},
			registered: map[string]string{"https://one.example.com/metadata": "", "https://two.example.com/metadata": "a"},
		},
		{
			name: "changing the entity ID releases the old one",
			steps: []step{
				{method: http.MethodPut, id: "a", entityID: "https://one.example.com/metadata", code: http.StatusNoContent},
				{method: http.MethodPut, id: "a", entityID: "https://two.example.com/metadata", code: http.StatusNoContent},
				{method: http.MethodPut, id: "b", entityID: "https://one.example.com/metadata", code: http.StatusNoContent},
			},
			registered: map[string]string{"https://one.example.com/metadata": "b", "https://two.example.com/metadata": "a"},
		},
		{
			name: "delete deregisters the entity ID",
			steps: []step{
				{method: http.MethodPut, id: "a", entityID: "https://one.example.com/metadata", code: http.StatusNoContent},
				{method: http.MethodDelete, id: "a", code: http.StatusNoContent},
			},
			registered: map[string]string{"https://one.example.com/metadata": ""},
		},
		{
			name: "delete leaves an entity ID owned by another service",
			steps: []step{
				{method: http.MethodPut, id: "a", entityID: "https://one.example.com/metadata", code: http.StatusNoContent},
				{method: http.MethodPut, id: "a", entityID: "https://two.example.com/metadata", code: http.StatusNoContent},
				{method: http.MethodPut, id: "b", entityID: "https://one.example.com/metadata", code: http.StatusNoContent},
				{method: http.MethodDelete, id: "a", code: http.StatusNoContent},
			},
			registered: map[string]string{"https://one.example.com/metadata": "b", "https://two.example.com/metadata": ""},
		},
		{
			name: "an entity ID registered outside the API cannot be taken over",
			steps: []step{
				{method: http.MethodPut, id: "attacker", entityID: "https://sp.example.com/saml2/metadata", code: http.StatusConflict},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewServerTest(t)

			for _, step := range tc.steps {
				w := httptest.NewRecorder()
				r := httptest.NewRequest(step.method, "https://idp.example.com/services/"+step.id, strings.NewReader(testServiceMetadata(step.entityID, step.id)))
				r.SetPathValue("id", step.id)

				switch step.method {
				case http.MethodPut:
					test.Server.HandlePutService(w, r)
				case http.MethodDelete:
					test.Server.HandleDeleteService(w, r)
				}

				assert.Equal(t, step.code, w.Code, "%s %s", step.method, step.id)
			}

			for entityID, id := range tc.registered {
				metadata, err := test.Server.GetServiceProvider(context.Background(), entityID)
				if id == "" {
					assert.True(t, errors.Is(err, os.ErrNotExist), "%s: got %v", entityID, err)
					continue
				}

				require.NoError(t, err)
				assert.Equal(t, "https://"+id+".example.net/acs", metadata.GetMetadata().SPSSODescriptors[0].AssertionConsumerServices[0].Location)
			}

			metadata, err := test.Server.GetServiceProvider(context.Background(), "https://sp.example.com/saml2/metadata")
			require.NoError(t, err)
			assert.Equal(t, "https://sp.example.com/saml2/acs", metadata.GetMetadata().SPSSODescriptors[0].AssertionConsumerServices[0].Location)
		})
	}
}

func TestNewRejectsDuplicateServiceEntityID(t *testing.T) {
	store := &MemoryStore{}

	for _, id := range []string{"a", "b"} {
		metadata, err := saml.ParseServiceProviderMetadata([]byte(testServiceMetadata("https://one.example.com/metadata", id)))
		require.NoError(t, err)
		require.NoError(t, store.Put(context.Background(), "/services/"+id, &Service{Metadata: *metadata}))
	}

	_, err := New(Options{
		Clock:       testClock{},
		SigningKeys: goldenSigningKeys(t),
		URL:         url.URL{Scheme: "https", Host: "idp.example.com"},
		Store:       store,
	})
	assert.EqualError(t, err, `services "a" and "b" both register entity ID "https://one.example.com/metadata": remove one of them from the store`)
}

func TestNewReportsDuplicateServicesInSortedOrder(t *testing.T) {
	store := &MemoryStore{}

	for _, id := range []string{"a", "b"} {
		metadata, err := saml.ParseServiceProviderMetadata([]byte(testServiceMetadata("https://one.example.com/metadata", id)))
		require.NoError(t, err)
		require.NoError(t, store.Put(context.Background(), "/services/"+id, &Service{Metadata: *metadata}))
	}

	_, err := New(Options{
		Clock:       testClock{},
		SigningKeys: goldenSigningKeys(t),
		URL:         url.URL{Scheme: "https", Host: "idp.example.com"},
		Store:       reversedListStore{store},
	})
	assert.EqualError(t, err, `services "a" and "b" both register entity ID "https://one.example.com/metadata": remove one of them from the store`)
}

func TestPutServiceFailsWhenThePreviousRecordCannotBeRead(t *testing.T) {
	const (
		oldEntityID = "https://old.example.com/metadata"
		newEntityID = "https://new.example.com/metadata"
	)

	test := NewServerTest(t)
	put := func(entityID string) int {
		w := httptest.NewRecorder()
		r, _ := http.NewRequest("PUT", "https://idp.example.com/services/a", strings.NewReader(testServiceMetadata(entityID, "a")))
		test.Server.ServeHTTP(w, r)

		return w.Code
	}
	assert.Equal(t, http.StatusNoContent, put(oldEntityID))

	test.Server.Store = failingGetStore{Store: &test.Store, key: "/services/a"}

	assert.Equal(t, http.StatusInternalServerError, put(newEntityID))

	stored := Service{}
	require.NoError(t, test.Store.Get(context.Background(), "/services/a", &stored))
	assert.Equal(t, oldEntityID, stored.Metadata.EntityID, "the record must not be overwritten")

	_, err := test.Server.GetServiceProvider(context.Background(), oldEntityID)
	assert.NoError(t, err, "the old entity ID stays registered with the unchanged record")
	_, err = test.Server.GetServiceProvider(context.Background(), newEntityID)
	assert.Equal(t, os.ErrNotExist, err, "the new entity ID must not be registered")
}

func TestPutServiceRejectsUnrecognizedKeyUse(t *testing.T) {
	test := NewServerTest(t)
	metadata := func(use string) string {
		return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://use.example.com/metadata">` +
			`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
			`<KeyDescriptor` + use + `/>` +
			`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://use.example.com/acs" index="1"/>` +
			`</SPSSODescriptor></EntityDescriptor>`
	}

	for use, code := range map[string]int{
		` use="both"`:       http.StatusBadRequest,
		` use="Encryption"`: http.StatusBadRequest,
		` use="encryption"`: http.StatusNoContent,
		` use="signing"`:    http.StatusNoContent,
		``:                  http.StatusNoContent,
	} {
		t.Run(use, func(t *testing.T) {
			w := httptest.NewRecorder()
			r, _ := http.NewRequest("PUT", "https://idp.example.com/services/use", strings.NewReader(metadata(use)))
			test.Server.ServeHTTP(w, r)
			assert.Equal(t, code, w.Code)
		})
	}
}

func testServiceMetadata(entityID, id string) string {
	return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entityID + `">` +
		`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://` + id + `.example.net/acs" index="1"/>` +
		`</SPSSODescriptor></EntityDescriptor>`
}

type reversedListStore struct {
	*MemoryStore
}

func (s reversedListStore) List(ctx context.Context, prefix string) ([]string, error) {
	keys, err := s.MemoryStore.List(ctx, prefix)
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))

	return keys, err
}

type failingGetStore struct {
	Store
	key string
}

func (s failingGetStore) Get(_ context.Context, key string, value interface{}) error {
	if key == s.key {
		return errors.New("store unavailable")
	}

	return s.Store.Get(context.Background(), key, value)
}
