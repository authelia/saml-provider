package samlidp

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"

	"authelia.com/provider/saml"
)

// Service represents a configured SP for whom this IDP provides authentication services.
type Service struct {
	// Name is the name of the service provider.
	Name string

	// Metdata is the XML metadata of the service provider.
	Metadata saml.EntityDescriptor
}

// GetServiceProvider returns the Service Provider metadata for the
// service provider ID, which is typically the service provider's
// metadata URL. If an appropriate service provider cannot be found then
// the returned error must be [os.ErrNotExist]. A registered service comes first, and the ServiceProviderProvider
// of the server is asked for any other.
func (s *Server) GetServiceProvider(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
	s.idpConfigMu.RLock()
	rv, ok := s.serviceProviders[serviceProviderID]
	s.idpConfigMu.RUnlock()

	if ok {
		return rv, nil
	}

	if s.ServiceProviderProvider != nil {
		return s.ServiceProviderProvider.GetServiceProvider(ctx, serviceProviderID)
	}

	return nil, os.ErrNotExist
}

// HandleListServices handles the `GET /services/` request and responds with a JSON formatted list
// of service names.
func (s *Server) HandleListServices(w http.ResponseWriter, r *http.Request) {
	services, err := s.Store.List(r.Context(), "/services/")
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	err = json.NewEncoder(w).Encode(struct {
		Services []string `json:"services"`
	}{Services: services})
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

// HandleGetService handles the `GET /services/:id` request and responds with the service
// metadata in XML format.
func (s *Server) HandleGetService(w http.ResponseWriter, r *http.Request) {
	service := Service{}

	err := s.Store.Get(r.Context(), fmt.Sprintf("/services/%s", r.PathValue("id")), &service)
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	err = xml.NewEncoder(w).Encode(service.Metadata)
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

// HandlePutService handles the `PUT /services/:id` request. It accepts the XML-formatted
// service metadata in the request body and stores it. The request is rejected if the
// entity ID in the metadata is already registered by another service, or if the Server has a
// ServiceProviderMetadataVerifier and the metadata isn't signed by one of its certificates.
func (s *Server) HandlePutService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	service := Service{}

	data, err := io.ReadAll(r.Body)
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		writeBodyError(w, err)

		return
	}

	if s.ServiceProviderMetadataVerifier != nil {
		verifier := *s.ServiceProviderMetadataVerifier
		if verifier.Clock == nil {
			verifier.Clock = s.Config.Clock
		}

		if data, err = verifier.Verify(data); err != nil {
			s.logger.Printf("ERROR: %s", err)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)

			return
		}
	}

	metadata, err := saml.ParseServiceProviderMetadata(data)
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)

		return
	}

	if err := s.IDP.CheckServiceProviderMetadata(r.Context(), metadata, s.now()); err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)

		return
	}

	service.Metadata = *metadata

	s.idpConfigMu.Lock()
	defer s.idpConfigMu.Unlock()

	if _, ok := s.serviceProviders[service.Metadata.EntityID]; ok && s.serviceIDs[service.Metadata.EntityID] != id {
		s.logger.Printf("ERROR: entity ID %q is already registered by another service", service.Metadata.EntityID)
		http.Error(w, http.StatusText(http.StatusConflict), http.StatusConflict)

		return
	}

	// Stop if the previous record cannot be read, because overwriting it would leave its entity ID
	// registered with no record to deregister it from.
	previous := Service{}

	err = s.Store.Get(r.Context(), fmt.Sprintf("/services/%s", id), &previous)
	if err != nil && !errors.Is(err, ErrNotFound) {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	hasPrevious := err == nil

	err = s.Store.Put(r.Context(), fmt.Sprintf("/services/%s", id), &service)
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	if hasPrevious {
		s.deregisterServiceProvider(id, previous.Metadata.EntityID)
	}

	s.serviceProviders[service.Metadata.EntityID] = &service.Metadata
	s.serviceIDs[service.Metadata.EntityID] = id

	w.WriteHeader(http.StatusNoContent)
}

// HandleDeleteService handles the `DELETE /services/:id` request.
func (s *Server) HandleDeleteService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	s.idpConfigMu.Lock()
	defer s.idpConfigMu.Unlock()

	service := Service{}

	err := s.Store.Get(r.Context(), fmt.Sprintf("/services/%s", id), &service)
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	if err := s.Store.Delete(r.Context(), fmt.Sprintf("/services/%s", id)); err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)

		return
	}

	s.deregisterServiceProvider(id, service.Metadata.EntityID)

	w.WriteHeader(http.StatusNoContent)
}

// deregisterServiceProvider removes entityID from the identity provider only
// if it is registered by the service id. The caller must hold idpConfigMu.
func (s *Server) deregisterServiceProvider(id, entityID string) {
	if s.serviceIDs[entityID] != id {
		return
	}

	delete(s.serviceProviders, entityID)
	delete(s.serviceIDs, entityID)
}

// initializeServices reads all the stored services and initializes the underlying
// identity provider to accept them.
func (s *Server) initializeServices(ctx context.Context) error {
	serviceNames, err := s.Store.List(ctx, "/services/")
	if err != nil {
		return err
	}

	slices.Sort(serviceNames)

	for _, serviceName := range serviceNames {
		service := Service{}
		if err := s.Store.Get(ctx, fmt.Sprintf("/services/%s", serviceName), &service); err != nil {
			return err
		}

		s.idpConfigMu.Lock()
		if other, ok := s.serviceIDs[service.Metadata.EntityID]; ok {
			s.idpConfigMu.Unlock()
			return fmt.Errorf("services %q and %q both register entity ID %q: remove one of them from the store", other, serviceName, service.Metadata.EntityID)
		}

		s.serviceProviders[service.Metadata.EntityID] = &service.Metadata
		s.serviceIDs[service.Metadata.EntityID] = serviceName
		s.idpConfigMu.Unlock()
	}

	return nil
}
