// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// CurrentMetadata returns metadata without the service provider descriptors whose validUntil has
// passed, or nil if the metadata itself has expired or has no descriptor left, SAMLMeta §2.3.2 and
// §2.4.1. A validUntil has passed once it is MaxClockSkew before now, as the clock of whoever published
// the metadata may be behind (SAML2Int SDP-G01). A validUntil that is the zero time is absent.
func (idp *Provider) CurrentMetadata(ctx context.Context, metadata *saml.EntityDescriptor, now time.Time) *saml.EntityDescriptor {
	if metadata == nil {
		return nil
	}

	if idp.clockSkew(ctx).ExpiredAt(metadata.ValidUntil.Time, now) {
		return nil
	}

	current := *metadata

	current.SPSSODescriptors = slices.DeleteFunc(slices.Clone(metadata.SPSSODescriptors), func(descriptor saml.SPSSODescriptor) bool {
		return idp.clockSkew(ctx).ExpiredAt(descriptor.ValidUntil.Time, now)
	})
	if len(current.SPSSODescriptors) == 0 {
		return nil
	}

	return &current
}

// serviceProvider returns the current metadata of the service provider from the ServiceProviderProvider, or an
// error that wraps [os.ErrNotExist] if it has none, if it is that of another entity, or if it has expired, whatever
// the provider does about expiry. A provider may find that of another entity by a lookup which ignores case, for
// example, but entity IDs are compared exactly (SAMLCore §1.3.1), and the assertion would be for an entity that
// didn't ask for it. The error of metadata that has expired also wraps ErrServiceProviderMetadataExpired, as invalid
// metadata must not be used (SAMLMeta §4.3.2, errata E94). A caller that answers with ErrUnknownServiceProvider wraps
// the error, so that the application can tell the two apart.
//
// ASVS v5.0.0-9.1.3: keys that validate a token must come from a trusted source for its issuer; only current metadata
// whose entity ID is exactly the issuer is used.
func (idp *Provider) serviceProvider(r *http.Request, serviceProviderID string) (*saml.EntityDescriptor, error) {
	metadata, err := idp.registeredMetadata(samlcore.RequestContext(r), serviceProviderID)
	if err != nil {
		return nil, err
	}

	if metadata.EntityID != serviceProviderID {
		idp.observe(r, samlcore.RequestState{ServiceProvider: serviceProviderID}.Warning(saml.EventMetadataMismatch,
			saml.ErrUnknownServiceProvider.WithDebugf("the metadata returned for service provider %q is of %q", serviceProviderID, metadata.EntityID)))

		return nil, os.ErrNotExist
	}

	current := idp.CurrentMetadata(samlcore.RequestContext(r), metadata, idp.now(samlcore.RequestContext(r)))
	if current == nil {
		err = &samlcore.ExpiredMetadataError{ServiceProviderID: serviceProviderID}

		idp.observe(r, samlcore.RequestState{ServiceProvider: serviceProviderID}.Warning(saml.EventMetadataExpired,
			saml.ErrUnknownServiceProvider.WithDebugError(err)))

		return nil, err
	}

	return current, nil
}

// registeredMetadata returns the metadata of the service provider or affiliation that the ServiceProviderProvider has
// for the entity ID, or [os.ErrNotExist] if it has none.
func (idp *Provider) registeredMetadata(ctx context.Context, entityID string) (*saml.EntityDescriptor, error) {
	registered, err := idp.Store.GetServiceProvider(ctx, entityID)
	if err != nil {
		return nil, err
	}

	if registered == nil {
		return nil, os.ErrNotExist
	}

	metadata := registered.GetMetadata()
	if metadata == nil {
		return nil, os.ErrNotExist
	}

	if _, ok := registered.(*saml.EntityDescriptor); ok {
		return metadata, nil
	}

	// The metadata belongs to the application, which may share it, so the registration is set on a copy.
	return metadata.WithRegistration(registered), nil
}

// ParseServiceProviderMetadata parses the metadata of a service provider. If data is a group of
// entities, it returns the first entity that has a service provider descriptor, as
// ParseServiceProvidersMetadata does. Metadata from a source that doesn't authenticate it must be verified with
// a MetadataVerifier first, and the XML that it returns parsed.
func ParseServiceProviderMetadata(data []byte) (*saml.EntityDescriptor, error) {
	entities, err := saml.ParseServiceProvidersMetadata(data)
	if err != nil {
		return nil, err
	}

	return entities[0], nil
}

// CheckServiceProviderMetadata returns an error if the metadata of a service provider can't be used to register it: a
// key descriptor has an unrecognized use, the metadata has expired at now, or the identity provider would refuse to
// send a response to every HTTP-POST assertion consumer service that has not expired, as the service could then never
// receive an assertion. See Config.AllowInsecureServiceProviderEndpoints.
//
// ASVS v5.0.0-2.2.1: input must be validated against the expected structure; metadata that is expired or has no usable
// endpoint is refused.
func (idp *Provider) CheckServiceProviderMetadata(ctx context.Context, metadata *saml.EntityDescriptor, now time.Time) error {
	for _, descriptor := range metadata.SPSSODescriptors {
		for _, keyDescriptor := range descriptor.KeyDescriptors {
			switch keyDescriptor.Use {
			case "", "encryption", "signing":
			default:
				return fmt.Errorf("metadata has a key descriptor with an unrecognized use %q", keyDescriptor.Use)
			}
		}
	}

	if len(metadata.SPSSODescriptors) == 0 {
		return errors.New("metadata contained no service provider metadata")
	}

	// Only the descriptors that have not expired are served, so only their endpoints are checked.
	current := idp.CurrentMetadata(ctx, metadata, now)
	if current == nil {
		return errors.New("the metadata has expired")
	}

	var refused error

	for _, descriptor := range current.SPSSODescriptors {
		for _, endpoint := range descriptor.AssertionConsumerServices {
			if endpoint.Binding != saml.HTTPPostBinding && endpoint.Binding != saml.HTTPPostSimpleSignBinding {
				continue
			}

			// ASVS v5.0.0-12.2.1: responses must only be sent over TLS; an http endpoint is refused, as
			// AllowInsecureServiceProviderEndpoints describes.
			if err := idp.CheckServiceProviderEndpoint(ctx, endpoint.Location); err != nil {
				refused = err
				continue
			}

			return nil
		}
	}

	return refused
}
