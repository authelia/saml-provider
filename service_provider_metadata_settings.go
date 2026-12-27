// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ServiceProviderSettings is what NewServiceProviderMetadata makes the metadata of a service provider from, for one
// that is registered from settings rather than from metadata that it publishes.
type ServiceProviderSettings struct {
	// EntityID is the entity ID of the service provider: an absolute URI of no more than 1024 characters, without
	// white space (SAMLMeta §2.2.1).
	EntityID string

	// AssertionConsumerServices are the endpoints that responses are sent to, of which there must be at least one
	// (SAMLMeta §2.4.4). Their indexes must differ, and the default is chosen among them as SAMLMeta §2.2.3
	// describes: the first with IsDefault set to true, or else the first without IsDefault set to false.
	AssertionConsumerServices []IndexedEndpoint

	// SingleLogoutServices are the endpoints that the service provider receives logout messages at, if any.
	SingleLogoutServices []Endpoint

	// SigningCertificates are the certificates of the keys that the service provider signs with, each of which is
	// published in a KeyDescriptor with the use "signing". During a rollover there is one for each key.
	SigningCertificates []*x509.Certificate

	// EncryptionCertificates are the certificates of the keys that the identity provider encrypts to, each of which
	// is published in a KeyDescriptor with the use "encryption".
	EncryptionCertificates []*x509.Certificate

	// NameIDFormats are the formats of name identifier that the service provider supports, if it says.
	NameIDFormats []NameIDFormat

	// AuthnRequestsSigned and WantAssertionsSigned are those attributes of the SPSSODescriptor (SAMLMeta §2.4.4).
	// Nil omits the attribute, which means false. AuthnRequestsSigned can only be true with a signing certificate.
	AuthnRequestsSigned  *bool
	WantAssertionsSigned *bool
}

// NewServiceProviderMetadata returns the metadata of a service provider made from settings, with one SPSSODescriptor
// for SAML 2.0 and no validUntil, or an error if settings can't make metadata that a parser would accept: an entity
// ID that is not an absolute URI, no assertion consumer service, an endpoint whose binding is unknown or whose
// location is not an absolute http or https URL, two assertion consumer services with the same index, or a
// certificate that is missing.
//
// The result is not checked against the settings of an identity provider. Like metadata that is parsed, it is
// registered once samlidp.Provider.CheckServiceProviderMetadata accepts it, which refuses a service provider whose
// every HTTP-POST assertion consumer service is insecure unless AllowInsecureServiceProviderEndpoints is set.
//
// ASVS v5.0.0-2.2.1, v5.0.0-2.2.3: input must be validated against its expected structure, and related items must be
// consistent with each other. An index is only used once, and AuthnRequestsSigned needs a certificate to verify the
// requests with.
func NewServiceProviderMetadata(settings ServiceProviderSettings) (*EntityDescriptor, error) {
	if err := checkServiceProviderEntityID(settings.EntityID); err != nil {
		return nil, err
	}

	if len(settings.AssertionConsumerServices) == 0 {
		return nil, errors.New("a service provider must have at least one assertion consumer service")
	}

	descriptor := SPSSODescriptor{
		ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
		NameIDFormats:              append([]NameIDFormat(nil), settings.NameIDFormats...),
		AuthnRequestsSigned:        clonePointer(settings.AuthnRequestsSigned),
		WantAssertionsSigned:       clonePointer(settings.WantAssertionsSigned),
	}

	indexes := map[int]bool{}

	for i, endpoint := range settings.AssertionConsumerServices {
		checked, err := checkIndexedEndpointSettings(endpoint)
		if err != nil {
			return nil, fmt.Errorf("assertion consumer service %d: %w", i, err)
		}

		if indexes[checked.Index] {
			return nil, fmt.Errorf("assertion consumer service %d: the index %d is used by another assertion consumer service", i, checked.Index)
		}

		indexes[checked.Index] = true
		descriptor.AssertionConsumerServices = append(descriptor.AssertionConsumerServices, checked)
	}

	for i, endpoint := range settings.SingleLogoutServices {
		checked, err := checkEndpointSettings(endpoint)
		if err != nil {
			return nil, fmt.Errorf("single logout service %d: %w", i, err)
		}

		descriptor.SingleLogoutServices = append(descriptor.SingleLogoutServices, checked)
	}

	for _, keys := range []struct {
		use          string
		certificates []*x509.Certificate
	}{{"signing", settings.SigningCertificates}, {"encryption", settings.EncryptionCertificates}} {
		for i, certificate := range keys.certificates {
			if certificate == nil || len(certificate.Raw) == 0 {
				return nil, fmt.Errorf("%s certificate %d is missing", keys.use, i)
			}

			descriptor.KeyDescriptors = append(descriptor.KeyDescriptors, KeyDescriptor{
				Use: keys.use,
				KeyInfo: KeyInfo{X509Data: X509Data{X509Certificates: []X509Certificate{
					{Data: base64.StdEncoding.EncodeToString(certificate.Raw)},
				}}},
			})
		}
	}

	if settings.AuthnRequestsSigned != nil && *settings.AuthnRequestsSigned && len(settings.SigningCertificates) == 0 {
		return nil, errors.New("AuthnRequestsSigned is true but there is no signing certificate to verify the requests with")
	}

	return &EntityDescriptor{EntityID: settings.EntityID, SPSSODescriptors: []SPSSODescriptor{descriptor}}, nil
}

// checkServiceProviderEntityID returns an error unless entityID is an absolute URI of no more than 1024 characters
// without white space.
//
// ASVS v5.0.0-2.2.1: input must be validated against its expected structure, which has a maximum length, no white space
// and the form of an absolute URI.
func checkServiceProviderEntityID(entityID string) error {
	switch u, err := url.Parse(entityID); {
	case entityID == "":
		return errors.New("the entity ID is empty")
	case utf8.RuneCountInString(entityID) > maxServiceProviderEntityIDLength:
		return fmt.Errorf("the entity ID is longer than %d characters", maxServiceProviderEntityIDLength)
	case strings.ContainsFunc(entityID, unicode.IsSpace):
		return fmt.Errorf("the entity ID %q contains white space", entityID)
	case err != nil || !u.IsAbs():
		return fmt.Errorf("the entity ID %q is not an absolute URI", entityID)
	default:
		return nil
	}
}

// checkEndpointSettings returns endpoint as checkEndpointLocation leaves it, or an error if its binding is not one
// whose location can be checked, or a location is not an absolute http or https URL.
func checkEndpointSettings(endpoint Endpoint) (Endpoint, error) {
	location, err := checkEndpointSettingsLocation(endpoint.Binding, endpoint.Location)
	if err != nil {
		return Endpoint{}, err
	}

	checked := Endpoint{Binding: endpoint.Binding, Location: location}

	if endpoint.ResponseLocation != "" {
		if checked.ResponseLocation, err = checkEndpointSettingsLocation(endpoint.Binding, endpoint.ResponseLocation); err != nil {
			return Endpoint{}, fmt.Errorf("response location: %w", err)
		}
	}

	return checked, nil
}

// checkIndexedEndpointSettings is checkEndpointSettings for an indexed endpoint, whose index must also be an
// xs:unsignedShort (SAMLMeta §2.2.3).
func checkIndexedEndpointSettings(endpoint IndexedEndpoint) (IndexedEndpoint, error) {
	if endpoint.Index < 0 || endpoint.Index > 65535 {
		return IndexedEndpoint{}, fmt.Errorf("the index %d is not an unsigned short", endpoint.Index)
	}

	checked, err := checkEndpointSettings(Endpoint{Binding: endpoint.Binding, Location: endpoint.Location})
	if err != nil {
		return IndexedEndpoint{}, err
	}

	result := IndexedEndpoint{Binding: checked.Binding, Location: checked.Location, Index: endpoint.Index, IsDefault: clonePointer(endpoint.IsDefault)}

	// A ResponseLocation that is set is checked even when it is empty, which the parser refuses rather than omits.
	if endpoint.ResponseLocation != nil {
		responseLocation, err := checkEndpointSettingsLocation(endpoint.Binding, *endpoint.ResponseLocation)
		if err != nil {
			return IndexedEndpoint{}, fmt.Errorf("response location: %w", err)
		}

		result.ResponseLocation = &responseLocation
	}

	return result, nil
}

// checkEndpointSettingsLocation returns location as checkEndpointLocation leaves it, or an error if checkEndpointLocation
// would refuse it or drop it, as it does for a binding it doesn't know, or if it has no host.
func checkEndpointSettingsLocation(binding, location string) (string, error) {
	checked, err := checkEndpointLocation(binding, location)
	if err != nil {
		return "", err
	}

	if checked == "" {
		return "", fmt.Errorf("the binding %q is not one whose location can be checked", binding)
	}

	if u, err := url.Parse(checked); err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("the location %q has no host", checked)
	}

	return checked, nil
}

// clonePointer returns a pointer to a copy of what p points to, so that the metadata doesn't share it with the settings.
func clonePointer[T any](p *T) *T {
	if p == nil {
		return nil
	}

	return new(*p)
}
