// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"fmt"
	"os"

	"authelia.com/provider/saml"
)

// ExpiredMetadataError is the error of a service provider whose metadata has expired. It wraps
// ErrServiceProviderMetadataExpired and [os.ErrNotExist], so that a caller which takes the service provider for unknown
// still does.
type ExpiredMetadataError struct {
	ServiceProviderID string
}

// Error returns the message of the error.
func (e *ExpiredMetadataError) Error() string {
	return fmt.Sprintf("the metadata of service provider %q has expired", e.ServiceProviderID)
}

// Unwrap returns the errors that the error is: [saml.ErrServiceProviderMetadataExpired] and [os.ErrNotExist].
func (e *ExpiredMetadataError) Unwrap() []error {
	return []error{saml.ErrServiceProviderMetadataExpired, os.ErrNotExist}
}
