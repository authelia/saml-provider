// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"errors"
	"fmt"
)

// Well-known errors
var (
	ErrNonRSAKey           = fmt.Errorf("Private key was not RSA")
	ErrMissingCertificates = fmt.Errorf("No public certificates provided")
)

var (
	// ErrMissingSignature indicates that the element passed for signature verification has no enveloped signature,
	// or has no ID that one could reference. A signature which references something else is ErrInvalidSignature.
	ErrMissingSignature = errors.New("Missing signature referencing the top-level element")
	ErrInvalidSignature = errors.New("Invalid Signature")
)
