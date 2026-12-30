// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/x509"
	"errors"
)

// DetachedSignature is the signature of a message on the HTTP-Redirect or the HTTP-POST-SimpleSign binding, which is over
// a string that has the message in it and isn't an XML signature.
type DetachedSignature struct {
	// Signed is what the signature is over (SAMLBind §3.4.4.1 and SimpleSign §2.5).
	Signed []byte

	// Algorithm is the identifier of the signature algorithm, which is one that SignatureMethods allows.
	Algorithm string

	// Value is the signature.
	Value []byte

	// Certificates are those of the identity provider that the signature may be made with.
	Certificates []*x509.Certificate

	verify func() error
}

// Verify verifies the signature as a Provider without a SignatureVerifier does, with the key of one of the Certificates
// that is valid now. It is for a verifier that adds a restriction to that.
func (s *DetachedSignature) Verify() error {
	if s.verify == nil {
		return errors.New("the signature was not given by a service provider")
	}

	return s.verify()
}

// DetachedSignatureVerifier is a SignatureVerifier that also verifies the signatures which are not XML signatures.
type DetachedSignatureVerifier interface {
	SignatureVerifier

	// VerifyDetachedSignature returns an error unless the signature is valid. A message on the HTTP-POST-SimpleSign binding
	// without a RelayState is accepted if its signature is over an empty one, so it may be called for each of the two.
	VerifyDetachedSignature(ctx context.Context, signature *DetachedSignature) error
}
