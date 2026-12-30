// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"errors"

	"authelia.com/provider/saml"
)

// errNoIDPMetadata is returned for what can't be done without the metadata of the identity provider.
var errNoIDPMetadata = errors.New("samlsp.Store.IDPMetadata is not set")

// errSignatureElementNotPresent is returned by verifySignature, as it is, for an element without a signature.
var errSignatureElementNotPresent = responseFailure(saml.ErrSignatureRequired, errors.New("signature element not present"))

// errVerifierWithoutEntityID is metadata of an identity provider that is trusted for its signature, without saying whose it
// must be.
var errVerifierWithoutEntityID = errors.New("the EntityID of the identity provider must be set with a Verifier")

// errDetachedSignatureNotVerifiable is a signature that the SignatureVerifier isn't able to verify.
var errDetachedSignatureNotVerifiable = errors.New("the SignatureVerifier does not verify the signatures of the HTTP-Redirect and HTTP-POST-SimpleSign bindings, as it is not a DetachedSignatureVerifier")
