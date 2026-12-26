// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"encoding/xml"
	"fmt"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// SignMetadata returns metadata as an XML document with an enveloped signature, and gives it the random ID that the
// signature refers to.
func SignMetadata(metadata *saml.EntityDescriptor, signingContext *dsig.SigningContext) ([]byte, error) {
	metadata.ID = fmt.Sprintf("id-%x", RandomBytes(20))

	buf, err := xml.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return nil, err
	}

	doc := etreeutils.NewDocument()
	if err = doc.ReadFromBytes(buf); err != nil {
		return nil, err
	}

	signature, err := SignEnveloped(signingContext, doc.Root())
	if err != nil {
		return nil, err
	}

	// The schema puts the signature before every other child of the EntityDescriptor.
	doc.Root().InsertChildAt(0, signature)

	return doc.WriteToBytes()
}

// MetadataVerifierWithDefaults returns a copy of v with the MaxClockSkew and the Clock if it has none of its own, as v
// belongs to the caller.
func MetadataVerifierWithDefaults(v *saml.MetadataVerifier, maxClockSkew time.Duration, clock saml.Clock) *saml.MetadataVerifier {
	verifier := *v

	if verifier.MaxClockSkew == 0 {
		verifier.MaxClockSkew = maxClockSkew
	}

	if verifier.Clock == nil {
		verifier.Clock = clock
	}

	return &verifier
}
