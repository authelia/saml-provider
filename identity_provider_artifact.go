// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/sha1" //nolint:gosec // SAMLBind §3.6.4 makes the SourceID of an artifact the SHA-1 of the entity ID.
	"encoding/base64"
	"encoding/binary"
	"errors"
)

// Artifact is a SAML V2.0 artifact, of type 0x0004 (SAMLBind §3.6.4.2): a reference to a protocol message that
// is passed through the browser in its place with the HTTP-Artifact binding, and exchanged for the message with
// the artifact resolution protocol (SAMLCore §3.5).
type Artifact struct {
	// EndpointIndex is the index of the ArtifactResolutionService of the issuer to resolve the artifact at.
	EndpointIndex uint16

	// SourceID identifies the issuer. It is ArtifactSourceID of its entity ID.
	SourceID [20]byte

	// MessageHandle identifies the message at the issuer. It is random and says nothing about the message.
	MessageHandle [20]byte
}

// ArtifactSourceID returns the SourceID of the artifacts of the entity: the SHA-1 hash of its entity ID
// (SAMLBind §3.6.4).
//
// ASVS v5.0.0-11.4.1: no disallowed hash may be used for any purpose. SHA-1 is a legacy one, which this use needs for
// compatibility: the hash names the issuer, and is not part of a signature, an HMAC, a key derivation or a random
// value.
func ArtifactSourceID(entityID string) [20]byte {
	return sha1.Sum([]byte(entityID)) //nolint:gosec // As above: the specification names the hash, which only identifies the issuer.
}

// String returns the artifact as it is sent in the SAMLart parameter: the base64 of the type code, the endpoint
// index, the SourceID and the MessageHandle (SAMLBind §3.6.4).
func (a Artifact) String() string {
	buf := make([]byte, 0, artifactSize)
	buf = binary.BigEndian.AppendUint16(buf, artifactTypeCode)
	buf = binary.BigEndian.AppendUint16(buf, a.EndpointIndex)
	buf = append(buf, a.SourceID[:]...)
	buf = append(buf, a.MessageHandle[:]...)

	return base64.StdEncoding.EncodeToString(buf)
}

// ParseArtifact parses an artifact of type 0x0004 as it is sent in the SAMLart parameter or an ArtifactResolve.
// Anything else is an error, including an artifact of another type, as artifacts of earlier versions of SAML
// have no place in SAML V2.0 (SAMLBind §3.6.4.2, errata E4).
//
// ASVS v5.0.0-2.2.1: input must be validated against its expected structure. Only 44 bytes of strict base64 with the
// type code 0x0004 are an artifact.
func ParseArtifact(s string) (Artifact, error) {
	var a Artifact

	if len(s) != base64.StdEncoding.EncodedLen(artifactSize) {
		return a, errors.New("the artifact is not 44 bytes of base64")
	}

	buf, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(buf) != artifactSize {
		return a, errors.New("the artifact is not 44 bytes of base64")
	}

	if binary.BigEndian.Uint16(buf) != artifactTypeCode {
		return a, errors.New("the artifact is not of type 0x0004")
	}

	a.EndpointIndex = binary.BigEndian.Uint16(buf[2:])
	copy(a.SourceID[:], buf[4:24])
	copy(a.MessageHandle[:], buf[24:])

	return a, nil
}
