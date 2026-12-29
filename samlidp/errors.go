// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"errors"
)

// errNoAssertion is returned when an assertion element or a response is to be made for an AuthnRequest whose Assertion
// is not set, because no AssertionMaker was called for it.
var errNoAssertion = errors.New("the request has no assertion: call MakeAssertion first")

// errNoACSEndpoint is returned when a response is to be made for an AuthnRequest whose ACSEndpoint is not set,
// typically because Validate was not called or failed.
var errNoACSEndpoint = errors.New("the request has no assertion consumer service endpoint: call Validate first")

// errNoArtifactStore is the error of a noArtifactStore.
var errNoArtifactStore = errors.New("the storage has no ArtifactStore")

// errUnreadableKey is the error of an ML-KEM key that can't be read, and of a DEREncodedKeyValue that can't be, as it may
// have been one. It is never passed over for another key, as that could encrypt with less than the service provider
// registered.
//
// ASVS v5.0.0-16.5.3: a failure must not fall open; an unreadable key fails the encryption instead of weakening it.
var errUnreadableKey = errors.New("cannot read a key of the service provider")
