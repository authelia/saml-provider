// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto/elliptic"
	"errors"
	"regexp"
	"time"

	"authelia.com/provider/jose"

	"authelia.com/provider/saml/internal/dsig"
)

var ecdsaTestCurves = []struct {
	name      string
	curve     elliptic.Curve
	algorithm jose.SignatureAlgorithm
	method    string
}{
	{"P-256", elliptic.P256(), jose.ES256, dsig.ECDSASHA256SignatureMethod},
	{"P-384", elliptic.P384(), jose.ES384, dsig.ECDSASHA384SignatureMethod},
	{"P-521", elliptic.P521(), jose.ES512, dsig.ECDSASHA512SignatureMethod},
}

const (
	idp1 = "https://idp1.example.org"
	idp2 = "https://idp2.example.org"

	testLogoutURL = "https://idp.example.org/slo"
)

var testNow = func() time.Time { return time.Now().UTC() }

var hiddenFieldPattern = regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`)

var errTestCodec = errors.New("the codec failed")
