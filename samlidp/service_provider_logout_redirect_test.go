// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlsp"
)

type logoutResponseFixture struct {
	sp      samlsp.Provider
	key     crypto.Signer
	cert    *x509.Certificate
	message string
}

func newLogoutResponseFixture(t *testing.T) *logoutResponseFixture {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)

	sp := *cloneSP(&test.SP)
	spStore(&sp).IDPMetadata = test.IDP.Metadata(context.Background())
	spConfig(&sp).SloURL = mustParseURL("https://sp.example.com/saml2/slo")
	f := &logoutResponseFixture{sp: sp, key: test.Config().SigningKeys[0].Signer, cert: test.Certificate}
	f.setMessage(t, spConfig(&sp).SloURL.String())

	return f
}

func (f *logoutResponseFixture) setMessage(t *testing.T, destination string) {
	t.Helper()
	f.setMessageInResponseTo(t, destination, ` InResponseTo="id-request"`)
}

func (f *logoutResponseFixture) setMessageInResponseTo(t *testing.T, destination, inResponseTo string) {
	t.Helper()
	f.setMessageBody(t, destination, inResponseTo, "<saml:Issuer>"+spStore(&f.sp).IDPMetadata.EntityID+"</saml:Issuer>")
}

func (f *logoutResponseFixture) setMessageBody(t *testing.T, destination, inResponseTo, issuer string) {
	t.Helper()

	body := fmt.Sprintf(`<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-response"%s Version="2.0" IssueInstant="%s" Destination="%s">%s<samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status></samlp:LogoutResponse>`,
		inResponseTo, testNow().UTC().Format(time.RFC3339), destination, issuer, saml.StatusSuccess)

	var compressed bytes.Buffer

	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	f.message = base64.StdEncoding.EncodeToString(compressed.Bytes())
}

func signQuery(t *testing.T, key crypto.Signer, method, message, relayState string) string {
	t.Helper()

	query := "SAMLResponse=" + url.QueryEscape(message)
	if relayState != "" {
		query += "&RelayState=" + url.QueryEscape(relayState)
	}

	query += "&SigAlg=" + url.QueryEscape(method)
	digest := sha256.Sum256([]byte(query))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	if public, ok := key.Public().(*ecdsa.PublicKey); ok {
		var parsed struct{ R, S *big.Int }

		_, err = asn1.Unmarshal(signature, &parsed)
		require.NoError(t, err)

		size := (public.Params().N.BitLen() + 7) / 8
		signature = make([]byte, 2*size)
		parsed.R.FillBytes(signature[:size])
		parsed.S.FillBytes(signature[size:])
	}

	return query + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))
}

func (f *logoutResponseFixture) signed(t *testing.T, relayState string) string { //nolint:unparam // The helper is as it is in the tests of package samlsp, which use all of it.
	t.Helper()
	return signQuery(t, f.key, dsig.RSASHA256SignatureMethod, f.message, relayState)
}

func (f *logoutResponseFixture) validate(rawQuery string) error {
	return f.sp.ValidateLogoutResponseRedirect(context.Background(), &url.URL{RawQuery: rawQuery}, []string{"id-request"})
}

func dsigFingerprintForTest(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)

	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}

	return strings.Join(pairs, ":")
}
