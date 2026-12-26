// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/testsaml"
)

func TestSPSignsRedirectLogoutMessagesInTheQuery(t *testing.T) {
	messages := map[string]struct {
		parameter string
		redirect  func(*ServiceProvider) (*url.URL, error)
	}{
		"request": {"SAMLRequest", func(s *ServiceProvider) (*url.URL, error) {
			return s.makeRedirectLogoutRequest(context.Background(), "alice", "relay state&more")
		}},
		"response": {"SAMLResponse", func(s *ServiceProvider) (*url.URL, error) {
			return s.makeRedirectLogoutResponse(context.Background(), "id-request", "relay state&more")
		}},
	}
	decode := func(t *testing.T, parameter string, u *url.URL) []byte {
		t.Helper()

		var (
			decoded []byte
			err     error
		)
		if parameter == "SAMLRequest" {
			decoded, err = testsaml.ParseRedirectRequest(u)
		} else {
			decoded, err = testsaml.ParseRedirectResponse(u)
		}

		require.NoError(t, err)

		return decoded
	}

	for name, tc := range messages {
		t.Run(name+"/rsa", func(t *testing.T) {
			s, test := logoutRedirectSP(t)
			spConfig(&s).SignatureMethod = dsig.RSASHA256SignatureMethod

			u, err := tc.redirect(&s)
			require.NoError(t, err)
			assertRedirectParameterOrder(t, u.RawQuery, tc.parameter, "RelayState", "SigAlg", "Signature")
			assert.Equal(t, "relay state&more", u.Query().Get("RelayState"))
			assert.False(t, strings.Contains(string(decode(t, tc.parameter, u)), "Signature>"))

			signed, signature := signedRedirectQuery(t, u.RawQuery)
			assert.NoError(t, test.Certificate.CheckSignature(x509.SHA256WithRSA, []byte(signed), signature))
		})

		for _, curve := range ecdsaTestCurves {
			t.Run(name+"/"+curve.name, func(t *testing.T) {
				s, _ := logoutRedirectSP(t)
				key, cert := newECDSATestKey(t, curve.curve)
				spConfig(&s).Key, spConfig(&s).Certificate, spConfig(&s).SignatureMethod = key, cert, curve.method

				u, err := tc.redirect(&s)
				require.NoError(t, err)
				assert.Equal(t, curve.method, u.Query().Get("SigAlg"))
				assert.False(t, strings.Contains(string(decode(t, tc.parameter, u)), "Signature>"))

				signed, signature := signedRedirectQuery(t, u.RawQuery)
				size := (curve.curve.Params().N.BitLen() + 7) / 8
				require.Len(t, signature, 2*size)

				hash := curve.newHash.New()
				hash.Write([]byte(signed))

				r := new(big.Int).SetBytes(signature[:size])
				sValue := new(big.Int).SetBytes(signature[size:])
				assert.True(t, ecdsa.Verify(&key.PublicKey, hash.Sum(nil), r, sValue))
			})
		}

		t.Run(name+"/unsigned", func(t *testing.T) {
			s, _ := logoutRedirectSP(t)
			spConfig(&s).Key = nil

			u, err := tc.redirect(&s)
			require.NoError(t, err)
			assertRedirectParameterOrder(t, u.RawQuery, tc.parameter, "RelayState")
		})

		t.Run(name+"/without a signature method", func(t *testing.T) {
			s, test := logoutRedirectSP(t)
			require.Empty(t, spConfig(&s).SignatureMethod)

			u, err := tc.redirect(&s)
			require.NoError(t, err)
			assertRedirectParameterOrder(t, u.RawQuery, tc.parameter, "RelayState", "SigAlg", "Signature")

			signed, signature := signedRedirectQuery(t, u.RawQuery)
			assert.NoError(t, test.Certificate.CheckSignature(x509.SHA512WithRSA, []byte(signed), signature))
		})
	}
}

func TestLogoutRedirectRemovesEmbeddedSignatureWithoutChangingTheMessage(t *testing.T) {
	s, _ := logoutRedirectSP(t)
	spConfig(&s).SignatureMethod = dsig.RSASHA256SignatureMethod

	request, err := s.MakeLogoutRequest(context.Background(), "https://idp.example.com/slo?tenant=a", "alice")
	require.NoError(t, err)
	require.NotNil(t, request.Signature)
	u, err := s.RedirectURL(context.Background(), request, "")
	require.NoError(t, err)
	assert.NotNil(t, request.Signature)
	assertRedirectParameterOrder(t, u.RawQuery, "tenant", "SAMLRequest", "SigAlg", "Signature")
	signed, _ := signedRedirectQuery(t, u.RawQuery)
	assert.True(t, strings.HasPrefix(strings.TrimPrefix(signed, "tenant=a&"), "SAMLRequest="))

	decoded, err := testsaml.ParseRedirectRequest(u)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(decoded), "Signature>"))

	response, err := s.MakeLogoutResponse(context.Background(), "https://idp.example.com/slo", "id-request")
	require.NoError(t, err)
	require.NotNil(t, response.Signature)
	u, err = s.RedirectURL(context.Background(), response, "")
	require.NoError(t, err)
	assert.NotNil(t, response.Signature)

	decoded, err = testsaml.ParseRedirectResponse(u)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(decoded), "Signature>"))
}

func TestSPValidatesRedirectLogoutResponseSignedInTheQuery(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		assert.NoError(t, f.validate(f.signed(t, "")))
	})

	t.Run("with relay state", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		assert.NoError(t, f.validate(f.signed(t, "relay state&more")))
	})

	t.Run("parameters in any order with others ignored", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		pairs := strings.Split(f.signed(t, "relay"), "&")
		assert.NoError(t, f.validate(strings.Join([]string{"extra=1", pairs[3], pairs[2], pairs[1], pairs[0]}, "&")))
	})

	t.Run("through the request", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		req, err := http.NewRequest(http.MethodGet, "https://sp.example.com/saml2/slo?"+f.signed(t, "relay"), nil)
		require.NoError(t, err)
		assert.NoError(t, f.sp.ValidateLogoutResponseRequest(req, []string{"id-request"}))
	})

	t.Run("ecdsa", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		key, cert := newECDSATestKey(t, elliptic.P256())
		certificate := base64.StdEncoding.EncodeToString(cert.Raw)
		spConfig(&f.sp).IDPCertificate = &certificate

		assert.NoError(t, f.validate(signQuery(t, key, dsig.ECDSASHA256SignatureMethod, f.message, "")))
	})

	t.Run("pinned certificate", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		certificate := base64.StdEncoding.EncodeToString(f.cert.Raw)
		spConfig(&f.sp).IDPCertificate = &certificate
		assert.NoError(t, f.validate(f.signed(t, "")))
	})

	t.Run("fields of the message are still checked", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		f.setMessage(t, "https://other.example.com/slo")
		assert.ErrorContains(t, privateError(f.validate(f.signed(t, ""))), "Destination")
	})
}

func TestSPRejectsInvalidRedirectLogoutResponseSignature(t *testing.T) {
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		query  func(*testing.T, *logoutResponseFixture) string
		reason string
	}{
		{"changed relay state", func(t *testing.T, f *logoutResponseFixture) string {
			return strings.Replace(f.signed(t, "relay"), "RelayState=relay", "RelayState=other", 1)
		}, "verifies the signature"},
		{"removed relay state", func(t *testing.T, f *logoutResponseFixture) string {
			return strings.Replace(f.signed(t, "relay"), "&RelayState=relay", "", 1)
		}, "verifies the signature"},
		{"changed message", func(t *testing.T, f *logoutResponseFixture) string {
			query := f.signed(t, "")
			f.setMessage(t, "https://forged.example.com/slo")

			_, rest, _ := strings.Cut(query, "&")

			return "SAMLResponse=" + url.QueryEscape(f.message) + "&" + rest
		}, "verifies the signature"},
		{"signed by another key", func(t *testing.T, f *logoutResponseFixture) string {
			return signQuery(t, otherKey, dsig.RSASHA256SignatureMethod, f.message, "")
		}, "verifies the signature"},
		{"missing signature", func(t *testing.T, f *logoutResponseFixture) string {
			query, _, _ := strings.Cut(f.signed(t, ""), "&Signature=")
			return query
		}, "missing Signature"},
		{"missing algorithm", func(t *testing.T, f *logoutResponseFixture) string {
			pairs := strings.Split(f.signed(t, ""), "&")
			return pairs[0] + "&" + pairs[2]
		}, "missing SigAlg"},
		{"unsupported algorithm", func(t *testing.T, f *logoutResponseFixture) string {
			return strings.Replace(f.signed(t, ""), url.QueryEscape(dsig.RSASHA256SignatureMethod), "none", 1)
		}, "unsupported signature algorithm"},
		{"algorithm for another type of key", func(t *testing.T, f *logoutResponseFixture) string {
			return signQuery(t, f.key, dsig.ECDSASHA256SignatureMethod, f.message, "")
		}, ""},
		{"repeated message", func(t *testing.T, f *logoutResponseFixture) string {
			return "SAMLResponse=forged&" + f.signed(t, "")
		}, "repeated SAMLResponse"},
		{"repeated message with an encoded name", func(t *testing.T, f *logoutResponseFixture) string {
			return "SAML%52esponse=forged&" + f.signed(t, "")
		}, "repeated SAMLResponse"},
		{"malformed signature", func(t *testing.T, f *logoutResponseFixture) string {
			query, _, _ := strings.Cut(f.signed(t, ""), "&Signature=")
			return query + "&Signature=%"
		}, "malformed Signature"},
		{"no signature of either kind", func(_ *testing.T, f *logoutResponseFixture) string {
			return "SAMLResponse=" + url.QueryEscape(f.message)
		}, "signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)
			err := f.validate(tc.query(t, f))
			require.NotNil(t, err)

			if tc.reason != "" {
				assert.ErrorContains(t, privateError(err), tc.reason)
			}
		})
	}

	t.Run("ecdsa der", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		key, cert := newECDSATestKey(t, elliptic.P256())
		certificate := base64.StdEncoding.EncodeToString(cert.Raw)
		spConfig(&f.sp).IDPCertificate = &certificate

		query := "SAMLResponse=" + url.QueryEscape(f.message) + "&SigAlg=" + url.QueryEscape(dsig.ECDSASHA256SignatureMethod)
		h := crypto.SHA256.New()
		h.Write([]byte(query))
		der, err := key.Sign(rand.Reader, h.Sum(nil), crypto.SHA256)
		require.NoError(t, err)
		err = f.validate(query + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(der)))
		require.NotNil(t, err)
	})

	t.Run("expired certificate", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		spConfig(&f.sp).IgnoreSigningCertificateValidityPeriod = false
		spConfig(&f.sp).MaxClockSkew = 100 * 365 * 24 * time.Hour

		setTestNow(t, f.cert.NotAfter.Add(-time.Hour))

		require.NoError(t, f.validate(f.signed(t, "")))

		setTestNow(t, f.cert.NotAfter.Add(time.Hour))

		require.Error(t, f.validate(f.signed(t, "")))
	})

	t.Run("repeated message through the request", func(t *testing.T) {
		f := newLogoutResponseFixture(t)
		req, err := http.NewRequest(http.MethodGet, "https://sp.example.com/saml2/slo?SAML%52esponse=forged&"+f.signed(t, ""), nil)
		require.NoError(t, err)
		require.True(t, f.sp.ValidateLogoutResponseRequest(req, []string{"id-request"}) != nil)
	})
}

func TestSPValidatesRedirectLogoutResponseWithFingerprint(t *testing.T) {
	f := newLogoutResponseFixture(t)
	sum := dsigFingerprintForTest(f.cert)
	algorithm := "http://www.w3.org/2001/04/xmlenc#sha256"
	spConfig(&f.sp).IDPCertificateFingerprint = &sum
	spConfig(&f.sp).IDPCertificateFingerprintAlgorithm = &algorithm
	assert.NoError(t, f.validate(f.signed(t, "")))

	other := strings.Repeat("00", 32)
	spConfig(&f.sp).IDPCertificateFingerprint = &other
	require.True(t, f.validate(f.signed(t, "")) != nil)
}

func TestSPStillAcceptsEmbeddedSignatureOnRedirectLogoutResponse(t *testing.T) {
	f := newLogoutResponseFixture(t)
	idp := ServiceProvider{Store: &ServiceProviderStore{}, Config: &ServiceProviderConfig{Clock: testClock{}, Key: f.key, Certificate: f.cert, SignatureMethod: dsig.RSASHA256SignatureMethod}}
	spConfig(&idp).EntityID = spStore(&f.sp).IDPMetadata.EntityID
	spStore(&idp).IDPMetadata = spStore(&f.sp).IDPMetadata

	response, err := idp.MakeLogoutResponse(context.Background(), spConfig(&f.sp).SloURL.String(), "id-request")
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(response.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	var compressed bytes.Buffer

	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write(body)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	assert.NoError(t, f.validate("SAMLResponse="+url.QueryEscape(base64.StdEncoding.EncodeToString(compressed.Bytes()))))
}

func TestLogoutResponseRedirectRoundTrip(t *testing.T) {
	f := newLogoutResponseFixture(t)
	sender := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: spStore(&f.sp).IDPMetadata,
	}, Config: &ServiceProviderConfig{
		Clock:           testClock{},
		EntityID:        spStore(&f.sp).IDPMetadata.EntityID,
		Key:             f.key,
		Certificate:     f.cert,
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	}}
	response, err := sender.MakeLogoutResponse(context.Background(), spConfig(&f.sp).SloURL.String(), "id-request")
	require.NoError(t, err)
	u, err := sender.RedirectURL(context.Background(), response, "relay state&more")
	require.NoError(t, err)

	assert.NoError(t, f.sp.ValidateLogoutResponseRedirect(context.Background(), u, []string{"id-request"}))

	u.RawQuery = strings.Replace(u.RawQuery, "RelayState=relay", "RelayState=other", 1)
	require.True(t, f.sp.ValidateLogoutResponseRedirect(context.Background(), u, []string{"id-request"}) != nil)
}

func logoutRedirectSP(t *testing.T) (ServiceProvider, *ServiceProviderTest) {
	t.Helper()
	test := NewServiceProviderTest(t)
	s := ServiceProvider{Store: &ServiceProviderStore{
		IDPMetadata: &EntityDescriptor{},
	}, Config: &ServiceProviderConfig{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
	}}
	require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(&s).IDPMetadata))

	return s, test
}

func assertRedirectParameterOrder(t *testing.T, rawQuery string, keys ...string) {
	t.Helper()

	pairs := strings.Split(rawQuery, "&")

	got := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		key, _, _ := strings.Cut(pair, "=")
		got = append(got, key)
	}

	assert.Equal(t, keys, got)
}

type logoutResponseFixture struct {
	sp      ServiceProvider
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

func (f *logoutResponseFixture) setMessageWithoutIssuer(t *testing.T) {
	t.Helper()
	f.setMessageBody(t, spConfig(&f.sp).SloURL.String(), ` InResponseTo="id-request"`, "")
}

func (f *logoutResponseFixture) setMessageBody(t *testing.T, destination, inResponseTo, issuer string) {
	t.Helper()

	body := fmt.Sprintf(`<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-response"%s Version="2.0" IssueInstant="%s" Destination="%s">%s<samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status></samlp:LogoutResponse>`,
		inResponseTo, testNow().UTC().Format(time.RFC3339), destination, issuer, StatusSuccess)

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

func (f *logoutResponseFixture) signed(t *testing.T, relayState string) string {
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
