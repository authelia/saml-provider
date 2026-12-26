// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestEnvelopedSignatureMethods(t *testing.T) {
	for path, verify := range envelopedSignaturePaths {
		for _, tc := range signatureMethodCases {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				err := verify(t, func(*Provider) {}, tc.signature, tc.digest)
				if tc.sha1 {
					assert.Contains(t, errorText(err), "is not allowed")
					assert.ErrorContains(t, err, "signature")
				} else {
					assert.NoError(t, err)
				}
			})

			t.Run(path+"/"+tc.name+"/WithSHA1Allowed", func(t *testing.T) {
				assert.NoError(t, verify(t, allowSHA1, tc.signature, tc.digest))
			})
		}

		t.Run(path+"/OnlyTheListedMethodsAreAccepted", func(t *testing.T) {
			err := verify(t, func(idp *Provider) {
				idpConfig(idp).SignatureMethods = []string{dsig.RSASHA512SignatureMethod}
			}, dsig.RSASHA256SignatureMethod, dsig.SHA256DigestMethod)
			assert.Contains(t, errorText(err), "is not allowed")

			err = verify(t, func(idp *Provider) {
				idpConfig(idp).DigestMethods = []string{dsig.SHA512DigestMethod}
			}, dsig.RSASHA256SignatureMethod, dsig.SHA256DigestMethod)
			assert.Contains(t, errorText(err), "is not allowed")
		})
	}
}

func TestEnvelopedSignatureRefusesSHA1DigestOfAnotherReference(t *testing.T) {
	test := signatureTestIDP(t)

	request, err := unsignedSP(test).MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	sign := func(mutate func(*etree.Element)) []byte {
		return elementBytes(t, signElementWithMethods(t, request.Element(), spConfig(&test.SP).Key, spConfig(&test.SP).Certificate,
			dsig.RSASHA256SignatureMethod, dsig.SHA256DigestMethod, mutate))
	}

	otherReference := func(digestMethod string) func(*etree.Element) {
		return func(signedInfo *etree.Element) {
			reference := signedInfo.FindElement("./Reference").Copy()
			reference.CreateAttr("URI", "#other")
			reference.FindElement("./DigestMethod").CreateAttr("Algorithm", digestMethod)
			signedInfo.AddChild(reference)
		}
	}

	assert.NoError(t, validatePost(t, test, sign(nil)))
	assert.Contains(t, errorText(validatePost(t, test, sign(otherReference(dsig.SHA256DigestMethod)))), "exactly one Reference")
	assert.Contains(t, errorText(validatePost(t, test, sign(otherReference(dsig.SHA1DigestMethod)))), "is not allowed")
}

func TestRedirectSignatureMethods(t *testing.T) {
	testCases := []struct {
		name string
		have func(t *testing.T, configure func(*Provider), signature string) error
	}{
		{name: "AuthnRequest", have: func(t *testing.T, configure func(*Provider), signature string) error {
			test := signatureTestIDP(t)
			configure(&test.IDP)
			spConfig(&test.SP).SignatureMethod = signature
			spConfig(&test.SP).SendUnsignedAuthnRequests = false

			return validateURL(t, test, signedRedirectURL(t, test).String())
		}},
		{name: "LogoutRequest", have: func(t *testing.T, configure func(*Provider), signature string) error {
			test, _ := logoutTestIDP(t)
			configure(&test.IDP)
			spConfig(&test.SP).SignatureMethod = signature
			spConfig(&test.SP).SendUnsignedAuthnRequests = false

			r, _ := redirectLogoutRequest(t, &test.SP, nil)

			req, err := NewLogoutRequest(&test.IDP, r)
			require.NoError(t, err)

			return req.Validate()
		}},
		{name: "LogoutResponse", have: func(t *testing.T, configure func(*Provider), signature string) error {
			test, _ := logoutTestIDP(t)
			configure(&test.IDP)
			spConfig(&test.SP).SignatureMethod = signature
			spConfig(&test.SP).SendUnsignedAuthnRequests = false

			r := signedLogoutResponse(t, saml.HTTPRedirectBinding, &test.SP, &test.SP, nil)
			_, err := validateLogoutResponse(test, r, logoutResponseState(test))

			return err
		}},
		{name: "FrontChannelRequester", have: func(t *testing.T, configure func(*Provider), signature string) error {
			test, _ := logoutTestIDP(t)
			configure(&test.IDP)
			spConfig(&test.SP).SignatureMethod = signature
			spConfig(&test.SP).SendUnsignedAuthnRequests = false

			r, _ := redirectLogoutRequest(t, &test.SP, nil)
			root := unsignedTestLogoutRequest(t, test, logoutTestSLOURL)

			_, _, err := test.IDP.verifyFrontChannelRequester(r, root, samlcore.DetachedSignature{RedirectQuery: r.URL.RawQuery}, spConfig(&test.SP).MetadataURL.String())

			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name+"/SHA256", func(t *testing.T) {
			assert.NoError(t, tc.have(t, func(*Provider) {}, dsig.RSASHA256SignatureMethod))
		})

		t.Run(tc.name+"/SHA1", func(t *testing.T) {
			err := tc.have(t, func(*Provider) {}, dsig.RSASHA1SignatureMethod)
			assert.Contains(t, errorText(err), "signature: signature method "+dsig.RSASHA1SignatureMethod+" is not allowed")
		})

		t.Run(tc.name+"/SHA1Allowed", func(t *testing.T) {
			assert.NoError(t, tc.have(t, allowSHA1, dsig.RSASHA1SignatureMethod))
		})

		t.Run(tc.name+"/SHA1SignatureAllowedWithoutItsDigest", func(t *testing.T) {
			assert.NoError(t, tc.have(t, func(idp *Provider) {
				idpConfig(idp).SignatureMethods = []string{dsig.RSASHA1SignatureMethod}
			}, dsig.RSASHA1SignatureMethod))
		})

		t.Run(tc.name+"/OnlyTheListedMethodsAreAccepted", func(t *testing.T) {
			err := tc.have(t, func(idp *Provider) {
				idpConfig(idp).SignatureMethods = []string{dsig.RSASHA512SignatureMethod}
			}, dsig.RSASHA256SignatureMethod)
			assert.Contains(t, errorText(err), "is not allowed")
		})

		t.Run(tc.name+"/SHA1AllowedForTheServiceProvider", func(t *testing.T) {
			assert.NoError(t, tc.have(t, allowSHA1For(testServiceProviderEntityID), dsig.RSASHA1SignatureMethod))
		})

		t.Run(tc.name+"/SHA1AllowedForAnotherServiceProvider", func(t *testing.T) {
			err := tc.have(t, allowSHA1For(persistentTestOther), dsig.RSASHA1SignatureMethod)
			assert.Contains(t, errorText(err), "is not allowed")
		})
	}
}

func TestSignatureMethodsDependOnServiceProvider(t *testing.T) {
	for path, verify := range envelopedSignaturePaths {
		if path == "Metadata" {
			continue
		}

		t.Run(path+"/AllowedForTheServiceProvider", func(t *testing.T) {
			assert.NoError(t, verify(t, allowSHA1For(testServiceProviderEntityID), dsig.RSASHA1SignatureMethod, dsig.SHA1DigestMethod))
		})

		t.Run(path+"/AllowedForAnotherServiceProvider", func(t *testing.T) {
			err := verify(t, allowSHA1For(persistentTestOther), dsig.RSASHA1SignatureMethod, dsig.SHA1DigestMethod)
			assert.Contains(t, errorText(err), "is not allowed")
		})
	}

	t.Run("MetadataStatesTheListsWithoutAServiceProvider", func(t *testing.T) {
		idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}
		allowSHA1For(testServiceProviderEntityID)(idp)

		ed := &saml.EntityDescriptor{}
		idp.describeAlgorithmSupport(context.Background(), ed)
		require.NotNil(t, ed.Extensions)
		assert.NotContains(t, ed.Extensions.SigningMethods, saml.SigningMethod{Algorithm: dsig.RSASHA1SignatureMethod})
	})

	t.Run("TheContextCarriesNothingElse", func(t *testing.T) {
		assert.Nil(t, ServiceProviderFromContext(context.Background()))
	})
}

func TestDefaultSignatureMethodsExcludeSHA1(t *testing.T) {
	policy, err := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).signaturePolicy(context.Background(), nil)
	require.NoError(t, err)

	assert.Equal(t, policy.SignatureMethods, []string{
		dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA512SignatureMethod,
		dsig.ECDSASHA256SignatureMethod, dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA512SignatureMethod,
	})
	assert.Equal(t, policy.DigestMethods, []string{
		dsig.SHA256DigestMethod, dsig.SHA384DigestMethod, dsig.SHA512DigestMethod,
	})

	for _, method := range []string{dsig.RSASHA1SignatureMethod, dsig.ECDSASHA1SignatureMethod} {
		assert.False(t, slices.Contains(policy.SignatureMethods, method))

		_, err = (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, SignatureMethods: []string{method}}}).signaturePolicy(context.Background(), nil)
		assert.NoError(t, err)
	}

	_, err = (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, DigestMethods: []string{dsig.SHA1DigestMethod}}}).signaturePolicy(context.Background(), nil)
	assert.NoError(t, err)
}

func TestUnsupportedSignatureMethodsAreAConfigurationError(t *testing.T) {
	const dsaSHA1 = "http://www.w3.org/2000/09/xmldsig#dsa-sha1"

	t.Run("SignatureMethod", func(t *testing.T) {
		test := signatureTestIDP(t)
		test.Config().SignatureMethods = []string{dsig.RSASHA256SignatureMethod, dsaSHA1}

		err := validateURL(t, test, signedRedirectURL(t, test).String())
		assert.Contains(t, errorText(err), `samlidp.Config.SignatureMethods: unsupported algorithm "`+dsaSHA1+`"`)
	})

	t.Run("DigestMethod", func(t *testing.T) {
		test := signatureTestIDP(t)
		test.Config().DigestMethods = []string{dsig.RSASHA256SignatureMethod}

		err := validateURL(t, test, signedRedirectURL(t, test).String())
		assert.Contains(t, errorText(err), `samlidp.Config.DigestMethods: unsupported algorithm "`+dsig.RSASHA256SignatureMethod+`"`)
	})

	t.Run("SOAP", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		test.Config().SignatureMethods = []string{dsaSHA1}

		el := signAsTestSP(t, test, unsignedTestLogoutRequest(t, test, soapLogoutTestURL), dsig.RSASHA256SignatureMethod, dsig.SHA256DigestMethod)

		_, _, err := test.IDP.verifySOAPRequester(soapLogoutPost(nil), el, spConfig(&test.SP).MetadataURL.String())

		statusErr, ok := errors.AsType[*saml.StatusError](err)

		require.True(t, ok)
		assert.True(t, errors.Is(err, saml.ErrServerError), "%v", err)
		assert.Equal(t, statusErr.TopLevelField, saml.StatusResponder)
	})

	t.Run("MetadataVerifier", func(t *testing.T) {
		test, verifier := metadataSigningTest(t)
		signed, err := test.IDP.SignedMetadata(context.Background())
		require.NoError(t, err)

		verifier.SignatureMethods = []string{dsaSHA1}
		_, err = verifier.Verify(signed)
		assert.ErrorContains(t, err, `MetadataVerifier.SignatureMethods: unsupported algorithm "`+dsaSHA1+`"`)

		verifier.SignatureMethods = nil
		verifier.DigestMethods = []string{"sha256"}
		_, err = verifier.Verify(signed)
		assert.ErrorContains(t, err, `MetadataVerifier.DigestMethods: unsupported algorithm "sha256"`)
	})
}

func TestIdentityProviderRequireExclusiveCanonicalization(t *testing.T) {
	test := signatureTestIDP(t)

	request, err := unsignedSP(test).MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	sign := func(mutate func(*etree.Element)) []byte {
		return elementBytes(t, signElementWithMethods(t, request.Element(), spConfig(&test.SP).Key, spConfig(&test.SP).Certificate,
			dsig.RSASHA256SignatureMethod, dsig.SHA256DigestMethod, mutate))
	}

	exclusive := sign(nil)
	inclusive := sign(func(signedInfo *etree.Element) {
		signedInfo.FindElement("./Reference/Transforms").ChildElements()[1].CreateAttr("Algorithm", "http://www.w3.org/TR/2001/REC-xml-c14n-20010315")
	})
	documentReference := sign(func(signedInfo *etree.Element) {
		signedInfo.FindElement("./Reference").CreateAttr("URI", "")
	})

	assert.NoError(t, validatePost(t, test, exclusive))
	assert.NoError(t, validatePost(t, test, inclusive))
	assert.Error(t, validatePost(t, test, documentReference))

	test.Config().RequireExclusiveCanonicalization = true

	assert.NoError(t, validatePost(t, test, exclusive))
	assert.Contains(t, errorText(validatePost(t, test, inclusive)), "is not exclusive canonicalization")
	assert.Error(t, validatePost(t, test, documentReference))
}

func allowSHA1For(entityID string) func(*Provider) {
	return func(idp *Provider) {
		idp.Config = &serviceProviderSignatureConfig{Config: idpConfig(idp), entityID: entityID}
	}
}

func allowSHA1(idp *Provider) {
	idpConfig(idp).SignatureMethods = []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA1SignatureMethod}
	idpConfig(idp).DigestMethods = []string{dsig.SHA256DigestMethod, dsig.SHA1DigestMethod}
}

func signElementWithMethods(t *testing.T, el *etree.Element, key crypto.Signer, cert *x509.Certificate, signatureMethod, digestMethod string, mutate func(signedInfo *etree.Element)) *etree.Element {
	t.Helper()

	signingContext, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	require.NoError(t, err)

	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signingContext.Hash = signatureMethodTestHashes[digestMethod]

	signed, err := signingContext.SignEnveloped(el)
	require.NoError(t, err)

	signature := signed.ChildElements()[len(signed.ChildElements())-1]
	signedInfo := signature.ChildElements()[0]
	require.Equal(t, signedInfo.Tag, dsig.SignedInfoTag)
	signedInfo.FindElement("./SignatureMethod").CreateAttr("Algorithm", signatureMethod)

	if mutate != nil {
		mutate(signedInfo)
	}

	detached := signedInfo.Copy()
	detached.CreateAttr("xmlns:ds", dsig.Namespace)

	canonical, err := signingContext.Canonicalizer.Canonicalize(detached)
	require.NoError(t, err)

	hash := signatureMethodTestHashes[signatureMethod]
	h := hash.New()
	h.Write(canonical)

	value, err := key.Sign(rand.Reader, h.Sum(nil), hash)
	require.NoError(t, err)

	signature.FindElement("./SignatureValue").SetText(base64.StdEncoding.EncodeToString(value))

	return reparse(t, signed)
}

func signAsTestSP(t *testing.T, test *IdentityProviderTest, el *etree.Element, signatureMethod, digestMethod string) *etree.Element {
	t.Helper()

	return signElementWithMethods(t, el, spConfig(&test.SP).Key, spConfig(&test.SP).Certificate, signatureMethod, digestMethod, nil)
}

func elementBytes(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el)
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

func unsignedSP(test *IdentityProviderTest) *samlsp.Provider {
	unsigned := *cloneSP(&test.SP)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil

	return &unsigned
}

func unsignedTestLogoutRequest(t *testing.T, test *IdentityProviderTest, destination string) *etree.Element {
	t.Helper()

	request, err := unsignedSP(test).MakeLogoutRequest(context.Background(), destination, "alice")
	require.NoError(t, err)

	return request.Element()
}

type serviceProviderSignatureConfig struct {
	*Config
	entityID string
}

func (c *serviceProviderSignatureConfig) GetSignatureMethods(ctx context.Context) []string {
	if sp := ServiceProviderFromContext(ctx); sp != nil && sp.EntityID == c.entityID {
		return []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA1SignatureMethod}
	}

	return c.Config.GetSignatureMethods(ctx)
}

func (c *serviceProviderSignatureConfig) GetDigestMethods(ctx context.Context) []string {
	if sp := ServiceProviderFromContext(ctx); sp != nil && sp.EntityID == c.entityID {
		return []string{dsig.SHA256DigestMethod, dsig.SHA1DigestMethod}
	}

	return c.Config.GetDigestMethods(ctx)
}
