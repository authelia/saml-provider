// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/xmlenc"
)

// encryptionPolicy returns the algorithms the identity provider allows, or an error if it is configured with an
// algorithm it does not support.
//
// ASVS v5.0.0-11.2.2, v5.0.0-11.3.1: algorithms must be configurable, and PKCS#1 v1.5 padding not be used. The lists of
// the Config decide what is allowed, and neither RSA PKCS#1 v1.5 nor 3DES can be listed.
//
// DEFAULT MISS ASVS v5.0.0-11.3.2: only approved ciphers and modes may be used. The default allows AES-128 and CBC
// mode, which are legacy, and prefers AES-128-GCM, so ContentEncryptionMethods has to be set to AES-256-GCM and
// KeyWrapMethods to AES-256.
//
// DEFAULT MISS ASVS v5.0.0-11.4.1: only approved hash functions may be used. The default allows SHA-1 for RSA-OAEP and
// prefers it, so KeyTransportDigestMethods has to be set without it and KeyTransportMethods to the RSA-OAEP of XML
// Encryption 1.1.
func (idp *Provider) encryptionPolicy(ctx context.Context) (*samlcore.EncryptionPolicy, error) {
	listed := idp.Config.GetKeyTransportMethods(ctx)
	isMLKEM := func(algorithm string) bool { return slices.Contains(samlcore.MlkemAlgorithms, algorithm) }
	keyTransports := slices.DeleteFunc(slices.Clone(listed), isMLKEM)

	// The list is also what the identity provider accepts and publishes for its own key, which ML-KEM isn't for.
	if len(listed) != 0 && len(keyTransports) == 0 {
		return nil, errors.New("samlidp.Config.KeyTransportMethods: lists ML-KEM and no algorithm for an RSA key")
	}

	policy, err := samlcore.NewEncryptionPolicy("samlidp.Config", false, idp.Config.GetContentEncryptionMethods(ctx), keyTransports, idp.Config.GetKeyTransportDigestMethods(ctx), idp.Config.GetKeyWrapMethods(ctx))
	if err != nil {
		return nil, err
	}

	if len(listed) == 0 {
		policy.KeyEncapsulations = samlcore.MlkemAlgorithms

		return policy, nil
	}

	policy.KeyEncapsulations = slices.DeleteFunc(slices.Clone(listed), func(algorithm string) bool { return !isMLKEM(algorithm) })

	return policy, nil
}

// encryptionChoiceOf returns the algorithms that issuance chooses to encrypt with.
func encryptionChoiceOf(issuance Issuance) samlcore.EncryptionChoice {
	return samlcore.EncryptionChoice{
		ContentEncryptionMethod:  issuance.ContentEncryptionMethod,
		KeyTransportMethod:       issuance.KeyTransportMethod,
		KeyWrapMethod:            issuance.KeyWrapMethod,
		KeyTransportDigestMethod: issuance.KeyTransportDigestMethod,
		KeyTransportMGF:          issuance.KeyTransportMGF,
	}
}

// assertionEncrypter returns the encrypter for an assertion to the service provider, with the algorithms that
// the IssuancePolicy chose for it, and otherwise those negotiated from the EncryptionMethods of its encryption
// key. What the policy chose is used whatever the key lists, as the policy is how the operator says what the
// metadata doesn't, or says wrongly.
//
// The Metadata Profile for Algorithm Support §2.5 requires a metadata consumer to use the intersection of the
// algorithms and parameters it and its peer support, and to select the first the peer lists that it supports,
// for each type of algorithm. If the service provider lists algorithms of a type and none of them can be used,
// this fails rather than choose one the service provider might not support, or send the assertion unencrypted.
// If it lists none of a type, §2.5 leaves the choice to the identity provider, which uses the first one it allows.
//
// ASVS v5.0.0-16.5.3: an error must not fail open. If no algorithm that the service provider lists is allowed, this
// fails, rather than fall back to another one or to plaintext.
func (req *AuthnRequest) assertionEncrypter(issuance Issuance, key crypto.PublicKey) (xmlenc.Encrypter, error) {
	policy, err := req.IDP.encryptionPolicy(samlcore.RequestContext(req.HTTPRequest))
	if err != nil {
		return nil, err
	}

	var methods []saml.EncryptionMethod
	if keyDescriptor, _, _ := req.selectSPEncryptionKey(issuance); keyDescriptor != nil {
		methods = keyDescriptor.EncryptionMethods
	}

	encrypter, err := policy.EncrypterFor(methods, encryptionChoiceOf(issuance), key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", req.serviceProviderMetadata.EntityID, err)
	}

	return encrypter, nil
}

// CheckEncryptionKeys returns an error unless EncryptionCertificate, EncryptionKey and DecryptionKeys are valid:
// each certificate has its private key and the other way round, the key is an RSA key of at least 2048 bits or an
// elliptic curve key on P-256, P-384 or P-521, the private key is that of the certificate, and the certificate
// allows key encipherment for an RSA key, or key agreement for an elliptic curve key, if it has a key usage
// extension. The validity period of a certificate is not checked. There are no more than four DecryptionKeys. The key
// of EncryptionCertificate must not be one that the metadata publishes for signing.
//
// An identity provider with keys that are not valid publishes no encryption key, serves no metadata and decrypts
// nothing, so an application should call this when it is configured.
//
// MISS ASVS v5.0.0-11.2.3: primitives must have 128 bits of security, for which RSA needs 3072 bits. An RSA key of 2048
// bits, which has 112, is accepted, and no setting raises that.
func (idp *Provider) CheckEncryptionKeys(ctx context.Context) error {
	_, _, err := idp.encryptionKeys(ctx)

	return err
}

// encryptionKeys returns the key that the metadata of the identity provider publishes for encryption, which is
// nil if it has none, and every key that it decrypts with, the published one first.
//
// The published key is EncryptionCertificate and EncryptionKey. A key that the identity provider signs with is never
// used in its place, and is refused as it, so that one key is not used for both.
//
// ASVS v5.0.0-11.2.2: it must be possible to replace a key. DecryptionKeys holds the retired ones, so that a new key
// can be published while the old one still decrypts.
func (idp *Provider) encryptionKeys(ctx context.Context) (published *samlcore.DecryptionKey, keys []samlcore.DecryptionKey, err error) {
	if err = idp.checkEncryptionKeyIsSeparate(ctx); err != nil {
		return nil, nil, err
	}

	return samlcore.EncryptionKeyConfig{
		Owner:          "samlidp.Config",
		Certificate:    idp.Config.GetEncryptionCertificate(ctx),
		Key:            idp.Config.GetEncryptionKey(ctx),
		DecryptionKeys: idp.Config.GetDecryptionKeys(ctx),
	}.Keys()
}

// checkEncryptionKeyIsSeparate returns an error if the key of EncryptionCertificate is one that the metadata publishes
// for signing. DecryptionKeys may hold one, which is how a key that was published for both is retired.
func (idp *Provider) checkEncryptionKeyIsSeparate(ctx context.Context) error {
	encryption := idp.Config.GetEncryptionCertificate(ctx)
	if encryption == nil {
		return nil
	}

	for _, signing := range publishedSigningCertificates(idp.Config.GetSigningKeys(ctx)) {
		if bytes.Equal(signing.RawSubjectPublicKeyInfo, encryption.RawSubjectPublicKeyInfo) {
			return errors.New("samlidp.Config.EncryptionCertificate: the key is also a signing key, and must be a separate one")
		}
	}

	return nil
}

// encryptionKeyDescriptor returns the KeyDescriptor which publishes the encryption key of the identity provider,
// with the algorithms it accepts, if it has a key and its keys and algorithms are valid. Each key must be in its
// own KeyDescriptor with a single certificate (Metadata Interoperability Profile §2.5.1), and a consumer may
// encrypt to any encryption key it finds (§2.6.1), so only the one key is published, and never one of
// DecryptionKeys.
func (idp *Provider) encryptionKeyDescriptor(ctx context.Context) (saml.KeyDescriptor, bool) {
	published, _, err := idp.encryptionKeys(ctx)
	if err != nil || published == nil {
		return saml.KeyDescriptor{}, false
	}

	methods := idp.encryptionMethods(ctx)
	if methods == nil {
		return saml.KeyDescriptor{}, false
	}

	return saml.KeyDescriptor{
		Use: "encryption",
		KeyInfo: saml.KeyInfo{
			X509Data: saml.X509Data{
				X509Certificates: []saml.X509Certificate{
					{Data: base64.StdEncoding.EncodeToString(published.Certificate.Raw)},
				},
			},
		},
		EncryptionMethods: methods,
	}, true
}

// encryptionMethods returns the EncryptionMethods of the encryption key in the metadata of the identity provider
// (SAMLMeta §2.4.1.1), which are the algorithms it accepts an EncryptedID to be encrypted with, or nil if it has
// no key to decrypt with or its algorithms are misconfigured. See encryptionPolicy.encryptionMethods.
func (idp *Provider) encryptionMethods(ctx context.Context) []saml.EncryptionMethod {
	published, _, err := idp.encryptionKeys(ctx)
	if err != nil || published == nil {
		return nil
	}

	policy, err := idp.encryptionPolicy(ctx)
	if err != nil {
		return nil
	}

	return policy.EncryptionMethods(published.AgreesKeys())
}

// elementDecrypter returns the decrypter of the elements which are encrypted to the identity provider, with the
// key that its metadata publishes and then its DecryptionKeys. It only accepts the algorithms that the identity
// provider allows. If the keys are not valid it decrypts with none of them.
func (idp *Provider) elementDecrypter(ctx context.Context) (samlcore.ElementDecrypter, error) {
	policy, err := idp.encryptionPolicy(ctx)
	if err != nil {
		return samlcore.ElementDecrypter{}, err
	}

	_, keys, err := idp.encryptionKeys(ctx)
	if err != nil {
		return samlcore.ElementDecrypter{}, err
	}

	return samlcore.ElementDecrypter{Keys: keys, Recipient: idp.entityID(ctx), Policy: policy}, nil
}

// ownRequest returns a request of the identity provider's own making, with ctx, to its LogoutURL, for what is done
// for a request where there is none: the HTTPRequest of an IssuanceRequest or of an enforcer, and the request that
// NameIDManagementProvider.SPProvidedID is given during BackChannelLogout. It has no body, client or headers.
//
// Its context is marked as that of such a request, so that logoutPeerRequest makes another one in the context of a
// participant, to the LogoutURL of that context, rather than keep the URL of this one.
func (idp *Provider) ownRequest(ctx context.Context) (*http.Request, error) {
	ctx = context.WithValue(ctx, ownRequestContextKey{}, true)

	return http.NewRequestWithContext(ctx, http.MethodGet, samlcore.UrlString(idp.Config.GetLogoutURL(ctx)), nil) //nolint:gosec // G704: the request is never sent, and its URL is the identity provider's own LogoutURL.
}

// ownRequestContextKey marks the context of a request that ownRequest made.
type ownRequestContextKey struct{}

// serviceProviderElementEncrypter returns the encrypter of elements to a service provider outside an
// AuthnRequest, such as of the NameID of a LogoutRequest: to the encryption key of the first of its
// SPSSODescriptors that has one, which the EncryptionKeyEnforcer accepts as for an assertion. The enforcer
// is given a request of the identity provider's own making, to its logout URL, as the HTTP request in which a
// logout continues is not one from the service provider that is encrypted to.
func (idp *Provider) serviceProviderElementEncrypter(ctx context.Context, metadata *saml.EntityDescriptor) (*samlcore.ElementEncrypter, error) {
	r, err := idp.ownRequest(ctx)
	if err != nil {
		return nil, err
	}

	for i := range metadata.SPSSODescriptors {
		req := &AuthnRequest{
			IDP:                     idp,
			HTTPRequest:             r,
			serviceProviderMetadata: metadata,
			spSSODescriptor:         &metadata.SPSSODescriptors[i],
			Now:                     idp.now(ctx),
		}

		if req.spEncryptionKeyDescriptor() == nil {
			continue
		}

		return req.elementEncrypter()
	}

	return nil, fmt.Errorf("the service provider %q has no encryption key", metadata.EntityID)
}
