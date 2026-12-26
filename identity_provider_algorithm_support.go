// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
)

// describeAlgorithmSupport lists the signature and digest algorithms that the identity provider accepts on what
// it receives in the Extensions of the entity, as alg:SigningMethod and alg:DigestMethod, in the order of
// SignatureMethods and DigestMethods, which is its order of preference.
//
// They are on the entity and not on a role because the two lists are held to for every signature that is
// verified, whichever role the message is for, and what an entity lists applies to each role that lists nothing
// (Metadata Profile for Algorithm Support §2.5). The smallest key size is stated with a DefaultSigningKeyEnforcer, as
// leaving it out says there is none (§2.4). What another SigningKeyEnforcer refuses isn't known. Nothing is listed that
// would be refused (SAML2Int SDP-MD04), so nothing at all is when the lists can't be used, as every signed message is
// then refused.
func (idp *IdentityProvider) describeAlgorithmSupport(ctx context.Context, ed *EntityDescriptor) {
	policy, err := idp.signaturePolicy(ctx, nil)
	if err != nil {
		return
	}

	enforcer, sized := idp.signingKeyEnforcer(ctx).(DefaultSigningKeyEnforcer)
	if pointer, ok := idp.signingKeyEnforcer(ctx).(*DefaultSigningKeyEnforcer); ok && pointer != nil {
		enforcer, sized = *pointer, true
	}

	describeEntitySignaturePolicy(ed, policy)

	if !sized {
		return
	}

	for i := range ed.Extensions.SigningMethods {
		if method, ok := dsig.LookupSignatureMethod(ed.Extensions.SigningMethods[i].Algorithm); ok {
			ed.Extensions.SigningMethods[i].MinKeySize = enforcer.minimumKeySize(method.PublicKeyAlgorithm)
		}
	}
}

// describeEntitySignaturePolicy lists the algorithms of policy in the Extensions of the entity.
func describeEntitySignaturePolicy(m *EntityDescriptor, policy *sigverify.Policy) {
	extensions := entityExtensions(m)

	extensions.DigestMethods = make([]DigestMethod, 0, len(policy.DigestMethods))
	for _, algorithm := range policy.DigestMethods {
		extensions.DigestMethods = append(extensions.DigestMethods, DigestMethod{Algorithm: algorithm})
	}

	extensions.SigningMethods = make([]SigningMethod, 0, len(policy.SignatureMethods))
	for _, algorithm := range policy.SignatureMethods {
		extensions.SigningMethods = append(extensions.SigningMethods, SigningMethod{Algorithm: algorithm})
	}
}

// negotiationNote is why the signature method, or else the digest method, of a message is not one that the
// metadata of its service provider lists, although it lists some.
type negotiationNote struct {
	signature bool
	text      string
}

// algorithmRole returns the role of the service provider whose algorithms are negotiated for the message of req:
// the SPSSODescriptor that an assertion is issued for, or else the first, or nil if it has none.
func algorithmRole(req IssuanceRequest) *RoleDescriptor {
	if req.SPSSODescriptor != nil {
		return &req.SPSSODescriptor.RoleDescriptor
	}

	if req.ServiceProviderMetadata != nil && len(req.ServiceProviderMetadata.SPSSODescriptors) != 0 {
		return &req.ServiceProviderMetadata.SPSSODescriptors[0].RoleDescriptor
	}

	return nil
}

// negotiateAlgorithms returns defaults with the signature and digest method negotiated from the alg:SigningMethod
// and alg:DigestMethod elements of the metadata of the service provider of req, and what to log about each that
// was not.
//
// The Metadata Profile for Algorithm Support §2.5 requires a metadata consumer to use the intersection of what it
// and its peer support, and to select the first algorithm the peer lists that it supports, for each type of
// algorithm. What the identity provider supports here is a method that one of keys is used with, as
// SigningKey.SignatureMethods describes, if the key is of a size that the service provider supports with it, and the
// first such key is then signed with; and for a digest SHA-256, SHA-384 and SHA-512, and SHA-1 if the key prefers a
// method with it. If the service provider lists none of a type, §2.5 leaves the choice to the identity provider, and
// defaults is left as it is.
//
// If it lists some and none can be used, defaults is also left as it is, which is reported to the Observer. This differs from the
// encryption of an assertion, which fails rather than use an algorithm the service provider doesn't list. The
// profile does not make what is listed a policy (§2.4), the message is signed no weaker than the operator set for
// every service provider, and it is what such a service provider was sent before its metadata was read for this,
// when metadata that is out of date or incomplete did no harm. A service provider that really can't verify the
// signature refuses it.
func (idp *IdentityProvider) negotiateAlgorithms(req IssuanceRequest, defaults Issuance, keys []SigningKey) (Issuance, []negotiationNote) {
	metadata := req.ServiceProviderMetadata
	if metadata == nil {
		return defaults, nil
	}

	var notes []negotiationNote

	role := algorithmRole(req)

	if listed := metadata.SigningMethods(role); len(listed) != 0 && len(keys) != 0 {
		if key, method, ok := negotiateSigningKey(listed, keys); ok {
			defaults.signingKey, defaults.SignatureMethod = key, method
		} else {
			notes = append(notes, negotiationNote{signature: true, text: describeSigningFallback(listed, keys, defaults.SignatureMethod)})
		}
	}

	if listed := metadata.DigestMethods(role); len(listed) != 0 {
		// The digest that the signature method of the identity provider has is one it uses, even if it is SHA-1.
		sha1 := len(keys) != 0 && slices.Contains(sigverify.SHA1SignatureMethods, signingKeyMethods(keys[defaults.signingKey])[0])

		i := slices.IndexFunc(listed, func(method DigestMethod) bool {
			return slices.Contains(negotiatedDigestMethods, method.Algorithm) || (sha1 && method.Algorithm == dsig.SHA1DigestMethod)
		})
		if i >= 0 {
			defaults.DigestMethod = listed[i].Algorithm
		} else {
			algorithms := make([]string, 0, len(listed))
			for _, method := range listed {
				algorithms = append(algorithms, method.Algorithm)
			}

			notes = append(notes, negotiationNote{text: fmt.Sprintf(
				"none of its alg:DigestMethod elements (%s) is a digest the identity provider uses, so that of the signature method is used",
				strings.Join(algorithms, ", "))})
		}
	}

	return defaults, notes
}

// describeSigningFallback returns why none of the methods that a service provider lists is used with any of keys, and what
// is used in their place.
func describeSigningFallback(listed []SigningMethod, keys []SigningKey, used string) string {
	noun, sizes := "key", make([]string, 0, len(keys))
	if len(keys) > 1 {
		noun = "keys"
	}

	for _, key := range keys {
		sizes = append(sizes, strconv.Itoa(signingKeyBits(key)))
	}

	return fmt.Sprintf("none of its alg:SigningMethod elements (%s) is a method the identity provider can sign with using its %s of %s bits, so %s is used",
		describeSigningMethods(listed), noun, strings.Join(sizes, " and "), used)
}

// describeSigningMethods returns the algorithms of methods, each with the sizes of key it is bounded to, for a
// log.
func describeSigningMethods(methods []SigningMethod) string {
	described := make([]string, 0, len(methods))

	for _, method := range methods {
		switch {
		case method.MinKeySize > 0 && method.MaxKeySize > 0:
			described = append(described, fmt.Sprintf("%s for %d to %d bits", method.Algorithm, method.MinKeySize, method.MaxKeySize))
		case method.MinKeySize > 0:
			described = append(described, fmt.Sprintf("%s for %d bits or more", method.Algorithm, method.MinKeySize))
		case method.MaxKeySize > 0:
			described = append(described, fmt.Sprintf("%s for %d bits or fewer", method.Algorithm, method.MaxKeySize))
		default:
			described = append(described, method.Algorithm)
		}
	}

	return strings.Join(described, ", ")
}

// observeAlgorithmFallback reports each of notes, which negotiateAlgorithms returned for the service provider, as
// an EventAlgorithmFallback of the request r, which may be nil, in the state of the request that the message
// answers.
func (idp *IdentityProvider) observeAlgorithmFallback(r *http.Request, state requestState, metadata *EntityDescriptor, notes []negotiationNote) {
	if metadata == nil {
		return
	}

	for _, note := range notes {
		idp.observe(r, state.warning(EventAlgorithmFallback,
			ErrServerError.WithStatusMessage("an algorithm was not negotiated with the service provider").
				WithDebugf("signing for service provider %s: %s", metadata.EntityID, note.text)))
	}
}
