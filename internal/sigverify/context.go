// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package sigverify

import (
	"crypto/x509"
	"fmt"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/timeutil"
)

// ValidationContext returns the context for validating the signature on el with the given
// certificates and the algorithms of the policy, and the element to pass to it.
func ValidationContext(el *etree.Element, certs []*x509.Certificate, policy *Policy) (*dsig.ValidationContext, *etree.Element, error) {
	certificateStore := dsig.MemoryX509CertificateStore{
		Roots: certs,
	}

	validationContext := dsig.NewDefaultValidationContext(&certificateStore)

	validationContext.IdAttribute = "ID"
	validationContext.SignatureMethods = policy.SignatureMethods
	validationContext.DigestMethods = policy.DigestMethods
	validationContext.RequireExclusiveCanonicalization = policy.RequireExclusiveCanonicalization
	validationContext.IgnoreCertificateValidityPeriod = policy.IgnoreCertificateValidityPeriod
	validationContext.AcceptDERSignatures = policy.AcceptDERSignatures
	validationContext.Clock = dsig.NewFakeClockAt(timeutil.Now(policy.Clock))

	// Some messages have a KeyInfo with no certificate, such as one with an RSAKeyValue. Validate doesn't use the
	// KeyInfo, but a SignatureVerifier may, and one that expects a certificate there should fall back to the
	// trusted certificates instead.
	if el.FindElement("./Signature/KeyInfo/X509Data/X509Certificate") == nil {
		if sigEl := el.FindElement("./Signature"); sigEl != nil {
			if keyInfo := sigEl.FindElement("KeyInfo"); keyInfo != nil {
				sigEl.RemoveChild(keyInfo)
			}
		}
	}

	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	ctx, err = ctx.SubContext(el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	// A message may have any number of elements: SAMLCore §2.7.3.1 has no limit to the values of an Attribute, for
	// one. The copy made here takes time linear in the size of the message, as parsing it did, and dsig still limits
	// the elements of the SignedInfo, which it verifies before it canonicalizes the message.
	detached, err := etreeutils.NSDetatch(ctx.WithoutLimit(), el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	return validationContext, detached, nil
}
