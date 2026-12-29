// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
)

// responseError is why the service provider refuses a message, as the PrivateErr of an InvalidResponseError. Its text
// is that of the failure, and it wraps the StatusError that says which kind of failure it is.
type responseError struct {
	status *saml.StatusError
}

// Error implements error.
func (e *responseError) Error() string {
	return e.status.DebugField
}

// Unwrap returns the StatusError, whose cause is the failure.
func (e *responseError) Unwrap() error {
	return e.status
}

// responseFailure returns err as a failure of the given kind, with the text of err, or nil if err is nil.
func responseFailure(kind *saml.StatusError, err error) error {
	if err == nil {
		return nil
	}

	return &responseError{status: kind.WithDebugError(err)}
}

// confirmationErrors is why each of the bearer confirmations of an assertion is refused. It matches every one of them.
type confirmationErrors []error

// Error implements error.
func (e confirmationErrors) Error() string {
	texts := make([]string, len(e))
	for i, err := range e {
		texts[i] = err.Error()
	}

	return strings.Join(texts, "; ")
}

// Unwrap returns the errors.
func (e confirmationErrors) Unwrap() []error {
	return e
}

// checkResponseInstant is clockSkew.checkIssueInstant for a message that the identity provider issued.
func (sp *Provider) checkResponseInstant(ctx context.Context, what string, issueInstant, now time.Time) error {
	err := sp.clockSkew(ctx).CheckIssueInstant(what, issueInstant, now, sp.maxIssueDelay(ctx))

	if sp.clockSkew(ctx).BeforeValidity(issueInstant, now) {
		return responseFailure(saml.ErrResponseNotYetValid, err)
	}

	return responseFailure(saml.ErrResponseExpired, err)
}

// envelopedSignatureFailure returns the error for el, whose signature did not verify with certs for the reason err.
// Nothing here changes that: what it finds out is only for whoever has to find out what is wrong.
func envelopedSignatureFailure(ctx *dsig.ValidationContext, el *etree.Element, certs []*x509.Certificate, err error) error {
	relaxed := *ctx
	relaxed.IgnoreCertificateValidityPeriod = true

	if !ctx.IgnoreCertificateValidityPeriod && slices.ContainsFunc(certs, outsideValidityPeriodAt(ctx.Clock.Now())) {
		if _, relaxedErr := relaxed.Validate(el); relaxedErr == nil {
			return responseFailure(saml.ErrInvalidSignature, responseFailure(saml.ErrCertificateNotCurrent, err))
		}
	}

	if namesUntrustedCertificate(el, certs) {
		err = responseFailure(saml.ErrUntrustedCertificate, err)
	}

	return responseFailure(saml.ErrInvalidSignature, err)
}

// verifyDetachedSignature verifies the signature, which must be present, of the message in the parameter of that name,
// with the keys of the identity provider, or by the SignatureVerifier. One that can't is not passed over.
func (sp *Provider) verifyDetachedSignature(ctx context.Context, detached samlcore.DetachedSignature, messageParameter string) error {
	certs, err := sp.detachedSigningCertificates(ctx)
	if err != nil {
		return responseFailure(saml.ErrServerError, err)
	}

	policy, err := sp.signaturePolicy(ctx)
	if err != nil {
		return responseFailure(saml.ErrServerError, err)
	}

	keys := sigverify.CertificateKeys(certs)

	if signatureVerifier := sp.Config.GetSignatureVerifier(ctx); signatureVerifier != nil {
		verifier, ok := signatureVerifier.(DetachedSignatureVerifier)
		if !ok {
			return responseFailure(saml.ErrInvalidSignature, errDetachedSignatureNotVerifiable)
		}

		policy.Detached = func(signed, algorithm string, signature []byte, verify func() error) error {
			return verifier.VerifyDetachedSignature(ctx, &DetachedSignature{
				Signed: []byte(signed), Algorithm: algorithm, Value: signature, Certificates: certs, verify: verify,
			})
		}

		return responseFailure(saml.ErrInvalidSignature, detached.Verify(messageParameter, keys, policy))
	}

	err = detached.Verify(messageParameter, keys, policy)
	if err == nil {
		return nil
	}

	if !policy.IgnoreCertificateValidityPeriod && slices.ContainsFunc(certs, outsideValidityPeriodAt(timeutil.Now(policy.Clock))) {
		relaxed := *policy
		relaxed.IgnoreCertificateValidityPeriod = true

		if detached.Verify(messageParameter, keys, &relaxed) == nil {
			err = responseFailure(saml.ErrCertificateNotCurrent, err)
		}
	}

	return responseFailure(saml.ErrInvalidSignature, err)
}

// outsideValidityPeriodAt returns a function that returns whether now is outside the validity period of a certificate.
func outsideValidityPeriodAt(now time.Time) func(*x509.Certificate) bool {
	return func(cert *x509.Certificate) bool { return now.Before(cert.NotBefore) || now.After(cert.NotAfter) }
}

// namesUntrustedCertificate returns whether the signature of el has certificates in its KeyInfo, and none of them is
// for the key of one of certs. It is the key that is trusted (MetaIOP §2.6.1), so another certificate for it is no
// reason for the signature not to verify.
func namesUntrustedCertificate(el *etree.Element, certs []*x509.Certificate) bool {
	found := false

	for _, certificateEl := range el.FindElements("./Signature/KeyInfo/X509Data/X509Certificate") {
		named, err := samlcore.ParseCert(certificateEl.Text())
		if err != nil {
			continue
		}

		if slices.ContainsFunc(certs, func(cert *x509.Certificate) bool {
			return bytes.Equal(cert.RawSubjectPublicKeyInfo, named.RawSubjectPublicKeyInfo)
		}) {
			return false
		}

		found = true
	}

	return found
}

// replayFailure returns the error of a message that was not recorded in the ReplayStore. The store refuses one that
// expired since it was validated as a request is refused.
func replayFailure(err error) error {
	if errors.Is(err, saml.ErrRequestNotCurrent) {
		return &responseError{status: saml.ErrResponseExpired.WithDebug(saml.ToStatusError(err).Debug()).WithWrap(err)}
	}

	return err
}
