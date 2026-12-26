// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSPRequiresTheNameIDThatItRequested(t *testing.T) {
	testCases := []struct {
		name        string
		have        func(sp *ServiceProvider)
		issued      NameIDFormat
		encrypt     bool
		unsolicited bool
		other       func(sp *ServiceProvider) SubjectConfirmation
		expected    *StatusError
	}{
		// SAMLCore §3.4.1.1 (errata E15).
		{name: "ShouldAcceptRequestedFormat", have: func(sp *ServiceProvider) { spConfig(sp).AuthnNameIDFormat = PersistentNameIDFormat }, issued: PersistentNameIDFormat},
		{name: "ShouldRefuseOtherFormat", have: func(sp *ServiceProvider) { spConfig(sp).AuthnNameIDFormat = PersistentNameIDFormat }, issued: EmailAddressNameIDFormat, expected: ErrNameIDPolicyNotMet},
		{name: "ShouldRefuseOtherFormatThatIsEncrypted", have: func(sp *ServiceProvider) { spConfig(sp).AuthnNameIDFormat = PersistentNameIDFormat }, issued: EmailAddressNameIDFormat, encrypt: true, expected: ErrNameIDPolicyNotMet},
		{name: "ShouldRefuseNoFormat", have: func(sp *ServiceProvider) { spConfig(sp).AuthnNameIDFormat = PersistentNameIDFormat }, expected: ErrNameIDPolicyNotMet},
		{name: "ShouldAcceptOtherFormatWhenAllowed", have: func(sp *ServiceProvider) {
			spConfig(sp).AuthnNameIDFormat, spConfig(sp).AllowOtherNameIDFormat = PersistentNameIDFormat, true
		}, issued: EmailAddressNameIDFormat},
		{name: "ShouldAcceptAnyFormatForUnspecified", have: func(sp *ServiceProvider) { spConfig(sp).AuthnNameIDFormat = UnspecifiedNameIDFormat }, issued: EmailAddressNameIDFormat},
		{name: "ShouldAcceptAnyFormatByDefault", have: func(*ServiceProvider) {}, issued: EmailAddressNameIDFormat},
		{name: "ShouldAcceptOtherFormatWithoutRequest", have: func(sp *ServiceProvider) {
			spConfig(sp).AuthnNameIDFormat, spConfig(sp).AllowIDPInitiated = PersistentNameIDFormat, true
		}, issued: EmailAddressNameIDFormat, unsolicited: true},
		// SAMLCore §3.4.1.1.
		{name: "ShouldAcceptEncryptedID", have: func(sp *ServiceProvider) { spConfig(sp).EncryptNameID = true }, issued: EmailAddressNameIDFormat, encrypt: true},
		{name: "ShouldRefusePlaintext", have: func(sp *ServiceProvider) { spConfig(sp).EncryptNameID = true }, issued: EmailAddressNameIDFormat, expected: ErrNameIDPolicyNotMet},
		{name: "ShouldAcceptPlaintextWhenAllowed", have: func(sp *ServiceProvider) { spConfig(sp).EncryptNameID, spConfig(sp).AllowPlaintextNameID = true, true }, issued: EmailAddressNameIDFormat},
		{name: "ShouldAcceptPlaintextWithoutRequest", have: func(sp *ServiceProvider) { spConfig(sp).EncryptNameID, spConfig(sp).AllowIDPInitiated = true, true }, issued: EmailAddressNameIDFormat, unsolicited: true},
		{name: "ShouldAcceptOtherFormatWithoutRequestThatAnotherConfirmationNames", have: func(sp *ServiceProvider) {
			spConfig(sp).AuthnNameIDFormat, spConfig(sp).AllowIDPInitiated = PersistentNameIDFormat, true
		}, issued: EmailAddressNameIDFormat, unsolicited: true, other: func(*ServiceProvider) SubjectConfirmation {
			return SubjectConfirmation{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches", SubjectConfirmationData: &SubjectConfirmationData{InResponseTo: "id-request"}}
		}},
		{name: "ShouldAcceptOtherFormatWithoutRequestThatAnExpiredConfirmationNames", have: func(sp *ServiceProvider) {
			spConfig(sp).AuthnNameIDFormat, spConfig(sp).AllowIDPInitiated = PersistentNameIDFormat, true
		}, issued: EmailAddressNameIDFormat, unsolicited: true, other: func(sp *ServiceProvider) SubjectConfirmation {
			return SubjectConfirmation{Method: bearerSubjectConfirmationMethod, SubjectConfirmationData: &SubjectConfirmationData{
				InResponseTo: "id-request", Recipient: spConfig(sp).AcsURL.String(), NotOnOrAfter: RelaxedTime{Time: time.Unix(0, 0)},
			}}
		}},
		{name: "ShouldAcceptEncryptedIDForEncryptedFormat", have: func(sp *ServiceProvider) { spConfig(sp).AuthnNameIDFormat = EncryptedNameIDFormat }, issued: EmailAddressNameIDFormat, encrypt: true},
		{name: "ShouldRefusePlaintextForEncryptedFormat", have: func(sp *ServiceProvider) { spConfig(sp).AuthnNameIDFormat = EncryptedNameIDFormat }, issued: EmailAddressNameIDFormat, expected: ErrNameIDPolicyNotMet},
		// SAMLCore §3.4.1.1 (errata E6).
		{name: "ShouldAcceptAnyFormatThatIsEncrypted", have: func(sp *ServiceProvider) {
			spConfig(sp).EncryptNameID, spConfig(sp).AuthnNameIDFormat = true, PersistentNameIDFormat
		}, issued: EmailAddressNameIDFormat, encrypt: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, encryptedPartsSession))
			req.Assertion.Subject.NameID = &NameID{Format: string(tc.issued), Value: "alice"}

			if tc.encrypt {
				requestEncryptedID(req)
			}

			if tc.unsolicited {
				req.Request.ID = ""
				req.Assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = ""
			}

			if tc.other != nil {
				req.Assertion.Subject.SubjectConfirmations = append(req.Assertion.Subject.SubjectConfirmations, tc.other(&test.SP))
			}

			tc.have(&test.SP)

			require.NoError(t, req.MakeResponse())
			body, err := etree.NewDocumentWithRoot(req.responseEl).WriteToBytes()
			require.NoError(t, err)

			actual, err := test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
			if tc.expected != nil {
				requireOnlyResponseError(t, err, tc.expected)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, NameID{Format: string(tc.issued), Value: "alice"}, *actual.Assertion().Subject.NameID)
		})
	}
}
