// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestSPRequiresTheNameIDThatItRequested(t *testing.T) {
	testCases := []struct {
		name        string
		have        func(sp *samlsp.Provider)
		issued      saml.NameIDFormat
		encrypt     bool
		unsolicited bool
		other       func(sp *samlsp.Provider) saml.SubjectConfirmation
		expected    *saml.StatusError
	}{
		// SAMLCore §3.4.1.1 (errata E15).
		{name: "ShouldAcceptRequestedFormat", have: func(sp *samlsp.Provider) { spConfig(sp).AuthnNameIDFormat = saml.PersistentNameIDFormat }, issued: saml.PersistentNameIDFormat},
		{name: "ShouldRefuseOtherFormat", have: func(sp *samlsp.Provider) { spConfig(sp).AuthnNameIDFormat = saml.PersistentNameIDFormat }, issued: saml.EmailAddressNameIDFormat, expected: saml.ErrNameIDPolicyNotMet},
		{name: "ShouldRefuseOtherFormatThatIsEncrypted", have: func(sp *samlsp.Provider) { spConfig(sp).AuthnNameIDFormat = saml.PersistentNameIDFormat }, issued: saml.EmailAddressNameIDFormat, encrypt: true, expected: saml.ErrNameIDPolicyNotMet},
		{name: "ShouldRefuseNoFormat", have: func(sp *samlsp.Provider) { spConfig(sp).AuthnNameIDFormat = saml.PersistentNameIDFormat }, expected: saml.ErrNameIDPolicyNotMet},
		{name: "ShouldAcceptOtherFormatWhenAllowed", have: func(sp *samlsp.Provider) {
			spConfig(sp).AuthnNameIDFormat, spConfig(sp).AllowOtherNameIDFormat = saml.PersistentNameIDFormat, true
		}, issued: saml.EmailAddressNameIDFormat},
		{name: "ShouldAcceptAnyFormatForUnspecified", have: func(sp *samlsp.Provider) { spConfig(sp).AuthnNameIDFormat = saml.UnspecifiedNameIDFormat }, issued: saml.EmailAddressNameIDFormat},
		{name: "ShouldAcceptAnyFormatByDefault", have: func(*samlsp.Provider) {}, issued: saml.EmailAddressNameIDFormat},
		{name: "ShouldAcceptOtherFormatWithoutRequest", have: func(sp *samlsp.Provider) {
			spConfig(sp).AuthnNameIDFormat, spConfig(sp).AllowIDPInitiated = saml.PersistentNameIDFormat, true
		}, issued: saml.EmailAddressNameIDFormat, unsolicited: true},
		// SAMLCore §3.4.1.1.
		{name: "ShouldAcceptEncryptedID", have: func(sp *samlsp.Provider) { spConfig(sp).EncryptNameID = true }, issued: saml.EmailAddressNameIDFormat, encrypt: true},
		{name: "ShouldRefusePlaintext", have: func(sp *samlsp.Provider) { spConfig(sp).EncryptNameID = true }, issued: saml.EmailAddressNameIDFormat, expected: saml.ErrNameIDPolicyNotMet},
		{name: "ShouldAcceptPlaintextWhenAllowed", have: func(sp *samlsp.Provider) {
			spConfig(sp).EncryptNameID, spConfig(sp).AllowPlaintextNameID = true, true
		}, issued: saml.EmailAddressNameIDFormat},
		{name: "ShouldAcceptPlaintextWithoutRequest", have: func(sp *samlsp.Provider) {
			spConfig(sp).EncryptNameID, spConfig(sp).AllowIDPInitiated = true, true
		}, issued: saml.EmailAddressNameIDFormat, unsolicited: true},
		{name: "ShouldAcceptOtherFormatWithoutRequestThatAnotherConfirmationNames", have: func(sp *samlsp.Provider) {
			spConfig(sp).AuthnNameIDFormat, spConfig(sp).AllowIDPInitiated = saml.PersistentNameIDFormat, true
		}, issued: saml.EmailAddressNameIDFormat, unsolicited: true, other: func(*samlsp.Provider) saml.SubjectConfirmation {
			return saml.SubjectConfirmation{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches", SubjectConfirmationData: &saml.SubjectConfirmationData{InResponseTo: "id-request"}}
		}},
		{name: "ShouldAcceptOtherFormatWithoutRequestThatAnExpiredConfirmationNames", have: func(sp *samlsp.Provider) {
			spConfig(sp).AuthnNameIDFormat, spConfig(sp).AllowIDPInitiated = saml.PersistentNameIDFormat, true
		}, issued: saml.EmailAddressNameIDFormat, unsolicited: true, other: func(sp *samlsp.Provider) saml.SubjectConfirmation {
			return saml.SubjectConfirmation{Method: samlcore.BearerSubjectConfirmationMethod, SubjectConfirmationData: &saml.SubjectConfirmationData{
				InResponseTo: "id-request", Recipient: spConfig(sp).AcsURL.String(), NotOnOrAfter: saml.RelaxedTime{Time: time.Unix(0, 0)},
			}}
		}},
		{name: "ShouldAcceptEncryptedIDForEncryptedFormat", have: func(sp *samlsp.Provider) { spConfig(sp).AuthnNameIDFormat = saml.EncryptedNameIDFormat }, issued: saml.EmailAddressNameIDFormat, encrypt: true},
		{name: "ShouldRefusePlaintextForEncryptedFormat", have: func(sp *samlsp.Provider) { spConfig(sp).AuthnNameIDFormat = saml.EncryptedNameIDFormat }, issued: saml.EmailAddressNameIDFormat, expected: saml.ErrNameIDPolicyNotMet},
		// SAMLCore §3.4.1.1 (errata E6).
		{name: "ShouldAcceptAnyFormatThatIsEncrypted", have: func(sp *samlsp.Provider) {
			spConfig(sp).EncryptNameID, spConfig(sp).AuthnNameIDFormat = true, saml.PersistentNameIDFormat
		}, issued: saml.EmailAddressNameIDFormat, encrypt: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, encryptedPartsSession))
			req.Assertion.Subject.NameID = &saml.NameID{Format: string(tc.issued), Value: "alice"}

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
			assert.Equal(t, saml.NameID{Format: string(tc.issued), Value: "alice"}, *actual.Assertion().Subject.NameID)
		})
	}
}
