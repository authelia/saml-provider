// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSPRejectsSubjectWithTwoIdentifiers(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	encrypter := &samlcore.ElementEncrypter{Certificate: test.SPCertificate, Encrypter: testElementEncrypter(t).Encrypter}

	encryptedID, err := encrypter.EncryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	testCases := []struct {
		name string
		have func(subject *etree.Element)
	}{
		{name: "NameIDAndEncryptedID", have: func(subject *etree.Element) {
			subject.AddChild((&saml.NameID{Value: "mallory"}).Element())
			subject.AddChild(encryptedID.Copy())
		}},
		{name: "TwoEncryptedIDS", have: func(subject *etree.Element) {
			subject.AddChild(encryptedID.Copy())
			subject.AddChild(encryptedID.Copy())
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assertion := etree.NewElement("saml:Assertion")
			assertion.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
			tc.have(assertion.CreateElement("saml:Subject"))

			err := test.SP.decryptAssertionParts(context.Background(), reparse(t, assertion))
			assert.ErrorContains(t, err, "the Subject has more than one identifier")
		})
	}

	t.Run("OneEncryptedID", func(t *testing.T) {
		assertion := etree.NewElement("saml:Assertion")
		assertion.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
		assertion.CreateElement("saml:Subject").AddChild(encryptedID.Copy())

		el := reparse(t, assertion)
		require.NoError(t, test.SP.decryptAssertionParts(context.Background(), el))
		assert.Nil(t, el.FindElement("./Subject/EncryptedID"))
		assert.Equal(t, testEncryptedNameID.Value, el.FindElement("./Subject/NameID").Text())
	})
}
