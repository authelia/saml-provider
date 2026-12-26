// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestSPAcceptsOneIdentifierItUnderstands(t *testing.T) {
	const (
		baseID   = "identified with a BaseID, which is not supported"
		multiple = "has more than one identifier"
	)

	element := func(t *testing.T, req *AuthnRequest, tag string) *etree.Element {
		t.Helper()

		switch tag {
		case "NameID":
			return (&saml.NameID{Value: "mallory"}).Element()
		case "EncryptedID":
			encrypter, err := req.elementEncrypter()
			require.NoError(t, err)

			el, err := encrypter.EncryptNameID(&saml.NameID{Value: "mallory"})
			require.NoError(t, err)

			return el
		default:
			el := etree.NewElement("saml:BaseID")
			el.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
			el.CreateAttr("xmlns:x", "urn:example:identifiers")
			el.CreateAttr("xsi:type", "x:BadgeType")

			return el
		}
	}

	for name, tc := range map[string]struct {
		parent string
		tags   []string
		err    string
	}{
		"subject without an identifier":                 {parent: "Subject"},
		"subject with a NameID":                         {parent: "Subject", tags: []string{"NameID"}},
		"subject with an EncryptedID":                   {parent: "Subject", tags: []string{"EncryptedID"}},
		"subject with a BaseID":                         {parent: "Subject", tags: []string{"BaseID"}, err: baseID},
		"subject with two NameIDs":                      {parent: "Subject", tags: []string{"NameID", "NameID"}, err: multiple},
		"subject with a NameID and an EncryptedID":      {parent: "Subject", tags: []string{"NameID", "EncryptedID"}, err: multiple},
		"subject with a BaseID and a NameID":            {parent: "Subject", tags: []string{"BaseID", "NameID"}, err: multiple},
		"subject with a BaseID and an EncryptedID":      {parent: "Subject", tags: []string{"BaseID", "EncryptedID"}, err: multiple},
		"confirmation with a NameID":                    {parent: "Subject/SubjectConfirmation", tags: []string{"NameID"}},
		"confirmation with an EncryptedID":              {parent: "Subject/SubjectConfirmation", tags: []string{"EncryptedID"}},
		"confirmation with a BaseID":                    {parent: "Subject/SubjectConfirmation", tags: []string{"BaseID"}, err: baseID},
		"confirmation with two NameIDs":                 {parent: "Subject/SubjectConfirmation", tags: []string{"NameID", "NameID"}, err: multiple},
		"confirmation with a BaseID and an EncryptedID": {parent: "Subject/SubjectConfirmation", tags: []string{"BaseID", "EncryptedID"}, err: multiple},
	} {
		t.Run(name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)

			assertion, err := parseAssertionChangedBeforeSigning(t, test, req, func(assertionEl *etree.Element) {
				parentEl := assertionEl.FindElement("./" + tc.parent)
				if nameIDEl := parentEl.SelectElement("NameID"); nameIDEl != nil {
					parentEl.RemoveChild(nameIDEl)
				}

				for i, tag := range tc.tags {
					parentEl.InsertChildAt(i, element(t, req, tag))
				}
			})
			if tc.err != "" {
				require.ErrorContains(t, privateError(err), tc.err)
				assert.Nil(t, assertion)

				return
			}

			require.NoError(t, privateError(err))

			switch {
			case tc.parent != "Subject":
				assert.Equal(t, "mallory", assertion.Subject.SubjectConfirmations[0].NameID.Value)
			case len(tc.tags) == 0:
				assert.Nil(t, assertion.Subject.NameID)
			default:
				assert.Equal(t, "mallory", assertion.Subject.NameID.Value)
			}
		})
	}
}

func TestSPRefusesAnAssertionWithTwoSubjects(t *testing.T) {
	test, req := encryptedPartsRequest(t)

	_, err := parseAssertionChangedBeforeSigning(t, test, req, func(assertionEl *etree.Element) {
		subjectEl := assertionEl.SelectElement("Subject")
		other := subjectEl.Copy()
		other.SelectElement("NameID").SetText("mallory")
		assertionEl.InsertChildAt(subjectEl.Index()+1, other)
	})
	require.ErrorContains(t, privateError(err), "more than one Subject")
}

func TestSPIgnoresAnIdentifierOfAnotherNamespace(t *testing.T) {
	test, req := encryptedPartsRequest(t)

	assertion, err := parseAssertionChangedBeforeSigning(t, test, req, func(assertionEl *etree.Element) {
		el := etree.NewElement("x:BaseID")
		el.CreateAttr("xmlns:x", "urn:example:identifiers")
		assertionEl.SelectElement("Subject").AddChild(el)
	})
	require.NoError(t, privateError(err))
	assert.Equal(t, encryptedPartsSession.NameID, assertion.Subject.NameID.Value)
}

func parseAssertionChangedBeforeSigning(t *testing.T, test *IdentityProviderTest, req *AuthnRequest, change func(assertionEl *etree.Element)) (*saml.Assertion, error) {
	t.Helper()

	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(samlcore.RequestContext(req.HTTPRequest), req, encryptedPartsSession))

	assertionEl := mustElement(req.Assertion.Element())
	change(assertionEl)

	signingContext, err := req.IDP.defaultSigningContext(samlcore.RequestContext(req.HTTPRequest), &signingExchange{})
	require.NoError(t, err)

	req.assertionEl, err = signingContext.SignEnveloped(assertionEl)
	require.NoError(t, err)
	require.NoError(t, req.MakeResponse())

	doc := etree.NewDocument()
	doc.SetRoot(req.responseEl)

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	assertion, err := test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)

	return assertion.Assertion(), err
}
