// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestManageNameIDRequestElement(t *testing.T) {
	issueInstant := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	request := &saml.ManageNameIDRequest{
		ID:           "id-1",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: issueInstant},
		Destination:  "https://idp.example.com/saml/mni",
		Consent:      "urn:oasis:names:tc:SAML:2.0:consent:unspecified",
		Issuer:       &saml.Issuer{Value: "https://sp.example.com"},
		NameID:       &saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "p-1", SPProvidedID: "old"},
		NewID:        "new",
	}

	el := request.Element()
	assert.Equal(t, el.NamespaceURI(), xmlutil.SAMLProtocolNS)
	assert.Equal(t, childTags(el), []string{"Issuer", "NameID", "NewID"})

	var parsed saml.ManageNameIDRequest
	require.NoError(t, UnmarshalElement(el, &parsed))
	assert.Equal(t, parsed.ID, "id-1")
	assert.True(t, parsed.IssueInstant.Equal(issueInstant))
	assert.Equal(t, parsed.Destination, request.Destination)
	assert.Equal(t, parsed.Consent, request.Consent)
	assert.Equal(t, *parsed.NameID, *request.NameID)
	assert.Equal(t, parsed.NewID, "new")
	assert.False(t, parsed.Terminate)

	request.NewID, request.Terminate = "", true
	el = request.Element()
	assert.Equal(t, childTags(el), []string{"Issuer", "NameID", "Terminate"})

	parsed = saml.ManageNameIDRequest{}
	require.NoError(t, UnmarshalElement(el, &parsed))
	assert.True(t, parsed.Terminate)
	assert.Equal(t, parsed.NewID, "")

	request.EncryptedID, request.NewEncryptedID = etree.NewElement("saml:EncryptedID"), etree.NewElement("samlp:NewEncryptedID")
	assert.Equal(t, childTags(request.Element()), []string{"Issuer", "EncryptedID", "NewEncryptedID"})
}

func TestManageNameIDResponseElement(t *testing.T) {
	response := &saml.ManageNameIDResponse{
		ID:           "id-2",
		InResponseTo: "id-1",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)},
		Destination:  "https://sp.example.com/mni",
		Issuer:       &saml.Issuer{Value: "https://idp.example.com"},
		Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusRequester, StatusCode: &saml.StatusCode{Value: saml.StatusUnknownPrincipal}}},
	}

	el := response.Element()
	assert.Equal(t, childTags(el), []string{"Issuer", "Status"})

	var parsed saml.ManageNameIDResponse
	require.NoError(t, UnmarshalElement(el, &parsed))
	assert.Equal(t, parsed.InResponseTo, "id-1")
	assert.Equal(t, parsed.Destination, response.Destination)
	assert.Equal(t, parsed.Status.StatusCode.StatusCode.Value, saml.StatusUnknownPrincipal)
}

func TestNameIDMappingElements(t *testing.T) {
	format, target, allowCreate := string(saml.PersistentNameIDFormat), "https://sp-b.example.com", true

	request := &saml.NameIDMappingRequest{
		ID:           "id-1",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)},
		Issuer:       &saml.Issuer{Value: "https://sp.example.com"},
		NameID:       &saml.NameID{Value: "p-1"},
		NameIDPolicy: &saml.NameIDPolicy{Format: &format, SPNameQualifier: &target, AllowCreate: &allowCreate},
	}

	el := request.Element()
	assert.Equal(t, childTags(el), []string{"Issuer", "NameID", "NameIDPolicy"})

	var parsed saml.NameIDMappingRequest
	require.NoError(t, UnmarshalElement(el, &parsed))
	assert.Equal(t, parsed.NameID.Value, "p-1")
	assert.Equal(t, *parsed.NameIDPolicy.Format, format)
	assert.Equal(t, *parsed.NameIDPolicy.SPNameQualifier, target)
	assert.True(t, *parsed.NameIDPolicy.AllowCreate)

	request.EncryptedID = etree.NewElement("saml:EncryptedID")
	assert.Equal(t, childTags(request.Element()), []string{"Issuer", "EncryptedID", "NameIDPolicy"})

	response := &saml.NameIDMappingResponse{
		ID:           "id-2",
		InResponseTo: "id-1",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)},
		Issuer:       &saml.Issuer{Value: "https://idp.example.com"},
		Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
		NameID:       &saml.NameID{Value: "b-1"},
	}

	el = response.Element()
	assert.Equal(t, childTags(el), []string{"Issuer", "Status", "NameID"})

	var parsedResponse saml.NameIDMappingResponse
	require.NoError(t, UnmarshalElement(el, &parsedResponse))
	assert.Equal(t, parsedResponse.NameID.Value, "b-1")
	assert.Equal(t, parsedResponse.InResponseTo, "id-1")

	response.EncryptedID = etree.NewElement("saml:EncryptedID")
	assert.Equal(t, childTags(response.Element()), []string{"Issuer", "Status", "EncryptedID"})

	response.NameID, response.EncryptedID = nil, nil
	el = response.Element()
	assert.Equal(t, childTags(el), []string{"Issuer", "Status", "NameID"})
	assert.Equal(t, el.FindElement("./NameID").Text(), "")
}

func childTags(el *etree.Element) []string {
	children := el.ChildElements()
	tags := make([]string, 0, len(children))

	for _, child := range children {
		tags = append(tags, child.Tag)
	}

	return tags
}
