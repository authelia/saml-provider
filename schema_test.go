// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttributeXMLRoundTrip(t *testing.T) {
	expected := Attribute{
		FriendlyName: "TestFriendlyName",
		Name:         "TestName",
		NameFormat:   "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
		Values: []AttributeValue{{
			Type:  "xs:string",
			Value: "test",
		}},
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.Element())
	doc.Root().CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, "<saml:Attribute FriendlyName=\"TestFriendlyName\" Name=\"TestName\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:basic\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:AttributeValue xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xsi:type=\"xs:string\">test</saml:AttributeValue></saml:Attribute>",
		string(x))

	var actual Attribute

	err = xml.Unmarshal(x, &actual)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)
}

func TestAudienceRestrictionXMLRoundTrip(t *testing.T) {
	expected := AudienceRestriction{
		Audiences: []Audience{
			{Value: "https://sp.example.com/saml2/metadata"},
			{Value: "https://other.example.com/"},
		},
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.Element())
	doc.Root().CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	x, err := doc.WriteToBytes()
	require.NoError(t, err)
	assert.Equal(t, "<saml:AudienceRestriction xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience><saml:Audience>https://other.example.com/</saml:Audience></saml:AudienceRestriction>", string(x))

	var actual AudienceRestriction
	require.NoError(t, xml.Unmarshal(x, &actual))
	assert.Equal(t, expected, actual)
}

func TestNameIDFormat(t *testing.T) {
	var emptyString string

	el := NameIDPolicy{
		Format: &emptyString,
	}
	doc := etree.NewDocument()
	doc.SetRoot(el.Element())
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, "<samlp:NameIDPolicy/>",
		string(x))
}

func TestAuthnStatementXMLRoundTrip(t *testing.T) {
	authnInstant := time.Date(2020, 7, 21, 12, 30, 45, 0, time.UTC)
	sessionNotOnOrAfter := time.Date(2020, 7, 22, 15, 0, 0, 0, time.UTC)
	expected := AuthnStatement{
		AuthnInstant:        RelaxedTime{Time: authnInstant},
		SessionIndex:        "index",
		SessionNotOnOrAfter: &RelaxedTime{Time: sessionNotOnOrAfter},
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.Element())
	doc.Root().CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, `<saml:AuthnStatement AuthnInstant="2020-07-21T12:30:45Z" SessionIndex="index" SessionNotOnOrAfter="2020-07-22T15:00:00Z" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:AuthnContext/></saml:AuthnStatement>`,
		string(x))

	var actual AuthnStatement

	err = xml.Unmarshal(x, &actual)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	x, err = xml.Marshal(expected)
	assert.NoError(t, err)
	assert.Equal(t, `<AuthnStatement AuthnInstant="2020-07-21T12:30:45Z" SessionIndex="index" SessionNotOnOrAfter="2020-07-22T15:00:00Z"><AuthnContext xmlns="urn:oasis:names:tc:SAML:2.0:assertion"></AuthnContext></AuthnStatement>`,
		string(x))
}

func TestAuthnStatementMarshalWithoutSessionNotOnOrAfter(t *testing.T) {
	authnInstant := time.Date(2020, 7, 21, 12, 30, 45, 0, time.UTC)
	expected := AuthnStatement{
		AuthnInstant:        RelaxedTime{Time: authnInstant},
		SessionIndex:        "index",
		SessionNotOnOrAfter: nil,
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.Element())
	doc.Root().CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, `<saml:AuthnStatement AuthnInstant="2020-07-21T12:30:45Z" SessionIndex="index" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:AuthnContext/></saml:AuthnStatement>`,
		string(x))

	var actual AuthnStatement

	err = xml.Unmarshal(x, &actual)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)
}

func TestRequestedAuthnContext(t *testing.T) {
	expected := RequestedAuthnContext{
		Comparison: "comparison",
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.Element())
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, `<samlp:RequestedAuthnContext Comparison="comparison"/>`,
		string(x))
}

func TestArtifactResolveElement(t *testing.T) {
	issueInstant := time.Date(2020, 7, 21, 12, 30, 45, 0, time.UTC)
	expected := ArtifactResolve{
		XMLName:      xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:protocol", Local: "ArtifactResolve"},
		ID:           "index",
		Version:      "version",
		IssueInstant: RelaxedTime{Time: issueInstant},
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.Element())
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, `<samlp:ArtifactResolve xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="index" Version="version" IssueInstant="2020-07-21T12:30:45Z"><samlp:Artifact/></samlp:ArtifactResolve>`,
		string(x))

	var actual ArtifactResolve

	err = xml.Unmarshal(x, &actual)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	x, err = xml.Marshal(expected)
	assert.NoError(t, err)
	assert.Equal(t, `<ArtifactResolve xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="index" Version="version" IssueInstant="2020-07-21T12:30:45Z"><Artifact xmlns="urn:oasis:names:tc:SAML:2.0:protocol"></Artifact></ArtifactResolve>`,
		string(x))
}

func TestArtifactResolveSoapRequest(t *testing.T) {
	issueInstant := time.Date(2020, 7, 21, 12, 30, 45, 0, time.UTC)
	expected := ArtifactResolve{
		ID:           "index",
		Version:      "version",
		IssueInstant: RelaxedTime{Time: issueInstant},
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.SoapRequest())
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><samlp:ArtifactResolve xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="index" Version="version" IssueInstant="2020-07-21T12:30:45Z"><samlp:Artifact/></samlp:ArtifactResolve></soapenv:Body></soapenv:Envelope>`,
		string(x))
}

func TestArtifactResponseElement(t *testing.T) {
	issueInstant := time.Date(2020, 7, 21, 12, 30, 45, 0, time.UTC)
	status := Status{
		XMLName: xml.Name{
			Space: "urn:oasis:names:tc:SAML:2.0:protocol",
			Local: "Status",
		},
		StatusCode: StatusCode{
			XMLName: xml.Name{
				Space: "urn:oasis:names:tc:SAML:2.0:protocol",
				Local: "StatusCode",
			},
			Value: "value",
		},
	}
	expected := ArtifactResponse{
		XMLName:      xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:protocol", Local: "ArtifactResponse"},
		ID:           "index",
		InResponseTo: "ID",
		Version:      "version",
		IssueInstant: RelaxedTime{Time: issueInstant},
		Status:       status,
		Response: &Response{
			XMLName:      xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:protocol", Local: "Response"},
			ID:           "index",
			InResponseTo: "ID",
			Version:      "version",
			Destination:  "destination",
			Consent:      "consent",
			Status:       status,
			IssueInstant: RelaxedTime{Time: issueInstant},
		},
	}

	doc := etree.NewDocument()
	doc.SetRoot(mustElement(expected.Element()))
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, `<samlp:ArtifactResponse xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="index" InResponseTo="ID" Version="version" IssueInstant="2020-07-21T12:30:45Z"><samlp:Status><samlp:StatusCode Value="value"/></samlp:Status><samlp:Response xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="index" InResponseTo="ID" Version="version" IssueInstant="2020-07-21T12:30:45Z" Destination="destination" Consent="consent"><samlp:Status><samlp:StatusCode Value="value"/></samlp:Status></samlp:Response></samlp:ArtifactResponse>`,
		string(x))

	var actual ArtifactResponse

	err = xml.Unmarshal(x, &actual)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	x, err = xml.Marshal(expected)
	assert.NoError(t, err)
	assert.Equal(t, `<ArtifactResponse xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="index" InResponseTo="ID" Version="version" IssueInstant="2020-07-21T12:30:45Z"><Status xmlns="urn:oasis:names:tc:SAML:2.0:protocol"><StatusCode xmlns="urn:oasis:names:tc:SAML:2.0:protocol" Value="value"></StatusCode></Status><Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="index" InResponseTo="ID" Version="version" IssueInstant="2020-07-21T12:30:45Z" Destination="destination" Consent="consent"><Status xmlns="urn:oasis:names:tc:SAML:2.0:protocol"><StatusCode xmlns="urn:oasis:names:tc:SAML:2.0:protocol" Value="value"></StatusCode></Status></Response></ArtifactResponse>`,
		string(x))
}

func TestLogoutRequestXMLRoundTrip(t *testing.T) {
	issueInstant := time.Date(2021, 10, 8, 12, 30, 0, 0, time.UTC)
	notOnOrAfter := time.Date(2021, 10, 8, 12, 35, 0, 0, time.UTC)
	expected := LogoutRequest{
		XMLName:      xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:protocol", Local: "LogoutRequest"},
		ID:           "request-id",
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: issueInstant},
		NotOnOrAfter: &RelaxedTime{Time: notOnOrAfter},
		Issuer: &Issuer{
			XMLName: xml.Name{
				Space: "urn:oasis:names:tc:SAML:2.0:assertion",
				Local: "Issuer",
			},
			Value: "uri:issuer",
		},
		NameID: &NameID{
			Value: "name-id",
		},
		SessionIndexes: []SessionIndex{{
			Value: "index",
		}},
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.Element())
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, `<samlp:LogoutRequest xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="request-id" Version="2.0" IssueInstant="2021-10-08T12:30:00Z" NotOnOrAfter="2021-10-08T12:35:00Z"><saml:Issuer>uri:issuer</saml:Issuer><saml:NameID>name-id</saml:NameID><samlp:SessionIndex xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">index</samlp:SessionIndex></samlp:LogoutRequest>`,
		string(x))

	var actual LogoutRequest

	err = xml.Unmarshal(x, &actual)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	x, err = xml.Marshal(expected)
	assert.NoError(t, err)
	assert.Equal(t, `<LogoutRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="request-id" Version="2.0" IssueInstant="2021-10-08T12:30:00Z" NotOnOrAfter="2021-10-08T12:35:00Z"><Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion" NameQualifier="" SPNameQualifier="" Format="" SPProvidedID="">uri:issuer</Issuer><NameID xmlns="urn:oasis:names:tc:SAML:2.0:assertion" NameQualifier="" SPNameQualifier="" Format="" SPProvidedID="">name-id</NameID><SessionIndex xmlns="urn:oasis:names:tc:SAML:2.0:protocol">index</SessionIndex></LogoutRequest>`,
		string(x))
}

func TestLogoutRequestMarshalWithoutNotOnOrAfter(t *testing.T) {
	issueInstant := time.Date(2021, 10, 8, 12, 30, 0, 0, time.UTC)
	expected := LogoutRequest{
		XMLName:      xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:protocol", Local: "LogoutRequest"},
		ID:           "request-id",
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: issueInstant},
		Issuer: &Issuer{
			XMLName: xml.Name{
				Space: "urn:oasis:names:tc:SAML:2.0:assertion",
				Local: "Issuer",
			},
			Value: "uri:issuer",
		},
		NameID: &NameID{
			Value: "name-id",
		},
		SessionIndexes: []SessionIndex{{
			Value: "index",
		}},
	}

	doc := etree.NewDocument()
	doc.SetRoot(expected.Element())
	x, err := doc.WriteToBytes()
	assert.NoError(t, err)
	assert.Equal(t, `<samlp:LogoutRequest xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="request-id" Version="2.0" IssueInstant="2021-10-08T12:30:00Z"><saml:Issuer>uri:issuer</saml:Issuer><saml:NameID>name-id</saml:NameID><samlp:SessionIndex xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">index</samlp:SessionIndex></samlp:LogoutRequest>`,
		string(x))

	var actual LogoutRequest

	err = xml.Unmarshal(x, &actual)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)
}
