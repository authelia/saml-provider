package saml

import (
	"encoding/xml"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// namespaceTestDeclarations declares the SAML prefixes and x, a namespace that is not SAML's, which an element of the
// same local name as a SAML one is put in.
const namespaceTestDeclarations = `xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` +
	`xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:x="urn:evil"`

// namespaceTestAssertion returns an assertion that declares the prefixes of namespaceTestDeclarations, with content
// after its Issuer.
func namespaceTestAssertion(content string) string {
	return `<saml:Assertion ` + namespaceTestDeclarations + ` ID="id-assertion" Version="2.0" IssueInstant="2026-11-29T00:00:00Z">` +
		`<saml:Issuer>https://idp.example.com/</saml:Issuer>` + content + `</saml:Assertion>`
}

func TestAssertionIgnoresElementsOfOtherNamespaces(t *testing.T) {
	testCases := []struct {
		name    string
		content string
		check   func(t *testing.T, assertion *Assertion)
	}{
		{
			"NameID that is the only one of the Subject",
			`<saml:Subject><x:NameID>mallory</x:NameID></saml:Subject>`,
			func(t *testing.T, assertion *Assertion) {
				require.NotNil(t, assertion.Subject)
				assert.Nil(t, assertion.Subject.NameID)
			},
		},
		{
			"NameID after that of the Subject",
			`<saml:Subject><saml:NameID>alice</saml:NameID><x:NameID>mallory</x:NameID></saml:Subject>`,
			func(t *testing.T, assertion *Assertion) {
				require.NotNil(t, assertion.Subject)
				require.NotNil(t, assertion.Subject.NameID)
				assert.Equal(t, "alice", assertion.Subject.NameID.Value)
			},
		},
		{
			"Subject",
			`<x:Subject><saml:NameID>mallory</saml:NameID></x:Subject>`,
			func(t *testing.T, assertion *Assertion) {
				assert.Nil(t, assertion.Subject)
			},
		},
		{
			"SubjectConfirmation",
			`<saml:Subject><x:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/></saml:Subject>`,
			func(t *testing.T, assertion *Assertion) {
				require.NotNil(t, assertion.Subject)
				assert.Len(t, assertion.Subject.SubjectConfirmations, 0)
			},
		},
		{
			"NameID and SubjectConfirmationData of a SubjectConfirmation",
			`<saml:Subject><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
				`<x:NameID>mallory</x:NameID>` +
				`<x:SubjectConfirmationData Recipient="https://sp.example.com/saml2/acs" InResponseTo="id-request"/>` +
				`</saml:SubjectConfirmation></saml:Subject>`,
			func(t *testing.T, assertion *Assertion) {
				require.NotNil(t, assertion.Subject)
				require.Len(t, assertion.Subject.SubjectConfirmations, 1)
				assert.Nil(t, assertion.Subject.SubjectConfirmations[0].NameID)
				assert.Nil(t, assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData)
			},
		},
		{
			"Conditions",
			`<x:Conditions NotOnOrAfter="2126-11-29T00:00:00Z"><saml:AudienceRestriction><saml:Audience>https://sp.example.com/</saml:Audience></saml:AudienceRestriction></x:Conditions>`,
			func(t *testing.T, assertion *Assertion) {
				assert.Nil(t, assertion.Conditions)
			},
		},
		{
			"AudienceRestriction",
			`<saml:Conditions><x:AudienceRestriction><saml:Audience>https://sp.example.com/</saml:Audience></x:AudienceRestriction></saml:Conditions>`,
			func(t *testing.T, assertion *Assertion) {
				require.NotNil(t, assertion.Conditions)
				assert.Len(t, assertion.Conditions.AudienceRestrictions, 0)
			},
		},
		{
			"Audience",
			`<saml:Conditions><saml:AudienceRestriction><saml:Audience>https://sp.example.com/</saml:Audience><x:Audience>https://evil.example.com/</x:Audience></saml:AudienceRestriction></saml:Conditions>`,
			func(t *testing.T, assertion *Assertion) {
				require.NotNil(t, assertion.Conditions)
				require.Len(t, assertion.Conditions.AudienceRestrictions, 1)
				assert.Equal(t, []Audience{{Value: "https://sp.example.com/"}}, assertion.Conditions.AudienceRestrictions[0].Audiences)
			},
		},
		{
			"OneTimeUse and ProxyRestriction",
			`<saml:Conditions><x:OneTimeUse/><x:ProxyRestriction Count="5"/></saml:Conditions>`,
			func(t *testing.T, assertion *Assertion) {
				require.NotNil(t, assertion.Conditions)
				assert.Nil(t, assertion.Conditions.OneTimeUse)
				assert.Nil(t, assertion.Conditions.ProxyRestriction)
			},
		},
		{
			"Audience of a ProxyRestriction",
			`<saml:Conditions><saml:ProxyRestriction><x:Audience>https://evil.example.com/</x:Audience></saml:ProxyRestriction></saml:Conditions>`,
			func(t *testing.T, assertion *Assertion) {
				require.NotNil(t, assertion.Conditions)
				require.NotNil(t, assertion.Conditions.ProxyRestriction)
				assert.Len(t, assertion.Conditions.ProxyRestriction.Audiences, 0)
			},
		},
		{
			"AuthnStatement",
			`<x:AuthnStatement AuthnInstant="2026-11-29T00:00:00Z"><saml:AuthnContext/></x:AuthnStatement>`,
			func(t *testing.T, assertion *Assertion) {
				assert.Len(t, assertion.AuthnStatements, 0)
			},
		},
		{
			"SubjectLocality, AuthnContext and AuthnContextClassRef",
			`<saml:AuthnStatement AuthnInstant="2026-11-29T00:00:00Z"><x:SubjectLocality Address="192.0.2.1"/>` +
				`<x:AuthnContext><saml:AuthnContextClassRef>urn:evil</saml:AuthnContextClassRef></x:AuthnContext>` +
				`</saml:AuthnStatement>` +
				`<saml:AuthnStatement AuthnInstant="2026-11-29T00:00:00Z"><saml:AuthnContext>` +
				`<x:AuthnContextClassRef>urn:evil</x:AuthnContextClassRef>` +
				`</saml:AuthnContext></saml:AuthnStatement>`,
			func(t *testing.T, assertion *Assertion) {
				require.Len(t, assertion.AuthnStatements, 2)
				assert.Nil(t, assertion.AuthnStatements[0].SubjectLocality)
				assert.Nil(t, assertion.AuthnStatements[0].AuthnContext.AuthnContextClassRef)
				assert.Nil(t, assertion.AuthnStatements[1].AuthnContext.AuthnContextClassRef)
			},
		},
		{
			"AttributeStatement",
			`<x:AttributeStatement><saml:Attribute Name="urn:oasis:names:tc:SAML:attribute:subject-id"><saml:AttributeValue>mallory</saml:AttributeValue></saml:Attribute></x:AttributeStatement>`,
			func(t *testing.T, assertion *Assertion) {
				assert.Len(t, assertion.AttributeStatements, 0)
			},
		},
		{
			"Attribute",
			`<saml:AttributeStatement><x:Attribute Name="urn:oasis:names:tc:SAML:attribute:subject-id"><saml:AttributeValue>mallory</saml:AttributeValue></x:Attribute></saml:AttributeStatement>`,
			func(t *testing.T, assertion *Assertion) {
				require.Len(t, assertion.AttributeStatements, 1)
				assert.Len(t, assertion.AttributeStatements[0].Attributes, 0)
			},
		},
		{
			"AttributeValue and its NameID",
			`<saml:AttributeStatement><saml:Attribute Name="urn:oasis:names:tc:SAML:attribute:subject-id">` +
				`<x:AttributeValue>mallory</x:AttributeValue>` +
				`<saml:AttributeValue><x:NameID>mallory</x:NameID></saml:AttributeValue>` +
				`</saml:Attribute></saml:AttributeStatement>`,
			func(t *testing.T, assertion *Assertion) {
				require.Len(t, assertion.AttributeStatements, 1)
				require.Len(t, assertion.AttributeStatements[0].Attributes, 1)
				require.Len(t, assertion.AttributeStatements[0].Attributes[0].Values, 1)
				assert.Nil(t, assertion.AttributeStatements[0].Attributes[0].Values[0].NameID)
			},
		},
		{
			"Signature",
			`<x:Signature/>`,
			func(t *testing.T, assertion *Assertion) {
				assert.Nil(t, assertion.Signature)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var assertion Assertion

			require.NoError(t, xml.Unmarshal([]byte(namespaceTestAssertion(tc.content)), &assertion))
			tc.check(t, &assertion)
		})
	}
}

func TestAssertionBindsElementsOfTheAssertionNamespace(t *testing.T) {
	content := `<ds:Signature/>` +
		`<saml:Subject><saml:NameID>alice</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
		`<saml:NameID>alice</saml:NameID><saml:SubjectConfirmationData Recipient="https://sp.example.com/saml2/acs"/></saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions><saml:AudienceRestriction><saml:Audience>https://sp.example.com/</saml:Audience></saml:AudienceRestriction>` +
		`<saml:OneTimeUse/><saml:ProxyRestriction Count="1"><saml:Audience>https://other.example.com/</saml:Audience></saml:ProxyRestriction></saml:Conditions>` +
		`<saml:AuthnStatement AuthnInstant="2026-11-29T00:00:00Z"><saml:SubjectLocality Address="192.0.2.1"/>` +
		`<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
		`<saml:AttributeStatement><saml:Attribute Name="uid"><saml:AttributeValue>alice</saml:AttributeValue>` +
		`<saml:AttributeValue><saml:NameID>alice</saml:NameID></saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`

	var assertion Assertion

	require.NoError(t, xml.Unmarshal([]byte(namespaceTestAssertion(content)), &assertion))

	assert.NotNil(t, assertion.Signature)
	require.NotNil(t, assertion.Subject)
	require.NotNil(t, assertion.Subject.NameID)
	assert.Equal(t, "alice", assertion.Subject.NameID.Value)
	require.Len(t, assertion.Subject.SubjectConfirmations, 1)
	require.NotNil(t, assertion.Subject.SubjectConfirmations[0].NameID)
	require.NotNil(t, assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData)
	assert.Equal(t, "https://sp.example.com/saml2/acs", assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient)
	require.NotNil(t, assertion.Conditions)
	require.Len(t, assertion.Conditions.AudienceRestrictions, 1)
	assert.Equal(t, []Audience{{Value: "https://sp.example.com/"}}, assertion.Conditions.AudienceRestrictions[0].Audiences)
	assert.NotNil(t, assertion.Conditions.OneTimeUse)
	require.NotNil(t, assertion.Conditions.ProxyRestriction)
	assert.Equal(t, []Audience{{Value: "https://other.example.com/"}}, assertion.Conditions.ProxyRestriction.Audiences)
	require.Len(t, assertion.AuthnStatements, 1)
	assert.NotNil(t, assertion.AuthnStatements[0].SubjectLocality)
	require.NotNil(t, assertion.AuthnStatements[0].AuthnContext.AuthnContextClassRef)
	require.Len(t, assertion.AttributeStatements, 1)
	require.Len(t, assertion.AttributeStatements[0].Attributes, 1)
	require.Len(t, assertion.AttributeStatements[0].Attributes[0].Values, 2)
	assert.Equal(t, "alice", assertion.AttributeStatements[0].Attributes[0].Values[0].Value)
	require.NotNil(t, assertion.AttributeStatements[0].Attributes[0].Values[1].NameID)
	assert.Equal(t, "alice", assertion.AttributeStatements[0].Attributes[0].Values[1].NameID.Value)
}

func TestProtocolMessagesIgnoreElementsOfOtherNamespaces(t *testing.T) {
	testCases := []struct {
		name  string
		input string
		value any
		check func(t *testing.T, value any)
	}{
		{
			"NameID of a LogoutRequest",
			`<samlp:LogoutRequest ` + namespaceTestDeclarations + ` ID="id" Version="2.0" IssueInstant="2026-11-29T00:00:00Z">` +
				`<x:Signature/><x:NameID>mallory</x:NameID></samlp:LogoutRequest>`,
			&LogoutRequest{},
			func(t *testing.T, value any) {
				request := value.(*LogoutRequest)
				assert.Nil(t, request.NameID)
				assert.Nil(t, request.Signature)
			},
		},
		{
			"Conditions of an AuthnRequest",
			`<samlp:AuthnRequest ` + namespaceTestDeclarations + ` ID="id" Version="2.0" IssueInstant="2026-11-29T00:00:00Z">` +
				`<x:Signature/><x:Conditions/></samlp:AuthnRequest>`,
			&AuthnRequest{},
			func(t *testing.T, value any) {
				request := value.(*AuthnRequest)
				assert.Nil(t, request.Conditions)
				assert.Nil(t, request.Signature)
			},
		},
		{
			"StatusDetail of a Response",
			`<samlp:Response ` + namespaceTestDeclarations + ` ID="id" Version="2.0" IssueInstant="2026-11-29T00:00:00Z">` +
				`<x:Signature/><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/><x:StatusDetail><x:Detail/></x:StatusDetail></samlp:Status>` +
				`</samlp:Response>`,
			&Response{},
			func(t *testing.T, value any) {
				response := value.(*Response)
				assert.Nil(t, response.Status.StatusDetail)
				assert.Nil(t, response.Signature)
			},
		},
		{
			"NameID of a ManageNameIDRequest",
			`<samlp:ManageNameIDRequest ` + namespaceTestDeclarations + ` ID="id" Version="2.0" IssueInstant="2026-11-29T00:00:00Z">` +
				`<x:Signature/><x:NameID>mallory</x:NameID><samlp:Terminate/></samlp:ManageNameIDRequest>`,
			&ManageNameIDRequest{},
			func(t *testing.T, value any) {
				request := value.(*ManageNameIDRequest)
				assert.Nil(t, request.NameID)
				assert.Nil(t, request.Signature)
			},
		},
		{
			"NameID of a NameIDMappingRequest",
			`<samlp:NameIDMappingRequest ` + namespaceTestDeclarations + ` ID="id" Version="2.0" IssueInstant="2026-11-29T00:00:00Z">` +
				`<x:NameID>mallory</x:NameID><samlp:NameIDPolicy/></samlp:NameIDMappingRequest>`,
			&NameIDMappingRequest{},
			func(t *testing.T, value any) {
				assert.Nil(t, value.(*NameIDMappingRequest).NameID)
			},
		},
		{
			"NameID of a NameIDMappingResponse",
			`<samlp:NameIDMappingResponse ` + namespaceTestDeclarations + ` ID="id" Version="2.0" IssueInstant="2026-11-29T00:00:00Z">` +
				`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><x:NameID>mallory</x:NameID>` +
				`</samlp:NameIDMappingResponse>`,
			&NameIDMappingResponse{},
			func(t *testing.T, value any) {
				assert.Nil(t, value.(*NameIDMappingResponse).NameID)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, xml.Unmarshal([]byte(tc.input), tc.value))
			tc.check(t, tc.value)
		})
	}
}

// TestSchemaChildElementsNameTheirNamespace checks that every field of the SAML messages and assertions which is
// unmarshalled from a child element names the namespace of that element, in its tag or in the XMLName of its type,
// so that an element of the same local name in another namespace isn't read as it.
func TestSchemaChildElementsNameTheirNamespace(t *testing.T) {
	roots := []any{
		Assertion{}, Response{}, AuthnRequest{}, LogoutRequest{}, LogoutResponse{}, ArtifactResolve{}, ArtifactResponse{},
		AttributeQuery{}, AuthnQuery{}, AssertionIDRequest{}, ManageNameIDRequest{}, ManageNameIDResponse{},
		NameIDMappingRequest{}, NameIDMappingResponse{},
	}

	w := &childElementWalker{
		namespaces: []string{samlAssertionNamespace, "urn:oasis:names:tc:SAML:2.0:protocol", xmldsigNamespace},

		// StatusDetail reads its children by hand, as any elements at all.
		seen: map[reflect.Type]bool{reflect.TypeFor[StatusDetail](): true},
	}

	for _, root := range roots {
		w.walk(reflect.TypeOf(root))
	}

	assert.Empty(t, w.unqualified, "these fields bind an element of any namespace")
}

// childElementWalker visits the struct types of this package that a type holds, and lists the fields of each that
// bind a child element without naming one of namespaces.
type childElementWalker struct {
	namespaces  []string
	seen        map[reflect.Type]bool
	unqualified []string
}

func (w *childElementWalker) walk(rt reflect.Type) {
	rt = elemType(rt)

	if rt.Kind() != reflect.Struct || rt.PkgPath() != reflect.TypeFor[Assertion]().PkgPath() || w.seen[rt] {
		return
	}

	w.seen[rt] = true

	for i := range rt.NumField() {
		field := rt.Field(i)
		tag := field.Tag.Get("xml")

		if field.Anonymous && tag == "" {
			w.walk(field.Type)

			continue
		}

		if !isChildElementField(field) {
			continue
		}

		name, _, _ := strings.Cut(tag, ",")

		space, _, qualified := strings.Cut(name, " ")
		if !qualified && name == "" {
			space, qualified = xmlNameSpace(field.Type)
		}

		if !qualified || !slices.Contains(w.namespaces, space) {
			w.unqualified = append(w.unqualified, rt.Name()+"."+field.Name)
		}

		w.walk(field.Type)
	}
}

// isChildElementField reports whether encoding/xml binds field to a child element of a given name.
func isChildElementField(field reflect.StructField) bool {
	tag := field.Tag.Get("xml")
	if !field.IsExported() || field.Name == "XMLName" || tag == "-" {
		return false
	}

	_, flags, _ := strings.Cut(tag, ",")
	for _, flag := range []string{"attr", "chardata", "cdata", "any", "innerxml", "comment"} {
		if strings.Contains(flags, flag) {
			return false
		}
	}

	return true
}

// elemType returns the type that t points to or is a slice of, through any number of either.
func elemType(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}

	return t
}

// xmlNameSpace returns the namespace in the tag of the XMLName field of the struct that t is or points to or is a
// slice of, and whether there is one.
func xmlNameSpace(t reflect.Type) (string, bool) {
	t = elemType(t)

	if t.Kind() != reflect.Struct {
		return "", false
	}

	field, ok := t.FieldByName("XMLName")
	if !ok {
		return "", false
	}

	name, _, _ := strings.Cut(field.Tag.Get("xml"), ",")
	space, _, qualified := strings.Cut(name, " ")

	return space, qualified
}

// TestParseResponseIgnoresNameIDOfOtherNamespace checks that a NameID in another namespace, in the Subject of an
// assertion that the identity provider signed, isn't taken as the subject of the assertion.
func TestParseResponseIgnoresNameIDOfOtherNamespace(t *testing.T) {
	testCases := []struct {
		name     string
		mutate   func(t *testing.T, subjectEl *etree.Element)
		expected *string
	}{
		{
			"in place of the NameID",
			func(t *testing.T, subjectEl *etree.Element) {
				nameIDEl := subjectEl.SelectElement("NameID")
				require.NotNil(t, nameIDEl)

				index := nameIDEl.Index()
				subjectEl.RemoveChildAt(index)
				subjectEl.InsertChildAt(index, foreignNameID())
			},
			nil,
		},
		{
			"after the NameID",
			func(t *testing.T, subjectEl *etree.Element) {
				nameIDEl := subjectEl.SelectElement("NameID")
				require.NotNil(t, nameIDEl)

				subjectEl.InsertChildAt(nameIDEl.Index()+1, foreignNameID())
			},
			new(encryptedPartsSession.NameID),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)

			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(req, encryptedPartsSession))

			assertionEl := mustElement(req.Assertion.Element())
			subjectEl := assertionEl.SelectElement("saml:Subject")
			require.NotNil(t, subjectEl)
			tc.mutate(t, subjectEl)

			signingContext, err := req.IDP.signingContext()
			require.NoError(t, err)

			signed, err := signingContext.SignEnveloped(assertionEl)
			require.NoError(t, err)

			// The signature goes after the Issuer (SAMLCore §2.3.3), and the enveloped signature transform leaves it
			// out of the digest wherever it is.
			signatureEl := signed.ChildElements()[len(signed.ChildElements())-1]
			signed.RemoveChild(signatureEl)
			signed.InsertChildAt(signed.SelectElement("saml:Issuer").Index()+1, signatureEl)

			req.AssertionEl = signed
			require.NoError(t, req.MakeResponse())

			doc := etree.NewDocument()
			doc.SetRoot(req.ResponseEl)

			body, err := doc.WriteToBytes()
			require.NoError(t, err)
			require.Contains(t, string(body), `<x:NameID xmlns:x="urn:evil">mallory</x:NameID>`)

			assertion, err := test.SP.ParseXMLResponse(body, []string{"id-request"}, test.SP.AcsURL)
			require.NoError(t, err)
			require.NotNil(t, assertion.Subject)

			if tc.expected == nil {
				assert.Nil(t, assertion.Subject.NameID)
			} else {
				require.NotNil(t, assertion.Subject.NameID)
				assert.Equal(t, *tc.expected, assertion.Subject.NameID.Value)
			}
		})
	}
}

// foreignNameID returns a NameID element in a namespace that is not SAML's.
func foreignNameID() *etree.Element {
	el := etree.NewElement("x:NameID")
	el.CreateAttr("xmlns:x", "urn:evil")
	el.SetText("mallory")

	return el
}
