// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlutil"
)

func TestProtocolExtensionsRoundTripOnEveryMessage(t *testing.T) {
	issuer := func() *Issuer { return &Issuer{Value: "https://sp.example.com"} }
	now := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	want := extensionsTestValue()

	testCases := []struct {
		name string
		have func(t *testing.T) *ProtocolExtensions
	}{
		{name: "AuthnRequest", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &AuthnRequest{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Subject: &Subject{NameID: &NameID{Value: "alice"}}},
				func(m *AuthnRequest) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "LogoutRequest", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &LogoutRequest{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				NameID: &NameID{Value: "alice"}},
				func(m *LogoutRequest) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "LogoutResponse", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &LogoutResponse{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Status: Status{StatusCode: StatusCode{Value: StatusSuccess}}},
				func(m *LogoutResponse) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "Response", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &Response{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Status: Status{StatusCode: StatusCode{Value: StatusSuccess}}},
				func(m *Response) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "ArtifactResolve", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &ArtifactResolve{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Artifact: "AAQAAA"},
				func(m *ArtifactResolve) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "ArtifactResponse", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &ArtifactResponse{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Status: Status{StatusCode: StatusCode{Value: StatusSuccess}}},
				func(m *ArtifactResponse) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "AttributeQuery", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &AttributeQuery{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Subject: &Subject{NameID: &NameID{Value: "alice"}}},
				func(m *AttributeQuery) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "AuthnQuery", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &AuthnQuery{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Subject: &Subject{NameID: &NameID{Value: "alice"}}},
				func(m *AuthnQuery) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "AssertionIDRequest", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &AssertionIDRequest{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				AssertionIDRefs: []AssertionIDRef{{Value: "id-2"}}},
				func(m *AssertionIDRequest) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "ManageNameIDRequest", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &ManageNameIDRequest{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				NameID: &NameID{Value: "alice"}, Terminate: true},
				func(m *ManageNameIDRequest) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "ManageNameIDResponse", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &ManageNameIDResponse{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Status: Status{StatusCode: StatusCode{Value: StatusSuccess}}},
				func(m *ManageNameIDResponse) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "NameIDMappingRequest", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &NameIDMappingRequest{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				NameID: &NameID{Value: "alice"}, NameIDPolicy: &NameIDPolicy{}},
				func(m *NameIDMappingRequest) *ProtocolExtensions { return m.Extensions })
		}},
		{name: "NameIDMappingResponse", have: func(t *testing.T) *ProtocolExtensions {
			return extensionsRoundTrip(t, &NameIDMappingResponse{ID: "id-1", Version: "2.0", IssueInstant: RelaxedTime{Time: now}, Issuer: issuer(), Extensions: want,
				Status: Status{StatusCode: StatusCode{Value: StatusSuccess}}, NameID: &NameID{Value: "alice"}},
				func(m *NameIDMappingResponse) *ProtocolExtensions { return m.Extensions })
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.have(t), want)
		})
	}
}

func TestProtocolExtensionsAbsentByDefault(t *testing.T) {
	el, err := (&Response{ID: "id-1", Version: "2.0", Status: Status{StatusCode: StatusCode{Value: StatusSuccess}}}).Element()
	require.NoError(t, err)
	assert.Nil(t, el.FindElement("./Extensions"))

	var req AuthnRequest
	require.NoError(t, xml.Unmarshal([]byte(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-1" Version="2.0"/>`), &req))
	assert.Nil(t, req.Extensions)
	assert.True(t, req.Extensions.Find(extensionsTestNamespace, "Hint") == nil)
}

func TestProtocolExtensionsParsedFromRequest(t *testing.T) {
	const raw = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
		xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:x="urn:example:extension"
		xmlns:x500="urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500" ID="id-1" Version="2.0">
		<saml:Issuer>https://sp.example.com</saml:Issuer>
		<samlp:Extensions>
			<x:Hint kind="a" x500:Encoding="LDAP"><x:Value> 42 </x:Value></x:Hint>
			<Flag xmlns="urn:example:other"/>
		</samlp:Extensions>
	</samlp:AuthnRequest>`

	var req AuthnRequest
	require.NoError(t, xml.Unmarshal([]byte(raw), &req))

	want := extensionsTestValue()
	want.Elements[0].Children[0].Content = " 42 "
	assert.Equal(t, req.Extensions, want)

	hint := req.Extensions.Find(extensionsTestNamespace, "Hint")
	require.NotNil(t, hint)
	assert.Equal(t, hint.Children[0].Content, " 42 ")
	assert.True(t, req.Extensions.Find(extensionsTestNamespace, "Flag") == nil)
}

func TestManyXMLAttributes(t *testing.T) {
	const size = 100000

	attributes := func(format string) string {
		var out strings.Builder

		for i := range size {
			_, _ = fmt.Fprintf(&out, format, i)
		}

		return out.String()
	}

	names := make([]xml.Attr, size)
	for i := range names {
		names[i] = xml.Attr{Name: xml.Name{Space: "urn:example:" + strconv.Itoa(i%2), Local: "a" + strconv.Itoa(i)}}
	}

	testCases := []struct {
		name     string
		have     func(t *testing.T) *etree.Element
		expected int
	}{
		{
			name: "StatusDetail",
			have: func(t *testing.T) *etree.Element {
				return unmarshalStatusDetail(t, "<a"+attributes(` a%d=""`)+"/>")
			},
			expected: size,
		},
		{
			name: "StatusDetailWithNamespace",
			have: func(t *testing.T) *etree.Element {
				return unmarshalStatusDetail(t, `<a xmlns:x="urn:example"`+attributes(` x:a%d=""`)+"/>")
			},
			expected: 2 * size,
		},
		{
			name: "ExtensionElement",
			have: func(*testing.T) *etree.Element {
				return ExtensionElement{XMLName: xml.Name{Local: "a"}, Attrs: names}.Element()
			},
			expected: size + 3,
		},
		{
			name: "Attribute",
			have: func(*testing.T) *etree.Element {
				return (&Attribute{Name: "a", Attrs: names}).Element()
			},
			expected: size + 3,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()

			assert.Len(t, tc.have(t).Attr, tc.expected)
			assert.Less(t, time.Since(start), 5*time.Second)
		})
	}
}

func TestStatusDetailXMLAttributes(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "None", have: `<a/>`, expected: `<a/>`},
		{name: "Order", have: `<a z="1" b="2" y="3"/>`, expected: `<a z="1" b="2" y="3"/>`},
		{name: "LastOfTheSameName", have: `<a b="1" c="2" b="3"/>`, expected: `<a b="3" c="2"/>`},
		{
			name:     "SameLocalNameInNamespaces",
			have:     `<a xmlns="urn:a" xmlns:x="urn:x" xmlns:y="urn:y" b="1" x:b="2" y:b="3"/>`,
			expected: `<a xmlns="urn:a" b="1" xmlns:a4="urn:x" a4:b="2" xmlns:a5="urn:y" a5:b="3"/>`,
		},
		{name: "Child", have: `<a b="1"><c b="2">d</c></a>`, expected: `<a b="1"><c b="2">d</c></a>`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := etree.NewDocument()
			doc.SetRoot(unmarshalStatusDetail(t, tc.have))

			out, err := doc.WriteToString()
			require.NoError(t, err)
			assert.Equal(t, tc.expected, out)
		})
	}
}

func TestSetXMLAttributes(t *testing.T) {
	el := etree.NewElement("a")
	el.CreateAttr("xmlns:x", "urn:x")
	el.CreateAttr("b", "1")

	setXMLAttributes(el, []etree.Attr{{Key: "b", Value: "2"}, {Key: "x:b", Value: "3"}, {Key: "c", Value: "4"}, {Key: "x:b", Value: "5"}})

	doc := etree.NewDocument()
	doc.SetRoot(el)

	out, err := doc.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, `<a xmlns:x="urn:x" b="2" x:b="5" c="4"/>`, out)

	for _, attr := range el.Attr {
		assert.Same(t, el, attr.Element())
	}

	assert.Equal(t, "urn:x", el.SelectAttr("x:b").NamespaceURI())
}

func unmarshalStatusDetail(t *testing.T, content string) *etree.Element {
	t.Helper()

	var detail StatusDetail
	require.NoError(t, xml.Unmarshal([]byte("<StatusDetail>"+content+"</StatusDetail>"), &detail))
	require.Len(t, detail.Children, 1)

	return detail.Children[0]
}

func TestProtocolExtensionsElementDeclaresNamespaces(t *testing.T) {
	doc := etree.NewDocument()
	doc.SetRoot(extensionsTestValue().Element())

	out, err := doc.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, out, `<samlp:Extensions>`+
		`<Hint xmlns="urn:example:extension" kind="a" xmlns:x500="urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500" x500:Encoding="LDAP">`+
		`<Value xmlns="urn:example:extension">42</Value></Hint>`+
		`<Flag xmlns="urn:example:other"/>`+
		`</samlp:Extensions>`)
}

func TestAttributeExtensionsParsed(t *testing.T) {
	var attribute Attribute
	require.NoError(t, xml.Unmarshal([]byte(attributeExtRaw), &attribute))
	assert.Equal(t, attribute, attributeExtValue())
}

func TestAttributeExtensionsInvalidLastModifiedIsKept(t *testing.T) {
	raw := strings.Replace(attributeExtRaw, "2008-10-31T12:46:02Z", "yesterday", 1)

	var attribute Attribute
	require.NoError(t, xml.Unmarshal([]byte(raw), &attribute))
	assert.True(t, attribute.LastModified.IsZero())
	assert.Equal(t, attribute.Attrs, []xml.Attr{
		{Name: xml.Name{Space: x500Namespace, Local: "Encoding"}, Value: "LDAP"},
		{Name: xml.Name{Space: xmlutil.AttributeExtNamespace, Local: "LastModified"}, Value: "yesterday"},
	})
}

func TestAttributeExtensionsElement(t *testing.T) {
	attribute := attributeExtValue()

	doc := etree.NewDocument()
	doc.SetRoot(attribute.Element())

	doc.Root().CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	el := doc.Root()
	assert.Equal(t, el.SelectAttrValue("xmlns:ext", ""), xmlutil.AttributeExtNamespace)
	assert.Equal(t, el.SelectAttrValue("ext:OriginalIssuer", ""), "https://idp.example.com/saml")
	assert.Equal(t, el.SelectAttrValue("ext:LastModified", ""), "2008-10-31T12:46:02Z")

	var parsed Attribute
	require.NoError(t, xml.Unmarshal(buf, &parsed), string(buf))
	assert.Equal(t, parsed, attribute)
}

func TestAttributeWithoutExtensionsElementIsUnchanged(t *testing.T) {
	attribute := Attribute{Name: "urn:oid:2.5.4.42", NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"}

	doc := etree.NewDocument()
	doc.SetRoot(attribute.Element())

	out, err := doc.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, out, `<saml:Attribute Name="urn:oid:2.5.4.42" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"/>`)
}

func TestAttributeExtensionsMarshalXML(t *testing.T) {
	attribute := attributeExtValue()

	buf, err := xml.Marshal(attribute)
	require.NoError(t, err)
	assert.Contains(t, string(buf), `xmlns:ext="urn:oasis:names:tc:SAML:attribute:ext"`)
	assert.Contains(t, string(buf), `ext:OriginalIssuer="https://idp.example.com/saml"`)

	var parsed Attribute
	require.NoError(t, xml.Unmarshal(buf, &parsed), string(buf))
	assert.Equal(t, parsed, attribute)
}

func TestRequestedAttributeKeepsIsRequiredAndExtensions(t *testing.T) {
	required := true
	requested := RequestedAttribute{Attribute: attributeExtValue(), IsRequired: &required}

	buf, err := xml.Marshal(requested)
	require.NoError(t, err)
	assert.Contains(t, string(buf), `isRequired="true"`)

	var parsed RequestedAttribute
	require.NoError(t, xml.Unmarshal(buf, &parsed), string(buf))
	assert.Equal(t, parsed, requested)

	var optional RequestedAttribute
	require.NoError(t, xml.Unmarshal([]byte(`<RequestedAttribute Name="a"/>`), &optional))
	assert.Nil(t, optional.IsRequired)

	assert.ErrorContains(t, xml.Unmarshal([]byte(`<RequestedAttribute Name="a" isRequired="maybe"/>`), &optional), "isRequired")
}

func TestEntityAttributesMarshalAttributeExtensions(t *testing.T) {
	extensions := Extensions{EntityAttributes: &EntityAttributes{Attributes: []Attribute{attributeExtValue()}}}

	buf, err := xml.Marshal(struct {
		XMLName    xml.Name    `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
		Extensions *Extensions `xml:"urn:oasis:names:tc:SAML:2.0:metadata Extensions"`
	}{Extensions: &extensions})
	require.NoError(t, err)
	assert.Contains(t, string(buf), `ext:OriginalIssuer="https://idp.example.com/saml"`)
	assert.Contains(t, string(buf), `ext:LastModified="2008-10-31T12:46:02Z"`)

	var parsed struct {
		Extensions Extensions `xml:"urn:oasis:names:tc:SAML:2.0:metadata Extensions"`
	}
	require.NoError(t, xml.Unmarshal(buf, &parsed), string(buf))
	require.True(t, parsed.Extensions.EntityAttributes != nil, string(buf))
	assert.Equal(t, parsed.Extensions.EntityAttributes.Attributes[0], attributeExtValue())
}

func extensionsTestValue() *ProtocolExtensions {
	return &ProtocolExtensions{Elements: []ExtensionElement{
		{
			XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Hint"},
			Attrs: []xml.Attr{
				{Name: xml.Name{Local: "kind"}, Value: "a"},
				{Name: xml.Name{Space: x500Namespace, Local: "Encoding"}, Value: "LDAP"},
			},
			Children: []ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Value"}, Content: "42"}},
		},
		{XMLName: xml.Name{Space: "urn:example:other", Local: "Flag"}},
	}}
}

func extensionsRoundTrip[T any, PT interface{ *T }](t *testing.T, msg PT, extensions func(PT) *ProtocolExtensions,
) *ProtocolExtensions {
	t.Helper()

	var el *etree.Element

	switch m := any(msg).(type) {
	case interface{ Element() *etree.Element }:
		el = m.Element()
	case interface {
		Element() (*etree.Element, error)
	}:
		var err error

		el, err = m.Element()
		require.NoError(t, err)
	default:
		require.Failf(t, "unexpected message", "%T has no Element method", msg)
	}

	tags := make([]string, 0, len(el.ChildElements()))
	for _, child := range el.ChildElements() {
		tags = append(tags, child.Tag)
	}

	require.True(t, len(tags) >= 2, "children: %v", tags)
	assert.Equal(t, tags[:2], []string{"Issuer", "Extensions"})

	doc := etree.NewDocument()
	doc.SetRoot(el)

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	parsed := PT(new(T))
	require.NoError(t, xml.Unmarshal(buf, parsed), string(buf))

	return extensions(parsed)
}

func attributeExtValue() Attribute {
	return Attribute{
		FriendlyName:   "givenName",
		Name:           "urn:oid:2.5.4.42",
		NameFormat:     "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
		OriginalIssuer: "https://idp.example.com/saml",
		LastModified:   time.Date(2008, 10, 31, 12, 46, 2, 0, time.UTC),
		Attrs:          []xml.Attr{{Name: xml.Name{Space: x500Namespace, Local: "Encoding"}, Value: "LDAP"}},
		Values:         []AttributeValue{{Value: "Scott"}},
	}
}
