// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlrv

import (
	"encoding/xml"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	docs := []string{
		``,
		`<Root></Root>`,
		`<x:Root></x:Root>`,
		`<x:Root xmlns:x="http://example.com/"></x:Root>`,
		`<x:Root xmlns="http://example.com/"></x:Root>`,
		`<Root xmlns="http://example.com/1" xmlns="http://example.com/2"></Root>`,
		`<?xml version="1.0" encoding="EUC-JP"?><Root></Root>`,
		`<Root>text &quot;hello&quot;</Root>`,
		`<Root><![CDATA[text "hello"]]></Root>`,
		`<!-- comment --><Root/>`,
		`<Root xmlns="http://example.com/1" x:attr="y"/>`,
		`<x:Root xmlns="http://example.com/1" x:attr="y" x:attr2="z"/>`,
		`<x:Root xmlns:x="http://example.com/"><Element xmlns:x="http://example.com/"/></x:Root>`,
		`<Root xmlns="http://example.com/"/>`,
		`&reference;`,
		"<Root>\r\n</Root>",
		`<a>x<b/>y<b/></a>z`,
		`<?pi data?><a/>`,
		"\ufeff<?xml version=\"1.0\"?>\n<a/>\n<!-- comment --><?pi data?>\n",

		`<Root :="value"/>`,
		`<Root x:="value"/>`,
		`<Root xmlns="x" xmlns:="y"></Root>`,
		`<x:>`,
		`</x:>`,

		`<x:Root xmlns:x="a" x:attr="1" y:b="2"/>`,
		`<a:e xmlns:a="u" xmlns:b="v" b:x="1" a:y="2" b:z="3" c="4" xmlns:_xmlns="w" _xmlns:q="5"/>`,
	}

	for _, doc := range docs {
		assert.NoError(t, Validate([]byte(doc)), "doc: %q", doc)
	}
}

func TestValidateSyntaxError(t *testing.T) {
	docs := []string{
		`<x::Root/>`,
		`<Root><x::Element></::Element></Root>`,
		`<Root><Element ::attr="foo"></Element></Root>`,
		`<Root></x::Element></Root>`,
		`<Root><!--`,
		`<Root>]]></Root>`,
		`<Root><!-- a -- b --></Root>`,
		`<a:b:c/>`,
	}

	for _, doc := range docs {
		var syntaxErr *xml.SyntaxError
		assert.ErrorAs(t, Validate([]byte(doc)), &syntaxErr, "doc: %q", doc)
	}
}

func TestValidateUnstableToken(t *testing.T) {
	testCases := []struct {
		name                         string
		have                         string
		expectedLine, expectedColumn int64
	}{
		{"Directive", "<a><!>DOCTYPE a=></a>", 1, 4},
		{"EndElement", "<a>\n  </b:--d></a>", 2, 3},
		{"EmptyCDATA", "<a><![CDATA[]]></a>", 1, 4},
		{"EmptyCDATAOnAnotherLine", "<a>\n<b>\n<![CDATA[]]></b></a>", 3, 1},
		{"EmptyCDATAAfterCRLF", "<a>\r\n<b>\r\n  <![CDATA[]]></b></a>", 3, 3},
		{"EmptyCDATAAfterCR", "<a>\r<b>\r  <![CDATA[]]></b></a>", 3, 3},
		{"EmptyCDATAAfterEmptyLines", "<a>\r\r\n\n<![CDATA[]]></a>", 4, 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validationErr, ok := errors.AsType[ValidationError](Validate([]byte(tc.have)))
			require.True(t, ok)
			assert.Equal(t, tc.expectedLine, validationErr.Line)
			assert.Equal(t, tc.expectedColumn, validationErr.Column)
		})
	}
}

func TestValidateDocumentShape(t *testing.T) {
	testCases := []struct {
		name                         string
		have                         string
		expected                     error
		expectedLine, expectedColumn int64
	}{
		{"Doctype", "<!DOCTYPE a><a/>", ErrDirective, 1, 1},
		{"ExternalEntity", "<?xml version=\"1.0\"?>\n<!DOCTYPE a [<!ENTITY b SYSTEM \"file:///etc/passwd\">]><a>&b;</a>", ErrDirective, 2, 1},
		{"DoctypeAfterTheRoot", "<a/><!DOCTYPE a>", ErrDirective, 1, 5},
		{"DirectiveWithinTheRoot", "<a><!b></a>", ErrDirective, 1, 4},
		{"DirectiveWithQuotes", `<! ">" <X/>>`, ErrDirective, 1, 1},
		{"NestedDirective", `<!name <!-- comment --><nesting <more nesting>>>`, ErrDirective, 1, 1},
		{"DirectiveWithComments", "<Root><! <<!-- -->!-- x --> y></Root>", ErrDirective, 1, 7},
		{"SecondRoot", "<a/><a/>", ErrSecondRoot, 1, 5},
		{"SecondRootAfterAComment", "<a><b/></a>\n<!-- comment --><b>", ErrSecondRoot, 2, 17},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate([]byte(tc.have))
			require.ErrorIs(t, err, tc.expected)

			validationErr, ok := errors.AsType[ValidationError](err)
			require.True(t, ok)
			assert.Equal(t, tc.expectedLine, validationErr.Line)
			assert.Equal(t, tc.expectedColumn, validationErr.Column)
		})
	}
}

func TestValidateAllocationsBoundedByInputSize(t *testing.T) {
	const maxBytesPerInputByte = 300

	testCases := []struct {
		name string
		have string
	}{
		{name: "EmptyElements", have: "<r>" + strings.Repeat("<a/>", 50000) + "</r>"},
		{name: "Elements", have: "<r>" + strings.Repeat("<a>x</a>", 50000) + "</r>"},
		{name: "Attributes", have: "<r>" + strings.Repeat(`<s:a xmlns:s="u" s:b="c" d="e"/>`, 10000) + "</r>"},
		{name: "Comments", have: "<r>" + strings.Repeat("<!---->", 50000) + "</r>"},
		{name: "Text", have: "<r>" + strings.Repeat("x", 200000) + "</r>"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(tc.have)

			var before, after runtime.MemStats

			runtime.GC()
			runtime.ReadMemStats(&before)

			require.NoError(t, Validate(data))

			runtime.ReadMemStats(&after)

			perByte := float64(after.TotalAlloc-before.TotalAlloc) / float64(len(data))
			assert.True(t, perByte < maxBytesPerInputByte, "allocated %.0f bytes per input byte", perByte)
		})
	}
}

func TestValidateRoundtripError(t *testing.T) {
	testCases := []struct {
		name                         string
		haveDoc                      string
		haveSource                   string
		expectedLine, expectedColumn int64
	}{
		{
			name:         "FirstLine",
			haveDoc:      `<a><![CDATA[]]></a>`,
			haveSource:   `<![CDATA[]]>`,
			expectedLine: 1, expectedColumn: 4,
		},
		{
			name:         "Nested",
			haveDoc:      "<Root>\r\n  <a><![CDATA[]]></a>\r\n</Root>",
			haveSource:   `<![CDATA[]]>`,
			expectedLine: 2, expectedColumn: 6,
		},
		{
			name:         "AfterText",
			haveDoc:      "<Root>\n\ntext<![CDATA[]]></Root>",
			haveSource:   `<![CDATA[]]>`,
			expectedLine: 3, expectedColumn: 5,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			validationErr, ok := errors.AsType[ValidationError](Validate([]byte(tc.haveDoc)))

			require.True(t, ok)
			assert.Equal(t, tc.expectedLine, validationErr.Line)
			assert.Equal(t, tc.expectedColumn, validationErr.Column)
			assert.Equal(t, tc.haveSource, tc.haveDoc[validationErr.Start:validationErr.End])

			roundtripErr, ok := errors.AsType[RoundtripError](validationErr)

			require.True(t, ok)
			assert.Equal(t, tokenize(t, tc.haveSource), roundtripErr.Expected)
		})
	}
}

func TestStartElementEqualsLeavesAfterAsRead(t *testing.T) {
	before := tokenize(t, `<x:Root xmlns:x="a" x:attr="1" y:b="2">`).(xml.StartElement)
	after := roundtrip(t, before)
	read := xml.CopyToken(after)

	assert.True(t, startElementEquals(before, after))
	assert.Equal(t, read, after)
	assert.Equal(t, xml.StartElement{
		Name: xml.Name{Local: "Root"},
		Attr: []xml.Attr{
			{Name: xml.Name{Local: "xmlns"}, Value: "x"},
			{Name: xml.Name{Space: "xmlns", Local: "_xmlns"}, Value: "xmlns"},
			{Name: xml.Name{Space: "_xmlns", Local: "x"}, Value: "a"},
			{Name: xml.Name{Space: "xmlns", Local: "x"}, Value: "x"},
			{Name: xml.Name{Space: "x", Local: "attr"}, Value: "1"},
			{Name: xml.Name{Space: "xmlns", Local: "y"}, Value: "y"},
			{Name: xml.Name{Space: "y", Local: "b"}, Value: "2"},
		},
	}, after)
}

func TestFixNamespacePrefixes(t *testing.T) {
	elements := []xml.StartElement{
		tokenize(t, `<Root>`).(xml.StartElement),
		tokenize(t, `<x:Root>`).(xml.StartElement),
		tokenize(t, `<x:Root xmlns:x="a" x:attr="1" y:b="2">`).(xml.StartElement),
		tokenize(t, `<Root a:x="1" b:y="2" a:z="3" c="4">`).(xml.StartElement),
		tokenize(t, `<Root xml:lang="en" xmlns:xmlns="v" _xmlns:a="1" xmlns:_xmlns="w">`).(xml.StartElement),
		tokenize(t, `<s:e xmlns:s="urn:s" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">`).(xml.StartElement),
		{Name: xml.Name{Local: "Root"}, Attr: []xml.Attr{
			{Name: xml.Name{Space: "http://a/p", Local: "x"}, Value: "1"},
			{Name: xml.Name{Space: "http://b/p", Local: "y"}, Value: "2"},
			{Name: xml.Name{Space: "p", Local: "z"}, Value: "3"},
			{Name: xml.Name{Space: "p_1", Local: "w"}, Value: "4"},
		}},
	}

	for _, before := range elements {
		after := roundtrip(t, before)

		fixNamespacePrefixes(&before, &after)

		assert.Equal(t, before, after)
	}
}

func TestTokenEquals(t *testing.T) {
	tokens := []xml.Token{
		tokenize(t, `token`),
		tokenize(t, `<!--token-->`),
		tokenize(t, `<!token>`),
		tokenize(t, `</token>`),
		tokenize(t, `<?token?>`),
		tokenize(t, `<token>`),
	}

	for i, token1 := range tokens {
		for j, token2 := range tokens {
			assert.Equal(t, i == j, tokenEquals(token1, xml.CopyToken(token2)), "%T and %T", token1, token2)
		}
	}

	assert.False(t, tokenEquals(struct{}{}, struct{}{}), "a value that isn't a token never equals")
}

func TestErrorMessages(t *testing.T) {
	assert.Equal(t, "xmlrv: in token starting at 2:16: unexpected EOF",
		ValidationError{Start: 34, End: 54, Line: 2, Column: 16, err: io.ErrUnexpectedEOF}.Error())

	assert.Equal(t, "roundtrip error: expected {{ Foo} []}, observed {{ Bar} []}",
		RoundtripError{Expected: tokenize(t, `<Foo>`), Observed: tokenize(t, `<Bar>`)}.Error())
}

func BenchmarkValidate(b *testing.B) {
	data := []byte("<r>" + strings.Repeat(`<a b="c">x</a>`, 10000) + "</r>")

	b.ReportAllocs()
	b.SetBytes(int64(len(data)))

	for b.Loop() {
		if err := Validate(data); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzFixNamespacePrefixes(f *testing.F) {
	f.Add(`<x:Root xmlns:x="a" x:attr="1" y:b="2">`)
	f.Add(`<a:e xmlns:a="u" xmlns:b="v" b:x="1" a:y="2" b:z="3" c="4" xmlns:_xmlns="w" _xmlns:q="5">`)
	f.Add(`<Root xml:lang="en" xmlns:xmlns="v" _xmlns:a="1" xmlns:_xmlns="w" p:x="1" p_1:y="2">`)

	f.Fuzz(func(t *testing.T, element string) {
		token, err := xml.NewDecoder(strings.NewReader(element)).RawToken()
		if err != nil {
			return
		}

		before, ok := xml.CopyToken(token).(xml.StartElement)
		if !ok {
			return
		}

		after, ok := tryRoundtrip(before)
		if !ok {
			return
		}

		if !startElementEquals(before, after) {
			require.Failf(t, "not a round trip", "%q is read back as %#v", element, after)
		}
	})
}

func tokenize(t *testing.T, s string) xml.Token {
	t.Helper()

	token, err := xml.NewDecoder(strings.NewReader(s)).RawToken()
	require.NoError(t, err)

	return xml.CopyToken(token)
}

func roundtrip(t *testing.T, start xml.StartElement) xml.StartElement {
	t.Helper()

	after, ok := tryRoundtrip(start)
	require.True(t, ok)

	return after
}

func tryRoundtrip(start xml.StartElement) (xml.StartElement, bool) {
	var encoded strings.Builder

	encoder := xml.NewEncoder(&encoded)
	if encoder.EncodeToken(start) != nil || encoder.Flush() != nil {
		return xml.StartElement{}, false
	}

	token, err := xml.NewDecoder(strings.NewReader(encoded.String())).RawToken()
	if err != nil {
		return xml.StartElement{}, false
	}

	after, ok := xml.CopyToken(token).(xml.StartElement)

	return after, ok
}
