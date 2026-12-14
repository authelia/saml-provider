// Package xmlrv rejects an XML document with a token that encoding/xml doesn't read back unchanged once it has
// written it. Such a token is one that parsers may disagree about, so rejecting it before the document is parsed is a
// mitigation for some differences between parsers. It also rejects a document that nests its elements, or declares
// namespaces in scope at an element, past limits that no SAML message comes near, as both make the work done on it
// before its signature is verified grow faster than its size.
package xmlrv

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
)

// RoundtripError is a token which encoding/xml doesn't read back as it was.
type RoundtripError struct {
	Expected, Observed xml.Token
}

// Error returns the token and what it was read back as.
func (err RoundtripError) Error() string {
	return fmt.Sprintf("roundtrip error: expected %v, observed %v", err.Expected, err.Observed)
}

// ErrOverflow is a token whose encoding is read back as the token followed by more input.
var ErrOverflow = errors.New("roundtrip error: unexpected input after token")

// ValidationError is a token of a document that failed its round trip, and where it is in the document. Start and
// End are the offsets of the bytes of the token, and Line and Column are where it starts, counted from 1.
type ValidationError struct {
	Start, End, Line, Column int64
	err                      error
}

// Error returns where the token starts and why it failed its round trip.
func (err ValidationError) Error() string {
	return fmt.Sprintf("xmlrv: in token starting at %d:%d: %s", err.Line, err.Column, err.err.Error())
}

// Unwrap returns why the token failed its round trip.
func (err ValidationError) Unwrap() error {
	return err.err
}

const (
	// MaxDepth is the deepest that Validate lets elements nest. The messages and metadata of the tests and of the
	// implementations they were taken from nest a dozen deep at most. The parsers and the canonicalization that a
	// document goes through before its signature is verified walk it recursively, and a document of a few
	// kilobytes could otherwise nest thousands deep.
	MaxDepth = 64

	// MaxNamespacesInScope is the most namespace declarations that Validate lets be in scope at an element,
	// counting a default namespace, and a prefix again each time an element within declares it again. The messages
	// and metadata of the tests and of the implementations they were taken from have ten at most.
	//
	// The namespace context of an element is copied, before the signature of the document is verified, for each
	// element that declares a namespace, so the cost of a document grows with its elements times the declarations
	// in scope at each. Declarations repeated on sibling elements, as on each AttributeValue, are never in scope
	// together, so they don't add up. internal/dsig refuses more than 64 distinct prefixes in scope, which this
	// keeps, so that a document over the limit is refused before it is parsed.
	MaxNamespacesInScope = 64
)

var (
	// ErrTooDeep is an element nested deeper than MaxDepth.
	ErrTooDeep = fmt.Errorf("elements nested more than %d deep", MaxDepth)

	// ErrTooManyNamespaces is an element with more than MaxNamespacesInScope namespace declarations in scope.
	ErrTooManyNamespaces = fmt.Errorf("more than %d namespace declarations in scope", MaxNamespacesInScope)

	// ErrDirective is a document type declaration, or any other markup declaration. SAML2Int SDP-G03 has no
	// message contain one and SOAP 1.1 section 3 forbids it. The parsers here would ignore what it declares, while
	// others act on it.
	ErrDirective = errors.New("a markup declaration, such as a DOCTYPE, is not allowed")

	// ErrSecondRoot is an element after the root element, which a well-formed document can't have (XML 1.0
	// production 1). The parsers here read one of the elements and ignore the other.
	ErrSecondRoot = errors.New("more than one root element")
)

// Validate returns nil if every token of data survives a round trip through encoding/xml unchanged, a
// ValidationError for the first token that doesn't, or the error of encoding/xml if data can't be read. A start
// tag deeper than MaxDepth, or with more than MaxNamespacesInScope declarations in scope, is a ValidationError
// that wraps ErrTooDeep or ErrTooManyNamespaces. So is a markup declaration, with ErrDirective, and a second root
// element, with ErrSecondRoot. A document with no root element is left to the caller.
//
// It runs on documents before their signature is verified, so what it allocates is a small multiple of the size
// of data: the encoder and the decoder that check each token share their buffers with the tokens before.
func Validate(data []byte) error {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = false
	decoder.CharsetReader = identityCharsetReader

	c := newChecker()
	offset := int64(0)

	var s scope

	for {
		token, err := decoder.RawToken()

		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}

		if err = s.update(token); err == nil {
			err = c.check(token)
		}

		if err != nil {
			line, column := position(data, offset)

			return ValidationError{
				Start:  offset,
				End:    decoder.InputOffset(),
				Line:   line,
				Column: column,
				err:    err,
			}
		}

		offset = decoder.InputOffset()
	}
}

// scope is the elements that are open, and the namespace declarations in scope.
type scope struct {
	// declared is the number of namespaces that each open element declares, and inScope is their sum.
	declared []int
	inScope  int

	// rooted is whether the root element has been opened.
	rooted bool
}

// update opens or closes the element of token, and returns an error if an element it opens is over a limit or is a
// second root element, or if token is a markup declaration.
func (s *scope) update(token xml.Token) error {
	switch t := token.(type) {
	case xml.Directive:
		return ErrDirective
	case xml.StartElement:
		if len(s.declared) == 0 && s.rooted {
			return ErrSecondRoot
		}

		s.rooted = true
		n := 0

		// RawToken doesn't resolve prefixes, so a declaration is an attribute named xmlns or with the prefix xmlns.
		for _, attr := range t.Attr {
			if attr.Name.Space == "xmlns" || (attr.Name.Space == "" && attr.Name.Local == "xmlns") {
				n++
			}
		}

		s.declared = append(s.declared, n)
		s.inScope += n

		switch {
		case len(s.declared) > MaxDepth:
			return ErrTooDeep
		case s.inScope > MaxNamespacesInScope:
			return ErrTooManyNamespaces
		}
	case xml.EndElement:
		// The decoder isn't strict, so an end tag may close nothing.
		if last := len(s.declared) - 1; last >= 0 {
			s.inScope -= s.declared[last]
			s.declared = s.declared[:last]
		}
	}

	return nil
}

// position returns the line and the column, counted from 1, of offset in data. A carriage return, a line feed, and a
// carriage return followed by a line feed each end a line, as XML 1.0 section 2.11 reads them.
func position(data []byte, offset int64) (line, column int64) {
	line, lineStart := 1, int64(0)

	for i := int64(0); i < offset; i++ {
		switch data[i] {
		case '\r':
			if i+1 < offset && data[i+1] == '\n' {
				i++
			}
		case '\n':
		default:
			continue
		}

		line++
		lineStart = i + 1
	}

	return line, offset - lineStart + 1
}

// identityCharsetReader reads every charset as it is, as only the round trip of the bytes matters.
func identityCharsetReader(_ string, input io.Reader) (io.Reader, error) {
	return input, nil
}

// sentinel follows the encoding of CharData. The decoder reads CharData up to the next '<', and without one it would
// reach the end of its input, which it doesn't recover from. Every other token ends with a '>', past which the
// decoder reads nothing.
var sentinel = []byte("<_/>")

// checker encodes a token and reads it back, with the same buffers and decoder from one token to the next.
type checker struct {
	encoded bytes.Buffer
	writer  *bufio.Writer

	// input gives the encoded tokens to decoder.
	input   feed
	decoder *xml.Decoder
}

func newChecker() *checker {
	c := &checker{}
	c.writer = bufio.NewWriter(&c.encoded)
	c.decoder = xml.NewDecoder(&c.input)
	c.decoder.CharsetReader = identityCharsetReader

	return c
}

// check encodes the token and reads it back, and returns an error if what is read back differs.
func (c *checker) check(before xml.Token) error {
	// An encoder of its own for each token, so that no prefix it declared carries over to the next. It writes to
	// c.writer, which xml.NewEncoder uses rather than allocating a buffer of its own.
	c.encoded.Reset()

	encoder := xml.NewEncoder(c.writer)

	end, isEnd := before.(xml.EndElement)

	// The encoder wants a StartElement for each EndElement.
	if isEnd {
		if err := encoder.EncodeToken(xml.StartElement{Name: end.Name}); err != nil {
			return err
		}
	}

	if err := encoder.EncodeToken(before); err != nil {
		return err
	}

	if err := encoder.Flush(); err != nil {
		return err
	}

	_, isCharData := before.(xml.CharData)

	encodedLen := int64(c.encoded.Len())

	if isCharData {
		c.input.reset(c.encoded.Bytes(), sentinel)
	} else {
		c.input.reset(c.encoded.Bytes(), nil)
	}

	start := c.decoder.InputOffset()

	// Skip the StartElement that was added.
	if isEnd {
		if _, err := c.decoder.RawToken(); err != nil {
			return err
		}
	}

	after, err := c.decoder.RawToken()
	if err != nil {
		return err
	}

	// The tokens are copied, as those of a decoder are only valid until it is next read.
	if !tokenEquals(before, after) {
		return RoundtripError{Expected: xml.CopyToken(before), Observed: xml.CopyToken(after)}
	}

	if c.decoder.InputOffset()-start != encodedLen {
		return ErrOverflow
	}

	if isCharData {
		return c.readSentinel()
	}

	return nil
}

// readSentinel reads the sentinel after CharData, which leaves the decoder at the end of its input.
func (c *checker) readSentinel() error {
	name := xml.Name{Local: "_"}

	token, err := c.decoder.RawToken()
	if err != nil {
		return err
	}

	if start, ok := token.(xml.StartElement); !ok || start.Name != name || len(start.Attr) != 0 {
		return ErrOverflow
	}

	if token, err = c.decoder.RawToken(); err != nil {
		return err
	}

	if end, ok := token.(xml.EndElement); !ok || end.Name != name {
		return ErrOverflow
	}

	return nil
}

// feed is an [io.ByteReader] over an encoded token and the sentinel. The decoder doesn't buffer an [io.ByteReader], so
// it reads no further than the end of what it is given.
type feed struct {
	buf []byte
	off int
}

func (f *feed) reset(token, sentinel []byte) {
	f.buf = append(append(f.buf[:0], token...), sentinel...)
	f.off = 0
}

// ReadByte returns the next byte, or [io.EOF] at the end.
func (f *feed) ReadByte() (byte, error) {
	if f.off >= len(f.buf) {
		return 0, io.EOF
	}

	b := f.buf[f.off]
	f.off++

	return b, nil
}

// Read reads up to len(p) bytes, or returns [io.EOF] at the end.
func (f *feed) Read(p []byte) (int, error) {
	if f.off >= len(f.buf) {
		return 0, io.EOF
	}

	n := copy(p, f.buf[f.off:])
	f.off += n

	return n, nil
}

// tokenEquals returns true if after is before read back, allowing for the namespace prefixes that encoding/xml
// rewrites.
func tokenEquals(before, after xml.Token) bool {
	switch t1 := before.(type) {
	case xml.CharData:
		t2, ok := after.(xml.CharData)

		return ok && bytes.Equal(t1, t2)
	case xml.Comment:
		t2, ok := after.(xml.Comment)

		return ok && bytes.Equal(t1, t2)
	case xml.Directive:
		t2, ok := after.(xml.Directive)

		return ok && bytes.Equal(t1, t2)
	case xml.EndElement:
		t2, ok := after.(xml.EndElement)

		// The prefix is erased, so only the local name is compared.
		return ok && t1.Name.Local == t2.Name.Local && t2.Name.Space == ""
	case xml.ProcInst:
		t2, ok := after.(xml.ProcInst)

		return ok && t1.Target == t2.Target && bytes.Equal(t1.Inst, t2.Inst)
	case xml.StartElement:
		t2, ok := after.(xml.StartElement)

		return ok && startElementEquals(t1, t2)
	default:
		return false
	}
}

// startElementEquals returns true if after is before read back, once the xmlns attributes that encoding/xml adds
// for the prefixes are undone. The order of the attributes is kept.
func startElementEquals(before, after xml.StartElement) bool {
	// The attributes are fixed in a copy, as after is reported in the error as it was read.
	after.Attr = slices.Clone(after.Attr)

	fixNamespacePrefixes(&before, &after)

	return before.Name == after.Name && slices.Equal(before.Attr, after.Attr)
}

// fixNamespacePrefixes undoes in after the xmlns attributes that encoding/xml adds for the prefixes of the element
// and of its attributes, so that it can be compared with before.
//
// It reads the attributes once: the encoder declares the prefix of an attribute just before the first attribute
// that has it, so each declaration is known before the attributes that it is undone for. This keeps the cost of an
// element with many prefixed attributes in proportion to their number, as the element is checked before the
// document is authenticated.
func fixNamespacePrefixes(before, after *xml.StartElement) {
	added := len(after.Attr) - len(before.Attr)
	if added <= 0 {
		return
	}

	// An erased prefix of the element has its xmlns attribute first.
	if before.Name.Space != "" && after.Name.Space == "" && after.Attr[0].Name == (xml.Name{Local: "xmlns"}) {
		after.Name.Space = after.Attr[0].Value
		after.Attr = after.Attr[1:]
		added--
	}

	// The namespace of each prefix that an undone xmlns attribute declared.
	var spaces map[string]string

	attrs := after.Attr[:0]

	for i, attr := range after.Attr {
		// The xmlns attribute of the prefix of an attribute comes just before it.
		if added > 0 && attr.Name.Space == "xmlns" && i+1 < len(after.Attr) && after.Attr[i+1].Name.Space == attr.Name.Local {
			if spaces == nil {
				spaces = make(map[string]string, added)
			}

			spaces[attr.Name.Local] = attr.Value
			added--

			continue
		}

		if space, ok := spaces[attr.Name.Space]; ok {
			attr.Name.Space = space
		}

		attrs = append(attrs, attr)
	}

	after.Attr = attrs
}
