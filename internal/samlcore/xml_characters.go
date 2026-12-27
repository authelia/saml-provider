package samlcore

import (
	"fmt"
	"unicode/utf8"

	"github.com/beevik/etree"
)

// CheckXMLCharacters returns an error if the value of an attribute or the text of el, or of an element within it, is
// not valid UTF-8 or has a character that an XML document can't have (XML 1.0 §2.2), which has no escaped form either.
//
// Each is written as U+FFFD in the message and in what is signed, so values that differ only there, such as the NameIDs
// of two users, would be the same to who receives them. Every message is checked before it is signed, encrypted or
// sent. The error doesn't have the value, as it may be the identifier of a user.
//
// ASVS v5.0.0-1.3.3: data may only have characters that are safe for where it goes, so what XML would replace is
// refused before it is signed.
func CheckXMLCharacters(el *etree.Element) error {
	for i := range el.Attr {
		if !isXMLCharacters(el.Attr[i].Value) {
			return fmt.Errorf("the attribute %s of the element %s has a character that XML does not allow, or is not valid UTF-8", el.Attr[i].FullKey(), el.FullTag())
		}
	}

	for _, token := range el.Child {
		switch token := token.(type) {
		case *etree.CharData:
			if !isXMLCharacters(token.Data) {
				return fmt.Errorf("the text of the element %s has a character that XML does not allow, or is not valid UTF-8", el.FullTag())
			}
		case *etree.Element:
			if err := CheckXMLCharacters(token); err != nil {
				return err
			}
		}
	}

	return nil
}

// isXMLCharacters returns true if s is valid UTF-8 and every character of it is a Char of XML 1.0 (production 2). The
// surrogates, which aren't, can't be in valid UTF-8.
func isXMLCharacters(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}

	for _, r := range s {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0xFFFE || r == 0xFFFF {
			return false
		}
	}

	return true
}
