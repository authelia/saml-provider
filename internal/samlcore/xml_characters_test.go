package samlcore

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

const invalidXMLCharacter = "has a character that XML does not allow, or is not valid UTF-8"

func TestIsXMLCharacters(t *testing.T) {
	for _, s := range []string{"", "bob", "a\tb\nc\rd", " ", "\u007f", "\u0085", "é", "\ud7ff", "\ue000", "\ufffd", "\U00010000", "\U0010ffff"} {
		assert.True(t, isXMLCharacters(s), "%q", s)
	}

	for _, s := range []string{
		"\x00", "bob\x01", "\x08", "\x0b", "\x0c", "\x0e", "\x1f", "\ufffe", "\uffff",
		"bob\xff", "\xc3", "\xed\xa0\x80", "\xc0\x80", "\xf4\x90\x80\x80",
	} {
		assert.False(t, isXMLCharacters(s), "%q", s)
	}
}

func TestCheckXMLCharacters(t *testing.T) {
	el := etree.NewElement("a:b")
	el.CreateAttr("k", "v")
	child := el.CreateElement("c")
	child.SetText("text")
	require.NoError(t, CheckXMLCharacters(el))

	child.SetText("secret\x01")
	require.EqualError(t, CheckXMLCharacters(el), "the text of the element c "+invalidXMLCharacter)

	child.SetText("text")
	child.CreateAttr("p:k", "secret\xff")
	require.EqualError(t, CheckXMLCharacters(el), "the attribute p:k of the element c "+invalidXMLCharacter)
}

func TestMessageWithInvalidXMLCharacterIsNotSent(t *testing.T) {
	message := (&saml.LogoutRequest{NameID: &saml.NameID{Value: "bob\x01"}}).Element()

	_, err := RedirectURLWithContext("https://sp.example.com/slo", "SAMLRequest", message, "", nil)
	require.ErrorContains(t, err, invalidXMLCharacter)

	_, _, err = PostBindingForm(nil, saml.HTTPPostBinding, "SAMLRequest", message, "")
	require.ErrorContains(t, err, invalidXMLCharacter)

	_, err = (&ElementEncrypter{}).EncryptNameID(&saml.NameID{Value: "bob\x01"})
	require.ErrorContains(t, err, invalidXMLCharacter)
}
