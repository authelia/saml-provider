package saml

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/sigverify"
)

// No key must never be taken for a valid signature.
func TestVerifyEnvelopedSignatureWithoutKey(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString("<a/>"))

	verified, err := sigverify.VerifyEnveloped(doc.Root(), nil, &sigverify.Policy{})
	assert.Nil(t, verified)
	assert.EqualError(t, err, "no key is allowed to verify the signature")
}
