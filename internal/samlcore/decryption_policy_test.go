// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml/internal/xmlutil"
)

func TestAuthenticatedEncryptionIsOfTheEncryptedDataThatIsDecrypted(t *testing.T) {
	el := etree.NewElement("saml:EncryptedID")
	el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

	decoy := el.CreateElement("decoy:EncryptedData")
	decoy.CreateAttr("xmlns:decoy", "urn:example:decoy")
	decoy.CreateElement("decoy:EncryptionMethod").CreateAttr("Algorithm", aes128GCM)

	data := el.CreateElement("xenc:EncryptedData")
	data.CreateAttr("xmlns:xenc", xmlencNamespace)
	method := data.CreateElement("xenc:EncryptionMethod")
	method.CreateAttr("Algorithm", aes128CBC)

	el = reparse(t, el)
	assert.False(t, IsAuthenticatedEncryption(el))

	el.FindElement("./EncryptedData[2]/EncryptionMethod").CreateAttr("Algorithm", aes128GCM)
	assert.True(t, IsAuthenticatedEncryption(el))
}
