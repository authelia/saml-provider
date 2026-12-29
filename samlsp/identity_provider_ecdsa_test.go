// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/base64"
	"math/big"

	"github.com/beevik/etree"
)

type derSignatureVerifier struct{}

func (derSignatureVerifier) VerifySignature(validationContext *ValidationContext, el *etree.Element) (*etree.Element, error) {
	certificates, err := validationContext.CertificateStore.Certificates()
	if err != nil {
		return nil, err
	}

	public := certificates[0].PublicKey.(*ecdsa.PublicKey)
	size := (public.Params().N.BitLen() + 7) / 8

	value := el.FindElement("./Signature/SignatureValue")

	der, err := base64.StdEncoding.DecodeString(value.Text())
	if err != nil {
		return nil, err
	}

	var signature struct{ R, S *big.Int }
	if _, err = asn1.Unmarshal(der, &signature); err != nil {
		return nil, err
	}

	raw := make([]byte, 2*size)
	signature.R.FillBytes(raw[:size])
	signature.S.FillBytes(raw[size:])
	value.SetText(base64.StdEncoding.EncodeToString(raw))

	return validationContext.Validate(el)
}
