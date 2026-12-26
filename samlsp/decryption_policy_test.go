// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
)

func spDecryptElement(ctx context.Context, sp *Provider, encryptedEl *etree.Element) (*etree.Element, error) {
	decrypter, err := spElementDecrypter(ctx, sp, true)
	if err != nil {
		return nil, err
	}

	return decrypter.Decrypt(encryptedEl)
}

func encryptionKeyDescriptor(metadata *saml.EntityDescriptor) *saml.KeyDescriptor {
	for i, descriptor := range metadata.SPSSODescriptors[0].KeyDescriptors {
		if descriptor.Use == "encryption" {
			return &metadata.SPSSODescriptors[0].KeyDescriptors[i]
		}
	}

	return nil
}

func encryptionMethodAlgorithms(descriptor *saml.KeyDescriptor) []string {
	algorithms := make([]string, 0, len(descriptor.EncryptionMethods))
	for _, method := range descriptor.EncryptionMethods {
		algorithms = append(algorithms, method.Algorithm)
	}

	return algorithms
}
