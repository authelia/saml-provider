// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"authelia.com/provider/saml"
)

func withoutEncryptionKey(edit func(*saml.EntityDescriptor)) func(*saml.EntityDescriptor) {
	return func(metadata *saml.EntityDescriptor) {
		if edit != nil {
			edit(metadata)
		}

		descriptor := &metadata.SPSSODescriptors[0]

		signing := descriptor.KeyDescriptors[:0]
		for _, keyDescriptor := range descriptor.KeyDescriptors {
			if keyDescriptor.Use == "signing" {
				signing = append(signing, keyDescriptor)
			}
		}

		descriptor.KeyDescriptors = signing
	}
}
