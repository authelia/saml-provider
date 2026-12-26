// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServeLogoutRequestWithEncryptedID(t *testing.T) {
	for name, send := range encryptedLogoutBindings {
		t.Run(name, func(t *testing.T) {
			test, provider := encryptedLogoutIDP(t)

			status := send(t, test, func(request *saml.LogoutRequest) {
				assert.Nil(t, request.NameID)
				assert.NotNil(t, request.EncryptedID)
				assert.False(t, strings.Contains(samlcore.ElementToString(request.Element()), "alice"))
			})
			assert.Equal(t, saml.StatusSuccess, status.StatusCode.Value)
			assert.Nil(t, status.StatusCode.StatusCode)

			require.Len(t, provider.lookups, 1)

			request := provider.lookups[0]
			assert.True(t, request.NameIDEncrypted)
			assert.False(t, request.Unidentified)
			require.NotNil(t, request.Request.NameID)
			assert.Equal(t, saml.NameID{
				Format:          string(saml.TransientNameIDFormat),
				NameQualifier:   test.IDP.Metadata(context.Background()).EntityID,
				SPNameQualifier: spConfig(&test.SP).MetadataURL.String(),
				Value:           "alice",
			}, *request.Request.NameID)
			assert.Len(t, provider.terminated, 1)
		})
	}
}

func TestLogoutRequestWithEncryptedIDMatchesSession(t *testing.T) {
	test, provider := encryptedLogoutIDP(t)
	session := &saml.Session{ID: "session-one", NameID: "alice", NameIDFormat: string(saml.TransientNameIDFormat), Index: "index-one"}

	encryptedLogoutBindings["Post"](t, test, nil)
	require.Len(t, provider.lookups, 1)

	require.NoError(t, provider.lookups[0].MatchesSession(provider.lookups[0].HTTPRequest, session))

	other := *session
	other.NameID = "bob"
	assert.ErrorContains(t, provider.lookups[0].MatchesSession(provider.lookups[0].HTTPRequest, &other), "the NameID value is not that of the session")
}

func TestServeLogoutRequestWithUndecryptableEncryptedID(t *testing.T) {
	cbc := func(t *testing.T, test *IdentityProviderTest) func(*saml.LogoutRequest) {
		t.Helper()

		return func(request *saml.LogoutRequest) {
			encrypter := &samlcore.ElementEncrypter{Certificate: test.Encryption.Certificate, Encrypter: testElementEncrypter(t, method(aes128CBC)).Encrypter}

			encryptedID, err := encrypter.EncryptNameID(&saml.NameID{Value: "alice"})
			require.NoError(t, err)

			request.EncryptedID = encryptedID
		}
	}

	testCases := []struct {
		name          string
		haveConfigure func(*IdentityProviderTest)
		haveMutate    func(*testing.T, *IdentityProviderTest) func(*saml.LogoutRequest)
	}{
		{
			name:       "TamperedCiphertext",
			haveMutate: func(t *testing.T, _ *IdentityProviderTest) func(*saml.LogoutRequest) { return flipCipherValue(t) },
		},
		{
			name: "EncryptedToAnotherKey",
			haveMutate: func(t *testing.T, _ *IdentityProviderTest) func(*saml.LogoutRequest) {
				return func(request *saml.LogoutRequest) {
					encryptedID, err := testElementEncrypter(t, method(aes128GCM)).EncryptNameID(&saml.NameID{Value: "alice"})
					require.NoError(t, err)

					request.EncryptedID = encryptedID
				}
			},
		},
		{
			name:          "AlgorithmTheIdentityProviderDoesNotAllow",
			haveConfigure: func(test *IdentityProviderTest) { test.Config().ContentEncryptionMethods = []string{aes128GCM} },
			haveMutate:    cbc,
		},
		{
			name: "IdentityProviderWithoutAnEncryptionKey",
			haveConfigure: func(test *IdentityProviderTest) {
				test.Config().EncryptionCertificate, test.Config().EncryptionKey = nil, nil
			},
		},
		{
			name: "NotANameID",
			haveMutate: func(t *testing.T, test *IdentityProviderTest) func(*saml.LogoutRequest) {
				return func(request *saml.LogoutRequest) {
					encrypter := &samlcore.ElementEncrypter{Certificate: test.Encryption.Certificate, Encrypter: testElementEncrypter(t).Encrypter}

					encryptedID, err := encrypter.Encrypt("EncryptedID", (&saml.Issuer{Value: "alice"}).Element())
					require.NoError(t, err)

					request.EncryptedID = encryptedID
				}
			},
		},
	}

	for _, tc := range testCases {
		for binding, send := range encryptedLogoutBindings {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				unknownTest, unknownProvider := soapLogoutTestIDP(t)
				unknownProvider.sessions = nil
				unknown := send(t, unknownTest, nil)

				test, provider := encryptedLogoutIDP(t)
				if tc.haveConfigure != nil {
					tc.haveConfigure(test)
				}

				var mutate func(*saml.LogoutRequest)
				if tc.haveMutate != nil {
					mutate = tc.haveMutate(t, test)
				}

				status := send(t, test, mutate)
				assert.Equal(t, unknown, status)
				assert.True(t, statusSaysNothingOfTheRequest(status))
				assert.Nil(t, status.StatusDetail)

				assert.Len(t, unknownProvider.lookups, 1)
				require.Len(t, provider.lookups, 1)
				assert.True(t, provider.lookups[0].Unidentified)
				require.NotNil(t, provider.lookups[0].Request.NameID)
				assert.True(t, len(provider.lookups[0].Request.NameID.Value) >= 43)
				assert.Len(t, provider.terminated, 0)
			})
		}
	}

	t.Run("CBCIsAcceptedByDefault", func(t *testing.T) {
		test, provider := encryptedLogoutIDP(t)

		encryptedLogoutBindings["Post"](t, test, cbc(t, test))
		require.Len(t, provider.lookups, 1)
		assert.Equal(t, "alice", provider.lookups[0].Request.NameID.Value)
	})
}

func encryptedLogoutIDP(t *testing.T) (*IdentityProviderTest, *logoutSessionProvider) {
	t.Helper()

	test, provider := soapLogoutTestIDP(t)
	spConfig(&test.SP).EncryptNameID = true
	spConfig(&test.SP).AuthnNameIDFormat = saml.TransientNameIDFormat

	return test, provider
}

func flipCipherValue(t *testing.T) func(*saml.LogoutRequest) {
	t.Helper()

	return func(request *saml.LogoutRequest) {
		value := request.EncryptedID.FindElement("./EncryptedData/CipherData/CipherValue")
		require.NotNil(t, value)

		buf, err := base64.StdEncoding.DecodeString(value.Text())
		require.NoError(t, err)

		buf[len(buf)-1] ^= 0x01
		value.SetText(base64.StdEncoding.EncodeToString(buf))
	}
}
