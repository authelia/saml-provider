// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
)

func TestUnidentifiedLogoutRequestMatchesNoSession(t *testing.T) {
	test, _ := encryptedLogoutIDP(t)

	r, _ := postLogoutRequest(t, &test.SP, flipCipherValue(t))
	req, err := NewLogoutRequest(&test.IDP, r)
	require.NoError(t, err)
	require.NoError(t, req.Validate())

	assert.True(t, req.Unidentified)
	assert.True(t, req.NameIDEncrypted)

	require.NotNil(t, req.Request.NameID)
	assert.True(t, req.Request.NameID.Value != "alice")

	test.Store().ReplayStore = newTestReplayStore(0)

	other, err := NewLogoutRequest(&test.IDP, r)
	require.NoError(t, err)
	require.NoError(t, other.Validate())
	assert.True(t, other.Request.NameID.Value != req.Request.NameID.Value)

	test.Config().LogoutNameIDValueOnly = true
	err = req.MatchesSession(r, &saml.Session{ID: "s", NameID: req.Request.NameID.Value, NameIDFormat: string(saml.TransientNameIDFormat)})
	assert.ErrorContains(t, err, "the EncryptedID of the request could not be decrypted")
}

func TestLogoutRequestWithNameIDAndEncryptedIDIsInvalid(t *testing.T) {
	test, _ := encryptedLogoutIDP(t)

	request, err := test.SP.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
	require.NoError(t, err)

	el := request.Element()
	el.InsertChildAt(el.FindElement("./EncryptedID").Index(), (&saml.NameID{Value: "bob"}).Element())

	req := &LogoutRequest{IDP: &test.IDP, verifiedEl: reparse(t, el)}
	require.NoError(t, samlcore.UnmarshalElement(req.verifiedEl, &req.Request))
	assert.ErrorContains(t, req.identifyPrincipal(), "request has both a NameID and an EncryptedID")
	assert.Equal(t, "bob", req.Request.NameID.Value)

	req = &LogoutRequest{IDP: &test.IDP, verifiedEl: etree.NewElement("LogoutRequest")}
	assert.ErrorContains(t, req.identifyPrincipal(), "request has no NameID")
}

func TestLogoutRequestToParticipantWithEncryptedID(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		t.Run(binding, func(t *testing.T) {
			f := newPropagationFixture(t)
			spConfig(f.a).LogoutBindings = []string{binding}
			f.encryptParticipants(spConfig(f.a).MetadataURL.String())

			location := sentLogoutRequest(t, f.startLogout(t))
			checkEncryptedLogoutRequest(t, f.test, f.a, sentLogoutRequestElement(t, f.a, location))
		})
	}

	t.Run(saml.SOAPBinding, func(t *testing.T) {
		f, _, recorder := newSOAPLogoutFixture(t, nil)
		f.encryptParticipants(spConfig(f.b).MetadataURL.String())

		state := f.sendToB(t)
		assert.Equal(t, saml.LogoutOutcomeSuccess, state.Participants[0].Outcome, state.Participants[0].Reason)
		assert.True(t, state.Participants[0].NameIDEncrypted)

		received := recorder.Received()
		require.Len(t, received, 1)
		assert.Nil(t, received[0].Request.NameID)
		checkEncryptedLogoutRequest(t, f.test, f.b, received[0].Element)
	})
}

func TestLogoutRequestToParticipantWithoutEncryptedID(t *testing.T) {
	f := newPropagationFixture(t)
	f.encryptParticipants(spConfig(f.b).MetadataURL.String())

	el := sentLogoutRequestElement(t, f.a, sentLogoutRequest(t, f.startLogout(t)))
	assert.Nil(t, el.FindElement("./EncryptedID"))
	assert.Equal(t, "alice", el.FindElement("./NameID").Text())
}

func TestLogoutRequestToParticipantWithoutEncryptionKeyIsSkipped(t *testing.T) {
	t.Run("front channel", func(t *testing.T) {
		f := newPropagationFixture(t)
		f.encryptParticipants(spConfig(f.a).MetadataURL.String())

		metadata := f.a.Metadata(context.Background())
		for i := range metadata.SPSSODescriptors[0].KeyDescriptors {
			metadata.SPSSODescriptors[0].KeyDescriptors[i].Use = "signing"
		}

		inner := f.test.Store().ServiceProviderProvider
		f.test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
			GetServiceProviderFunc: func(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
				if serviceProviderID == metadata.EntityID {
					return metadata, nil
				}

				return inner.GetServiceProvider(ctx, serviceProviderID)
			},
		}

		location := sentLogoutRequest(t, f.startLogout(t))
		assert.Equal(t, spConfig(f.b).SloURL.Host, location.Host)

		state, err := f.provider.LoadLogoutState(context.Background(), location.Query().Get("RelayState"))
		require.NoError(t, err)
		assert.Equal(t, saml.LogoutOutcomeSkipped, state.Participants[0].Outcome)
		assert.Contains(t, state.Participants[0].Reason, "cannot encrypt the NameID of the logout request")
	})

	t.Run("soap", func(t *testing.T) {
		f, _, recorder := newSOAPLogoutFixture(t, nil)
		f.encryptParticipants(spConfig(f.b).MetadataURL.String())
		spConfig(f.b).Certificate = nil

		state := f.sendToB(t)
		assert.Equal(t, saml.LogoutOutcomeSkipped, state.Participants[0].Outcome)
		assert.Contains(t, state.Participants[0].Reason, "has no encryption key")
		assert.Len(t, recorder.Received(), 0)
		assert.True(t, state.result().Partial())
	})
}

func TestNewLogoutStateKeepsNameIDEncrypted(t *testing.T) {
	nameID := saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "alice"}
	now := time.Unix(1000, 0)

	state := newLogoutState(context.Background(), &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}, []SessionParticipant{
		{ServiceProviderEntityID: "https://a.example.com", NameID: nameID, SessionIndex: "1", IssueInstant: now},
		{ServiceProviderEntityID: "https://a.example.com", NameID: nameID, SessionIndex: "2", IssueInstant: now.Add(time.Second), NameIDEncrypted: true},
		{ServiceProviderEntityID: "https://b.example.com", NameID: nameID, SessionIndex: "1", IssueInstant: now.Add(2 * time.Second)},
	}, "")

	require.Len(t, state.Participants, 2)

	assert.True(t, state.Participants[0].NameIDEncrypted)
	assert.False(t, state.Participants[1].NameIDEncrypted)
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

func sentLogoutRequestElement(t *testing.T, sp *samlsp.Provider, location *url.URL) *etree.Element {
	t.Helper()

	certificates, err := spIDPSigningCerts(context.Background(), sp)
	require.NoError(t, err)

	encoded, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLRequest"))
	require.NoError(t, err)

	doc := etree.NewDocument()

	if location.Query().Has("SigAlg") {
		require.NoError(t, sigverify.VerifyRedirect(location.RawQuery, "SAMLRequest", sigverify.CertificateKeys(certificates), anySignaturePolicy))

		buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(encoded)))
		require.NoError(t, err)
		require.NoError(t, doc.ReadFromBytes(buf))

		return doc.Root()
	}

	require.NoError(t, doc.ReadFromBytes(encoded))

	verified, err := sigverify.VerifyEnveloped(doc.Root(), sigverify.CertificateKeys(certificates), anySignaturePolicy)
	require.NoError(t, err)

	return verified
}

func checkEncryptedLogoutRequest(t *testing.T, test *IdentityProviderTest, sp *samlsp.Provider, el *etree.Element) {
	t.Helper()

	assert.Nil(t, el.FindElement("./NameID"))
	assert.False(t, strings.Contains(samlcore.ElementToString(el), "alice"))

	encryptedID, err := xmlutil.FindOneChild(el, xmlutil.SAMLAssertionNamespace, "EncryptedID")
	require.NoError(t, err)
	assert.Equal(t, spConfig(sp).MetadataURL.String(), encryptedID.FindElement("./EncryptedData/KeyInfo/EncryptedKey").SelectAttrValue("Recipient", ""))
	assert.Equal(t, aes128GCM, encryptedID.FindElement("./EncryptedData/EncryptionMethod").SelectAttrValue("Algorithm", ""))

	sessionIndex := el.FindElement("./SessionIndex")
	require.NotNil(t, sessionIndex)
	assert.True(t, encryptedID.Index() < sessionIndex.Index())

	nameID, err := sp.DecryptNameID(context.Background(), encryptedID)
	require.NoError(t, err)
	assert.Equal(t, saml.NameID{
		Format:          string(saml.PersistentNameIDFormat),
		Value:           "alice",
		NameQualifier:   test.IDP.Metadata(context.Background()).EntityID,
		SPNameQualifier: spConfig(sp).MetadataURL.String(),
	}, *nameID)
}

func (f *propagationFixture) encryptParticipants(entityIDs ...string) {
	participants := f.provider.participants[f.session.ID]

	for i := range participants {
		for _, entityID := range entityIDs {
			if participants[i].ServiceProviderEntityID == entityID {
				participants[i].NameIDEncrypted = true
			}
		}
	}
}
