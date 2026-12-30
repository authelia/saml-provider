// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestSPAllowsClockSkewOnAssertion(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	testCases := []struct {
		name     string
		have     func(*saml.Assertion)
		expected string
	}{
		{name: "Valid", have: func(*saml.Assertion) {}},
		{
			name: "IssueInstantOlderWithinTheClockSkew",
			have: func(a *saml.Assertion) {
				a.IssueInstant = saml.RelaxedTime{Time: now.Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew + time.Second)}
			},
		},
		{
			name: "IssueInstantOlderByTheClockSkew",
			have: func(a *saml.Assertion) {
				a.IssueInstant = saml.RelaxedTime{Time: now.Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
			},
			expected: "assertion expired at",
		},
		{
			name: "IssueInstantInTheFutureAtTheClockSkew",
			have: func(a *saml.Assertion) {
				a.IssueInstant = saml.RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew)}
			},
		},
		{
			name: "IssueInstantInTheFutureBeyondTheClockSkew",
			have: func(a *saml.Assertion) {
				a.IssueInstant = saml.RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew + time.Second)}
			},
			expected: "assertion issued in the future at",
		},
		{
			name: "NotBeforeAtTheClockSkew",
			have: func(a *saml.Assertion) {
				a.Conditions.NotBefore = saml.RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew)}
			},
		},
		{
			name: "NotBeforeBeyondTheClockSkew",
			have: func(a *saml.Assertion) {
				a.Conditions.NotBefore = saml.RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew + time.Second)}
			},
			expected: "assertion Conditions is not yet valid",
		},
		{
			name: "ConditionsNotOnOrAfterWithinTheClockSkew",
			have: func(a *saml.Assertion) {
				a.Conditions.NotOnOrAfter = saml.RelaxedTime{Time: now.Add(-timeutil.DefaultMaxClockSkew + time.Second)}
			},
		},
		{
			name: "ConditionsNotOnOrAfterTheClockSkewAgo",
			have: func(a *saml.Assertion) {
				a.Conditions.NotOnOrAfter = saml.RelaxedTime{Time: now.Add(-timeutil.DefaultMaxClockSkew)}
			},
			expected: "assertion Conditions is expired",
		},
		{
			name: "SubjectConfirmationDataNotBeforeInThePast",
			have: func(a *saml.Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotBefore = saml.RelaxedTime{Time: now.Add(-time.Minute)}
			},
		},
		{
			name: "SubjectConfirmationDataNotBeforeAtTheClockSkew",
			have: func(a *saml.Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotBefore = saml.RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew)}
			},
		},
		{
			name: "SubjectConfirmationDataNotBeforeBeyondTheClockSkew",
			have: func(a *saml.Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotBefore = saml.RelaxedTime{Time: now.Add(timeutil.DefaultMaxClockSkew + time.Second)}
			},
			expected: "assertion SubjectConfirmationData is not yet valid",
		},
		{
			name: "SubjectConfirmationDataNotOnOrAfterWithinTheClockSkew",
			have: func(a *saml.Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = saml.RelaxedTime{Time: now.Add(-timeutil.DefaultMaxClockSkew + time.Second)}
			},
		},
		{
			name: "SubjectConfirmationDataNotOnOrAfterTheClockSkewAgo",
			have: func(a *saml.Assertion) {
				a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = saml.RelaxedTime{Time: now.Add(-timeutil.DefaultMaxClockSkew)}
			},
			expected: "assertion SubjectConfirmationData is expired",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, assertion := clockSkewAssertion(now)
			tc.have(assertion)

			err := sp.validateAssertion(context.Background(), assertion, []string{"id-request"}, now)
			if tc.expected == "" {
				assert.NoError(t, err)
				return
			}

			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestSPAllowsClockSkewOnArtifactResponse(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	for _, tc := range issueInstantBounds {
		t.Run(tc.name, func(t *testing.T) {
			sp, _ := clockSkewAssertion(now)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><samlp:ArtifactResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-response" InResponseTo="id-resolve" Version="2.0" IssueInstant="`+
				now.Add(tc.offset(timeutil.DefaultMaxClockSkew)).Format(timeutil.TimeFormat)+`"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://other.example.com</saml:Issuer></samlp:ArtifactResponse></soapenv:Body></soapenv:Envelope>`))

			setTestNow(t, now)

			_, err := sp.ParseXMLArtifactResponse(context.Background(), mustWriteDocument(t, doc), []string{"id-request"}, "id-resolve")

			if tc.accepted {
				assert.ErrorContains(t, privateError(err), "response Issuer does not match")
				return
			}

			assert.ErrorContains(t, privateError(err), "response "+tc.err)
		})
	}
}

func TestSPMaxClockSkew(t *testing.T) {
	now := testNow()

	for name, tc := range clockSkewSettings {
		t.Run(name, func(t *testing.T) {
			sp := Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, MaxClockSkew: tc.setting, AllowIDPInitiated: true}}

			confirmation := saml.SubjectConfirmation{SubjectConfirmationData: &saml.SubjectConfirmationData{NotOnOrAfter: saml.RelaxedTime{Time: now.Add(-tc.skew + time.Second)}}}
			assert.NoError(t, sp.validateBearerSubjectConfirmation(context.Background(), confirmation, nil, now))

			confirmation.SubjectConfirmationData.NotOnOrAfter = saml.RelaxedTime{Time: now.Add(-tc.skew)}
			assert.ErrorContains(t, sp.validateBearerSubjectConfirmation(context.Background(), confirmation, nil, now), "expired")
		})
	}
}

func clockSkewAssertion(now time.Time) (*Provider, *saml.Assertion) {
	sp := &Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{EntityID: "https://idp.example.com/metadata"},
	}, Config: &Config{
		Clock:    testClock{},
		EntityID: "https://sp.example.com/metadata",
		AcsURL:   mustParseURL("https://sp.example.com/acs"),
	}}

	return sp, &saml.Assertion{
		ID:           "id-assertion",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: now},
		Issuer:       saml.Issuer{Value: spStore(sp).IDPMetadata.EntityID},
		Subject: &saml.Subject{SubjectConfirmations: []saml.SubjectConfirmation{{
			Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
			SubjectConfirmationData: &saml.SubjectConfirmationData{
				InResponseTo: "id-request",
				Recipient:    spConfig(sp).AcsURL.String(),
				NotOnOrAfter: saml.RelaxedTime{Time: now.Add(time.Hour)},
			},
		}}},
		Conditions: &saml.Conditions{
			NotBefore:            saml.RelaxedTime{Time: now.Add(-time.Hour)},
			NotOnOrAfter:         saml.RelaxedTime{Time: now.Add(time.Hour)},
			AudienceRestrictions: []saml.AudienceRestriction{{Audiences: []saml.Audience{{Value: spConfig(sp).EntityID}}}},
		},
	}
}

func mustWriteDocument(t *testing.T, doc *etree.Document) []byte {
	t.Helper()

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}
