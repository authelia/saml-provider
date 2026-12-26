// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestErrorStatusEncoding(t *testing.T) {
	const hostile = "https://evil.example.com/<script>\x00\x1b[31m\n"

	err := saml.ErrUnknownPrincipal.WithDebugf("no principal for %s", hostile)

	t.Run("DebugIsNotExposedByDefault", func(t *testing.T) {
		idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}

		status := idp.ErrorStatus(nil, err)
		top, second := statusCodes(status)
		assert.Equal(t, top, saml.StatusRequester)
		assert.Equal(t, second, saml.StatusUnknownPrincipal)
		assert.Equal(t, status.StatusMessage.Value, "the principal is unknown")
		assert.Nil(t, status.StatusDetail)
	})

	t.Run("ExposedDebugIsANamespacedStatusDetailChild", func(t *testing.T) {
		idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, ExposeDebug: true}}

		status := idp.ErrorStatus(nil, err)

		assert.Equal(t, status.StatusMessage.Value, "the principal is unknown")

		children := statusDetailChildren(status)
		require.Len(t, children, 1)
		assert.Equal(t, children[0].Tag, "Debug")
		assert.Equal(t, children[0].NamespaceURI(), saml.StatusDetailDebugNamespace)
		assert.Contains(t, children[0].Text(), "no principal for https://evil.example.com/<script>")

		assert.False(t, strings.ContainsAny(children[0].Text(), "\x00\x1b"))

		doc := etree.NewDocument()
		doc.SetRoot(status.Element())

		written, writeErr := doc.WriteToString()
		require.NoError(t, writeErr)
		assert.False(t, strings.Contains(written, "<script>"))
		require.NoError(t, etree.NewDocument().ReadFromString(written))

		assert.Nil(t, idp.ErrorStatus(nil, saml.ErrUnknownPrincipal).StatusDetail)
	})

	t.Run("ARequesterThatIsNotEstablishedGetsTheStatusCodesAlone", func(t *testing.T) {
		idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, ExposeDebug: true}}

		status := idp.status(nil, err.WithStatusDetail(testStatusDetail("detail")), samlcore.RequestState{})
		top, second := statusCodes(status)
		assert.Equal(t, top, saml.StatusRequester)
		assert.Equal(t, second, saml.StatusUnknownPrincipal)
		assert.Nil(t, status.StatusMessage)
		assert.Nil(t, status.StatusDetail)
	})

	t.Run("AnUnknownErrorIsResponderAndSaysNothing", func(t *testing.T) {
		status := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).ErrorStatus(nil, errors.New("dial tcp 10.0.0.1: connection refused"))
		top, second := statusCodes(status)
		assert.Equal(t, top, saml.StatusResponder)
		assert.Equal(t, second, "")
		assert.Equal(t, status.StatusMessage.Value, saml.ErrServerError.StatusMessageField)
		assert.Nil(t, status.StatusDetail)
	})

	t.Run("CodesThatAreNotValidAreNotSent", func(t *testing.T) {
		idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}

		top, second := statusCodes(idp.ErrorStatus(nil, &saml.StatusError{ErrorField: "x", TopLevelField: saml.StatusSuccess, SecondLevelField: saml.StatusPartialLogout}))
		assert.Equal(t, top, saml.StatusResponder)
		assert.Equal(t, second, "")

		top, second = statusCodes(idp.ErrorStatus(nil, saml.ErrRequestDenied.WithSecondLevel("not a uri\n")))
		assert.Equal(t, top, saml.StatusRequester)
		assert.Equal(t, second, "")

		top, second = statusCodes(idp.ErrorStatus(nil, saml.ErrRequestDenied.WithSecondLevel("https://example.com/status/custom")))
		assert.Equal(t, top, saml.StatusRequester)
		assert.Equal(t, second, "https://example.com/status/custom")
	})
}

func TestStatusErrorStatusDetail(t *testing.T) {
	observer := &saml.RecordingObserver{}
	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Observer: observer}}

	detail := testStatusDetail("locked until tomorrow")
	err := saml.ErrAuthnFailed.WithStatusDetail(detail, nil)

	detail.SetText("changed afterwards")

	status := idp.ErrorStatus(nil, err)
	children := statusDetailChildren(status)
	require.Len(t, children, 1)
	assert.Equal(t, children[0].Text(), "locked until tomorrow")
	assert.Equal(t, children[0].NamespaceURI(), "https://example.com/ns/status")

	children[0].SetText("changed in the status")
	assert.Equal(t, statusDetailChildren(idp.ErrorStatus(nil, err))[0].Text(), "locked until tomorrow")
	assert.Len(t, observer.Events(), 0)

	idpConfig(idp).ExposeDebug = true

	children = statusDetailChildren(idp.ErrorStatus(nil, err.WithDebug("why")))
	require.Len(t, children, 2)
	assert.Equal(t, children[0].Tag, "Reason")
	assert.Equal(t, children[1].Tag, "Debug")

	idpConfig(idp).ExposeDebug = false

	unqualified := etree.NewElement("Reason")

	borrowed := etree.NewElement("ex:Reason")

	parent := etree.NewElement("Parent")
	parent.CreateAttr("xmlns:ex", "https://example.com/ns/status")
	parent.AddChild(borrowed)

	inner := testStatusDetail("")
	inner.CreateElement("other:Inner")

	testCases := []struct {
		name string
		have *etree.Element
	}{{name: "Unqualified", have: unqualified}, {name: "DeclaredOutside", have: borrowed}, {name: "Descendant", have: inner}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			observer.Reset()

			bad := saml.ErrAuthnFailed.WithStatusDetail(testStatusDetail("kept"), tc.have)
			assert.ErrorContains(t, bad.Validate(), "StatusDetail")

			children := statusDetailChildren(idp.ErrorStatus(nil, bad))
			require.Len(t, children, 1)
			assert.Equal(t, children[0].Text(), "kept")

			events := observer.Events()
			require.Len(t, events, 1)
			assert.Equal(t, events[0].Kind, saml.EventStatusDetail)
			assert.Equal(t, events[0].Outcome, saml.OutcomeWarning)
		})
	}
}

func TestStatusErrorFromStatus(t *testing.T) {
	const received = `<samlp:Status xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder">` +
		`<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:NoPassive"/></samlp:StatusCode>` +
		`<samlp:StatusMessage>please&#10;log this</samlp:StatusMessage>` +
		`<samlp:StatusDetail><x:Cause xmlns:x="https://idp.example.com/ns" x:code="7">detail <b xmlns="">text</b></x:Cause><Plain/></samlp:StatusDetail>` +
		`</samlp:Status>`

	var status saml.Status

	require.NoError(t, xml.Unmarshal([]byte(received), &status))
	require.NotNil(t, status.StatusDetail)
	require.Len(t, status.StatusDetail.Children, 2)
	assert.Equal(t, status.StatusDetail.Children[0].Tag, "Cause")
	assert.Equal(t, status.StatusDetail.Children[0].NamespaceURI(), "https://idp.example.com/ns")
	assert.Equal(t, status.StatusDetail.Children[1].NamespaceURI(), "")

	err := saml.StatusErrorFromStatus(status)

	assert.True(t, errors.Is(err, saml.ErrReceivedStatus))
	assert.Equal(t, err.TopLevelField, saml.StatusResponder)
	assert.Equal(t, err.SecondLevelField, saml.StatusNoPassive)
	assert.Equal(t, err.HTTPStatus(), http.StatusBadGateway)

	assert.Equal(t, err.StatusMessageField, saml.ErrReceivedStatus.StatusMessageField)
	assert.Len(t, err.StatusDetailField, 0)
	assert.Contains(t, err.Debug(), "status Responder/NoPassive")
	assert.Contains(t, err.Debug(), "StatusMessage: please\nlog this")
	assert.Contains(t, err.Debug(), "StatusDetail: ")
	assert.Contains(t, err.Debug(), `code="7"`)
	assert.Contains(t, err.Debug(), "detail ")
	assert.False(t, strings.Contains(err.Error(), "please"))
	assert.False(t, strings.Contains(fmt.Sprintf("%+v", err), "\n"))

	sent := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).ErrorStatus(nil, err)
	assert.Equal(t, sent.StatusMessage.Value, saml.ErrReceivedStatus.StatusMessageField)
	assert.Nil(t, sent.StatusDetail)

	assert.Equal(t, saml.ErrReceivedStatus.SecondLevelField, "")
	assert.Equal(t, saml.ErrReceivedStatus.Debug(), "")
}

func testStatusDetail(text string) *etree.Element {
	el := etree.NewElement("ex:Reason")
	el.CreateAttr("xmlns:ex", "https://example.com/ns/status")
	el.SetText(text)

	return el
}

func statusDetailChildren(status saml.Status) []*etree.Element {
	if status.StatusDetail == nil {
		return nil
	}

	return status.StatusDetail.Children
}
