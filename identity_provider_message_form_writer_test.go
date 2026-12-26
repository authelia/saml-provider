// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMessageFormWriterWritesTheLogoutResponse(t *testing.T) {
	test, provider := logoutTestIDP(t)

	var forms []MessageForm

	test.Config().MessageFormWriter = func(w http.ResponseWriter, r *http.Request, form MessageForm) error {
		assert.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))
		assert.Equal(t, logoutTestSLOURL, r.URL.String())

		forms = append(forms, form)

		w.Header().Set("Content-Security-Policy", "script-src 'nonce-n0nce'")

		return writeTestMessageForm(w, form, "n0nce")
	}

	r, id := postLogoutRequest(t, &test.SP, nil)
	w := serveSLO(test, r)

	encoded, relayState, response := postedLogoutResponse(t, w)
	assert.Equal(t, "relay", relayState)
	assert.Equal(t, id, response.InResponseTo)
	assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)
	assert.NoError(t, test.SP.ValidateLogoutResponseForm(context.Background(), encoded, []string{id}))
	assert.Equal(t, "script-src 'nonce-n0nce'", w.Header().Get("Content-Security-Policy"))
	assert.Contains(t, w.Body.String(), `nonce="n0nce"`)
	assert.Len(t, provider.terminated, 1)

	require.Len(t, forms, 1)
	assert.Equal(t, spConfig(&test.SP).MetadataURL.String(), forms[0].ServiceProviderEntityID)
	assert.Equal(t, HTTPPostBinding, forms[0].Binding)
	assert.Equal(t, spConfig(&test.SP).SloURL.String(), forms[0].URL)
	assert.Equal(t, "SAMLResponse", forms[0].Parameter)
	assert.Equal(t, encoded, forms[0].Message)
	assert.Equal(t, SimpleSignature{}, forms[0].Signature)
}

func TestMessageFormWriterWritesTheLogoutRequest(t *testing.T) {
	test, _ := logoutTestIDP(t)
	spConfig(&test.SP).LogoutBindings = []string{HTTPPostBinding}
	provider := &memoryLogoutStateProvider{}
	state := propagationState(spConfig(&test.SP).MetadataURL.String())

	var forms []MessageForm

	test.Config().MessageFormWriter = func(w http.ResponseWriter, r *http.Request, form MessageForm) error {
		saved, err := provider.LoadLogoutState(r.Context(), state.ID)
		require.NoError(t, err)
		assert.NotEmpty(t, outstandingRequestID(saved))

		forms = append(forms, form)

		return writeTestMessageForm(w, form, "")
	}

	w := httptest.NewRecorder()
	require.NoError(t, test.IDP.continueLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), provider, state))
	require.Equal(t, http.StatusOK, w.Code)

	require.Len(t, forms, 1)
	assert.Equal(t, "SAMLRequest", forms[0].Parameter)
	assert.Equal(t, HTTPPostBinding, forms[0].Binding)
	assert.Equal(t, spConfig(&test.SP).SloURL.String(), forms[0].URL)
	assert.Equal(t, state.ID, forms[0].RelayState)
	assert.Equal(t, spConfig(&test.SP).MetadataURL.String(), forms[0].ServiceProviderEntityID)

	fields := formFields(w.Body.String())
	assert.Equal(t, forms[0].Message, fields["SAMLRequest"])
	assert.Equal(t, state.ID, fields["RelayState"])
}

func TestMessageFormWriterSimpleSign(t *testing.T) {
	test, _ := logoutTestIDP(t)
	withSimpleSignEndpoints(test)

	var forms []MessageForm

	test.Config().MessageFormWriter = func(w http.ResponseWriter, _ *http.Request, form MessageForm) error {
		forms = append(forms, form)

		return writeTestMessageForm(w, form, "")
	}

	w := httptest.NewRecorder()
	state := propagationState(spConfig(&test.SP).MetadataURL.String())
	require.NoError(t, test.IDP.continueLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), &memoryLogoutStateProvider{}, state))

	var request LogoutRequest

	require.NoError(t, xml.Unmarshal([]byte(verifySimpleSigned(t, test, w.Body.String(), "SAMLRequest")), &request))
	assert.Equal(t, "alice", request.NameID.Value)

	require.Len(t, forms, 1)
	assert.Equal(t, simpleSignTestBinding, forms[0].Binding)
	assert.NotEmpty(t, forms[0].Signature.SigAlg)
	assert.NotEmpty(t, forms[0].Signature.Signature)
}

func TestMessageFormWriterWritesTheManageNameIDResponse(t *testing.T) {
	test, _ := logoutTestIDP(t)
	withSimpleSignEndpoints(test)

	test.Config().ManageNameIDURL = mustParseURL(manageNameIDTestURL)
	test.Config().NameIDProvider = &nameIDManagementProvider{known: []string{"alice"}}

	var forms []MessageForm

	test.Config().MessageFormWriter = func(w http.ResponseWriter, _ *http.Request, form MessageForm) error {
		forms = append(forms, form)

		return writeTestMessageForm(w, form, "")
	}

	request := &ManageNameIDRequest{
		ID: "id-manage", Version: "2.0", IssueInstant: RelaxedTime{Time: testNow()}, Destination: manageNameIDTestURL,
		Issuer:    &Issuer{Value: spConfig(&test.SP).MetadataURL.String()},
		NameID:    &NameID{Value: "alice", Format: string(PersistentNameIDFormat)},
		Terminate: true,
	}

	w := httptest.NewRecorder()
	test.IDP.ServeManageNameID(w, postForm(manageNameIDTestURL, simpleSignedForm(t, &test.SP, "SAMLRequest", elementXML(t, request.Element()), "relay")))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var response ManageNameIDResponse

	require.NoError(t, xml.Unmarshal([]byte(verifySimpleSigned(t, test, w.Body.String(), "SAMLResponse")), &response))
	assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)

	require.Len(t, forms, 1)
	assert.Equal(t, "SAMLResponse", forms[0].Parameter)
	assert.Equal(t, manageNameIDTestSPURL, forms[0].URL)
	assert.Equal(t, "relay", forms[0].RelayState)
}

func TestMessageFormWriterErrors(t *testing.T) {
	t.Run("logout response not built", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		test.Config().MessageFormWriter = func(http.ResponseWriter, *http.Request, MessageForm) error {
			return fmt.Errorf("%w: no page", ErrResponseNotBuilt)
		}

		var events []Event

		test.Config().Observer = ObserverFunc(func(_ context.Context, event Event) { events = append(events, event) })

		r, _ := postLogoutRequest(t, &test.SP, nil)
		w := serveSLO(test, r)
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Len(t, provider.terminated, 1)

		require.NotEmpty(t, events)
		assert.Equal(t, EventLogout, events[len(events)-1].Kind)
		assert.Equal(t, OutcomeFailure, events[len(events)-1].Outcome)
	})

	t.Run("logout response after writing", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		test.Config().MessageFormWriter = func(w http.ResponseWriter, _ *http.Request, _ MessageForm) error {
			_, _ = w.Write([]byte("partial"))

			return errors.New("the connection was closed")
		}

		r, _ := postLogoutRequest(t, &test.SP, nil)
		w := serveSLO(test, r)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "partial", w.Body.String())
	})

	t.Run("logout request not built", func(t *testing.T) {
		f := newPropagationFixture(t)
		spConfig(f.a).LogoutBindings, spConfig(f.b).LogoutBindings = []string{HTTPPostBinding}, []string{HTTPPostBinding}

		calls := 0
		f.test.Config().MessageFormWriter = func(http.ResponseWriter, *http.Request, MessageForm) error {
			calls++

			return ErrResponseNotBuilt
		}

		w := f.startLogout(t)
		assert.Equal(t, http.StatusNoContent, w.Code)
		assert.Equal(t, 1, calls)

		require.NotNil(t, f.provider.result)
		assert.True(t, f.provider.result.Partial())
		assert.Equal(t, participantOutcomes(f.provider.result.Participants), map[string]LogoutOutcome{
			spConfig(f.a).MetadataURL.String(): LogoutOutcomeFailed,
			spConfig(f.b).MetadataURL.String(): LogoutOutcomeFailed,
		})
		assert.Contains(t, f.provider.result.Participants[0].Reason, ErrResponseNotBuilt.Error())
		assert.Len(t, f.provider.states, 0)
	})

	t.Run("logout request after writing", func(t *testing.T) {
		f := newPropagationFixture(t)
		spConfig(f.a).LogoutBindings = []string{HTTPPostBinding}

		f.test.Config().MessageFormWriter = func(w http.ResponseWriter, _ *http.Request, _ MessageForm) error {
			_, _ = w.Write([]byte("partial"))

			return errors.New("the connection was closed")
		}

		w := f.startLogout(t)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "partial", w.Body.String())
		assert.Nil(t, f.provider.result)

		require.Len(t, f.provider.states, 1)

		for _, state := range f.provider.states {
			assert.Equal(t, 0, outstandingIndex(state))
		}
	})
}

func TestMessageFormTemplatesAreTheDefault(t *testing.T) {
	test, _ := logoutTestIDP(t)
	test.Config().ResponseFormTemplate = mustParseTestTemplate(t, `response {{.SAMLResponse}} {{.RelayState}}`)

	r, _ := postLogoutRequest(t, &test.SP, nil)
	w := serveSLO(test, r)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, strings.HasPrefix(w.Body.String(), "response "), w.Body.String())
	assert.True(t, strings.HasSuffix(w.Body.String(), " relay"), w.Body.String())

	spConfig(&test.SP).LogoutBindings = []string{HTTPPostBinding}
	test.Config().LogoutRequestFormTemplate = mustParseTestTemplate(t, `request {{.SAMLRequest}} {{.RelayState}}`)

	w = httptest.NewRecorder()
	state := propagationState(spConfig(&test.SP).MetadataURL.String())
	require.NoError(t, test.IDP.continueLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), &memoryLogoutStateProvider{}, state))
	assert.True(t, strings.HasPrefix(w.Body.String(), "request "), w.Body.String())
	assert.True(t, strings.HasSuffix(w.Body.String(), " "+state.ID), w.Body.String())
}

func writeTestMessageForm(w http.ResponseWriter, form MessageForm, nonce string) error {
	return messageFormTemplate.Execute(w, messageForm{
		URL:        form.URL,
		Parameter:  form.Parameter,
		Message:    form.Message,
		RelayState: form.RelayState,
		Signature:  form.Signature,
		Nonce:      nonce,
	})
}

func mustParseTestTemplate(t *testing.T, text string) *template.Template {
	t.Helper()

	tmpl, err := template.New("test").Parse(text)
	require.NoError(t, err)

	return tmpl
}
