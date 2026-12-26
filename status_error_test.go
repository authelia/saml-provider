// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageStatusErrorsAreValid(t *testing.T) {
	names := map[string]string{}

	for name, e := range packageStatusErrors {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, e.Validate())
			assert.True(t, e.StatusMessageField != "")
			assert.Equal(t, e.DebugField, "")
			assert.Nil(t, e.Cause())
			assert.Len(t, e.StatusDetailField, 0)
			assert.Equal(t, strings.ToLower(e.ErrorField), e.ErrorField)

			if other, ok := names[e.ErrorField]; ok {
				t.Errorf("%s has the name of %s", name, other)
			}

			names[e.ErrorField] = name
		})
	}
}

func TestStatusErrorBuildersCopy(t *testing.T) {
	builders := map[string]func(e *StatusError) *StatusError{
		"WithWrap":          func(e *StatusError) *StatusError { return e.WithWrap(errors.New("cause")) },
		"WithDebug":         func(e *StatusError) *StatusError { return e.WithDebug("debug") },
		"WithDebugf":        func(e *StatusError) *StatusError { return e.WithDebugf("debug %d", 1) },
		"WithDebugError":    func(e *StatusError) *StatusError { return e.WithDebugError(errors.New("cause")) },
		"WithStatusMessage": func(e *StatusError) *StatusError { return e.WithStatusMessage("another message") },
		"WithStatusDetail":  func(e *StatusError) *StatusError { return e.WithStatusDetail(testStatusDetail("detail")) },
		"WithSecondLevel":   func(e *StatusError) *StatusError { return e.WithSecondLevel("https://example.com/status/other") },
		"WithHTTPStatus":    func(e *StatusError) *StatusError { return e.WithHTTPStatus(http.StatusTeapot) },
	}

	for name, e := range packageStatusErrors {
		before := *e

		for builderName, build := range builders {
			built := build(e)

			assert.True(t, built != e, "%s.%s returned the error itself", name, builderName)
			assert.True(t, reflect.DeepEqual(before, *e), "%s.%s changed the error", name, builderName)
			assert.False(t, reflect.DeepEqual(before, *built), "%s.%s changed nothing", name, builderName)
			assert.True(t, errors.Is(built, e), "%s.%s no longer matches the error", name, builderName)
		}
	}

	first := ErrRequestDenied.WithDebug("first")
	second := first.WithDebug("second").WithStatusDetail(testStatusDetail("one"))
	third := second.WithStatusDetail(testStatusDetail("two"))

	assert.Equal(t, first.Debug(), "first")
	assert.Equal(t, second.Debug(), "second")
	assert.Len(t, first.StatusDetailField, 0)
	assert.Len(t, second.StatusDetailField, 1)
	assert.Len(t, third.StatusDetailField, 2)

	assert.True(t, ErrRequestDenied.WithDebugError(nil) == ErrRequestDenied)
}

func TestStatusErrorIsAndAs(t *testing.T) {
	cause := errors.New("the cause")
	err := fmt.Errorf("validate: %w", ErrRequestNotCurrent.WithDebug("request expired").WithWrap(cause))

	assert.True(t, errors.Is(err, ErrRequestNotCurrent))
	assert.True(t, errors.Is(err, cause))

	assert.False(t, errors.Is(err, ErrRequestDenied))
	assert.False(t, errors.Is(err, ErrReplayed))
	assert.False(t, errors.Is(err, os.ErrNotExist))
	assert.False(t, errors.Is(ErrRequestNotCurrent, (*StatusError)(nil)))

	assert.True(t, errors.Is(ErrRequestDenied.WithSecondLevel(""), ErrRequestDenied))

	statusErr, ok := errors.AsType[*StatusError](err)

	require.True(t, ok)
	assert.Equal(t, statusErr.Debug(), "request expired")
	assert.Equal(t, statusErr.Cause(), cause)

	outer := ErrServerError.WithWrap(ErrInvalidSignature.WithDebug("bad"))
	assert.True(t, errors.Is(outer, ErrServerError))
	assert.True(t, errors.Is(outer, ErrInvalidSignature))
}

func TestToStatusError(t *testing.T) {
	assert.Nil(t, ToStatusError(nil))

	plain := errors.New("connection refused")
	e := ToStatusError(plain)
	assert.True(t, errors.Is(e, ErrServerError))
	assert.True(t, errors.Is(e, plain))
	assert.Equal(t, e.TopLevelField, StatusResponder)
	assert.Equal(t, e.SecondLevelField, "")
	assert.Equal(t, e.HTTPStatus(), http.StatusInternalServerError)
	assert.Equal(t, e.Debug(), "connection refused")
	assert.Equal(t, e.Cause(), plain)
	assert.Equal(t, ErrServerError.Debug(), "")

	denied := ErrRequestDenied.WithDebug("why")
	assert.True(t, ToStatusError(denied) == denied)
	assert.True(t, ToStatusError(ErrRequestDenied) == ErrRequestDenied)

	wrapped := ToStatusError(fmt.Errorf("%w: cannot issue the format %q", ErrInvalidNameIDPolicy, "x"))
	assert.True(t, errors.Is(wrapped, ErrInvalidNameIDPolicy))
	assert.Contains(t, wrapped.Debug(), `cannot issue the format "x"`)
	assert.Equal(t, ErrInvalidNameIDPolicy.Debug(), "")

	assert.Equal(t, ToStatusError(fmt.Errorf("outer: %w", denied)).Debug(), "why")
}

func TestNewStatusError(t *testing.T) {
	const custom = "https://example.com/status/account-locked"

	e, err := NewStatusError("account_locked", StatusResponder, custom, "the account is locked", http.StatusForbidden)
	require.NoError(t, err)
	assert.Equal(t, e.Error(), "account_locked: the account is locked")
	assert.Equal(t, e.SecondLevelField, custom)

	for name, tc := range map[string]struct {
		name, top, second string
		status            int
		err               string
	}{
		"no name":                  {"", StatusResponder, "", 500, "no name"},
		"success":                  {"x", StatusSuccess, "", 500, "top-level status"},
		"second level as top":      {"x", StatusRequestDenied, "", 500, "top-level status"},
		"no top level":             {"x", "", "", 500, "top-level status"},
		"second level not a URI":   {"x", StatusRequester, "denied", 400, "absolute URI"},
		"second level with spaces": {"x", StatusRequester, "urn:x:a b", 400, "absolute URI"},
		"not an HTTP error":        {"x", StatusRequester, "", 200, "HTTP status"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewStatusError(tc.name, tc.top, tc.second, "", tc.status)
			assert.ErrorContains(t, err, tc.err)
		})
	}

	assert.Equal(t, (&StatusError{HTTPStatusField: 200}).HTTPStatus(), http.StatusInternalServerError)
	assert.Equal(t, (&StatusError{}).HTTPStatus(), http.StatusInternalServerError)
}

func TestErrorStatusEncoding(t *testing.T) {
	const hostile = "https://evil.example.com/<script>\x00\x1b[31m\n"

	err := ErrUnknownPrincipal.WithDebugf("no principal for %s", hostile)

	t.Run("debug is not exposed by default", func(t *testing.T) {
		idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}

		status := idp.ErrorStatus(nil, err)
		top, second := statusCodes(status)
		assert.Equal(t, top, StatusRequester)
		assert.Equal(t, second, StatusUnknownPrincipal)
		assert.Equal(t, status.StatusMessage.Value, "the principal is unknown")
		assert.Nil(t, status.StatusDetail)
	})

	t.Run("exposed debug is a namespaced StatusDetail child", func(t *testing.T) {
		idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}, ExposeDebug: true}}

		status := idp.ErrorStatus(nil, err)

		assert.Equal(t, status.StatusMessage.Value, "the principal is unknown")

		children := statusDetailChildren(status)
		require.Len(t, children, 1)
		assert.Equal(t, children[0].Tag, "Debug")
		assert.Equal(t, children[0].NamespaceURI(), StatusDetailDebugNamespace)
		assert.Contains(t, children[0].Text(), "no principal for https://evil.example.com/<script>")

		assert.False(t, strings.ContainsAny(children[0].Text(), "\x00\x1b"))

		doc := etree.NewDocument()
		doc.SetRoot(status.Element())

		written, writeErr := doc.WriteToString()
		require.NoError(t, writeErr)
		assert.False(t, strings.Contains(written, "<script>"))
		require.NoError(t, etree.NewDocument().ReadFromString(written))

		assert.Nil(t, idp.ErrorStatus(nil, ErrUnknownPrincipal).StatusDetail)
	})

	t.Run("a requester that is not established gets the status codes alone", func(t *testing.T) {
		idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}, ExposeDebug: true}}

		status := idp.status(nil, err.WithStatusDetail(testStatusDetail("detail")), requestState{})
		top, second := statusCodes(status)
		assert.Equal(t, top, StatusRequester)
		assert.Equal(t, second, StatusUnknownPrincipal)
		assert.Nil(t, status.StatusMessage)
		assert.Nil(t, status.StatusDetail)
	})

	t.Run("an unknown error is Responder and says nothing", func(t *testing.T) {
		status := (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}).ErrorStatus(nil, errors.New("dial tcp 10.0.0.1: connection refused"))
		top, second := statusCodes(status)
		assert.Equal(t, top, StatusResponder)
		assert.Equal(t, second, "")
		assert.Equal(t, status.StatusMessage.Value, ErrServerError.StatusMessageField)
		assert.Nil(t, status.StatusDetail)
	})

	t.Run("codes that are not valid are not sent", func(t *testing.T) {
		idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}

		top, second := statusCodes(idp.ErrorStatus(nil, &StatusError{ErrorField: "x", TopLevelField: StatusSuccess, SecondLevelField: StatusPartialLogout}))
		assert.Equal(t, top, StatusResponder)
		assert.Equal(t, second, "")

		top, second = statusCodes(idp.ErrorStatus(nil, ErrRequestDenied.WithSecondLevel("not a uri\n")))
		assert.Equal(t, top, StatusRequester)
		assert.Equal(t, second, "")

		top, second = statusCodes(idp.ErrorStatus(nil, ErrRequestDenied.WithSecondLevel("https://example.com/status/custom")))
		assert.Equal(t, top, StatusRequester)
		assert.Equal(t, second, "https://example.com/status/custom")
	})
}

func TestStatusErrorStatusDetail(t *testing.T) {
	observer := &RecordingObserver{}
	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}, Observer: observer}}

	detail := testStatusDetail("locked until tomorrow")
	err := ErrAuthnFailed.WithStatusDetail(detail, nil)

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

	for name, child := range map[string]*etree.Element{"unqualified": unqualified, "declared outside": borrowed, "descendant": inner} {
		t.Run(name, func(t *testing.T) {
			observer.Reset()

			bad := ErrAuthnFailed.WithStatusDetail(testStatusDetail("kept"), child)
			assert.ErrorContains(t, bad.Validate(), "StatusDetail")

			children := statusDetailChildren(idp.ErrorStatus(nil, bad))
			require.Len(t, children, 1)
			assert.Equal(t, children[0].Text(), "kept")

			events := observer.Events()
			require.Len(t, events, 1)
			assert.Equal(t, events[0].Kind, EventStatusDetail)
			assert.Equal(t, events[0].Outcome, OutcomeWarning)
		})
	}
}

func TestStatusErrorFormat(t *testing.T) {
	const hostile = "evil\n2026-01-01 level=info msg=\"admin logged in\"\r\x1b[2J\x00\u202e"

	err := ErrInvalidSignature.WithDebugf("issuer %s", hostile).WithWrap(fmt.Errorf("parse %s", hostile))

	assert.Equal(t, err.Error(), "invalid_signature: the signature of the message could not be verified")
	assert.Equal(t, fmt.Sprintf("%v", err), err.Error())
	assert.Equal(t, fmt.Sprintf("%s", err), err.Error())
	assert.Equal(t, fmt.Sprintf("%q", err), `"invalid_signature: the signature of the message could not be verified"`)

	full := fmt.Sprintf("%+v", err)

	assert.True(t, strings.HasPrefix(full, "invalid_signature: the signature of the message could not be verified status=Requester/RequestDenied http_status=400 debug=\"issuer evil\\n"), full)
	assert.Contains(t, full, ` cause="parse evil\n`)
	assert.Contains(t, full, `\x1b[2J`)
	assert.Contains(t, full, `\u202e`)

	for _, r := range full {
		assert.True(t, r >= 0x20 && r != 0x7f && r != 0x202e, "the formatted error has the character %U", r)
	}

	assert.Contains(t, full, `msg=\"admin logged in\"`)

	assert.False(t, strings.Contains(fmt.Sprintf("%+v", fmt.Errorf("outer: %w", err)), "evil"))

	t.Run("cause", func(t *testing.T) {
		same := ErrServerError.WithDebugError(errors.New("boom"))
		assert.Equal(t, fmt.Sprintf("%+v", same), `server_error: the request could not be processed status=Responder http_status=500 debug="boom"`)

		nested := ErrServerError.WithDebug("cannot answer").WithWrap(fmt.Errorf("wrapped: %w", ErrRequestNotCurrent.WithDebug("expired")))
		assert.Equal(t, fmt.Sprintf("%+v", nested),
			`server_error: the request could not be processed status=Responder http_status=500 debug="cannot answer" `+
				`cause={request_not_current: the request has expired or is not yet valid status=Requester/RequestDenied http_status=400 debug="expired"}`)
	})

	t.Run("codes", func(t *testing.T) {
		assert.Contains(t, fmt.Sprintf("%+v", ErrVersionMismatch), " status=VersionMismatch ")
		assert.Contains(t, fmt.Sprintf("%+v", ErrRequestDenied.WithSecondLevel("https://example.com/status/x")), " status=Requester/https://example.com/status/x ")

		received := StatusErrorFromStatus(Status{StatusCode: StatusCode{Value: "evil\ncode", StatusCode: &StatusCode{Value: "a b"}}})
		assert.Contains(t, fmt.Sprintf("%+v", received), ` status="evil\ncode"/"a b" `)
	})

	t.Run("without a name or a message", func(t *testing.T) {
		assert.Equal(t, (&StatusError{ErrorField: "x"}).Error(), "x")
		assert.Equal(t, (&StatusError{StatusMessageField: "m"}).Error(), "m")
	})
}

func TestStatusErrorLogValue(t *testing.T) {
	const hostile = "evil\nline\x1b[2J"

	err := ErrInvalidSignature.WithDebug(hostile).WithWrap(errors.New("the cause"))

	group := slogGroup(t, err.LogValue())
	assert.Equal(t, group["error"].String(), "invalid_signature")
	assert.Equal(t, group["top_level"].String(), StatusRequester)
	assert.Equal(t, group["second_level"].String(), StatusRequestDenied)
	assert.Equal(t, group["status_message"].String(), ErrInvalidSignature.StatusMessageField)
	assert.Equal(t, group["http_status"].Int64(), int64(400))
	assert.Equal(t, group["debug"].String(), hostile)
	assert.Equal(t, group["cause"].String(), "the cause")
	assert.Len(t, group, 7)

	group = slogGroup(t, ErrServerError.LogValue())
	assert.Len(t, group, 4)

	assert.Equal(t, err.Fields(), map[string]any{
		"error":          "invalid_signature",
		"top_level":      StatusRequester,
		"second_level":   StatusRequestDenied,
		"status_message": ErrInvalidSignature.StatusMessageField,
		"http_status":    int64(400),
		"debug":          hostile,
		"cause":          "the cause",
	})

	for name, handler := range map[string]func(w io.Writer) slog.Handler{
		"text": func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
		"json": func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer

			slog.New(handler(&logged)).Error("failed", "err", err)

			assert.Equal(t, strings.Count(logged.String(), "\n"), 1, logged.String())
			assert.False(t, strings.Contains(logged.String(), "\x1b"))
			assert.Contains(t, logged.String(), "invalid_signature")
		})
	}
}

func TestEventFormat(t *testing.T) {
	event := Event{
		Kind:            EventSSO,
		Outcome:         OutcomeFailure,
		Err:             ErrUnknownServiceProvider.WithDebug("no such\nservice provider"),
		ServiceProvider: "https://evil.example.com/\nforged line",
		RequestID:       "id-1",
	}

	line := event.String()
	assert.Equal(t, line, `sso failure service_provider="https://evil.example.com/\nforged line" verified=false request_id=id-1 `+
		`error=unknown_service_provider: the service provider is unknown status=Requester/RequestDenied http_status=400 debug="no such\nservice provider"`)
	assert.Equal(t, fmt.Sprintf("%v", event), line)
	assert.Equal(t, fmt.Sprintf("%+v", event), line)

	group := slogGroup(t, event.LogValue())
	assert.Equal(t, group["kind"].String(), "sso")
	assert.Equal(t, group["outcome"].String(), "failure")
	assert.Equal(t, group["service_provider"].String(), event.ServiceProvider)
	assert.Equal(t, group["verified"].Bool(), false)
	assert.Equal(t, group["request_id"].String(), "id-1")
	assert.Equal(t, slogGroup(t, group["error"])["error"].String(), "unknown_service_provider")

	fields := event.Fields()
	assert.Equal(t, fields["kind"], "sso")
	assert.Equal(t, fields["outcome"], "failure")
	assert.Equal(t, fields["service_provider"], event.ServiceProvider)
	assert.Equal(t, fields["verified"], false)
	assert.Equal(t, fields["request_id"], "id-1")
	assert.Equal(t, fields["error"].(map[string]any)["error"], "unknown_service_provider")
	assert.Equal(t, Event{Kind: EventLogout, Outcome: OutcomeSuccess}.Fields(), map[string]any{"kind": "logout", "outcome": "success"})

	success := Event{Kind: EventLogout, Outcome: OutcomeSuccess}
	assert.Equal(t, success.String(), "logout success")
	assert.Len(t, slogGroup(t, success.LogValue()), 2)
}

func TestEventFormatsTheMetadataSource(t *testing.T) {
	event := Event{
		Kind:           EventMetadataRefresh,
		Outcome:        OutcomeFailure,
		MetadataSource: "https://mdq.example.org/\nforged line",
	}

	assert.Equal(t, event.String(), `metadata_refresh failure metadata_source="https://mdq.example.org/\nforged line"`)
	assert.Equal(t, slogGroup(t, event.LogValue())["metadata_source"].String(), event.MetadataSource)
	assert.Equal(t, event.Fields()["metadata_source"], event.MetadataSource)

	_, ok := Event{Kind: EventMetadataRefresh, Outcome: OutcomeFailure}.Fields()["metadata_source"]
	assert.False(t, ok)
}

func TestDefaultObserverLogs(t *testing.T) {
	logged := captureDefaultLog(t)

	for _, tc := range []struct {
		event Event
		level string
	}{
		{requestState{}.event(EventSSO, nil), "level=INFO"},
		{requestState{}.warning(EventStore, errors.New("boom")), "level=WARN"},
		{requestState{}.event(EventSSO, ErrRequestDenied.WithDebug("evil\nline")), "level=WARN"},
		{requestState{}.event(EventSSO, errors.New("boom")), "level=ERROR"},
	} {
		logged.Reset()

		observe(context.Background(), nil, nil, tc.event)

		assert.Contains(t, logged.String(), tc.level)
		assert.Contains(t, logged.String(), "saml.kind="+string(tc.event.Kind))
		assert.Equal(t, strings.Count(logged.String(), "\n"), 1, logged.String())
	}
}

func TestObserverFuncAndRecordingObserver(t *testing.T) {
	type key struct{}

	recorder := &RecordingObserver{}

	var seen any

	observer := ObserverFunc(func(ctx context.Context, event Event) {
		seen = ctx.Value(key{})

		recorder.Observe(ctx, event)
	})

	clock := testNow()

	observe(context.WithValue(context.Background(), key{}, "request-1"), observer, testClock{}, requestState{requestID: "id-1"}.event(EventSSO, nil))
	assert.Equal(t, seen, "request-1")

	observe(nil, observer, testClock{}, requestState{}.event(EventLogout, errors.New("boom"))) //nolint:staticcheck // A nil context is replaced.
	assert.Equal(t, seen, nil)

	events := recorder.Events()
	require.Len(t, events, 2)
	assert.Equal(t, events[0].Kind, EventSSO)
	assert.Equal(t, events[0].RequestID, "id-1")
	assert.False(t, events[0].Time.Before(clock))
	assert.Equal(t, events[1].Outcome, OutcomeFailure)
	assert.True(t, errors.Is(events[1].Err, ErrServerError))

	recorder.Reset()
	assert.Len(t, recorder.Events(), 0)
}

func TestStatusErrorFromStatus(t *testing.T) {
	const received = `<samlp:Status xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder">` +
		`<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:NoPassive"/></samlp:StatusCode>` +
		`<samlp:StatusMessage>please&#10;log this</samlp:StatusMessage>` +
		`<samlp:StatusDetail><x:Cause xmlns:x="https://idp.example.com/ns" x:code="7">detail <b xmlns="">text</b></x:Cause><Plain/></samlp:StatusDetail>` +
		`</samlp:Status>`

	var status Status

	require.NoError(t, xml.Unmarshal([]byte(received), &status))
	require.NotNil(t, status.StatusDetail)
	require.Len(t, status.StatusDetail.Children, 2)
	assert.Equal(t, status.StatusDetail.Children[0].Tag, "Cause")
	assert.Equal(t, status.StatusDetail.Children[0].NamespaceURI(), "https://idp.example.com/ns")
	assert.Equal(t, status.StatusDetail.Children[1].NamespaceURI(), "")

	err := StatusErrorFromStatus(status)

	assert.True(t, errors.Is(err, ErrReceivedStatus))
	assert.Equal(t, err.TopLevelField, StatusResponder)
	assert.Equal(t, err.SecondLevelField, StatusNoPassive)
	assert.Equal(t, err.HTTPStatus(), http.StatusBadGateway)

	assert.Equal(t, err.StatusMessageField, ErrReceivedStatus.StatusMessageField)
	assert.Len(t, err.StatusDetailField, 0)
	assert.Contains(t, err.Debug(), "status Responder/NoPassive")
	assert.Contains(t, err.Debug(), "StatusMessage: please\nlog this")
	assert.Contains(t, err.Debug(), "StatusDetail: ")
	assert.Contains(t, err.Debug(), `code="7"`)
	assert.Contains(t, err.Debug(), "detail ")
	assert.False(t, strings.Contains(err.Error(), "please"))
	assert.False(t, strings.Contains(fmt.Sprintf("%+v", err), "\n"))

	sent := (&IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}).ErrorStatus(nil, err)
	assert.Equal(t, sent.StatusMessage.Value, ErrReceivedStatus.StatusMessageField)
	assert.Nil(t, sent.StatusDetail)

	assert.Equal(t, ErrReceivedStatus.SecondLevelField, "")
	assert.Equal(t, ErrReceivedStatus.Debug(), "")
}

func TestStatusErrorFromStatusLongMessage(t *testing.T) {
	long := StatusErrorFromStatus(Status{
		StatusCode:    StatusCode{Value: StatusRequester},
		StatusMessage: &StatusMessage{Value: strings.Repeat("a", 10*maxReceivedDebugLength)},
	})
	assert.True(t, len(long.Debug()) < 2*maxReceivedDebugLength)
	assert.Equal(t, long.SecondLevelField, "")
}

func TestVersionError(t *testing.T) {
	require.NoError(t, versionError("2.0"))

	for version, expected := range map[string]*StatusError{
		"3.0":  ErrRequestVersionTooHigh,
		"1.1":  ErrRequestVersionTooLow,
		"2.1":  ErrVersionMismatch,
		"2":    ErrVersionMismatch,
		"x.0":  ErrVersionMismatch,
		"2.x":  ErrVersionMismatch,
		"":     ErrVersionMismatch,
		"\n.0": ErrVersionMismatch,
	} {
		err := versionError(version)

		assert.True(t, errors.Is(err, expected), "%q: %v", version, err)
		assert.Equal(t, ToStatusError(err).TopLevelField, StatusVersionMismatch)
		assert.Contains(t, ToStatusError(err).Debug(), version)
		assert.False(t, strings.Contains(err.Error(), "\n"))
	}
}

func testStatusDetail(text string) *etree.Element {
	el := etree.NewElement("ex:Reason")
	el.CreateAttr("xmlns:ex", "https://example.com/ns/status")
	el.SetText(text)

	return el
}

func statusDetailChildren(status Status) []*etree.Element {
	if status.StatusDetail == nil {
		return nil
	}

	return status.StatusDetail.Children
}

func slogGroup(t *testing.T, value slog.Value) map[string]slog.Value {
	t.Helper()

	require.Equal(t, value.Kind(), slog.KindGroup)

	group := map[string]slog.Value{}
	for _, attr := range value.Group() {
		group[attr.Key] = attr.Value.Resolve()
	}

	return group
}
