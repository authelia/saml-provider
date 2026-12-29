// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

// ErrorFunction is a callback that is invoked to return an error to the
// web user.
type ErrorFunction func(w http.ResponseWriter, r *http.Request, err error)

// DefaultOnError is the default ErrorFunction implementation. It logs the error with [slog.Default], with the
// context of the request, and returns a simple text "Forbidden" message to the user. An application that wants
// the errors elsewhere sets its own ErrorFunction.
//
// The values are attributes of the record and not part of its message, because they can contain text from the
// client or from the identity provider, which a [slog.Handler] escapes, so that it can't forge log lines. The
// saml.StatusError that says why the response is refused is logged as the group that its LogValue returns, with each
// of its text values limited in size as the others are.
//
// The Response of a samlsp.InvalidResponseError is not logged. It can hold an assertion that was not used, as when the
// ReplayStore failed, and which whoever reads the log could then log in with until it expires, as well as what the
// identity provider says about the user.
func DefaultOnError(w http.ResponseWriter, r *http.Request, err error) {
	var attrs []slog.Attr

	if parseErr, ok := errors.AsType[*samlsp.InvalidResponseError](err); ok {
		attrs = append(attrs,
			slog.Time("now", parseErr.Now),
			slog.String("error", logValue(fmt.Sprint(parseErr.PrivateErr))))
	} else {
		attrs = append(attrs, slog.String("error", logValue(fmt.Sprint(err))))
	}

	if statusErr, ok := errors.AsType[*saml.StatusError](err); ok {
		attrs = append(attrs, slog.Any("status", logStatus(statusErr)))
	}

	slog.Default().LogAttrs(r.Context(), slog.LevelWarn, "saml: received invalid response", attrs...)

	http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
}

// internalServerError logs err with message, and answers 500 without saying why, as err may describe the keys, the metadata
// or the stores of the service provider, which are of no concern to whoever sent the request.
func internalServerError(w http.ResponseWriter, r *http.Request, message string, err error) {
	logError(r, message, err)

	http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
}

// logError logs err with [slog.Default], as an attribute that is limited in size.
func logError(r *http.Request, message string, err error) {
	slog.Default().ErrorContext(r.Context(), message, slog.String("error", logValue(err.Error())))
}

// logStatus returns the group that the LogValue of statusErr returns with each string in it limited in size, as
// the debug message and the cause can hold text from the identity provider of any size.
func logStatus(statusErr *saml.StatusError) slog.Value {
	attrs := statusErr.LogValue().Group()
	limited := make([]slog.Attr, len(attrs))

	for i, attr := range attrs {
		if attr.Value.Kind() == slog.KindString {
			attr.Value = slog.StringValue(logValue(attr.Value.String()))
		}

		limited[i] = attr
	}

	return slog.GroupValue(limited...)
}

// logValue returns value limited in size, for logging.
func logValue(value string) string {
	if len(value) > maxLoggedValueSize {
		return fmt.Sprintf("%s (truncated from %d bytes)", value[:maxLoggedValueSize], len(value))
	}

	return value
}
