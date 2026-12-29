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
// ASVS v5.0.0-16.3.1, v5.0.0-16.3.3: a failed authentication, and why a message was refused, is logged.
//
// ASVS v5.0.0-16.4.1: untrusted values are attributes, which the handler escapes, so they can't inject log lines.
//
// ASVS v5.0.0-16.5.1: the user only gets a generic message.
//
// DEFAULT MISS ASVS v5.0.0-16.2.5: sensitive data must be masked in logs, but up to 4096 bytes of the refused response
// are logged, with its assertion and the personal data in that. An OnError of the application can leave it out.
//
// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.5, v5.0.0-3.4.6: the response needs Strict-Transport-Security, a
// Content-Security-Policy with frame-ancestors, and a Referrer-Policy. The application has to add them.
func DefaultOnError(w http.ResponseWriter, r *http.Request, err error) {
	var attrs []slog.Attr

	if parseErr, ok := errors.AsType[*samlsp.InvalidResponseError](err); ok {
		attrs = append(attrs,
			slog.String("response", logValue(parseErr.Response)),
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
//
// ASVS v5.0.0-16.3.4, v5.0.0-16.5.1: an unexpected error is logged, and the user only gets a generic message.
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
