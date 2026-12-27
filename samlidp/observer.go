// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// operate does an operation of the kind with the function do, as the function operate does, which is given r with the
// context to do it with.
func (idp *Provider) operate(r *http.Request, kind saml.EventKind, do func(r *http.Request) error) error {
	return samlcore.Operate(r.Context(), idp.Config.GetObserver(r.Context()), saml.Operation{Kind: kind}, func(ctx context.Context) error {
		return do(r.WithContext(ctx))
	})
}

// serve is operate for a handler, which has no error to return.
func (idp *Provider) serve(w http.ResponseWriter, r *http.Request, kind saml.EventKind, handler http.HandlerFunc) {
	_ = idp.operate(r, kind, func(r *http.Request) error {
		handler(w, r)

		return nil
	})
}

// observe gives event to the Observer of the identity provider.
//
// ASVS v5.0.0-16.3.3, v5.0.0-16.3.4: security events and errors must be logged; without an Observer they go to the
// default slog logger.
func (idp *Provider) observe(r *http.Request, event saml.Event) {
	samlcore.Observe(samlcore.RequestContext(r), idp.Config.GetObserver(samlcore.RequestContext(r)), idp.Config.GetClock(samlcore.RequestContext(r)), event)
}

// ErrorStatus returns the Status that reports err to a party that is established, for an application that answers a
// request with its own handler: the status codes, the StatusMessage and the StatusDetail of the StatusError that
// ToStatusError finds in err or makes of it, and its debug message if ExposeDebug is set. It must not be used for a
// request whose requester is not established, as AuthnRequest.Respondable describes.
//
// An error that Validate would refuse is still encoded: a top-level code that an error may not have becomes
// Responder, a second-level code that is not an absolute URI is left out, and so is a child of the
// StatusDetail that is not in a namespace of its own, which the Observer is told of.
func (idp *Provider) ErrorStatus(r *http.Request, err error) saml.Status {
	return idp.status(r, err, samlcore.RequestState{Respondable: true})
}

// status is the one place where an error becomes the Status of a response, for every profile. A request that
// is not respondable only gets the status codes, as requestState describes.
//
// ASVS v5.0.0-16.5.1: an error must not expose internal data; the debug message is only sent if ExposeDebug is set, and
// never to a requester that is not established.
func (idp *Provider) status(r *http.Request, err error, state samlcore.RequestState) saml.Status {
	if !state.Respondable {
		return samlcore.ErrorStatusCodes(saml.ToStatusError(err))
	}

	status, refused := samlcore.ErrorStatus(saml.ToStatusError(err), idp.Config.GetExposeDebug(samlcore.RequestContext(r)))

	for _, reason := range refused {
		idp.observe(r, state.Warning(saml.EventStatusDetail, saml.ErrServerError.WithDebugError(reason)))
	}

	return status
}

// writeHTTPError answers a request that failed and can't be answered with a SAML response, with the
// HTTPErrorHandler or else with the HTTP status of the error and its text.
func (idp *Provider) writeHTTPError(w http.ResponseWriter, r *http.Request, err error) {
	e := saml.ToStatusError(err)

	if idp.Config.GetHTTPErrorHandler(samlcore.RequestContext(r)) != nil {
		idp.Config.GetHTTPErrorHandler(samlcore.RequestContext(r))(w, r, e)

		return
	}

	// ASVS v5.0.0-16.5.1: an error must be answered with a generic message, which is the text of the HTTP status.
	//
	// ASVS v5.0.0-3.4.4, v5.0.0-4.1.1: a response must have a Content-Type with a charset and nosniff, which http.Error
	// sets.
	//
	// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.5, v5.0.0-3.4.6: a response must have HSTS, a
	// Content-Security-Policy with frame-ancestors and a referrer policy; none is set here, so the application has to
	// add them.
	http.Error(w, http.StatusText(e.HTTPStatus()), e.HTTPStatus())
}
