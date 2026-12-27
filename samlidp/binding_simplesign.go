// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
)

// newMessageForm returns the form that posts the signed message el to the destination of the service provider, in the
// control named parameter on binding, which is HTTP-POST or HTTP-POST-SimpleSign.
func newMessageForm(signingContext *dsig.SigningContext, serviceProvider, binding, parameter, destination, relayState string, el *etree.Element) (saml.MessageForm, error) {
	message, signature, err := samlcore.PostBindingForm(signingContext, binding, parameter, el, relayState)
	if err != nil {
		return saml.MessageForm{}, err
	}

	return saml.MessageForm{
		ServiceProviderEntityID: serviceProvider,
		Binding:                 binding,
		URL:                     destination,
		Parameter:               parameter,
		Message:                 message,
		RelayState:              relayState,
		Signature:               signature,
	}, nil
}

// messageFormWriter returns the function that writes the page of form: the MessageFormWriter, or else the page that
// LogoutRequestFormTemplate renders for a request and ResponseFormTemplate for a response. A template is rendered now,
// so that its failure is an error before anything is written or saved.
//
// ASVS v5.0.0-1.1.2, v5.0.0-1.2.1: output must be encoded for its context as the last step. The page is rendered by
// html/template, which escapes the URL, the message and the RelayState in their attributes.
//
// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.6, v5.0.0-3.4.8: a page must have the
// Strict-Transport-Security, Content-Security-Policy with frame-ancestors, X-Content-Type-Options, Referrer-Policy and
// Cross-Origin-Opener-Policy headers. None is set here, so the application has to add them, and allow for the inline
// scripts of the default page.
func (idp *Provider) messageFormWriter(r *http.Request, form saml.MessageForm) (func(w http.ResponseWriter) error, error) {
	ctx := samlcore.RequestContext(r)

	if write := idp.Config.GetMessageFormWriter(ctx); write != nil {
		return func(w http.ResponseWriter) error {
			return write(w, r, form)
		}, nil
	}

	var (
		page bytes.Buffer
		err  error
	)

	if form.Parameter == "SAMLRequest" {
		tmpl := idp.Config.GetLogoutRequestFormTemplate(ctx)
		if tmpl == nil {
			tmpl = defaultLogoutRequestFormTemplate
		}

		err = tmpl.Execute(&page, LogoutRequestForm{
			URL:         form.URL,
			SAMLRequest: form.Message,
			RelayState:  form.RelayState,
			SigAlg:      form.Signature.SigAlg,
			Signature:   form.Signature.Signature,
		})
	} else {
		tmpl := idp.Config.GetResponseFormTemplate(ctx)
		if tmpl == nil {
			tmpl = defaultResponseFormTemplate
		}

		err = tmpl.Execute(&page, AuthnRequestForm{
			URL:          form.URL,
			SAMLResponse: form.Message,
			RelayState:   form.RelayState,
			SigAlg:       form.Signature.SigAlg,
			Signature:    form.Signature.Signature,
		})
	}

	if err != nil {
		return nil, err
	}

	return func(w http.ResponseWriter) error {
		_, err := w.Write(page.Bytes())

		return err
	}, nil
}

// sendMessageForm writes the page of form, which carries el, with write, which messageFormWriter returned, after the
// headers that stop it from being cached (SAMLBind §3.5.5.1). The MessageObserver is shown el unless write wrote
// nothing, which its error then wraps ErrResponseNotBuilt to say.
func (idp *Provider) sendMessageForm(w http.ResponseWriter, r *http.Request, form saml.MessageForm, el *etree.Element, write func(w http.ResponseWriter) error) error {
	// ASVS v5.0.0-14.3.2: sensitive data must not be cached by the browser. The page with the message has
	// Cache-Control: no-store.
	samlcore.SetNoCacheHeaders(w)

	err := write(w)
	if !errors.Is(err, saml.ErrResponseNotBuilt) {
		idp.traceSent(r, form.Binding, form.ServiceProviderEntityID, el, nil)
	}

	return err
}

// writeResponseForm writes the form that posts the signed message el to the destination of the service provider, as a
// SAMLResponse on binding, which is HTTP-POST or HTTP-POST-SimpleSign, with the MessageFormWriter or
// ResponseFormTemplate. The error wraps ErrResponseNotBuilt if nothing was written.
func (idp *Provider) writeResponseForm(w http.ResponseWriter, r *http.Request, serviceProvider string, signingContext *dsig.SigningContext, binding, destination, relayState string, el *etree.Element) error {
	form, err := newMessageForm(signingContext, serviceProvider, binding, "SAMLResponse", destination, relayState, el)
	if err != nil {
		return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
	}

	write, err := idp.messageFormWriter(r, form)
	if err != nil {
		return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
	}

	return idp.sendMessageForm(w, r, form, el, write)
}
