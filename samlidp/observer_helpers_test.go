// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"authelia.com/provider/saml"
)

func logObserver(w io.Writer) saml.Observer {
	var mu sync.Mutex

	return saml.ObserverFunc(func(_ context.Context, event saml.Event) {
		if event.Outcome == saml.OutcomeSuccess {
			return
		}

		line := []string{string(event.Kind), string(event.Outcome), event.ServiceProvider}

		if event.Err != nil {
			line = append(line, event.Err.Error(), event.Err.Debug())

			if cause := event.Err.Cause(); cause != nil {
				line = append(line, fmt.Sprintf("%+v", cause))
			}
		}

		mu.Lock()
		defer mu.Unlock()

		_, _ = fmt.Fprintln(w, strings.Join(line, " "))
	})
}

func statusCodes(status saml.Status) (top, second string) {
	if status.StatusCode.StatusCode != nil {
		second = status.StatusCode.StatusCode.Value
	}

	return status.StatusCode.Value, second
}

func errorCodes(err error) (top, second string) {
	e := saml.ToStatusError(err)

	return e.TopLevelField, e.SecondLevelField
}

func statusSaysNothingOfTheRequest(status saml.Status) bool {
	if status.StatusDetail != nil {
		return false
	}

	return status.StatusMessage == nil || fixedStatusMessages[status.StatusMessage.Value]
}

func errorText(err error) string {
	if err == nil {
		return ""
	}

	text := err.Error()

	e, ok := errors.AsType[*saml.StatusError](err)

	if ok {
		text += " " + e.Debug()

		if e.Cause() != nil {
			text += " " + e.Cause().Error()
		}
	}

	return text
}

func errorDebug(err error) string {
	return saml.ToStatusError(err).Debug()
}
