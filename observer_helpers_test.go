// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

func logObserver(w io.Writer) Observer {
	var mu sync.Mutex

	return ObserverFunc(func(_ context.Context, event Event) {
		if event.Outcome == OutcomeSuccess {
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

func statusCodes(status Status) (top, second string) {
	if status.StatusCode.StatusCode != nil {
		second = status.StatusCode.StatusCode.Value
	}

	return status.StatusCode.Value, second
}

func errorCodes(err error) (top, second string) {
	e := ToStatusError(err)

	return e.TopLevelField, e.SecondLevelField
}

func statusSaysNothingOfTheRequest(status Status) bool {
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

	e, ok := errors.AsType[*StatusError](err)

	if ok {
		text += " " + e.Debug()

		if e.Cause() != nil {
			text += " " + e.Cause().Error()
		}
	}

	return text
}

func errorDebug(err error) string {
	return ToStatusError(err).Debug()
}
