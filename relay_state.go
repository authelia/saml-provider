package saml

import (
	"errors"
	"fmt"
)

// MaxRelayStateLength is the length in bytes that a RelayState must not exceed (SAMLBind §3.4.3, §3.5.3, §3.6.3.1).
const MaxRelayStateLength = 80

// ErrRelayStateTooLong is matched by the error for a message that would be sent with a RelayState that is longer than
// MaxRelayStateLength. See ServiceProvider.AllowLongRelayState and IdentityProviderConfig.AllowLongRelayState.
var ErrRelayStateTooLong = errors.New("saml: the RelayState is too long")

// CheckRelayState returns an error that matches ErrRelayStateTooLong if relayState is too long to be sent with a request
// of the service provider, unless AllowLongRelayState is set. It isn't for the RelayState of a response, which must be that
// of the request (SAMLBind §3.1.1).
func (sp *ServiceProvider) CheckRelayState(relayState string) error {
	if sp != nil && sp.AllowLongRelayState {
		return nil
	}

	return checkRelayStateLength(relayState)
}

func checkRelayStateLength(relayState string) error {
	if len(relayState) > MaxRelayStateLength {
		return fmt.Errorf("%w: it has %d bytes, and at most %d are allowed", ErrRelayStateTooLong, len(relayState), MaxRelayStateLength)
	}

	return nil
}
