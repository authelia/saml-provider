// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
)

// ReplayStorageProvider stores the messages that were accepted, to detect one that is replayed.
type ReplayStorageProvider interface {
	// GetReplayStore returns the ReplayStore, as samlidp.Store describes. It is required: a message is refused without
	// one, as nothing would detect a replay.
	GetReplayStore(ctx context.Context) ReplayStore
}
