// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIdentityProviderStoreDefaultStoresMayBeCopied(t *testing.T) {
	for range 500 {
		store := &IdentityProviderStore{}
		start := make(chan struct{})

		var (
			wg     sync.WaitGroup
			copied IdentityProviderStore
		)

		for range 8 {
			wg.Go(func() {
				<-start
				store.GetArtifactStore(context.Background())
				store.GetReplayStore(context.Background())
			})
		}

		wg.Go(func() {
			<-start
			store.GetArtifactStore(context.Background())
			store.GetReplayStore(context.Background())

			copied = *store
		})

		close(start)
		wg.Wait()

		assert.Same(t, store.loadDefaultArtifactStore(), copied.loadDefaultArtifactStore())
		assert.Equal(t, store.GetReplayStore(context.Background()), copied.GetReplayStore(context.Background()))
	}
}
