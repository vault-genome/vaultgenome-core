// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"testing"
	"time"

	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// A key no longer held is offered to nobody: a custodian whose newest key
// was destroyed — the record of its destruction written — offers a new key
// in its next word, and not that one, for a share dealt to it would open
// nowhere (finding A5-6).
func TestKeeper_AKeyNoLongerHeldIsOfferedToNobody(t *testing.T) {
	q := newQuorum(t)
	ks := q.keepers(shared_time.NewSystemClock())
	k, c := ks[0], q.custodians[0]
	tend(t, k)
	first := wordOf(t, k.Word())
	store := q.store(c)
	keys := store.Keys()
	newest := keys[len(keys)-1]
	if newest.Seq == 0 || first.NextKeyPEM == "" {
		t.Fatalf("the first word offers no key of the custodian's own: %+v", newest)
	}
	must(t, store.Destroy(newest.Tag, time.Now().UTC()))
	tend(t, k)
	w := wordOf(t, k.Word())
	after := store.Keys()
	if w.NextKeyPEM == first.NextKeyPEM || len(after) != len(keys)+1 || !after[len(after)-1].Held() {
		t.Fatalf("its newest key destroyed, the custodian's word offers it again: %v; %d keys before, %d after", w.NextKeyPEM == first.NextKeyPEM, len(keys), len(after))
	}
}
