// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
)

// A keeper goes to its custodian's store of re-dealings by the ID of a
// re-dealing and a genome key. What is kept there it opens, with the
// commitments it is kept with; what it is told to destroy is destroyed
// there, once; and a share that is destroyed already, or was never kept —
// in a re-dealing the store has, or in one it has nothing of — is nothing
// to destroy.
func TestKeptShares_OpensAndDestroysWhatTheStoreKeeps(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.withReserve(1)
	r, err := q.pol.Replacement(q.pol.Set(), 2, 1)
	must(t, err)
	chip := q.custodians[0].chip
	store, err := kept.Open(filepath.Join(t.TempDir(), "re-dealings"), sharekeys.Sealing{Sealer: chip, Provider: tee.ProviderSimulated, Measurement: chip.Measurement()})
	must(t, err)
	of, err := store.Of(r)
	must(t, err)
	dek := make([]byte, 32)
	_, err = rand.Read(dek)
	must(t, err)
	shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
	must(t, err)
	keyID := bundle.NewKeyID(strings.Repeat("ab", 32), 4, dek)
	must(t, of.PutShare(keyID, shares[0], cm))

	shs := KeptShares(store)
	sh, got, err := shs.Share(r.ID(), keyID)
	must(t, err)
	if !bytes.Equal(sh.Bytes(), shares[0].Bytes()) || got.ID() != cm.ID() {
		t.Fatalf("the share opened is of the sharing %s; kept was one of %s", got.ID(), cm.ID())
	}
	other := bundle.NewKeyID(strings.Repeat("cd", 32), 5, dek)
	if _, _, err := shs.Share(r.ID(), other); !errors.Is(err, kept.ErrNoShare) {
		t.Fatalf("a key no share is kept of: %v", err)
	}
	elsewhere := strings.Repeat("ef", 32)
	if _, _, err := shs.Share(elsewhere, keyID); err == nil || !strings.Contains(err.Error(), "keeps nothing of the re-dealing efefefefefef") {
		t.Fatalf("a re-dealing the store has nothing of: %v", err)
	}

	// Nothing to destroy, and no error: never kept, here or anywhere.
	at := time.Now().UTC()
	must(t, shs.Destroy(r.ID(), other, at))
	must(t, shs.Destroy(elsewhere, keyID, at))
	if _, _, err := shs.Share(r.ID(), keyID); err != nil {
		t.Fatalf("the share after destructions of others: %v", err)
	}
	// Destroyed, once: the store has the record, with the time given.
	must(t, shs.Destroy(r.ID(), keyID, at))
	if _, _, err := shs.Share(r.ID(), keyID); !errors.Is(err, kept.ErrShareDestroyed) {
		t.Fatalf("the share after its destruction: %v", err)
	}
	must(t, shs.Destroy(r.ID(), keyID, at.Add(time.Hour)))
	held, err := of.Shares()
	must(t, err)
	if len(held) != 1 || held[0].KeyID != keyID || !held[0].DestroyedAt.Equal(at) {
		t.Fatalf("what the store says of the share: %+v, destroyed at %s", held, at)
	}

	// A destruction says when, and a key that is no genome key's is none the
	// store keeps anything of: the store's refusals are not passed over.
	must(t, of.PutShare(other, shares[0], cm))
	if err := shs.Destroy(r.ID(), other, time.Time{}); err == nil {
		t.Fatal("a destruction with no time was carried out")
	}
	if err := shs.Destroy(r.ID(), "no-key", at); err == nil {
		t.Fatal("a destruction of what is no genome key's passed")
	}
}
