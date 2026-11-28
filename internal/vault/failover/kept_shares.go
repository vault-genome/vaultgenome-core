// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// KeptShares is a custodian's store of re-dealings
// (internal/vault/redeal/kept) as its keeper goes to it: for the share of
// a genome key in the re-dealing named by its ID.
func KeptShares(store *kept.Store) RedealtShares {
	return &keptShares{store: store, known: map[string]*kept.Redealing{}}
}

type keptShares struct {
	store *kept.Store

	// known are the re-dealings of the store that were asked for, by ID: what
	// the store keeps of one is opened once.
	mu    sync.Mutex
	known map[string]*kept.Redealing
}

// of opens what the store keeps of the re-dealing with that ID; nil when it
// keeps nothing of it.
func (k *keptShares) of(redealing string) (*kept.Redealing, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if o, ok := k.known[redealing]; ok {
		return o, nil
	}
	all, err := k.store.Redealings()
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		if r.ID() != redealing {
			continue
		}
		o, err := k.store.Of(r)
		if err != nil {
			return nil, err
		}
		k.known[redealing] = o
		return o, nil
	}
	return nil, nil
}

func (k *keptShares) Share(redealing, keyID string) (keyshare.Share, keyshare.Commitments, error) {
	o, err := k.of(redealing)
	if err != nil {
		return keyshare.Share{}, nil, err
	}
	if o == nil {
		return keyshare.Share{}, nil, fmt.Errorf("failover: this custodian keeps nothing of the re-dealing %.12s", redealing)
	}
	return o.Share(keyID)
}

func (k *keptShares) Kept() ([]KeptShare, error) {
	all, err := k.store.Redealings()
	if err != nil {
		return nil, err
	}
	var out []KeptShare
	for _, r := range all {
		o, err := k.store.Of(r)
		if err != nil {
			return nil, err
		}
		held, err := o.Shares()
		if err != nil {
			return nil, err
		}
		for _, s := range held {
			if s.DestroyedAt.IsZero() {
				out = append(out, KeptShare{Redealing: r.ID(), KeyID: s.KeyID, Sharing: s.Sharing})
			}
		}
	}
	return out, nil
}

func (k *keptShares) SpendOver(redealing string, index uint32, at time.Time, journal replace.Journal) error {
	o, err := k.of(redealing)
	if err != nil || o == nil {
		return err
	}
	_, gone, err := replace.Gone(o)
	if err != nil || !gone {
		return err
	}
	return replace.SpendOffered(o, journal, index, at)
}

func (k *keptShares) Destroy(redealing, keyID string, at time.Time) error {
	o, err := k.of(redealing)
	if err != nil || o == nil {
		return err
	}
	if err := o.DestroyShare(keyID, at); err != nil && !errors.Is(err, kept.ErrNoShare) {
		return err
	}
	return nil
}

func (k *keptShares) SpendGone(redealing string, index uint32, at time.Time, journal replace.Journal) error {
	o, err := k.of(redealing)
	if err != nil || o == nil {
		return err
	}
	return replace.SpendGone(o, journal, index, at)
}
