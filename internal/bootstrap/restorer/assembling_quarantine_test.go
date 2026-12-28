// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// Under a quarantine a destination assembles, and names to every
// custodian, the newest generation it holds whole that was sealed by the
// cutoff: the sentinel's last word in its copy of the outbox — the later
// of its heartbeat and its report of a compromise —, less the quarantine.
// The custodians refuse every generation sealed after it; one by one, the
// destination stepped back from more than a receipt names and restored
// nothing. What it says it holds whole, by which a custodian destroys
// keys, is the newest it holds whole still. With no word of the
// sentinel's in the copy, there is no cutoff to count by.
func TestAssembling_UnderAQuarantineByTheCutoff(t *testing.T) {
	f := newFixture(t)
	p := newPrimary(t, f.bundles)
	canary := p.wired()
	p.seal(1)
	chain := p.seal(2)
	byCutoff := func(at time.Time) {
		mid := chain[0].SealedAt.Add(chain[1].SealedAt.Sub(chain[0].SealedAt) / 2)
		q := at.Sub(mid)
		f.r.cfg.Retention = func() sentinel.Retention { return sentinel.Retention{Retain: 2, Quarantine: q} }
	}
	h, _, err := sentinel.ReadHeartbeat(f.bundles, p.key.Public())
	require.NoError(t, err)
	byCutoff(h.At)
	got, err := f.r.Assembling(p.key.Public(), nil)
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[0].KeyID), got, "the newest sealed by the cutoff of the heartbeat")
	whole, ok, err := f.r.Whole(p.key.Public())
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, chain[1].KeyID, whole.KeyID, "what it holds whole is the newest")
	// And so is what a server of a fleet says it holds whole: the newest,
	// with its own time of sealing, not the one it would assemble.
	held, ok, err := f.r.HeldWhole(p.key.Public())
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, chain[1].KeyID, held.KeyID)
	require.Equal(t, chain[1].SealedAt, held.SealedAt)

	// The report of a compromise, later than the heartbeat, is the last
	// word: counted alone, with the heartbeat gone from the copy.
	p.reports(canary)
	c, _, err := sentinel.ReadCompromise(f.bundles, p.key.Public())
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(f.bundles, sentinel.HeartbeatFile)))
	byCutoff(c.DetectedAt)
	got, err = f.r.Assembling(p.key.Public(), nil)
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[0].KeyID), got, "the newest sealed by the cutoff of the report")

	// No word of the sentinel's: the newest held whole, as before.
	require.NoError(t, os.Remove(filepath.Join(f.bundles, sentinel.CompromiseFile)))
	got, err = f.r.Assembling(p.key.Public(), nil)
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[1].KeyID), got)
	// Nor with no quarantine.
	f.r.cfg.Retention = nil
	got, err = f.r.Assembling(p.key.Public(), nil)
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[1].KeyID), got)
}

// Under a quarantine a destination names, of the generations a failover
// may restore (sentinel.Retention.Choosable), the newest it holds whole
// that was sealed by the cutoff: of two sealed one after the other in one
// segment of time, both by the cutoff, the first of their run — not the
// newer, which is neither the first of a run, nor of the newest, nor of
// the destination's window. A machine a re-dealing brought in holds the
// first of every run and may not hold the newer. As first built the
// destination named the newer.
func TestAssembling_UnderAQuarantineTheFirstOfTheRun(t *testing.T) {
	f := newFixture(t)
	p := newPrimary(t, f.bundles)
	r := sentinel.Retention{Retain: 2, Quarantine: 58 * time.Minute} // segments of a minute
	// The primary's clock runs from a moment of the rule's, set on at each
	// seal: the first at the start of a segment, the second a second into
	// it, the next two an hour and a half on.
	base := time.Unix(1_900_000_000, 0)
	for {
		two := []sentinel.SealRecord{{Generation: 0, SealedAt: base}, {Generation: 1, SealedAt: base.Add(30 * time.Second)}}
		if anchor, ok := r.Anchor(two, base.Add(30*time.Second)); ok && anchor == 0 {
			break
		}
		base = base.Add(10 * time.Second)
	}
	var off, since atomic.Int64
	at := func(d time.Duration) { off.Store(int64(d)); since.Store(time.Now().UnixNano()) }
	p.cfg.Clock = func() time.Time {
		return base.Add(time.Duration(off.Load()) + time.Since(time.Unix(0, since.Load())))
	}
	at(0)
	p.seal(1)
	at(time.Second)
	p.seal(2)
	at(90 * time.Minute)
	p.seal(3)
	at(91 * time.Minute)
	chain := p.seal(4)
	f.r.cfg.Retention = func() sentinel.Retention { return r }
	h, _, err := sentinel.ReadHeartbeat(f.bundles, p.key.Public())
	require.NoError(t, err)
	cutoff := h.At.Add(-r.Quarantine)
	require.False(t, chain[1].SealedAt.After(cutoff), "the newer of the two is sealed by the cutoff")
	require.True(t, chain[2].SealedAt.After(cutoff), "the generation after them is not")
	got, err := f.r.Assembling(p.key.Public(), nil)
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[0].KeyID), got, "the first of the run, not the newest sealed by the cutoff")
	whole, ok, err := f.r.Whole(p.key.Public())
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, chain[3].KeyID, whole.KeyID, "what it holds whole is the newest")
	// The first stepped back from: nothing a failover may restore is left
	// by the cutoff.
	_, err = f.r.Assembling(p.key.Public(), func(k ids.KeyID) bool { return k == ids.KeyID(chain[0].KeyID) })
	require.Error(t, err)

	// A destination behind: the bundles of the two after the cutoff are not
	// here. What it holds whole is the newer of the two by the cutoff, and
	// that one, of its own window, which every custodian keeps and names,
	// is what it names.
	for _, rec := range chain[2:] {
		require.NoError(t, os.Remove(filepath.Join(f.bundles, sentinel.BundleName(rec.Generation))))
	}
	whole, ok, err = f.r.Whole(p.key.Public())
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, chain[1].KeyID, whole.KeyID)
	got, err = f.r.Assembling(p.key.Public(), nil)
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[1].KeyID), got, "its own window")
}
