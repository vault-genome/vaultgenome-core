// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
)

// Beside a key's restore in RestoreDir, at a server of a fleet: when the
// decision its key came under ends, by this destination's count
// (crosscloud.Delivery.Until) — kept when the key is delivered, before the
// restore begins —; and, once the restore is closed because its server did
// not go on before that end (CloseRing), why, the receipt kept under a
// closed name (ADR 0045, decision 7). The records are the receipt
// package's to write (receipt.DecisionEnd, receipt.Closed).
const (
	endsSuffix          = ".ends.json"
	closedSuffix        = ".closed.json"
	closedReceiptSuffix = ".receipt-closed.json"
)

// WriteEnds keeps beside kid's restore in dir when the decision its key
// came under ends, by this destination's count.
func WriteEnds(dir, kid string, at time.Time) error {
	if err := receipt.SaveDecisionEnd(filepath.Join(dir, kid+endsSuffix), receipt.DecisionEnd{KeyID: kid, EndsAt: at.UTC()}); err != nil {
		return fmt.Errorf("restorer: the end of the decision of key %s is not kept beside its restore: %w", kid, err)
	}
	return nil
}

// Ends is when the decision kid's key came under ends, as dir keeps it
// beside the key's restore (WriteEnds); false when none is kept.
func Ends(dir, kid string) (time.Time, bool, error) {
	e, err := receipt.LoadDecisionEnd(filepath.Join(dir, kid+endsSuffix))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return time.Time{}, false, nil
	case err != nil:
		return time.Time{}, false, fmt.Errorf("restorer: the end of the decision of key %s kept beside its restore does not read: %w", kid, err)
	case e.KeyID != kid:
		return time.Time{}, false, fmt.Errorf("restorer: the end of the decision of key %s kept beside its restore does not read: it names key %s", kid, e.KeyID)
	}
	return e.EndsAt, true, nil
}

// Kept is the signed receipt of kid's restore as dir keeps it beside the
// restored tree; false when none stands there, as after CloseRing, or when
// kid names no genome's key.
func Kept(dir, kid string) (receipt.Signed, bool, error) {
	if !bundle.IsKeyID(kid) {
		return receipt.Signed{}, false, nil // and no file's name is made of it
	}
	signed, rc, err := receipt.Load(filepath.Join(dir, kid+receiptSuffix))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return receipt.Signed{}, false, nil
	case err != nil:
		return receipt.Signed{}, false, fmt.Errorf("restorer: %w", err)
	case rc.KeyID != kid:
		return receipt.Signed{}, false, fmt.Errorf("restorer: the receipt kept beside the restore of key %s names key %s", kid, rc.KeyID)
	}
	return signed, true, nil
}

// RingRestores are the restores in dirs of keys assembled in a turn of the
// ring, as their signed receipts say them, whether a gate passed them or not;
// a restore closed (CloseRing) is none of them. With an error they are those
// that could be read.
func RingRestores(of OfRing, dirs ...string) ([]RingRestore, error) {
	var all []RingRestore
	err := ringReceipts(of, dirs, []string{receiptSuffix}, func(dir string, rc receipt.Receipt) {
		all = append(all, ringRestoreOf(dir, rc))
	})
	return all, err
}

// Sweep removes what restores cut short left in dir, a turn's directory that no
// Restorer restores into now: a tree, or the end of its decision, beside which no
// receipt stands (sweep). A Restorer does it in its own when it is made.
func Sweep(dir string, log *slog.Logger) error {
	kept, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("restorer: %w", err)
	}
	return sweep(dir, kept, func(kid string) bool {
		return slices.ContainsFunc(kept, func(e os.DirEntry) bool { return e.Name() == kid+receiptSuffix })
	}, log)
}

// CloseRing closes kid's restore in dir: its server did not go on before
// the decision its key came under ended (ADR 0045, decision 7). The tree
// restored is removed, why is kept beside it, and the receipt is kept
// under a closed name: no hand goes on from it (LatestRingRestore), a
// delivery of the key after that is restored anew, and its turn still
// counts as one a key was assembled here in (LastRingTurn). Every step
// may be taken again: a server stopped in the middle closes the restore
// again when it is started. A restore that keeps no end of its decision
// is not closed, and nothing of it is touched.
func CloseRing(dir, kid string, at time.Time, reason string) error {
	ends, kept, err := Ends(dir, kid)
	if err != nil {
		return err
	}
	if !kept {
		return fmt.Errorf("restorer: the restore of key %s keeps no end of its decision: it is not closed", kid)
	}
	if err := os.RemoveAll(filepath.Join(dir, kid)); err != nil {
		return fmt.Errorf("restorer: the tree of key %s: %w", kid, err)
	}
	if err := receipt.SaveClosed(filepath.Join(dir, kid+closedSuffix), receipt.Closed{KeyID: kid, EndsAt: ends, ClosedAt: at.UTC(), Reason: reason}); err != nil {
		return fmt.Errorf("restorer: the record that the restore of key %s is closed: %w", kid, err)
	}
	if err := os.Rename(filepath.Join(dir, kid+receiptSuffix), filepath.Join(dir, kid+closedReceiptSuffix)); err != nil {
		return fmt.Errorf("restorer: the receipt of key %s: %w", kid, err)
	}
	// The restore is closed with that. The end of its decision, where it does not go
	// now, stands beside no receipt, and goes with what was cut short (Sweep).
	_ = remove(filepath.Join(dir, kid+endsSuffix))
	return nil
}

// remove is the system's own.
var remove = os.Remove

// CloseRing closes kid's restore, as the function does it in a directory that
// nobody restores into any more, and lets go of the key: a failed restore is one
// that whoever asks is told failed, and why, under the TEE's signature (fail), and
// of any other nobody is told again (forget). A release that comes late meanwhile
// waits, and finds no receipt to name it in (LateCame). A restore that is under
// way is not closed, though its receipt may be on the disk by then, and done is
// false: whoever closes asks again.
func (r *Restorer) CloseRing(kid string, at time.Time, reason string, failed bool) (done bool, err error) {
	r.closeMu.Lock()
	defer r.closeMu.Unlock()
	r.mu.Lock()
	e := r.entries[kid]
	underWay := e != nil && (e.rec.State == StateRestoring || e.rec.State == StateGating)
	r.mu.Unlock()
	if underWay {
		return false, nil
	}
	if err := CloseRing(r.cfg.RestoreDir, kid, at, reason); err != nil {
		return false, err
	}
	if failed {
		r.fail(kid, reason, at)
	} else {
		r.forget(kid)
	}
	return true, nil
}

// forget lets go of what the restorer holds of kid's restore once it is
// closed on the disk (CloseRing): it is served no more, and a delivery of
// the key after that is restored anew — the one that came before it, while
// the restore stood here, now (entry.next).
func (r *Restorer) forget(kid string) {
	r.mu.Lock()
	again := r.takeNextLocked(kid)
	if !again {
		delete(r.entries, kid)
		r.order = slices.DeleteFunc(r.order, func(k string) bool { return k == kid })
	}
	r.mu.Unlock()
	if again {
		r.stir()
	}
}
