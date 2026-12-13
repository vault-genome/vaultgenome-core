// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A custodian that released nothing of the generation restored follows
// the others (ADR 0042, decision 11). A custodian goes on with the
// standby's chain from a restore it confirmed itself, and only one that
// released a share confirms a restore: its confirmation is the standby's
// receipt held to its own release. One whose share did not open, or that
// refused the generation the others released, confirmed nothing — and
// would stay with a primary that is gone, deciding again every time its
// decision ran out, while the chain that went on had one custodian fewer.
//
// What it goes by is in the standby's chain. The standby's sentinel seals
// nothing until it holds the words of as many custodians as the threshold,
// and a custodian addresses a word to that sentinel only after a restore
// it confirmed. So beside the shares of the record that continues the
// chain stand the words of the custodians that carried the failover out,
// and this custodian holds them itself: no custodian leads it, and no
// fewer than the threshold do.

// FollowedWord is one custodian whose word a follower went by.
type FollowedWord struct {
	Index     uint32 `json:"index"`
	Custodian string `json:"custodian"`
	// WordSHA256 is the SHA-256 of the word as it stands beside the share.
	WordSHA256 []byte `json:"word_sha256"`
}

// Following is the continuation a custodian can follow without a restore
// of its own: the record, the generation of the primary's chain it
// continues, and the custodians whose words stand beside its shares.
type Following struct {
	Continuation
	// Parent is the generation the record continues, as this custodian's
	// own copy of the primary's outbox holds its record.
	Parent Released
	// By are those custodians, in the order of their indices: no fewer
	// than the policy's threshold.
	By []FollowedWord
}

// FindFollowing looks, in a custodian's copy of the standby's outbox, for
// the record that continues the primary's chain and that this custodian
// can follow, and accepts it only when all of this holds:
//
//   - it is the generation after one of the primary's chain whose record
//     this custodian holds in its own copy of the primary's outbox —
//     under the primary sentinel's key and, when the policy pins the
//     primary's chip, under that chip — and names that generation's
//     bundle as its parent;
//   - it verifies under the standby sentinel's key the policy names, and
//     carries a report of the standby's TEE, verified under standby, at a
//     measurement the policy pins for the standby's sentinel;
//   - its key is held in shares dealt to the set of custodians it names —
//     the policy's own, or the set a re-dealing left in force, as this
//     machine's lineage holds it (sets) —, as every generation of that
//     chain is (FindCustodianContinuation);
//   - beside its shares stand the words of no fewer machines than the
//     policy's threshold: each the word of the machine in that place of
//     that set — its signing key, its TEE at a pinned measurement — given
//     under this policy and no other, addressed to the standby's sentinel,
//     and offering the key the record deals that machine's share to.
//
// A record dealt to a set this machine does not know yet is nothing to
// follow yet: it looks again.
//
// A custodian gives the standby's sentinel a word only after a restore it
// confirmed, and the primary's sentinel gets words of another address:
// those words are the custodians' own account that the failover was
// carried out, by as many of them as give a key.
//
// It returns what can be followed; or, for a record that is there and
// fails a check, the file and the reason; or neither while the standby's
// outbox holds no such record yet. An error is what could not be found
// out — a file that could not be read, the maker of a chip that did not
// answer — and is no word on any record: the custodian looks again.
func FindFollowing(primaryOutbox, standbyOutbox string, p Policy, sets SetResolver, took func(sentinel.SealRecord) bool, primary, standby tee.Verifier) (*Following, *sentinel.Rejected, error) {
	if p.Custody == nil {
		return nil, nil, fmt.Errorf("failover: policy serial %d names no custodians", p.Serial)
	}
	own := p.standby().Sentinel
	if own == nil {
		return nil, nil, errors.New("failover: the policy names no standby sentinel")
	}
	return findFollowing(primaryOutbox, standbyOutbox, p, p.primarySentinel(), *own, sets, took, primary, standby)
}

// findFollowing is FindFollowing between the two ends of a move: from, the
// sentinel whose chain the genome left, and own, the sentinel that goes on
// with it where the genome went.
func findFollowing(primaryOutbox, standbyOutbox string, p Policy, from, own SentinelPin, sets SetResolver, took func(sentinel.SealRecord) bool, primary, standby tee.Verifier) (*Following, *sentinel.Rejected, error) {
	sid := own.ID
	chain, _, err := sentinel.ReadChain(primaryOutbox, from.Key)
	if err != nil {
		return nil, nil, err
	}
	var rejected *sentinel.Rejected
	// The newest generation first: the standby goes on from the one it
	// restored, which is the newest its custodians vouched for.
	for n := len(chain) - 1; n >= 0; n-- {
		parent := chain[n]
		generation := parent.Generation + 1
		setAside := func(reason string) {
			if rejected == nil {
				rejected = &sentinel.Rejected{File: sentinel.RecordName(generation), Reason: reason}
			}
		}
		rec, raw, err := sentinel.ReadRecord(standbyOutbox, generation, own.Key)
		switch {
		case errors.Is(err, sentinel.ErrAbsent):
			continue
		case err != nil:
			setAside(err.Error())
			continue
		case rec.ParentBundleSHA256 != parent.BundleSHA256:
			setAside(fmt.Sprintf("names bundle %s as its parent; generation %d of the primary's chain is bundle %s", rec.ParentBundleSHA256, parent.Generation, parent.BundleSHA256))
			continue
		}
		if from.Pinned {
			// The parent is the primary's as every generation a custodian
			// vouches for is: under its chip — held to the reader's own log
			// where it took its share by that record (took; Executor.hold).
			read := parent.Attested
			if took != nil && took(parent) {
				read = parent.Claimed
			}
			m, err := read(primary)
			switch {
			case errors.Is(err, tee.ErrUnreachable):
				return nil, nil, fmt.Errorf("generation %d of the primary's chain: the report of the primary's chip on its record could not be verified: %w", parent.Generation, err)
			case err != nil || !from.Allows(m):
				setAside(fmt.Sprintf("continues generation %d of the primary's chain, whose record is not under the chip the policy pins as the primary", parent.Generation))
				continue
			}
		}
		m, err := rec.Attested(standby)
		switch {
		case errors.Is(err, tee.ErrUnreachable):
			return nil, nil, fmt.Errorf("generation %d of the standby's chain: the report of the standby's chip on its record could not be verified: %w", generation, err)
		case err == nil && !own.Allows(m):
			err = fmt.Errorf("attested by %s measurement %x, which the policy does not pin for the standby's sentinel", own.Kind, m)
		}
		if err != nil {
			setAside(err.Error())
			continue
		}
		if rec.Custody == nil {
			setAside("its key is escrowed to one authority, not held in shares by the policy's custodians")
			continue
		}
		doc, err := sentinel.CheckShares(standbyOutbox, rec)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// The shares have not reached this copy yet: waited for, as a
			// record is.
			continue
		case err != nil:
			setAside(err.Error())
			continue
		}
		set, verifiers, known := sets(rec.Custody.InForce)
		if !known {
			continue
		}
		switch err := p.dealtTo(set, rec.Custody, doc, sid, verifiers); {
		case errors.Is(err, tee.ErrUnreachable):
			return nil, nil, fmt.Errorf("generation %d of the standby's chain: %w", generation, err)
		case err != nil:
			setAside(err.Error())
			continue
		}
		// The words that count are those that name, as the generation
		// restored, the one this record goes on from.
		by, err := p.wordsBeside(set, rec.Custody, doc, sid, verifiers, &sentinel.RestoredGeneration{Generation: parent.Generation, BundleSHA256: parent.BundleSHA256})
		if err != nil {
			return nil, nil, fmt.Errorf("generation %d of the standby's chain: %w", generation, err)
		}
		if len(by) < p.Custody.Threshold {
			setAside(fmt.Sprintf("the words of %d machine(s) of the set it was dealt to, addressed to the standby's sentinel and naming generation %d as the one restored, stand beside its shares; the policy's threshold is %d", len(by), parent.Generation, p.Custody.Threshold))
			continue
		}
		sum := sha256.Sum256(raw)
		return &Following{
			Continuation: Continuation{Record: rec, RecordSHA256: sum[:], Measurement: m},
			Parent:       Released{Generation: parent.Generation, BundleSHA256: parent.BundleSHA256},
			By:           by,
		}, nil, nil
	}
	return nil, rejected, nil
}

// wordsBeside returns the machines of the set a dealing was dealt to whose
// words stand beside its shares and count for a follower: the word of the
// machine in that place of the set, given under this policy and no earlier
// one, addressed to the sentinel sentinelID, naming restored as the
// generation restored when it is given, and offering the key the share is
// encapsulated to. A share with no word beside it, and a word that
// is not all of that, count for nothing. An error is a word that could not
// be held to its machine's chip: the maker of the chip did not answer.
func (p Policy) wordsBeside(set []Custodian, c *sentinel.Custody, doc escrow.Shares, sentinelID string, verifiers CustodianVerifiers, restored *sentinel.RestoredGeneration) ([]FollowedWord, error) {
	var by []FollowedWord
	for i, m := range set {
		if i >= len(doc.Shares) || i >= len(c.Custodians) || len(doc.Shares[i].Word) == 0 {
			continue
		}
		check, err := p.WordCheck(m, sentinelID, verifiers)
		if err != nil {
			return nil, err
		}
		check.Restored = restored
		_, next, err := sentinel.ParseWord(doc.Shares[i].Word, check)
		switch {
		case errors.Is(err, tee.ErrUnreachable):
			return nil, fmt.Errorf("the word beside share %d could not be held to custodian %d's chip: %w", m.Index, m.Index, err)
		case err != nil || escrow.KeyTag(next) != c.Custodians[i].EscrowKey:
			continue
		}
		sum := sha256.Sum256(doc.Shares[i].Word)
		by = append(by, FollowedWord{Index: m.Index, Custodian: m.SigningKeyID, WordSHA256: sum[:]})
	}
	return by, nil
}

// Follow puts on the audit log that this custodian follows the standby's
// chain by the words of the custodians f names (CHAIN_CONTINUED, with
// those custodians in place of a decision of its own) — once. A decision
// of this custodian's that is open is closed on the record first: it was
// to release a share, and the generation was restored without it. From
// here the custodian decides nothing more under this policy, as one that
// confirmed a restore does not: what is left is the standby's chain.
//
// A following already on record is returned as it was recorded; one on
// record as another bundle is an error, and so is a restore this
// custodian confirmed itself — it has no need to follow.
func (e *Executor) Follow(f Following) (ContinuationReport, error) {
	p := e.cfg.Policy
	own := e.to.Sentinel
	switch {
	case e.me == nil:
		return ContinuationReport{}, errors.New("failover: only a custodian follows the others; the one release authority carries its failover out itself")
	case own == nil:
		return ContinuationReport{}, errors.New("failover: the policy names no standby sentinel")
	case len(f.By) < p.Custody.Threshold:
		return ContinuationReport{}, fmt.Errorf("failover: the words of %d custodian(s) are fewer than the policy's threshold of %d", len(f.By), p.Custody.Threshold)
	case f.Record.Generation != f.Parent.Generation+1 || f.Record.ParentBundleSHA256 != f.Parent.BundleSHA256:
		return ContinuationReport{}, fmt.Errorf("failover: generation %d does not follow generation %d of the primary's chain", f.Record.Generation, f.Parent.Generation)
	}
	pr, err := ReadProgress(p, e.cfg.Events())
	switch {
	case err != nil:
		return ContinuationReport{}, err
	case pr.Followed != nil:
		if pr.Continued.BundleSHA256 != f.Record.BundleSHA256 {
			return ContinuationReport{}, fmt.Errorf("failover: audit event %s already records generation %d as bundle %s; the standby's outbox now holds %s", pr.Continued.AuditID, pr.Continued.Generation, pr.Continued.BundleSHA256, f.Record.BundleSHA256)
		}
		return *pr.Continued, nil
	case pr.Spent():
		return ContinuationReport{}, fmt.Errorf("failover: this custodian confirmed the restore of generation %d itself (decision %s): it goes on from that", pr.Released.Generation, pr.DecisionID)
	}
	if pr.Open != nil {
		reason := fmt.Sprintf("the standby restored generation %d and goes on, and this custodian confirmed no restore: the words of %d custodians of the policy stand beside the shares of generation %d",
			f.Parent.Generation, len(f.By), f.Record.Generation)
		if err := e.recordClosed(*pr.Open, reason); err != nil {
			return ContinuationReport{}, err
		}
		e.log.Warn("the decision is closed: the failover was carried out by the others",
			slog.String("decision_id", string(pr.Open.DecisionID)), slog.String("reason", reason))
	}
	payload := continuedPayload{
		PolicySerial:       p.Serial,
		PolicySHA256:       p.Digest(),
		Sentinel:           own.ID,
		StandbyKind:        tee.Provider(e.to.Kind),
		MeasurementHex:     hex.EncodeToString(f.Measurement),
		Generation:         f.Record.Generation,
		BundleSHA256:       f.Record.BundleSHA256,
		KeyID:              ids.KeyID(f.Record.KeyID),
		SealedAt:           f.Record.SealedAt,
		ParentGeneration:   f.Parent.Generation,
		ParentBundleSHA256: f.Parent.BundleSHA256,
		RecordSHA256:       f.RecordSHA256,
		RecordedAt:         e.cfg.Clock.Now().UTC(),
		FollowedBy:         f.By,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ContinuationReport{}, err
	}
	auditID, err := e.cfg.Audit.Emit(audit_event.KindChainContinued, raw, "", "", "")
	if err != nil {
		return ContinuationReport{}, err
	}
	indices := make([]uint64, len(f.By))
	for n, w := range f.By {
		indices[n] = uint64(w.Index)
	}
	e.log.Warn("this custodian released nothing of the generation restored, and follows the others: the standby continues the chain",
		slog.String("standby_sentinel", own.ID), slog.Uint64("generation", f.Record.Generation), slog.Uint64("after_generation", f.Parent.Generation),
		slog.Any("by_the_words_of_custodians", indices))
	return payload.report(auditID, f.Parent.RestoredAt), nil
}

// following is FindFollowing with this executor's wiring: nothing to
// follow, and no error, where the policy names no standby sentinel or
// this executor was given no copy of the standby's outbox. The record is
// held to the set it names as this custodian's log has it now.
func (e *Executor) following() (*Following, *sentinel.Rejected, error) {
	if e.me == nil || e.to.Sentinel == nil || e.cfg.StandbyOutbox == "" || e.cfg.StandbySentinel == nil {
		return nil, nil, nil
	}
	sets, err := e.setsNow()
	if err != nil {
		return nil, nil, err
	}
	return findFollowing(e.cfg.Outbox, e.cfg.StandbyOutbox, e.cfg.Policy, e.from, *e.to.Sentinel, sets, e.took, e.cfg.Primary, e.cfg.StandbySentinel)
}

// FollowIfCarriedOut is for a custodian that has decided nothing — it
// sees no trigger, or stands between two decisions: it looks for a chain
// it can follow and, when there is one, follows it. The report says so,
// and ok is true; with nothing to follow the report is empty of that.
func (e *Executor) FollowIfCarriedOut() (rep Report, ok bool, err error) {
	p := e.cfg.Policy
	rep = Report{PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()), Sentinel: e.from.ID}
	if e.me != nil {
		rep.Custody = &CustodyReport{Index: e.me.Index, Threshold: p.Custody.Threshold, Custodians: len(p.Custody.Custodians)}
	}
	return e.followed(rep)
}

// followed looks for a chain this custodian can follow and, when there is
// one, follows it: the report then says so, and ok is true. What could not
// be found out is said in the log, once for each reason, and is nothing
// to follow yet: the custodian goes on as it was, and looks again.
func (e *Executor) followed(rep Report) (Report, bool, error) {
	f, _, err := e.following()
	if err != nil {
		if why := err.Error(); why != e.notFollowed {
			e.notFollowed = why
			e.log.Warn("whether the others carried the failover out could not be found out; this custodian looks again", slog.String("reason", why))
		}
		return rep, false, nil
	}
	if f == nil {
		return rep, false, nil
	}
	cr, err := e.Follow(*f)
	if err != nil {
		return rep.fail(err), false, err
	}
	rep.Status, rep.Error = StatusFollowed, ""
	rep.Genome = &GenomeReport{Generation: f.Parent.Generation, BundleSHA256: f.Parent.BundleSHA256}
	rep.Continued = &cr
	return rep, true, nil
}
