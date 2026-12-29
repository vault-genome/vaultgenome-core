// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/genome/tree"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// Under a policy that names custodians (ADR 0042) the executor is one of
// them. It holds no key: for every generation the sentinel deals it one
// share. It watches the primary and decides by itself, as one authority
// does — the policy, the trigger, the records under the sentinel's key
// and the primary's chip, the operator's stop — and what it then releases
// to the standby, by the attested release as it is, is its share.
//
// Which generation is not for one custodian to choose (decision 6): the
// custodians' copies of the outbox can differ, and shares of two keys
// give no key. The standby names the key it is assembling under its
// chip's quote; the custodian holds that generation to its own checks and
// releases its share of it, or records why it releases none. A custodian
// whose copy is behind takes the records it lacks from the standby and
// holds them to the same checks; the sentinel's last word, when its copy
// is behind that too, it takes as the standby named it under the same
// quote.

// StandbyReader reads what a standby under custody gives a custodian
// beside the release itself. *kms.HTTPTransport implements it.
type StandbyReader interface {
	// FetchAssembling returns the key the standby last said it is
	// assembling, and whose shares of it it holds. It is not attested: it
	// tells a waiting custodian whether to come again with a handshake,
	// whose answer is.
	FetchAssembling(ctx context.Context, endpoint string) (kms.Assembling, error)
	// FetchOutboxFile returns one of the sentinel's records or shares
	// files the standby holds, as it stands there, read within limit: the
	// most such a file can be (sentinel.MaxPublicFileBytes, and for a
	// shares file whose record is at hand sentinel.MaxSharesFileBytes).
	FetchOutboxFile(ctx context.Context, endpoint, name string, limit int64) ([]byte, error)
	// FetchOutboxWord returns a word of the sentinel's that the standby
	// named in a handshake under its chip's quote: the file of that name
	// and that digest, or an error — what came was not that file, or
	// nothing came.
	FetchOutboxWord(ctx context.Context, endpoint string, word kms.OutboxWord) ([]byte, error)
}

// CustodianFor returns this authority's place among the policy's
// custodians: nil under a policy of one authority, the custodian whose
// shares are encapsulated to escrowKey under a policy that names
// custodians — and the reason this authority cannot carry such a policy
// out, when it is none of them or when that custodian signs under another
// key than signingKeyID.
func (p Policy) CustodianFor(escrowKey escrow.PublicKey, signingKeyID ids.KeyID) (*Custodian, error) {
	if p.Custody == nil {
		return nil, nil
	}
	m, err := p.custodianOf(escrowKey, signingKeyID)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// custodianOf finds, among the policy's custodians, the one this
// authority is: the one whose shares are encapsulated to its escrow key.
// That custodian's signing key must be the key this authority signs
// under, or the standby would count its share under another index.
func (p Policy) custodianOf(escrowKey escrow.PublicKey, signingKeyID ids.KeyID) (Custodian, error) {
	tag := escrow.KeyTag(escrowKey)
	for _, m := range p.Custody.Custodians {
		if m.escrowTag() != tag {
			continue
		}
		if m.SigningKeyID != string(signingKeyID) {
			return Custodian{}, fmt.Errorf("failover: policy serial %d names this escrow key (%s) as custodian %d's, who signs under %q; this authority signs under %q",
				p.Serial, tag, m.Index, m.SigningKeyID, signingKeyID)
		}
		return m, nil
	}
	return Custodian{}, fmt.Errorf("failover: policy serial %d names %d custodians, and this authority's escrow key (%s) is none of theirs", p.Serial, len(p.Custody.Custodians), tag)
}

// escrowTag is the tag of the custodian's escrow key, as seal records and
// shares files name the key a share is encapsulated to. A policy is
// signed and read only with escrow keys that parse (validateCustody).
func (m Custodian) escrowTag() string {
	pub, err := m.EscrowKey()
	if err != nil {
		return ""
	}
	return escrow.KeyTag(pub)
}

// dealtTo holds a generation's custody, as its seal record states it and
// its shares document carries it, to a set of custodians: the policy's own,
// or a set a re-dealing left in force (InForce), each machine in its place
// and verifiers by those places. The threshold is the policy's, and every
// share is encapsulated to a key of the custodian in that place: its escrow
// key in the policy, or the key a word of that custodian offers. The word is
// beside the share (decision 4), and is held to the custodian this policy
// names: its signature, its chip's report at a measurement this policy
// pins, and that sentinel. The sentinel took it under the policy then in
// force, which may be one before this: what was dealt under one policy of
// the operator's is still its custodians' to release under the next, for as
// long as the next names the same machine in that place (formal/README.md,
// part five). A machine of the reserve that took a place is held to what
// the policy names for it, as a custodian is.
func (p Policy) dealtTo(set []Custodian, c *sentinel.Custody, doc escrow.Shares, sentinelID string, verifiers CustodianVerifiers) error {
	return p.dealtToBut(set, nil, c, doc, sentinelID, verifiers)
}

// dealtToBut is dealtTo in every place of set but those but names, by
// their index in set: what the record dealt there is not held to the
// machine the set has there (Executor.shares).
func (p Policy) dealtToBut(set []Custodian, but []int, c *sentinel.Custody, doc escrow.Shares, sentinelID string, verifiers CustodianVerifiers) error {
	pc := p.Custody
	if c.Threshold != pc.Threshold || len(c.Custodians) != len(set) {
		return found{fmt.Errorf("dealt %d of %d; the policy's custody is %d of %d", c.Threshold, len(c.Custodians), pc.Threshold, len(set))}
	}
	for i, m := range set {
		if slices.Contains(but, i) {
			// Held to no machine of set, it stands in its place all the same.
			if c.Custodians[i].Index != m.Index {
				return found{fmt.Errorf("share %d stands in the place of the policy's custodian %d", c.Custodians[i].Index, m.Index)}
			}
			continue
		}
		if err := p.dealtToPlace(set, i, c, doc, sentinelID, verifiers); err != nil {
			return err
		}
	}
	return nil
}

// dealtToPlace holds what a record dealt in one place of set — set[i] —
// to the machine the set has there: the share stands in that place, and
// is encapsulated to that machine's escrow key, or to the key the word
// beside it offers, under that machine's signature and its chip's report.
// The word is read long after the sentinel took it, and its report is held
// to what it claims, not to its chip maker again
// (sentinel.WordCheck.Later).
func (p Policy) dealtToPlace(set []Custodian, i int, c *sentinel.Custody, doc escrow.Shares, sentinelID string, verifiers CustodianVerifiers) error {
	m := set[i]
	switch {
	case i >= len(c.Custodians):
		return found{fmt.Errorf("it deals no share in place %d, the policy's custodian %d's: it names %d places", i+1, m.Index, len(c.Custodians))}
	case c.Custodians[i].Index != m.Index:
		return found{fmt.Errorf("share %d stands in the place of the policy's custodian %d", c.Custodians[i].Index, m.Index)}
	}
	tag := c.Custodians[i].EscrowKey
	switch {
	case tag == m.escrowTag():
		return nil
	case len(doc.Shares[i].Word) == 0:
		return found{fmt.Errorf("share %d is encapsulated to the key %s; the policy's custodian %d has the escrow key %s, and no word of it offers another", m.Index, tag, m.Index, m.escrowTag())}
	}
	check, err := p.WordCheck(m, sentinelID, verifiers)
	if err != nil {
		return err
	}
	// The word beside a share is of the turn its record names, when the
	// record names one (ADR 0044, decision 2): the sentinel that dealt the
	// share took a word of its own turn only.
	check.Earlier, check.Later, check.Turn = true, true, c.Turn
	_, next, err := sentinel.ParseWord(doc.Shares[i].Word, check)
	switch {
	case errors.Is(err, tee.ErrUnreachable):
		// No verifier here reads what the report of the word claims: the
		// word was neither found its custodian's nor found another's.
		return fmt.Errorf("share %d is encapsulated to the key %s, and the word beside it could not be held to custodian %d's chip: %w", m.Index, tag, m.Index, err)
	case err != nil:
		return found{fmt.Errorf("share %d is encapsulated to the key %s, and the word beside it is not custodian %d's: %w", m.Index, tag, m.Index, err)}
	}
	if offered := escrow.KeyTag(next); offered != tag {
		return found{fmt.Errorf("share %d is encapsulated to the key %s; the word beside it offers %s", m.Index, tag, offered)}
	}
	return nil
}

// movedIn are the places of set in which a record names another machine
// than set has there, by its signing key (sentinel.Custodian.Custodian),
// by their index in set: none when the record names another number of
// places, which dealtTo refuses.
func movedIn(set []Custodian, c *sentinel.Custody) []int {
	if len(c.Custodians) != len(set) {
		return nil
	}
	var out []int
	for i, m := range set {
		if c.Custodians[i].Custodian != m.SigningKeyID {
			out = append(out, i)
		}
	}
	return out
}

// CustodyReport is a custodian's part in a failover.
type CustodyReport struct {
	// Index is this custodian's; Threshold and Custodians the policy's.
	Index      uint32 `json:"index"`
	Threshold  int    `json:"threshold"`
	Custodians int    `json:"custodians"`
	// TakenUp: the decision was on this custodian's log already — it was
	// started again before the restore was confirmed — and this run
	// carried it out.
	TakenUp bool `json:"taken_up,omitempty"`
	// Released are the keys this custodian released its share of, in the
	// order it released them, as its audit log has them: one whose share the
	// standby did not say it took is among them.
	Released []ids.KeyID `json:"released,omitempty"`
	// ShareUsed says whether this custodian's share was among those the
	// key was assembled from; Releases and Refused are what the standby's
	// receipt names.
	ShareUsed *bool                  `json:"share_used,omitempty"`
	Sharing   string                 `json:"sharing,omitempty"`
	Releases  []receipt.Release      `json:"releases,omitempty"`
	Refused   []receipt.RefusedShare `json:"refused,omitempty"`
	// SteppedBack are the generations the standby stepped back from, as
	// its receipt names them, the newest first: each newer than the one
	// restored, each refused by so many custodians that as many as the
	// threshold could no longer release it, with their reasons (ADR 0042,
	// decision 6). What was sealed after the generation restored is not
	// in the restore.
	SteppedBack []receipt.SteppedBack `json:"stepped_back,omitempty"`
}

// custodyFaultPayload is the JSON payload of a KindCustodyFault audit
// event: a share that is not what its record says it is.
type custodyFaultPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	// Sentinel is the sentinel whose generation the share is of, and Turn,
	// under a policy that names a fleet, the turn of the ring that
	// generation was sealed in (shareHeldPayload.Turn).
	Sentinel   string    `json:"sentinel,omitempty"`
	Turn       *uint64   `json:"turn,omitempty"`
	Index      uint32    `json:"index"`
	Generation uint64    `json:"generation"`
	KeyID      ids.KeyID `json:"key_id"`
	Sharing    string    `json:"sharing"`
	Reason     string    `json:"reason"`
	FoundAt    time.Time `json:"found_at"`
}

// vouched is a generation that passed this custodian's own checks, and
// its shares of that generation's key: one of each sharing it holds a
// checked share of (shares).
type vouched struct {
	rec      sentinel.SealRecord
	keyID    ids.KeyID
	shares   []kms.KeyMaterial
	expected kms.ExpectedGenome
	// lastWordAt is when the sentinel said its last word, as this custodian
	// knew that word when it vouched: its own trigger's, or a later one the
	// standby named (lastWord). What the generation does not hold is
	// counted from there. Zero for a release taken up from the record.
	lastWordAt time.Time
}

// errReleased says that this custodian released its share of the key
// already.
var errReleased = errors.New("this custodian has released its share of that key already")

// custodianFailover acts on a trigger as a custodian: record the
// decision, release this custodian's share of the generation the standby
// is assembling, confirm the standby's receipt (carryOut). A decision of
// this custodian's that is open on its log is carried out, and no other
// is taken; one whose life ran out while nobody carried it out is closed
// on the record first, and the trigger at hand is decided on anew (ADR
// 0042, decision 5).
func (e *Executor) custodianFailover(ctx context.Context, t Trigger) (Report, error) {
	p := e.cfg.Policy
	sid := e.from.ID
	evidence := sha256.Sum256(t.Evidence)
	rep := newReport(p, sid, t, evidence[:], t.Ignored)
	rep.Custody = &CustodyReport{Index: e.me.Index, Threshold: p.Custody.Threshold, Custodians: len(p.Custody.Custodians)}
	now := func() *Trigger { return &t }
	pr, err := e.progress()
	switch {
	case err != nil:
		return rep.fail(err), err
	case e.ring == nil && pr.Followed != nil:
		err := fmt.Errorf("failover: this custodian follows the standby's chain under policy serial %d (audit event %s); moving again needs a new policy", p.Serial, pr.Continued.AuditID)
		return rep.fail(err), err
	case e.ring == nil && pr.Spent():
		err := fmt.Errorf("failover: policy serial %d already carried out a failover (decision %s); moving again needs a new policy", p.Serial, pr.DecisionID)
		return rep.fail(err), err
	case e.ring != nil && pr.Spent() && e.cfg.Clock.Now().Before(e.closes(*pr.Open)):
		// The restore of this turn's move is confirmed, and its decision is
		// open: what is left is for the server it went to to go on
		// (ContinueOnce), and nothing is decided beside it — unless the
		// operator's stop closes the decision (stoppedAfterConfirm).
		if next, closed, err := e.stoppedAfterConfirm(rep, *pr.Open); closed || err != nil {
			return next, err
		}
		events, err := e.cfg.Events()
		if err == nil {
			err = CheckNotSpent(p, events)
		}
		return rep.fail(err), err
	case pr.Open != nil && e.cfg.Clock.Now().Before(e.closes(*pr.Open)):
		return e.carryOut(ctx, now, e.takenUp(rep, *pr.Open), *pr.Open, nil)
	case pr.Open != nil:
		reason, fault := "its life ran out while this custodian was not carrying it out", ServerFault("")
		if e.ring != nil && pr.Released != nil {
			reason, fault = e.didNotGoOn(*pr.Open, *pr.Released), FaultNotGoneOn
		}
		if err := e.closeDecision(*pr.Open, reason, fault); err != nil {
			return rep.fail(err), err
		}
	}
	// The others may have carried the failover out already, without this
	// custodian: then there is nothing for it to decide, and it follows
	// them (decision 11).
	if next, ok, err := e.followed(rep); err != nil || ok {
		return next, err
	}

	// The decision is on the trigger and the policy. Which generation is
	// the standby's to name and this custodian's to vouch for, after it.
	why := ""
	if err := p.ActiveAt(e.cfg.Clock.Now()); err != nil {
		why = err.Error()
	}
	var under revocation.Under
	// Under the operator's stop no move is decided (ADR 0045, decision 3): the
	// trigger is recorded as not acted on, with the list — once for each kind
	// of trigger under each serial in the turn: told gives that record again —,
	// and after the lift it is decided anew.
	var told Report
	stopped := func() (recorded bool, err error) {
		s, err := e.stopFor(t.PrimaryMeasurement)
		if !s.stops { // nor does a list that cannot be read, and err says so
			return false, err
		}
		why, under = fmt.Sprintf("the operator's stop list serial %d is in force (%s): no move of turn %d is decided while it is, and this trigger is not acted on",
			s.list.Serial, s.why, e.ring.Turn), s.list.Under()
		told, recorded, err = e.notActedOn(rep, t.Kind, s.list.Serial)
		return recorded, err
	}
	if e.ring != nil {
		if recorded, err := stopped(); err != nil {
			return rep.fail(err), err
		} else if recorded {
			return told, nil
		}
	}
	var stoodOn *ChosenRecord
	if e.ring != nil && why == "" {
		// Under a fleet the move goes to a server chosen now, at the trigger
		// (ADR 0044, decision 5). No server to go to is no move: the trigger
		// is declined on the record, and the turn is still to be moved.
		chosen, err := e.cfg.Chooser.Choose(ctx)
		stoodOn = chosen.Record
		if err == nil {
			err = e.goesTo(chosen.Server)
		}
		if err != nil {
			why = fmt.Sprintf("no server of the fleet for the move of turn %d to go to: %v", e.ring.Turn, err)
		}
		// The choice waited for servers to answer, and the stop may have come
		// meanwhile: what was chosen is of no use then.
		if recorded, err := stopped(); err != nil {
			return rep.fail(err), err
		} else if recorded {
			return told, nil
		}
		if under.StopSerial != 0 {
			stoodOn = nil
		}
	}
	decidedAt := e.cfg.Clock.Now().UTC()
	var boundUntil time.Time
	if b := pr.Bound; why == "" && b != nil && decidedAt.Before(b.Until) {
		// A share released twice (ADR 0044, decision 5): a decision of this
		// turn that was closed before its life ran out, on no statement of
		// its server that it gave the share up, binds until then; and so does
		// one of a policy before this, that this custodian left behind
		// (Policy.boundBefore).
		whose, was := "", "closed"
		if b.PolicySerial != p.Serial {
			whose, was = fmt.Sprintf(" of policy serial %d", b.PolicySerial), "left behind"
		}
		why = fmt.Sprintf("custodian %d's share released under decision %s%s may be held by fleet server %d until %s — that decision was %s before its life ran out, on no statement of the server that it gave the share up —: nothing more is released for the move of turn %d before then",
			e.me.Index, b.DecisionID, whose, b.Server, b.Until.UTC().Format(time.RFC3339), was, e.ring.Turn)
		boundUntil = b.Until.UTC()
	}
	if e.ring != nil && why != "" {
		// No move is decided, and the record names no server it goes to.
		e.to, e.toMachine, e.cfg.StandbyOutbox, e.cfg.StandbySentinel = Destination{}, nil, "", nil
	}
	payload := decidedPayload{
		Decision: DecisionFailover, PolicySerial: p.Serial, PolicySHA256: p.Digest(), Sentinel: sid,
		Trigger: t.Kind, TriggerAt: t.At, EvidenceSHA256: evidence[:],
		StandbyKind: tee.Provider(e.to.Kind), StandbyEndpoint: e.to.Endpoint, DecidedAt: decidedAt,
		Turn: e.turnOf(), Server: e.to.Server, Chosen: stoodOn, Under: under,
	}
	if len(t.PrimaryMeasurement) > 0 {
		payload.PrimaryMeasurementHex = hex.EncodeToString(t.PrimaryMeasurement)
	}
	if l := t.reportedLast(); l != nil {
		g := l.Generation
		payload.ReportedLast = &g
	}
	if why != "" {
		payload.Decision, payload.Reason = DecisionDeclined, why
	} else {
		if payload.DecisionID, err = e.cfg.IDs.NewDecisionID(); err != nil {
			return rep.fail(err), err
		}
		payload.OpenUntil = e.openUntil(decidedAt)
		payload.Reason = fmt.Sprintf("%s under failover policy serial %d: release custodian %d's share of the generation the standby assembles", t.Kind, p.Serial, e.me.Index)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return rep.fail(err), err
	}
	auditID, err := e.cfg.Audit.Emit(audit_event.KindFailoverDecided, raw, "", "", "")
	if err != nil {
		return rep.fail(err), err
	}
	rep.Decision = &DecisionReport{Decision: payload.Decision, Reason: payload.Reason, DecisionID: payload.DecisionID, AuditID: auditID, DecidedAt: decidedAt,
		StopSerial: under.StopSerial, BoundUntil: boundUntil}
	if payload.Decision == DecisionDeclined {
		e.log.Warn("failover declined", slog.String("reason", why))
		rep.Status = StatusDeclined
		return rep, nil
	}
	e.log.Warn("failover decided", slog.String("decision_id", string(payload.DecisionID)), slog.Uint64("custodian", uint64(e.me.Index)))
	return e.carryOut(ctx, now, rep, OpenDecision{DecisionID: payload.DecisionID, DecidedAt: decidedAt, TriggerAt: t.At, AuditID: auditID, Server: e.to.Server,
		Trigger: payload.Trigger, Sentinel: payload.Sentinel, EvidenceSHA256: payload.EvidenceSHA256, PrimaryMeasurementHex: payload.PrimaryMeasurementHex, ReportedLast: payload.ReportedLast}, nil)
}

// notActedOn finds on this custodian's log the record that a trigger of
// kind was not acted on in the turn under the operator's stop list of
// serial (custodianFailover): a trigger that stands under the stop is
// recorded once for each kind under each serial, and seen again it is
// reported on that record.
func (e *Executor) notActedOn(rep Report, kind TriggerKind, serial uint64) (Report, bool, error) {
	p := e.cfg.Policy
	events, err := e.cfg.Events()
	if err != nil {
		return rep.fail(err), false, err
	}
	for _, ev := range events {
		if ev.Kind != audit_event.KindFailoverDecided {
			continue
		}
		var d decidedPayload
		if json.Unmarshal(ev.Payload, &d) != nil {
			err := fmt.Errorf("failover: audit event %s does not decode", ev.EventID)
			return rep.fail(err), false, err
		}
		if d.Decision == DecisionDeclined && d.StopSerial == serial && d.Trigger == kind && d.PolicySerial == p.Serial && d.Turn != nil && *d.Turn == e.ring.Turn {
			rep.Decision = &DecisionReport{Decision: d.Decision, Reason: d.Reason, AuditID: ev.EventID, DecidedAt: d.DecidedAt, StopSerial: d.StopSerial}
			rep.Status = StatusDeclined
			return rep, true, nil
		}
	}
	return rep, false, nil
}

// haltedMove closes open, a decision whose move the operator's stop came
// in the middle of (ADR 0045, decision 7), and reports so: not completed,
// the stop's serial on the record, and the turn not spent. A share this
// custodian released under it binds it still until the decision's life
// runs out (Progress.Bound): by then the server it went to has destroyed
// what it held. One that the server gave up before the stop came binds it no
// longer: gaveUp is that server's statement of it, or nil. After the lift the
// trigger, if it still stands, is decided anew.
func (e *Executor) haltedMove(rep Report, open OpenDecision, gaveUp *GaveUpStatement, s ringStop) (Report, error) {
	reason := fmt.Sprintf("the operator's stop list serial %d came in the middle of the move of turn %d to fleet server %d (%s): no more is released under this decision and no restore is confirmed",
		s.list.Serial, e.ring.Turn, open.Server, s.why)
	if gaveUp != nil {
		reason += fmt.Sprintf("; that server gave custodian %d's share up", e.me.Index)
	}
	if err := e.recordClosedUnder(open, reason, gaveUp, "", s); err != nil {
		return rep.fail(err), err
	}
	e.log.Warn("the operator's stop came in the middle of the move: the decision is closed as not completed, and the turn is still to be moved",
		slog.String("decision_id", string(open.DecisionID)), slog.Uint64("stop_serial", s.list.Serial))
	rep.Status, rep.Error = StatusNotCompleted, fmt.Sprintf("failover: custodian %d: %s", e.me.Index, reason)
	return rep, nil
}

// stoppedAfterConfirm closes open — a decision whose restore this
// custodian confirmed, and whose server has not gone on — when the
// operator's stop is in force for the ring (ADR 0045, decision 7): the
// server's sentinel is given no word (Keeper.say), and the move is not
// done. As one the stop comes in the middle of carrying out (haltedMove),
// the decision is closed now as not completed, the stop's serial on the
// record, and the turn is not spent; the share this custodian released
// binds it until the decision's life runs out (Progress.Bound). closed is
// false, and nothing is recorded, when no stop is in force.
func (e *Executor) stoppedAfterConfirm(rep Report, open OpenDecision) (Report, bool, error) {
	m, err := open.measurement()
	if err != nil {
		return rep.fail(err), true, err
	}
	s, err := e.stopFor(m)
	if err != nil {
		return rep.fail(err), true, err
	}
	if !s.stops {
		return rep, false, nil
	}
	reason := fmt.Sprintf("the operator's stop list serial %d came after the restore of the move of turn %d on fleet server %d was confirmed, before that server went on (%s): its sentinel is given no word, and the move is not done",
		s.list.Serial, e.ring.Turn, open.Server, s.why)
	if err := e.recordClosedUnder(open, reason, nil, "", s); err != nil {
		return rep.fail(err), true, err
	}
	e.log.Warn("the operator's stop came after the restore was confirmed: the decision is closed as not completed, and the turn is still to be moved",
		slog.String("decision_id", string(open.DecisionID)), slog.Uint64("stop_serial", s.list.Serial))
	rep.Status, rep.Error = StatusNotCompleted, fmt.Sprintf("failover: custodian %d: %s", e.me.Index, reason)
	return rep, true, nil
}

// didNotGoOn is why a decision of a turn is closed whose restore was
// confirmed: the move of a turn is done when the server it went to goes on,
// and that server did not within the decision's life (ADR 0044, decision
// 2). The turn is still to be moved.
func (e *Executor) didNotGoOn(open OpenDecision, released Released) string {
	return fmt.Sprintf("fleet server %d restored generation %d and its sentinel did not go on from it within %s of the decision: the move of turn %d is not done",
		open.Server, released.Generation, e.cfg.Policy.Custody.DecisionLife(), e.ring.Turn)
}

// TakeUp carries out the decision that is open on this custodian's log,
// if there is one (ADR 0042, decision 5): a custodian that is started
// again goes on with it before it watches for anything else. observe is
// its watch on the primary's outbox as it stands now (Watcher.Observe).
// The standby's receipt is confirmed with or without a trigger: what the
// custodian released before it stopped may have given the key. Its share
// is released again only on a trigger observe returns — the alarm, as the
// custodian sees it now. ok is false when no decision is open, and for
// the one release authority.
func (e *Executor) TakeUp(ctx context.Context, observe func() *Trigger) (rep Report, ok bool, err error) {
	return e.takeUp(ctx, observe, false)
}

// CarryOutAgain is TakeUp of the decision of a move whose restore this
// custodian confirmed, once its host finds that restore gone from the
// server the move went to (kms.HTTPTransport.RestoreGone). A server keeps
// what it restored for as long as the decisions live whose shares gave it
// the key, and destroys it then if it did not go on (ADR 0045, decision 7).
// A custodian's decision may live longer than those: its share was not
// needed, or it decided anew and confirmed what an earlier share of its own
// had given. It brings its share again and confirms the restore done anew,
// and that one is its decision's from then on (ReadProgress). While the
// decision is open nothing else would: the custodian would wait out its
// life, and the turn with it.
func (e *Executor) CarryOutAgain(ctx context.Context, observe func() *Trigger) (Report, error) {
	rep, open, err := e.takeUp(ctx, observe, true)
	if err == nil && !open {
		err = errors.New("failover: no decision is open on this custodian's log: there is none to carry out again")
		return rep.fail(err), err
	}
	return rep, err
}

// takeUp is TakeUp, and CarryOutAgain when the restore of the decision, if
// the log has one confirmed, is known to be gone.
func (e *Executor) takeUp(ctx context.Context, observe func() *Trigger, gone bool) (rep Report, ok bool, err error) {
	if e.me == nil {
		return Report{}, false, nil
	}
	p := e.cfg.Policy
	sid := e.from.ID
	rep = Report{PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()), Sentinel: sid,
		Custody: &CustodyReport{Index: e.me.Index, Threshold: p.Custody.Threshold, Custodians: len(p.Custody.Custodians)}}
	pr, err := e.progress()
	switch {
	case err != nil:
		return rep.fail(err), true, err
	case pr.Open == nil:
		return Report{}, false, nil
	case e.ring != nil && pr.Released != nil:
		// Its restore is confirmed: what is left is for the server it went to
		// to go on (Resume, ContinueOnce) — unless the operator's stop closes
		// the decision while its life is open (stoppedAfterConfirm), or the
		// restore is gone.
		if e.cfg.Clock.Now().Before(e.closes(*pr.Open)) {
			if next, closed, err := e.stoppedAfterConfirm(e.takenUp(rep, *pr.Open), *pr.Open); closed || err != nil {
				return next, true, err
			}
		}
		if gone {
			break
		}
		events, err := e.cfg.Events()
		if err == nil {
			err = CheckNotSpent(p, events)
		}
		return rep.fail(err), true, err
	}
	rep, err = e.carryOut(ctx, observe, e.takenUp(rep, *pr.Open), *pr.Open, pr.Released)
	return rep, true, err
}

// takenUp is the report of a run that carries out a decision it found on
// this custodian's log.
func (e *Executor) takenUp(rep Report, open OpenDecision) Report {
	rep.Decision = &DecisionReport{Decision: DecisionFailover, DecisionID: open.DecisionID, AuditID: open.AuditID, DecidedAt: open.DecidedAt,
		Reason: fmt.Sprintf("the decision this custodian recorded at %s, taken up from its log", open.DecidedAt.Format(time.RFC3339))}
	rep.Custody.TakenUp = true
	e.log.Warn("an open decision is taken up from this custodian's log", slog.String("decision_id", string(open.DecisionID)),
		slog.Time("decided_at", open.DecidedAt), slog.Time("closes", e.closes(open)))
	return rep
}

// closes is when a custodian's decision is closed (OpenDecision.Closes).
func (e *Executor) closes(open OpenDecision) time.Time { return open.Closes(e.cfg.Policy) }

// carryOut carries a custodian's open decision out, until it is closed:
// its share released to the standby, and the standby's receipt confirmed.
// observe gives the trigger the share is released on — the one the
// decision was taken on, or, for a decision taken up from the log, what
// the custodian sees now: nothing is released while it sees none. A
// decision that runs out with no restore confirmed is closed on the
// record (notCompleted), and that is no error: the custodian watches
// again. gone is the restore this custodian confirmed under the decision
// and that is there no more (CarryOutAgain), nil when it confirmed none.
func (e *Executor) carryOut(ctx context.Context, observe func() *Trigger, rep Report, open OpenDecision, gone *Released) (Report, error) {
	p := e.cfg.Policy
	closes := e.closes(open)
	answered := map[ids.KeyID]vouched{} // the keys this run released a share of
	wait := e.cfg.Poll
	follow := true        // whether the standby's unattested word is still followed
	var refused ids.KeyID // the key last named that this custodian did not vouch for
	var last error
	var t *Trigger
	// What this custodian finds, under a fleet, of the server its decision
	// went to: once the move came to nothing there the decision is closed,
	// and does not wait for its life to run out.
	var there atServer
	var asked time.Time // when the server last gave no share up, asked to for that
	// A share the standby says it no longer holds is brought again, at a
	// pace of its own: what says so is not attested. And only while the
	// standby must still hold what this custodian last gave it (heldUntil):
	// past that it may have come to the end of its own count of this
	// decision, as it should, and what it held comes with the custodian's
	// next decision.
	bringAgain, notBefore := e.cfg.Poll, time.Time{}
	var held time.Time
	// Beside this loop, which waits for no server but the one its decision
	// went to, the custodian watches whether the turn comes together on
	// another server (watchElsewhere): from when it sees the alarm, and no
	// longer than this decision is carried out.
	var elsewhere chan Chosen
	var said trouble.Said // why the decision stays where it went
	stays := func(what string, err error) {
		if said.New(err.Error(), e.cfg.Clock.Now()) {
			e.log.Warn(what+", and this custodian's decision stays where it went", slog.String("reason", err.Error()))
		}
	}
	beside, stop := context.WithCancel(ctx)
	var watching sync.WaitGroup
	end := func() { stop(); watching.Wait() }
	defer end()
	var primary []byte // what the decision's record attests of the turn's primary
	if e.ring != nil {
		there.within = p.Fleet.Rule.Fresh()
		var err error
		if primary, err = open.measurement(); err != nil {
			return rep.fail(err), err
		}
	}
	for {
		// Under the operator's stop (ADR 0045, decision 7) the custodian
		// releases no more under the decision and confirms no restore: the
		// decision is closed now as not completed, and the turn is still to
		// be moved.
		var list revocation.List // the operator's stop list, as this look reads it
		if e.ring != nil {
			s, err := e.stopFor(primary)
			if err != nil {
				return rep.fail(err), err
			}
			if s.stops {
				return e.haltedMove(rep, open, nil, s)
			}
			list = s.list
		}
		if !e.cfg.Clock.Now().Before(closes) {
			return e.notCompleted(rep, open, gone, last, there)
		}
		// The generation may be restored without this custodian's share —
		// it did not open, or this custodian refused it and the others did
		// not. Then it follows them, and this decision is closed (decision
		// 11): it does not run out its life and begin again.
		if next, ok, err := e.followed(rep); err != nil || ok {
			return next, err
		}
		if t == nil {
			if t = observe(); t != nil && rep.Trigger == nil {
				evidence := sha256.Sum256(t.Evidence)
				seen := newReport(p, rep.Sentinel, *t, evidence[:], t.Ignored)
				rep.Trigger, rep.Ignored = seen.Trigger, seen.Ignored
			}
		}

		// As a share is released only on the alarm the custodian sees now,
		// so its decision moves only on it.
		if t != nil && e.ring != nil && elsewhere == nil {
			elsewhere = make(chan Chosen, 1)
			watching.Go(func() { e.watchElsewhere(beside, open.Server, elsewhere) })
		}

		// There is a reason to come to the standby with a share: at the
		// start; whenever it says it is assembling another key than those
		// this custodian has answered for; when it says it holds no share
		// of this custodian's of the key it is assembling, or counts no
		// refusal of this custodian's of the key it refused; and when it
		// names no key at all. In those it was started again, and what it
		// held is gone — or it has stepped back from the key it named
		// (decision 6): a standby that names nothing names a key at its
		// next handshake, and this custodian answers for that key anew,
		// whichever it is. That holds while the standby must still hold
		// what this custodian last gave it: it counts it from its answer to
		// the handshake for what the decision had left when the custodian
		// gave it, so its count ends before this decision does, and a
		// standby that holds nothing of it after that has come to the end of
		// its count — it was not started again. Then this custodian comes
		// with its next decision.
		asks := t != nil && there.signed == nil
		come, again := asks && len(answered) == 0 && refused == "", bring{}
		if asks && !come && follow {
			if at, err := e.cfg.Standby.FetchAssembling(ctx, e.to.Endpoint); err == nil {
				there.hadKey = there.hadKey || at.Assembled
				_, done := answered[at.KeyID]
				now := e.cfg.Clock.Now()
				paced, holding := !now.Before(notBefore), now.Before(held)
				switch {
				case at.KeyID == "":
					if paced && holding {
						come, again = true, bring{any: true}
					}
				case at.KeyID == refused:
					// The standby still names the generation this custodian
					// refused. Its refusal stands there; or the standby was
					// started again and is told again; or its count of the
					// refusal has ended, and the next decision tells it.
					if !at.Assembled && !at.CountsRefusal(refused, e.me.Index) && paced && holding {
						come, again = true, bring{any: true}
					}
				case !done:
					come = true
				case at.Lacks(e.me.Index) && paced && holding:
					come, again = true, bring{kid: at.KeyID}
				}
				if again != (bring{}) {
					notBefore, bringAgain = e.cfg.Clock.Now().Add(bringAgain), min(2*bringAgain, 30*time.Second)
				}
			}
		}

		// Confirm: the receipt of a key this custodian released a share of
		// under this decision — in this run or, by its record, before it
		// was started again. After the standby was asked what it holds, and
		// before anything more is released: a fleet server whose restore
		// failed signs that it did, and then lets go of the key. Asked in the
		// other order the failure could fall between the two, and a share
		// come again to a server that is to be left.
		var of *kms.DestinationError
		confirmed, v, err := e.confirmReleased(ctx, open, answered, list)
		switch {
		case err == nil && confirmed != nil:
			rc := confirmed.Receipt
			rep.Genome = e.genomeOf(v)
			rep.Restore = restoreReport(*confirmed, p.RequireGate)
			rep.Custody.ShareUsed, rep.Custody.Sharing = confirmed.ShareUsed, rc.Custody.Sharing
			rep.Custody.Releases, rep.Custody.Refused, rep.Custody.SteppedBack = rc.Custody.Releases, rc.Custody.Refused, rc.Custody.SteppedBack
			rep.Status = StatusRestored
			attrs := []any{slog.Bool("share_used", *confirmed.ShareUsed)}
			if n := len(rc.Custody.SteppedBack); n > 0 {
				// The newest it stepped back from is the newest it held whole.
				e.log.Warn("the standby stepped back: the generation restored is not the newest it held whole", slog.Int("stepped_back", n),
					slog.Uint64("restored_generation", rc.Generation), slog.Uint64("newest_held_whole", rc.Custody.SteppedBack[0].Generation))
			}
			if _, now := answered[ids.KeyID(v.rec.KeyID)]; now && t != nil && rep.Release != nil {
				// The times of a failover this run saw from its trigger on.
				// What the restored state does not hold: from its sealing to the
				// sentinel's last word as this custodian knew it — a later word
				// than its own trigger's, when the standby named one.
				said := t.At
				if !v.lastWordAt.IsZero() {
					said = v.lastWordAt
				}
				rep.Timing = timing(*t, Choice{Record: v.rec, RPO: said.Sub(v.rec.SealedAt)}, rep.Release.AuthorizedAt, *confirmed)
				attrs = append(attrs, slog.Float64("failover_seconds", rep.Timing.FailoverSeconds))
			} else if by := confirmed.By; rep.Release == nil {
				// This run released nothing: the release is the one on its
				// record that the restore was confirmed by.
				rep.Release = &ReleaseReport{
					RequestID: by.RequestID, TokenID: by.TokenID, DestinationKind: string(by.DestinationKind),
					DestinationMeasurement: hex.EncodeToString(by.DestinationMeasurement), PolicyVersion: by.PolicyVersion,
					AuthorizedAt: by.AuthorizedAt, AuditID: by.AuditID,
				}
			}
			e.log.Info("failover complete: the standby restored the genome", attrs...)
			return rep, nil
		case err == nil:
		case e.ring != nil && errors.As(err, &of):
			// Under a fleet nothing the server answers ends this custodian's
			// run: the turn is still to be moved, there or to another server.
			there.answered(of)
			if last == nil || of.Attested {
				last = err
			}
		case !shared_errors.Is(err, shared_errors.CategoryOperational):
			return rep.fail(err), err
		case last == nil:
			last = err
		}

		if come && there.signed == nil {
			began := e.cfg.Clock.Now()
			v, res, err := e.releaseShare(ctx, open, *t, answered, again)
			gave := heldUntil(began, e.cfg.Clock.Now(), closes)
			there.released(err, e.cfg.Clock.Now())
			if !res.KeyReleaseAuditID.IsZero() && !slices.Contains(rep.Custody.Released, v.keyID) {
				rep.Custody.Released = append(rep.Custody.Released, v.keyID)
			}
			switch {
			case err == nil:
				answered[v.keyID] = v
				rep.Genome = e.genomeOf(v)
				rep.Release = &ReleaseReport{
					RequestID: res.HandshakeRequestID, TokenID: res.TokenID, DestinationKind: e.to.Kind,
					DestinationMeasurement: hex.EncodeToString(res.DestinationMeasurement), PolicyVersion: res.PolicyVersion,
					AuthorizedAt: res.DispatchedAt, AuditID: res.KeyReleaseAuditID,
				}
				refused, wait, last, held = "", e.cfg.Poll, nil, gave
				e.log.Info("this custodian's share released to the standby", slog.String("key_id", string(v.keyID)), slog.Uint64("generation", v.rec.Generation), slog.Int("sharings", len(v.shares)), slog.Bool("again", again != (bring{})))
				// It may have been the last share the key needed, or the key
				// is restored already: the receipt is asked for at once.
				continue
			case errors.Is(err, errReleased):
				// The standby's attested word is a key already answered
				// for; its unattested word said otherwise, and is not
				// followed again.
				follow = false
			case shared_errors.Is(err, shared_errors.CategoryOperational):
				// The standby could not be reached, or holds nothing whole
				// yet, or moved on between the handshake and the token; or
				// this custodian could not hold the generation to its
				// checks — a record, or the word of the sentinel's the
				// standby named, did not come. Nothing is said of the
				// generation, and whoever runs this custodian reads here
				// what it waits for. A release that is on its log by then
				// may have reached the standby: only the answer is missing.
				last, wait = err, min(2*wait, 30*time.Second)
				said := "no share released, and no word on the generation: this custodian comes again"
				if !res.KeyReleaseAuditID.IsZero() {
					said = "this custodian released its share, and the standby did not say that it took it: this custodian comes again"
				}
				e.log.Warn(said, slog.String("reason", err.Error()), slog.Duration("in", wait))
			case errors.As(err, new(*kms.NotVouched)):
				// Not this custodian's generation to release, and the
				// standby has its word on it; it comes again when the
				// standby names another.
				var nv *kms.NotVouched
				errors.As(err, &nv)
				refused, last, held = nv.KeyID, err, gave
				e.log.Warn("no share released: this custodian refused the generation, and told the standby", slog.String("key_id", logSafe(string(nv.KeyID))),
					slog.String("refusal_id", logSafe(string(res.RefusalID))), slog.String("reason", logSafe(nv.Error())))
			default:
				// Under a fleet the operator's stop that came between this
				// custodian's look at the list and its release refuses the
				// release: read again, the list closes the decision as one
				// the stop came in the middle of (ADR 0045, decision 7), and
				// nothing of it is final — the turn is still to be moved.
				// Nor is a server that does not attest, or that nothing is
				// released to: the move came to nothing there (leave).
				if e.ring != nil {
					if s, serr := e.stopFor(primary); serr == nil && s.stops {
						return e.haltedMove(rep, open, nil, s)
					}
					if errors.As(err, &of) {
						last, wait = err, min(2*wait, 30*time.Second)
						e.log.Warn("no share released: the fleet server did not prove itself one this custodian releases to", slog.String("reason", logSafe(err.Error())))
						break
					}
				}
				return rep.fail(err), err // the operator's stop, a standby that does not attest: final
			}
		}

		// The move came to nothing on the server before the decision's life
		// ran out: the decision is closed now, so that the turn is moved to
		// another server and not waited out on this one.
		if e.ring != nil {
			now := e.cfg.Clock.Now()
			if fault, why := there.over(now); why != nil && now.Sub(asked) >= sentinel.StatementEvery {
				gaveUp, err := e.unbound(ctx, open, "the move having come to nothing there")
				if err == nil {
					return e.leave(rep, open, gaveUp, fault, why)
				}
				asked = e.cfg.Clock.Now()
				stays("the move came to nothing on the server it went to", err)
			}
		}

		// The next look, and no later than the decision's end, nor than the
		// end of the time a server that takes no share is waited for. A share
		// released twice (ADR 0044, decision 5): when, meanwhile, the turn
		// is seen to come together on another server, the server this
		// decision went to is asked to give this custodian's share up. On
		// its statement that it did, and on nothing else, the decision is
		// closed and taken anew to that other server, and carried out from
		// its beginning. Without the statement nothing more is released
		// for the turn while this decision is open.
		now, until := e.cfg.Clock.Now(), closes
		if end, counting := there.waited(); counting && now.Before(end) && end.Before(until) {
			until = end
		}
		pause := max(min(wait, until.Sub(now)), time.Millisecond)
		for next := time.After(pause); next != nil; {
			select {
			case <-ctx.Done():
				return rep.fail(ctx.Err()), ctx.Err()
			case <-next:
				next = nil
			case to := <-elsewhere:
				if s, err := e.stopFor(primary); err != nil || s.stops || there.signed != nil {
					// No move is taken anew under the operator's stop: the
					// next look closes this decision on it, or says why the
					// list cannot be read. And once the move came to nothing
					// where it went, the next look asks for the share.
					continue
				}
				gaveUp, err := e.unbound(ctx, open, fmt.Sprintf("the turn coming together on fleet server %d", to.Server))
				if err != nil {
					stays("the turn comes together on another server", err)
					continue
				}
				// That server was waited for, and the stop may have come
				// meanwhile: the decision is closed on it, and none is taken
				// anew. The list both records are made under is this one.
				s, err := e.stopFor(primary)
				if err != nil {
					return rep.fail(err), err
				}
				if s.stops {
					return e.haltedMove(rep, open, gaveUp, s)
				}
				moved, err := e.moveOn(&rep, open, to, gaveUp, s)
				if err != nil {
					return rep.fail(err), err
				}
				end() // the watch beside the decision that is closed
				return e.carryOut(ctx, observe, rep, moved, nil)
			}
		}
	}
}

// watchElsewhere watches, for as long as ctx stands, whether the turn comes
// together on another server than from, the one this custodian's open
// decision went to (ADR 0044, decision 5; Chooser.Elsewhere), and says so
// on found each time it sees it — a server lower in index, so that every
// move goes down the fleet, and one the move of the turn may go to (endOf).
// It looks once in the time a server answers one asker in. What it could
// not find out it says in the log, once.
func (e *Executor) watchElsewhere(ctx context.Context, from uint32, found chan<- Chosen) {
	var said trouble.Said
	for {
		to, there, err := e.cfg.Chooser.Elsewhere(ctx, from)
		switch {
		case err != nil || !there:
		case to.Server >= from:
			err = fmt.Errorf("failover: the turn is said to come together on fleet server %d, which is not lower in index than fleet server %d, where this custodian's decision went", to.Server, from)
		default:
			_, err = e.endOf(to.Server)
		}
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			if said.New(err.Error(), e.cfg.Clock.Now()) {
				e.log.Warn("whether the turn comes together on another server could not be found out: this custodian looks again", slog.String("reason", err.Error()))
			}
		case there:
			select {
			case found <- to:
			default: // the one before is still to be taken
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(sentinel.StatementEvery):
		}
	}
}

// unbound is what lets this custodian close its open decision before the
// decision's life runs out, and decide anew in the turn, for the reason
// because (ADR 0044, decision 5). Where it released nothing under the
// decision, nothing binds it to the server the decision went to: nil. A
// share it released binds it until that server states that it gave the share
// up, asked for it here (Chooser.GiveUp, AskedStatement.GaveUp): that
// statement, as it came. A server that has a key assembled with the share
// does not say so, and one that does not answer says nothing: the share
// stays where it is, and the decision with it.
func (e *Executor) unbound(ctx context.Context, open OpenDecision, because string) (*GaveUpStatement, error) {
	released, err := e.releasedUnder(open.DecisionID)
	if err != nil || !released {
		return nil, err
	}
	turn := e.ring.Turn
	said, err := e.cfg.Chooser.GiveUp(ctx, open.Server, turn, open.DecisionID)
	switch {
	case err != nil:
		return nil, fmt.Errorf("failover: fleet server %d was asked to give up custodian %d's share of turn %d under decision %s, %s: %w",
			open.Server, e.me.Index, turn, open.DecisionID, because, err)
	case !said.GaveUp(e.me.Index, turn, open.DecisionID):
		return nil, fmt.Errorf("failover: fleet server %d does not give up custodian %d's share of turn %d under decision %s, %s: nothing more is released for the turn while this decision is open",
			open.Server, e.me.Index, turn, open.DecisionID, because)
	}
	return &GaveUpStatement{Server: open.Server, Statement: said.Raw}, nil
}

// releasedUnder says whether this custodian's log holds a release of its
// share under a decision: whatever came of it at the server, the share may
// have reached it.
func (e *Executor) releasedUnder(decision ids.DecisionID) (bool, error) {
	events, err := e.cfg.Events()
	if err != nil {
		return false, err
	}
	releases, err := kms.AuthorizedReleases(events)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(releases, func(r kms.AuthorizedRelease) bool { return r.DecisionID == decision }), nil
}

// leave closes open before its life runs out, the move having come to
// nothing on the fleet server it went to, for why, and nothing binding this
// custodian to that server any more (unbound). The record names what the
// move came to there, the turn is still to be moved, and the alarm, which
// stands, is decided on anew at once: to another server, this one left out
// for as long as a decision lives (Board, CameToNothing).
func (e *Executor) leave(rep Report, open OpenDecision, gaveUp *GaveUpStatement, fault ServerFault, why error) (Report, error) {
	held := "nothing was released to it under this decision"
	if gaveUp != nil {
		held = fmt.Sprintf("it gave custodian %d's share up", e.me.Index)
	}
	reason := fmt.Sprintf("the move of turn %d came to nothing on fleet server %d, and %s: %v", e.ring.Turn, open.Server, held, why)
	if err := e.recordClosed(open, reason, gaveUp, fault); err != nil {
		return rep.fail(err), err
	}
	e.log.Warn("the move came to nothing on the server it went to: the decision is closed, and the turn is decided anew",
		slog.String("decision_id", string(open.DecisionID)), slog.Uint64("server", uint64(open.Server)), slog.String("fault", string(fault)), slog.String("reason", logSafe(why.Error())))
	rep.Status, rep.Error = StatusNotCompleted, fmt.Sprintf("failover: custodian %d: %s", e.me.Index, reason)
	return rep, nil
}

// moveOn moves this custodian's open decision to another server of the
// turn (ADR 0044, decision 5): the decision is closed on what lets it be
// closed now (unbound) — the statement of the server it went to that it gave
// the custodian's share up, which goes on the record as it came; or that
// nothing was released under it —, and taken anew, on the same trigger, to
// the server the turn comes together on, with what that choice stood on. It
// returns the new decision, open. s is the operator's stop list both are
// recorded under: one that is not in force for the ring. A fault after the
// first decision is closed leaves the custodian with none: it decides again on
// the alarm that stands.
func (e *Executor) moveOn(rep *Report, open OpenDecision, to Chosen, gaveUp *GaveUpStatement, s ringStop) (OpenDecision, error) {
	p := e.cfg.Policy
	from := open.Server
	held := fmt.Sprintf("nothing was released to fleet server %d under decision %s", from, open.DecisionID)
	if gaveUp != nil {
		held = fmt.Sprintf("fleet server %d gave the share up under decision %s", from, open.DecisionID)
	}
	reason := fmt.Sprintf("the move of turn %d comes together on fleet server %d: %s, and the decision is taken anew", e.ring.Turn, to.Server, held)
	if err := e.recordClosedUnder(open, reason, gaveUp, "", s); err != nil {
		return OpenDecision{}, err
	}
	if err := e.goesTo(to.Server); err != nil {
		return OpenDecision{}, err
	}
	decidedAt := e.cfg.Clock.Now().UTC()
	payload := decidedPayload{
		Decision: DecisionFailover, PolicySerial: p.Serial, PolicySHA256: p.Digest(), Sentinel: open.Sentinel,
		Trigger: open.Trigger, TriggerAt: open.TriggerAt, EvidenceSHA256: open.EvidenceSHA256,
		PrimaryMeasurementHex: open.PrimaryMeasurementHex, ReportedLast: open.ReportedLast,
		StandbyKind: tee.Provider(e.to.Kind), StandbyEndpoint: e.to.Endpoint, DecidedAt: decidedAt,
		Turn: e.turnOf(), Server: e.to.Server, MovedFrom: open.DecisionID, Chosen: to.Record, OpenUntil: e.openUntil(decidedAt),
	}
	var err error
	if payload.DecisionID, err = e.cfg.IDs.NewDecisionID(); err != nil {
		return OpenDecision{}, err
	}
	payload.Reason = fmt.Sprintf("%s under failover policy serial %d: custodian %d's share of the move of turn %d goes to fleet server %d, where the turn comes together; %s",
		open.Trigger, p.Serial, e.me.Index, e.ring.Turn, to.Server, held)
	raw, err := json.Marshal(payload)
	if err != nil {
		return OpenDecision{}, err
	}
	auditID, err := e.cfg.Audit.Emit(audit_event.KindFailoverDecided, raw, "", "", "")
	if err != nil {
		return OpenDecision{}, err
	}
	rep.Decision = &DecisionReport{Decision: payload.Decision, Reason: payload.Reason, DecisionID: payload.DecisionID, AuditID: auditID, DecidedAt: decidedAt}
	rep.Release, rep.Genome, rep.Custody.Released = nil, nil, nil
	e.log.Warn("the failover is decided anew within its turn: the turn comes together on another server", slog.String("decision_id", string(payload.DecisionID)),
		slog.String("moved_from", string(open.DecisionID)), slog.Uint64("from_server", uint64(from)), slog.Uint64("to_server", uint64(to.Server)))
	return OpenDecision{DecisionID: payload.DecisionID, DecidedAt: decidedAt, TriggerAt: open.TriggerAt, AuditID: auditID, Server: e.to.Server,
		Trigger: open.Trigger, Sentinel: open.Sentinel, EvidenceSHA256: open.EvidenceSHA256, PrimaryMeasurementHex: open.PrimaryMeasurementHex, ReportedLast: open.ReportedLast}, nil
}

// heldUntil is, by a custodian's clock, until when the standby holds for
// certain what the custodian gave it — a share, a refusal — in a release
// that began at began and ended at ended, under a decision that closes at
// closes. The standby holds it from its own answer to the handshake, which
// came after began, for as long as the decision had left when the
// custodian gave it: asked before ended, and said in whole milliseconds
// counted down (kms.CoordinationRequest.OpenFor). Its count so ends before
// the decision does, by the time between its answer and the custodian's
// word. A standby that holds nothing of it before then has lost it — it was
// started again —; one that holds nothing of it after may have come to the
// end of its count.
func heldUntil(began, ended, closes time.Time) time.Time {
	return began.Add(closes.Sub(ended) - time.Millisecond)
}

// notCompleted closes a decision that ran out its life with no restore
// confirmed, or with the one that was gone and no other confirmed after it,
// and reports so. The policy is not spent by it. there is what the
// custodian found of the fleet server the decision went to.
func (e *Executor) notCompleted(rep Report, open OpenDecision, gone *Released, last error, there atServer) (Report, error) {
	life := e.cfg.Policy.Custody.DecisionLife()
	reason := fmt.Sprintf("no confirmed restore within %s of the decision", life)
	switch {
	case e.ring != nil && gone != nil:
		reason = fmt.Sprintf("the restore of generation %d on fleet server %d, done at %s and confirmed, was gone before that server went on, and no other was confirmed within %s of the decision: the move of turn %d is not done",
			gone.Generation, open.Server, gone.RestoredAt.UTC().Format(time.RFC3339), life, e.ring.Turn)
	case e.ring != nil:
		reason = fmt.Sprintf("no confirmed restore on fleet server %d within %s of the decision: the move of turn %d is not done", open.Server, life, e.ring.Turn)
	}
	if last != nil {
		reason += ": " + last.Error()
	}
	var fault ServerFault
	if e.ring != nil {
		released, err := e.releasedUnder(open.DecisionID)
		if err != nil {
			return rep.fail(err), err
		}
		fault = there.atTheEnd(released, gone != nil)
	}
	if err := e.closeDecision(open, reason, fault); err != nil {
		return rep.fail(err), err
	}
	rep.Status, rep.Error = StatusNotCompleted, fmt.Sprintf("failover: custodian %d: %s", e.me.Index, reason)
	return rep, nil
}

// closeDecision puts on this custodian's record that a decision of its
// own came to nothing (FAILOVER_NOT_COMPLETED), its life run out: from then
// on it is open no more, and the custodian is free to decide again. fault
// is what the move came to on the fleet server it went to (recordClosed).
func (e *Executor) closeDecision(open OpenDecision, reason string, fault ServerFault) error {
	if err := e.recordClosed(open, reason, nil, fault); err != nil {
		return err
	}
	e.log.Warn("the failover was not completed: the decision is closed, and this custodian watches again",
		slog.String("decision_id", string(open.DecisionID)), slog.String("reason", reason))
	return nil
}

// recordClosed is the record closeDecision makes, and nothing said in the
// log: what the custodian does next is its caller's to say. gaveUp is the
// statement of the server the decision went to that it gave this
// custodian's share up, where the decision is closed on it (unbound); fault,
// what the move came to there by that server's doing (ServerFault), empty
// where it did not. None goes on the record while the operator's stop is in
// force for the ring; nor one found by time alone where the list in force
// was issued since the decision was taken: what did not happen then may be
// the operator's doing.
func (e *Executor) recordClosed(open OpenDecision, reason string, gaveUp *GaveUpStatement, fault ServerFault) error {
	var s ringStop
	if e.ring != nil {
		m, err := open.measurement()
		if err != nil {
			return err
		}
		if s, err = e.stopFor(m); err != nil {
			return err
		}
		if s.stops || (fault.byTime() && s.list.IssuedAt.After(open.DecidedAt)) {
			fault = ""
		}
	}
	return e.recordClosedUnder(open, reason, gaveUp, fault, s)
}

// recordClosedUnder is recordClosed under s, the operator's stop list as
// the custodian read it: where the list is in force for the ring, the
// record names it (ADR 0045, decision 7).
func (e *Executor) recordClosedUnder(open OpenDecision, reason string, gaveUp *GaveUpStatement, fault ServerFault, s ringStop) error {
	p := e.cfg.Policy
	payload := notCompletedPayload{DecisionID: open.DecisionID, PolicySerial: p.Serial, PolicySHA256: p.Digest(), Index: e.me.Index,
		Reason: reason, DecidedAt: open.DecidedAt, ClosedAt: e.cfg.Clock.Now().UTC(), Turn: e.turnOf(), GaveUp: gaveUp, ServerFault: fault}
	if s.stops {
		payload.Under = s.list.Under()
	}
	raw, err := json.Marshal(payload)
	if err == nil {
		_, err = e.cfg.Audit.Emit(audit_event.KindFailoverNotCompleted, raw, "", "", "")
	}
	return err
}

// found marks what a custodian found when it held a generation to its
// checks: a reason that rests on what it holds under the sentinel's key,
// the chips the policy pins, the operator's policy and its own keys. What
// it could not find out — a record the standby did not give, a file that
// could not be read, a chip's maker that did not answer — is not marked:
// to that the custodian has no word to give, and it comes again.
type found struct{ error }

func (f found) Unwrap() error { return f.error }

// bring is what a custodian brings a standby again: its share of the one
// key the standby says it holds no share of this custodian's of, or of
// whichever key the standby names next — it named none. The zero value
// brings nothing again.
type bring struct {
	kid ids.KeyID
	any bool
}

// of reports whether the custodian's share of kid is one to bring again.
func (b bring) of(kid ids.KeyID) bool { return b.any || (b.kid != "" && b.kid == kid) }

// carried is the lineage this custodian carries in its handshake with the
// standby (ADR 0042, decision 9): its own, once a re-dealing made its set
// in force — none for a custodian of the policy's own set, nor under a
// policy without a reserve, whose host keeps no lineage and gives none. A
// lineage that cannot be read, or that a handshake cannot carry, is said,
// and the handshake goes without it: the standby may show the set by its
// own copy all the same.
func (e *Executor) carried() []byte {
	if e.cfg.Lineage == nil {
		return nil
	}
	raw, err := e.cfg.Lineage()
	var l replace.Lineage
	switch {
	case err != nil:
	case len(raw) == 0:
		return nil
	case len(raw) > cchr.MaxCustodyLineageBytes:
		err = fmt.Errorf("a lineage of %d bytes; a handshake carries at most %d", len(raw), cchr.MaxCustodyLineageBytes)
	default:
		l, err = replace.ParseLineage(raw)
	}
	if err != nil {
		e.log.Warn("this custodian's lineage could not be read: its handshake with the standby goes without it", slog.String("err", err.Error()))
		return nil
	}
	if len(l.Steps) == 0 {
		return nil
	}
	return raw
}

// releaseShare runs one attested release under the open decision: the
// standby says which key it is assembling and which words of the
// sentinel's it holds, this custodian holds that generation to its own
// checks and releases its share of it, saying how much longer the decision
// stays open. A key in answered was answered for
// already and is not released again, unless it is one to bring again. The
// handshake carries this custodian's lineage, once a re-dealing made its set
// (carried).
func (e *Executor) releaseShare(ctx context.Context, open OpenDecision, t Trigger, answered map[ids.KeyID]vouched, again bring) (vouched, kms.CoordinationResult, error) {
	var (
		v      vouched
		named  ids.KeyID
		reason error
	)
	machine, err := e.heldTo()
	if err != nil {
		return vouched{}, kms.CoordinationResult{}, err
	}
	res, err := e.cfg.Coordinator.CoordinateRestore(ctx, kms.CoordinationRequest{
		DecisionID:          open.DecisionID,
		DestinationKind:     tee.Provider(e.to.Kind),
		DestinationEndpoint: e.to.Endpoint,
		Verifier:            machine,
		Ring:                e.releasedIn(),
		Lineage:             e.carried(),
		Share: func(said kms.Named) ([]kms.KeyMaterial, error) {
			named = said.KeyID
			if _, done := answered[named]; done && !again.of(named) {
				reason = errReleased
				return nil, reason
			}
			if v, reason = e.vouch(ctx, t, said); reason != nil {
				return nil, reason
			}
			return v.shares, nil
		},
		OpenFor: func() time.Duration { return e.closes(open).Sub(e.cfg.Clock.Now()) },
	})
	for _, m := range v.shares {
		defer clear(m.Plaintext)
	}
	switch {
	case reason == nil && err != nil:
		return vouched{keyID: v.keyID}, res, err
	case reason == nil:
		for i := range v.shares {
			v.shares[i].Plaintext = nil
		}
		return v, res, nil
	case errors.Is(reason, errReleased):
		return vouched{}, res, reason
	case errors.As(reason, new(*kms.NotVouched)) && res.RefusalID != "":
		// This custodian's word on the generation, and the standby has it:
		// the coordinator's own refusal, which carries that word. What the
		// word rests on does not decide how the run goes on from here.
		return vouched{}, res, err
	case errors.As(reason, new(*kms.NotVouched)) && shared_errors.Is(err, shared_errors.CategoryOperational):
		// Its word did not reach the standby, or its decision has run out:
		// the standby counts nothing, and the custodian comes again.
		return vouched{}, res, err
	case errors.As(reason, new(*kms.NotVouched)):
		// Its word could not be put on its own record, or signed: nothing
		// was said to the standby, and this run does not go on as if it
		// had been.
		return vouched{}, res, shared_errors.Integrity(shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("failover: custodian %d found key %s wanting and could not tell the standby so: %v", e.me.Index, named, err), nil)
	}
	// The generation could not be held to this custodian's checks: no word
	// on it, and another try.
	return vouched{}, res, shared_errors.Operational(shared_errors.CodeResourceExhausted,
		fmt.Sprintf("failover: custodian %d could not hold key %s, which the standby is assembling, to its checks", e.me.Index, named), reason)
}

// heldTo is what the report of the machine a move goes to is held to, at
// the release of a share and at the receipt of its restore. Under a policy
// that names a fleet it is the verifier of the one server the move goes
// to, as the policy pins it (Policy.FleetVerifiers), and a move that has
// none is not carried out: the coordinator's registry verifies a family of
// chips, and is never asked in a fleet server's place. Under a policy that
// names one standby it is nil: the registry and the gate hold the standby.
func (e *Executor) heldTo() (tee.Verifier, error) {
	switch {
	case e.ring == nil:
		return nil, nil
	case e.toMachine == nil:
		return nil, shared_errors.Integrity(shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("failover: custodian %d holds no verifier of the fleet server the move of turn %d goes to: nothing is released to it, and no receipt is taken from it", e.me.Index, e.ring.Turn), nil)
	}
	return e.toMachine, nil
}

// releasedIn is the turn a share is released in, under a policy that names
// a fleet: the token names the policy and the turn under this custodian's
// signature, and the server takes it by them (ADR 0044, decision 2). None
// under a policy that names one standby.
func (e *Executor) releasedIn() *krt.Ring {
	if e.ring == nil {
		return nil
	}
	return &krt.Ring{PolicySerial: e.cfg.Policy.Serial, PolicySHA256: e.cfg.Policy.Digest(), Turn: e.ring.Turn}
}

// confirmReleased asks the standby once for the receipt of each key this
// custodian has, by its record, released a share of under the open
// decision — the key released last first — and holds what comes to that
// record. It returns the first restore that confirms, with the generation
// it is of; nil while none does; and the first error that is not "not
// yet", or else the first of those. Where list, the operator's stop list,
// revokes what a fleet server attested when the share was released to it, no
// restore there is confirmed (ADR 0045, decision 7).
func (e *Executor) confirmReleased(ctx context.Context, open OpenDecision, answered map[ids.KeyID]vouched, list revocation.List) (*kms.ConfirmResult, vouched, error) {
	machine, err := e.heldTo()
	if err != nil {
		return nil, vouched{}, err
	}
	events, err := e.cfg.Events()
	if err != nil {
		return nil, vouched{}, err
	}
	all, err := kms.AuthorizedReleases(events)
	if err != nil {
		return nil, vouched{}, err
	}
	var notYet error
	seen := map[ids.KeyID]bool{}
	for _, rel := range all {
		if rel.DecisionID != open.DecisionID || len(rel.Shares) == 0 {
			continue
		}
		if e.ring != nil {
			if why := withdrawn(list, open.Server, e.ring.Turn, RestoredIn{Kind: rel.DestinationKind, Measurement: rel.DestinationMeasurement}); why != "" {
				return nil, vouched{}, &kms.DestinationError{Attested: true, Err: shared_errors.Authority(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("failover: the operator's stop list serial %d is in force (%s): no restore there is confirmed", list.Serial, why), errWithdrawn)}
			}
		}
		for _, kid := range rel.KeyIDs {
			if seen[kid] {
				continue // an earlier release of the same share under this decision
			}
			seen[kid] = true
			v, now := answered[kid]
			if !now {
				// Released before this run: what a restore of it has to be is
				// what the sentinel's record of the generation says.
				if v, err = e.onRecord(kid); err != nil {
					if notYet == nil {
						notYet = shared_errors.Operational(shared_errors.CodeResourceExhausted, "failover: the generation this custodian released its share of", err)
					}
					continue
				}
			}
			res, err := e.cfg.Coordinator.ConfirmRestore(ctx, kms.ConfirmRequest{
				Release: rel, DestinationEndpoint: e.to.Endpoint, Verifier: machine, KeyID: kid,
				Expect: &v.expected, RequireGate: e.cfg.Policy.RequireGate, Own: e.ownRelease(open, events, all, kid),
				SteppedBack: e.steppedBack(open, events, rel.DestinationMeasurement),
			})
			switch {
			case err == nil:
				return &res, v, nil
			case !shared_errors.Is(err, shared_errors.CategoryOperational):
				return nil, vouched{}, err
			case notYet == nil:
				notYet = err
			}
		}
	}
	// What this run released is on the record it has just read, or that
	// record is not this custodian's log as it stands.
	for kid := range answered {
		if !seen[kid] {
			return nil, vouched{}, shared_errors.Authority(shared_errors.CodeRequiredFieldMissing,
				fmt.Sprintf("failover: this custodian released its share of key %q under decision %q, and its audit log records no authorized release of key %q for that decision", kid, open.DecisionID, kid), nil)
		}
	}
	return nil, vouched{}, notYet
}

// ownRelease answers for a release the standby's receipt names as this
// custodian's and that is not the one being confirmed (kms.ConfirmRequest):
// the release of its record it is, or why it does not count.
//
// A custodian's share of a key may have reached the standby by an earlier
// release: one made under the open decision before the custodian was
// started again, or — when the standby assembled the key and took longer
// to restore than a decision lives — one made under a decision that ran
// out since. The first is this failover's. The second is this failover's
// only when both decisions are about one alarm: the sentinel's word the
// open decision was taken on is, by the sentinel's own clock, no further
// from the word the earlier one was taken on than a decision lives. A
// sentinel that spoke on for longer than that after the earlier alarm
// was alive, and what the standby restored then is no restore of the
// failover decided now: the standby holds a restore from another alarm,
// and moving to it takes the operator. A server of a fleet holds it no
// longer than the decisions it was restored under live, and restores anew
// under those open then (ADR 0045, decision 7): in the move of a turn such
// a receipt is no word yet, and is asked for again.
func (e *Executor) ownRelease(open OpenDecision, events []audit_event.AuditEvent, all []kms.AuthorizedRelease, kid ids.KeyID) func(receipt.Release) (kms.AuthorizedRelease, error) {
	return func(named receipt.Release) (kms.AuthorizedRelease, error) {
		var own *kms.AuthorizedRelease
		for i := range all {
			r := &all[i]
			if string(r.TokenID) == named.TokenID && string(r.RequestID) == named.RequestID && string(r.DecisionID) == named.DecisionID {
				own = r
			}
		}
		switch {
		case own == nil:
			return kms.AuthorizedRelease{}, errors.New("this custodian's audit log records no such release")
		case own.DecisionID == open.DecisionID:
			return *own, nil
		}
		switch err := e.oneAlarm(open, events, own.DecisionID); {
		case err != nil && e.ring != nil:
			return kms.AuthorizedRelease{}, fmt.Errorf("%w, and what fleet server %d restored on the first is no restore of this move: this custodian waits for the one done under the decisions open now", err, open.Server)
		case err != nil:
			return kms.AuthorizedRelease{}, fmt.Errorf("%w, and what the standby restored on the first is no restore of this failover. The standby holds key %s from the earlier alarm; moving to it takes a new policy (ADR 0042, decision 5)", err, kid)
		}
		return *own, nil
	}
}

// oneAlarm says why an earlier decision of this custodian's is not about
// the alarm the open one is about, or nil: the sentinel's word the open
// decision was taken on lies, by the sentinel's own clock, no further
// from the word the earlier one was taken on than a decision lives. Two
// alarms of one turn of a ring are an Operational error: what was restored
// on the first is closed when its decisions end, and is waited out.
func (e *Executor) oneAlarm(open OpenDecision, events []audit_event.AuditEvent, decision ids.DecisionID) error {
	p := e.cfg.Policy
	earlier, ok, err := decisionOnRecord(p, events, decision)
	switch {
	case err != nil:
		return err
	case !ok:
		return fmt.Errorf("it was made under decision %s, which is no failover decision of policy serial %d on this custodian's log", decision, p.Serial)
	}
	life := p.Custody.DecisionLife()
	if apart := open.TriggerAt.Sub(earlier.TriggerAt); apart > life || apart < -life {
		two := fmt.Sprintf("it was made under decision %s, taken on the sentinel's word of %s; the decision being carried out, %s, was taken on the sentinel's word of %s — %s apart by the sentinel's own clock, and a decision lives %s: the two are about two alarms",
			decision, earlier.TriggerAt.Format(time.RFC3339), open.DecisionID, open.TriggerAt.Format(time.RFC3339), apart.Round(time.Second), life)
		if e.ring != nil {
			return shared_errors.Operational(shared_errors.CodeResourceExhausted, two, nil)
		}
		return errors.New(two)
	}
	return nil
}

// steppedBack holds what the standby's receipt says of the generations it
// stepped back from (ADR 0042, decision 6) to what this custodian knows
// (kms.ConfirmRequest). By its policy and its set: every such generation
// is refused by as many custodians as send a standby back — so many that
// fewer than the threshold are left to release it — and each of them is a
// machine of the set in force for this custodian, in the place and under
// the signing key that set gives it (inForceNow): the policy's own set, or
// the one a re-dealing left (decision 8). The standby counts so: it hears
// the set in force, and a machine a re-dealing replaced has no word there
// any more. By its own record: a refusal the receipt names as this
// custodian's is one its log holds — that refusal, of that generation,
// given in that handshake to the TEE that signed the receipt — under a
// decision that is this failover's: the open one, or an earlier one of its
// own about the same alarm.
func (e *Executor) steppedBack(open OpenDecision, events []audit_event.AuditEvent, measurement []byte) func([]receipt.SteppedBack) error {
	p := e.cfg.Policy
	return func(back []receipt.SteppedBack) error {
		recorded, err := kms.RecordedRefusals(events)
		if err != nil {
			return err
		}
		set, err := e.inForceNow()
		if err != nil {
			return err
		}
		named := map[uint32]string{}
		for _, m := range set {
			named[m.Index] = m.SigningKeyID
		}
		need := len(p.Custody.Custodians) - p.Custody.Threshold + 1
		for _, sb := range back {
			if len(sb.Refusals) < need {
				return fmt.Errorf("generation %d (key %s) is named as stepped back from on %d refusals; under the policy's custody of %d of %d it takes %d to send the standby back",
					sb.Generation, sb.KeyID, len(sb.Refusals), p.Custody.Threshold, len(p.Custody.Custodians), need)
			}
			for _, f := range sb.Refusals {
				switch kid, ok := named[f.Index]; {
				case !ok:
					return fmt.Errorf("generation %d: a refusal under index %d, and the set in force for this custodian has no place of that index", sb.Generation, f.Index)
				case kid != f.Custodian:
					return fmt.Errorf("generation %d: a refusal under index %d by %q; the machine in place %d of the set in force for this custodian signs under %q", sb.Generation, f.Index, f.Custodian, f.Index, kid)
				case f.Index != e.me.Index:
					continue // another custodian's: the standby's TEE signs for what it counted
				}
				var own *kms.RecordedRefusal
				for i := range recorded {
					r := &recorded[i]
					if string(r.RefusalID) == f.RefusalID && string(r.RequestID) == f.RequestID && string(r.DecisionID) == f.DecisionID && string(r.KeyID) == sb.KeyID {
						own = r
					}
				}
				switch {
				case own == nil:
					return fmt.Errorf("generation %d: the receipt names a refusal of this custodian's (refusal %s, request %s, decision %s), and its audit log records no such refusal of key %s",
						sb.Generation, f.RefusalID, f.RequestID, f.DecisionID, sb.KeyID)
				case !bytes.Equal(own.DestinationMeasurement, measurement):
					return fmt.Errorf("generation %d: refusal %s of this custodian's was given to %s %x; the receipt is signed by TEE measurement %x",
						sb.Generation, f.RefusalID, own.DestinationKind, own.DestinationMeasurement, measurement)
				case own.DecisionID != open.DecisionID:
					if err := e.oneAlarm(open, events, own.DecisionID); err != nil {
						return fmt.Errorf("generation %d: refusal %s of this custodian's: %w, and what the standby stepped back on at the first is no part of this failover", sb.Generation, f.RefusalID, err)
					}
				}
			}
		}
		return nil
	}
}

// onRecord is the generation whose key is kid, as the verified chain of
// this custodian's copy of the outbox holds its seal record: what a
// restore of it has to be, for a share this custodian released before it
// was started again.
func (e *Executor) onRecord(kid ids.KeyID) (vouched, error) {
	chain, _, err := sentinel.ReadChain(e.cfg.Outbox, e.from.Key)
	if err != nil {
		return vouched{}, err
	}
	for _, rec := range chain {
		if rec.KeyID == string(kid) {
			v := vouched{rec: rec, keyID: kid}
			e.expect(&v)
			return v, nil
		}
	}
	return vouched{}, fmt.Errorf("the seal record of key %s is not in the verified chain of this custodian's copy of the outbox", kid)
}

// expect sets what a restore of v's generation has to be: the bundle and
// the payload its seal record names and, for a custodian that also holds
// the bundle, the restored tree. A copy that is there and does not serve is
// said to be so: the restore is held to the record alone then, as with none.
func (e *Executor) expect(v *vouched) {
	digest, err := treeIn(filepath.Join(e.cfg.Outbox, v.rec.Bundle), v.rec.BundleSHA256)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		e.log.Warn("this custodian's own copy of the bundle does not serve: the restore is held to the seal record alone", slog.String("err", err.Error()))
	}
	v.expected = kms.ExpectedGenome{BundleSHA256: v.rec.BundleSHA256, PayloadSHA256: v.rec.PayloadSHA256, TreeSHA256: digest}
}

// treeIn is the digest of the tree that the bundle at path holds, whose own
// digest has to be that one.
func treeIn(path, sum string) (string, error) {
	id, err := bundle.Identify(path)
	if err != nil {
		return "", err
	}
	if id.SHA256 != sum {
		return "", fmt.Errorf("%s hashes to %s, and its seal record says %s", path, id.SHA256, sum)
	}
	files, err := tree.Files(id.Header)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return tree.Digest(files), nil
}

// vouch holds the generation whose key the standby is assembling to this
// custodian's own checks, and opens its share of that key: the seal
// record in the verified chain of its copy of the outbox, no newer than
// the sentinel's last word, sealed at or before the cutoff and within
// the policy's bound on the age of the state, under the primary's chip
// when the policy pins it, dealt to the policy's custodians, and the
// share valid. A copy that is behind is first brought up from the
// standby's, and the sentinel's last word is the later of the custodian's
// own and the one the standby named in this handshake (lastWord).
//
// An error is of one of two kinds. A *kms.NotVouched is what the custodian
// found: the generation does not pass, and that is its word on it — which
// it gives the standby under its signature, so that a generation enough
// custodians refuse does not keep an older one from being restored
// (decision 6). Any other is that it could not find out — the standby did
// not give a record or the word it named, a file could not be read, the
// maker of a chip did not answer — and is no word on the generation:
// nothing is released and nothing is refused, and the custodian comes
// again.
func (e *Executor) vouch(ctx context.Context, t Trigger, named kms.Named) (vouched, error) {
	v, err := e.hold(ctx, t, named)
	if errors.As(err, new(found)) {
		return vouched{}, &kms.NotVouched{KeyID: named.KeyID, Index: e.me.Index, Why: err}
	}
	return v, err
}

// tookOnTheLog says, of a record, whether this custodian took its share of
// a generation by that very record, as its own log has it now — read
// once, here (tookByLog): the record whose report its keeper held to the
// chip as it read it. A log that cannot be read says nothing of any
// record, and its error is the answer.
func (e *Executor) tookOnTheLog() (func(sentinel.SealRecord) bool, error) {
	events, err := e.cfg.Events()
	if err != nil {
		return nil, err
	}
	return func(rec sentinel.SealRecord) bool { return tookByLog(events, rec) }, nil
}

// hold is vouch's checks; what it finds is marked found.
func (e *Executor) hold(ctx context.Context, t Trigger, named kms.Named) (vouched, error) {
	p := e.cfg.Policy
	kid := named.KeyID
	generation, ok := bundle.GenerationOf(string(kid))
	if !ok {
		return vouched{}, found{fmt.Errorf("%q is not a genome key's ID", kid)}
	}
	chain, inCopy, err := e.catchUp(ctx, generation)
	if err != nil {
		return vouched{}, err
	}
	// The sentinel's last word, as this custodian now knows it: its own
	// trigger's, or a later one the standby named under its chip's quote.
	// One the standby named and did not give is not gone by: the custodian
	// has no word on the generation until it has read it.
	last, at, err := e.lastWord(ctx, t, named.Words)
	if err != nil {
		return vouched{}, err
	}
	if last == nil {
		return vouched{}, found{errors.New("the sentinel's last word, as this custodian knows it, names no sealed generation: nothing is vouched for")}
	}
	var rec sentinel.SealRecord
	for _, r := range chain {
		if r.Generation == generation {
			rec = r
		}
	}
	cutoff := at.Add(-time.Duration(p.QuarantineSeconds) * time.Second)
	switch {
	case rec.KeyID == "":
		// After catchUp the chain reaches the generation: there is no
		// record of it to say anything by.
		return vouched{}, fmt.Errorf("generation %d is not in the verified chain of this custodian's copy of the outbox", generation)
	case rec.KeyID != string(kid):
		return vouched{}, found{fmt.Errorf("generation %d is sealed under key %s in the sentinel's chain, not %s", generation, rec.KeyID, kid)}
	case rec.Generation > last.Generation:
		return vouched{}, found{fmt.Errorf("generation %d is after generation %d, the last the sentinel names", generation, last.Generation)}
	case rec.Generation == last.Generation && rec.BundleSHA256 != last.BundleSHA256:
		return vouched{}, found{fmt.Errorf("the sentinel's last word names bundle %s for generation %d; the record says %s", last.BundleSHA256, generation, rec.BundleSHA256)}
	case rec.SealedAt.After(cutoff):
		return vouched{}, found{fmt.Errorf("generation %d was sealed at %s, after the cutoff %s", generation, rec.SealedAt.Format(time.RFC3339Nano), cutoff.Format(time.RFC3339Nano))}
	case rec.Custody == nil:
		return vouched{}, found{fmt.Errorf("generation %d's key is escrowed to one authority, not held in shares", generation)}
	}
	if limit := time.Duration(p.MaxRPOSeconds) * time.Second; limit > 0 && at.Sub(rec.SealedAt) > limit {
		return vouched{}, found{fmt.Errorf("generation %d was sealed %s before the sentinel's last word; the policy allows at most %s", generation, at.Sub(rec.SealedAt).Round(time.Millisecond), limit)}
	}
	if e.from.Pinned {
		// The record's report is held to the primary's chip as the failover
		// finds it — unless this custodian took its share by this very
		// record: its own log names it, and its keeper held the report to the
		// chip then, live. Then it is held to that log, and to what the
		// report claims — a measurement this policy pins —, and not to the
		// chip's maker again: a generation sealed long before its failover is
		// not lost to a certificate that has run out, a TCB raised since, or
		// a maker that does not answer (ADR 0042, "What a later reader cannot
		// check").
		read := rec.Attested
		took, err := e.tookOnTheLog()
		if err != nil {
			return vouched{}, fmt.Errorf("generation %d: whether this custodian took its share by the record, as its log has it now: %w", generation, err)
		}
		if took(rec) {
			read = rec.Claimed
		}
		m, err := read(e.cfg.Primary)
		switch {
		case errors.Is(err, tee.ErrUnreachable):
			// The chip's maker did not answer: the record's report was
			// neither found the primary's nor found another's.
			return vouched{}, fmt.Errorf("generation %d: the report of the primary's chip on its record could not be verified: %w", generation, err)
		case err == nil && !e.from.Allows(m):
			err = fmt.Errorf("attested by %s measurement %x, which the policy does not pin as the primary", e.from.Kind, m)
		}
		if err != nil {
			return vouched{}, found{err}
		}
	}
	if !inCopy {
		// The generation passes the checks, and its record did not go into
		// this custodian's copy: it, or one the standby gave before it on
		// the way, is not under the primary's chip, or could not be held
		// to it then. A link that is not the sentinel's says nothing of the
		// generation following this custodian's chain, and the custodian
		// vouches only for a generation its copy holds — the one it reads
		// again when it is started again (onRecord). It comes again.
		return vouched{}, fmt.Errorf("generation %d passes its checks, and its record, as the standby gave it, did not go into this custodian's copy of the outbox: it, or one before it on the way, is not under the primary's chip as the policy pins it, or could not be held to it", generation)
	}
	doc, err := sentinel.CheckShares(e.cfg.Outbox, rec)
	if err != nil {
		return vouched{}, err
	}
	shares, err := e.shares(rec, doc)
	if err != nil {
		return vouched{}, err
	}
	v := vouched{rec: rec, keyID: kid, shares: shares, lastWordAt: at}
	e.expect(&v)
	return v, nil
}

// shares are this custodian's shares of a generation, each as the token
// carries it: the share the sentinel dealt it, when the record deals the
// generation to a set in which this machine has its place, and each share
// of the generation that re-dealings made it and that it holds checked
// (Holder.Redealt) — one of each sharing it holds a share of, the oldest
// first, and no more than kms.MaxSharesOfAKey of them: the newest.
//
// The record is held to the set it names (sentinel.Custody.InForce): the
// policy's own, or a set a re-dealing left in force, as this machine's log
// and the lineage it was shown say now (Holder.ReadOn). A set this machine
// does not know — no re-dealing it knows, or was shown, left it in force —
// it holds in its own place, as a record of a policy after its own (below):
// the dealing to it there, its place its own in the set in force for it
// (Holder.InForce). The others are their own custodians' to hold, and the
// threshold is the standby's to count. Were such a record no word, every
// custodian would say none of a generation whose record names a set no
// re-dealing left — a sentinel that put one there, by the hand of whoever
// holds its key —, or one of a policy before that this policy does not
// inherit (decision 8), and the standby would have nothing to step back by.
// An envelope that does not open is a fault, put on the record (fault), and
// refuses the generation when nothing else of it is held; an envelope whose
// key went as a re-dealing's shares came in force is none: what the
// custodian holds of the generation is what re-dealings made. A share it
// holds by a re-dealing and could not open now is no word either: the others
// are released, and with none it comes again.
//
// A record of a policy before this one that dealt the generation to that
// policy's own set is held to this policy's set all the same: what was
// dealt under one policy is its custodians' to release under the next for
// as long as the next names the same machine in each place, and of a
// policy that names another machine by itself nothing of the old is
// released (decision 4). Where the record names, in a place, another
// machine than this policy names there (sentinel.Custodian.Custodian),
// what was dealt there is no share of this policy's set; in every other
// place the record is held to this policy's set as any record is, and one
// that does not hold there is refused, as it always was. And then, when a
// re-dealing this policy counts made this custodian a share of the
// generation — as one does under the operator's next policy, which names
// the set a replacement left (decision 8) —, the generation is this
// custodian's by what the re-dealings made it (Holder.Redealt): it
// releases those, and nothing of the sentinel's dealing, which went to a
// set this policy does not name. With nothing a re-dealing made, it is
// refused: the record deals that place to another machine.
//
// A custodian that holds no share of the generation at all — the record
// deals its place to the machine that had it before, and no re-dealing made
// it one — refuses it: it is a word the standby counts. It cannot keep the
// generation from being restored: while as many as the threshold hold a
// share of one sharing, no more than the custodians beyond the threshold
// hold none. And it lets an older generation be restored when this one can
// no longer be: when more of its custodians hold none of it than the
// policy's custodians beyond the threshold.
func (e *Executor) shares(rec sentinel.SealRecord, doc escrow.Shares) ([]kms.KeyMaterial, error) {
	p := e.cfg.Policy
	if e.cfg.Held != nil {
		events, err := e.cfg.Events()
		if err == nil {
			err = e.cfg.Held.ReadOn(events)
		}
		if err != nil {
			return nil, fmt.Errorf("generation %d: what this custodian holds, as its log has it now: %w", rec.Generation, err)
		}
	}
	set, verifiers, known := e.setIn(rec.Custody.InForce)
	sid := e.from.ID
	// Dealt under a policy before this one to its own set, which names
	// another machine than this policy's in a place: there what the
	// sentinel dealt is none of this set's, and the generation is this
	// custodian's only by what a re-dealing made it (below). In every other
	// place, and of any other record of this policy or one before it, a
	// dealing that does not hold is refused here, as it always was.
	//
	// Dealt under a policy after this one, which this custodian does not
	// hold yet — the operator's next policy reaches the custodians one
	// after another, and the sentinel may hold it first —: of the set that
	// policy names, this custodian knows its own place alone, and holds the
	// dealing to that. The others are their own custodians' to hold to it,
	// and its threshold and number of places are the standby's to count
	// by. A custodian that refused the generation for a place its policy
	// does not know would have the standby step back from what as many as
	// the threshold hold; one that said nothing of it would leave the
	// standby nothing to step back by, as a sentinel that put a later
	// serial on a record might want. Its own place not its own, it refuses.
	c := rec.Custody
	var moved []int
	switch {
	case !known:
		set, verifiers = e.inForceWith()
		if i := int(e.me.Index) - 1; i >= len(set) || set[i].SigningKeyID != e.me.SigningKeyID {
			return nil, fmt.Errorf("generation %d is dealt to the set the re-dealing %.12s left in force, which this machine does not know, and the set in force for it does not have it in its place %d", rec.Generation, c.InForce, e.me.Index)
		}
		if err := p.dealtToPlace(set, int(e.me.Index)-1, c, doc, sid, verifiers); err != nil {
			return nil, fmt.Errorf("generation %d, dealt to the set the re-dealing %.12s left in force, which this machine does not know: %w", rec.Generation, c.InForce, err)
		}
	case c.PolicySerial > p.Serial:
		if err := p.dealtToPlace(set, int(e.me.Index)-1, c, doc, sid, verifiers); err != nil {
			return nil, fmt.Errorf("generation %d, dealt under policy serial %d, after this custodian's %d: %w", rec.Generation, c.PolicySerial, p.Serial, err)
		}
	default:
		if c.PolicySerial < p.Serial && c.InForce == "" {
			moved = movedIn(set, c)
		}
		if err := p.dealtToBut(set, moved, c, doc, sid, verifiers); err != nil {
			return nil, fmt.Errorf("generation %d: %w", rec.Generation, err)
		}
	}
	var made Made
	if e.cfg.Held != nil {
		var err error
		if made, err = e.cfg.Held.Redealt(rec.KeyID); err != nil {
			return nil, fmt.Errorf("generation %d: the shares re-dealings made this custodian: %w", rec.Generation, err)
		}
	}
	// A share of the generation by a re-dealing: one it holds checked, opened
	// now or not.
	redealt := len(made.Shares) > 0 || made.Unopened != nil
	if len(moved) > 0 {
		if !redealt {
			i := moved[0]
			return nil, fmt.Errorf("generation %d: %w", rec.Generation, found{fmt.Errorf("share %d is dealt to %s, under policy serial %d; this policy names %s in that place, and no re-dealing made this custodian a share of the generation",
				c.Custodians[i].Index, c.Custodians[i].Custodian, c.PolicySerial, set[i].SigningKeyID)})
		}
		// What the re-dealings made is released, and nothing of the
		// sentinel's dealing.
		set = nil
	}
	var (
		out      []kms.KeyMaterial
		envelope error
		// at is the machine the set has in this custodian's place.
		at string
	)
	if int(e.me.Index) <= len(set) {
		at = set[e.me.Index-1].SigningKeyID
	}
	// The record names, share by share, the custodians of the set and the
	// keys their shares went to: in its own place this custodian opens the
	// envelope with the key of its own it was dealt to.
	if at == e.me.SigningKeyID {
		share, err := openShare(e.cfg.Custodian.Keys, doc, e.me.Index)
		switch {
		case err == nil:
			out = append(out, shareMaterial(rec.KeyID, share, rec.Custody.Commitments))
		case errors.Is(err, sharekeys.ErrDestroyed) && redealt:
			// The key of the envelope went when a re-dealing's shares came in
			// force for this custodian (Keeper, replaced).
		case errors.As(err, new(found)):
			// A share that is not what its record says is reported.
			e.fault(rec, err)
			envelope = err
		default:
			// A key of its own it could not read or unseal: that says nothing
			// of the generation.
			envelope = fmt.Errorf("generation %d: %w", rec.Generation, err)
		}
	}
	for i := range made.Shares {
		out = append(out, shareMaterial(rec.KeyID, made.Shares[i], made.Of[i]))
	}
	if n := len(out) - kms.MaxSharesOfAKey; n > 0 {
		// The newest it holds go, as its opening names them (Keepers.Holdings):
		// a destination takes no more from one custodian. The sentinel's
		// sharing is the oldest, and each re-dealing's newer than the one
		// before it.
		for _, m := range out[:n] {
			clear(m.Plaintext)
		}
		out = out[n:]
	}
	switch {
	case len(out) > 0:
		if made.Unopened != nil {
			e.log.Warn("a share of this custodian's that a re-dealing made could not be opened; the others are released", slog.Uint64("generation", rec.Generation), slog.String("err", made.Unopened.Error()))
		}
		return out, nil
	case envelope != nil:
		return nil, envelope
	case made.Unopened != nil:
		// What it holds by a re-dealing it could not open now: that says
		// nothing of the generation.
		return nil, fmt.Errorf("generation %d: %w", rec.Generation, made.Unopened)
	}
	return nil, found{fmt.Errorf("this custodian holds no share of generation %d: the record deals place %d to %q, and no re-dealing has made it a share", rec.Generation, e.me.Index, at)}
}

// setIn is the set of custodians a record deals a generation to, by the
// re-dealing that left it in force — none for the policy's own —, with the
// verifiers of its machines' TEEs: as this custodian's keeper knows it
// (Holder.SetIn); under a policy with no reserve, the policy's own alone.
func (e *Executor) setIn(by string) ([]Custodian, CustodianVerifiers, bool) {
	if e.cfg.Held != nil {
		return e.cfg.Held.SetIn(by)
	}
	if by == "" {
		return e.cfg.Policy.Custody.Custodians, e.cfg.Custodian.Verifiers, true
	}
	return nil, nil, false
}

// inForceNow is the set of custodians in force for this custodian, as its
// log has it now: the machines of the set the last re-dealing that stands
// for it left, each in its place, as its keeper knows them once it has read
// the log on (Holder.InForce); under a policy with no reserve, the policy's
// own.
func (e *Executor) inForceNow() ([]Custodian, error) {
	if e.cfg.Held == nil {
		return e.cfg.Policy.Custody.Custodians, nil
	}
	events, err := e.cfg.Events()
	if err == nil {
		err = e.cfg.Held.ReadOn(events)
	}
	if err != nil {
		return nil, fmt.Errorf("failover: the set in force for this custodian, as its log has it now: %w", err)
	}
	set, _ := e.cfg.Held.InForce()
	return set, nil
}

// inForceWith is the set of custodians in force for this custodian with the
// verifiers of its machines' TEEs, as its keeper knows them once it has
// read the log on (Holder.InForce); under a policy with no reserve, the
// policy's own.
func (e *Executor) inForceWith() ([]Custodian, CustodianVerifiers) {
	if e.cfg.Held == nil {
		return e.cfg.Policy.Custody.Custodians, e.cfg.Custodian.Verifiers
	}
	return e.cfg.Held.InForce()
}

// setsNow is setIn once this custodian's keeper has read its log as it is
// now: what a record of the chain the standby continues is held to, as a
// record of the primary's is when a release is made from it.
func (e *Executor) setsNow() (SetResolver, error) {
	if e.cfg.Held != nil {
		events, err := e.cfg.Events()
		if err == nil {
			err = e.cfg.Held.ReadOn(events)
		}
		if err != nil {
			return nil, fmt.Errorf("failover: what this custodian holds, as its log has it now: %w", err)
		}
	}
	return e.setIn, nil
}

// shareMaterial is a share of a genome key as a token carries it, with the
// commitments of its sharing.
func shareMaterial(keyID string, share keyshare.Share, of keyshare.Commitments) kms.KeyMaterial {
	return kms.KeyMaterial{
		KeyID: ids.KeyID(keyID), Purpose: krt.PurposeSealingShare, Plaintext: share.Bytes(),
		Share: &krt.Share{Scheme: keyshare.Scheme, Index: share.Index, Commitments: of},
	}
}

// fault puts a share that does not check on this custodian's record —
// once: a fault its log holds of that share for the same reason, which
// its keeper found at a pass (Keeper.Tend), is the one found here, and is
// not recorded a second time. It is said in the log either way.
func (e *Executor) fault(rec sentinel.SealRecord, reason error) {
	fault := custodyFaultPayload{
		PolicySerial: e.cfg.Policy.Serial, Sentinel: e.from.ID, Turn: e.turnOf(), Index: e.me.Index, Generation: rec.Generation, KeyID: ids.KeyID(rec.KeyID),
		Sharing: rec.Custody.Commitments.ID(), Reason: reason.Error(), FoundAt: e.cfg.Clock.Now().UTC(),
	}
	// A log that cannot be read does not say the fault is on it: it is
	// recorded, once more at worst, rather than not at all.
	on, err := e.faultOnRecord(fault)
	if err != nil {
		e.log.Error("this custodian's log could not be read for the faults on it", slog.String("err", err.Error()))
	}
	if !on {
		raw, err := json.Marshal(fault)
		if err == nil {
			_, err = e.cfg.Audit.Emit(audit_event.KindCustodyFault, raw, "", "", "")
		}
		if err != nil {
			e.log.Error("a custody fault could not be recorded", slog.String("err", err.Error()))
		}
	}
	e.log.Error("this custodian's share does not check", slog.Uint64("generation", rec.Generation), slog.String("reason", reason.Error()))
}

// faultOnRecord says whether this custodian's log holds that fault, as its
// keeper holds one fault of a generation to another (Keeper.faulted): of
// the same sentinel's dealing of the same genome key, for the same reason —
// as far as a word carries a reason, which is how far a keeper records
// one. A fault of another key, of another sentinel's chain or for another
// reason is another fault, and is recorded.
func (e *Executor) faultOnRecord(fault custodyFaultPayload) (bool, error) {
	events, err := e.cfg.Events()
	if err != nil {
		return false, err
	}
	for _, ev := range events {
		if ev.Kind != audit_event.KindCustodyFault {
			continue
		}
		var p custodyFaultPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			continue
		}
		if p.Sentinel == fault.Sentinel && p.KeyID == fault.KeyID && bounded(p.Reason) == bounded(fault.Reason) {
			return true, nil
		}
	}
	return false, nil
}

// catchUp returns the verified chain of this custodian's copy of the
// outbox, brought to generation from the standby's when the copy does not
// reach it: the seal records it lacks, up to that generation when the
// copy is behind and down to it when the copy has lost its oldest
// records, and that generation's shares. Each record is held to the
// sentinel's key, to the generation it is given as and to the record
// beside it in the custodian's own chain — the one before it names its
// parent, the one after it names it as its parent — and the shares to
// their record, before it is taken in; the checks of vouch are held over
// all of it afterwards. A file of the copy that does not verify — it
// never was the sentinel's — gives way to the standby's that does.
//
// What goes into the copy is the sentinel's by all the policy holds a
// record to (take): where the policy pins the primary's chip, a record
// goes in only under it, at a measurement the policy pins, and only when
// every record the standby gave before it on that way went in, so that
// the copy is one chain at every moment; the shares go in with their
// record. A record under the sentinel's key alone — whoever holds the key
// outside the primary can make one — does not stand in the copy in the
// place of the sentinel's. One that does not go in is held to the checks
// of the handshake as any record is: the generation's own, not under the
// chip, is refused as it was. inCopy says whether the generation's record
// is in the copy; vouch vouches only for one that is.
//
// One thing here is a finding (found): a record that is the sentinel's,
// of the generation asked for, and not of the chain this custodian holds.
// The rest is what could not be had: the way to the standby's copy is not
// attested, and bytes that came by it and are not the sentinel's say
// nothing of the generation.
func (e *Executor) catchUp(ctx context.Context, generation uint64) (chain []sentinel.SealRecord, inCopy bool, err error) {
	pub := e.from.Key
	chain, _, err = sentinel.ReadChain(e.cfg.Outbox, pub)
	if err != nil {
		return nil, false, err
	}
	// take puts a record the standby gave, held as a link of the chain,
	// into the copy, and says whether it went in.
	taking := true
	inCopy = true
	take := func(raw []byte, r sentinel.SealRecord) (bool, error) {
		if !taking {
			return false, nil
		}
		if held, err := e.underTheChip(r); !held {
			taking = false
			if err != nil {
				e.log.Warn("a seal record the standby gave could not be held to the primary's chip; it does not go into this custodian's copy of the outbox",
					slog.Uint64("generation", r.Generation), slog.String("err", err.Error()))
			} else {
				e.log.Warn("a seal record the standby gave is not under the primary's chip; it does not go into this custodian's copy of the outbox",
					slog.Uint64("generation", r.Generation))
			}
			return false, nil
		}
		return true, e.adopt(sentinel.RecordName(r.Generation), raw, e.recordOf(pub, r.Generation))
	}
	// A copy that has lost its oldest records begins after the generation
	// the standby names. The records before its first come newest first,
	// so that the copy is one chain at every moment.
	for len(chain) > 0 && generation < chain[0].Generation {
		g := chain[0].Generation - 1
		raw, err := e.fromStandby(ctx, sentinel.RecordName(g), sentinel.MaxPublicFileBytes(sentinel.RecordName(g)))
		if err != nil {
			return nil, false, fmt.Errorf("this custodian's copy of the outbox begins after generation %d, and the standby gave no record of generation %d: %w", generation, g, err)
		}
		r, err := sentinel.ParseRecord(raw, pub)
		taken := false
		switch {
		case err != nil:
		case r.Generation != g:
			err = fmt.Errorf("it says generation %d", r.Generation)
		case chain[0].ParentBundleSHA256 != r.BundleSHA256:
			err = found{fmt.Errorf("generation %d of this custodian's chain does not name it as its parent", chain[0].Generation)}
		default:
			taken, err = take(raw, r)
		}
		if err != nil {
			return nil, false, fmt.Errorf("the standby's record of generation %d: %w", g, err)
		}
		chain = append([]sentinel.SealRecord{r}, chain...)
		inCopy = taken
		if taken {
			e.log.Info("this custodian's copy of the outbox had lost its oldest records; a seal record came from the standby", slog.Uint64("generation", g))
		}
	}
	next := uint64(0)
	if len(chain) > 0 {
		next = chain[len(chain)-1].Generation + 1
	}
	var rec sentinel.SealRecord
	for _, r := range chain {
		if r.Generation == generation {
			rec = r
		}
	}
	for g := next; g <= generation; g++ {
		raw, err := e.fromStandby(ctx, sentinel.RecordName(g), sentinel.MaxPublicFileBytes(sentinel.RecordName(g)))
		if err != nil {
			return nil, false, fmt.Errorf("this custodian's copy of the outbox ends before generation %d, and the standby gave no record of generation %d: %w", generation, g, err)
		}
		r, err := sentinel.ParseRecord(raw, pub)
		taken := false
		switch {
		case err != nil:
		case r.Generation != g:
			err = fmt.Errorf("it says generation %d", r.Generation)
		case len(chain) > 0 && r.ParentBundleSHA256 != chain[len(chain)-1].BundleSHA256:
			err = found{fmt.Errorf("it does not follow generation %d of this custodian's chain", chain[len(chain)-1].Generation)}
		default:
			taken, err = take(raw, r)
		}
		if err != nil {
			return nil, false, fmt.Errorf("the standby's record of generation %d: %w", g, err)
		}
		rec, chain, inCopy = r, append(chain, r), taken
		if taken {
			e.log.Info("this custodian's copy of the outbox was behind; a seal record came from the standby", slog.Uint64("generation", g))
		}
	}
	if rec.Custody == nil {
		return chain, inCopy, nil // vouch says what is wrong with it
	}
	sharesOf := func(have []byte) bool {
		_, err := sentinel.CheckSharesBytes(rec, have)
		return err == nil
	}
	// Its own copy's file, when it is the one the record names. A copy that
	// holds another file under that name — an envelope put in the place of
	// one, which whoever carries the copy can do — holds none of the
	// sentinel's: the file the record names is taken from the standby, as
	// for a copy that is behind, and put in its place.
	have, haveErr := sentinel.ReadPublicFile(e.cfg.Outbox, sentinel.SharesName(generation))
	if haveErr == nil && sharesOf(have) {
		return chain, inCopy, nil
	}
	raw, err := e.fromStandby(ctx, sentinel.SharesName(generation), sentinel.MaxSharesFileBytes(rec.Custody))
	if err == nil {
		_, err = sentinel.CheckSharesBytes(rec, raw)
	}
	if err == nil && inCopy {
		err = e.adopt(sentinel.SharesName(generation), raw, sharesOf)
	}
	if err != nil {
		return nil, false, fmt.Errorf("the standby's shares of generation %d: %w", generation, err)
	}
	switch {
	case !inCopy:
	case haveErr == nil:
		e.log.Warn("this custodian's copy of the outbox held another shares file than the one its record names; the one it names came from the standby",
			slog.Uint64("generation", generation), slog.String("held_sha256", sentinel.SharesDigest(have)), slog.String("named_sha256", rec.Custody.SharesSHA256))
	default:
		e.log.Info("this custodian's copy of the outbox was behind; the shares came from the standby", slog.Uint64("generation", generation))
	}
	return chain, inCopy, nil
}

// fromStandby is a file of the standby's copy of the outbox, as it gives
// it, of at most limit bytes. That it gives none is its doing
// (kms.DestinationError).
func (e *Executor) fromStandby(ctx context.Context, name string, limit int64) ([]byte, error) {
	raw, err := e.cfg.Standby.FetchOutboxFile(ctx, e.to.Endpoint, name, limit)
	if err != nil {
		return nil, &kms.DestinationError{Err: err}
	}
	return raw, nil
}

// underTheChip says whether a record or a word of the sentinel's is under
// the primary's chip at a measurement the policy pins: so it is of every
// one under a policy that pins no chip. An error, and false, when the
// chip's maker did not answer: that is not found out.
func (e *Executor) underTheChip(rec attestedRecord) (bool, error) {
	if !e.from.Pinned {
		return true, nil
	}
	m, err := rec.Attested(e.cfg.Primary)
	switch {
	case errors.Is(err, tee.ErrUnreachable):
		return false, err
	case err != nil:
		return false, nil
	}
	return e.from.Allows(m), nil
}

// recordOf says whether a file is the sentinel's seal record of that
// generation: under its key, of that number and under the primary's chip
// as the policy pins it (underTheChip). One the chip's maker did not
// answer for may be the sentinel's, and is counted so: what may be the
// sentinel's is not put out.
func (e *Executor) recordOf(pub crypto.SuitePublicKey, generation uint64) func([]byte) bool {
	return func(have []byte) bool {
		r, err := sentinel.ParseRecord(have, pub)
		if err != nil || r.Generation != generation {
			return false
		}
		held, err := e.underTheChip(r)
		return held || err != nil
	}
}

// adopt takes a record or a shares file that came from the standby, and
// was held to what it must be, into this custodian's copy of the outbox.
// A file of that name that is there already and is not what valid holds
// such a file to — it does not verify — is replaced: it never was the
// sentinel's. One that is valid and differs stays, and is reported: the
// sentinel writes a record once.
func (e *Executor) adopt(name string, raw []byte, valid func(have []byte) bool) error {
	err := sentinel.AdoptPublicFile(e.cfg.Outbox, name, raw)
	if err == nil {
		return nil
	}
	have, rerr := sentinel.ReadPublicFile(e.cfg.Outbox, name)
	if rerr != nil || valid(have) {
		return err
	}
	e.log.Warn("a file of this custodian's copy of the outbox did not verify; the standby's takes its place", slog.String("file", name))
	return sentinel.ReplacePublicFile(e.cfg.Outbox, name, raw)
}

// lastWord is the sentinel's last word as this custodian knows it: the
// last generation it names and when it was said. It starts from the word
// the custodian's own trigger fired on — what its own copy of the outbox
// holds — and moves to a later one the standby holds: one of those the
// standby named in this handshake, under its chip's quote (named). The
// custodian takes each word named, that file and no other, and holds it as
// it holds the words of its own copy: under the sentinel's key, on the
// arming the policy names when it names one and, when the policy pins the
// primary, under its chip. A word that passes, and is later than the
// custodian's own, is the sentinel's last: a copy of the outbox that is
// behind saw the sentinel fall silent at an earlier word than its last,
// what was sealed between the two is the sentinel's, and the later word
// says so. A word that does not pass does not count, as it would not in
// the custodian's own copy.
//
// What the standby named and the custodian could not have is an error,
// and no finding (decision 6): the standby did not give the file, what
// came is another, or the maker of the primary's chip did not answer for
// the report on the word. The custodian then does not go by its own,
// earlier word — a later one may stand, the standby's chip says so — and
// refuses nothing for it: it comes again. Whoever stands between a
// custodian and the standby can keep the word from it, and can so delay a
// failover; it cannot turn one back to an older generation. A standby that
// names no later word changes nothing.
//
// A later heartbeat that says the sentinel was stopped by its operator is
// a word that there is no failover, and stands the custodian down as its
// own watch would (standsDown) — unless a report of a compromise is the
// last word beside it.
func (e *Executor) lastWord(ctx context.Context, t Trigger, named []kms.OutboxWord) (*sentinel.Link, time.Time, error) {
	pub := e.from.Key
	last, at := t.reportedLast(), t.At
	if t.Compromise != nil {
		// The custodian's own word is the sentinel's report of a compromise:
		// the sentinel seals nothing after it.
		return last, at, nil
	}
	// counts says whether a word of the sentinel's is one this policy
	// counts: on the arming it names and under the chip it pins. An error
	// when the chip's maker did not answer: that is not found out.
	counts := func(rec attestedRecord, arming string) (bool, error) {
		if e.from.CountsArming(arming) != nil {
			return false, nil
		}
		return e.underTheChip(rec)
	}
	// The heartbeat first and the report of a compromise after it, in
	// whatever order the standby named them: a report is the sentinel's
	// last word whatever heartbeat stands beside it.
	var (
		later    *sentinel.Heartbeat // a later heartbeat that counts
		reported bool                // a later report of a compromise that counts
	)
	for _, name := range []string{sentinel.HeartbeatFile, sentinel.CompromiseFile} {
		for _, w := range named {
			if w.Name != name {
				continue
			}
			raw, err := e.cfg.Standby.FetchOutboxWord(ctx, e.to.Endpoint, w)
			if err != nil {
				return nil, time.Time{}, fmt.Errorf("the standby holds a word of the sentinel's (%s, sha256 %s), and it could not be read there: %w", w.Name, w.SHA256, &kms.DestinationError{Err: err})
			}
			var (
				said    *sentinel.Link
				when    time.Time
				rec     attestedRecord
				arming  string
				earlier bool
				heard   sentinel.Heartbeat
			)
			if name == sentinel.HeartbeatFile {
				h, err := sentinel.ParseHeartbeat(raw, pub)
				if err != nil {
					continue
				}
				said, when, rec, arming, heard = h.Last, h.At, h, h.Arming, h
				earlier = t.Heartbeat != nil && h.Seq <= t.Heartbeat.Seq
			} else {
				c, err := sentinel.ParseCompromise(raw, pub)
				if err != nil {
					continue
				}
				said, when, rec, arming = c.Last, c.DetectedAt, c, c.Arming
			}
			if said == nil || earlier {
				continue
			}
			ok, err := counts(rec, arming)
			if err != nil {
				return nil, time.Time{}, fmt.Errorf("the standby holds a word of the sentinel's (%s, sha256 %s), and the report of the primary's chip on it could not be verified: %w", w.Name, w.SHA256, err)
			}
			switch {
			case ok && name == sentinel.HeartbeatFile:
				last, at, later = said, when, &heard
			case ok:
				last, at, reported = said, when, true
			}
		}
	}
	switch {
	case reported:
		e.stoppedFrom = time.Time{}
	case later != nil:
		if err := e.standsDown(t, *later); err != nil {
			return nil, time.Time{}, err
		}
	}
	return last, at, nil
}

// standsDown says whether a later heartbeat the standby names, h, stands
// this custodian down: one that says the sentinel was stopped by its
// operator is a word that there is no failover, and the custodian stands
// down on it as its own watch would (Watcher). Under a policy whose
// stopped_grace_seconds is 0, for as long as the standby names it; under a
// grace, until the grace has passed since this executor first learned of
// the stop — one run of stopped words, which a later word that is not
// stopped ends —, and then the stop is overdue and the word is the last. A
// custodian whose own trigger is the stop overdue has counted the grace
// already. A sentinel of a ring that halted by itself — its custodians not
// heard, or the ring moved on — stands nothing down (ADR 0045, decision
// 5), and neither does one halted under the operator's stop list, which
// speaks on (decision 3): only the operator's stop of the sentinel's
// process does (sentinel.Heartbeat.ProcessStopped). Standing down is an
// error and no finding: nothing is refused, and the custodian comes again.
func (e *Executor) standsDown(t Trigger, h sentinel.Heartbeat) error {
	if !h.ProcessStopped() {
		e.stoppedFrom = time.Time{}
		return nil
	}
	if t.Kind == TriggerStoppedOverdue {
		return nil
	}
	grace := time.Duration(e.cfg.Policy.Triggers.StoppedGraceSeconds) * time.Second
	if grace <= 0 {
		return fmt.Errorf("the sentinel's last word, as the standby names it (heartbeat %d), is that it was stopped by its operator, and the policy honours a stop for as long as it stands: this custodian stands down, as its own watch would", h.Seq)
	}
	now := e.cfg.Clock.Now()
	if e.stoppedFrom.IsZero() {
		e.stoppedFrom = now
	}
	if left := grace - now.Sub(e.stoppedFrom); left > 0 {
		return fmt.Errorf("the sentinel's last word, as the standby names it (heartbeat %d), is that it was stopped by its operator: this custodian is standing down for %s more, as its own watch would", h.Seq, left.Round(time.Second))
	}
	return nil
}

// genomeOf is the report of a generation this custodian vouched for.
func (e *Executor) genomeOf(v vouched) *GenomeReport {
	return &GenomeReport{
		Generation: v.rec.Generation, Bundle: v.rec.Bundle, BundleSHA256: v.rec.BundleSHA256, BundleBytes: v.rec.BundleBytes,
		KeyID: v.rec.KeyID, PayloadSHA256: v.rec.PayloadSHA256, TreeSHA256: v.expected.TreeSHA256, SealedAt: v.rec.SealedAt,
	}
}
