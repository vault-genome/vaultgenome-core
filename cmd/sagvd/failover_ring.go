// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// ring is sagvd failover under a policy that names a fleet (ADR 0044, ADR
// 0045): this host is a custodian of the ring — or a machine of its
// reserve, until a re-dealing brings it into the set (ADR 0042, decision
// 8) —, and it goes from turn to turn for as long as it runs, each turn as
// its own log has the ring.
//
// In a turn it tends its shares of the turn's chain and of the turns
// before, and watches the turn's primary on its own copy of that primary's
// outbox. On a trigger it decides: it chooses the server the move goes to
// by its board, releases its share there and confirms the restore from
// that server's receipt. Then it gives that server's sentinel its word for
// the turn after, and records the move once the server goes on: the ring is
// in the turn after. A move the others carried out without it, it follows.
// A decision that ran out, or a server that did not go on, leaves the turn
// to be moved, and it watches on; an alarm it declined — under the
// operator's stop, while a closed decision binds it, with no server to go
// to — is decided anew once what it was declined for is over (over).
//
// The audit log is opened for each thing there is to record, and for a
// failover for as long as it is carried out: what this custodian waits for
// otherwise it waits for with the log closed, so that its keepers can give
// their words. It ends on a signal (failoverExitRestored), or on a failure.
func (r *failoverRun) ring(ctx context.Context, inReserve bool) (int, error) {
	if err := r.ringStands(); err != nil {
		return failoverExitFailed, err
	}
	host, err := startRing(ctx, r.cfg, r.clock, r.mat, r.pol, *r.custodianKeys, inReserve, r.poll, r.logger)
	switch {
	case err != nil && ctx.Err() != nil:
		return failoverExitRestored, printFailover(failoverOutput{Report: failover.Report{Status: "stopped", PolicySerial: r.pol.Serial}}, r.reportPath)
	case err != nil:
		return failoverExitFailed, err
	}
	defer host.Close()
	r.host = host
	r.logger.Info("the custodian of the ring answers for its word and gives its board", slog.String("address", host.Addr()),
		slog.String("word", sentinel.WordPath), slog.String("board", failover.BoardPath))
	return r.turns(ctx, host)
}

// turns is the custodian of the ring on its host, from turn to turn (ring):
// each turn as its own log has the ring, read once no other act on the log
// holds it (custodianHost.ringNow).
//
// The watch of a turn is one, from the custodian's coming into the turn to
// the end of it, whatever is decided or declined in between: the primary's
// silence is counted from the last word this custodian heard of it. Made
// anew after every decision, as it was first built, it counted the silence
// from the start each time, and a custodian on machines came to the
// decision that was open to it up to a heartbeat's timeout and a round of
// its board late.
func (r *failoverRun) turns(ctx context.Context, host *custodianHost) (int, error) {
	var (
		watcher *failover.Watcher
		of      uint64 // the turn it is the watch of
		back    comesBack
	)
	for {
		if ctx.Err() != nil {
			return failoverExitRestored, printFailover(failoverOutput{Report: failover.Report{Status: "stopped", PolicySerial: r.pol.Serial}}, r.reportPath)
		}
		pr, err := host.ringNow(ctx, r.poll)
		switch {
		case err != nil && ctx.Err() != nil:
			continue
		case err != nil:
			return failoverExitFailed, err
		}
		ring, gone := *pr.Ring, false
		if pr.Open != nil && pr.Released != nil {
			// The restore of this custodian's decision is confirmed: the move
			// is under way, and is gone on with — unless that restore is gone
			// from the server, and the decision is to be carried out again.
			var e *ended
			if gone, e = r.moveOn(ctx, ring, *pr.Open, *pr.Released, &back); e != nil {
				return e.code, e.err
			}
			if !gone {
				continue
			}
		}
		if err := host.tendTurn(ring); err != nil {
			return failoverExitFailed, err
		}
		if watcher == nil || of != ring.Turn {
			if watcher, err = r.watchOf(ring); err != nil {
				return failoverExitFailed, err
			}
			of = ring.Turn
		}
		sid, err := ringSentinel(r.pol, ring.Primary)
		if err != nil {
			return failoverExitFailed, err
		}
		var (
			out failoverOutput
			e   *ended
		)
		if gone {
			out, e = r.carryOutAgain(ctx, watcher)
		} else {
			out, e = r.decide(ctx, watcher, pr.Open, sid, func(ctx context.Context, w *failover.Watcher) (*failover.Trigger, bool, error) {
				return r.watchAndLook(ctx, w, func() bool {
					f, _, err := r.pol.FindRingFollowing(ring, host.fleetCopy, host.setIn, host.tookBy, host.ring.anchors)
					return err == nil && f != nil
				})
			})
		}
		if e != nil {
			return e.code, e.err
		}
		switch rep := out.Report; rep.Status {
		case failover.StatusNotCompleted:
			// A decision closed before its life ran out — the move came to
			// nothing on the server it went to, or the operator's stop came —
			// leaves the alarm standing, and it is decided on at once.
			if d := rep.Decision; d != nil && r.clock.Now().Before(d.DecidedAt.Add(r.pol.Custody.DecisionLife())) {
				continue
			}
			// A decision of this custodian's ran out its life with no restore
			// confirmed, or what it would have followed was not there: the turn
			// is still to be moved. It tends its shares, brings what it knows
			// of the others up to date, and watches again (ADR 0042, decision
			// 5; custodianHost.between).
			if rep.Error != "" {
				r.logger.Warn("the move of the turn was not completed; this custodian tends its shares and watches again", slog.Uint64("turn", ring.Turn), slog.String("why", logSafe(rep.Error)))
			}
			if err := host.tendTurn(ring); err != nil {
				return failoverExitFailed, err
			}
			if err := host.between(ctx, r.poll); err != nil && ctx.Err() == nil {
				r.logger.Warn("between its decisions this custodian could not bring all it knows of the others up to date; it watches again", slog.String("err", err.Error()))
			}
		case failover.StatusDeclined:
			watcher.Declined(rep.Trigger.Kind, r.over(*rep.Decision, out.StopSerial))
		}
		// Restored: the move is under way, and the log says so at the next
		// look. Followed: the ring is in the turn after.
	}
}

// watchOf is this custodian's watch of the turn the ring is in, on its own
// copy of the outbox of the turn's primary: it goes on from the last word
// of that primary the custodian counted, which it keeps beside its log
// (failover.Watcher.Keep). What it holds is what the console tells of.
func (r *failoverRun) watchOf(ring failover.Ring) (*failover.Watcher, error) {
	w, err := failover.NewRingWatcher(r.pol, ring, r.host.fleetCopy(ring.Primary, ring.Turn), r.clock.Now, r.host.ring.anchors)
	if err != nil {
		return nil, err
	}
	if err := w.Keep(r.lastWord, r.logger); err != nil {
		return nil, err
	}
	r.host.ring.watch.Store(w)
	return w, nil
}

// over says whether what d declined an alarm for is over, so that the
// alarm, if it stands, is decided anew (failover.Watcher.Declined). d was
// taken under the operator's stop list of serial list. Whatever it was
// declined for, it is decided anew once another list is in force: its
// record names what holds under that one. Under the same list a trigger not
// acted on under the stop is not decided again (ADR 0045, decision 3); one
// declined while a closed decision binds this custodian is, once that
// decision's life has run out (ADR 0044, decision 5); and one with no server
// to go to, or with a policy that does not stand, is once the policy stands
// and this custodian's order has a server in it, looked for as often as its
// board asks the fleet. So an alarm that stands is on the record once for
// each thing it was declined for, and is decided on within a poll of the end
// of it.
func (r *failoverRun) over(d failover.DecisionReport, list uint64) func() bool {
	if d.StopSerial != 0 {
		list = d.StopSerial
	}
	looks := d.DecidedAt.Add(r.host.ring.every)
	return func() bool {
		in, err := r.host.stops()
		now := r.clock.Now()
		switch {
		case err != nil:
			// Nothing is decided on a list that cannot be read.
			return false
		case in.Serial != list:
			return true
		case d.StopSerial != 0:
			return false
		case !d.BoundUntil.IsZero():
			return !now.Before(d.BoundUntil)
		}
		board := r.host.ring.boardNow()
		if now.Before(looks) || board == nil || r.pol.ActiveAt(now) != nil {
			return false
		}
		order, err := board.Order()
		if err != nil {
			// Its log is held by an act on it: asked again at the next poll.
			return false
		}
		looks = now.Add(r.host.ring.every)
		return len(order.Ranked) > 0
	}
}

// presentedBy are the certificates a custodian of the ring presents: the one
// it answers under, and the one it comes to the fleet's servers with.
func presentedBy(cfg Config) []failover.Presented {
	var out []failover.Presented
	if t := cfg.CrossCloud.Custody.TLS; t.Enabled {
		out = append(out, failover.Presented{Setting: "crosscloud.custody.tls.server_cert", File: t.ServerCert})
	}
	if t := cfg.CrossCloud.TransportTLS; t.Enabled {
		out = append(out, failover.Presented{Setting: "crosscloud.transport_tls.client_cert", File: t.ClientCert})
	}
	return out
}

// ringStands checks, on the audit log as it stands, that the policy may
// run: it stands, no certificate this custodian presents ends before it
// (presentedBy), and this host's log does not show it under a policy
// newer than this one (failover.ReadProgress); and puts the start under it
// on that log (failover.Policy.StartedUnder). Unlike a policy that names one
// standby, a ring's is never spent: each turn has its move, and a move under
// way is gone on with.
func (r *failoverRun) ringStands() error {
	if err := r.pol.ActiveAt(r.clock.Now()); err != nil {
		return err
	}
	if err := r.pol.CheckPresented(presentedBy(r.cfg)...); err != nil {
		return err
	}
	xcc, err := openCrossCloudMaterials(r.cfg, r.clock, r.mat.crossCloud)
	if err != nil {
		return err
	}
	defer func() { _ = xcc.Close() }()
	events, err := xcc.AuditChain.Events()
	if err != nil {
		return err
	}
	if _, err := failover.ReadProgress(r.pol, events); err != nil {
		return err
	}
	return r.pol.StartedUnder(events, xcc.AuditEmitter, r.clock.Now())
}

// ringSentinel is the ID of the sentinel of a fleet server, as the policy
// names it: the sentinel a turn's report names, when that server is the
// turn's primary.
func ringSentinel(p failover.Policy, server uint32) (string, error) {
	s, ok := p.FleetServer(server)
	if !ok {
		return "", fmt.Errorf("failover: policy serial %d names no fleet server of index %d", p.Serial, server)
	}
	_, id := s.SentinelKey()
	return id, nil
}

// moveOn goes on with the move of the turn ring is in, once the restore on
// the server this custodian's decision went to is confirmed (ADR 0044,
// decision 2): it gives that server's sentinel its word for the turn after
// (custodianHost.tendAfter), tending beside, and at every poll looks
// outside its log for the first record of that turn in its copy of the
// server's outbox (failover.Policy.FindRingContinuation). It opens the log
// to record what it found, and to close the decision once its life has run
// out with the server not gone on (failover.Executor.ContinueOnce) — the
// turn is then still to be moved. Stopped meanwhile, it leaves the decision
// open on its log, and the next start goes on with it. It returns how the
// run ends, or nil once the log has moved on.
//
// Beside it the server is asked whether that restore stands (watchRestore),
// and it returns, gone, once it does not: the server had it under decisions
// that ended before this custodian's, or lost it, and the decision is
// carried out again (failover.Executor.CarryOutAgain). A server that went on
// tells of the restore still, so that one whose record is only not in this
// custodian's copy yet is waited for.
func (r *failoverRun) moveOn(ctx context.Context, ring failover.Ring, open failover.OpenDecision, released failover.Released, back *comesBack) (gone bool, e *ended) {
	host := r.host
	sid, err := ringSentinel(r.pol, open.Server)
	if err != nil {
		return false, &ended{failoverExitFailed, err}
	}
	_, verifier, err := r.pol.FleetVerifiers(open.Server, host.ring.anchors)
	if err != nil {
		return false, &ended{failoverExitFailed, err}
	}
	if err := host.tendAfter(ring, open.Server); err != nil {
		return false, &ended{failoverExitFailed, err}
	}
	stop := host.tendBeside(ctx, r.poll, r.logger)
	defer stop()
	outbox, closes := host.fleetCopy(open.Server, ring.Turn+1), open.Closes(r.pol)
	log := r.logger.With(slog.Uint64("turn", ring.Turn), slog.Uint64("server", uint64(open.Server)), slog.String("decision_id", string(open.DecisionID)))
	log.Info("the move of the turn is under way: this custodian gives the server it went to its word for the turn after, and waits for it to go on",
		slog.Uint64("generation", released.Generation), slog.Time("closes", closes))
	report := func(rep failover.Report, out failoverOutput) error {
		rep.PolicySerial, rep.PolicySHA256, rep.Sentinel = r.pol.Serial, hex.EncodeToString(r.pol.Digest()), sid
		out.Report = rep
		return printFailover(out, r.reportPath)
	}
	lost, unwatch := r.watchRestore(ctx, open, released, back, log)
	defer unwatch()
	said := ""
	for {
		c, aside, err := r.pol.FindRingContinuation(outbox, ring.Turn, open.Server, released, host.setIn, verifier)
		switch {
		case err != nil && err.Error() != said:
			said = err.Error()
			log.Warn("whether the server went on could not be found out; this custodian looks again", slog.String("err", said))
		case aside != nil && aside.Reason != said:
			said = aside.Reason
			log.Warn("a record in the server's outbox does not continue the chain", slog.String("file", aside.File), slog.String("reason", aside.Reason))
		}
		if c != nil || !r.clock.Now().Before(closes) {
			var (
				cr      failover.ContinuationReport
				done    bool
				stepErr error
			)
			out, err := r.afterTheFailover(func(ex *failover.Executor) error {
				cr, done, _, stepErr = ex.ContinueOnce(released)
				return nil
			})
			switch {
			case err != nil:
				return false, &ended{failoverExitFailed, err}
			case errors.Is(stepErr, failover.ErrDidNotGoOn):
				log.Warn("the server the move went to did not go on within the life of the decision: the decision is closed, and the turn is still to be moved")
				if err := report(failover.Report{Status: failover.StatusNotCompleted, Error: stepErr.Error()}, out); err != nil {
					return false, &ended{failoverExitFailed, err}
				}
				return false, nil
			case stepErr != nil:
				return false, &ended{failoverExitFailed, stepErr}
			case done:
				log.Info("the move of the turn is done: the server went on, and the ring is in the turn after", slog.Uint64("generation", cr.Generation))
				rep := failover.Report{Status: failover.StatusRestored, Decision: &failover.DecisionReport{Decision: failover.DecisionFailover, DecisionID: released.DecisionID},
					Genome: &failover.GenomeReport{Generation: released.Generation, BundleSHA256: released.BundleSHA256}, Continued: &cr}
				if err := report(rep, out); err != nil {
					return false, &ended{failoverExitFailed, err}
				}
				return false, nil
			}
		}
		if gone {
			back.comes(open.DecisionID, r.clock.Now(), r.poll)
			log.Warn("the restore this custodian confirmed is gone from the server the move went to, which has not gone on: the decision is carried out again", slog.Time("restored_at", released.RestoredAt))
			return true, nil
		}
		select {
		case <-ctx.Done():
			if err := report(failover.Report{Status: "stopped", Error: "stopped while the move of this custodian's decision is under way: the next start goes on with it"}, failoverOutput{}); err != nil {
				return false, &ended{failoverExitFailed, err}
			}
			return false, &ended{failoverExitRestored, nil}
		case <-lost:
			// Its copy of the server's outbox is looked at once more: the
			// server may have gone on in the meantime.
			gone, lost = true, nil
		case <-time.After(r.poll):
		}
	}
}

// watchRestore asks the server the move of open went to, at every poll,
// whether the restore this custodian confirmed there is gone
// (kms.HTTPTransport.RestoreGone), each time for no longer than the policy
// has a server answer in, and closes lost once it is; back says from when
// the custodian may come to the server again. An answer that does not say
// it, and none, leaves the question for the next poll. The caller ends the
// watch with the function it returns.
func (r *failoverRun) watchRestore(ctx context.Context, open failover.OpenDecision, released failover.Released, back *comesBack, log *slog.Logger) (lost <-chan struct{}, end func()) {
	ctx, cancel := context.WithCancel(ctx)
	server, _ := r.pol.FleetServer(open.Server)
	after := back.after(open.DecisionID)
	found, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		said := ""
		for {
			if !r.clock.Now().Before(after) {
				asking, stop := context.WithTimeout(ctx, r.pol.Fleet.Rule.Answer())
				gone, err := r.host.ring.transport.RestoreGone(asking, server.Endpoint, released.KeyID, released.RestoredAt)
				stop()
				switch {
				case ctx.Err() != nil:
					return
				case err != nil && err.Error() != said:
					said = err.Error()
					log.Warn("the server the move went to did not say whether its restore stands; it is asked again", slog.String("err", said))
				case gone:
					close(found)
					return
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(r.poll):
			}
		}
	}()
	return found, func() { cancel(); <-done }
}

// comesBack paces how a custodian comes back to a server whose confirmed
// restore it finds gone (moveOn): at once the first time under a decision,
// and after that no sooner than twice as long as the time before, up to
// thirty seconds. What says that the restore is gone is not attested, and
// each time the custodian's share is released again and what it confirms is
// put on its log.
type comesBack struct {
	under ids.DecisionID
	wait  time.Duration
	next  time.Time
}

// after is from when the custodian, its decision open, may come back.
func (b *comesBack) after(decision ids.DecisionID) time.Time {
	if b.under != decision {
		return time.Time{}
	}
	return b.next
}

// comes notes that it does.
func (b *comesBack) comes(decision ids.DecisionID, now time.Time, poll time.Duration) {
	if b.under != decision {
		*b = comesBack{under: decision, wait: poll}
	}
	b.next, b.wait = now.Add(b.wait), min(2*b.wait, 30*time.Second)
}

// startRing is a custodian of the ring as its host starts (ADR 0044): the
// host, and its side of the ring (openRing). A custodian the policy names
// takes its place at once — its board and its copier ask the fleet from it
// (seat) —, keeps the turn the ring is in by its log (tendTurn), is a member
// of the re-dealings of its set, and answers at its listener. A machine of
// the reserve waits until a re-dealing brings it into the set, and then
// does the same in the place it was given (startReserve). Its console, where
// it has one, answers before either (openConsole).
func startRing(ctx context.Context, cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy, keys failover.CustodianKeys, inReserve bool, poll time.Duration, logger *slog.Logger) (*custodianHost, error) {
	h, err := newCustodianHost(cfg, clock, mat, pol, keys, logger)
	if err != nil {
		return nil, err
	}
	if err := h.openRing(poll); err != nil {
		return nil, err
	}
	come := func() error { return h.come(ctx, poll) }
	steps := []func() error{h.openConsole, come, h.redeal, h.listen}
	if inReserve {
		steps = []func() error{h.openConsole, func() error { return startReserve(ctx, h, poll, come) }}
	}
	for _, step := range steps {
		if err := step(); err != nil {
			h.ring.close()
			return nil, err
		}
	}
	return h, nil
}
