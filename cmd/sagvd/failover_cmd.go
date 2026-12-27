// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/internal/vault/trust"
)

// Exit codes of sagvd failover.
const (
	failoverExitRestored = 0 // restored and confirmed, or stopped by a signal
	failoverExitFailed   = 1
	failoverExitDeclined = 3 // a trigger the policy gave it nothing to do about: before a failover, or on the standby after it
)

// runFailoverCmd carries out the operator's failover policy (ADR 0012). It
// watches the primary's outbox; when a trigger the policy names fires, it
// chooses the last trustworthy genome, records the decision, releases the
// genome's escrowed key to the standby the policy names — through the
// ordinary attested release, under the operator stop — and confirms the
// standby's restore and gate from its TEE-signed receipt.
//
// Under a policy that names the standby's own sentinel it then goes on
// (ADR 0041): it records the generation with which the standby continues
// the chain (CHAIN_CONTINUED), and watches the standby as it watched the
// primary. A trigger there is declined on the record — one serial performs
// one failover — and ends the run. Started again after the failover, it
// reads from the audit log how far it got and goes on from there.
//
// A custodian (ADR 0042) waits for the standby's receipt for as long as
// its decision is open, which the policy says (decision 5). A decision
// that runs out with no restore confirmed is closed on its record, and
// the custodian tends its shares and watches again. Started again with a
// decision open on its log, it goes on with that decision first.
//
// Under a policy that names a fleet (ADR 0044, ADR 0045) it is a custodian
// of the ring, or a machine of its reserve, and goes from turn to turn for
// as long as it runs (failoverRun.ring).
//
// Flags:
//
//	-config <path>          sagvd JSON config (required)
//	-policy <path>          the operator's signed failover policy (required)
//	-outbox <dir>           the primary's outbox, replicated here: required
//	                        under a policy that names one standby. Under a
//	                        policy that names a fleet a custodian keeps its
//	                        own copies of the fleet's outboxes (ring), and
//	                        neither this nor -standby-outbox, -confirm-wait
//	                        or -ask-standby-every is given
//	-standby-outbox <dir>   the standby's own outbox, replicated here: required
//	                        when the policy names the standby's sentinel
//	-poll <duration>        how often the outboxes are read (default 2s)
//	-confirm-wait <dur>     as the one release authority: how long the standby
//	                        may take to restore and gate (default 15m). A
//	                        custodian waits for as long as the policy has a
//	                        decision live, and is not given the flag
//	-ask-standby-every <d>  as a custodian: the least time between two questions
//	                        to the standby of what it holds whole (default 30s)
//	-report <path>          also write the report here
//
// The audit log is opened to check the policy before watching, then closed
// while the executor waits, so other releases can run; it is opened again,
// and verified again, each time there is something to record.
//
// Beside the audit log, in a directory named after it (lastWordDir), the
// watch keeps the last heartbeat it counted of each sentinel it watches,
// as the sentinel signed it. Started again, it goes on from that
// heartbeat: it counts the silence from its start, and takes nothing
// older for the sentinel's word (failover.Watcher.Keep).
//
// Exit codes: 0 restored (or stopped by a signal), 3 declined — a trigger
// before the failover, or on the standby after it — and 1 failed.
// Cancelling ctx stops the watch.
func runFailoverCmd(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("sagvd failover", flag.ContinueOnError)
	var (
		configPath, policyPath, outbox, standbyOutbox, reportPath string
		poll, confirmWait, askStandbyEvery                        time.Duration
	)
	fs.StringVar(&configPath, "config", "", "path to sagvd JSON config (required)")
	fs.StringVar(&policyPath, "policy", "", "the operator's signed failover policy (required)")
	fs.StringVar(&outbox, "outbox", "", "the primary's outbox, replicated here (required, but under a policy that names a fleet: a custodian of the ring keeps copies of its own, and is given neither this nor -standby-outbox, -confirm-wait or -ask-standby-every)")
	fs.StringVar(&standbyOutbox, "standby-outbox", "", "the standby's own outbox, replicated here (required when the policy names the standby's sentinel)")
	fs.DurationVar(&poll, "poll", 2*time.Second, "how often the outboxes are read")
	fs.DurationVar(&confirmWait, "confirm-wait", 15*time.Minute, "as the one release authority: how long the standby may take to restore and gate. A custodian (ADR 0042) waits for as long as the policy has a decision live (acpctl failover issue --decision-life), and is not given this flag")
	fs.DurationVar(&askStandbyEvery, "ask-standby-every", failover.DefaultAskStandbyEvery, "as a custodian (ADR 0042): the least time between two questions to the standby of what it holds whole; a custodian destroys a key only on that word")
	fs.StringVar(&reportPath, "report", "", "also write the report to this file")
	if err := fs.Parse(args); err != nil {
		return failoverExitFailed, err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case configPath == "" || policyPath == "":
		return failoverExitFailed, errors.New("failover: -config and -policy required")
	case poll <= 0 || confirmWait <= 0 || askStandbyEvery <= 0:
		return failoverExitFailed, errors.New("failover: -poll, -confirm-wait and -ask-standby-every must be positive")
	}

	cfg, err := LoadConfigFile(configPath)
	if err != nil {
		return failoverExitFailed, err
	}
	if err := cfg.Validate(); err != nil {
		return failoverExitFailed, fmt.Errorf("failover: config validation: %w", err)
	}
	if !cfg.CrossCloud.Enabled {
		return failoverExitFailed, errors.New("failover: crosscloud.enabled=false in config — refusing to run")
	}
	if cfg.CrossCloud.KeyEscrowPath == "" {
		return failoverExitFailed, errors.New("failover: crosscloud.key_escrow_path required: genome keys reach the release authority only through escrow")
	}
	sigPol, err := cfg.Crypto.SignaturePolicy()
	if err != nil {
		return failoverExitFailed, fmt.Errorf("failover: crypto: %w", err)
	}
	pol, err := loadFailoverPolicy(cfg.CrossCloud.OperatorStop, policyPath, sigPol)
	if err != nil {
		return failoverExitFailed, err
	}
	if pol.NamesFleet() {
		// The ring's (ADR 0044): the two ends of a move are fleet servers,
		// whose outboxes a custodian copies itself; it waits for a move for
		// as long as its decision lives, and asks no standby.
		for _, f := range []struct{ name, why string }{
			{"outbox", "a custodian of the ring keeps its own copies of the fleet's outboxes"},
			{"standby-outbox", "a custodian of the ring keeps its own copies of the fleet's outboxes"},
			{"confirm-wait", "a custodian waits for a move for as long as its decision is open, as the policy says"},
			{"ask-standby-every", "no one server's word says that a later generation is held whole: a custodian destroys by its board's count"},
		} {
			if given[f.name] {
				return failoverExitFailed, fmt.Errorf("failover: policy serial %d names a fleet: -%s is not given (%s)", pol.Serial, f.name, f.why)
			}
		}
	} else {
		switch {
		case cfg.CrossCloud.Custody.Console.Enabled():
			return failoverExitFailed, fmt.Errorf("failover: crosscloud.custody.console: a custodian's console tells of the fleet it keeps the keys of (ADR 0046), and policy serial %d names none", pol.Serial)
		case outbox == "":
			return failoverExitFailed, errors.New("failover: -outbox required: the primary's outbox, replicated here")
		case pol.ContinuesChain() && standbyOutbox == "":
			return failoverExitFailed, errors.New("failover: the policy names the standby's sentinel: -standby-outbox required (the standby's own outbox, replicated here)")
		case !pol.ContinuesChain() && standbyOutbox != "":
			return failoverExitFailed, errors.New("failover: -standby-outbox given, and the policy names no standby sentinel")
		}
		if err := checkDestinationEndpoint(pol.Standby.Endpoint); err != nil {
			return failoverExitFailed, err
		}
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	clock := shared_time.NewSystemClock()
	// The authority's keys, the escrow key unsealed among them, so a key
	// that will not open is known before a trigger, not at it. One release
	// authority holds it for the whole watch; a custodian's store holds it
	// from when the custodian's keys are open, and the copy opened here is
	// cleared then (openCustodianKeys).
	mat, err := LoadMaterials(cfg, clock)
	if err != nil {
		return failoverExitFailed, err
	}
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	// And the cross-cloud keys its acts on the audit log are taken with,
	// held as the authority's are: unsealed now, once, and not at each act
	// (ADR 0023).
	if err := mat.holdCrossCloud(cfg, clock); err != nil {
		return failoverExitFailed, err
	}
	logger.Info("failover escrow key", slog.String("escrow_key", escrow.KeyTag(mat.EscrowPublic)), slog.String("storage", mat.EscrowSource))
	// Under a policy that names custodians this authority is one of them,
	// or the policy is not its to carry out (ADR 0042): said now, before
	// anything is watched, and not when a trigger fires.
	me, err := pol.CustodianFor(mat.EscrowPublic, mat.AuthoritySigningKeyID)
	// Or a machine of the policy's reserve: it comes into the place a
	// replacement of a lost custodian gives it (ADR 0042, decision 8).
	spare, inReserve := pol.ReserveFor(mat.EscrowPublic, mat.AuthoritySigningKeyID)
	if err != nil && !inReserve {
		return failoverExitFailed, err
	}
	var custodianKeys *failover.CustodianKeys
	switch {
	case (me != nil || inReserve) && given["confirm-wait"]:
		return failoverExitFailed, fmt.Errorf("failover: -confirm-wait is the one release authority's. Policy serial %d names this host a custodian, and a custodian waits for the standby's receipt for as long as its decision is open: %s, as the policy says (`acpctl failover issue --decision-life`; ADR 0042, decision 5)",
			pol.Serial, pol.Custody.DecisionLife())
	case me != nil || inReserve:
		// A custodian's keys: one for each share, the escrow key of the
		// policy the first — which it may have destroyed already, once the
		// sentinel dealt to the keys of its words (decision 9). A machine of
		// the reserve has them as a custodian does, for the place it takes.
		opened, err := openCustodianKeys(cfg, mat, pol)
		if err != nil {
			return failoverExitFailed, err
		}
		custodianKeys = &opened
	case mat.Escrow == nil:
		return failoverExitFailed, fmt.Errorf("failover: the escrow key at crosscloud.key_escrow_path is %s: a release authority that is one authority opens every genome's envelope with it", mat.EscrowSource)
	}

	if pol.NamesFleet() {
		// A custodian of the ring, or a machine of its reserve (ring).
		run := &failoverRun{cfg: cfg, pol: pol, clock: clock, mat: mat, logger: logger, poll: poll, confirmWait: confirmWait, reportPath: reportPath,
			custodianKeys: custodianKeys, lastWord: lastWordDir(cfg)}
		return run.ring(ctx, inReserve)
	}

	// Before watching: the policy stands and names a standby this authority
	// can verify — and how far the audit log shows its failover went.
	progress, err := preflightFailover(cfg, clock, mat, pol)
	if err != nil {
		return failoverExitFailed, err
	}
	// The verifier for the primary's TEE, when the policy pins it: its
	// records count only with the chip's report (ADR 0017). And the one for
	// the standby's, when the policy names the standby's sentinel.
	primary, err := primaryVerifier(cfg, pol)
	if err != nil {
		return failoverExitFailed, err
	}
	standbySentinel, err := standbySentinelVerifier(cfg, pol)
	if err != nil {
		return failoverExitFailed, err
	}
	run := &failoverRun{cfg: cfg, pol: pol, clock: clock, mat: mat, logger: logger, outbox: outbox, standbyOutbox: standbyOutbox,
		poll: poll, confirmWait: confirmWait, reportPath: reportPath, primary: primary, standbySentinel: standbySentinel, custodianKeys: custodianKeys,
		lastWord: lastWordDir(cfg)}
	_, sid := pol.Sentinel()

	// Started again after the failover: nothing is watched for a second
	// one. What is left is the standby's chain and the watch on the standby.
	if progress.Spent() {
		rep := failover.Report{
			Status: failover.StatusRestored, PolicySerial: pol.Serial, PolicySHA256: hex.EncodeToString(pol.Digest()), Sentinel: sid,
			Decision: &failover.DecisionReport{Decision: failover.DecisionFailover, DecisionID: progress.DecisionID},
			Genome:   &failover.GenomeReport{Generation: progress.Released.Generation, BundleSHA256: progress.Released.BundleSHA256},
		}
		if progress.Followed != nil {
			// This custodian carried no failover out: it follows the chain
			// the others moved to (ADR 0042, decision 11).
			rep.Status, rep.Decision = failover.StatusFollowed, nil
		} else if earlier, ok := earlierReport(reportPath, rep); ok {
			// The run that carried the failover out may have left its report
			// where this one writes: its trigger, release, restore and timing
			// are in no other place, and are kept.
			rep = earlier
		}
		// What the standby did since is read from the log, not from a file.
		rep.Continued, rep.StandbyTrigger = progress.Continued, nil
		out := failoverOutput{Resumed: true, Report: rep}
		logger.Info("failover taken up from the audit log", slog.Uint64("policy_serial", pol.Serial), slog.String("decision_id", string(progress.DecisionID)),
			slog.Uint64("generation", progress.Released.Generation), slog.Bool("chain_continued", progress.Continued != nil), slog.Bool("followed_the_others", progress.Followed != nil))
		if err := printFailover(out, reportPath); err != nil {
			return failoverExitFailed, err
		}
		if custodianKeys != nil {
			// A custodian started again after the failover is the custodian
			// it was: it tends the standby's chain, keeps the primary's
			// closed beside it, and takes its part in the re-dealings of its
			// set (startAfterFailover).
			host, err := startAfterFailover(cfg, clock, mat, pol, *custodianKeys, inReserve, outbox, primary, askStandbyEvery, standbyOutbox, standbySentinel, *progress.Released, logger)
			if err != nil {
				return failoverExitFailed, err
			}
			logger.Info("the custodian answers for its word", slog.String("address", host.Addr()), slog.String("path", sentinel.WordPath))
			defer host.Close()
			run.host = host
		}
		return run.goOn(ctx, out, *progress.Released)
	}

	primaryPin := "none: the sentinel's key alone is trusted"
	if pol.PinsPrimary() {
		primaryPin = pol.Primary.Kind + " " + strings.Join(pol.Primary.Measurements, ",")
	}
	standbyOwn := "none: the run ends with the restore"
	if _, id, ok := pol.StandbySentinel(); ok {
		standbyOwn = id
	}
	as := "the one release authority: it holds the genomes' keys in escrow"
	switch {
	case me != nil:
		as = fmt.Sprintf("custodian %d of %d, any %d of whom give a key: it holds one share of each", me.Index, len(pol.Custody.Custodians), pol.Custody.Threshold)
	case inReserve:
		as = fmt.Sprintf("%s of the reserve, which takes the place of a lost custodian when the custodians that stay replace it", spare.SigningKeyID)
	}
	logger.Info("failover armed", slog.Uint64("policy_serial", pol.Serial), slog.String("sentinel", sid), slog.String("primary_tee", primaryPin),
		slog.Int64("stopped_grace_seconds", pol.Triggers.StoppedGraceSeconds), slog.String("as", as),
		slog.String("standby", pol.Standby.Kind+" "+pol.Standby.Endpoint), slog.String("standby_sentinel", standbyOwn), slog.String("outbox", outbox))

	var host *custodianHost
	if custodianKeys != nil {
		// A custodian between failovers: it takes the shares the sentinel
		// deals it, answers the sentinel that asks what it holds, and
		// destroys the keys the policy no longer has it keep.
		var herr error
		if inReserve {
			// A machine of the reserve is a custodian once a re-dealing brings
			// it into the set, and nothing of a failover is its before.
			// Once a re-dealing gives it a place, it keeps the primary's chain
			// there.
			if host, herr = newCustodianHost(cfg, clock, mat, pol, *custodianKeys, logger); herr == nil {
				h := host
				herr = startReserve(ctx, h, poll, func() error { return h.tendPrimary(outbox, primary, askStandbyEvery) })
			}
			if herr != nil && ctx.Err() != nil {
				return failoverExitRestored, printFailover(failoverOutput{Report: failover.Report{Status: "stopped", PolicySerial: pol.Serial, Sentinel: sid}}, reportPath)
			}
		} else {
			host, herr = startCustodian(cfg, clock, mat, pol, *custodianKeys, outbox, primary, askStandbyEvery, logger)
		}
		if herr != nil {
			return failoverExitFailed, herr
		}
		logger.Info("the custodian answers for its word", slog.String("address", host.Addr()), slog.String("path", sentinel.WordPath))
		// It answers for as long as this run lasts, with its word as it
		// stood when the tending ended. The listener is closed when the run
		// is over and not before the decision: closing waits for whoever is
		// connected, and a decision waits for no one.
		defer host.Close()
		run.host = host
	}
	var (
		rep failover.Report
		out failoverOutput
	)
	// A decision of this custodian's that is open on its log — it was
	// started again before the restore was confirmed — is gone on with
	// before anything else is watched for (ADR 0042, decision 5).
	var open *failover.OpenDecision
	watch := func(ctx context.Context, w *failover.Watcher) (*failover.Trigger, bool, error) {
		trig, err := w.Watch(ctx, poll, logger)
		return trig, false, err
	}
	if host != nil {
		open, watch = progress.Open, run.watchOrFollow
	}
	for {
		// The watch goes on from the last heartbeat this authority counted,
		// which it keeps beside its log: also when it was started again, and
		// when a decision of its own has run out and it watches anew.
		watcher := failover.NewWatcher(pol, outbox, clock.Now, primary)
		if err := watcher.Keep(run.lastWord, logger); err != nil {
			return failoverExitFailed, err
		}
		var e *ended
		out, e = run.decide(ctx, watcher, open, sid, watch)
		open = nil
		if e != nil {
			return e.code, e.err
		}
		rep = out.Report
		if rep.Status != failover.StatusNotCompleted {
			break
		}
		// A custodian's decision ran out its life with no restore confirmed.
		// It is closed on the record, the policy is not spent, and this
		// custodian is one still: it tends its shares and watches again
		// (ADR 0042, decision 5). A trigger that still stands is a new
		// decision, on what the custodian sees then.
		if rep.Error != "" {
			logger.Warn("the failover was not completed; this custodian tends its shares and watches again", slog.String("why", logSafe(rep.Error)))
		}
		if err := host.tendPrimary(outbox, primary, askStandbyEvery); err != nil {
			return failoverExitFailed, err
		}
		// What it knows of the others it brings up to date before it watches
		// again (custodianHost.between).
		if err := host.between(ctx, poll); err != nil && ctx.Err() == nil {
			logger.Warn("between its decisions this custodian could not bring all it knows of the others up to date; it watches again", slog.String("err", err.Error()))
		}
	}
	switch {
	case rep.Status == failover.StatusDeclined:
		return failoverExitDeclined, nil
	case !pol.ContinuesChain():
		return failoverExitRestored, nil
	}
	if rep.Status == failover.StatusFollowed {
		// It carried no failover out and confirmed no restore: what the
		// standby went on from is what the record it follows names.
		if rep.Continued == nil {
			return failoverExitFailed, errors.New("failover: this custodian follows the others, and its report names no chain")
		}
		return run.goOn(ctx, out, failover.Released{Generation: rep.Continued.ParentGeneration, BundleSHA256: rep.Continued.ParentBundleSHA256})
	}
	released, err := failover.ReleasedBy(rep)
	if err != nil {
		return failoverExitFailed, err
	}
	return run.goOn(ctx, out, released)
}

// watchOrFollow is a custodian's watch between failovers and, beside it,
// a look at the standby's chain every so often: a chain this custodian
// can follow (failover.FindFollowing) says that the others carried the
// failover out without it, whatever its own copy of the primary's outbox
// shows. It returns the trigger, or that there is such a chain.
func (r *failoverRun) watchOrFollow(ctx context.Context, w *failover.Watcher) (*failover.Trigger, bool, error) {
	if !r.pol.ContinuesChain() || r.standbyOutbox == "" || r.standbySentinel == nil || r.custodianKeys == nil {
		trig, err := r.host.watch(ctx, w, r.poll, r.logger)
		return trig, false, err
	}
	return r.watchAndLook(ctx, w, func() bool {
		f, _, err := failover.FindFollowing(r.outbox, r.standbyOutbox, r.pol, r.host.setIn, r.host.tookBy, r.primary, r.standbySentinel)
		return err == nil && f != nil
	})
}

// watchAndLook is a custodian's watch, its shares tended beside it
// (custodianHost.watch), and beside that a look every so often for a move
// the others carried out without it (look): such a move says they did,
// whatever this custodian's copy of the primary's outbox shows. It returns
// the trigger, or that look found a move to follow.
func (r *failoverRun) watchAndLook(ctx context.Context, w *failover.Watcher, look func() bool) (*failover.Trigger, bool, error) {
	watching, stop := context.WithCancel(ctx)
	defer stop()
	var found atomic.Bool
	looked := make(chan struct{})
	go func() {
		defer close(looked)
		every := max(10*r.poll, 2*time.Second)
		for {
			select {
			case <-watching.Done():
				return
			case <-time.After(every):
			}
			if look() {
				found.Store(true)
				stop()
				return
			}
		}
	}()
	trig, err := r.host.watch(watching, w, r.poll, r.logger)
	stop()
	<-looked
	switch {
	case trig != nil:
		// A trigger: whether there is a move to follow is asked again
		// where the decision would be taken.
		return trig, false, nil
	case found.Load() && ctx.Err() == nil:
		return nil, true, nil
	}
	return nil, false, err
}

// ended is how a run of sagvd failover ends: its exit code, and its error.
type ended struct {
	code int
	err  error
}

// decide is one decision of this run, and what the log holds after it. A
// decision of a custodian's that is open on its log (open) is gone on with
// before anything is watched (ADR 0042, decision 5): the tending of its
// shares waits, as it does during any failover. Otherwise the run watches
// (watch) until a trigger fires — or, for a custodian, until it finds a
// move the others carried out without it —, opens the audit log again,
// verified end to end, and decides, or follows. The report is printed. It
// returns how the run ends instead, where it ends there: stopped by a
// signal — a custodian's decision that is open stays open on its log, and
// the next start goes on with it —, or failed. sid is the sentinel the
// report of a stop names.
func (r *failoverRun) decide(ctx context.Context, watcher *failover.Watcher, open *failover.OpenDecision, sid string,
	watch func(context.Context, *failover.Watcher) (*failover.Trigger, bool, error)) (failoverOutput, *ended) {
	var (
		rep         failover.Report
		out         failoverOutput
		err, runErr error
	)
	if open != nil {
		r.logger.Warn("a decision is open on this custodian's log: it goes on with it before it watches for another",
			slog.String("decision_id", string(open.DecisionID)), slog.Time("decided_at", open.DecidedAt))
		// The keeper built for it has done nothing yet, and does nothing.
		r.host.tendingNow().leave()
		isOpen := false
		out, err = r.carryOut(func(ex *failover.Executor) error {
			rep, isOpen, runErr = ex.TakeUp(ctx, watcher.Observe)
			return nil
		})
		if err == nil && runErr == nil && !isOpen {
			// Nothing is open after all: the log has moved since it was read.
			err = errors.New("failover: the decision that was open on this custodian's log is open no more; start it again")
		}
	} else {
		trig, follow, werr := watch(ctx, watcher)
		if werr != nil {
			if ctx.Err() != nil {
				return out, &ended{failoverExitRestored, printFailover(failoverOutput{Report: failover.Report{Status: "stopped", PolicySerial: r.pol.Serial, Sentinel: sid}}, r.reportPath)}
			}
			return out, &ended{failoverExitFailed, werr}
		}
		// A trigger fired, or the others have carried the failover out
		// without this custodian: open the audit log again, verified end
		// to end, and act on it.
		out, err = r.carryOut(func(ex *failover.Executor) error {
			if follow {
				var followed bool
				if rep, followed, runErr = ex.FollowIfCarriedOut(); runErr == nil && !followed {
					// What was there to follow a moment ago is not: watched again.
					rep.Status = failover.StatusNotCompleted
				}
				return nil
			}
			rep, runErr = ex.Failover(ctx, *trig)
			return nil
		})
	}
	return r.reported(ctx, rep, out, err, runErr)
}

// carryOutAgain is one decision of this run whose confirmed restore is gone
// from the server the move went to (moveOn): it is carried out again
// (failover.Executor.CarryOutAgain), and that ends as decide does.
func (r *failoverRun) carryOutAgain(ctx context.Context, watcher *failover.Watcher) (failoverOutput, *ended) {
	r.host.tendingNow().leave()
	var (
		rep    failover.Report
		runErr error
	)
	out, err := r.afterTheFailover(func(ex *failover.Executor) error {
		rep, runErr = ex.CarryOutAgain(ctx, watcher.Observe)
		return nil
	})
	return r.reported(ctx, rep, out, err, runErr)
}

// reported prints the report of a decision that was carried out, declined
// or followed, and returns it, or how the run ends: err is a failure to act
// on the log at all, runErr what the act on it came to.
func (r *failoverRun) reported(ctx context.Context, rep failover.Report, out failoverOutput, err, runErr error) (failoverOutput, *ended) {
	if err != nil {
		return out, &ended{failoverExitFailed, err}
	}
	if r.host != nil && runErr != nil && ctx.Err() != nil && errors.Is(runErr, ctx.Err()) {
		// A custodian stopped while its decision is open has failed at
		// nothing: the decision stays open on its log, and the next start
		// goes on with it.
		rep.Status, rep.Error = "stopped", "stopped while this custodian's decision is open: the next start goes on with it"
		runErr = nil
	}
	out.Report = rep
	if err := printFailover(out, r.reportPath); err != nil {
		return out, &ended{failoverExitFailed, err}
	}
	switch {
	case runErr != nil:
		return out, &ended{failoverExitFailed, runErr}
	case rep.Status == "stopped":
		return out, &ended{failoverExitRestored, nil}
	}
	return out, nil
}

// lastWordDir is where `sagvd failover` keeps the last heartbeat it
// counted of each sentinel it watches: a directory beside the audit log
// of the release authority, named after it. What is kept there is no
// secret — a heartbeat is a public record of the outbox — and it is this
// host's own: whoever can write there can make the authority forget the
// sentinel's last word, as whoever can write to its audit log can more.
func lastWordDir(cfg Config) string {
	return cfg.CrossCloud.AuditLogPath + ".last-word"
}

// earlierReport reads the report an earlier run of this failover left at
// path, and returns it when it is this failover's: restored, under the
// same policy and decision, of the same genome.
func earlierReport(path string, want failover.Report) (failover.Report, bool) {
	if path == "" {
		return failover.Report{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return failover.Report{}, false
	}
	var was failoverOutput
	if json.Unmarshal(raw, &was) != nil {
		return failover.Report{}, false
	}
	r := was.Report
	if r.Status != failover.StatusRestored || r.PolicySerial != want.PolicySerial || r.PolicySHA256 != want.PolicySHA256 ||
		r.Decision == nil || r.Decision.DecisionID != want.Decision.DecisionID ||
		r.Genome == nil || r.Genome.Generation != want.Genome.Generation || r.Genome.BundleSHA256 != want.Genome.BundleSHA256 {
		return failover.Report{}, false
	}
	return r, true
}

// failoverRun is one run of sagvd failover: the policy it carries out,
// and what it opens the audit log with each time there is something to
// record.
type failoverRun struct {
	cfg                   Config
	pol                   failover.Policy
	clock                 shared_time.Clock
	mat                   *materials
	logger                *slog.Logger
	outbox, standbyOutbox string
	poll, confirmWait     time.Duration
	reportPath            string
	primary               tee.Verifier
	standbySentinel       tee.Verifier
	// lastWord is where the watch keeps the last heartbeat it counted of
	// each sentinel it watches: beside the audit log (lastWordDir).
	lastWord string
	// custodianKeys is this host's keys when the policy names it a
	// custodian; nil for the one release authority. host is then what it
	// tends its shares and answers for its word with.
	custodianKeys *failover.CustodianKeys
	host          *custodianHost
	// stops is the run's reader of the operator's stop list when it has no
	// host (stopList).
	stops trust.StopListSource
}

// onTheLog opens the audit log, verified end to end, builds the executor
// — a new one, or the one of a failover already carried out — runs act
// with it, and closes the log again. It returns the log's state after.
func (r *failoverRun) onTheLog(resumed bool, act func(*failover.Executor) error) (failoverOutput, error) {
	xcc, err := openCrossCloudMaterials(r.cfg, r.clock, r.mat.crossCloud)
	if err != nil {
		return failoverOutput{}, err
	}
	defer func() { _ = xcc.Close() }()
	if r.host != nil {
		// What takes the custodian's log beside the failover — its board and
		// its copier, which read it, and its console, which puts there what a
		// person did — takes it through this handle for as long as it is open
		// (custodianHost.besideTheActs): the run holds the floor meanwhile.
		// The log is not closed under any of them.
		r.host.logOpen.lend(&openLog{events: xcc.AuditChain.Events, record: xcc.record})
		defer r.host.logOpen.lend(nil)
	}
	suites, err := r.cfg.Crypto.Policy()
	if err != nil {
		return failoverOutput{}, fmt.Errorf("crypto: %w", err)
	}
	// The operator's stop is read anew before every release (ADR 0042,
	// decision 10): the log stays open for as long as a custodian's decision
	// does, and a stop issued in that time stops its next release.
	stops, err := r.stopList()
	if err != nil {
		return failoverOutput{}, err
	}
	stop, err := stops()
	if err != nil {
		return failoverOutput{}, fmt.Errorf("failover: crosscloud.operator_stop: %w", err)
	}
	gate, err := r.gate(xcc)
	if err != nil {
		return failoverOutput{}, err
	}
	coord, err := kms.NewCoordinator(kms.Config{
		AuditChain:   xcc.AuditEmitter,
		Signer:       r.mat.Store,
		Verifiers:    xcc.VerifierRegistry,
		Policy:       revocation.NewLiveGate(gate, stop, stops),
		Transport:    xcc.Transport,
		IDGenerator:  xcc.IDGenerator,
		NonceSource:  xcc.NonceSource,
		Clock:        r.clock,
		SigningKeyID: r.mat.AuthoritySigningKeyID,
		Suites:       suites,
		Receipts:     xcc.Transport,
	})
	if err != nil {
		return failoverOutput{}, err
	}
	fc := failover.Config{
		Policy: r.pol, Escrow: r.mat.Escrow, Coordinator: coord,
		Audit: xcc.AuditEmitter, Events: xcc.AuditChain.Events, IDs: xcc.IDGenerator, Clock: r.clock,
		Poll: r.poll, ConfirmWait: r.confirmWait, Log: r.logger,
		// A custodian reads the standby as well as it releases to it, and
		// opens its share with the key of its own it was dealt to.
		Standby: xcc.Transport, Custodian: r.custodianKeys,
	}
	if r.pol.NamesFleet() {
		// The two ends of a move are fleet servers (ADR 0044): what this
		// custodian holds of each is its own copies of their outboxes, what
		// verifies their reports its registry's anchors, and the server a
		// move goes to is chosen by its board, under the operator's stop.
		board := r.host.ring.boardNow()
		if board == nil {
			return failoverOutput{}, errors.New("failover: this machine keeps no board of the fleet: it holds no place in the custodians' set")
		}
		fc.Fleet, fc.Anchors, fc.Chooser, fc.Stop = r.host.fleetCopy, r.host.ring.anchors, board, failover.StopList(stops)
	} else {
		fc.Outbox, fc.Primary, fc.StandbyOutbox, fc.StandbySentinel = r.outbox, r.primary, r.standbyOutbox, r.standbySentinel
	}
	if r.host != nil {
		// What it holds is what its log and its keys say when the standby
		// asks, by a keeper of the run's own that reads this log.
		held, err := r.host.holding(xcc.AuditChain.Events)
		if err != nil {
			return failoverOutput{}, err
		}
		if held != nil {
			// A machine of the reserve releases in the place it took; and each
			// carries the lineage of its set in its handshake with the
			// standby, once a re-dealing made the set.
			fc.Held, fc.Place, fc.Lineage = held, r.host.place, r.host.lineage
		}
	}
	var ex *failover.Executor
	if resumed {
		ex, _, err = failover.Resume(fc)
	} else {
		ex, err = failover.New(fc)
	}
	if err != nil {
		return failoverOutput{}, err
	}
	if err := act(ex); err != nil {
		return failoverOutput{}, err
	}
	out := failoverOutput{AuditChainLength: xcc.AuditChain.Len(), AuditTip: hex.EncodeToString(xcc.AuditChain.Tip()), StopSerial: xcc.StopSerial}
	if r.pol.NamesFleet() {
		// The ring as the log has it after the act: the turn, its primary,
		// and the moves that are done.
		events, err := xcc.AuditChain.Events()
		if err != nil {
			return failoverOutput{}, err
		}
		pr, err := failover.ReadProgress(r.pol, events)
		if err != nil {
			return failoverOutput{}, err
		}
		out.Ring = pr.Ring
	}
	return out, nil
}

// gate is what a release of this run goes through beside the allow list
// (ADR 0012): the policy's gate — under a fleet the ring's, which releases
// only under the open decision of the turn this custodian's log has the
// ring in, to the server of that decision (ADR 0044, decision 2).
func (r *failoverRun) gate(xcc *crossCloudMaterials) (kms.KeyReleasePolicy, error) {
	if r.pol.NamesFleet() {
		return failover.NewRingGate(xcc.AllowList, r.pol, xcc.AuditChain.Events)
	}
	return failover.NewGate(xcc.AllowList, r.pol), nil
}

// stopList is this run's reader of the operator's stop list, as it stands
// each time it is asked and verified: on a custodian's host the host's own,
// so that its releases, its keepers and its re-dealings go by one memory of
// the newest list any of them went by; for the one release authority, one
// made at the first asking.
func (r *failoverRun) stopList() (trust.StopListSource, error) {
	if r.host != nil {
		return r.host.stops, nil
	}
	if r.stops == nil {
		sigPol, err := r.cfg.Crypto.SignaturePolicy()
		if err != nil {
			return nil, fmt.Errorf("failover: crypto: %w", err)
		}
		if r.stops, _, err = newOperatorStopSource(r.cfg.CrossCloud.OperatorStop, sigPol); err != nil {
			return nil, fmt.Errorf("failover: crosscloud.operator_stop: %w", err)
		}
	}
	return r.stops, nil
}

// carryOut is onTheLog for the failover itself. On a custodian's host it
// holds the floor for as long as the log is open — the life of its
// decision at the most. The keeper has left its shares by then; the
// custodian's hearing of the others goes on through a failover, and the
// log is one handle's at a time (its file is locked while it is open):
// what the custodian hears then it records when the failover has let the
// log go, and does not wait at the file for it
// (custodianHost.whenTheFloorIsFree).
func (r *failoverRun) carryOut(act func(*failover.Executor) error) (failoverOutput, error) {
	return r.onTheHostsLog(false, act)
}

// afterTheFailover is onTheLog for what a run records once its failover is
// carried out. On a custodian's host it takes the floor its keeper's acts
// take: this process opens its audit log for one thing at a time, whether
// the keeper of the standby's chain records a share or the run records
// the chain.
func (r *failoverRun) afterTheFailover(act func(*failover.Executor) error) (failoverOutput, error) {
	return r.onTheHostsLog(true, act)
}

// onTheHostsLog is onTheLog under the floor of the custodian's host, when
// there is one (carryOut, afterTheFailover). Once the floor is free again
// the host's keepers are told that the run put something on the
// custodian's log beside them, as they are of what one of them records
// (custodianHost.recordedBeside): the keeper of the primary's chain closed
// by the failover reads there the chain the standby continues, which ends
// that chain, and only then destroys the key of a share a re-dealing
// replaced. As first built they were not told: a custodian that took its
// share of the standby's first generation before it recorded the chain
// kept that key until something else came on its log — in the dry run of
// part two of the authority-quorum kit, never.
func (r *failoverRun) onTheHostsLog(resumed bool, act func(*failover.Executor) error) (failoverOutput, error) {
	if r.host == nil {
		return r.onTheLog(resumed, act)
	}
	defer r.host.recordedBeside()
	r.host.floor.Lock()
	defer r.host.floor.Unlock()
	return r.onTheLog(resumed, act)
}

// goOn is what is left after a confirmed restore under a policy that
// names the standby's sentinel (ADR 0041). The audit log stays closed
// while it waits. It reads the standby's outbox for the generation that
// continues the chain and records it, once; and it watches the standby's
// sentinel as the primary's was watched. A trigger there is declined on
// the record and ends the run with failoverExitDeclined; a signal ends it
// with failoverExitRestored. The report is printed again each time it
// gains something.
//
// A custodian does the same by itself (ADR 0042, step 9a), and beside it
// tends the chain the standby continues: it takes the shares the
// standby's sentinel deals it and answers that sentinel for its word. It
// destroys no key.
func (r *failoverRun) goOn(ctx context.Context, out failoverOutput, released failover.Released) (int, error) {
	watcher, err := failover.NewStandbyWatcher(r.pol, r.standbyOutbox, r.clock.Now, r.standbySentinel)
	if err == nil {
		// The standby's sentinel is watched as the primary's was: from the
		// last heartbeat of its own that this authority counted.
		err = watcher.Keep(r.lastWord, r.logger)
	}
	if err != nil {
		return failoverExitFailed, err
	}
	tag := escrow.KeyTag(r.mat.EscrowPublic)
	find := func() (*failover.Continuation, *sentinel.Rejected, error) {
		return failover.FindContinuation(r.standbyOutbox, r.pol, released, tag, r.standbySentinel)
	}
	if r.host != nil {
		// The keepers are made here, on the log as it stands now: after a
		// failover this run carried out, and again over those a host
		// started after the failover was made with (startAfterFailover) —
		// no pass was taken between the two.
		if err := r.host.tendStandby(r.standbyOutbox, r.standbySentinel, released); err != nil {
			return failoverExitFailed, err
		}
		stop := r.host.tendBeside(ctx, r.poll, r.logger)
		defer stop()
		find = func() (*failover.Continuation, *sentinel.Rejected, error) {
			return failover.FindCustodianContinuation(r.standbyOutbox, r.pol, released, r.host.setIn, r.standbySentinel)
		}
	}
	_, standbyID, _ := r.pol.StandbySentinel()
	r.logger.Info("failover goes on: the standby's chain and the standby are watched", slog.String("standby_sentinel", standbyID),
		slog.String("standby_outbox", r.standbyOutbox), slog.Uint64("after_generation", released.Generation))
	var setAside []sentinel.Rejected
	seen := map[string]bool{}
	state := ""
	for {
		if out.Continued == nil {
			c, rejected, err := find()
			if err != nil {
				return failoverExitFailed, err
			}
			if rejected != nil && !seen[rejected.Reason] {
				seen[rejected.Reason] = true
				setAside = append(setAside, *rejected)
				r.logger.Warn("a record in the standby's outbox does not continue the chain", slog.String("file", rejected.File), slog.String("reason", rejected.Reason))
			}
			if c != nil {
				var continued failover.ContinuationReport
				logState, err := r.afterTheFailover(func(ex *failover.Executor) (err error) {
					continued, err = ex.RecordContinuation(*c, released)
					return err
				})
				if err != nil {
					return failoverExitFailed, err
				}
				continued.SetAside = setAside
				out.Continued = &continued
				out.AuditChainLength, out.AuditTip, out.StopSerial = logState.AuditChainLength, logState.AuditTip, logState.StopSerial
				if err := printFailover(out, r.reportPath); err != nil {
					return failoverExitFailed, err
				}
			}
		}
		if t := watcher.Observe(); t != nil {
			r.logger.Warn("a trigger on the standby", slog.String("trigger", string(t.Kind)), slog.Time("at", t.At))
			var declined failover.StandbyTriggerReport
			logState, err := r.afterTheFailover(func(ex *failover.Executor) (err error) {
				declined, err = ex.DeclineStandbyTrigger(*t)
				return err
			})
			if err != nil {
				return failoverExitFailed, err
			}
			out.StandbyTrigger = &declined
			out.AuditChainLength, out.AuditTip, out.StopSerial = logState.AuditChainLength, logState.AuditTip, logState.StopSerial
			if err := printFailover(out, r.reportPath); err != nil {
				return failoverExitFailed, err
			}
			return failoverExitDeclined, nil
		}
		if watcher.State != state {
			state = watcher.State
			r.logger.Info("failover watch", slog.String("state", state), slog.String("watching", "the standby"))
		}
		select {
		case <-ctx.Done():
			return failoverExitRestored, nil
		case <-time.After(r.poll):
		}
	}
}

// loadFailoverPolicy verifies the policy under the operator key the stop
// list is pinned to: one operator, one key, for both.
func loadFailoverPolicy(op OperatorStopConfig, path string, sigPol kms.SignaturePolicy) (failover.Policy, error) {
	pub, err := loadSigningPublicKey(op.PublicKeyPath)
	if err != nil {
		return failover.Policy{}, fmt.Errorf("failover: crosscloud.operator_stop.public_key_path: %w", err)
	}
	if err := sigPol.CheckAcceptedKey("operator key "+op.KeyID, pub.Suite); err != nil {
		return failover.Policy{}, fmt.Errorf("failover: crosscloud.operator_stop.public_key_path: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return failover.Policy{}, fmt.Errorf("failover: -policy: %w", err)
	}
	p, err := failover.Parse(raw, pub, op.KeyID)
	if err != nil {
		return failover.Policy{}, err
	}
	// A policy with a fleet is a ring's (ADR 0044): each turn's chain is
	// checked under the key of its primary's sentinel, which must be one this
	// authority accepts — the key of every server's of the fleet.
	if p.NamesFleet() {
		for _, s := range p.Fleet.Servers {
			key, id := s.SentinelKey()
			if err := sigPol.CheckAcceptedKey(fmt.Sprintf("the sentinel key %s of fleet server %d", id, s.Index), key.Suite); err != nil {
				return failover.Policy{}, fmt.Errorf("failover: -policy: %w", err)
			}
		}
		return p, nil
	}
	// The sentinel's key the policy pins must be one this authority
	// accepts: every record of the outbox is checked under it.
	spub, sid := p.Sentinel()
	if err := sigPol.CheckAcceptedKey("the policy's sentinel key "+sid, spub.Suite); err != nil {
		return failover.Policy{}, fmt.Errorf("failover: -policy: %w", err)
	}
	// And the standby sentinel's, when the policy names it: the chain it
	// continues is checked under that one.
	if standbyPub, standbyID, ok := p.StandbySentinel(); ok {
		if err := sigPol.CheckAcceptedKey("the policy's standby sentinel key "+standbyID, standbyPub.Suite); err != nil {
			return failover.Policy{}, fmt.Errorf("failover: -policy: %w", err)
		}
	}
	return p, nil
}

// primaryVerifier builds the verifier for the primary's TEE the policy
// pins. Nil when the policy pins no primary.
func primaryVerifier(cfg Config, pol failover.Policy) (tee.Verifier, error) {
	if !pol.PinsPrimary() {
		return nil, nil
	}
	return pinnedVerifier(cfg, "primary", pol.Primary.Kind, pol.Primary.Measurements, pol.Primary.AttestorPublicKey)
}

// standbySentinelVerifier builds the verifier for the reports on the
// records of the standby's own sentinel: the standby's TEE, at the
// measurements the policy pins for that sentinel (ADR 0041). Nil when the
// policy names no standby sentinel.
func standbySentinelVerifier(cfg Config, pol failover.Policy) (tee.Verifier, error) {
	if !pol.ContinuesChain() {
		return nil, nil
	}
	s := pol.Standby.Sentinel
	return pinnedVerifier(cfg, "standby sentinel", pol.Standby.Kind, s.Measurements, s.AttestorPublicKey)
}

// pinnedVerifier builds the verifier for a TEE the policy pins a
// sentinel's records to (who: the primary, or the standby's sentinel),
// from the anchors this authority's verifier registry holds for that kind
// (the AMD chain, KDS mirror and VCEK cache of a SEV-SNP entry) and the
// measurements — and, for a simulated TEE, the attestation key — the
// policy pins.
func pinnedVerifier(cfg Config, who, kindName string, measurementsHex []string, attestor []byte) (tee.Verifier, error) {
	kind, err := tee.ParseProvider(kindName)
	if err != nil {
		return nil, fmt.Errorf("failover: %s kind: %w", who, err)
	}
	anchors, err := verifierAnchors(cfg)
	if err != nil {
		return nil, err
	}
	anchor := anchors(kind)
	if anchor == nil {
		return nil, fmt.Errorf("failover: the policy pins a %s %s, and this authority's verifier registry has no %s entry to take its anchors from", kind, who, kind)
	}
	return failover.PinnedVerifier(who, kindName, measurementsHex, attestor, anchor)
}

// verifierAnchors reads this authority's verifier registry and returns,
// for a TEE kind, the entry whose anchors verify a report of that kind;
// nil for a kind the registry has no entry of.
func verifierAnchors(cfg Config) (func(tee.Provider) *tee.VerifierSpec, error) {
	specs, err := loadVerifierSpecs(cfg.CrossCloud.VerifierRegistryPath, cfg.CrossCloud.InsecureSimulatedDestinations)
	if err != nil {
		return nil, err
	}
	return tee.Anchors(specs), nil
}

// preflightFailover checks, on the audit log as it stands, that this
// authority can verify the policy's standby and that the policy may run:
// it stands and is not spent — or, when it names the standby's sentinel,
// it already carried out its failover, the standby's restore was
// confirmed, and what is left is to go on. It puts the start under the
// policy on that log (failover.Policy.StartedUnder), and returns how far the
// log shows the failover went: for a custodian, also a decision of its own
// that is open there.
func preflightFailover(cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy) (failover.Progress, error) {
	xcc, err := openCrossCloudMaterials(cfg, clock, mat.crossCloud)
	if err != nil {
		return failover.Progress{}, err
	}
	defer func() { _ = xcc.Close() }()
	if !xcc.VerifierRegistry.Has(tee.Provider(pol.Standby.Kind)) {
		return failover.Progress{}, fmt.Errorf("failover: the policy's standby is %s, and this authority has no verifier for it", pol.Standby.Kind)
	}
	events, err := xcc.AuditChain.Events()
	if err != nil {
		return failover.Progress{}, err
	}
	progress, err := mayRun(pol, events, clock.Now())
	if err != nil {
		return failover.Progress{}, err
	}
	return progress, pol.StartedUnder(events, xcc.AuditEmitter, clock.Now())
}

// mayRun is how far this authority's log shows the failover of a policy that
// names one standby went, where the policy may run now by that log.
func mayRun(pol failover.Policy, events []audit_event.AuditEvent, now time.Time) (failover.Progress, error) {
	if !pol.ContinuesChain() {
		if err := pol.ActiveAt(now); err != nil {
			return failover.Progress{}, err
		}
		if err := failover.CheckNotSpent(pol, events); err != nil || pol.Custody == nil {
			return failover.Progress{}, err
		}
		// A custodian's policy is not spent by a decision that is open on
		// its log: the run goes on with it (ADR 0042, decision 5).
		return failover.ReadProgress(pol, events)
	}
	progress, err := failover.ReadProgress(pol, events)
	switch {
	case err != nil:
		return failover.Progress{}, err
	case !progress.Spent():
		return progress, pol.ActiveAt(now)
	case progress.Released == nil:
		return failover.Progress{}, fmt.Errorf("failover: policy serial %d already carried out a failover (decision %s), and the standby's restore was never confirmed; moving again needs a new policy", pol.Serial, progress.DecisionID)
	}
	return progress, nil
}

// failoverOutput is the report sagvd failover prints, with the audit log's
// state after it.
type failoverOutput struct {
	failover.Report
	// Resumed: this run took the failover up from the audit log, after
	// it. The trigger, the release and the timing are those of the run
	// that carried it out: kept, when -report names the file that run
	// wrote, and absent otherwise.
	Resumed          bool   `json:"resumed,omitempty"`
	AuditChainLength int    `json:"audit_chain_length,omitempty"`
	AuditTip         string `json:"audit_tip,omitempty"`
	StopSerial       uint64 `json:"operator_stop_serial,omitempty"`
	// Ring, under a policy that names a fleet, is the ring as the
	// custodian's log has it after what is reported: the turn, its primary,
	// and the moves that are done (failover.Progress.Ring).
	Ring *failover.Ring `json:"ring,omitempty"`
}

func printFailover(out failoverOutput, reportPath string) error {
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if _, err := os.Stdout.Write(raw); err != nil {
		return err
	}
	if reportPath != "" {
		return os.WriteFile(reportPath, raw, 0o644)
	}
	return nil
}
