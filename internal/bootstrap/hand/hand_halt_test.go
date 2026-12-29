// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hand

import (
	"context"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// While the sentinel is halted — under the operator's stop, or its
// custodians not heard — the model is stopped, each process asked and
// killed after the grace; when it goes on, and holds the words, the model
// starts again (ADR 0045, decisions 3 to 5). A sentinel halted before the
// model started keeps it from starting. The report says each halt, and
// when it was lifted.
func TestHand_TheModelStopsWhileTheSentinelIsHaltedAndStartsAgain(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	s.halt.Store(&sentinel.Halt{Reason: sentinel.HaltNotHeard})
	r := newHandRig(t, s, obedient, obedient)
	done := r.run(context.Background())
	r.until("the hand looks at the sentinel a few times", func() bool { return strings.Count(r.log.String(), "the model starts") > 0 || s.looked.Load() > 5 })
	if len(r.starts(Train)) != 0 || strings.Contains(r.log.String(), "the model starts") {
		t.Fatalf("the model started under a halted sentinel:\n%s", r.log.String())
	}

	s.halt.Store(nil)
	r.until("the model started", func() bool { return len(r.starts(Train)) == 1 && len(r.starts(Answer)) == 1 })
	// A process can be asked to stop once it says it started: it puts its
	// ID down before it sets its trap.
	r.until("both processes said they started", func() bool {
		return strings.Contains(r.out.String(), "train: started\n") && strings.Contains(r.out.String(), "answer: started\n")
	})
	first := r.starts(Train)[0]
	s.halt.Store(&sentinel.Halt{Reason: sentinel.HaltOperator})
	r.gone("the first training process", first)
	r.until("the answering process asked to stop", func() bool { return strings.Count(r.out.String(), "asked") == 2 })
	// The hand asks first, and then writes why.
	r.until("the log to say why the model stopped", func() bool { return strings.Contains(r.log.String(), "the sentinel halted: the operator's stop") })
	if got := len(r.starts(Train)); got != 1 {
		t.Fatalf("the model halted, and %d training processes started", got)
	}

	s.halt.Store(nil)
	r.until("the model started again", func() bool { return len(r.starts(Train)) == 2 && len(r.starts(Answer)) == 2 })
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	if len(rep.Halts) != 1 || rep.Halts[0].Reason != sentinel.HaltOperator || rep.Halts[0].Halted.IsZero() || rep.Halts[0].Lifted.Before(rep.Halts[0].Halted) {
		t.Fatalf("the report's halts: %+v", rep.Halts)
	}
	if n := len(exitsOf(rep, Train)); n != 2 || exitsOf(rep, Train)[0].How != "stopped when asked" {
		t.Fatalf("the training processes: %+v", exitsOf(rep, Train))
	}
	if !strings.Contains(r.log.String(), "the model starts again: the sentinel goes on") {
		t.Fatalf("the log does not say the model started again:\n%s", r.log.String())
	}
}

// A model that a halt has stopped is not stopped again, nor put on the report
// again, when the daemon stops while the halt stands.
func TestHand_AHaltedModelIsOnTheReportOnce(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, obedient, "")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := r.run(ctx)
	r.until("the training said it started", func() bool { return strings.Contains(r.out.String(), "train: started\n") })
	s.halt.Store(&sentinel.Halt{Reason: sentinel.HaltOperator})
	r.gone("the training", r.starts(Train)[0])
	looked := s.looked.Load()
	r.until("the hand has looked at the sentinel again", func() bool { return s.looked.Load() > looked+1 })
	stop()
	rep := <-done
	if len(rep.Exits) != 1 || rep.Exits[0].How != "stopped when asked" || len(rep.Halts) != 1 || !rep.Halts[0].Lifted.IsZero() {
		t.Fatalf("the report: %+v, %+v", rep.Exits, rep.Halts)
	}
}

// A sentinel whose run ended because the ring moved on stops the model,
// and the report says the server stands by.
func TestHand_ASentinelTheRingMovedOnFromStopsTheModel(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, obedient, "")
	done := r.run(context.Background())
	r.until("the model started", func() bool { return len(r.starts(Train)) == 1 })
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeMoved}}
	rep := <-done
	if rep.Stopped != "the ring moved on: the server stands by" || len(rep.Exits) != 1 {
		t.Fatalf("the ring moved on: %q, %+v", rep.Stopped, rep.Exits)
	}
}

// After the lift each process of the model starts as it did at the first
// start: a failure is paused by the configured pause, and not by where a
// row of failures before the halt had brought it (ADR 0045, decision 4:
// the model starts again).
func TestHand_AfterTheLiftAFailureIsPausedAsAtTheFirstStart(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, obedient, failing)
	done := r.run(context.Background())
	r.until("the answering process failed four times in a row", func() bool { return len(r.starts(Answer)) >= 4 })
	s.halt.Store(&sentinel.Halt{Reason: sentinel.HaltOperator})
	r.until("the model stopped", func() bool { return strings.Contains(r.log.String(), "the sentinel halted: the operator's stop") })
	at := len(r.log.String())
	s.halt.Store(nil)
	r.until("a failure after the lift", func() bool { return strings.Contains(r.log.String()[at:], "started again after a pause") })
	after := r.log.String()[at:]
	if !strings.Contains(after, "in=20ms") {
		t.Fatalf("the first failure after the lift is not paused by the configured pause:\n%s", after)
	}
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	<-done
}
