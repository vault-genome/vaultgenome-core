// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hand is the ring's hand (ADR 0045, decision 1). On a fleet
// server acp-bootstrap runs, under genome.ring, the server's sentinel and
// the operator's two command lines: the one that trains the model and the
// one that answers with it. The hand starts the model only once the
// sentinel holds the words of as many custodians as give a key back —
// after a restore, each naming it — and stops the model when the sentinel
// stops, ends or can no longer be heard: each process is asked first, and
// killed after a grace, with every process it started. A guard stands
// between the hand and each of them, and sees to that: also when the daemon
// is gone, or stands still.
//
// The hand writes no file. The processes are the operator's, and so is
// what they write; their output goes on, a line at a time under the name
// of its process, to where the daemon's goes. A command runs in the
// foreground: what it leaves running when it ends is killed with it.
//
// It runs where the daemons run (linux) and, for its tests, on darwin, where
// a guard holds the group of its process and nothing that left it.
package hand

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// Sentinel is the server's sentinel as the hand runs it
// (sentinel.Sentinel).
type Sentinel interface {
	// Run watches until its context ends, or until the sentinel stops by
	// itself: a wire fired, or it cannot write its outbox.
	Run(ctx context.Context) (sentinel.Result, error)
	// WordsHeld is how many custodians' words it holds that it took.
	WordsHeld() int
	// LastHeartbeat is when it last wrote a heartbeat, and false before
	// its first.
	LastHeartbeat() (time.Time, bool)
	// Halted says why it is halted while it runs — under the operator's
	// stop, or its custodians not heard (ADR 0045, decisions 3 and 5) —,
	// and false while it goes on: as soon as it is so, though the
	// sentinel's run is held up and has yet to come to it.
	Halted() (sentinel.Halt, bool)
}

// Command is one of the operator's command lines: what it runs, and what
// it adds to the daemon's environment (KEY=VALUE).
type Command struct {
	Argv []string
	Env  []string
}

// The names of the hand's two processes, in its log, in the output it
// passes on and in its report.
const (
	Train  = "train"
	Answer = "answer"
)

// TailBytes is how much of the end of a process's output its exit keeps.
const TailBytes = 2 << 10

// DefaultPause is the pause before a process that failed is started
// again, when Config.Pause is zero.
const DefaultPause = time.Second

// Config is what the hand runs, and how.
type Config struct {
	Sentinel Sentinel
	// Words is how many custodians' words the sentinel holds before the
	// model starts: as many as give a key back (the policy's threshold).
	Words int
	// Train and Answer are the operator's command lines. One of them may
	// be absent: a server that only answers, or only trains.
	Train, Answer *Command
	// Grace is how long a process that was asked to stop has, with whatever
	// it started, before it is killed. The sentinel the hand stopped has as
	// long to end.
	Grace time.Duration
	// Deaf is how long the sentinel may go without a heartbeat before the
	// hand holds it as one that cannot be heard: the policy's heartbeat
	// timeout. Until its first heartbeat it is counted from its start. The
	// guards of the model's processes kill them once the hand itself has not
	// looked for half of it.
	Deaf time.Duration
	// Every is how often the hand looks at the sentinel and the processes: an
	// eighth of Deaf at the most.
	Every time.Duration
	// Pause is how long the hand waits before it starts again a process
	// that failed — that ended by itself, other than with status 0. Each
	// failure in a row doubles it, up to sixty times Pause; a process that
	// ran for that long starts the row again. Zero: DefaultPause.
	Pause time.Duration
	// Clock is the hand's clock, by which it reads the sentinel's
	// heartbeats: the daemon's, which is the sentinel's.
	Clock func() time.Time
	Log   *slog.Logger
	// Out takes the processes' output, a line at a time, each line under
	// the name of its process. Nil: each process's output is kept only as
	// the tail of its exit.
	Out io.Writer
}

func (c Config) check() error {
	switch {
	case c.Sentinel == nil:
		return errors.New("hand: no sentinel: the model runs only under one")
	case c.Words < 1:
		return fmt.Errorf("hand: the model starts once the sentinel holds %d words; it holds those of at least one custodian first", c.Words)
	case c.Train == nil && c.Answer == nil:
		return errors.New("hand: neither a command that trains nor one that answers: there is no model to run")
	case c.Grace <= 0 || c.Deaf <= 0 || c.Every <= 0 || c.Pause < 0:
		return fmt.Errorf("hand: grace %s, deaf %s, every %s and pause %s: each is a time, and only the pause may be zero", c.Grace, c.Deaf, c.Every, c.Pause)
	case 8*c.Every > c.Deaf:
		return fmt.Errorf("hand: it looks every %s, and holds a sentinel not heard after %s: it looks eight times in that at the least, for its guards take it for gone when it has not looked for half of it", c.Every, c.Deaf)
	case c.Clock == nil || c.Log == nil:
		return errors.New("hand: a clock and a log are required")
	}
	for name, cmd := range map[string]*Command{Train: c.Train, Answer: c.Answer} {
		if cmd != nil && (len(cmd.Argv) == 0 || cmd.Argv[0] == "") {
			return fmt.Errorf("hand: the %s command names nothing to run", name)
		}
	}
	return nil
}

// Report is how a run of the hand went.
type Report struct {
	// Sentinel and Err are what the sentinel's run returned. Err is also
	// set when the sentinel the hand stopped did not end within the grace.
	Sentinel sentinel.Result
	Err      error
	// Started is when the model was started; zero if it never was.
	Started time.Time
	// Stopped says why the model stopped, or why it never started.
	Stopped string
	// Halts are the times the model stood stopped under a halted sentinel,
	// in order.
	Halts []Halt
	// Exits are the processes the hand started, as each ended, in order.
	Exits []Exit
}

// Halt is a time the model stood stopped under a halted sentinel: why,
// from when, and until when — zero while it had not gone on again.
type Halt struct {
	Reason         string
	Halted, Lifted time.Time
}

// Exit is how a process the hand started ended.
type Exit struct {
	Name           string
	Started, Ended time.Time
	// Code is its exit status; -1 when a signal ended it, or it did not
	// start.
	Code int
	// How says how it ended: by itself, when asked, or killed, after the
	// grace or by its guard; or that it did not start.
	How string
	// Tail is the end of its output, at most TailBytes.
	Tail string
}

// ran is what the sentinel's run returned.
type ran struct {
	res sentinel.Result
	err error
}

// Run runs the sentinel, and the model once the sentinel holds the words
// it needs, until the sentinel ends or ctx does. The model stops first:
// each process is asked, and killed after the grace. When ctx ends — the
// daemon stops — and when the sentinel is not heard, the hand stops the
// sentinel after the model, so that it watches until the model is down.
// While the sentinel is halted the model is stopped, and it starts again
// when the sentinel goes on and holds the words: the same server, the same
// turn, from the state the sentinel sealed (ADR 0045, decision 4).
//
// While it runs, whatever loses its parent below this process comes to it: what
// a guard that was killed has left, and what the program's other commands leave,
// which is let go on, and waited for once it has ended.
func Run(ctx context.Context, cfg Config) (Report, error) {
	if err := cfg.check(); err != nil {
		return Report{}, err
	}
	if err := adopts(1); err != nil {
		return Report{}, fmt.Errorf("hand: %w", err)
	}
	defer func() { _ = adopts(0) }()
	if cfg.Pause == 0 {
		cfg.Pause = DefaultPause
	}
	h := &hand{cfg: cfg, out: &lines{w: cfg.Out}}
	for _, s := range []struct {
		name string
		cmd  *Command
	}{{Train, cfg.Train}, {Answer, cfg.Answer}} {
		if s.cmd != nil {
			h.slots = append(h.slots, &slot{name: s.name, cmd: s.cmd, pause: cfg.Pause})
		}
	}
	watch, stopWatching := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWatching()
	ended := make(chan ran, 1)
	go func() {
		res, err := cfg.Sentinel.Run(watch)
		ended <- ran{res, err}
	}()
	since := cfg.Clock()
	tick, reap := time.NewTicker(cfg.Every), time.NewTicker(reapEvery)
	defer tick.Stop()
	defer reap.Stop()
	var rep Report
	var ends reaper
	for {
		select {
		case r := <-ended:
			rep.Sentinel, rep.Err = r.res, r.err
			h.stop(&rep, endedBy(r))
			return rep, nil
		case <-ctx.Done():
			h.stop(&rep, "the daemon is stopping")
			stopWatching()
			h.await(&rep, ended)
			return rep, nil
		case <-reap.C:
			ends.look()
			continue
		case <-tick.C:
		}
		h.looks()
		now := cfg.Clock()
		last, beat := cfg.Sentinel.LastHeartbeat()
		if !beat {
			last = since
		}
		if silent := now.Sub(last); silent > cfg.Deaf {
			h.stop(&rep, fmt.Sprintf("the sentinel is not heard: no heartbeat for %s, and %s is the most the policy waits", silent.Round(time.Millisecond), cfg.Deaf))
			stopWatching()
			h.await(&rep, ended)
			return rep, nil
		}
		halt, halted := cfg.Sentinel.Halted()
		switch {
		case halted && h.up:
			h.up = false
			rep.Halts = append(rep.Halts, Halt{Reason: halt.Reason, Halted: now})
			h.stop(&rep, "the sentinel halted: "+haltReason(halt))
			continue
		case halted:
			continue
		case !h.up:
			if held := cfg.Sentinel.WordsHeld(); held >= cfg.Words {
				h.up = true
				if rep.Started.IsZero() {
					rep.Started = now
					cfg.Log.Info("the model starts: the sentinel holds the custodians' words", slog.Int("words_held", held), slog.Int("words_needed", cfg.Words))
				} else {
					rep.Halts[len(rep.Halts)-1].Lifted = now
					cfg.Log.Info("the model starts again: the sentinel goes on, and holds the custodians' words", slog.Int("words_held", held), slog.Int("words_needed", cfg.Words))
				}
				for _, s := range h.slots {
					s.pause = cfg.Pause
					h.start(&rep, s, now)
				}
			}
			continue
		}
		h.tend(&rep, now)
	}
}

// haltReason says why a sentinel halted, as the hand's report says it.
func haltReason(h sentinel.Halt) string {
	switch h.Reason {
	case sentinel.HaltOperator:
		return "the operator's stop"
	case sentinel.HaltNotHeard:
		return "its custodians are not heard"
	}
	return h.Reason
}

// endedBy says why the sentinel's run ended.
func endedBy(r ran) string {
	switch {
	case r.err != nil:
		return "the sentinel ended with an error: " + r.err.Error()
	case r.res.Outcome == sentinel.OutcomeCompromised:
		return "the sentinel reported a compromise"
	case r.res.Outcome == sentinel.OutcomeMoved:
		return "the ring moved on: the server stands by"
	default:
		return "the sentinel stopped"
	}
}

// hand is one run of the hand. up says that the model runs: started, and
// not stopped for a halt since.
type hand struct {
	cfg   Config
	out   *lines
	slots []*slot
	up    bool
}

// slot is one of the two commands, and the process the hand runs for it.
type slot struct {
	name string
	cmd  *Command
	p    *proc
	// again is when the process is started again after a failure; zero
	// when it is not to be — it finished, with status 0, or the model
	// stopped. pause is the pause after the next failure.
	again time.Time
	pause time.Duration
}

// start starts the process of a slot, and puts on the report a process
// that did not start, which is started again after a pause.
func (h *hand) start(rep *Report, s *slot, now time.Time) {
	s.again = time.Time{}
	p, err := startProc(s.name, s.cmd, h.out, h.cfg, now)
	if err != nil {
		rep.Exits = append(rep.Exits, Exit{Name: s.name, Started: now, Ended: now, Code: -1, How: "did not start: " + err.Error()})
		h.failed(s, now, now, "did not start: "+err.Error())
		return
	}
	s.p = p
}

// looks says to the guard of each process that the hand is there.
func (h *hand) looks() {
	for _, s := range h.slots {
		if s.p != nil {
			s.p.say(looks)
		}
	}
}

// tend puts each process that ended by itself on the report, and starts one
// that failed again when its pause has passed. What the process had left
// running its guard has killed.
func (h *hand) tend(rep *Report, now time.Time) {
	for _, s := range h.slots {
		if s.p != nil {
			if !s.p.ended() {
				continue
			}
			p := s.p
			s.p = nil
			e := p.exit(now)
			rep.Exits = append(rep.Exits, e)
			if e.Code == 0 {
				h.cfg.Log.Info("a process of the model finished, with status 0: it is not started again", slog.String("process", s.name))
				continue
			}
			h.failed(s, p.started, now, e.How)
			continue
		}
		if !s.again.IsZero() && !now.Before(s.again) {
			h.start(rep, s, now)
		}
	}
}

// failed schedules a slot whose process failed to start again: after the
// pause, which doubles for each failure in a row up to sixty times the
// first; a process that ran for that long starts the row again.
func (h *hand) failed(s *slot, started, now time.Time, how string) {
	longest := 60 * h.cfg.Pause
	if now.Sub(started) >= longest {
		s.pause = h.cfg.Pause
	}
	s.again = now.Add(s.pause)
	h.cfg.Log.Warn("a process of the model failed: it is started again after a pause", slog.String("process", s.name), slog.String("how", how), slog.Duration("in", s.pause))
	s.pause = min(2*s.pause, longest)
}

// stop stops the model: every process still running is asked, and those
// that have not ended when the grace has passed, or have left something
// running, are killed. One that had ended by itself is put on the report as
// such.
func (h *hand) stop(rep *Report, why string) {
	rep.Stopped = why
	if rep.Started.IsZero() {
		rep.Stopped = fmt.Sprintf("%s; the model had not started: the sentinel held %d of the %d words it waits for", why, h.cfg.Sentinel.WordsHeld(), h.cfg.Words)
	}
	var running []*slot
	for _, s := range h.slots {
		s.again = time.Time{}
		switch {
		case s.p == nil:
		case s.p.ended():
			rep.Exits = append(rep.Exits, s.p.exit(h.cfg.Clock()))
			s.p = nil
		default:
			s.p.ask()
			running = append(running, s)
		}
	}
	if len(running) == 0 {
		h.cfg.Log.Warn("the model stops", slog.String("why", rep.Stopped))
		return
	}
	h.cfg.Log.Warn("the model stops: each process is asked, and killed after the grace", slog.String("why", why), slog.Duration("grace", h.cfg.Grace))
	h.wait(running)
	for _, s := range running {
		if !s.p.ended() {
			s.p.kill()
		}
	}
	over, done := context.WithTimeout(context.Background(), killTime)
	defer done()
	// Each beside the other: one whose end takes long keeps nobody from the
	// other's.
	exits := make([]Exit, len(running))
	var ends sync.WaitGroup
	for i, s := range running {
		ends.Go(func() {
			s.p.await(over.Done())
			exits[i] = s.p.exit(h.cfg.Clock())
			s.p = nil
		})
	}
	ends.Wait()
	rep.Exits = append(rep.Exits, exits...)
}

// wait waits for the processes that were asked to stop to end, for no longer
// than the grace; their guards hear meanwhile that the hand is there.
func (h *hand) wait(asked []*slot) {
	over, look := time.NewTimer(h.cfg.Grace), time.NewTicker(h.cfg.Every)
	defer over.Stop()
	defer look.Stop()
	for _, s := range asked {
		for !s.p.ended() {
			select {
			case <-s.p.done:
			case <-look.C:
				h.looks()
			case <-over.C:
				return
			}
		}
	}
}

// await waits, for no longer than the grace, for the run of the sentinel
// the hand stopped to end.
func (h *hand) await(rep *Report, ended <-chan ran) {
	select {
	case r := <-ended:
		rep.Sentinel, rep.Err = r.res, r.err
	case <-time.After(h.cfg.Grace):
		rep.Err = fmt.Errorf("hand: the sentinel did not end within %s of being stopped", h.cfg.Grace)
		h.cfg.Log.Error("the sentinel did not end when stopped", slog.Duration("grace", h.cfg.Grace))
	}
}
