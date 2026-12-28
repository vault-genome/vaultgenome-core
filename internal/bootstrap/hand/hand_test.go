// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hand

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// testSentinel is a sentinel the test drives: the words it holds, its
// heartbeats, and how its run ends.
type testSentinel struct {
	words atomic.Int64
	beat  atomic.Int64
	end   chan ran
	// stopped is when its run's context ended, in Unix nanoseconds.
	stopped atomic.Int64
	// stuck: its run does not end when its context does, until the test
	// is over.
	stuck bool
	over  chan struct{}
	// halt is why it is halted, nil while it goes on; looked counts the
	// hand's looks at it.
	halt   atomic.Pointer[sentinel.Halt]
	looked atomic.Int64
}

func (s *testSentinel) Halted() (sentinel.Halt, bool) {
	s.looked.Add(1)
	if h := s.halt.Load(); h != nil {
		return *h, true
	}
	return sentinel.Halt{}, false
}

func newSentinel(t *testing.T, words int) *testSentinel {
	s := &testSentinel{end: make(chan ran, 1), over: make(chan struct{})}
	s.words.Store(int64(words))
	t.Cleanup(func() { close(s.over) })
	return s
}

func (s *testSentinel) Run(ctx context.Context) (sentinel.Result, error) {
	select {
	case r := <-s.end:
		return r.res, r.err
	case <-ctx.Done():
		s.stopped.Store(time.Now().UnixNano())
		if s.stuck {
			<-s.over
		}
		return sentinel.Result{Outcome: sentinel.OutcomeStopped}, nil
	}
}

func (s *testSentinel) WordsHeld() int { return int(s.words.Load()) }

func (s *testSentinel) LastHeartbeat() (time.Time, bool) {
	n := s.beat.Load()
	if n == 0 {
		return time.Time{}, false
	}
	return time.Unix(0, n), true
}

// beating keeps its heartbeat fresh until the test is over.
func (s *testSentinel) beating() {
	go func() {
		for {
			s.beat.Store(time.Now().UnixNano())
			select {
			case <-s.over:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
}

// grace is the rig's grace: long enough for a process that stops when
// asked to be scheduled and run its trap under the load of a whole test
// run, so that "stopped when asked" says what the process did, and not
// how busy the machine was. A test of the kill after the grace waits it
// out.
const grace = 3 * time.Second

// Scripts of the operator's commands. Each puts its process ID in
// $MARK/$NAME.started when it starts, and says "started" on its output.
const (
	obedient  = `echo "$$" >> "$MARK/$NAME.started"; trap 'echo asked; exit 0' TERM; echo started; while :; do sleep 0.02; done`
	stubborn  = `echo "$$" >> "$MARK/$NAME.started"; trap '' TERM; echo started; while :; do sleep 0.02; done`
	failing   = `echo "$$" >> "$MARK/$NAME.started"; echo failing; exit 3`
	finishing = `echo "$$" >> "$MARK/$NAME.started"; echo finished; exit 0`
	// parent starts a child in its group, which says it started once it
	// can be asked to stop and says so when it is, and names it.
	parent = `sh -c 'trap "echo child asked; exit 0" TERM; echo child started; while :; do sleep 0.02; done' & echo "$!" > "$MARK/$NAME.child"; echo "$$" >> "$MARK/$NAME.started"; trap 'exit 0' TERM; while :; do sleep 0.02; done`
	// leaves starts a child, and ends with it still running.
	leaves = `sleep 30 & echo "$!" > "$MARK/$NAME.child"; echo "$$" >> "$MARK/$NAME.started"; exit 5`
)

// rig is a run of the hand under test.
type rig struct {
	t    *testing.T
	s    *testSentinel
	cfg  Config
	mark string
	out  *lockedBuffer
	log  *lockedBuffer
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newHandRig(t *testing.T, s *testSentinel, train, answer string) *rig {
	t.Helper()
	r := &rig{t: t, s: s, mark: t.TempDir(), out: &lockedBuffer{}, log: &lockedBuffer{}}
	r.cfg = handConfig(s, r.mark, train, answer, r.log, r.out)
	t.Cleanup(func() {
		// The race detector tells of a guard's in what the guard's process says.
		if said := r.out.String(); strings.Contains(said, "DATA RACE") {
			t.Error(said)
		}
	})
	return r
}

// handConfig is a hand that runs the scripts given, each putting down what it
// does under mark; an empty one is no command.
func handConfig(s *testSentinel, mark, train, answer string, log, out io.Writer) Config {
	cmd := func(name, script string) *Command {
		if script == "" {
			return nil
		}
		return &Command{Argv: []string{"/bin/sh", "-c", script}, Env: []string{"MARK=" + mark, "NAME=" + name}}
	}
	return Config{
		Sentinel: s, Words: 2, Train: cmd(Train, train), Answer: cmd(Answer, answer),
		Grace: grace, Deaf: 2 * time.Second, Every: 10 * time.Millisecond, Pause: 20 * time.Millisecond,
		Clock: time.Now, Log: slog.New(slog.NewTextHandler(log, nil)), Out: out,
	}
}

// run runs the hand until ctx ends or the sentinel's run does. One that has not
// ended a minute after it began fails the test, and reports nothing.
func (r *rig) run(ctx context.Context) <-chan Report {
	ended, done := make(chan Report, 1), make(chan Report, 1)
	go func() {
		rep, err := Run(ctx, r.cfg)
		if err != nil {
			r.t.Errorf("the hand: %v", err)
		}
		ended <- rep
	}()
	go func() {
		select {
		case rep := <-ended:
			done <- rep
		case <-time.After(time.Minute):
			r.t.Error("the hand did not end within a minute")
			done <- Report{}
		}
	}()
	return done
}

// starts are the process IDs a command's process put down as it started.
func (r *rig) starts(name string) []int {
	raw, err := os.ReadFile(filepath.Join(r.mark, name+".started"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	var out []int
	for _, f := range strings.Fields(string(raw)) {
		n, err := strconv.Atoi(f)
		if err != nil {
			r.t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

// until waits, for no longer than five seconds, for what is said. A wait
// that runs out says what the hand logged, what the model's processes
// said, each line under its process's name — which of them started, set
// its trap, was asked to stop —, and of each process that put its ID down
// whether it runs still.
func (r *rig) until(what string, come func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !come(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatalf("not within five seconds: %s; the hand's log:\n%s\nwhat the processes said:\n%s\nthe processes: %s",
				what, r.log.String(), r.out.String(), r.processes())
		}
	}
}

// processes says, of every process a command of the model put its ID down
// for, whether it runs still or is gone: for a wait that runs out.
func (r *rig) processes() string {
	var says []string
	for _, name := range []string{Train, Answer} {
		raw, err := os.ReadFile(filepath.Join(r.mark, name+".started"))
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(string(raw)) {
			pid, err := strconv.Atoi(f)
			if err != nil {
				continue
			}
			state := "runs"
			if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
				state = "is gone"
			}
			says = append(says, fmt.Sprintf("%s %d %s", name, pid, state))
		}
	}
	if len(says) == 0 {
		return "none put its ID down"
	}
	return strings.Join(says, "; ")
}

// gone waits for a process to be gone; a zombie its new parent has not
// reaped yet is not.
func (r *rig) gone(what string, pid int) {
	r.t.Helper()
	r.until(what, func() bool { return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) })
}

func (r *rig) child(name string) int {
	r.t.Helper()
	var pid int
	r.until("the child of "+name+" named", func() bool {
		raw, err := os.ReadFile(filepath.Join(r.mark, name+".child"))
		if err != nil {
			return false
		}
		pid, err = strconv.Atoi(strings.TrimSpace(string(raw)))
		return err == nil
	})
	return pid
}

func exitsOf(rep Report, name string) []Exit {
	var out []Exit
	for _, e := range rep.Exits {
		if e.Name == name {
			out = append(out, e)
		}
	}
	return out
}

// The model starts only once the sentinel holds the words of as many
// custodians as give a key back, and stops when the sentinel ends: each
// process is asked, and ends. Their output goes on line by line under
// their names, and each exit keeps the end of it.
func TestHand_TheModelStartsOnceTheSentinelHoldsTheWords(t *testing.T) {
	s := newSentinel(t, 1)
	s.beating()
	r := newHandRig(t, s, obedient, obedient)
	done := r.run(context.Background())
	time.Sleep(200 * time.Millisecond)
	if n, m := len(r.starts(Train)), len(r.starts(Answer)); n+m != 0 {
		t.Fatalf("with one word of the two needed: %d trainings and %d answering processes started", n, m)
	}
	s.words.Store(2)
	r.until("both processes started", func() bool { return len(r.starts(Train)) == 1 && len(r.starts(Answer)) == 1 })
	r.until("both processes said they started", func() bool {
		return strings.Contains(r.out.String(), "train: started\n") && strings.Contains(r.out.String(), "answer: started\n")
	})
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeCompromised}}
	rep := <-done
	if rep.Started.IsZero() || rep.Stopped != "the sentinel reported a compromise" || rep.Sentinel.Outcome != sentinel.OutcomeCompromised || rep.Err != nil {
		t.Fatalf("the report: %+v", rep)
	}
	if len(rep.Exits) != 2 {
		t.Fatalf("exits %+v", rep.Exits)
	}
	for _, e := range rep.Exits {
		if e.How != "stopped when asked" || e.Code != 0 || !strings.Contains(e.Tail, "started") || !strings.Contains(e.Tail, "asked") || e.Ended.Before(e.Started) {
			t.Errorf("%s: %+v", e.Name, e)
		}
	}
	if !strings.Contains(r.out.String(), "train: asked\n") {
		t.Fatalf("the output passed on:\n%s", r.out.String())
	}
}

// A process that does not stop when asked is killed when the grace has
// passed; the other, asked at the same time, stops when asked.
func TestHand_AProcessThatDoesNotStopIsKilledAfterTheGrace(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, stubborn, obedient)
	done := r.run(context.Background())
	r.until("both processes said they started", func() bool {
		return strings.Contains(r.out.String(), "train: started\n") && strings.Contains(r.out.String(), "answer: started\n")
	})
	asked := time.Now()
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	took := time.Since(asked)
	if took < r.cfg.Grace || took > r.cfg.Grace+3*time.Second {
		t.Fatalf("the model stopped %s after it was asked; the grace is %s", took, r.cfg.Grace)
	}
	train, answer := exitsOf(rep, Train), exitsOf(rep, Answer)
	if len(train) != 1 || train[0].How != fmt.Sprintf("killed after the grace of %s", grace) || train[0].Code != -1 {
		t.Fatalf("the training: %+v", train)
	}
	if len(answer) != 1 || answer[0].How != "stopped when asked" || answer[0].Code != 0 {
		t.Fatalf("the answering: %+v", answer)
	}
	if rep.Stopped != "the sentinel stopped" {
		t.Fatalf("why: %q", rep.Stopped)
	}
	r.gone("the killed training", r.starts(Train)[0])
}

// A process is stopped with the processes it started; what a process
// leaves running when it ends by itself is killed, and the process is
// started again.
func TestHand_AProcessGoesWithItsGroup(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, parent, leaves)
	done := r.run(context.Background())
	first := r.child(Answer)
	r.gone("the child the answering process left running", first)
	r.until("the answering process started again", func() bool { return len(r.starts(Answer)) >= 2 })
	child := r.child(Train)
	r.until("the training's child said it started", func() bool { return strings.Contains(r.out.String(), "train: child started\n") })
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	r.gone("the training's child", child)
	if !strings.Contains(r.out.String(), "train: child asked\n") {
		t.Fatalf("the training's child was not asked to stop; the output passed on:\n%s", r.out.String())
	}
	answer := exitsOf(rep, Answer)
	if len(answer) < 1 || answer[0].How != "ended by itself with status 5" || answer[0].Code != 5 {
		t.Fatalf("the answering process: %+v", answer)
	}
}

// A process that fails is started again after a pause that doubles for
// each failure in a row; one that ran for sixty pauses starts the row
// again. One that ends with status 0 is not started again. How long a run
// takes is the machine's: each pause is held to the runs before it, as the
// report has them.
func TestHand_AFailedProcessIsStartedAgainAfterAPause(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	// The fourth run of the training runs for longer than sixty pauses.
	counted := `n=$(cat "$MARK/n" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$MARK/n"; ` + failing[:strings.Index(failing, "; exit 3")] + `; if [ "$n" -eq 4 ]; then sleep 1.4; fi; exit 3`
	r := newHandRig(t, s, counted, finishing)
	done := r.run(context.Background())
	r.until("six runs of the training", func() bool { return len(r.starts(Train)) >= 6 })
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	train := exitsOf(rep, Train)
	if len(train) < 5 {
		t.Fatalf("the training's exits: %+v", train)
	}
	for i, e := range train[:5] {
		if e.How != "ended by itself with status 3" {
			t.Fatalf("run %d of the training: %+v", i+1, e)
		}
	}
	// Pauses of 20, 40 and 80 ms after the first three; then the run of
	// 1.4 s, after which the row starts again: 20 ms, not 160.
	said := regexp.MustCompile(`it is started again after a pause" process=train how="ended by itself with status 3" in=(\S+)`).FindAllStringSubmatch(r.log.String(), -1)
	if len(said) < 4 {
		t.Fatalf("%d pauses in the log:\n%s", len(said), r.log.String())
	}
	pause := 20 * time.Millisecond
	for i := range 4 {
		took := train[i].Ended.Sub(train[i].Started)
		if took >= 1200*time.Millisecond {
			pause = 20 * time.Millisecond
		} else if i == 3 {
			t.Fatalf("the fourth run took %s", took)
		}
		if gap := train[i+1].Started.Sub(train[i].Ended); gap < pause || said[i][1] != pause.String() {
			t.Fatalf("after run %d, of %s, the pause is %s, and the log says %s; want %s", i+1, took, gap, said[i][1], pause)
		}
		pause *= 2
	}
	answer := exitsOf(rep, Answer)
	if len(answer) != 1 || answer[0].How != "ended by itself with status 0" || len(r.starts(Answer)) != 1 {
		t.Fatalf("the answering process that finished: %+v, started %d times", answer, len(r.starts(Answer)))
	}
}

// A process that a signal ends, as the system ends one when memory runs out, is
// put on the report with its signal, and is started again as any that failed.
func TestHand_AProcessThatASignalEndsIsStartedAgain(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, `echo "$$" >> "$MARK/$NAME.started"; kill -KILL "$$"`, "")
	done := r.run(context.Background())
	r.until("the training started again", func() bool { return len(r.starts(Train)) >= 2 })
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	if e := exitsOf(<-done, Train); len(e) == 0 || e[0].How != "ended by itself: signal: killed" || e[0].Code != -1 {
		t.Fatalf("the training: %+v", e)
	}
}

// A sentinel that does not write a heartbeat for longer than the policy
// waits is not heard: the model stops, and then the sentinel. One that has
// not written its first is counted from its start; the model it holds no
// words for has not started.
func TestHand_ASentinelNotHeardStopsTheModel(t *testing.T) {
	s := newSentinel(t, 2)
	beat := time.Now()
	s.beat.Store(beat.UnixNano())
	r := newHandRig(t, s, obedient, "")
	r.cfg.Deaf = 400 * time.Millisecond
	rep := <-r.run(context.Background())
	if took := time.Since(beat); took < r.cfg.Deaf || took > r.cfg.Deaf+2*time.Second {
		t.Fatalf("the model stopped %s after the last heartbeat; the policy waits %s", took, r.cfg.Deaf)
	}
	if !strings.HasPrefix(rep.Stopped, "the sentinel is not heard: no heartbeat for ") || rep.Started.IsZero() || rep.Sentinel.Outcome != sentinel.OutcomeStopped || rep.Err != nil {
		t.Fatalf("the report: %+v", rep)
	}
	train := exitsOf(rep, Train)
	if len(train) != 1 || train[0].How != "stopped when asked" {
		t.Fatalf("the training: %+v", train)
	}
	if stopped := time.Unix(0, s.stopped.Load()); s.stopped.Load() == 0 || stopped.Before(train[0].Ended) {
		t.Fatalf("the sentinel was stopped at %s, the model at %s: the model stops first", stopped, train[0].Ended)
	}

	never := newSentinel(t, 1)
	r = newHandRig(t, never, obedient, "")
	r.cfg.Deaf = 300 * time.Millisecond
	began := time.Now()
	rep = <-r.run(context.Background())
	if took := time.Since(began); took < r.cfg.Deaf || took > r.cfg.Deaf+2*time.Second {
		t.Fatalf("a sentinel with no heartbeat yet was held not heard after %s; the policy waits %s", took, r.cfg.Deaf)
	}
	if !strings.Contains(rep.Stopped, "the sentinel is not heard") || !strings.Contains(rep.Stopped, "the model had not started: the sentinel held 1 of the 2 words it waits for") || !rep.Started.IsZero() || len(rep.Exits) != 0 {
		t.Fatalf("the report: %+v", rep)
	}
}

// When the daemon stops, the model stops first and then the sentinel, so
// that it watches until the model is down. A sentinel that then does not
// end within the grace is said to.
func TestHand_TheDaemonStoppingStopsTheModelBeforeTheSentinel(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, obedient, obedient)
	ctx, cancel := context.WithCancel(context.Background())
	done := r.run(ctx)
	r.until("both processes said they started", func() bool {
		return strings.Contains(r.out.String(), "train: started\n") && strings.Contains(r.out.String(), "answer: started\n")
	})
	cancel()
	rep := <-done
	if rep.Stopped != "the daemon is stopping" || len(rep.Exits) != 2 || rep.Err != nil || rep.Sentinel.Outcome != sentinel.OutcomeStopped {
		t.Fatalf("the report: %+v", rep)
	}
	stopped := time.Unix(0, s.stopped.Load())
	for _, e := range rep.Exits {
		if e.How != "stopped when asked" || stopped.Before(e.Ended) {
			t.Fatalf("%s ended at %s (%s); the sentinel was stopped at %s", e.Name, e.Ended, e.How, stopped)
		}
	}

	stuck := newSentinel(t, 2)
	stuck.stuck = true
	stuck.beating()
	r = newHandRig(t, stuck, obedient, "")
	ctx, cancel = context.WithCancel(context.Background())
	done = r.run(ctx)
	r.until("the training said it started", func() bool { return strings.Contains(r.out.String(), "train: started\n") })
	cancel()
	cancelled := time.Now()
	rep = <-done
	if rep.Err == nil || !strings.Contains(rep.Err.Error(), fmt.Sprintf("the sentinel did not end within %s of being stopped", grace)) {
		t.Fatalf("a sentinel that did not end: %+v", rep)
	}
	if took := time.Since(cancelled); took > 2*r.cfg.Grace+2*time.Second {
		t.Fatalf("the hand waited %s for the model and the sentinel; a grace of %s for each", took, r.cfg.Grace)
	}
}

// A command that does not start — there is no such program, or the system
// cannot run it — is tried again after the pause, as one that failed; the
// other runs.
func TestHand_ACommandThatDoesNotStartIsTriedAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		is  func(path string) error
		how string
	}{
		"no such program":             {func(string) error { return nil }, "no such file or directory"},
		"no program the system knows": {func(path string) error { return os.WriteFile(path, []byte{0, 1, 2}, 0o755) }, "exec format error"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSentinel(t, 2)
			s.beating()
			r := newHandRig(t, s, "", obedient)
			trainer := filepath.Join(r.mark, "trainer")
			if err := tc.is(trainer); err != nil {
				t.Fatal(err)
			}
			r.cfg.Train = &Command{Argv: []string{trainer}}
			done := r.run(context.Background())
			r.until("the answering process said it started", func() bool { return strings.Contains(r.out.String(), "answer: started\n") })
			r.until("the training to be tried again", func() bool {
				return strings.Count(r.log.String(), "a process of the model failed: it is started again after a pause") >= 2
			})
			s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
			rep := <-done
			for _, e := range exitsOf(rep, Train) {
				if !strings.HasPrefix(e.How, "did not start: ") || !strings.HasSuffix(e.How, tc.how) || e.Code != -1 {
					t.Fatalf("the training: %+v", e)
				}
			}
			if answer := exitsOf(rep, Answer); len(answer) != 1 || answer[0].How != "stopped when asked" {
				t.Fatalf("the answering process: %+v", answer)
			}
		})
	}
}

// What a process says goes on line by line under its name: a line longer
// than the hand holds goes on in pieces, and a last line with no end goes
// on when the process ends. Its exit keeps the last TailBytes.
func TestHand_OutputGoesOnLineByLine(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	long := strings.Repeat("x", 2*maxLine+7)
	t.Setenv("HAND_TEST_FROM_THE_DAEMON", "one")
	r := newHandRig(t, s, `printf '%s\ntwo\n' "$HAND_TEST_FROM_THE_DAEMON"; printf '`+long+`'; exit 0`, "")
	done := r.run(context.Background())
	r.until("the training ended", func() bool { return strings.Contains(r.out.String(), "train: xxxxxxx\n") })
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	want := "train: one\ntrain: two\ntrain: " + long[:maxLine] + "\ntrain: " + long[maxLine:2*maxLine] + "\ntrain: xxxxxxx\n"
	if got := r.out.String(); got != want {
		t.Fatalf("the output passed on (%d bytes), want %d bytes", len(got), len(want))
	}
	train := exitsOf(rep, Train)
	if len(train) != 1 || len(train[0].Tail) != TailBytes || !strings.HasSuffix(train[0].Tail, "xxxxxxx") {
		t.Fatalf("the training's exit keeps %d bytes", len(train[0].Tail))
	}

	// With nowhere to pass it on, the output is kept as the tail only.
	quiet := newSentinel(t, 2)
	quiet.beating()
	r = newHandRig(t, quiet, `echo "$$" >> "$MARK/$NAME.started"; echo said; exit 0`, "")
	r.cfg.Out = nil
	done = r.run(context.Background())
	r.until("the training ran", func() bool { return len(r.starts(Train)) == 1 })
	time.Sleep(100 * time.Millisecond)
	quiet.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep = <-done
	if train := exitsOf(rep, Train); len(train) != 1 || train[0].Tail != "said\n" || r.out.String() != "" {
		t.Fatalf("the training with nowhere to say it: %+v", train)
	}
}

// A sentinel whose run ends with an error stops the model, and the report
// says what the error was.
func TestHand_ASentinelThatEndsWithAnErrorStopsTheModel(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, obedient, "")
	done := r.run(context.Background())
	r.until("the training said it started", func() bool { return strings.Contains(r.out.String(), "train: started\n") })
	s.end <- ran{err: errors.New("the outbox cannot be written")}
	rep := <-done
	if rep.Stopped != "the sentinel ended with an error: the outbox cannot be written" || rep.Err == nil || len(rep.Exits) != 1 || rep.Exits[0].How != "stopped when asked" {
		t.Fatalf("the report: %+v", rep)
	}
}

// The pause before a process that keeps failing is started again grows
// to sixty first pauses, and no further; a process that ran for as long as
// that starts the row again, and one that ran for a moment less does not. The
// hand looks here at times that the test gives, once a millisecond: a process
// that a busy machine runs for longer than it should would start the row again.
func TestHand_ThePauseGrowsToSixtyFirstOnes(t *testing.T) {
	r := newHandRig(t, newSentinel(t, 2), failing, "")
	r.cfg.Pause = 5 * time.Millisecond
	s := &slot{name: Train, cmd: &Command{Argv: []string{filepath.Join(t.TempDir(), "absent")}}, pause: r.cfg.Pause}
	h, rep := &hand{cfg: r.cfg, slots: []*slot{s}}, Report{}
	at := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	h.start(&rep, s, at)
	for range 1300 {
		at = at.Add(time.Millisecond)
		h.tend(&rep, at)
	}
	var pauses []int64
	for i := 1; i < len(rep.Exits); i++ {
		pauses = append(pauses, rep.Exits[i].Started.Sub(rep.Exits[i-1].Ended).Milliseconds())
	}
	if want := []int64{5, 10, 20, 40, 80, 160, 300, 300, 300}; !slices.Equal(pauses, want) {
		t.Fatalf("the pauses are %v ms; want %v", pauses, want)
	}
	for _, tc := range []struct{ ran, pause time.Duration }{
		{299 * time.Millisecond, 300 * time.Millisecond},
		{300 * time.Millisecond, 5 * time.Millisecond},
		{0, 10 * time.Millisecond},
	} {
		h.failed(s, at.Add(-tc.ran), at, "it failed")
		if pause := s.again.Sub(at); pause != tc.pause {
			t.Errorf("after a run of %s the pause is %s; want %s", tc.ran, pause, tc.pause)
		}
	}
}

// A process that ended by itself just before the model is stopped — the
// hand has not looked at it since — is put on the report as having ended
// by itself, and is not asked.
func TestHand_AProcessThatEndedBeforeTheStopIsNotSaidToBeAsked(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, finishing, "")
	r.cfg.Every, r.cfg.Deaf = time.Second, 8*time.Second
	done := r.run(context.Background())
	r.until("the training finished", func() bool { return strings.Contains(r.out.String(), "train: finished\n") })
	// Its last line is passed on before it has ended: the test waits for
	// the process to be gone, and for the hand's wait on it to have
	// returned, a moment after. The hand next looks a second later.
	r.gone("the training that finished", r.starts(Train)[0])
	time.Sleep(100 * time.Millisecond)
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	if train := exitsOf(rep, Train); len(train) != 1 || train[0].How != "ended by itself with status 0" {
		t.Fatalf("the training that finished: %+v", train)
	}
}

// What the hand is given is held to what it needs.
func TestHand_ItsConfigIsHeldToWhatItNeeds(t *testing.T) {
	s := newSentinel(t, 2)
	for name, tc := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"no sentinel":      {func(c *Config) { c.Sentinel = nil }, "no sentinel"},
		"no words":         {func(c *Config) { c.Words = 0 }, "holds those of at least one custodian first"},
		"no command":       {func(c *Config) { c.Train, c.Answer = nil, nil }, "there is no model to run"},
		"an empty command": {func(c *Config) { c.Answer = &Command{} }, "the answer command names nothing to run"},
		"a nameless one":   {func(c *Config) { c.Train = &Command{Argv: []string{""}} }, "the train command names nothing to run"},
		"no grace":         {func(c *Config) { c.Grace = 0 }, "only the pause may be zero"},
		"no deafness":      {func(c *Config) { c.Deaf = 0 }, "only the pause may be zero"},
		"no look":          {func(c *Config) { c.Every = 0 }, "only the pause may be zero"},
		"a negative pause": {func(c *Config) { c.Pause = -time.Second }, "only the pause may be zero"},
		"looks too seldom": {func(c *Config) { c.Every = c.Deaf/8 + 1 }, "it looks eight times in that at the least"},
		"no clock":         {func(c *Config) { c.Clock = nil }, "a clock and a log are required"},
		"no log":           {func(c *Config) { c.Log = nil }, "a clock and a log are required"},
	} {
		r := newHandRig(t, s, obedient, obedient)
		tc.edit(&r.cfg)
		if _, err := Run(context.Background(), r.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r := newHandRig(t, s, obedient, obedient)
	r.cfg.Every = r.cfg.Deaf / 8
	if err := r.cfg.check(); err != nil {
		t.Errorf("a hand that looks eight times in the timeout: %v", err)
	}
}
