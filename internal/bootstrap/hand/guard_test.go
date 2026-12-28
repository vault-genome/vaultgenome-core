// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hand

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// A guard is this program run once more, and leaves before anything counts what
// it ran. Where the run counts what the tests cover, a guard is one from
// TestMain, not from the package's init, and leaves as a program does: go test
// (GOCOVERDIR is its own) then counts what the guards ran with the rest.
const countedGuard = guardName + ", counted"

var _ = func() bool {
	if os.Args[0] != guardName || os.Getenv("GOCOVERDIR") == "" {
		return false
	}
	runtime.LockOSThread() // TestMain runs on the program's first thread too
	os.Args[0] = countedGuard
	return true
}()

// TestMain runs the tests, or, in a process a test started as one, the daemon
// whose end the test is about (rig.daemon).
func TestMain(m *testing.M) {
	if os.Args[0] == countedGuard {
		guards()
		os.Exit(0)
	}
	if mark := os.Getenv("HAND_TEST_DAEMON"); mark != "" {
		s := &testSentinel{over: make(chan struct{})}
		s.words.Store(2)
		s.beating()
		cfg := handConfig(s, mark, os.Getenv("HAND_TEST_TRAIN"), os.Getenv("HAND_TEST_ANSWER"), os.Stderr, os.Stdout)
		cfg.Deaf = 4 * time.Second
		rep, err := Run(context.Background(), cfg)
		fmt.Fprintln(os.Stderr, rep, err)
		os.Exit(1) // a test ends it
	}
	os.Exit(m.Run())
}

// daemon runs the hand in a process of its own, which the test ends: what it
// logs and passes on goes to the rig's log and output.
func (r *rig) daemon(train, answer string) *os.Process {
	r.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		r.t.Fatal(err)
	}
	return r.daemonOf(exe, train, answer)
}

// daemonOf is daemon, of the test's program in the file exe.
func (r *rig) daemonOf(exe, train, answer string) *os.Process {
	r.t.Helper()
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "HAND_TEST_DAEMON="+r.mark, "HAND_TEST_TRAIN="+train, "HAND_TEST_ANSWER="+answer)
	cmd.Stdout, cmd.Stderr = r.out, r.log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process
}

// parentOf is the process that started pid: its guard.
func (r *rig) parentOf(pid int) int {
	r.t.Helper()
	raw, err := exec.Command("ps", "-o", "ppid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		r.t.Fatalf("the parent of process %d: %v", pid, err)
	}
	parent, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		r.t.Fatal(err)
	}
	return parent
}

// named waits until the guards have named n processes to the hand: one says
// that it started before its guard says so, and what no guard has named the
// hand does not know of.
func (r *rig) named(n int) {
	r.t.Helper()
	r.until("the guards named what they started", func() bool {
		return strings.Count(r.log.String(), "a process of the model starts") >= n
	})
}

// both waits until the training, whose child it returns too, and the
// answering run.
func (r *rig) both() (train, child, answer int) {
	r.t.Helper()
	r.until("the model runs", func() bool {
		said := r.out.String()
		return strings.Contains(said, "train: child started\n") && strings.Contains(said, "answer: started\n") && len(r.starts(Train)) == 1
	})
	r.named(2)
	return r.starts(Train)[0], r.child(Train), r.starts(Answer)[0]
}

// The model does not outlive the daemon: once that is killed, and every process
// of its group, nothing of the model runs, neither what a process started nor
// one that does not stop when asked.
func TestGuard_TheModelGoesWithTheDaemon(t *testing.T) {
	r := newHandRig(t, newSentinel(t, 2), parent, stubborn)
	d := r.daemon(parent, stubborn)
	train, child, answer := r.both()
	if err := syscall.Kill(-d.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	killed := time.Now()
	r.gone("the training", train)
	r.gone("the training's child", child)
	r.gone("the answering", answer)
	if took := time.Since(killed); took > 2*time.Second {
		t.Errorf("the model ran on for %s after the daemon was killed", took)
	}
}

// A daemon that stands still loses its model once its hand has not looked for
// half of the time after which a sentinel is not heard: before the custodians
// move the model elsewhere. When it goes on, the hand says what became of the
// model, and starts it again.
func TestGuard_ADaemonThatStandsStillLosesItsModel(t *testing.T) {
	r := newHandRig(t, newSentinel(t, 2), parent, stubborn)
	d := r.daemon(parent, stubborn)
	train, child, answer := r.both()
	stood := time.Now()
	if err := d.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	r.gone("the training", train)
	took := time.Since(stood)
	r.gone("the training's child", child)
	r.gone("the answering", answer)
	if err := d.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	// Its last look was before it stood still, and on a loaded machine not just before.
	if took < 1500*time.Millisecond || took > 2800*time.Millisecond {
		t.Errorf("the model was killed %s after the daemon stood still; its guards wait for %s", took, 2*time.Second)
	}
	r.until("the model runs again", func() bool { return len(r.starts(Train)) == 2 && len(r.starts(Answer)) == 2 })
	became := func() int {
		return strings.Count(r.log.String(), `how="killed by its guard: the hand had not looked for 2s"`)
	}
	r.until("the log says what became of the model", func() bool { return became() >= 2 })
	if n := became(); n != 2 {
		t.Errorf("what became of the model is in the log %d times:\n%s", n, r.log.String())
	}
}

// A guard that is killed takes its process along, and what is in its group:
// the hand says so, and starts the process again under another.
func TestGuard_AGuardThatIsKilledTakesItsProcess(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, parent, stubborn)
	done := r.run(context.Background())
	train, child, answer := r.both()
	for _, pid := range []int{train, answer} {
		if err := syscall.Kill(r.parentOf(pid), syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
	}
	r.gone("the training", train)
	r.gone("the training's child", child)
	r.gone("the answering", answer)
	r.until("the model runs again", func() bool { return len(r.starts(Train)) == 2 && len(r.starts(Answer)) == 2 })
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	for _, name := range []string{Train, Answer} {
		if e := exitsOf(rep, name); len(e) != 2 || e[0].How != "killed: its guard was gone" || e[0].Code != -1 {
			t.Errorf("the %s process: %+v", name, e)
		}
	}
}

// A guard that is asked to stop stays, as a service manager asks every process
// of the service: what it guards runs on, and is stopped by the hand.
func TestGuard_AGuardAskedToStopStays(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, "", obedient)
	done := r.run(context.Background())
	r.until("the answering said it started", func() bool { return strings.Contains(r.out.String(), "answer: started\n") })
	answer := r.starts(Answer)[0]
	guard := r.parentOf(answer)
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		if err := syscall.Kill(guard, sig); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if r.parentOf(answer) != guard || strings.Contains(r.out.String(), "asked") {
		t.Fatalf("the answering after its guard was asked to stop: %s", r.processes())
	}
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	if e := exitsOf(<-done, Answer); len(e) != 1 || e[0].How != "stopped when asked" || e[0].Code != 0 {
		t.Fatalf("the answering: %+v", e)
	}
}

// What a process started has the grace to end in as the process has, though
// the process has ended before it, and is killed after it.
func TestGuard_WhatAProcessStartedHasTheGrace(t *testing.T) {
	for name, tc := range map[string]struct {
		asked, said string
		grace       time.Duration
		how         string
	}{
		"it ends half a second after it was asked": {"sleep 0.5; echo child saved; exit 0", "child started\nchild saved\n", time.Minute, "stopped when asked"}, // half a second and what a loaded machine adds
		"it does not end":                          {"echo child asked", "child started\nchild asked\n", time.Second, "stopped when asked; what it had started was killed after the grace of 1s"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSentinel(t, 2)
			s.beating()
			// The child holds nothing of its parent's: the hand waits for it, and
			// not for an output that is still open.
			r := newHandRig(t, s, `sh -c 'trap "`+tc.asked+`" TERM; echo child started; while :; do sleep 0.02; done' > "$MARK/child.said" 2>/dev/null & echo "$!" > "$MARK/$NAME.child"; `+
				`echo "$$" >> "$MARK/$NAME.started"; trap 'exit 0' TERM; echo started; while :; do sleep 0.02; done`, "")
			r.cfg.Grace = tc.grace
			said := func() string { raw, _ := os.ReadFile(r.mark + "/child.said"); return string(raw) }
			done := r.run(context.Background())
			r.until("the training and its child started", func() bool {
				return strings.Contains(r.out.String(), "train: started\n") && said() == "child started\n"
			})
			s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
			if e := exitsOf(<-done, Train); len(e) != 1 || e[0].How != tc.how || e[0].Code != 0 {
				t.Errorf("the training: %+v", e)
			}
			if said() != tc.said {
				t.Errorf("the training's child said %q", said())
			}
			if err := syscall.Kill(r.child(Train), 0); err == nil {
				t.Error("the training's child runs on after the hand has ended")
			}
		})
	}
}

// A guard waits for the hand from its start, and anew from each of the hand's
// looks: however long the hand was silent before, what it guards is killed
// once nothing came for the limit, and not sooner.
func TestGuard_CountsTheSilenceFromTheLastLook(t *testing.T) {
	for name, came := range map[string]int{"it hears nothing at all": 0, "it hears three looks, each late": 3} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newHandRig(t, newSentinel(t, 2), "", obedient)
			r.cfg.Deaf = 4 * time.Second
			limit := r.cfg.Deaf / 2
			// The guard counts from between these two: no sooner than before, no later than last.
			before := time.Now()
			p, err := startProc(Answer, r.cfg.Answer, &lines{w: r.out}, r.cfg, before)
			if err != nil {
				t.Fatal(err)
			}
			r.until("the answering said it started", func() bool { return strings.Contains(r.out.String(), "answer: started\n") })
			last := time.Now()
			for i := range came {
				time.Sleep(limit * 7 / 10)
				if p.ended() {
					t.Fatalf("killed before look %d, %s after the one before it", i+1, time.Since(last))
				}
				before = time.Now()
				p.say(looks)
				last = time.Now()
			}
			select {
			case <-p.done:
			case <-time.After(5 * limit):
				t.Error("the guard goes on waiting for the hand")
				p.kill()
				<-p.done
			}
			if least, most := time.Since(before), time.Since(last); least < limit || most > limit*13/10 {
				t.Errorf("killed %s to %s after the hand's last look; the limit is %s", most, least, limit)
			}
			if e := p.exit(time.Now()); e.How != "killed by its guard: the hand had not looked for 2s" || e.Code != -1 {
				t.Errorf("the answering: %+v", e)
			}
		})
	}
}

// A guard that does nothing — somebody stopped it — holds up the hand for no
// longer than killTime past the grace: the hand kills it, and its process.
func TestGuard_AGuardThatDoesNothingIsKilledWithItsProcess(t *testing.T) {
	was := killTime
	killTime = 500 * time.Millisecond
	t.Cleanup(func() { killTime = was })
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, parent, "")
	r.cfg.Grace = 500 * time.Millisecond
	done := r.run(context.Background())
	r.until("the training's child said it started", func() bool {
		return strings.Contains(r.out.String(), "train: child started\n") && len(r.starts(Train)) == 1
	})
	r.named(1)
	train, child := r.starts(Train)[0], r.child(Train)
	if err := syscall.Kill(r.parentOf(train), syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	if e := exitsOf(<-done, Train); len(e) != 1 || e[0].How != "killed after the grace of 500ms" || e[0].Code != -1 {
		t.Fatalf("the training: %+v", e)
	}
	r.gone("the training", train)
	r.gone("the training's child", child)
}

// A guard that itself stood still hears first what the hand said meanwhile: it
// does not take it for gone, however long it was.
func TestGuard_AGuardThatStoodStillHearsFirst(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, "", obedient)
	done := r.run(context.Background())
	r.until("the answering said it started", func() bool { return strings.Contains(r.out.String(), "answer: started\n") })
	guard := r.parentOf(r.starts(Answer)[0])
	for range 3 {
		if err := syscall.Kill(guard, syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		time.Sleep(r.cfg.Deaf/2 + 100*time.Millisecond)
		if err := syscall.Kill(guard, syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	if e := exitsOf(<-done, Answer); len(e) != 1 || e[0].How != "stopped when asked" || e[0].Code != 0 {
		t.Fatalf("the answering: %+v", e)
	}
}

// A guard that reads nothing holds up nobody: what the hand says to it once the
// pipe is full is lost.
func TestGuard_AGuardThatReadsNothingHoldsUpNobody(t *testing.T) {
	was := killTime
	killTime = 500 * time.Millisecond
	t.Cleanup(func() { killTime = was })
	r := newHandRig(t, newSentinel(t, 2), "", obedient)
	p, err := startProc(Answer, r.cfg.Answer, &lines{w: r.out}, r.cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.until("the answering said it started", func() bool { return strings.Contains(r.out.String(), "answer: started\n") })
	r.named(1)
	if err := p.guard.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	said := make(chan struct{})
	go func() {
		defer close(said)
		for range 1 << 18 {
			p.say(looks)
		}
	}()
	select {
	case <-said:
	case <-time.After(10 * time.Second):
		t.Error("the hand waits for a guard that reads nothing")
	}
	p.kill()
	over := make(chan struct{})
	close(over)
	p.await(over)
	if e := p.exit(time.Now()); e.How != "killed after the grace of "+grace.String() {
		t.Errorf("the answering: %+v", e)
	}
}

// A process whose guard cannot run did not start, and the hand says why; it is
// tried again after the pause.
func TestGuard_AGuardThatCannotRunIsSaid(t *testing.T) {
	was := itself
	itself = func() (string, error) { return exec.LookPath("false") }
	t.Cleanup(func() { itself = was })
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, "", obedient)
	done := r.run(context.Background())
	r.until("the answering to be tried again", func() bool {
		return strings.Count(r.log.String(), "a process of the model failed: it is started again after a pause") >= 2
	})
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	for _, e := range exitsOf(<-done, Answer) {
		if e.How != "did not start: its guard ended first: exit status 1" || e.Code != -1 {
			t.Errorf("the answering: %+v", e)
		}
	}
}
