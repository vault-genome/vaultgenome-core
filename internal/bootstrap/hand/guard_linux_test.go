// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package hand

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// strays is a command of the model that starts two processes in sessions of
// their own, as launchers of training on several accelerators do: one stays
// its child, and one lost its parent at once. Each says when it is asked to
// stop, and ends a while later when it obeys. ends is how the command goes on.
func strays(obeys bool, ends string) string {
	left := ""
	if obeys {
		left = "left=10"
	}
	stray := func(name string) string {
		return `setsid sh -c 'echo "$$" > "$MARK/` + name + `.child"; trap "echo stray asked; ` + left + `" TERM; echo ` + name + ` started; ` +
			`while [ "$left" != 0 ]; do sleep 0.02; [ -z "$left" ] || left=$((left-1)); done; exit 3'`
	}
	return stray("worker") + ` & (` + stray("orphan") + ` &); echo "$$" >> "$MARK/$NAME.started"; ` + ends
}

const (
	staysOn = `trap 'echo asked; exit 0' TERM; while :; do sleep 0.02; done`
	fails   = `while ! [ -s "$MARK/worker.child" ] || ! [ -s "$MARK/orphan.child" ]; do sleep 0.02; done; sleep 0.1; exit 5`
)

func (r *rig) strays() (worker, orphan int) {
	r.t.Helper()
	r.until("the strays started", func() bool {
		said := r.out.String()
		return strings.Contains(said, "train: worker started\n") && strings.Contains(said, "train: orphan started\n") && len(r.starts(Train)) == 1
	})
	return r.child("worker"), r.child("orphan")
}

// What a process of the model started is stopped with it, though it left the
// group that is asked: it is asked once the process has ended, and killed when
// the grace has passed.
func TestGuard_WhatLeftTheGroupStopsToo(t *testing.T) {
	for name, tc := range map[string]struct {
		obeys bool
		grace time.Duration
		how   string
	}{
		"asked, it ends":     {true, time.Minute, "stopped when asked"}, // whatever a loaded machine needs for it
		"asked, it does not": {false, time.Second, "stopped when asked; what it had started was killed after the grace of 1s"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSentinel(t, 2)
			s.beating()
			r := newHandRig(t, s, strays(tc.obeys, staysOn), "")
			r.cfg.Grace = tc.grace
			done := r.run(context.Background())
			worker, orphan := r.strays()
			s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
			rep := <-done
			for _, pid := range []int{worker, orphan} {
				if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
					t.Errorf("process %d outlived the stop: %v", pid, err)
				}
			}
			if e := exitsOf(rep, Train); len(e) != 1 || e[0].How != tc.how || e[0].Code != 0 {
				t.Errorf("the training: %+v", e)
			}
			if n := strings.Count(r.out.String(), "train: stray asked\n"); n != 2 {
				t.Errorf("the two strays were asked %d times:\n%s", n, r.out.String())
			}
		})
	}
}

// What a process leaves running when it ends by itself is killed, whatever
// session it took.
func TestGuard_WhatLeftTheGroupGoesWithAProcessThatEnded(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, strays(false, fails), "")
	r.cfg.Pause = time.Minute
	done := r.run(context.Background())
	worker, orphan := r.strays()
	r.gone("the worker", worker)
	r.gone("the orphan", orphan)
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	if e := exitsOf(<-done, Train); len(e) != 1 || e[0].How != "ended by itself with status 5" {
		t.Fatalf("the training: %+v", e)
	}
}

// And it does not outlive the daemon.
func TestGuard_WhatLeftTheGroupGoesWithTheDaemon(t *testing.T) {
	script := strays(false, staysOn)
	r := newHandRig(t, newSentinel(t, 2), script, "")
	d := r.daemon(script, "")
	worker, orphan := r.strays()
	if err := d.Kill(); err != nil {
		t.Fatal(err)
	}
	r.gone("the training", r.starts(Train)[0])
	r.gone("the worker", worker)
	r.gone("the orphan", orphan)
}

// Where a guard stands still the hand kills what it holds, whatever session
// that took.
func TestGuard_WhatLeftTheGroupGoesWithAGuardThatStandsStill(t *testing.T) {
	was := killTime
	killTime = 500 * time.Millisecond
	t.Cleanup(func() { killTime = was })
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, strays(false, staysOn), "")
	r.cfg.Grace = 500 * time.Millisecond
	done := r.run(context.Background())
	worker, orphan := r.strays()
	r.named(1)
	train := r.starts(Train)[0]
	if err := syscall.Kill(r.parentOf(train), syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	if e := exitsOf(<-done, Train); len(e) != 1 || e[0].How != "killed after the grace of 500ms" || e[0].Code != -1 {
		t.Errorf("the training: %+v", e)
	}
	r.gone("the training", train)
	r.gone("the worker", worker)
	r.gone("the orphan", orphan)
}

// What a guard held goes with it, too, where the guard was killed, whatever
// session that took: it comes to the daemon, and is gone before the process is
// started again. What else is below the daemon stays: what the other guard holds,
// and what the daemon runs for itself, with what that has started or left.
func TestGuard_WhatLeftTheGroupGoesWithAGuardThatIsKilled(t *testing.T) {
	tool := exec.Command("sh", "-c", `sh -c 'echo "$$"; exec sleep 60' & setsid sh -c 'echo "$$"; exec sleep 60' & wait`)
	tool.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	said, err := tool.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := tool.Start(); err != nil {
		t.Fatal(err)
	}
	stay := map[string]int{"what the daemon runs for itself": tool.Process.Pid}
	lines := bufio.NewReader(said)
	for _, name := range []string{"one that this has started", "another of them"} {
		line, err := lines.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if stay[name], err = strconv.Atoi(strings.TrimSpace(line)); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, pid := range stay {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		_ = tool.Wait()
	})
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, `for left in worker orphan; do [ ! -s "$MARK/$left.child" ] || ! kill -0 "$(cat "$MARK/$left.child")" 2>/dev/null || echo "$left is there still"; done; `+strays(false, staysOn), stubborn)
	done := r.run(context.Background())
	worker, orphan := r.strays()
	r.until("the answering said it started", func() bool { return strings.Contains(r.out.String(), "answer: started\n") })
	train := r.starts(Train)[0]
	stay["the answering"] = r.starts(Answer)[0]
	if err := syscall.Kill(r.parentOf(train), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	r.until("the training is started again", func() bool { return len(r.starts(Train)) == 2 })
	for name, pid := range map[string]int{"the training": train, "the worker": worker, "the orphan": orphan} {
		r.gone(name, pid)
	}
	for name, pid := range stay {
		if err := syscall.Kill(pid, 0); err != nil {
			t.Errorf("%s went with it: %v", name, err)
		}
	}
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	if e := exitsOf(rep, Train); len(e) != 2 || e[0].How != "killed: its guard was gone" || e[0].Code != -1 {
		t.Errorf("the training: %+v", e)
	}
	if e := exitsOf(rep, Answer); len(e) != 1 {
		t.Errorf("the answering: %+v", e)
	}
	if strings.Contains(r.out.String(), "is there still") {
		t.Errorf("the training was started again beside what was left of it:\n%s", r.out.String())
	}
}

// Where a guard was killed and the system's list cannot be read, the group of the
// process it had named goes at least.
func TestGuard_WithoutTheListTheGroupOfAKilledGuardGoes(t *testing.T) {
	was, list := killTime, processes
	killTime = 300 * time.Millisecond
	t.Cleanup(func() { killTime, processes = was, list })
	processes = func(func(pid int, p process)) error { return syscall.EMFILE }
	r := newHandRig(t, newSentinel(t, 2), "", "")
	p, err := startProc(Train, &Command{Argv: []string{"/bin/sh", "-c", parent}, Env: []string{"MARK=" + r.mark, "NAME=" + Train}}, &lines{w: r.out}, r.cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.until("the training's child started", func() bool {
		return strings.Contains(r.out.String(), "train: child started\n") && len(r.starts(Train)) == 1
	})
	r.named(1)
	child := r.child(Train)
	if err := p.guard.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.done:
	case <-time.After(time.Minute):
		t.Fatal("the hand does not give up what it cannot list")
	}
	r.gone("the training", r.starts(Train)[0])
	r.gone("its child", child)
	if !strings.Contains(r.log.String(), "the model may not have stopped: the hand cannot list what its guard has left") {
		t.Errorf("the log:\n%s", r.log.String())
	}
}

// A guard that ended in its order has left nothing: the hand looks for nothing
// then, and what else is below the daemon in a session of its own goes on.
func TestGuard_NothingIsLookedForAfterAGuardThatEndedInOrder(t *testing.T) {
	other := exec.Command("sleep", "60")
	other.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	r := newHandRig(t, newSentinel(t, 2), "", "")
	none := filepath.Join(r.mark, "none")
	if err := os.WriteFile(none, []byte("#!/none/such\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, argv := range map[string][]string{"it ended": {"/bin/sh", "-c", finishing}, "it did not start": {none}} {
		p, err := startProc(Train, &Command{Argv: argv, Env: []string{"MARK=" + r.mark, "NAME=" + Train}}, &lines{w: r.out}, r.cfg, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		<-p.done
		if (p.last.Ended != nil) != (name == "it ended") || (p.last.Failed != "") != (name == "it did not start") {
			t.Fatalf("%s: the guard says %+v", name, p.last)
		}
		if !goesOn(t, other.Process.Pid) {
			t.Fatalf("%s: what is not the model's went with it", name)
		}
	}
}

// A process of the list may end between the opening and the reading of what the
// system says of it: it is passed over as one that has ended.
func TestListed_OneEndsWhileItIsReadOf(t *testing.T) {
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	open, err := os.Open(filepath.Join("/proc", strconv.Itoa(c.Process.Pid), "stat"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = open.Close() }()
	_ = c.Process.Kill()
	_ = c.Wait()
	dir := t.TempDir()
	stat := filepath.Join(dir, "8", "stat")
	if err := errors.Join(os.Mkdir(filepath.Dir(stat), 0o755), os.Symlink(fmt.Sprintf("/proc/self/fd/%d", open.Fd()), stat)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(stat); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("what the system says of a process that ended meanwhile: %v", err)
	}
	if err := listed(dir, func(pid int, p process) { t.Errorf("told of %d as %+v", pid, p) }); err != nil {
		t.Error(err)
	}
}

// saysItsSession has this program say which session it is in, by the code under
// test.
const saysItsSession = "HAND_TEST_SAYS_ITS_SESSION"

func init() {
	if os.Getenv(saysItsSession) != "" {
		fmt.Print(session())
		os.Exit(0)
	}
}

// A process's session is its own, and not that of the system's first process.
func TestSession(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	c := exec.Command(exe)
	c.Env, c.Stdout, c.SysProcAttr = append(os.Environ(), saysItsSession+"=1"), &said, &syscall.SysProcAttr{Setsid: true}
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	if want := strconv.Itoa(c.Process.Pid); said.String() != want {
		t.Errorf("the first process of session %s is in session %q", want, said.String())
	}
}

// goesOn says whether a process goes on: one that has ended does not, though
// nobody has waited for it yet.
func goesOn(t *testing.T, pid int) (yes bool) {
	t.Helper()
	if err := processes(func(at int, p process) { yes = yes || at == pid && p.goesOn }); err != nil {
		t.Fatal(err)
	}
	return yes
}

// takesIn has what loses its parent below the test come to it, as Run has.
func takesIn(t *testing.T) {
	t.Helper()
	if err := adopts(1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adopts(0) })
}

// What the daemon's own commands leave running comes to the daemon while the hand
// runs. It goes on, and is waited for once it has ended; after that nothing comes
// to the daemon any more.
func TestRun_WhatTheDaemonsOwnCommandsLeave(t *testing.T) {
	was := reapEvery
	reapEvery = 20 * time.Millisecond
	t.Cleanup(func() { reapEvery = was })
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, "", obedient)
	leaves := func() int {
		t.Helper()
		out, err := exec.Command("sh", "-c", `(while ! [ -e "$0" ]; do sleep 0.02; done) >/dev/null 2>&1 & echo "$!"`, filepath.Join(r.mark, "end")).Output()
		if err != nil {
			t.Fatal(err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil {
			t.Fatal(err)
		}
		return pid
	}
	parent := func(pid int) (parent int) {
		t.Helper()
		if err := processes(func(at int, p process) {
			if at == pid {
				parent = p.parent
			}
		}); err != nil {
			t.Fatal(err)
		}
		return parent
	}
	done := r.run(context.Background())
	r.until("the answering said it started", func() bool { return strings.Contains(r.out.String(), "answer: started\n") })
	left := leaves()
	if got := parent(left); got != os.Getpid() {
		t.Errorf("what a command left is below process %d; want this one, %d", got, os.Getpid())
	}
	time.Sleep(5 * reapEvery)
	if got := parent(left); got != os.Getpid() {
		t.Errorf("a while later it is below process %d", got)
	}
	if err := os.WriteFile(filepath.Join(r.mark, "end"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.gone("what a command left", left)
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	<-done
	if err := os.Remove(filepath.Join(r.mark, "end")); err != nil {
		t.Fatal(err)
	}
	if got := parent(leaves()); got == os.Getpid() || got == 0 {
		t.Errorf("once the hand has ended what a command leaves is below process %d; this one is %d", got, os.Getpid())
	}
	if err := os.WriteFile(filepath.Join(r.mark, "end"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Of the processes right below this one the hand waits for those that had ended a
// look before: whoever started one here waits for it at once, and loses nothing.
// A guard it leaves to whoever follows that.
func TestReaper(t *testing.T) {
	starts := func(argv ...string) *exec.Cmd {
		t.Helper()
		c := exec.Command(argv[0], argv[1:]...)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		return c
	}
	ends := func(c *exec.Cmd) *exec.Cmd {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); goesOn(t, c.Process.Pid); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("it goes on")
			}
		}
		return c
	}
	ended := func() *exec.Cmd { t.Helper(); return ends(starts("sh", "-c", ":")) }
	runs, late := starts("sleep", "60"), starts("sleep", "60")
	var r reaper
	one, guard := ended(), ended()
	atWork.Lock()
	atWork.guards[guard.Process.Pid] = &proc{}
	atWork.Unlock()
	t.Cleanup(func() {
		atWork.Lock()
		delete(atWork.guards, guard.Process.Pid)
		atWork.Unlock()
	})
	r.look()
	if err := one.Wait(); err != nil {
		t.Errorf("one that had ended before the first look was not left to whoever started it: %v", err)
	}
	two := ended()
	if err := late.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	ends(late)
	r.look()
	if err := late.Wait(); errors.Is(err, syscall.ECHILD) {
		t.Errorf("one that went on at the look before was not left to whoever started it: %v", err)
	}
	r.look()
	if err := two.Wait(); !errors.Is(err, syscall.ECHILD) {
		t.Errorf("one that had ended two looks before was not waited for: %v", err)
	}
	if err := guard.Wait(); err != nil {
		t.Errorf("a guard was not left to whoever follows it: %v", err)
	}
	if err := runs.Process.Signal(syscall.Signal(0)); err != nil {
		t.Errorf("one that goes on: %v", err)
	}
	if r.look(); len(r) != 0 {
		t.Errorf("nothing has ended since: %v", r)
	}
	three, list, began := ended(), processes, 1
	t.Cleanup(func() { processes = list })
	processes = func(found func(pid int, p process)) error {
		found(three.Process.Pid, process{parent: os.Getpid(), began: began})
		began++
		return nil
	}
	r.look()
	r.look()
	if err := three.Wait(); err != nil {
		t.Errorf("one with the ID of another that had ended two looks before was not left to whoever started it: %v", err)
	}
}

// What a guard holds goes when its time is over, though the guard itself does not
// end; and the hand goes on to wait for that.
func TestProc_AGuardThatDoesNotEnd(t *testing.T) {
	takesIn(t)
	r := newHandRig(t, newSentinel(t, 2), "", "")
	orders, hand, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	words, says, err := os.Pipe() // which stays open: so it is while the guard has not ended
	if err != nil {
		t.Fatal(err)
	}
	guard := exec.Command("sh", "-c", strays(false, staysOn))
	guard.Env = append(os.Environ(), "MARK="+r.mark, "NAME="+Train)
	guard.Stdin, guard.Stdout, guard.SysProcAttr = orders, &output{name: Train, to: &lines{w: r.out}}, &syscall.SysProcAttr{Setsid: true}
	if err := guard.Start(); err != nil {
		t.Fatal(err)
	}
	p := &proc{name: Train, guard: guard, hand: hand, out: &output{name: Train, to: &lines{}}, done: make(chan struct{}), log: r.cfg.Log}
	go p.follow(words)
	worker, orphan := r.strays()
	over, ended := make(chan struct{}), make(chan struct{})
	close(over)
	go func() { defer close(ended); p.await(over) }()
	r.gone("the worker", worker)
	r.gone("the orphan", orphan)
	select {
	case <-ended:
		t.Error("the hand takes the process for ended, and its guard has not")
	case <-time.After(100 * time.Millisecond):
	}
	if err := says.Close(); err != nil {
		t.Fatal(err)
	}
	<-ended
	_ = orders.Close()
}

// standsStill has this program stand in the place of a guard (standing): it
// takes in what loses its parent and starts the command as a guard does, names
// nothing to the hand, and stands still.
const standsStill = "HAND_TEST_STANDS_STILL"

func init() {
	if os.Getenv(standsStill) == "" {
		return
	}
	_ = os.Unsetenv(standsStill)
	command := exec.Command(os.Args[2])
	command.Args, command.Stdout, command.Stderr, command.SysProcAttr = os.Args[3:], os.Stdout, os.Stderr, guarded()
	syscall.CloseOnExec(3)
	if err := errors.Join(adopts(1), command.Start()); err != nil {
		panic(err)
	}
	for {
		_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
	}
}

// standing puts a guard that stands still in the place of the hand's.
func standing(t *testing.T) {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	guard := filepath.Join(t.TempDir(), "guard")
	if err := os.WriteFile(guard, []byte("#!/bin/sh\nexport "+standsStill+"=1\nexec '"+program+"' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	was := itself
	itself = func() (string, error) { return guard, nil }
	t.Cleanup(func() { itself = was })
}

// clearedAway has the hand kill a training whose guard stands still, as when
// the guard's time to do so is over, and says how long the hand took.
func (r *rig) clearedAway(p *proc) time.Duration {
	r.t.Helper()
	p.kill()
	over := make(chan struct{})
	close(over)
	began := time.Now()
	p.await(over)
	took := time.Since(began)
	if e := p.exit(time.Now()); e.How != "killed after the grace of "+grace.String() || e.Code != -1 {
		r.t.Errorf("the training: %+v", e)
	}
	return took
}

// A guard may stand still before it has named to the hand what it started:
// that goes too, and at once: the hand looks no longer than it finds more.
func TestGuard_WhatAGuardDidNotNameGoesToo(t *testing.T) {
	takesIn(t)
	standing(t)
	r := newHandRig(t, newSentinel(t, 2), strays(false, staysOn), "")
	p, err := startProc(Train, r.cfg.Train, &lines{w: r.out}, r.cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	worker, orphan := r.strays()
	if took := r.clearedAway(p); took > 5*time.Second {
		t.Errorf("the hand took %s to kill three processes", took)
	}
	r.gone("the training", r.starts(Train)[0])
	r.gone("the worker", worker)
	r.gone("the orphan", orphan)
}

// rows is a command whose processes start one another, each in a session of its
// own, up to two hundred: eight such rows at once.
const rows = `export n=0 next='n=$((n+1)); echo "$$" >> "$MARK/$NAME.started"; sleep 0.005; ` +
	`if [ "$n" != 200 ]; then setsid sh -c "$next" & fi; exec sleep 10'; for i in 1 2 3 4 5 6 7 8; do setsid sh -c "$next" & done; wait`

// What starts between the hand's look and the end of what it saw is found by
// its next look, and so is what that one started meanwhile. Five times, for a
// hand that looks too seldom may be lucky.
func TestGuard_WhatStartsMeanwhileGoesToo(t *testing.T) {
	takesIn(t)
	standing(t)
	for range 5 {
		r := newHandRig(t, newSentinel(t, 2), rows, "")
		p, err := startProc(Train, r.cfg.Train, &lines{w: r.out}, r.cfg, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r.until("one after another starts", func() bool { return len(r.starts(Train)) >= 20 })
		r.clearedAway(p)
		time.Sleep(200 * time.Millisecond) // a row that is left has gone on by then
		for _, pid := range r.starts(Train) {
			r.gone("one of them", pid)
		}
	}
}

// And so it is where the guard was killed. What it held is gone once the hand
// takes the process for ended.
func TestGuard_WhatStartsMeanwhileGoesWithAGuardThatIsKilled(t *testing.T) {
	takesIn(t)
	for range 5 {
		r := newHandRig(t, newSentinel(t, 2), rows, "")
		p, err := startProc(Train, r.cfg.Train, &lines{w: r.out}, r.cfg, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r.until("one after another starts", func() bool { return len(r.starts(Train)) >= 20 })
		if err := p.guard.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-p.done:
		case <-time.After(10 * time.Second):
			t.Fatal("the hand goes on killing")
		}
		atWork.Lock()
		if len(atWork.guards) != 0 {
			t.Errorf("the guard was waited for, and stands among those at work: %v", atWork.guards)
		}
		atWork.Unlock()
		started := r.starts(Train)
		for _, pid := range started {
			if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
				t.Errorf("process %d is there still: %v", pid, err)
			}
		}
		time.Sleep(200 * time.Millisecond) // a row that is left has gone on by then
		if now := r.starts(Train); len(now) != len(started) {
			t.Errorf("%d more have started since", len(now)-len(started))
		}
	}
}

// And so it is where the guard does the killing, because the daemon is gone.
func TestGuard_WhatStartsMeanwhileGoesWithTheDaemon(t *testing.T) {
	for range 5 {
		r := newHandRig(t, newSentinel(t, 2), rows, "")
		d := r.daemon(rows, "")
		r.until("one after another starts", func() bool { return len(r.starts(Train)) >= 20 })
		r.named(1)
		guard := r.guardOf(d.Pid)
		if err := d.Kill(); err != nil {
			t.Fatal(err)
		}
		r.gone("the guard", guard)
		time.Sleep(200 * time.Millisecond) // a row that is left has gone on by then
		for _, pid := range r.starts(Train) {
			r.gone("one of them", pid)
		}
	}
}

// guardOf is the one process that daemon started: the training's guard.
func (r *rig) guardOf(daemon int) int {
	r.t.Helper()
	var guards []int
	if err := processes(func(pid int, p process) {
		if p.parent == daemon {
			guards = append(guards, pid)
		}
	}); err != nil || len(guards) != 1 {
		r.t.Fatalf("the daemon's guards: %v, %v", guards, err)
	}
	return guards[0]
}

// A process goes with its guard though the daemon stands still, and can do
// nothing about it.
func TestGuard_AProcessGoesWithItsGuardAlone(t *testing.T) {
	r := newHandRig(t, newSentinel(t, 2), "", stubborn)
	d := r.daemon("", stubborn)
	r.until("the answering said it started", func() bool { return strings.Contains(r.out.String(), "answer: started\n") })
	answer := r.starts(Answer)[0]
	guard := r.parentOf(answer)
	if err := d.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(guard, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	r.until("the answering has ended", func() bool { return !goesOn(t, answer) }) // the daemon has yet to wait for it
}

// The group of a process is asked once, and not again when the process has
// ended.
func TestGuard_WhatIsInTheGroupIsAskedOnce(t *testing.T) {
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, `sh -c 'trap "echo child asked; left=10" TERM; echo child started; while [ "$left" != 0 ]; do sleep 0.02; [ -z "$left" ] || left=$((left-1)); done' & `+
		`echo "$$" >> "$MARK/$NAME.started"; trap 'exit 0' TERM; while :; do sleep 0.02; done`, "")
	done := r.run(context.Background())
	r.until("the training's child started", func() bool {
		return strings.Contains(r.out.String(), "train: child started\n") && len(r.starts(Train)) == 1
	})
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	if e := exitsOf(<-done, Train); len(e) != 1 || e[0].How != "stopped when asked" || e[0].Code != 0 {
		t.Errorf("the training: %+v", e)
	}
	if n := strings.Count(r.out.String(), "train: child asked\n"); n != 1 {
		t.Errorf("the training's child was asked %d times:\n%s", n, r.out.String())
	}
}

// A guard is of the very program the daemon runs, though its file was replaced
// or removed since: an upgrade puts another there.
func TestGuard_IsOfTheProgramTheDaemonRuns(t *testing.T) {
	r := newHandRig(t, newSentinel(t, 2), "", obedient)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "daemon")
	if err := os.WriteFile(program, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	r.daemonOf(program, "", obedient)
	r.until("the answering runs", func() bool { return len(r.starts(Answer)) == 1 })
	if err := os.WriteFile(program+".next", []byte("#!/bin/sh\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(program+".next", program); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(r.starts(Answer)[0], syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	r.until("the answering runs again", func() bool { return len(r.starts(Answer)) == 2 })
}

// A process whose first thread has ended goes on with its others, though the
// system's list has it as one that has ended; killed, it has ended.
const firstThreadEnds = "HAND_TEST_FIRST_THREAD_ENDS"

func init() {
	if os.Getenv(firstThreadEnds) == "" {
		return
	}
	go func() {
		for { // once the first thread is gone
			if raw, err := os.ReadFile("/proc/self/stat"); err == nil && bytes.Contains(raw, []byte(") Z ")) {
				fmt.Println("the first thread has ended")
				time.Sleep(time.Hour)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	runtime.LockOSThread() // an init runs on the first thread
	_, _, _ = syscall.Syscall(syscall.SYS_EXIT, 0, 0, 0)
}

func TestProcesses_OneWhoseFirstThreadHasEndedGoesOn(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(exe)
	c.Env = append(os.Environ(), firstThreadEnds+"=1")
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "the first thread has ended\n" {
		t.Fatalf("it says %q, %v", line, err)
	}
	read := func() (is process) {
		if err := processes(func(pid int, p process) {
			if pid == c.Process.Pid {
				is = p
			}
		}); err != nil {
			t.Fatal(err)
		}
		return is
	}
	was := read()
	if was.parent != os.Getpid() || was.group != syscall.Getpgrp() || was.session != session() || was.began <= read1(t).began || !was.goesOn {
		t.Fatalf("a process whose first thread has ended: %+v", was)
	}
	if err := c.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); read().goesOn; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("killed, it goes on")
		}
	}
	if was.goesOn = false; read() != was {
		t.Fatalf("killed, and not waited for: %+v; want %+v", read(), was)
	}
}

// read1 is what the system says of its first process.
func read1(t *testing.T) (first process) {
	t.Helper()
	raw, err := os.ReadFile("/proc/1/stat")
	if err == nil {
		first, err = parsed(raw)
	}
	if err != nil {
		t.Fatal(err)
	}
	return first
}

// A list that cannot be read, and a process of it that is there and cannot be
// read of, are told: neither is taken for nothing.
func TestProcesses_WhatCannotBeReadIsTold(t *testing.T) {
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &was); err != nil {
		t.Fatal(err)
	}
	free, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	next := uint64(free.Fd()) // the lowest number that no open file has
	if err := free.Close(); err != nil {
		t.Fatal(err)
	}
	for name, more := range map[string]uint64{"the list": 0, "what the list names": 1} {
		told := 0
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: next + more, Max: was.Max}); err != nil {
			t.Fatal(err)
		}
		err := processes(func(int, process) { told++ })
		if back := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &was); back != nil {
			t.Fatal(back)
		}
		if !errors.Is(err, syscall.EMFILE) || told != 0 {
			t.Errorf("%s: %d processes, and %v", name, told, err)
		}
	}
	told := 0
	if err := processes(func(int, process) { told++ }); err != nil || told < 2 {
		t.Errorf("with files to open: %d processes, and %v", told, err)
	}
}

// below is the group of each process below top.
func below(t *testing.T, top int) map[int]int {
	t.Helper()
	groups := map[int]int{}
	if err := under(top, nobody, processes, func(pid int, p process) { groups[pid] = p.group }); err != nil {
		t.Fatal(err)
	}
	return groups
}

// A process is found below the one that started it, and below those above that
// one, whatever its name holds, and the group it is in with it.
func TestBelow(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	odd := filepath.Join(t.TempDir(), "a) 1 (b")
	if err := os.Symlink(sh, odd); err != nil {
		t.Fatal(err)
	}
	start := func(own bool, script string) (pid int, said *bufio.Reader) {
		c := exec.Command(odd, "-c", script)
		c.Args[0] = "sh"
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: own}
		in, err := c.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = in.Close(); _ = c.Wait() })
		return c.Process.Pid, bufio.NewReader(out)
	}
	ours, _ := start(false, "read line; :")
	theirs, said := start(true, `sleep 60 >/dev/null & echo "$!"; read line; kill "$!"`)
	line, err := said.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	child, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	for top, want := range map[int]map[int]int{
		os.Getpid(): {ours: syscall.Getpgrp(), theirs: theirs, child: theirs},
		theirs:      {child: theirs},
		ours:        {},
	} {
		if got := below(t, top); !reflect.DeepEqual(got, want) {
			t.Errorf("below process %d: %v, want %v", top, got, want)
		}
	}
}
