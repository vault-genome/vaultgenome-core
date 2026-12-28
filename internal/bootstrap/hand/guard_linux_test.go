// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package hand

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
	goesOn = `trap 'echo asked; exit 0' TERM; while :; do sleep 0.02; done`
	fails  = `while ! [ -s "$MARK/worker.child" ] || ! [ -s "$MARK/orphan.child" ]; do sleep 0.02; done; sleep 0.1; exit 5`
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
		how   string
	}{
		"asked, it ends":     {true, "stopped when asked"},
		"asked, it does not": {false, "stopped when asked; what it had started was killed after the grace of 1s"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSentinel(t, 2)
			s.beating()
			r := newHandRig(t, s, strays(tc.obeys, goesOn), "")
			r.cfg.Grace = time.Second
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
	script := strays(false, goesOn)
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
	r.gone("the answering", answer)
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
		if got := below(top); !reflect.DeepEqual(got, want) {
			t.Errorf("below process %d: %v, want %v", top, got, want)
		}
	}
}
