// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hand

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

// A guard stands between the hand and each process of the model (ADR 0045,
// decision 1). It is the daemon's own program run once more, as guardName: it
// starts the operator's command, and has ended only once nothing that the
// command started is left. It sees to two things a parent far away cannot.
//
//   - What the command started ends with it, whatever group or session it
//     took for itself, as the launchers of training on several accelerators
//     have their workers do: on Linux whatever loses its parent below the
//     guard comes to the guard, so that one with no child left is alone.
//   - The model does not outlive the hand. The hand says at each of its looks
//     that it is there. When the daemon is gone — killed, or crashed — the
//     pipe between them closes, and when it stands still nothing more comes
//     through it: the guard then kills everything it holds.
//
// A guard that is itself killed takes the command along (guarded), and what else
// it held comes to the daemon, which kills it (proc.clears): of the two, whichever
// is killed, the other ends the model.
const guardName = "vault-genome-model-guard"

// What the hand says to a guard, a byte each: that it is there, and that the
// command is to be asked to stop. A pipe that closes says: kill it.
const (
	looks = '.'
	asks  = '?'
)

// word is what a guard says to the hand, one JSON value each: first the ID of
// the command's process, or why it did not start; last how it ended, once
// nothing it started is left.
type word struct {
	PID    int    `json:"pid,omitempty"`
	Failed string `json:"failed,omitempty"`
	Ended  *end   `json:"ended,omitempty"`
}

// end is how the command's process ended: its exit status, -1 when a signal
// ended it, which it names. Asked says that it had been asked to stop; Killed
// is why the guard killed it, where the hand did not have it do so.
type end struct {
	Code   int    `json:"code"`
	Signal string `json:"signal,omitempty"`
	Asked  bool   `json:"asked,omitempty"`
	Killed string `json:"killed,omitempty"`
}

// A program that holds this package is a guard when it is run as one:
// whatever program runs the hand has its guards. An init runs on the program's
// first thread, which ends with the program: the command that is started here
// goes with that thread (guarded).
func init() {
	if len(os.Args) > 3 && os.Args[0] == guardName {
		guards()
		// At once: what a program built to look for races does at its end is not
		// its guards' to do.
		syscall.Exit(0)
	}
}

// guards is a guard's whole work: it runs the command it was started with, and
// returns once nothing of that is left.
func guards() {
	silence, command := os.Args[1], exec.CommandContext(context.Background(), os.Args[2])
	command.Args, command.Stdout, command.Stderr, command.SysProcAttr = os.Args[3:], os.Stdout, os.Stderr, guarded()
	// Asked to stop, as a service manager asks every process of the service,
	// a guard stays. The signals are taken, and not ignored: the command would
	// be started ignoring them.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	syscall.CloseOnExec(3)
	hand := json.NewEncoder(os.NewFile(3, "the hand"))
	limit, err := time.ParseDuration(silence)
	if err == nil {
		err = adopts(1)
	}
	if err == nil {
		err = command.Start()
	}
	if err != nil {
		_ = hand.Encode(word{Failed: err.Error()})
	} else {
		_ = hand.Encode(word{PID: command.Process.Pid})
		_ = hand.Encode(word{Ended: watches(command.Process.Pid, limit)})
	}
}

// watches is the guard's watch over the command's process, pid, until nothing
// it started is left.
func watches(pid int, limit time.Duration) *end {
	var (
		said         = hears()
		status       syscall.WaitStatus
		ended, alone = make(chan struct{}), make(chan struct{})
		asked        bool
	)
	go func() {
		defer close(alone)
		for {
			var s syscall.WaitStatus
			switch of, err := syscall.Wait4(-1, &s, 0, nil); {
			case errors.Is(err, syscall.EINTR):
			case err != nil: // no child is left
				outlives(pid)
				return
			case of == pid:
				status = s
				close(ended)
			}
		}
	}()
	how := func(killed string) *end {
		e := &end{Code: status.ExitStatus(), Asked: asked, Killed: killed}
		if status.Signaled() {
			e.Signal = status.Signal().String()
		}
		return e
	}
	// Silence is two halves of the limit in a row with no word of the hand's:
	// a guard that itself stood still — the machine was paused, or had no time
	// for it — hears first what came meanwhile.
	silent, half := 0, time.NewTimer(limit/2)
	over := ended
	for {
		select {
		case <-alone:
			return how("")
		case <-over:
			over = nil
			if !asked {
				// It ended by itself: what it leaves running goes with it.
				kills(pid, alone)
				return how("")
			}
			// It ended when asked. What it started has the rest of the grace,
			// and what is in no group that was asked is asked now.
			asksStrays(pid)
		case b, open := <-said:
			if !open {
				kills(pid, alone)
				return how("")
			}
			if b == asks {
				asked = true
				_ = syscall.Kill(-pid, syscall.SIGTERM)
			}
			silent = 0
			half.Reset(limit / 2)
		case <-half.C:
			if silent++; silent == 2 {
				kills(pid, alone)
				return how(fmt.Sprintf("the hand had not looked for %s", limit))
			}
			half.Reset(limit / 2)
		}
	}
}

// hears is what the hand says, closed when its end of the pipe is.
func hears() <-chan byte {
	said := make(chan byte)
	go func() {
		defer close(said)
		b := make([]byte, 1)
		for {
			if n, err := os.Stdin.Read(b); n == 0 || err != nil {
				return
			}
			said <- b[0]
		}
	}()
	return said
}

// asksStrays asks the processes below the guard that are not in the group of
// the command's process, pid, to stop. What it cannot read of is killed when the
// grace is over.
func asksStrays(pid int) {
	_ = under(os.Getpid(), nobody, processes, func(p int, as process) {
		if as.group != pid {
			_ = syscall.Kill(p, syscall.SIGTERM)
		}
	})
}

// kills kills the command's process and everything it started, until nothing
// is left: what a process started between a look and its end is found by the
// next look.
func kills(pid int, alone <-chan struct{}) {
	for h := hunts(os.Getpid(), pid, nobody, func(int, process) {}); ; { // who has ended is waited for already (watches)
		_, fresh, _ := h.once()
		select {
		case <-alone:
			return
		case <-time.After(h.pause(fresh)):
		}
	}
}
