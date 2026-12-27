// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hand

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// proc is a process of the model, which a guard of its own runs for the hand.
type proc struct {
	name    string
	guard   *exec.Cmd
	started time.Time
	out     *output
	// hand is the hand's end of the pipe to the guard.
	hand *os.File
	// killed says that the hand had the process killed: the grace had passed.
	killed bool
	// done is closed once the guard has ended, and with it whatever the
	// command started; last is then what the guard said last.
	done chan struct{}
	last word
}

// killTime is how long a guard has to kill what it holds before the hand
// kills the guard.
var killTime = 10 * time.Second

// itself is the program this process runs, which is its guards' too: on Linux
// the very file, though another took its place since.
var itself = func() (string, error) {
	if runtime.GOOS == "linux" {
		return "/proc/self/exe", nil
	}
	return os.Executable()
}

// startProc starts one of the hand's commands under a guard, which kills it
// once the hand has said nothing for half of cfg.Deaf. Its output goes to out
// under its name; output that is still held after the guard has ended is waited
// for no longer than the grace.
func startProc(name string, c *Command, out *lines, cfg Config, now time.Time) (*proc, error) {
	path, err := exec.LookPath(c.Argv[0])
	if err != nil {
		return nil, err
	}
	program, err := itself()
	if err != nil {
		return nil, err
	}
	orders, hand, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer func() { _ = orders.Close() }()
	words, says, err := os.Pipe()
	if err != nil {
		_ = hand.Close()
		return nil, err
	}
	defer func() { _ = says.Close() }()
	p := &proc{name: name, started: now, out: &output{name: name, to: out}, hand: hand, done: make(chan struct{})}
	p.guard = exec.CommandContext(context.Background(), program)
	p.guard.Args = append([]string{guardName, (cfg.Deaf / 2).String(), path}, c.Argv...)
	p.guard.Env = append(os.Environ(), c.Env...)
	p.guard.Stdin, p.guard.Stdout, p.guard.Stderr, p.guard.ExtraFiles = orders, p.out, p.out, []*os.File{says}
	p.guard.SysProcAttr, p.guard.WaitDelay = &syscall.SysProcAttr{Setpgid: true}, cfg.Grace
	if err := p.guard.Start(); err != nil {
		_, _ = hand.Close(), words.Close()
		return nil, err
	}
	go p.follow(words, cfg.Log)
	return p, nil
}

// follow hears what the guard says, until it has ended.
func (p *proc) follow(words *os.File, log *slog.Logger) {
	defer close(p.done)
	said, pid := json.NewDecoder(words), 0
	for {
		var w word
		if said.Decode(&w) != nil {
			break // the guard has ended, and its end of the pipe is closed
		}
		if p.last = w; w.PID != 0 {
			pid = w.PID
			log.Info("a process of the model starts", slog.String("process", p.name), slog.Int("pid", pid))
		}
	}
	if pid != 0 && p.last.Ended == nil {
		// The guard was killed, and the process with it (guarded): what is
		// left of its group is killed here.
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	err := p.guard.Wait()
	if pid == 0 && p.last.Failed == "" {
		p.last.Failed = fmt.Sprintf("its guard ended first: %v", err)
	}
	_, _ = words.Close(), p.hand.Close()
	p.out.flush()
}

// say says a byte to the guard. It waits for nothing: a guard that reads no
// more, or is gone, holds up nobody.
func (p *proc) say(b byte) {
	raw, err := p.hand.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Write(func(fd uintptr) bool {
		_, _ = syscall.Write(int(fd), []byte{b})
		return true
	})
}

// ask has the process asked to stop: SIGTERM to its whole group.
func (p *proc) ask() { p.say(asks) }

// kill has the process killed, with whatever it started.
func (p *proc) kill() {
	p.killed = true
	_ = p.hand.Close()
}

// ended says whether the process has ended, and whatever it started.
func (p *proc) ended() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// await waits for the end of a process that is stopped or killed: until over
// is closed, when its guard is killed, and the process with it.
func (p *proc) await(over <-chan struct{}) {
	select {
	case <-p.done:
	case <-over:
		_ = p.guard.Process.Kill()
		<-p.done
	}
}

// exit is how the process ended, once it has.
func (p *proc) exit(ended time.Time) Exit {
	e := Exit{Name: p.name, Started: p.started, Ended: ended, Code: -1, Tail: p.out.tailString()}
	last := p.last.Ended
	if last != nil {
		e.Code = last.Code
	}
	after := fmt.Sprintf("killed after the grace of %s", p.guard.WaitDelay)
	switch {
	case p.last.Failed != "":
		e.How = "did not start: " + p.last.Failed
	case last == nil && !p.killed:
		e.How = "killed: its guard was gone"
	case last == nil:
		e.How = after
	case last.Killed != "":
		e.How = "killed by its guard: " + last.Killed
	case last.Asked && p.killed && last.Signal == syscall.SIGKILL.String():
		e.How = after
	case last.Asked && p.killed:
		e.How = "stopped when asked; what it had started was " + after
	case last.Asked:
		e.How = "stopped when asked"
	case last.Signal != "":
		e.How = "ended by itself: signal: " + last.Signal
	default:
		e.How = fmt.Sprintf("ended by itself with status %d", last.Code)
	}
	return e
}

// lines is where the processes' output goes on, a whole line at a time,
// each under the name of its process; one writer for both processes.
type lines struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lines) line(name string, text []byte) {
	if l.w == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = fmt.Fprintf(l.w, "%s: %s\n", name, text)
}

// maxLine is the longest a line is held for its end: a longer one goes
// on in pieces of this length.
const maxLine = 4 << 10

// output is a process's output: whole lines go on to the hand's writer,
// and the last TailBytes are kept for its exit.
type output struct {
	name string
	to   *lines
	mu   sync.Mutex
	part []byte
	tail []byte
}

func (o *output) Write(b []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.tail = append(o.tail, b...)
	if n := len(o.tail); n > TailBytes {
		o.tail = append(o.tail[:0:0], o.tail[n-TailBytes:]...)
	}
	o.part = append(o.part, b...)
	for {
		i := bytes.IndexByte(o.part, '\n')
		if i < 0 {
			break
		}
		o.to.line(o.name, o.part[:i])
		o.part = o.part[i+1:]
	}
	for len(o.part) >= maxLine {
		o.to.line(o.name, o.part[:maxLine])
		o.part = o.part[maxLine:]
	}
	o.part = append(o.part[:0:0], o.part...)
	return len(b), nil
}

// flush passes on the last line, if it had no end.
func (o *output) flush() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.part) > 0 {
		o.to.line(o.name, o.part)
		o.part = nil
	}
}

func (o *output) tailString() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.ToValidUTF8(string(o.tail), "")
}
