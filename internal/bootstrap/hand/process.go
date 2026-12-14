// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hand

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// proc is a process the hand started: the leader of a group of its own,
// which the hand signals whole.
type proc struct {
	name    string
	cmd     *exec.Cmd
	started time.Time
	out     *output
	// done is closed once Wait has returned; err is what it returned.
	done chan struct{}
	err  error
}

// startProc starts a command as the leader of a new process group, its
// output to out under its name. Wait waits no longer than the grace for
// output a process it started still holds after it ended.
func startProc(name string, c *Command, out *lines, grace time.Duration, now time.Time) (*proc, error) {
	cmd := exec.Command(c.Argv[0], c.Argv[1:]...)
	if len(c.Env) > 0 {
		cmd.Env = append(os.Environ(), c.Env...)
	}
	p := &proc{name: name, cmd: cmd, started: now, out: &output{name: name, to: out}, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = p.out, p.out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = grace
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		p.err = cmd.Wait()
		p.out.flush()
		close(p.done)
	}()
	return p, nil
}

func (p *proc) pid() int { return p.cmd.Process.Pid }

// ask asks the process to stop: SIGTERM to its whole group.
func (p *proc) ask() { _ = syscall.Kill(-p.pid(), syscall.SIGTERM) }

// killGroup kills what is left of the process's group: after the grace,
// or what the process left running when it ended. A group that is gone
// is no error.
func (p *proc) killGroup() { _ = syscall.Kill(-p.pid(), syscall.SIGKILL) }

// exit is how the process ended, once it has: how says it when the hand
// stopped it, and is empty when it ended by itself.
func (p *proc) exit(ended time.Time, how string) Exit {
	e := Exit{Name: p.name, Started: p.started, Ended: ended, Code: -1, Tail: p.out.tailString()}
	st := p.cmd.ProcessState
	if st != nil {
		e.Code = st.ExitCode()
	}
	switch {
	case how != "":
		e.How = how
	case st == nil:
		e.How = "ended by itself: " + fmt.Sprint(p.err)
	case e.Code >= 0:
		e.How = fmt.Sprintf("ended by itself with status %d", e.Code)
	default:
		e.How = "ended by itself: " + st.String()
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
