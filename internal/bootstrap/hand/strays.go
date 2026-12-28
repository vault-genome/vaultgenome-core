// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hand

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// process is what the system says of a process: its parent, its group and its
// session, when it began, in the system's own count, and whether it goes on. One
// that has ended stands in the system's list until its parent has asked how.
type process struct {
	parent, group, session, began int
	goesOn                        bool
}

// parsed reads a process's line of proc_pid_stat(5), "pid (name) state parent
// group …": the name may hold a space, and a bracket. A process whose first
// thread has ended stands there as one that has ended, though its other
// threads go on: it has ended once it has none but that one.
func parsed(stat []byte) (process, error) {
	f := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	var n [5]int
	for i, at := range []int{1, 2, 3, 19, 17} { // the last is how many threads it has
		err := fmt.Errorf("it has %d fields", len(f))
		if at < len(f) {
			n[i], err = strconv.Atoi(string(f[at]))
		}
		if err != nil {
			return process{}, fmt.Errorf("hand: %.80q is not what the system says of a process: %w", stat, err)
		}
	}
	return process{parent: n[0], group: n[1], session: n[2], began: n[3], goesOn: !bytes.ContainsAny(f[0], "ZXx") || n[4] > 1}, nil
}

// listed tells found of each process that dir, the system's list of them
// (proc(5)), names, as soon as it has read of it. The list is in the order of
// their IDs, and is read in parts: one that starts meanwhile mostly comes in a
// later part. An error is of the list, or of a process on it that is there and
// could not be read of.
func listed(dir string, found func(pid int, p process)) error {
	list, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = list.Close() }()
	var unread error
	for {
		names, err := list.Readdirnames(64)
		for _, name := range names {
			pid, err := strconv.Atoi(name)
			if err != nil {
				continue // it is no process
			}
			raw, err := os.ReadFile(filepath.Join(dir, name, "stat"))
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) || errors.Is(err, fs.ErrPermission) {
				continue // it has ended since; or it is another user's, who alone may look
			}
			var p process
			if err == nil {
				p, err = parsed(raw)
			}
			if err != nil {
				unread = err
				continue
			}
			found(pid, p)
		}
		switch {
		case errors.Is(err, io.EOF):
			return unread
		case err != nil:
			return err
		}
	}
}

// under tells found of each process below top that list names, as soon as it
// is known to be there: at once where its parent was named before it, as it
// mostly was, else once that one is. One whose parent is not in the list is
// not told of: the parent has ended meanwhile, and by the next list the process
// is below whoever took it in. Neither is one right below top that is spared,
// with all that is below it.
func under(top int, spared func(pid int, p process) bool, list func(found func(pid int, p process)) error, found func(pid int, p process)) error {
	type child struct {
		pid int
		is  process
	}
	below, waiting := map[int]bool{top: true}, map[int][]child{}
	var tell func(pid int, p process)
	tell = func(pid int, p process) {
		below[pid] = true
		found(pid, p)
		children := waiting[pid]
		delete(waiting, pid)
		for _, c := range children {
			tell(c.pid, c.is)
		}
	}
	return list(func(pid int, p process) {
		switch {
		case pid == top, p.parent == top && spared(pid, p):
		case below[p.parent]:
			tell(pid, p)
		default:
			waiting[p.parent] = append(waiting[p.parent], child{pid, p})
		}
	})
}

// nobody is spared by a guard: whatever is below it is the model's.
func nobody(int, process) bool { return false }

// hunt kills what a guard holds, however fast that starts more.
type hunt struct {
	// look tells found of each process that goes on, as soon as it has read of
	// it, and kill kills it.
	look func(found func(pid int)) error
	kill func(pid int)
	// killed are the processes killed so far; wait is the last pause.
	killed map[int]bool
	wait   time.Duration
}

// hunts is the hunt for every process below top that is not spared; ended is told
// of those that have ended. Where the system's list of them cannot be read, the
// group of the command's process, pid, goes at least, if it is known: it is
// not 0. A system whose list is not read at all has no more than that group.
func hunts(top, pid int, spared func(pid int, p process) bool, ended func(pid int, p process)) *hunt {
	return &hunt{killed: map[int]bool{}, kill: func(pid int) { _ = syscall.Kill(pid, syscall.SIGKILL) }, look: func(found func(pid int)) error {
		err := under(top, spared, processes, func(pid int, p process) {
			if p.goesOn {
				found(pid)
			} else {
				ended(pid, p)
			}
		})
		if errors.Is(err, errors.ErrUnsupported) {
			if pid != 0 && syscall.Kill(-pid, 0) == nil {
				found(-pid)
			}
			return nil
		}
		if err != nil && pid != 0 {
			found(-pid)
		}
		return err
	}}
}

// once looks once, and kills each process the moment it has read of it. Of
// processes that start one another all the time the next is there before a
// list of them is read to its end: whoever kills only then is always behind.
// It returns those that went on, and says whether one of them was new.
func (h *hunt) once() (left []int, fresh bool, err error) {
	err = h.look(func(pid int) {
		h.kill(pid)
		left = append(left, pid)
		if !h.killed[pid] {
			h.killed[pid], fresh = true, true
		}
	})
	return left, fresh, err
}

// pause is how long the next look waits: not at all after one that found a new
// process, which may have started another before it was killed; else longer each
// time, up to a second, for what was killed to end.
func (h *hunt) pause(fresh bool) time.Duration {
	h.wait = min(max(2*h.wait, time.Millisecond), time.Second)
	if fresh {
		h.wait = 0
	}
	return h.wait
}

// down looks until two looks in a row find nothing that goes on: one alone may
// miss a process whose parent ends meanwhile.
//
// late is told when that takes longer than killTime, and then ever more seldom,
// down to once an hour: what went on at the last look, and why the list could
// not be read, if it could not. Where no look at all since late was last told
// could read it, down gives up.
func (h *hunt) down(late func(left []int, err error)) {
	every := killTime
	over := time.NewTimer(every)
	defer over.Stop()
	for none, read := 0, false; none < 2; {
		left, fresh, err := h.once()
		read = read || err == nil
		if len(left) == 0 && err == nil {
			none++
			continue
		}
		none = 0
		select {
		case <-over.C:
			late(left, err)
			if !read {
				return
			}
			every, read = min(2*every, time.Hour), false
			over.Reset(every)
		default:
		}
		time.Sleep(h.pause(fresh))
	}
}

// reapEvery is how often the hand looks for what came to this process and has
// ended since.
var reapEvery = time.Minute

// reaper is the processes right below this one that had ended at its last look,
// each by its ID and when it began, for an ID is used again.
type reaper map[[2]int]bool

// look waits for those that had ended at the look before already: nobody else
// does. Whoever starts a process here waits for it, and has long done so; a guard
// is waited for once what it left is gone (follow).
func (r *reaper) look() {
	now := reaper{}
	_ = processes(func(pid int, p process) {
		if p.parent != os.Getpid() || p.goesOn {
			return
		}
		atWork.Lock()
		guard := atWork.guards[pid] != nil
		atWork.Unlock()
		switch one := [2]int{pid, p.began}; {
		case guard:
		case (*r)[one]:
			_, _ = syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
		default:
			now[one] = true
		}
	})
	*r = now
}
