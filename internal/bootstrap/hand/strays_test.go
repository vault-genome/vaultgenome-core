// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hand

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// What the system says of a process is read whatever its name holds, and one
// has ended once no thread of it is left.
func TestParsed(t *testing.T) {
	line := func(name, state, parent, group, threads string) string {
		return "7 (" + name + ") " + state + " " + parent + " " + group + " 4 0 -1 4194304 101 0 0 0 1 2 0 0 20 0 " + threads + " 0 12345 4096 1 18446744073709551615"
	}
	for name, tc := range map[string]struct {
		line string
		want process
	}{
		"it runs":                       {line("sh", "R", "5", "6", "1"), process{5, 6, 4, 12345, true}},
		"it sleeps":                     {line("sh", "S", "5", "6", "1"), process{5, 6, 4, 12345, true}},
		"it waits for a disk":           {line("sh", "D", "5", "6", "1"), process{5, 6, 4, 12345, true}},
		"it was stopped":                {line("sh", "T", "5", "6", "1"), process{5, 6, 4, 12345, true}},
		"it has ended":                  {line("sh", "Z", "5", "6", "1"), process{5, 6, 4, 12345, false}},
		"it has ended, and is let go":   {line("sh", "Z", "5", "6", "0"), process{5, 6, 4, 12345, false}},
		"it is gone":                    {line("sh", "X", "5", "6", "0"), process{5, 6, 4, 12345, false}},
		"it was gone, in older systems": {line("sh", "x", "5", "6", "1"), process{5, 6, 4, 12345, false}},
		"its first thread has ended":    {line("sh", "Z", "5", "6", "2"), process{5, 6, 4, 12345, true}},
		"its name is a line of its own": {line("a) Z 1 1 (b", "S", "5", "6", "1"), process{5, 6, 4, 12345, true}},
	} {
		if got, err := parsed([]byte(tc.line)); err != nil || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v", name, got, err, tc.want)
		}
	}
	for name, raw := range map[string]string{
		"nothing":             "",
		"no more than a name": "7 (sh)",
		"a line cut short":    "7 (sh) S 5 6 4 0 -1 4194304 101 0 0 0 1 2 0 0 20 0 1 0",
		"no parent":           line("sh", "S", "?", "6", "1"),
		"no group":            line("sh", "S", "5", "?", "1"),
		"no threads":          line("sh", "S", "5", "6", "?"),
		"no session":          strings.Replace(line("sh", "S", "5", "6", "1"), " 4 ", " ? ", 1),
		"no beginning":        strings.Replace(line("sh", "S", "5", "6", "1"), " 12345 ", " ? ", 1),
	} {
		if got, err := parsed([]byte(raw)); err == nil || got != (process{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// A list of processes is read to its end, though one of them has ended
// meanwhile or is not to be looked at; and what could not be read of one that is
// there is told, and not taken for the end of it.
func TestListed(t *testing.T) {
	stat := func(parent int) string {
		return "7 (sh) S " + strconv.Itoa(parent) + " 6 4 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345"
	}
	for name, tc := range map[string]struct {
		more func(dir string) error // what else is in the list
		want error
		some string // of an error that is of no kind
	}{
		"nothing else":            {},
		"one has ended meanwhile": {more: func(dir string) error { return os.Mkdir(filepath.Join(dir, "8"), 0o755) }},
		"one cannot be read": {want: syscall.ELOOP, more: func(dir string) error {
			return errors.Join(os.Mkdir(filepath.Join(dir, "8"), 0o755), os.Symlink("stat", filepath.Join(dir, "8", "stat")))
		}},
		"one is not what the system says": {some: `hand: "8 (sh) S" is not what the system says of a process`, more: func(dir string) error {
			return errors.Join(os.Mkdir(filepath.Join(dir, "8"), 0o755), os.WriteFile(filepath.Join(dir, "8", "stat"), []byte("8 (sh) S"), 0o600))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir, want := t.TempDir(), []int{}
			for pid := 100; pid < 300; pid++ { // of which it is read in more than three parts
				if err := errors.Join(os.Mkdir(filepath.Join(dir, strconv.Itoa(pid)), 0o755), os.WriteFile(filepath.Join(dir, strconv.Itoa(pid), "stat"), []byte(stat(pid-1)), 0o600)); err != nil {
					t.Fatal(err)
				}
				want = append(want, pid)
			}
			if err := errors.Join(os.Mkdir(filepath.Join(dir, "self"), 0o755), os.WriteFile(filepath.Join(dir, "self", "stat"), []byte(stat(1)), 0o600)); err != nil {
				t.Fatal(err)
			}
			if tc.more != nil {
				if err := tc.more(dir); err != nil {
					t.Fatal(err)
				}
			}
			var got []int
			err := listed(dir, func(pid int, p process) {
				if p != (process{parent: pid - 1, group: 6, session: 4, began: 12345, goesOn: true}) {
					t.Errorf("process %d is told of as %+v", pid, p)
				}
				got = append(got, pid)
			})
			if slices.Sort(got); !slices.Equal(got, want) {
				t.Errorf("told of %d processes %v; want %d", len(got), got, len(want))
			}
			if tc.some == "" && !errors.Is(err, tc.want) || tc.some != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.some)) {
				t.Errorf("the error: %v", err)
			}
		})
	}
	if err := listed(filepath.Join(t.TempDir(), "none"), nil); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no list at all: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := listed(file, nil); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("a file in place of the list: %v", err)
	}
}

// The hand lists the processes again and again for as long as the daemon runs:
// no list stays open.
func TestListed_LeavesNoFileOpen(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1)) // which would close what nobody holds any more
	next := func() uintptr {                         // the lowest number that no open file has
		t.Helper()
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		return f.Fd()
	}
	dir := t.TempDir()
	before := next()
	for range 50 {
		if err := listed(dir, nil); err != nil {
			t.Fatal(err)
		}
	}
	if after := next(); after >= before+50 {
		t.Errorf("after fifty lists the next file has the number %d; before them it had %d", after, before)
	}
}

// A process that nobody but its own user may look at is passed over.
func TestListed_PassesOverWhatIsAnotherUsers(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may look at everything")
	}
	dir := t.TempDir()
	if err := errors.Join(os.Mkdir(filepath.Join(dir, "8"), 0o755), os.WriteFile(filepath.Join(dir, "8", "stat"), nil, 0)); err != nil {
		t.Fatal(err)
	}
	if err := listed(dir, func(pid int, p process) { t.Errorf("told of %d as %+v", pid, p) }); err != nil {
		t.Error(err)
	}
}

// Each process below another is told of the moment it is known to be there, in
// whatever order the list names them.
func TestUnder(t *testing.T) {
	type named struct{ pid, parent int }
	for name, tc := range map[string]struct {
		list []named
		want string // each process told of, and at which place of the list
	}{
		"each after its parent":             {[]named{{10, 1}, {11, 10}, {20, 1}, {12, 11}, {21, 20}, {13, 10}}, "11 at 2, 12 at 4, 13 at 6"},
		"a child before its parent":         {[]named{{12, 11}, {11, 10}, {10, 1}}, "11 at 2, 12 at 2"},
		"a row of them, the last first":     {[]named{{14, 13}, {13, 12}, {12, 11}, {11, 10}}, "11 at 4, 12 at 4, 13 at 4, 14 at 4"},
		"two children before their parent":  {[]named{{13, 11}, {12, 11}, {11, 10}}, "11 at 3, 13 at 3, 12 at 3"},
		"one whose parent is not there":     {[]named{{12, 99}, {11, 10}}, "11 at 2"},
		"two that name each other":          {[]named{{12, 13}, {13, 12}, {11, 10}}, "11 at 3"},
		"the one above it below it":         {[]named{{10, 11}, {11, 10}}, "11 at 2"},
		"one named twice, and below itself": {[]named{{11, 12}, {12, 11}, {11, 10}}, "11 at 3, 12 at 3, 11 at 3"},
		"nothing below it":                  {[]named{{10, 1}, {20, 1}}, ""},
		"one that is spared":                {[]named{{10, 1}, {50, 10}, {11, 10}, {51, 50}, {52, 51}, {12, 11}}, "11 at 3, 12 at 6"},
		"what is below it, named before it": {[]named{{52, 51}, {51, 50}, {50, 10}, {11, 10}}, "11 at 4"},
		"one like it, but further below":    {[]named{{11, 10}, {50, 11}, {51, 50}}, "11 at 1, 50 at 2, 51 at 3"},
	} {
		at, told := 0, []string{}
		cut := errors.New("the list was cut short")
		err := under(10, func(pid int, p process) bool { return p.group == 50 }, func(found func(pid int, p process)) error {
			for _, n := range tc.list {
				at++
				found(n.pid, process{parent: n.parent, group: n.pid})
			}
			return cut
		}, func(pid int, p process) {
			if p.group != pid {
				t.Errorf("%s: process %d is told of as %+v", name, pid, p)
			}
			told = append(told, fmt.Sprintf("%d at %d", pid, at))
		})
		if got := strings.Join(told, ", "); got != tc.want || !errors.Is(err, cut) {
			t.Errorf("%s: told of %s (%v); want %s", name, got, err, tc.want)
		}
	}
}

// Of processes that start one another all the time each is killed the moment it
// is read of, before it starts the next. Here each starts the next five steps
// after it was started itself, and a step is what the hand reads or kills: it
// reads faster than they start, and catches up with the newest. One that killed
// only once the list was read to its end would come to the newest too late.
func TestHunt_KillsEachTheMomentItIsReadOf(t *testing.T) {
	type one struct {
		pid, parent, started int
		ended                bool
	}
	all := []*one{{pid: 11, parent: 10}}
	for pid := 20; pid < 50; pid++ {
		all = append(all, &one{pid: pid, parent: 1})
	}
	newest := &one{pid: 50, parent: 11}
	all = append(all, newest)
	steps := 0
	step := func() {
		if steps++; !newest.ended && steps-newest.started >= 5 {
			newest = &one{pid: newest.pid + 1, parent: newest.pid, started: steps}
			all = append(all, newest)
		}
	}
	looks := 0
	h := &hunt{killed: map[int]bool{}, look: func(found func(pid int)) error {
		if looks++; looks > 9 {
			return nil
		}
		return under(10, nobody, func(found func(pid int, p process)) error {
			for i := 0; i < len(all); i++ {
				found(all[i].pid, process{parent: all[i].parent, goesOn: !all[i].ended})
				step()
			}
			return nil
		}, func(pid int, p process) {
			if p.goesOn {
				found(pid)
			}
		})
	}, kill: func(pid int) {
		all[slices.IndexFunc(all, func(o *one) bool { return o.pid == pid })].ended = true
		step()
	}}
	h.down(func(left []int, err error) { t.Errorf("%v go on, %v", left, err) })
	if looks != 3 || len(h.killed) != len(all)-30 {
		t.Errorf("after %d looks %d of the %d that were started are killed; want all of them, after three", looks, len(h.killed), len(all)-30)
	}
}

// The hand looks for as long as something goes on, at once again where it
// found something new and with a pause where it did not, and is content with
// two looks in a row that find nothing.
func TestHunt_LooksUntilNothingGoesOn(t *testing.T) {
	unread := errors.New("the list could not be read")
	for name, tc := range map[string]struct {
		found [][]int // what goes on, look by look; nil: the list could not be read
		looks int
		took  time.Duration
	}{
		"nothing is there":                         {[][]int{{}, {}}, 2, 0},
		"what is killed ends at once":              {[][]int{{7, 8}, {}, {}}, 3, 0},
		"it takes a while to end":                  {[][]int{{7}, {7}, {7}, {7}, {}, {}}, 6, 7 * time.Millisecond},
		"another starts meanwhile":                 {[][]int{{7}, {7}, {7}, {7, 8}, {8}, {}, {}}, 7, 4 * time.Millisecond},
		"one look misses it":                       {[][]int{{7}, {}, {8}, {}, {}}, 5, 0},
		"the list cannot be read once":             {[][]int{{}, nil, {}, {}}, 4, time.Millisecond},
		"the pauses grow to a second, and no more": {append(slices.Repeat([][]int{{7}}, 13), []int{}, []int{}), 15, (1023 + 2*1000) * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				began, looks, killed := time.Now(), 0, []int{}
				h := &hunt{killed: map[int]bool{}, kill: func(pid int) { killed = append(killed, pid) }, look: func(found func(pid int)) error {
					if looks++; tc.found[looks-1] == nil {
						return unread
					}
					for _, pid := range tc.found[looks-1] {
						found(pid)
					}
					return nil
				}}
				h.down(func(left []int, err error) { t.Errorf("told after %s: %v, %v", time.Since(began), left, err) })
				if took := time.Since(began); looks != tc.looks || took != tc.took {
					t.Errorf("%d looks in %s; want %d in %s", looks, took, tc.looks, tc.took)
				}
				if want := slices.Concat(tc.found...); !slices.Equal(killed, want) {
					t.Errorf("killed %v; each time one went on: %v", killed, want)
				}
			})
		})
	}
}

// What does not end though it is killed is told of, more and more seldom, for
// as long as it goes on; and where the list of processes is never to be read,
// the hand gives up once it has told so.
func TestHunt_TellsWhatDoesNotEnd(t *testing.T) {
	unread := errors.New("the list could not be read")
	for name, tc := range map[string]struct {
		reads func(at time.Duration) bool // whether the list can be read then
		goes  time.Duration               // how long it goes on
		told  []int                       // after how many seconds, to ten
		ended int                         // after how many seconds the hand ends, to ten
	}{
		"killed, it goes on for three hours": {func(time.Duration) bool { return true }, 3 * time.Hour, []int{10, 30, 70, 150, 310, 630, 1270, 2550, 5110, 8710}, 10800},
		"the list is never read":             {func(time.Duration) bool { return false }, 3 * time.Hour, []int{10}, 10},
		"the list is read once, at first":    {func(at time.Duration) bool { return at < 5*time.Millisecond }, 3 * time.Hour, []int{10, 30}, 30},
		"the list is read once, much later":  {func(at time.Duration) bool { return at/time.Second == 25 }, 3 * time.Hour, []int{10}, 10},
		"the list is read now and then": {func(at time.Duration) bool { return at < time.Second || at/time.Second == 25 || at/time.Second == 60 }, 3 * time.Hour,
			[]int{10, 30, 70, 150}, 150},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				began := time.Now()
				h := &hunt{killed: map[int]bool{}, kill: func(int) {}, look: func(found func(pid int)) error {
					if time.Since(began) > 4*time.Hour {
						t.Fatal("after four hours the hand looks still")
					}
					if !tc.reads(time.Since(began)) {
						return unread
					}
					if time.Since(began) < tc.goes {
						found(7)
					}
					return nil
				}}
				tens := func() int { return int(time.Since(began).Seconds()) / 10 * 10 }
				told := []int{}
				h.down(func(left []int, err error) {
					told = append(told, tens())
					if read := tc.reads(time.Since(began)); read && (err != nil || !slices.Equal(left, []int{7})) || !read && (err != unread || len(left) != 0) {
						t.Errorf("told after %s: %v, %v", time.Since(began), left, err)
					}
				})
				if !slices.Equal(told, tc.told) || tens() != tc.ended {
					t.Errorf("told after %v s, and ended after %d; want %v and %d", told, tens(), tc.told, tc.ended)
				}
			})
		})
	}
}

// Where the system's list cannot be read, the group of the command's process
// goes at least, if it is known.
func TestHunts_WithoutTheListTheGroupGoes(t *testing.T) {
	was := processes
	t.Cleanup(func() { processes = was })
	unread := errors.New("the list could not be read")
	processes = func(found func(pid int, p process)) error {
		found(11, process{parent: 10, group: 11, goesOn: true})
		found(12, process{parent: 11, group: 11})
		found(13, process{parent: 11, group: 13, goesOn: true})
		return unread
	}
	for pid, want := range map[int][]int{0: {11, 13}, 11: {11, 13, -11}} {
		h, killed := hunts(10, pid, nobody, func(int, process) {}), []int{}
		h.kill = func(pid int) { killed = append(killed, pid) }
		if left, fresh, err := h.once(); !slices.Equal(left, want) || !slices.Equal(killed, want) || !fresh || err != unread {
			t.Errorf("the command's process %d: left %v, killed %v, %t, %v; want %v", pid, left, killed, fresh, err, want)
		}
	}
	unread = nil
	ended := []int{}
	h, killed := hunts(10, 11, nobody, func(pid int, p process) { ended = append(ended, pid) }), []int{}
	h.kill = func(pid int) { killed = append(killed, pid) }
	if left, _, err := h.once(); !slices.Equal(left, []int{11, 13}) || !slices.Equal(killed, left) || !slices.Equal(ended, []int{12}) || err != nil {
		t.Errorf("with the list read: left %v, killed %v, ended %v, %v", left, killed, ended, err)
	}
}

// Where the system's list is not read at all, the group of the command's process
// is what there is: it goes on until nothing is in it.
func TestHunts_WhereNoListIsReadTheGroupIsAll(t *testing.T) {
	was := processes
	t.Cleanup(func() { processes = was })
	processes = func(func(pid int, p process)) error {
		return &fs.PathError{Op: "open", Path: "/proc", Err: errors.ErrUnsupported}
	}
	c := exec.Command("sleep", "60")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	h := hunts(os.Getpid(), c.Process.Pid, nobody, nil)
	if left, fresh, err := h.once(); !slices.Equal(left, []int{-c.Process.Pid}) || !fresh || err != nil {
		t.Errorf("a process of the group is there: %v, %t, %v", left, fresh, err)
	}
	if err := c.Wait(); err == nil || c.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Errorf("it ended with %v", err)
	}
	if left, fresh, err := h.once(); len(left) != 0 || fresh || err != nil {
		t.Errorf("none is: %v, %t, %v", left, fresh, err)
	}
	if left, fresh, err := hunts(os.Getpid(), 0, nobody, nil).once(); len(left) != 0 || fresh || err != nil {
		t.Errorf("the group is not known: %v, %t, %v", left, fresh, err)
	}
}

// A guard looks again until nothing that it holds is left: what one of its looks
// misses a later one finds.
func TestKills_LooksUntilNothingIsLeft(t *testing.T) {
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	was, looks := processes, 0
	t.Cleanup(func() { processes = was })
	processes = func(found func(pid int, p process)) error {
		if looks++; looks == 4 {
			found(c.Process.Pid, process{parent: os.Getpid(), goesOn: true})
		}
		return nil
	}
	alone, ended := make(chan struct{}), make(chan struct{})
	go func() { defer close(alone); _ = c.Wait() }()
	go func() { defer close(ended); kills(c.Process.Pid, alone) }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the process goes on")
		_ = c.Process.Kill()
		<-ended
	}
	if looks < 4 {
		t.Errorf("the guard ended after %d looks", looks)
	}
}

// What a guard has not killed itself the hand kills until nothing goes on. Its log
// says what does not end, and what it could not see.
func TestProc_ClearsWhatItsGuardHeld(t *testing.T) {
	was := killTime
	killTime = 50 * time.Millisecond
	t.Cleanup(func() { killTime = was })
	for name, tc := range map[string]struct {
		found []int
		err   error
		looks int // 0: some
		log   string
	}{
		"it held nothing":     {nil, nil, 2, ""},
		"it does not end":     {[]int{7, 8, 9}, nil, 0, `level=ERROR msg="the model has not stopped: what a process of it started goes on, though the hand kills it" process=train left=3 pids="[7 8 9]"`},
		"many do not end":     {[]int{1, 2, 3, 4, 5, 6, 7, 8, 9}, nil, 0, ` process=train left=9 pids="[1 2 3 4 5 6 7 8]"`},
		"it cannot be listed": {nil, errors.New("no list"), 0, `level=ERROR msg="the model may not have stopped: the hand cannot list what its guard has left" process=train err="no list"`},
	} {
		t.Run(name, func(t *testing.T) {
			var said bytes.Buffer
			p := &proc{name: Train, log: slog.New(slog.NewTextHandler(&said, nil))}
			looks := 0
			p.clears(&hunt{killed: map[int]bool{}, kill: func(int) {}, look: func(found func(pid int)) error {
				if looks++; said.Len() == 0 {
					for _, pid := range tc.found {
						found(pid)
					}
				}
				return tc.err
			}})
			if tc.looks > 0 && looks != tc.looks || tc.looks == 0 && looks < 3 {
				t.Errorf("%d looks", looks)
			}
			if got := said.String(); strings.Count(got, "\n") != min(len(tc.log), 1) || !strings.Contains(got, tc.log) {
				t.Errorf("the log says %q", got)
			}
		})
	}
}

// A process's own guard is among what is looked for once it has to go: what is
// below a guard that stands still is found through it alone. The guard of another
// is not, nor is what the daemon runs for itself.
func TestProc_SparesTheGuardsOfOthers(t *testing.T) {
	own, other := &proc{}, &proc{}
	atWork.Lock()
	atWork.guards[-1], atWork.guards[-2] = own, other
	atWork.Unlock()
	t.Cleanup(func() {
		atWork.Lock()
		defer atWork.Unlock()
		delete(atWork.guards, -1)
		delete(atWork.guards, -2)
	})
	elsewhere := process{parent: os.Getpid(), session: session() + 1}
	for what, tc := range map[string]struct {
		pid    int
		is     process
		spared bool
	}{
		"its own guard":        {-1, elsewhere, false},
		"another's":            {-2, elsewhere, true},
		"what came here":       {-3, elsewhere, false},
		"what the daemon runs": {-3, process{parent: os.Getpid(), session: session()}, true},
	} {
		if got := own.spares(tc.pid, tc.is); got != tc.spared {
			t.Errorf("%s: spared %t", what, got)
		}
	}
}

// The ID of a guard that has ended may be another's by the time the hand is done
// with it: that one stays in the hand's list.
func TestProc_AnothersGuardOfTheSameIDStays(t *testing.T) {
	r := newHandRig(t, newSentinel(t, 2), "", "")
	p, err := startProc(Train, &Command{Argv: []string{"/bin/sh", "-c", obedient}, Env: []string{"MARK=" + r.mark, "NAME=" + Train}}, &lines{w: r.out}, r.cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.until("the training started", func() bool { return strings.Contains(r.out.String(), "train: started\n") })
	guard, another := p.guard.Process.Pid, &proc{}
	atWork.Lock()
	if atWork.guards[guard] != p {
		t.Error("the guard is not on the hand's list")
	}
	atWork.guards[guard] = another
	atWork.Unlock()
	p.kill()
	<-p.done
	atWork.Lock()
	defer atWork.Unlock()
	if atWork.guards[guard] != another {
		t.Error("another's guard of the same ID is not on the hand's list any more")
	}
	delete(atWork.guards, guard)
}

// Two processes whose guards stand still are seen to beside each other: what one
// of them leaves that does not end keeps nobody from the other's. What a guard
// leaves is looked for by two: by who waits for its end, and by who hears that it
// has ended.
func TestStop_NoProcessWaitsForAnothers(t *testing.T) {
	was, list := killTime, processes
	killTime = 300 * time.Millisecond
	var mu sync.Mutex
	looks, both := 0, make(chan struct{})
	processes = func(found func(pid int, p process)) error {
		mu.Lock()
		if looks++; looks == 4 {
			close(both)
		}
		mu.Unlock()
		select {
		case <-both:
		case <-time.After(10 * time.Second):
			t.Error("what one guard holds is not looked at while the other's is")
		}
		return list(found)
	}
	t.Cleanup(func() { killTime, processes = was, list })
	s := newSentinel(t, 2)
	s.beating()
	r := newHandRig(t, s, stubborn, stubborn)
	r.cfg.Grace = 300 * time.Millisecond
	done := r.run(context.Background())
	r.until("the model runs", func() bool {
		said := r.out.String()
		return strings.Contains(said, "train: started\n") && strings.Contains(said, "answer: started\n")
	})
	r.named(2)
	train, answer := r.starts(Train)[0], r.starts(Answer)[0]
	for _, pid := range []int{train, answer} {
		if err := syscall.Kill(r.parentOf(pid), syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
	}
	s.end <- ran{res: sentinel.Result{Outcome: sentinel.OutcomeStopped}}
	rep := <-done
	if mu.Lock(); looks < 4 {
		t.Errorf("the hand looked %d times at what two guards that stand still hold", looks)
	}
	mu.Unlock()
	for _, name := range []string{Train, Answer} {
		if e := exitsOf(rep, name); len(e) != 1 || e[0].How != "killed after the grace of 300ms" || e[0].Code != -1 {
			t.Errorf("the %s process: %+v", name, e)
		}
	}
	r.gone("the training", train)
	r.gone("the answering", answer)
}
