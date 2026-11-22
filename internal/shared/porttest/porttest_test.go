// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build darwin || linux

package porttest

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Every port given out is another, lies outside the range the kernel hands
// out for port 0 and at or above lowest, and can be listened at when it is
// given.
func TestPort_DistinctOutsideTheKernelsRangeAndFree(t *testing.T) {
	lo, hi, err := ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for i := 0; i < 200; i++ {
		port := Port(t)
		if seen[port] {
			t.Fatalf("port %d was given out twice", port)
		}
		seen[port] = true
		if port < lowest || port > 65535 || (port >= lo && port <= hi) {
			t.Fatalf("port %d: the kernel hands out %d-%d for port 0", port, lo, hi)
		}
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatalf("port %d was given out, and nothing can listen at it: %v", port, err)
		}
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Another process that comes to the ports this one holds passes over each
// of them: the helper process starts its search at the first of them. Its
// own ports are free to take again once it has ended. The lock files are
// collected first: a port's lock lives as long as this process keeps its
// file.
func TestPort_AnotherProcessPassesOverThePortsThisOneHolds(t *testing.T) {
	mine := make([]int, 20)
	for i := range mine {
		mine[i] = Port(t)
	}
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	runtime.GC()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHelperProcessTakesPorts$", "-test.count=1")
	cmd.Env = append(os.Environ(), "PORTTEST_HELPER=1", "PORTTEST_FROM="+strconv.Itoa(mine[0]), "PORTTEST_N="+strconv.Itoa(len(mine)))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the helper process: %v\n%s", err, out)
	}
	var theirs []int
	for _, line := range slices.Collect(splitLines(out)) {
		if err := json.Unmarshal(line, &theirs); err == nil {
			break
		}
	}
	if len(theirs) != len(mine) {
		t.Fatalf("the helper process gave %d ports, want %d:\n%s", len(theirs), len(mine), out)
	}
	for _, p := range theirs {
		if slices.Contains(mine, p) {
			t.Fatalf("the helper process took port %d, which this process holds; it holds %v, the helper took %v", p, mine, theirs)
		}
	}
	// The helper has ended, and its locks with it.
	dir := filepath.Join(os.TempDir(), "vg-test-ports-"+strconv.Itoa(os.Getuid()))
	f, ok, err := lock(filepath.Join(dir, strconv.Itoa(theirs[0])))
	if err != nil || !ok {
		t.Fatalf("port %d is still locked after the process that took it ended (%v)", theirs[0], err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestHelperProcessTakesPorts is the helper process of the test above: it
// takes PORTTEST_N ports, its search starting at PORTTEST_FROM, prints them
// as a JSON list, and ends.
func TestHelperProcessTakesPorts(t *testing.T) {
	if os.Getenv("PORTTEST_HELPER") != "1" {
		t.Skip("the helper process of TestPort_AnotherProcessPassesOverThePortsThisOneHolds")
	}
	from, err1 := strconv.Atoi(os.Getenv("PORTTEST_FROM"))
	n, err2 := strconv.Atoi(os.Getenv("PORTTEST_N"))
	if err1 != nil || err2 != nil {
		t.Fatalf("PORTTEST_FROM %v, PORTTEST_N %v", err1, err2)
	}
	mu.Lock()
	next = from
	mu.Unlock()
	ports := make([]int, n)
	for i := range ports {
		ports[i] = Port(t)
	}
	raw, err := json.Marshal(ports)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stdout.Write(append(append([]byte{'\n'}, raw...), '\n')); err != nil {
		t.Fatal(err)
	}
}

// A port something listens at — here a listener of no test's — is passed
// over, and the search goes on.
func TestPort_PassesOverAPortSomethingListensAt(t *testing.T) {
	lo, hi, err := ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	first, last, err := spanOf(lo, hi)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(os.TempDir(), "vg-test-ports-"+strconv.Itoa(os.Getuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A port no process holds — this one's are locked by it — with a
	// listener of its own put at it.
	var taken net.Listener
	for port := first; port <= last && taken == nil; port++ {
		f, ok, err := lock(filepath.Join(dir, strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			taken = ln
		}
	}
	if taken == nil {
		t.Fatal("no port to put a listener at")
	}
	defer func() { _ = taken.Close() }()
	at := taken.Addr().(*net.TCPAddr).Port
	mu.Lock()
	next = at
	mu.Unlock()
	if got := Port(t); got == at {
		t.Fatalf("port %d was given out, and a listener is at it", at)
	}
}

// withRunTo has the search run over lowest-last alone until the test ends:
// the kernel is said to hand out every port above last for port 0.
func withRunTo(t *testing.T, last int) {
	t.Helper()
	mu.Lock()
	was, wasNext := kernelRange, next
	kernelRange = func() (int, int, error) { return last + 1, 65535, nil }
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		kernelRange, next = was, wasNext
		mu.Unlock()
	})
}

// When every port of the run is held — by this process or another — none
// is given out, and the error says so.
func TestTake_NoPortLeft(t *testing.T) {
	withRunTo(t, lowest+2) // three ports: 10000-10002
	var got []int
	for {
		port, err := take()
		if err != nil {
			if !strings.Contains(err.Error(), "no port is free in 10000-10002") {
				t.Fatalf("after %v: %v", got, err)
			}
			break
		}
		if port < lowest || port > lowest+2 || slices.Contains(got, port) {
			t.Fatalf("port %d given out of 10000-10002, after %v", port, got)
		}
		got = append(got, port)
		if len(got) > 3 {
			t.Fatalf("more ports than the run has: %v", got)
		}
	}
}

// Where the ports' locks are to be kept is a directory: when it cannot be
// made, or a lock's file cannot, no port is given out, and the error says
// why.
func TestTake_LocksThatCannotBeKept(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a directory it may only read")
	}
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", notADir)
	if _, err := take(); err == nil || !strings.Contains(err.Error(), "the directory of the ports' locks") {
		t.Fatalf("the locks' directory under a file: %v", err)
	}

	readOnly := t.TempDir()
	locks := filepath.Join(readOnly, "vg-test-ports-"+strconv.Itoa(os.Getuid()))
	if err := os.Mkdir(locks, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locks, 0o700) })
	t.Setenv("TMPDIR", readOnly)
	if _, err := take(); err == nil || !strings.Contains(err.Error(), "the lock of a port") {
		t.Fatalf("a locks' directory nothing can be written into: %v", err)
	}
}

// The kernel's range is read as the system's own tool reads it.
func TestEphemeral_AsTheSystemSaysIt(t *testing.T) {
	lo, hi, err := ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	switch runtime.GOOS {
	case "darwin":
		out, err = exec.Command("sysctl", "-n", "net.inet.ip.portrange.first", "net.inet.ip.portrange.last").Output()
	case "linux":
		out, err = exec.Command("sysctl", "-n", "net.ipv4.ip_local_port_range").Output()
	}
	if err != nil {
		t.Fatalf("sysctl: %v", err)
	}
	var said []int
	for _, f := range strings.Fields(string(out)) {
		n, err := strconv.Atoi(f)
		if err != nil {
			t.Fatalf("sysctl said %q", out)
		}
		said = append(said, n)
	}
	if len(said) != 2 || said[0] != lo || said[1] != hi {
		t.Fatalf("the kernel's range read as %d-%d; sysctl says %q", lo, hi, out)
	}
}

// The run given out is the longer of the two beside the kernel's range, at
// or above lowest; with none left, nothing is given out.
func TestSpanOf(t *testing.T) {
	for _, tc := range []struct {
		lo, hi      int
		first, last int
		none        bool
	}{
		{lo: 32768, hi: 60999, first: 10000, last: 32767}, // Linux by default
		{lo: 49152, hi: 65535, first: 10000, last: 49151}, // macOS by default
		{lo: 10000, hi: 20000, first: 20001, last: 65535},
		{lo: 5000, hi: 9000, first: 10000, last: 65535},
		{lo: 40000, hi: 65535, first: 10000, last: 39999},
		{lo: 1024, hi: 65535, none: true},
	} {
		first, last, err := spanOf(tc.lo, tc.hi)
		switch {
		case tc.none && err == nil:
			t.Errorf("%d-%d: %d-%d given, want none", tc.lo, tc.hi, first, last)
		case !tc.none && (err != nil || first != tc.first || last != tc.last):
			t.Errorf("%d-%d: %d-%d (%v), want %d-%d", tc.lo, tc.hi, first, last, err, tc.first, tc.last)
		}
	}
}

// splitLines yields the lines of out.
func splitLines(out []byte) func(func([]byte) bool) {
	return func(yield func([]byte) bool) {
		for len(out) > 0 {
			i := slices.Index(out, '\n')
			if i < 0 {
				yield(out)
				return
			}
			if !yield(out[:i]) {
				return
			}
			out = out[i+1:]
		}
	}
}
