// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package porttest gives tests a loopback port no other test takes while it
// lives: for a daemon a test starts there, or for an address at which a test
// needs nobody to answer.
//
// A port taken by listening at port 0 and closing the listener is not the
// test's own. The kernel hands it out again — to the next such call in this
// process or in another (go test ./... runs the tests of the packages side
// by side), or to whatever listens at port 0 next — and the daemon that was
// to listen there does not start, or a test finds somebody answering where
// it needed nobody. The ports here come from outside the range the kernel
// hands out for port 0, and each is held, for as long as the process that
// took it lives, by a lock on a file of its own in the user's temporary
// directory: another process that comes to the port finds it locked and
// passes over it. A port something already listens at is passed over too.
//
// It is a package of the tests, and lives under test/ with them: what it
// writes — empty lock files in the temporary directory — is no write of the
// product's, which writes only where the doctrine allows
// (TestInvariant_07_NoRawExport), and no file of the product imports it
// (TestInvariant_07_ProductCodeImportsNoTestPackage).
package porttest

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

// Addr is the loopback address of a port this process holds from now on,
// as "127.0.0.1:port".
func Addr(t testing.TB) string {
	t.Helper()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(Port(t)))
}

// Port is a port this process holds from now on.
func Port(t testing.TB) int {
	t.Helper()
	port, err := take()
	if err != nil {
		t.Fatalf("porttest: %v", err)
	}
	return port
}

// lowest is the lowest port given out: the ports below it are those
// services keep for themselves.
const lowest = 10000

var (
	mu sync.Mutex
	// held keeps open the lock file of every port this process holds: a
	// file nothing refers to any more is closed when it is collected, and
	// its lock goes with it. (A port this process holds is passed over by
	// the lock itself: a second descriptor of the same file does not get
	// it either.)
	held []*os.File
	// next is the port the search goes on from; 0 before the first one.
	next int
	// kernelRange is the range of ports the kernel hands out for port 0.
	kernelRange = ephemeral
)

// take holds a port for this process: the first, from next on, that no
// process holds and nothing listens at.
func take() (int, error) {
	mu.Lock()
	defer mu.Unlock()
	lo, hi, err := kernelRange()
	if err != nil {
		return 0, err
	}
	first, last, err := spanOf(lo, hi)
	if err != nil {
		return 0, err
	}
	dir := filepath.Join(os.TempDir(), "vg-test-ports-"+strconv.Itoa(os.Getuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("the directory of the ports' locks: %w", err)
	}
	n := last - first + 1
	if next < first || next > last {
		// Each process starts its search at a place of its own.
		next = first + os.Getpid()%n
	}
	for i := 0; i < n; i++ {
		port := first + (next-first+i)%n
		f, ok, err := lock(filepath.Join(dir, strconv.Itoa(port)))
		if err != nil {
			return 0, err
		}
		if !ok {
			continue // a process holds it, this one or another
		}
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			_ = f.Close() // something outside this package listens there
			continue
		}
		if err := ln.Close(); err != nil {
			_ = f.Close()
			return 0, fmt.Errorf("port %d: %w", port, err)
		}
		held = append(held, f)
		next = port + 1
		return port, nil
	}
	return 0, fmt.Errorf("no port is free in %d-%d", first, last)
}

// spanOf is the longer of the two runs of ports, at or above lowest, below
// and above the range lo-hi the kernel hands out for port 0.
func spanOf(lo, hi int) (first, last int, err error) {
	below := [2]int{lowest, lo - 1}
	above := [2]int{max(hi+1, lowest), 65535}
	switch {
	case below[1] >= below[0] && below[1]-below[0] >= above[1]-above[0]:
		return below[0], below[1], nil
	case above[1] >= above[0]:
		return above[0], above[1], nil
	}
	return 0, 0, fmt.Errorf("the kernel hands out ports %d-%d for port 0: no port is left at or above %d", lo, hi, lowest)
}
