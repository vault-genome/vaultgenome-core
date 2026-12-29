//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The live tests of an authority and its workers, of a deployment with one
// standby and of a fleet, with an earlier release's programs on some of the
// machines: scripts/upgrade_drill.sh, `make test-upgrade`. VG_EARLIER names the
// directory that release's sagvd, acp-compute, acp-bootstrap and acpctl are in,
// and VG_EARLIER_ON where they run.
var earlier = struct {
	dir string
	on  func(machineStart) bool
	own map[string]string // this tree's programs, by name

	mu     sync.Mutex
	starts map[string]int // of each machine of a test
	seats  map[string]int // of each custodian of a test, and of the test: how many it has
}{own: map[string]string{}, starts: map[string]int{}, seats: map[string]int{}}

// machineStart is one start of a machine of a test: an authority or a custodian
// (sagvd), a worker (acp-compute), the standby or a server of a fleet
// (acp-bootstrap), or the primary's sentinel where it runs by itself (acpctl).
type machineStart struct {
	program string
	nth     int // 1 the first time
	seat    int // a custodian's, in the order the test first started them, from 1
}

// earlierOn has the places the earlier release can run in, by what
// VG_EARLIER_ON calls them.
var earlierOn = map[string]func(machineStart) bool{
	// An upgrade: what a test starts again comes back on this tree's programs.
	"first-start": func(s machineStart) bool { return s.nth == 1 },
	// A step back: it comes back on the earlier ones.
	"started-again":    func(s machineStart) bool { return s.nth > 1 },
	"custodians":       func(s machineStart) bool { return s.program == "sagvd" },
	"other-machines":   func(s machineStart) bool { return s.program != "sagvd" },
	"every-second-one": func(s machineStart) bool { return s.program == "acp-bootstrap" || s.seat%2 == 1 },
	// An authority and a worker on hosts of their own, one of them upgraded.
	"workers":   func(s machineStart) bool { return s.program == "acp-compute" },
	"authority": func(s machineStart) bool { return s.program == "sagvd" },
	// The earlier release alone: what of a failure is its own.
	"everywhere": func(machineStart) bool { return true },
}

// withEarlierRelease is called once the programs of this tree are built. What a
// deployment is set up with is the earlier release's too, but for a step back
// and for an authority that is upgraded before its workers.
func withEarlierRelease() error {
	on := os.Getenv("VG_EARLIER_ON")
	if earlier.dir = os.Getenv("VG_EARLIER"); earlier.dir == "" {
		return nil
	}
	if earlier.on = earlierOn[on]; earlier.on == nil {
		return fmt.Errorf("VG_EARLIER_ON=%q: no such place", on)
	}
	for _, own := range []*string{&bins.sagvd, &bins.worker, &bins.bootstrap, &bins.acpctl} {
		program := filepath.Base(*own)
		if _, err := os.Stat(filepath.Join(earlier.dir, program)); err != nil {
			return err
		}
		earlier.own[program] = *own
		if on != "started-again" && on != "workers" {
			*own = filepath.Join(earlier.dir, program)
		}
	}
	return nil
}

// programOf is the program a machine is started with: the one asked for, or, in
// a run with an earlier release, that release's or this tree's by where it runs.
func programOf(t *testing.T, name, bin string, args []string) string {
	t.Helper()
	s := machineStart{program: filepath.Base(bin)}
	own := earlier.own[s.program]
	if own == "" {
		return bin
	}
	machine := t.Name() + " " + keptBy(t, s.program, args)
	earlier.mu.Lock()
	defer earlier.mu.Unlock()
	earlier.starts[machine]++
	if s.nth = earlier.starts[machine]; s.nth == 1 && s.program == "sagvd" {
		earlier.seats[t.Name()]++
		earlier.seats[machine] = earlier.seats[t.Name()]
	}
	s.seat = earlier.seats[machine]
	if earlier.on(s) {
		t.Logf("%s, start %d: the earlier release's %s", name, s.nth, s.program)
		return filepath.Join(earlier.dir, s.program)
	}
	t.Logf("%s, start %d: this tree's %s", name, s.nth, s.program)
	return own
}

// keptBy names the machine a program is started on by what stays there from one
// start to the next: a custodian's keys, a standby's restores, a sentinel's
// outbox.
func keptBy(t *testing.T, program string, args []string) string {
	t.Helper()
	flag := "-config"
	if program == "acpctl" {
		flag = "--outbox"
	}
	i := slices.Index(args, flag)
	if i < 0 || i+1 == len(args) {
		t.Fatalf("%s is started without %s: %s", program, flag, strings.Join(args, " "))
	}
	if program == "acpctl" {
		return args[i+1]
	}
	var cfg struct {
		CrossCloud struct {
			Custody struct {
				KeysDir string `json:"keys_dir"`
			} `json:"custody"`
		} `json:"crosscloud"`
		Genome struct {
			RestoreDir string `json:"restore_dir"`
		} `json:"genome"`
	}
	raw, err := os.ReadFile(args[i+1])
	if err == nil {
		err = json.Unmarshal(raw, &cfg)
	}
	if err != nil {
		t.Fatalf("%s of %s: %v", flag, program, err)
	}
	if kept := cfg.CrossCloud.Custody.KeysDir + cfg.Genome.RestoreDir; kept != "" {
		return kept
	}
	return args[i+1]
}
