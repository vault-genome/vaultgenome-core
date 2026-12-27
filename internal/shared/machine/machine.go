// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package machine reads what the machine a program runs on has: its
// processors and the model they name, its memory, the room on the file
// system a directory stands on, and its accelerators. A fleet server says
// these of itself in its statement (ADR 0044, decision 3), and a custodian
// chooses a server by them.
//
// Nothing here is guessed. What the system says is read whole, or the read
// fails; on a system this package does not read — anything but Linux —
// Read returns ErrNotRead, and whoever asked says nothing of the machine
// rather than a number nobody read.
package machine

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ErrNotRead is what Read returns where the system does not say what the
// machine has in a way this package reads.
var ErrNotRead = errors.New("machine: this system does not say what the machine has in a way this program reads")

// What a machine's resources are bounded by, read or received: a document
// that carries them is of a bounded size whatever the machine holds.
const (
	// MaxModelBytes is the longest processor model said.
	MaxModelBytes = 128
	// MaxAccelerators is the most accelerators said of one machine.
	MaxAccelerators = 256
)

// The most that is read of one file of the system's: the list of a
// thousand processors is under two megabytes, and an attribute of a device
// a few bytes. A line of a list is at most bufio.MaxScanTokenSize long.
const (
	maxListBytes      = 8 << 20
	maxAttributeBytes = 64
)

// Resources is what a machine has, as its system says it.
type Resources struct {
	// Processors is how many logical processors the system has online.
	Processors uint32 `json:"processors"`
	// ProcessorModel is the model the system names for them; where they
	// name more than one, each once, in the order the system lists them,
	// "; " between. Absent where the system names none.
	ProcessorModel string `json:"processor_model,omitempty"`
	// MemoryBytes is the memory the system has in all, and MemoryFreeBytes
	// what of it a program started now could have without the system
	// swapping, by the system's own estimate.
	MemoryBytes     uint64 `json:"memory_bytes"`
	MemoryFreeBytes uint64 `json:"memory_free_bytes"`
	// RoomBytes is the size of the file system the directory asked about
	// stands on, and RoomFreeBytes what of it a program that is not the
	// system's administrator may still write.
	RoomBytes     uint64 `json:"room_bytes"`
	RoomFreeBytes uint64 `json:"room_free_bytes"`
	// Accelerators are the machine's accelerators, in the order of their
	// addresses.
	Accelerators []Accelerator `json:"accelerators,omitempty"`
}

// Accelerator is one function of a PCI device whose class is that of an
// accelerator: a 3D controller (class 03, subclass 02) or a processing
// accelerator (class 12, subclass 00), as the PCI ID Repository names
// them. A VGA compatible controller is a display, and is not one.
type Accelerator struct {
	// Address is where the function is on the machine's PCI buses:
	// domain, bus, device and function.
	Address string `json:"address"`
	// Class is the function's class, subclass and programming interface:
	// six hex digits. Vendor and Device are who made it and what it is, by
	// their PCI identifiers: four hex digits each.
	Class  string `json:"class"`
	Vendor string `json:"vendor"`
	Device string `json:"device"`
}

var (
	addressRE = regexp.MustCompile(`^[0-9a-f]{4,8}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	hexRE     = regexp.MustCompile(`^[0-9a-f]+$`)
)

// isAccelerator reports whether a class of six hex digits is an
// accelerator's.
func isAccelerator(class string) bool {
	return strings.HasPrefix(class, "0302") || strings.HasPrefix(class, "1200")
}

// Validate holds resources to what this package reads and says: whoever
// receives them in a document holds them to the same bounds before it
// reads on.
func (r Resources) Validate() error {
	switch {
	case r.Processors == 0:
		return errors.New("machine: no processor")
	case r.MemoryBytes == 0:
		return errors.New("machine: no memory")
	case r.MemoryFreeBytes > r.MemoryBytes:
		return fmt.Errorf("machine: %d bytes of memory free of %d", r.MemoryFreeBytes, r.MemoryBytes)
	case r.RoomBytes == 0:
		return errors.New("machine: no room")
	case r.RoomFreeBytes > r.RoomBytes:
		return fmt.Errorf("machine: %d bytes of room free of %d", r.RoomFreeBytes, r.RoomBytes)
	case len(r.Accelerators) > MaxAccelerators:
		return fmt.Errorf("machine: %d accelerators; at most %d are said of one machine", len(r.Accelerators), MaxAccelerators)
	}
	if err := sayable(r.ProcessorModel); err != nil {
		return err
	}
	for i, a := range r.Accelerators {
		switch {
		case !addressRE.MatchString(a.Address):
			return fmt.Errorf("machine: accelerator %d: its address is not a PCI function's", i+1)
		case i > 0 && r.Accelerators[i-1].Address >= a.Address:
			return fmt.Errorf("machine: accelerator %d at %s is not after the one before it", i+1, a.Address)
		case len(a.Class) != 6 || !hexRE.MatchString(a.Class) || !isAccelerator(a.Class):
			return fmt.Errorf("machine: accelerator %d at %s: its class is not an accelerator's", i+1, a.Address)
		case len(a.Vendor) != 4 || !hexRE.MatchString(a.Vendor) || len(a.Device) != 4 || !hexRE.MatchString(a.Device):
			return fmt.Errorf("machine: accelerator %d at %s: its vendor and device are not PCI identifiers", i+1, a.Address)
		}
	}
	return nil
}

// sayable holds a processor model to what a document may carry: printable
// ASCII, and no longer than MaxModelBytes.
func sayable(model string) error {
	if len(model) > MaxModelBytes {
		return fmt.Errorf("machine: a processor model of %d bytes; at most %d are said", len(model), MaxModelBytes)
	}
	for i := 0; i < len(model); i++ {
		if model[i] < 0x20 || model[i] > 0x7e {
			return fmt.Errorf("machine: a processor model with byte 0x%02x in it", model[i])
		}
	}
	return nil
}

// read reads what the machine whose system files stand under root has —
// "/" on a machine itself — with the room of the file system dir stands
// on, as room says it.
func read(root, dir string, room func(dir string) (total, free uint64, err error)) (Resources, error) {
	var r Resources
	err := listed(filepath.Join(root, "proc", "cpuinfo"), func(list io.Reader) (failed error) {
		r.Processors, r.ProcessorModel, failed = processors(list)
		return failed
	})
	if err != nil {
		return Resources{}, err
	}
	err = listed(filepath.Join(root, "proc", "meminfo"), func(list io.Reader) (failed error) {
		r.MemoryBytes, r.MemoryFreeBytes, failed = memory(list)
		return failed
	})
	if err != nil {
		return Resources{}, err
	}
	if r.RoomBytes, r.RoomFreeBytes, err = room(dir); err != nil {
		return Resources{}, err
	}
	if r.Accelerators, err = accelerators(root); err != nil {
		return Resources{}, err
	}
	if err = r.Validate(); err != nil {
		return Resources{}, err
	}
	return r, nil
}

// roomIn turns a file system's own counts (statfs(2)) into bytes: blocks
// in all, and avail of them free to a program that is not the
// administrator's, each of the file system's fragment size — its block
// size where it names no other.
func roomIn(dir string, fragment, block int64, blocks, avail uint64) (total, free uint64, err error) {
	unit := fragment
	if unit <= 0 {
		unit = block
	}
	if unit <= 0 || blocks > math.MaxUint64/uint64(unit) || avail > blocks {
		return 0, 0, fmt.Errorf("machine: the room under %s: the file system counts %d blocks of %d bytes, %d of them free", dir, blocks, unit, avail)
	}
	return blocks * uint64(unit), avail * uint64(unit), nil
}

// listed gives one of the system's lists to parse, and holds it to the
// most that is read of one: a list longer than that is not read in part.
func listed(path string, parse func(io.Reader) error) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("machine: %w", err)
	}
	defer func() { _ = f.Close() }()
	bounded := &io.LimitedReader{R: f, N: maxListBytes + 1}
	if err := parse(bounded); err != nil {
		return err
	}
	if bounded.N <= 0 {
		return fmt.Errorf("machine: %s is longer than the %d bytes that are read of it", path, maxListBytes)
	}
	return nil
}

// processors reads the system's list of processors (proc(5),
// /proc/cpuinfo, as x86-64 and arm64 write it): one "processor" line for
// each logical processor online, and the "model name" each names where
// the architecture names one.
func processors(r io.Reader) (uint32, string, error) {
	var (
		count  uint32
		models []string
	)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		switch value = strings.TrimSpace(value); strings.TrimSpace(key) {
		case "processor":
			if _, err := strconv.ParseUint(value, 10, 32); err != nil {
				return 0, "", errors.New("machine: the system lists a processor under what is no number")
			}
			count++
		case "model name":
			if value != "" && !slices.Contains(models, value) {
				models = append(models, value)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return 0, "", fmt.Errorf("machine: the system's list of processors: %w", err)
	}
	if count == 0 {
		return 0, "", errors.New("machine: the system lists no processor")
	}
	model := strings.Join(models, "; ")
	if err := sayable(model); err != nil {
		return 0, "", err
	}
	return count, model, nil
}

// memory reads the system's account of its memory (proc(5),
// /proc/meminfo): MemTotal, and MemAvailable — what a program started now
// could have without swapping, by the kernel's estimate —, each once, in
// kibibytes.
func memory(r io.Reader) (total, free uint64, err error) {
	have := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		var into *uint64
		switch key {
		case "MemTotal":
			into = &total
		case "MemAvailable":
			into = &free
		default:
			continue
		}
		fields := strings.Fields(value)
		if have[key] || len(fields) != 2 || fields[1] != "kB" {
			return 0, 0, fmt.Errorf("machine: the system's %s is not one count of kB", key)
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || kb > math.MaxUint64/1024 {
			return 0, 0, fmt.Errorf("machine: the system's %s is not a count of kB", key)
		}
		have[key], *into = true, kb*1024
	}
	if err := sc.Err(); err != nil {
		return 0, 0, fmt.Errorf("machine: the system's account of its memory: %w", err)
	}
	if !have["MemTotal"] || !have["MemAvailable"] {
		return 0, 0, errors.New("machine: the system does not say MemTotal and MemAvailable")
	}
	return total, free, nil
}

// accelerators reads the functions of the machine's PCI devices (sysfs,
// /sys/bus/pci/devices) and returns those whose class is an accelerator's,
// in the order of their addresses. A system whose buses are listed and
// have no PCI bus among them has no PCI device, and no accelerator.
func accelerators(root string) ([]Accelerator, error) {
	buses := filepath.Join(root, "sys", "bus")
	if _, err := os.Stat(buses); err != nil {
		return nil, fmt.Errorf("machine: the system's buses: %w", err)
	}
	devices := filepath.Join(buses, "pci", "devices")
	entries, err := os.ReadDir(devices)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("machine: the system's PCI devices: %w", err)
	}
	var out []Accelerator
	for _, e := range entries { // in the order of their names
		address := e.Name()
		if !addressRE.MatchString(address) {
			return nil, errors.New("machine: among the system's PCI devices is one whose name is no PCI address")
		}
		class, err := attribute(filepath.Join(devices, address, "class"), 6)
		if err != nil {
			return nil, err
		}
		if !isAccelerator(class) {
			continue
		}
		vendor, err := attribute(filepath.Join(devices, address, "vendor"), 4)
		if err != nil {
			return nil, err
		}
		device, err := attribute(filepath.Join(devices, address, "device"), 4)
		if err != nil {
			return nil, err
		}
		if len(out) == MaxAccelerators {
			return nil, fmt.Errorf("machine: more than %d accelerators; no more are said of one machine", MaxAccelerators)
		}
		out = append(out, Accelerator{Address: address, Class: class, Vendor: vendor, Device: device})
	}
	return out, nil
}

// attribute reads one attribute of a PCI device as sysfs writes it — "0x",
// then digits hex digits, then a newline — and returns the digits.
func attribute(path string, digits int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("machine: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxAttributeBytes+1))
	if err != nil {
		return "", fmt.Errorf("machine: %w", err)
	}
	value, ok := strings.CutPrefix(strings.TrimSuffix(string(raw), "\n"), "0x")
	if !ok || len(value) != digits || !hexRE.MatchString(value) {
		return "", fmt.Errorf("machine: %s is not 0x and %d hex digits", path, digits)
	}
	return value, nil
}
