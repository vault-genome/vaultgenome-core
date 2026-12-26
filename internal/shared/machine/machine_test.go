// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package machine

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The lists below are the tests' own, written in the form the kernel
// writes them (proc(5); sysfs, bus/pci/devices): they are of no machine.

// processor is one processor's entry in the list, as x86-64 writes it.
func processor(n int, model string) string {
	return fmt.Sprintf("processor\t: %d\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t\t: 1\nmodel name\t: %s\nstepping\t: 1\ncpu MHz\t\t: 2449.998\ncache size\t: 512 KB\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat\naddress sizes\t: 48 bits physical, 48 bits virtual\n\n", n, model)
}

// processorOfARM is one processor's entry as arm64 writes it: no model
// name.
func processorOfARM(n int) string {
	return fmt.Sprintf("processor\t: %d\nBogoMIPS\t: 50.00\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x3\nCPU part\t: 0xd0c\nCPU revision\t: 1\n\n", n)
}

const memoryOfSixteen = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:   12288000 kB\nBuffers:          204800 kB\nCached:          8192000 kB\nSwapTotal:             0 kB\n"

// system is the files of a system under a root of the test's.
type system map[string]string

// device adds a PCI function to the system.
func (s system) device(address, class, vendor, device string) system {
	at := "sys/bus/pci/devices/" + address + "/"
	s[at+"class"], s[at+"vendor"], s[at+"device"] = "0x"+class+"\n", "0x"+vendor+"\n", "0x"+device+"\n"
	return s
}

func (s system) root(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range s {
		path := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	return root
}

// whole is a system that says everything this package reads: two
// processors of one model, sixteen million kB of memory, and five PCI
// functions, two of them accelerators.
func whole() system {
	s := system{
		"proc/cpuinfo": processor(0, "AMD EPYC 7B13") + processor(1, "AMD EPYC 7B13"),
		"proc/meminfo": memoryOfSixteen,
	}
	s.device("0000:00:01.0", "030000", "aaaa", "0001") // a VGA compatible controller: a display
	s.device("0000:00:03.0", "020000", "aaaa", "0002") // a network controller
	s.device("0000:00:05.0", "030200", "bbbb", "0003") // a 3D controller
	s.device("0000:00:06.0", "120100", "aaaa", "0004") // an SDXI controller
	s.device("0001:00:00.0", "120000", "cccc", "0005") // a processing accelerator
	return s
}

func roomOf(total, free uint64) func(string) (uint64, uint64, error) {
	return func(string) (uint64, uint64, error) { return total, free, nil }
}

// What the system says is what is read: its processors and their model,
// its memory in bytes, the room of the directory asked about, and the PCI
// functions whose class is an accelerator's, in the order of their
// addresses, and no other function.
func TestRead_WhatTheSystemSays(t *testing.T) {
	asked := ""
	got, err := read(whole().root(t), "/var/lib/bundles", func(dir string) (uint64, uint64, error) {
		asked = dir
		return 100 << 30, 60 << 30, nil
	})
	require.NoError(t, err)
	require.Equal(t, "/var/lib/bundles", asked)
	want := Resources{
		Processors: 2, ProcessorModel: "AMD EPYC 7B13",
		MemoryBytes: 16384000 * 1024, MemoryFreeBytes: 12288000 * 1024,
		RoomBytes: 100 << 30, RoomFreeBytes: 60 << 30,
		Accelerators: []Accelerator{
			{Address: "0000:00:05.0", Class: "030200", Vendor: "bbbb", Device: "0003"},
			{Address: "0001:00:00.0", Class: "120000", Vendor: "cccc", Device: "0005"},
		},
	}
	require.Equal(t, want, got)
	require.NoError(t, got.Validate())

	// As a document carries it.
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	require.JSONEq(t, `{"processors":2,"processor_model":"AMD EPYC 7B13","memory_bytes":16777216000,"memory_free_bytes":12582912000,
		"room_bytes":107374182400,"room_free_bytes":64424509440,"accelerators":[
		{"address":"0000:00:05.0","class":"030200","vendor":"bbbb","device":"0003"},
		{"address":"0001:00:00.0","class":"120000","vendor":"cccc","device":"0005"}]}`, string(raw))
	var back Resources
	require.NoError(t, json.Unmarshal(raw, &back))
	require.Equal(t, got, back)

	// A machine with no accelerator, and one whose processors name no
	// model, say neither.
	bare := system{"proc/cpuinfo": processorOfARM(0) + processorOfARM(1) + processorOfARM(2), "proc/meminfo": memoryOfSixteen, "sys/bus/platform/keep": ""}
	got, err = read(bare.root(t), "/", roomOf(10, 5))
	require.NoError(t, err)
	require.Equal(t, Resources{Processors: 3, MemoryBytes: 16384000 * 1024, MemoryFreeBytes: 12288000 * 1024, RoomBytes: 10, RoomFreeBytes: 5}, got)
	raw, err = json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "processor_model")
	require.NotContains(t, string(raw), "accelerators")
}

// The processors are counted one for each the system lists online, and
// their models said each once, in the system's order.
func TestProcessors(t *testing.T) {
	read := func(list string) (uint32, string, error) { return processors(strings.NewReader(list)) }
	n, model, err := read(processor(0, "Model A") + processor(1, "Model B") + processor(2, "Model A") + processor(3, "Model  B"))
	require.NoError(t, err)
	require.Equal(t, uint32(4), n)
	require.Equal(t, "Model A; Model B; Model  B", model)

	long := strings.Repeat("m", MaxModelBytes)
	_, model, err = read(processor(0, long))
	require.NoError(t, err)
	require.Equal(t, long, model)

	// Every printable character of ASCII is said, from the space to the
	// tilde; a processor that names no model adds none.
	n, model, err = read(processor(0, "") + processor(1, " !~ ") + processor(2, ""))
	require.NoError(t, err)
	require.Equal(t, uint32(3), n)
	require.Equal(t, "!~", model)
	n, model, err = read(processor(0, ""))
	require.NoError(t, err)
	require.Equal(t, uint32(1), n)
	require.Empty(t, model)

	for name, tc := range map[string]struct{ list, want string }{
		"no processor":                       {"model name\t: Model A\n", "lists no processor"},
		"an empty list":                      {"", "lists no processor"},
		"a processor with no number":         {"processor\t: zero\n", "under what is no number"},
		"a processor below zero":             {"processor\t: -1\n", "under what is no number"},
		"a model too long":                   {processor(0, long+"m"), "a processor model of 129 bytes"},
		"two models too long as one":         {processor(0, strings.Repeat("a", 70)) + processor(1, strings.Repeat("b", 70)), "a processor model of 142 bytes"},
		"a model with a control byte":        {processor(0, "Model\x1bA"), "with byte 0x1b in it"},
		"a model with a tab":                 {processor(0, "Model\tA"), "with byte 0x09 in it"},
		"a model with the last control byte": {processor(0, "Model\x1fA"), "with byte 0x1f in it"},
		"a model with a delete":              {processor(0, "Model\x7fA"), "with byte 0x7f in it"},
		"a model that is not ASCII":          {processor(0, "Modèle A"), "with byte 0xc3 in it"},
		"a line longer than is read":         {"flags\t\t: " + strings.Repeat("f ", 64<<10) + "\n" + processor(0, "Model A"), "the system's list of processors"},
	} {
		_, _, err := read(tc.list)
		require.ErrorContains(t, err, tc.want, name)
	}
}

// The memory is the system's MemTotal and MemAvailable, each said once, in
// kB of 1024 bytes.
func TestMemory(t *testing.T) {
	read := func(account string) (uint64, uint64, error) { return memory(strings.NewReader(account)) }
	total, free, err := read(memoryOfSixteen)
	require.NoError(t, err)
	require.Equal(t, uint64(16384000*1024), total)
	require.Equal(t, uint64(12288000*1024), free)

	// In whatever order the system says them, and whatever it says beside
	// them: what a program may have is MemAvailable, not the memory nothing
	// holds.
	total, free, err = read("SwapTotal: 9 kB\n\nMemAvailable:    7 kB\nMemFree: 3 kB\nMemTotal:\t8 kB\nMemFree: 2 kB\n")
	require.NoError(t, err)
	require.Equal(t, uint64(8*1024), total)
	require.Equal(t, uint64(7*1024), free)

	// The most a count of kB may be.
	total, free, err = read("MemTotal: 18014398509481983 kB\nMemAvailable: 0 kB\n")
	require.NoError(t, err)
	require.Equal(t, uint64(18014398509481983)*1024, total)
	require.Zero(t, free)

	for name, tc := range map[string]struct{ account, want string }{
		"no total":                    {"MemFree: 5 kB\nMemAvailable: 5 kB\n", "does not say MemTotal and MemAvailable"},
		"nothing a program may have":  {"MemTotal: 5 kB\nMemFree: 5 kB\n", "does not say MemTotal and MemAvailable"},
		"the total twice":             {"MemTotal: 5 kB\nMemTotal: 5 kB\nMemAvailable: 5 kB\n", "MemTotal is not one count of kB"},
		"what is free twice":          {"MemTotal: 5 kB\nMemAvailable: 5 kB\nMemAvailable: 4 kB\n", "MemAvailable is not one count of kB"},
		"more after the unit":         {"MemTotal: 5 kB more\nMemAvailable: 5 kB\n", "MemTotal is not one count of kB"},
		"another unit":                {"MemTotal: 5 MB\nMemAvailable: 5 kB\n", "MemTotal is not one count of kB"},
		"no unit":                     {"MemTotal: 5\nMemAvailable: 5 kB\n", "MemTotal is not one count of kB"},
		"no number":                   {"MemTotal: five kB\nMemAvailable: 5 kB\n", "MemTotal is not a count of kB"},
		"a line longer than is read":  {"MemTotal: 5 kB\nPad: " + strings.Repeat("p", 64<<10) + "\nMemAvailable: 5 kB\n", "the system's account of its memory"},
		"below zero":                  {"MemTotal: 5 kB\nMemAvailable: -5 kB\n", "MemAvailable is not a count of kB"},
		"more bytes than are counted": {"MemTotal: 18014398509481984 kB\nMemAvailable: 5 kB\n", "MemTotal is not a count of kB"},
	} {
		_, _, err := read(tc.account)
		require.ErrorContains(t, err, tc.want, name)
	}
}

// The room is counted in the file system's fragment size, and in its block
// size where it names no fragment size; counts that are no room are
// refused.
func TestRoomIn(t *testing.T) {
	total, free, err := roomIn("/d", 4096, 1<<20, 1000, 400)
	require.NoError(t, err)
	require.Equal(t, uint64(4096000), total)
	require.Equal(t, uint64(1638400), free)

	total, free, err = roomIn("/d", 0, 512, 1000, 1000)
	require.NoError(t, err)
	require.Equal(t, uint64(512000), total)
	require.Equal(t, uint64(512000), free)

	// The most blocks of a size that are counted.
	total, free, err = roomIn("/d", 4096, 0, math.MaxUint64/4096, 0)
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64/4096)*4096, total)
	require.Zero(t, free)

	for name, tc := range map[string]struct {
		fragment, block int64
		blocks, avail   uint64
		want            string
	}{
		"no size of a block":           {0, 0, 10, 5, "counts 10 blocks of 0 bytes, 5 of them free"},
		"a size below zero":            {-4096, -512, 10, 5, "counts 10 blocks of -512 bytes"},
		"a fragment below zero":        {-1, 512, 10, 11, "counts 10 blocks of 512 bytes, 11 of them free"},
		"more blocks free than in all": {4096, 4096, 10, 11, "counts 10 blocks of 4096 bytes, 11 of them free"},
		"more bytes than are counted":  {4096, 4096, math.MaxUint64/4096 + 1, 0, "the room under /d"},
	} {
		total, free, err := roomIn("/d", tc.fragment, tc.block, tc.blocks, tc.avail)
		require.ErrorContains(t, err, tc.want, name)
		require.Zero(t, total, name)
		require.Zero(t, free, name)
	}
}

// What the system does not say whole is not read in part, and nothing
// stands in its place.
func TestRead_RefusesWhatTheSystemDoesNotSayWhole(t *testing.T) {
	room := roomOf(100, 60)
	edit := func(change func(system)) string {
		s := whole()
		change(s)
		return s.root(t)
	}
	for name, tc := range map[string]struct {
		root string
		room func(string) (uint64, uint64, error)
		want string
	}{
		"a list that lists no processor":       {edit(func(s system) { s["proc/cpuinfo"] = "model name\t: Model A\n" }), room, "lists no processor"},
		"an account of memory in another unit": {edit(func(s system) { s["proc/meminfo"] = "MemTotal: 5 MB\nMemAvailable: 5 kB\n" }), room, "MemTotal is not one count of kB"},
		"PCI devices that are no list":         {system{"proc/cpuinfo": processor(0, "Model A"), "proc/meminfo": memoryOfSixteen, "sys/bus/pci/devices": ""}.root(t), room, "the system's PCI devices"},
		"a class that is no file": {edit(func(s system) {
			delete(s, "sys/bus/pci/devices/0000:00:03.0/class")
			s["sys/bus/pci/devices/0000:00:03.0/class/more"] = ""
		}), room, "class"},
		"no list of processors":          {edit(func(s system) { delete(s, "proc/cpuinfo") }), room, "cpuinfo"},
		"no account of memory":           {edit(func(s system) { delete(s, "proc/meminfo") }), room, "meminfo"},
		"more memory free than there is": {edit(func(s system) { s["proc/meminfo"] = "MemTotal: 5 kB\nMemAvailable: 6 kB\n" }), room, "6144 bytes of memory free of 5120"},
		"no memory":                      {edit(func(s system) { s["proc/meminfo"] = "MemTotal: 0 kB\nMemAvailable: 0 kB\n" }), room, "no memory"},
		"a list of processors longer than is read": {edit(func(s system) {
			s["proc/cpuinfo"] = processor(0, "Model A") + strings.Repeat("bugs\t\t: none\n", maxListBytes/13)
		}), room, "is longer than the 8388608 bytes that are read of it"},
		"the room not said":                 {edit(func(system) {}), func(string) (uint64, uint64, error) { return 0, 0, errors.New("no such directory") }, "no such directory"},
		"no room":                           {edit(func(system) {}), roomOf(0, 0), "no room"},
		"more room free than there is":      {edit(func(system) {}), roomOf(5, 6), "6 bytes of room free of 5"},
		"a device whose name is no address": {edit(func(s system) { s["sys/bus/pci/devices/slot-5/class"] = "0x030200\n" }), room, "whose name is no PCI address"},
		"a device with no class":            {edit(func(s system) { delete(s, "sys/bus/pci/devices/0000:00:03.0/class") }), room, "0000:00:03.0"},
		"a class with no 0x":                {edit(func(s system) { s["sys/bus/pci/devices/0000:00:03.0/class"] = "020000\n" }), room, "is not 0x and 6 hex digits"},
		"a class in capitals":               {edit(func(s system) { s["sys/bus/pci/devices/0000:00:05.0/class"] = "0x0302AB\n" }), room, "is not 0x and 6 hex digits"},
		"a class too short":                 {edit(func(s system) { s["sys/bus/pci/devices/0000:00:05.0/class"] = "0x0302\n" }), room, "is not 0x and 6 hex digits"},
		"a class longer than is read": {edit(func(s system) {
			s["sys/bus/pci/devices/0000:00:05.0/class"] = "0x030200" + strings.Repeat(" ", 2*maxAttributeBytes)
		}), room, "is not 0x and 6 hex digits"},
		"an accelerator with no vendor":                {edit(func(s system) { delete(s, "sys/bus/pci/devices/0000:00:05.0/vendor") }), room, "vendor"},
		"an accelerator with no device":                {edit(func(s system) { delete(s, "sys/bus/pci/devices/0001:00:00.0/device") }), room, "device"},
		"an accelerator whose vendor is no identifier": {edit(func(s system) { s["sys/bus/pci/devices/0000:00:05.0/vendor"] = "0xbbbbb\n" }), room, "is not 0x and 4 hex digits"},
		"buses that are not listed":                    {system{"proc/cpuinfo": processor(0, "Model A"), "proc/meminfo": memoryOfSixteen}.root(t), room, "the system's buses"},
		"more accelerators than are said": {edit(func(s system) {
			for i := 0; i <= MaxAccelerators; i++ {
				s.device(fmt.Sprintf("0002:%02x:00.0", i%256)+"", "030200", "bbbb", "0003")
				s.device(fmt.Sprintf("0003:%02x:00.0", i%256)+"", "030200", "bbbb", "0003")
			}
		}), room, "more than 256 accelerators"},
	} {
		got, err := read(tc.root, "/", tc.room)
		require.ErrorContains(t, err, tc.want, name)
		require.Equal(t, Resources{}, got, name)
	}

	// A list as long as is read of one is read.
	got, err := read(edit(func(s system) {
		list := processor(0, "Model A")
		s["proc/cpuinfo"] = list + strings.Repeat("\n", maxListBytes-len(list))
	}), "/", room)
	require.NoError(t, err)
	require.Equal(t, uint32(1), got.Processors)

	// What is not an accelerator is not read past its class: a display
	// with no vendor file changes nothing.
	got, err = read(edit(func(s system) { delete(s, "sys/bus/pci/devices/0000:00:01.0/vendor") }), "/", room)
	require.NoError(t, err)
	require.Len(t, got.Accelerators, 2)

	// As many accelerators as are said, and no more.
	got, err = read(edit(func(s system) {
		for i := 0; i < MaxAccelerators-2; i++ {
			s.device(fmt.Sprintf("0002:%02x:00.0", i), "030200", "bbbb", "0003")
		}
	}), "/", room)
	require.NoError(t, err)
	require.Len(t, got.Accelerators, MaxAccelerators)
	require.NoError(t, got.Validate())
}

// Whoever receives a machine's resources in a document holds them to the
// bounds they are read under.
func TestResources_Validate(t *testing.T) {
	good := func() Resources {
		return Resources{
			Processors: 2, ProcessorModel: "AMD EPYC 7B13", MemoryBytes: 16, MemoryFreeBytes: 16, RoomBytes: 8, RoomFreeBytes: 8,
			Accelerators: []Accelerator{
				{Address: "0000:00:05.0", Class: "030200", Vendor: "bbbb", Device: "0003"},
				{Address: "10000:e1:00.7", Class: "1200ff", Vendor: "cccc", Device: "0005"},
			},
		}
	}
	require.NoError(t, good().Validate())
	require.NoError(t, Resources{Processors: 1, MemoryBytes: 1, RoomBytes: 1}.Validate())
	many := good()
	many.Accelerators = nil
	for i := 0; i < MaxAccelerators; i++ {
		many.Accelerators = append(many.Accelerators, Accelerator{Address: fmt.Sprintf("0000:%02x:00.0", i), Class: "030200", Vendor: "bbbb", Device: "0003"})
	}
	require.NoError(t, many.Validate())

	for name, tc := range map[string]struct {
		edit func(*Resources)
		want string
	}{
		"no processor":                   {func(r *Resources) { r.Processors = 0 }, "no processor"},
		"no memory":                      {func(r *Resources) { r.MemoryBytes, r.MemoryFreeBytes = 0, 0 }, "no memory"},
		"more memory free than there is": {func(r *Resources) { r.MemoryFreeBytes = 17 }, "17 bytes of memory free of 16"},
		"no room":                        {func(r *Resources) { r.RoomBytes, r.RoomFreeBytes = 0, 0 }, "no room"},
		"more room free than there is":   {func(r *Resources) { r.RoomFreeBytes = 9 }, "9 bytes of room free of 8"},
		"a model too long":               {func(r *Resources) { r.ProcessorModel = strings.Repeat("m", MaxModelBytes+1) }, "a processor model of 129 bytes"},
		"a model with a line break":      {func(r *Resources) { r.ProcessorModel = "Model\nA" }, "with byte 0x0a in it"},
		"a model with a delete":          {func(r *Resources) { r.ProcessorModel = "Model\x7fA" }, "with byte 0x7f in it"},
		"too many accelerators": {func(r *Resources) {
			r.Accelerators = append(many.Accelerators[:MaxAccelerators:MaxAccelerators], Accelerator{Address: "0001:00:00.0", Class: "030200", Vendor: "bbbb", Device: "0003"})
		}, "257 accelerators"},
		"an address that is none":              {func(r *Resources) { r.Accelerators[0].Address = "0000:00:05" }, "accelerator 1: its address is not a PCI function's"},
		"an address in capitals":               {func(r *Resources) { r.Accelerators[1].Address = "10000:E1:00.7" }, "accelerator 2: its address is not a PCI function's"},
		"a function above seven":               {func(r *Resources) { r.Accelerators[0].Address = "0000:00:05.8" }, "accelerator 1: its address is not a PCI function's"},
		"an address with more after it":        {func(r *Resources) { r.Accelerators[0].Address = "0000:00:05.0\n" }, "accelerator 1: its address is not a PCI function's"},
		"the same address twice":               {func(r *Resources) { r.Accelerators[1].Address = r.Accelerators[0].Address }, "accelerator 2 at 0000:00:05.0 is not after the one before it"},
		"addresses out of order":               {func(r *Resources) { r.Accelerators[0], r.Accelerators[1] = r.Accelerators[1], r.Accelerators[0] }, "is not after the one before it"},
		"a class that is a display's":          {func(r *Resources) { r.Accelerators[0].Class = "030000" }, "its class is not an accelerator's"},
		"a class that is an SDXI controller's": {func(r *Resources) { r.Accelerators[1].Class = "120100" }, "its class is not an accelerator's"},
		"a class too long":                     {func(r *Resources) { r.Accelerators[0].Class = "0302000" }, "its class is not an accelerator's"},
		"a class in capitals":                  {func(r *Resources) { r.Accelerators[1].Class = "1200FF" }, "its class is not an accelerator's"},
		"a vendor too short":                   {func(r *Resources) { r.Accelerators[0].Vendor = "bbb" }, "its vendor and device are not PCI identifiers"},
		"a vendor that is no hex":              {func(r *Resources) { r.Accelerators[0].Vendor = "bbbg" }, "its vendor and device are not PCI identifiers"},
		"a device too long":                    {func(r *Resources) { r.Accelerators[0].Device = "00033" }, "its vendor and device are not PCI identifiers"},
		"a device that is no hex":              {func(r *Resources) { r.Accelerators[1].Device = "000 " }, "its vendor and device are not PCI identifiers"},
	} {
		r := good()
		tc.edit(&r)
		require.ErrorContains(t, r.Validate(), tc.want, name)
	}
}
