// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package machine

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// On Linux the machine the test runs on is read: what it says of itself
// holds to the bounds, and agrees with what the runtime knows of it.
func TestRead_ThisMachine(t *testing.T) {
	dir := t.TempDir()
	got, err := Read(dir)
	require.NoError(t, err)
	require.NoError(t, got.Validate())
	// The processors this program may run on are among those online.
	require.GreaterOrEqual(t, int(got.Processors), runtime.NumCPU())
	require.NotZero(t, got.MemoryFreeBytes)
	require.NotZero(t, got.RoomFreeBytes)
	t.Logf("this machine: %+v", got)

	// The same two facts as the kernel says them elsewhere: the processors
	// online in sysfs, and the memory in all by sysinfo(2).
	require.Equal(t, onlineInSysfs(t), got.Processors)
	var info syscall.Sysinfo_t
	require.NoError(t, syscall.Sysinfo(&info))
	require.Equal(t, uint64(info.Totalram)*uint64(info.Unit), got.MemoryBytes)

	// The room is that of the file system the directory stands on: the
	// same for a directory under it, and not said of one that is not there.
	total, free, err := room(dir)
	require.NoError(t, err)
	require.Equal(t, got.RoomBytes, total)
	require.LessOrEqual(t, free, total)
	_, _, err = room(dir + "/not-there")
	require.ErrorContains(t, err, "the room under")
	_, err = Read(dir + "/not-there")
	require.ErrorContains(t, err, "the room under")
}

// onlineInSysfs counts the processors the kernel lists as online in sysfs
// (/sys/devices/system/cpu/online): ranges and single numbers, "0-3,5".
func onlineInSysfs(t *testing.T) uint32 {
	t.Helper()
	raw, err := os.ReadFile("/sys/devices/system/cpu/online")
	require.NoError(t, err)
	var n uint32
	for _, part := range strings.Split(strings.TrimSpace(string(raw)), ",") {
		first, last, isRange := strings.Cut(part, "-")
		from, err := strconv.ParseUint(first, 10, 32)
		require.NoError(t, err, "the list of processors online: %q", raw)
		to := from
		if isRange {
			to, err = strconv.ParseUint(last, 10, 32)
			require.NoError(t, err, "the list of processors online: %q", raw)
		}
		require.GreaterOrEqual(t, to, from, "the list of processors online: %q", raw)
		n += uint32(to-from) + 1
	}
	return n
}
