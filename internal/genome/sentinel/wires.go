// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// A Wire is a tripwire: armed once, then checked every tick. A wire that
// fires means the machine can no longer be trusted with the state it holds.
type Wire interface {
	// Arm records the wire's baseline. A wire that cannot be armed — a path
	// that is missing, a probe that does not pass — is an error: the
	// sentinel does not start with a wire it cannot trust.
	Arm() error
	// Armed is the wire as an arming record keeps it: what it watches and,
	// once it is armed, what it was armed with.
	Armed() ArmedWire
	// Adopt arms the wire with what an arming record keeps of it, in place
	// of Arm: a sentinel that is started again holds its wires to what
	// they were armed with, not to what it finds. A record of another wire
	// is an error.
	Adopt(ArmedWire) error
	// Check reports the trip, or nil while the wire is intact.
	Check() *Trip
}

// PathWire fires when anything about a file or directory tree changes:
// content, mode, a symlink's target, an entry added or removed, the path
// itself removed. Canary files, credentials no process should touch, the
// sentinel's own binary, a directory an intruder would drop tools into.
type PathWire struct {
	Path     string
	baseline string
}

func (w *PathWire) Arm() error {
	d, err := pathDigest(w.Path)
	if err != nil {
		return fmt.Errorf("sentinel: tripwire %s: %w", w.Path, err)
	}
	w.baseline = d
	return nil
}

// absolute is the path as an arming record names it: absolute, so that a
// sentinel started again from another directory watches the same file.
func (w *PathWire) absolute() string {
	if abs, err := filepath.Abs(w.Path); err == nil {
		return abs
	}
	return w.Path
}

func (w *PathWire) Armed() ArmedWire {
	return ArmedWire{Wire: wirePath, Target: w.absolute(), Baseline: w.baseline}
}

func (w *PathWire) Adopt(a ArmedWire) error {
	if a.Wire != wirePath || a.Target != w.absolute() {
		return fmt.Errorf("sentinel: tripwire %s: the arming record is of the %s tripwire %q", w.Path, a.Wire, a.Target)
	}
	w.baseline = a.Baseline
	return nil
}

func (w *PathWire) Check() *Trip {
	d, err := pathDigest(w.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return &Trip{Wire: wirePath, Target: w.Path, Want: w.baseline, Got: "missing"}
	case err != nil:
		return &Trip{Wire: wirePath, Target: w.Path, Want: w.baseline, Got: "unreadable", Detail: err.Error()}
	case d != w.baseline:
		return &Trip{Wire: wirePath, Target: w.Path, Want: w.baseline, Got: d}
	}
	return nil
}

// pathDigest hashes what a path is: for a file its mode, its owner, its
// size and its content; for a symlink its owner and its target; for a
// directory every entry beneath it (relative path, type, mode, owner, and
// of a file its size and the digest of its content), sorted. The mode is
// the permission bits with the setuid, setgid and sticky bits (modeBits),
// the owner the user and the group, by their numbers: what a file may do
// as another user, and who may change it, is part of what it is. On Linux
// that is said by two kinds of extended attribute as well — a file's
// capabilities and its access-control lists —, and a file and a directory
// are hashed with them (attrsOf). What a file-integrity checker sees
// beyond that — a label, an application's own attribute — is a probe's to
// watch (ProbeWire).
func pathDigest(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		line, err := entryLine(path, ".", info)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256([]byte(line))
		return hex.EncodeToString(sum[:]), nil
	}
	var lines []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(path, p)
		if err != nil {
			return err
		}
		line, err := entryLine(p, filepath.ToSlash(rel), info)
		if err != nil {
			return err
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// modeBits are the permission bits of a mode with its setuid, setgid and
// sticky bits, numbered as chmod(2) numbers them. A binary that was made
// setuid is another binary to whoever runs it, with every byte and every
// permission bit as it was.
func modeBits(mode fs.FileMode) uint32 {
	bits := uint32(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		bits |= 0o1000
	}
	return bits
}

// ownerOf is who a path belongs to: its user and its group, by their
// numbers (wires_owner_unix.go). A system that does not say is one a path
// wire cannot be armed on: on Windows, where acpctl runs as the operator's
// tool and no sentinel watches, none is (wires_owner_other.go).
var ownerOf = systemOwner

func entryLine(path, rel string, info fs.FileInfo) (string, error) {
	mode := info.Mode()
	uid, gid, err := ownerOf(info)
	if err != nil {
		return "", err
	}
	switch {
	case mode&fs.ModeSymlink != 0:
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s\x00link\x00%d:%d\x00%s\n", rel, uid, gid, target), nil
	case mode.IsRegular():
		attrs, err := attrsOf(path)
		if err != nil {
			return "", err
		}
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s\x00file\x00%o\x00%d:%d\x00%s\x00%d\x00%x\n", rel, modeBits(mode), uid, gid, attrs, n, h.Sum(nil)), nil
	default:
		attrs, err := attrsOf(path)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s\x00%s\x00%o\x00%d:%d\x00%s\n", rel, mode.Type(), modeBits(mode), uid, gid, attrs), nil
	}
}

// ProbeWire fires when a command stops passing: a file-integrity checker,
// a process or port check, a re-attestation, anything that exits 0 while
// the machine is as it should be. A probe that cannot run, or runs past
// its timeout, fires too.
type ProbeWire struct {
	Argv    []string
	Timeout time.Duration
}

// probeOutputLimit bounds how much of a probe's output a report keeps.
const probeOutputLimit = 512

func (w *ProbeWire) Arm() error {
	if len(w.Argv) == 0 {
		return errors.New("sentinel: empty probe")
	}
	if t := w.Check(); t != nil {
		return fmt.Errorf("sentinel: probe %q does not pass before the sentinel starts (%s): %s", strings.Join(w.Argv, " "), t.Got, t.Detail)
	}
	return nil
}

func (w *ProbeWire) Armed() ArmedWire {
	return ArmedWire{Wire: wireProbe, Target: strings.Join(w.Argv, " "), Argv: slices.Clone(w.Argv)}
}

// Adopt takes the probe as the record names it. A probe has no baseline
// but its command: whether it still passes is asked at the first tick,
// and one that does not is a trip, not a refusal to start.
func (w *ProbeWire) Adopt(a ArmedWire) error {
	if a.Wire != wireProbe || !slices.Equal(a.Argv, w.Argv) {
		return fmt.Errorf("sentinel: probe %q: the arming record is of the %s tripwire %q", strings.Join(w.Argv, " "), a.Wire, a.Target)
	}
	return nil
}

func (w *ProbeWire) Check() *Trip {
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.Argv[0], w.Argv[1:]...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if err == nil {
		return nil
	}
	got := "error"
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		got = "timeout after " + timeout.String()
	case errors.As(err, &exit):
		got = fmt.Sprintf("exit %d", exit.ExitCode())
	}
	detail := strings.TrimSpace(out.String())
	if detail == "" {
		detail = err.Error()
	}
	if len(detail) > probeOutputLimit {
		detail = detail[:probeOutputLimit]
	}
	return &Trip{Wire: wireProbe, Target: strings.Join(w.Argv, " "), Got: got, Detail: detail}
}
