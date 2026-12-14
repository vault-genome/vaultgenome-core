// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

// Under a policy that names a fleet the product carries the copies of an
// outbox itself (ADR 0044, decision 7): every server of the fleet gives
// what it holds of a chain — the records, the shares, the heartbeat, the
// compromise report and the bundles — to the servers and the custodians of
// its policy, and takes what it lacks. What is here is the two ends of
// that at the files themselves: a file opened to be given, as it stands,
// and a bundle taken into a copy under the record that names it. Who is
// given a file, whose record it is, and what a holder keeps of the rest
// are their callers' to hold.

var bundleFileRE = regexp.MustCompile(`^gen-[0-9]{6,}\.genome$`)

// IsCopyFile reports whether name is a file one holder of a copy of an
// outbox gives another under a fleet: one of its public files
// (IsPublicFile), or the bundle of a generation. A bundle is ciphertext
// under a key no holder of a copy has, and it authenticates itself as a
// shares file does: by the digest its record names.
func IsCopyFile(name string) bool { return IsPublicFile(name) || bundleFileRE.MatchString(name) }

// GivenFile is a file of a copy of an outbox opened to be given to another
// holder: as it stands, and unverified. It gives itself from the byte its
// taker asks for (From, WriteTo): nothing outside this package streams an
// outbox's file.
type GivenFile struct {
	f    *os.File
	name string
	size int64
	from int64
}

// OpenCopyFile opens one such file of dir to be given: ErrAbsent when dir
// holds none of that name. It is held, on the file opened itself, to a
// regular file (readBounded says why). A file its writer renames into
// place while it is given is given whole, the old one.
func OpenCopyFile(dir, name string) (*GivenFile, error) {
	if !IsCopyFile(name) {
		return nil, fmt.Errorf("sentinel: %q is not a file of an outbox that one holder gives another", name)
	}
	f, err := openToRead(filepath.Join(dir, name))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrAbsent
	case err != nil && isLink(err):
		return nil, fmt.Errorf("sentinel: %s is not a regular file", name)
	case err != nil:
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("sentinel: %s is not a regular file", name)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &GivenFile{f: f, name: name, size: info.Size()}, nil
}

// Size is how many bytes the file is, and Left how many of them are still
// to be given: all of them, until From or WriteTo says otherwise.
func (g *GivenFile) Size() int64 { return g.size }

// Left is how many bytes of the file are still to be given.
func (g *GivenFile) Left() int64 { return g.size - g.from }

// From has the file given from that byte on: one of its own, or its end.
func (g *GivenFile) From(at int64) error {
	if at < 0 || at > g.size {
		return fmt.Errorf("sentinel: %s is %d bytes; it is not given from byte %d", g.name, g.size, at)
	}
	if _, err := g.f.Seek(at, io.SeekStart); err != nil {
		return err
	}
	g.from = at
	return nil
}

// WriteTo gives what is left of the file to w: as many bytes as Left
// says, and an error when the file gives fewer.
func (g *GivenFile) WriteTo(w io.Writer) (int64, error) {
	n, err := io.CopyN(w, g.f, g.Left())
	g.from += n
	return n, err
}

// Close ends the giving.
func (g *GivenFile) Close() error { return g.f.Close() }

// BundleStands reports whether dir holds a file under the name of the
// bundle rec names, of the size rec names. That is as much as a holder
// looks at, pass after pass, before it takes a bundle for held: what
// stands there was held to its record when it was kept (BundlePart.Keep),
// and whoever restores from it holds it to the record again
// (CheckGenomeShares).
func BundleStands(dir string, rec SealRecord) bool {
	if !bundleFileRE.MatchString(rec.Bundle) {
		return false
	}
	info, err := os.Lstat(filepath.Join(dir, rec.Bundle))
	return err == nil && info.Mode().IsRegular() && info.Size() == rec.BundleBytes
}

// ErrBundleHeld says that a copy of an outbox holds the bundle a record
// names, whole: there is nothing of it to take.
var ErrBundleHeld = errors.New("sentinel: the copy holds that bundle, as its record names it")

// BundlePart is a bundle on its way into a copy of an outbox: what came
// of it so far, beside the outbox's files under a name no reader of them
// looks at. It becomes the bundle of its generation when all of it came
// and is what the record describes (Keep), and not before: no reader of
// the copy ever meets half a bundle, or another than the record's.
type BundlePart struct {
	dir  string
	rec  SealRecord
	f    *os.File
	have int64
}

// partName is the name what came of a bundle stands under until it is
// kept: a dot file, which nothing that lists or gives an outbox's files
// takes for one of them.
func partName(rec SealRecord) string { return "." + rec.Bundle + ".copy" }

// TakeBundle begins taking the bundle rec names into dir, or goes on with
// a taking that stopped: what came before is kept, and the next bytes are
// to go on from Have. The record is one its caller verified; it names the
// bundle's size and digest, and nothing is kept that is not that. Where
// dir holds the bundle whole already, there is nothing to take
// (ErrBundleHeld); a file under the bundle's name that is not the bundle
// the record describes does not keep the bundle out: Keep puts it in that
// file's place. One taking at a time goes into one copy.
func TakeBundle(dir string, rec SealRecord) (*BundlePart, error) {
	if !bundleFileRE.MatchString(rec.Bundle) || rec.BundleBytes <= 0 {
		return nil, fmt.Errorf("sentinel: the record of generation %d names no bundle to take", rec.Generation)
	}
	if _, err := bundleAt(filepath.Join(dir, rec.Bundle), rec); err == nil {
		return nil, ErrBundleHeld
	}
	f, err := os.OpenFile(filepath.Join(dir, partName(rec)), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	p := &BundlePart{dir: dir, rec: rec, f: f}
	info, err := f.Stat()
	switch {
	case err == nil && info.Size() > rec.BundleBytes:
		// More than the bundle is: none of it is the bundle's.
		err = f.Truncate(0)
	case err == nil:
		p.have = info.Size()
	}
	if err == nil {
		_, err = f.Seek(p.have, io.SeekStart)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return p, nil
}

// Have is how many bytes of the bundle came so far: where the next are to
// go on from.
func (p *BundlePart) Have() int64 { return p.have }

// ReadFrom adds what r gives next of the bundle, to r's end, and says how
// many bytes it added. No more is taken than the record says the bundle
// is: an r that goes on past that is an error, with what the bundle may
// be taken.
func (p *BundlePart) ReadFrom(r io.Reader) (int64, error) {
	n, err := io.Copy(p.f, io.LimitReader(r, p.rec.BundleBytes-p.have))
	p.have += n
	if err != nil {
		return n, err
	}
	if more, _ := io.ReadFull(r, make([]byte, 1)); more != 0 {
		return n, fmt.Errorf("sentinel: %s comes longer than the %d bytes its record names", p.rec.Bundle, p.rec.BundleBytes)
	}
	return n, nil
}

// Keep ends the taking. When what came is the bundle the record describes
// — its SHA-256, its size, its header — it stands in the copy under the
// bundle's name from then on. What came whole and is not that is removed,
// so that the next taking begins anew; what is still short stays, for the
// next taking to go on with, and is an error.
func (p *BundlePart) Keep() error {
	part, final := filepath.Join(p.dir, partName(p.rec)), filepath.Join(p.dir, p.rec.Bundle)
	if p.have < p.rec.BundleBytes {
		_ = p.f.Close()
		return fmt.Errorf("sentinel: %d of the %d bytes of %s came", p.have, p.rec.BundleBytes, p.rec.Bundle)
	}
	err := p.f.Sync()
	if cerr := p.f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if _, err := bundleAt(part, p.rec); err != nil {
		_ = os.Remove(part)
		return err
	}
	if err := os.Rename(part, final); err != nil {
		return err
	}
	return syncDir(p.dir)
}

// Close leaves what came so far where it is, for a later taking to go on
// from.
func (p *BundlePart) Close() error { return p.f.Close() }
