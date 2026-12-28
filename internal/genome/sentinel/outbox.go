// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// maxRecordBytes bounds what the reader accepts as one record file: a seal
// record, the heartbeat, the compromise report.
const maxRecordBytes = 1 << 20

// MaxPublicFileBytes bounds one of the outbox's records or shares files, or
// the lineage it keeps, by what it is (finding A1-7): a shares file by the
// most a shares document can be under the bounds the operator's policy is
// held to — of as many custodians as a policy may name
// (escrow.MaxSharesBytes, keyshare.MaxShares) —, a lineage by what a lineage
// may be (MaxLineageBytes), any other file by what a record may be. A
// reader that holds the record of a shares file holds it to that record's
// custodians (MaxSharesFileBytes).
func MaxPublicFileBytes(name string) int64 {
	switch {
	case strings.HasSuffix(name, ".genome.shares"):
		return int64(escrow.MaxSharesBytes(keyshare.MaxShares))
	case lineageFileRE.MatchString(name):
		return MaxLineageBytes
	}
	return maxRecordBytes
}

// MaxSharesFileBytes is the most the shares file a record names can be: a
// document of as many shares as the record names custodians, under the
// bounds of escrow.MaxSharesBytes.
func MaxSharesFileBytes(c *Custody) int64 {
	return int64(escrow.MaxSharesBytes(len(c.Custodians)))
}

// Rejected is an outbox record the reader set aside, and why.
type Rejected struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// ReadChain reads every seal record in dir that verifies under the pinned
// sentinel key and returns the chain they form, oldest first: from the
// lowest generation present, each next generation names the one before as
// its parent. The chain ends at the first gap or break; records after it,
// records that do not verify, and files under another name than a
// generation's record has (RecordName), are returned as rejected. Records say
// what the bundles hash to, but ReadChain does not open the bundles —
// CheckGenome does, for the genome actually chosen.
func ReadChain(dir string, pub crypto.SuitePublicKey) ([]SealRecord, []Rejected, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var (
		valid    []SealRecord
		rejected []Rejected
	)
	for _, e := range entries {
		m := recordNameRE.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		gen, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil {
			rejected = append(rejected, Rejected{e.Name(), "generation out of range"})
			continue
		}
		// The record of a generation has one name. A file that says the
		// same number in another spelling is another file of that
		// generation, and two of one generation would end the chain there.
		if e.Name() != RecordName(gen) {
			rejected = append(rejected, Rejected{e.Name(), fmt.Sprintf("is not the name of the record of generation %d: that is %s", gen, RecordName(gen))})
			continue
		}
		raw, err := readBounded(filepath.Join(dir, e.Name()), maxRecordBytes)
		if err != nil {
			rejected = append(rejected, Rejected{e.Name(), err.Error()})
			continue
		}
		rec, err := ParseRecord(raw, pub)
		if err != nil {
			rejected = append(rejected, Rejected{e.Name(), err.Error()})
			continue
		}
		if rec.Generation != gen {
			rejected = append(rejected, Rejected{e.Name(), fmt.Sprintf("the file is generation %d, the record says %d", gen, rec.Generation)})
			continue
		}
		valid = append(valid, rec)
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].Generation < valid[j].Generation })
	var chain []SealRecord
	for i, rec := range valid {
		if i > 0 {
			prev := chain[len(chain)-1]
			if rec.Generation != prev.Generation+1 || rec.ParentBundleSHA256 != prev.BundleSHA256 {
				for _, r := range valid[i:] {
					rejected = append(rejected, Rejected{RecordName(r.Generation), fmt.Sprintf("does not follow generation %d: the chain breaks there", prev.Generation)})
				}
				break
			}
		}
		chain = append(chain, rec)
	}
	return chain, rejected, nil
}

// checkBundle checks that the outbox holds the bundle the record
// describes — its SHA-256, its size, and its header's key ID, generation,
// parent and payload — and returns the bundle's identity.
func checkBundle(dir string, rec SealRecord) (bundle.Identity, error) {
	return bundleAt(filepath.Join(dir, rec.Bundle), rec)
}

// bundleAt is checkBundle of the file at path, under whatever name it
// stands: what came of a bundle into a copy of an outbox is held to its
// record before it has the bundle's name (BundlePart.Keep).
func bundleAt(path string, rec SealRecord) (bundle.Identity, error) {
	id, err := bundle.Identify(path)
	if err != nil {
		return bundle.Identity{}, err
	}
	h := id.Header
	switch {
	case id.SHA256 != rec.BundleSHA256 || id.Size != rec.BundleBytes:
		return bundle.Identity{}, fmt.Errorf("sentinel: %s hashes to %s (%d bytes), the record says %s (%d bytes)", rec.Bundle, id.SHA256, id.Size, rec.BundleSHA256, rec.BundleBytes)
	case h.KeyID != rec.KeyID || h.Generation != rec.Generation || h.PayloadSHA256 != rec.PayloadSHA256 || h.ParentBundleSHA256 != rec.ParentBundleSHA256:
		return bundle.Identity{}, fmt.Errorf("sentinel: %s's header is not the one its record describes", rec.Bundle)
	}
	return id, nil
}

// ErrInShares says that a generation's key is not escrowed to one
// release authority: custodians hold it in shares (ADR 0042), and
// CheckGenomeShares reads them.
var ErrInShares = errors.New("sentinel: the genome's key is held in shares by custodians")

// CheckGenome opens nothing and trusts nothing but the record: it checks
// that the outbox holds the bundle the record describes — its SHA-256, its
// header's key ID, generation, parent and payload — and an escrow envelope
// for that key, sealed to the escrow key the record names. It returns the
// bundle's identity and the envelope. For a generation whose key is in
// shares it answers ErrInShares.
func CheckGenome(dir string, rec SealRecord) (bundle.Identity, escrow.Envelope, error) {
	if rec.Custody != nil {
		return bundle.Identity{}, escrow.Envelope{}, fmt.Errorf("%w: generation %d, %d of %d", ErrInShares, rec.Generation, rec.Custody.Threshold, len(rec.Custody.Custodians))
	}
	id, err := checkBundle(dir, rec)
	if err != nil {
		return bundle.Identity{}, escrow.Envelope{}, err
	}
	raw, err := readBounded(filepath.Join(dir, rec.Escrow), maxRecordBytes)
	if err != nil {
		return bundle.Identity{}, escrow.Envelope{}, err
	}
	env, err := escrow.Parse(raw)
	if err != nil {
		return bundle.Identity{}, escrow.Envelope{}, err
	}
	if env.KeyID != rec.KeyID || env.EscrowKey != rec.EscrowKey {
		return bundle.Identity{}, escrow.Envelope{}, fmt.Errorf("sentinel: %s escrows key %s to %s, the record says %s to %s", rec.Escrow, env.KeyID, env.EscrowKey, rec.KeyID, rec.EscrowKey)
	}
	return id, env, nil
}

// CheckGenomeShares is CheckGenome for a generation whose key custodians
// hold in shares: beside the bundle the outbox must hold the shares of
// that key, of the sharing the record commits to — the same scheme and
// threshold, the same commitments, the same custodians under the same
// indices. It returns the bundle's identity and the shares; it opens no
// share. The commitments it returns are the record's: what the sentinel
// signed and its chip quoted.
func CheckGenomeShares(dir string, rec SealRecord) (bundle.Identity, escrow.Shares, error) {
	if rec.Custody == nil {
		return bundle.Identity{}, escrow.Shares{}, fmt.Errorf("sentinel: generation %d's key is escrowed to one authority, not held in shares", rec.Generation)
	}
	id, err := checkBundle(dir, rec)
	if err != nil {
		return bundle.Identity{}, escrow.Shares{}, err
	}
	doc, err := CheckShares(dir, rec)
	if err != nil {
		return bundle.Identity{}, escrow.Shares{}, err
	}
	return id, doc, nil
}

// CheckShares is the part of CheckGenomeShares that needs no bundle: the
// outbox must hold the shares of the record's key, of the sharing the
// record commits to. A custodian decides on it: what it releases is its
// share, and the record, signed and quoted, says which bundle the key
// opens; the bundle itself — the whole genome — it does not need to hold.
func CheckShares(dir string, rec SealRecord) (escrow.Shares, error) {
	c := rec.Custody
	if c == nil {
		return escrow.Shares{}, fmt.Errorf("sentinel: generation %d's key is escrowed to one authority, not held in shares", rec.Generation)
	}
	raw, err := readBounded(filepath.Join(dir, c.Shares), MaxSharesFileBytes(c))
	if err != nil {
		return escrow.Shares{}, err
	}
	return CheckSharesBytes(rec, raw)
}

// ErrOtherShares says that a shares file is not the file its seal record
// names: not the bytes the sentinel wrote. Nothing of it is the sentinel's
// dealing: what is wrong with it is the fault of nobody its reader can
// name, and the file the record names is still to come.
var ErrOtherShares = errors.New("sentinel: not the shares file its seal record names")

// CheckSharesBytes is CheckShares for a shares file that is not in the
// outbox yet: one that came from another holder, held to the record
// before it is taken in. A file that is not the one the record names by
// its digest gives ErrOtherShares, and nothing of it is read.
func CheckSharesBytes(rec SealRecord, raw []byte) (escrow.Shares, error) {
	c := rec.Custody
	if c == nil {
		return escrow.Shares{}, fmt.Errorf("sentinel: generation %d's key is escrowed to one authority, not held in shares", rec.Generation)
	}
	if got := SharesDigest(raw); got != c.SharesSHA256 {
		return escrow.Shares{}, fmt.Errorf("%w: what is given as %s is %.12s, and the record of generation %d names %.12s", ErrOtherShares, c.Shares, got, rec.Generation, c.SharesSHA256)
	}
	doc, err := escrow.ParseShares(raw)
	if err != nil {
		return escrow.Shares{}, err
	}
	switch {
	case doc.KeyID != rec.KeyID:
		return escrow.Shares{}, fmt.Errorf("sentinel: %s holds shares of key %s, the record says %s", c.Shares, doc.KeyID, rec.KeyID)
	case doc.Scheme != c.Scheme || doc.Threshold != c.Threshold || doc.Sharing != c.Commitments.ID():
		return escrow.Shares{}, fmt.Errorf("sentinel: %s is not the sharing its record commits to", c.Shares)
	case len(doc.Shares) != len(c.Custodians):
		return escrow.Shares{}, fmt.Errorf("sentinel: %s holds %d shares, the record names %d custodians", c.Shares, len(doc.Shares), len(c.Custodians))
	}
	for i, cu := range c.Custodians {
		if doc.Shares[i].Index != cu.Index || doc.Shares[i].Custodian != cu.EscrowKey {
			return escrow.Shares{}, fmt.Errorf("sentinel: share %d of %s is not for the custodian the record names", cu.Index, c.Shares)
		}
	}
	return doc, nil
}

// publicFileRE matches the outbox's files that say nothing to anyone who
// may not know it: the sentinel's signed records, the custodians' shares,
// each sealed to its custodian, and the lineage of the set the sentinel
// deals to, which whoever reads it holds to the operator's policy (ADR 0042,
// decision 9). The bundles are not among them.
var publicFileRE = regexp.MustCompile(`^(gen-[0-9]{6,}\.(seal\.json|genome\.shares)|heartbeat\.json|compromise\.json|custody-lineage-[0-9]+\.json)$`)

// lineageFileRE matches the name of the lineage an outbox keeps under a
// policy's serial (LineageFile).
var lineageFileRE = regexp.MustCompile(`^custody-lineage-[0-9]+\.json$`)

// IsPublicFile reports whether name is one of the outbox's records or
// shares files, or the lineage it keeps: what one holder of a copy of the
// outbox may give another (ADR 0042, decision 6; ADR 0044, decision 7).
// They authenticate themselves — records by the sentinel's signature and
// its chip's report, shares by the record's commitments, a lineage by the
// statements it carries, held to the policy, and by the digest the
// sentinel's heartbeat names it by — so who hands them over does not
// matter.
func IsPublicFile(name string) bool { return publicFileRE.MatchString(name) }

// ReadPublicFile reads one of the outbox's records or shares files as it
// stands, unverified: ErrAbsent when the outbox holds none of that name.
// A name that is not such a file is refused.
func ReadPublicFile(dir, name string) ([]byte, error) {
	if !IsPublicFile(name) {
		return nil, fmt.Errorf("sentinel: %q is not a record, a shares file or the lineage of an outbox", name)
	}
	return readRecord(dir, name)
}

// AdoptPublicFile puts a record or a shares file that came from another
// holder of the outbox into dir, where the readers of this package find
// it. Nothing is verified here: every reader verifies what it reads. A
// file of that name that is already there with other bytes is kept, and
// reported: a seal record or a shares file never changes once written,
// and the newer of two heartbeats is for the reader to tell.
func AdoptPublicFile(dir, name string, raw []byte) error {
	if !IsPublicFile(name) {
		return fmt.Errorf("sentinel: %q is not a record, a shares file or the lineage of an outbox", name)
	}
	if limit := MaxPublicFileBytes(name); len(raw) == 0 || int64(len(raw)) > limit {
		return fmt.Errorf("sentinel: %s is %d bytes; such a file is 1 to %d", name, len(raw), limit)
	}
	have, err := readRecord(dir, name)
	switch {
	case err == nil && bytes.Equal(have, raw):
		return nil
	case err == nil && name != HeartbeatFile && name != CompromiseFile:
		return fmt.Errorf("sentinel: the outbox already holds another %s", name)
	case err != nil && !errors.Is(err, ErrAbsent):
		return err
	}
	return writeAtomic(dir, name, raw, false)
}

// ReplacePublicFile puts raw in the place of dir/name, whatever stands
// there. It is for a holder that has read the file there and found it none
// of the sentinel's — one that does not verify — and holds one that
// verifies: what never was a record does not keep a record out.
func ReplacePublicFile(dir, name string, raw []byte) error {
	if !IsPublicFile(name) {
		return fmt.Errorf("sentinel: %q is not a record, a shares file or the lineage of an outbox", name)
	}
	if limit := MaxPublicFileBytes(name); len(raw) == 0 || int64(len(raw)) > limit {
		return fmt.Errorf("sentinel: %s is %d bytes; such a file is 1 to %d", name, len(raw), limit)
	}
	return writeAtomic(dir, name, raw, false)
}

// ErrAbsent reports that the outbox has no such record.
var ErrAbsent = errors.New("sentinel: no such record")

// ReadRecord reads the seal record of one generation and its raw bytes,
// and accepts it only if it verifies under pub and says the generation its
// file name says. ErrAbsent when the outbox holds no record of that
// generation; a record that is present and does not verify is an error,
// never ErrAbsent.
func ReadRecord(dir string, generation uint64, pub crypto.SuitePublicKey) (SealRecord, []byte, error) {
	raw, err := readRecord(dir, RecordName(generation))
	if err != nil {
		return SealRecord{}, nil, err
	}
	rec, err := ParseRecord(raw, pub)
	if err != nil {
		return SealRecord{}, raw, err
	}
	if rec.Generation != generation {
		return SealRecord{}, raw, fmt.Errorf("sentinel: the file is generation %d, the record says %d", generation, rec.Generation)
	}
	return rec, raw, nil
}

// ReadHeartbeat reads the outbox's heartbeat and its raw bytes. A heartbeat
// that is present but does not verify is an error, never ErrAbsent.
func ReadHeartbeat(dir string, pub crypto.SuitePublicKey) (Heartbeat, []byte, error) {
	raw, err := readRecord(dir, HeartbeatFile)
	if err != nil {
		return Heartbeat{}, nil, err
	}
	h, err := ParseHeartbeat(raw, pub)
	return h, raw, err
}

// KeepHeartbeat writes raw — a heartbeat, as a reader of an outbox counted
// it — to dir, in the place of the heartbeat kept there. It is for a
// reader that keeps the last heartbeat it counted across its own restarts:
// the watch of a release authority (ADR 0012). The file is written beside
// its place, synced and renamed, and the directory synced: what stands
// there is the heartbeat kept before or this one, and never half of
// either. Nothing is verified here; ReadHeartbeat reads it back as it
// reads an outbox's.
func KeepHeartbeat(dir string, raw []byte) error {
	if len(raw) == 0 || len(raw) > maxRecordBytes {
		return fmt.Errorf("sentinel: a heartbeat of %d bytes; a record is 1 to %d", len(raw), maxRecordBytes)
	}
	return writeAtomic(dir, HeartbeatFile, raw, false)
}

// ReadCompromise reads the outbox's compromise report and its raw bytes.
func ReadCompromise(dir string, pub crypto.SuitePublicKey) (Compromise, []byte, error) {
	raw, err := readRecord(dir, CompromiseFile)
	if err != nil {
		return Compromise{}, nil, err
	}
	c, err := ParseCompromise(raw, pub)
	return c, raw, err
}

func readRecord(dir, name string) ([]byte, error) {
	raw, err := readBounded(filepath.Join(dir, name), MaxPublicFileBytes(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrAbsent
	}
	return raw, err
}

// readLineage reads the lineage the outbox keeps under that name, as a
// record is read and bounded by what a lineage may be: ErrAbsent when there
// is none.
func readLineage(dir, name string) ([]byte, error) {
	raw, err := readBounded(filepath.Join(dir, name), MaxLineageBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrAbsent
	}
	return raw, err
}

// ReadLineage reads the lineage of the set of custodians in force under
// the policy of that serial, as a copy of the outbox keeps it beside the
// sentinel's records (LineageFile): unverified — whoever reads it holds it
// to the policy —, bounded by what a lineage may be, and nil when the copy
// keeps none.
func ReadLineage(dir string, policySerial uint64) ([]byte, error) {
	raw, err := readLineage(dir, LineageFile(policySerial))
	if errors.Is(err, ErrAbsent) {
		return nil, nil
	}
	return raw, err
}

// WriteLineage writes a lineage into a copy of the outbox where
// ReadLineage reads it, in place of what was there, at once: a destination
// keeps there the lineage a custodian carried to it, once it has held the
// lineage to the policy and found it carries the one it held further (ADR
// 0042, decision 9). Bounded as ReadLineage reads.
func WriteLineage(dir string, policySerial uint64, raw []byte) error {
	if len(raw) > MaxLineageBytes {
		return fmt.Errorf("sentinel: a lineage of %d bytes; one is at most %d", len(raw), MaxLineageBytes)
	}
	return writeAtomic(dir, LineageFile(policySerial), raw, false)
}

// readBounded reads one file of an outbox: the file at that name now —
// a link there is not followed, and a FIFO or a device put there does not
// hold the reader (openToRead) —, held on the file opened itself to what
// such a file must be: a regular file, within its bound, read through that
// bound and not grown past it. Nothing is looked at by its name and then
// opened by it again, so nothing can be put in its place between the two
// (finding A8-8); and a file its writer renamed into place as it was read
// is read whole, the old or the new, as writeAtomic promises.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := openToRead(path)
	if err != nil {
		if isLink(err) {
			return nil, fmt.Errorf("sentinel: %s is not a regular file", filepath.Base(path))
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("sentinel: %s is not a regular file", filepath.Base(path))
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("sentinel: %s is %d bytes, over %d", filepath.Base(path), info.Size(), limit)
	}
	if beforeRead != nil {
		beforeRead(path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("sentinel: %s grew over %d bytes as it was read", filepath.Base(path), limit)
	}
	return raw, nil
}

// beforeRead, when a test sets it, runs between readBounded's checks of the
// file it opened and its read: what it does to the file is what a reader
// meets.
var beforeRead func(path string)

// writeAtomic replaces dir/name with data: written to a hidden file beside
// it, synced, renamed into place, and the directory synced, so a reader
// sees the old record or the new one and never half of either. With
// exclusive, an existing dir/name is an error instead.
func writeAtomic(dir, name string, data []byte, exclusive bool) error {
	final := filepath.Join(dir, name)
	if exclusive {
		switch _, err := os.Lstat(final); {
		case err == nil:
			return fmt.Errorf("sentinel: %s already exists", name)
		case !errors.Is(err, fs.ErrNotExist): // it would be replaced
			return err
		}
	}
	tmp := filepath.Join(dir, "."+name+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, final)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
