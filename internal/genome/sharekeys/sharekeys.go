// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sharekeys keeps the keys a custodian's shares are encapsulated
// to (ADR 0042, decisions 4 and 9).
//
// A share lies in an envelope in every copy of the primary's outbox, and
// an envelope cannot be called back: a share is gone only when nothing
// opens its envelope. So a custodian has a key for each share. It makes
// the pair on its own machine, names the public half in its word to the
// sentinel, keeps the private half sealed to its TEE, and destroys it when
// the policy no longer has it keep the shares dealt to it.
//
// The store is a directory of this custodian alone. Each key is a file of
// its own, the private half sealed as an escrow key is (ADR 0016), under a
// sequence number that says in which order the keys were made. A key that
// was destroyed leaves a record of its public half and of when: the
// custodian can still say that an envelope was dealt to a key it no
// longer has. The standing escrow key of the operator's policy is key 0
// of the store; its file is the one `sagvd escrow-provision` wrote, where
// the configuration names it, and when it is destroyed that record takes
// the file's place.
//
// Destruction is of a file. The record of the destruction is written
// first; then the file is moved out of its name, and only once that is on
// the disk — and the record with it — are its bytes overwritten and the
// file removed (WipeIn). A machine that stops on the way leaves the file
// whole under its name, or under the name it was moved to, and never
// anything else under a name a store reads; the next open finishes it
// (FinishWipes). A copy of the disk taken before still holds the file,
// and that copy opens on the same chip at the same measurement; the
// directory is to be kept on storage that is neither snapshotted nor
// backed up.
package sharekeys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// DestroyedSchema names the record a destroyed key leaves in its place.
const DestroyedSchema = "vault-genome/destroyed-share-key/v1"

// maxFileBytes bounds what is read as one file of the store.
const maxFileBytes = 64 << 10

// MaxDestroyedKept bounds the records of destroyed keys a store keeps
// beside the standing key's. A custodian makes a key for every share, and
// a record for every key it ever destroyed would grow for as long as the
// custodian lives. A record holds nothing secret: it is there so that a
// share dealt to a key the custodian destroyed is named as that. The
// custodian's audit log has every destruction for good. The oldest
// records beyond the bound are removed before the next key is destroyed.
const MaxDestroyedKept = 1024

// wordSeqFile holds the sequence number of the custodian's last word.
const wordSeqFile = "word-seq"

var (
	keyFileRE       = regexp.MustCompile(`^key-([0-9]{6,})\.json$`)
	destroyedFileRE = regexp.MustCompile(`^key-([0-9]{6,})\.destroyed\.json$`)
)

func keyFile(seq uint64) string       { return fmt.Sprintf("key-%06d.json", seq) }
func destroyedFile(seq uint64) string { return fmt.Sprintf("key-%06d.destroyed.json", seq) }

// ErrDestroyed says that the key asked for was this custodian's and that
// it destroyed it; ErrNotHeld, that the store has no such key: one that
// never was this custodian's, or one destroyed so long ago that its
// record is no longer kept (MaxDestroyedKept).
var (
	ErrDestroyed = errors.New("sharekeys: this custodian destroyed that key")
	ErrNotHeld   = errors.New("sharekeys: this custodian has no such key")
)

// Sealing is this host's TEE, as keys are sealed to it.
type Sealing struct {
	Sealer      tee.Sealer
	Provider    tee.Provider
	Measurement tee.Measurement
}

// Key is one key of a custodian: its place among the keys the custodian
// made, its public half, and when its private half was destroyed.
type Key struct {
	// Seq is the order the keys were made in: 0 is the standing escrow
	// key of the operator's policy.
	Seq uint64
	// Tag names the key as seal records and shares documents do
	// (escrow.KeyTag).
	Tag    string
	Public escrow.PublicKey
	// DestroyedAt is zero while the custodian holds the private half.
	DestroyedAt time.Time
}

// Held reports whether the custodian holds the key's private half.
func (k Key) Held() bool { return k.DestroyedAt.IsZero() }

// Destroyed is the record a destroyed key leaves: everything about it
// that was never secret.
type Destroyed struct {
	Schema       string    `json:"schema"`
	Seq          uint64    `json:"seq"`
	EscrowKey    string    `json:"escrow_key"`
	Suite        string    `json:"suite"`
	PublicKeyPEM string    `json:"public_key_pem"`
	DestroyedAt  time.Time `json:"destroyed_at"`
}

// IsDestroyed reports whether raw is the record of a destroyed key rather
// than a key file.
func IsDestroyed(raw []byte) bool {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	return len(trimmed) > 0 && trimmed[0] == '{' && bytes.Contains(trimmed, []byte(DestroyedSchema))
}

// ParseDestroyed decodes the record of a destroyed key and returns the
// public key it names, held to its tag and its suite.
func ParseDestroyed(raw []byte) (Destroyed, escrow.PublicKey, error) {
	var d Destroyed
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Destroyed{}, escrow.PublicKey{}, fmt.Errorf("sharekeys: the record of a destroyed key: %w", err)
	}
	if d.Schema != DestroyedSchema || d.DestroyedAt.IsZero() {
		return Destroyed{}, escrow.PublicKey{}, fmt.Errorf("sharekeys: the record of a destroyed key is %q and says when: this one is %q", DestroyedSchema, d.Schema)
	}
	pub, err := escrow.ParsePublicPEM([]byte(d.PublicKeyPEM))
	if err != nil {
		return Destroyed{}, escrow.PublicKey{}, fmt.Errorf("sharekeys: the record of a destroyed key: %w", err)
	}
	if escrow.KeyTag(pub) != d.EscrowKey || !kms.Suite(d.Suite).SameFamily(pub.Suite()) {
		return Destroyed{}, escrow.PublicKey{}, fmt.Errorf("sharekeys: the record of destroyed key %s names another key, or another suite, than the public key it carries", d.EscrowKey)
	}
	return d, pub, nil
}

// Store is the keys of one custodian.
type Store struct {
	dir      string
	sealing  Sealing
	standing string

	// words is held for the number of a word alone (NextWordSeq): a word
	// waits for no key that is being made, sealed or opened.
	words sync.Mutex

	mu   sync.Mutex
	keys []Key // in the order of Seq
	// unsynced is the number of the last key whose file this process put in
	// its place and could not sync the directory after (Make): it is none
	// of the keys, and the next is numbered after it.
	unsynced uint64
	// keep is how many records of destroyed keys are kept beside the
	// standing key's: MaxDestroyedKept.
	keep int
}

// Open reads the store in dir, making the directory when there is none,
// and the standing escrow key at standing: the file the custodian's
// configuration names. A destruction that was interrupted is finished
// first, so that a key the custodian recorded as destroyed is not held
// after a restart.
func Open(dir string, sealing Sealing, standing string) (*Store, error) {
	switch {
	case dir == "" || standing == "":
		return nil, errors.New("sharekeys: the directory of the keys and the standing escrow key's file required")
	case sealing.Sealer == nil || sealing.Provider == "" || sealing.Measurement.IsZero():
		return nil, errors.New("sharekeys: the host's TEE required: its sealer, its provider and its measurement")
	}
	err := os.MkdirAll(dir, 0o700)
	var (
		info    os.FileInfo
		entries []os.DirEntry
	)
	if err == nil {
		info, err = os.Stat(dir)
	}
	if err == nil {
		entries, err = os.ReadDir(dir)
	}
	if err != nil {
		return nil, fmt.Errorf("sharekeys: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("sharekeys: %s is open to other users (mode %04o); chmod 700 it", dir, perm)
	}
	s := &Store{dir: dir, sealing: sealing, standing: standing, keep: MaxDestroyedKept}
	zero, err := s.readStanding()
	if err != nil {
		return nil, err
	}
	s.keys = []Key{zero}
	bySeq := map[uint64]Key{}
	for _, e := range entries {
		name := e.Name()
		if m := destroyedFileRE.FindStringSubmatch(name); m != nil {
			k, err := s.readDestroyed(name, m[1])
			if err != nil {
				return nil, err
			}
			// The record is written before the key's file is removed: a
			// file still there, under its name or moved out of it, is a
			// destruction to finish.
			if err := wipe(filepath.Join(dir, keyFile(k.Seq))); err != nil {
				return nil, fmt.Errorf("sharekeys: finish the destruction of key %d: %w", k.Seq, err)
			}
			bySeq[k.Seq] = k
		}
	}
	// And any other file moved out of its name to be destroyed.
	if err := FinishWipes(dir); err != nil {
		return nil, fmt.Errorf("sharekeys: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		m := keyFileRE.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		seq, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil || seq == 0 {
			return nil, fmt.Errorf("sharekeys: %s: a key's file is numbered from 1", name)
		}
		if _, gone := bySeq[seq]; gone {
			continue
		}
		pub, err := s.readSealedPublic(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("sharekeys: %s: %w", name, err)
		}
		bySeq[seq] = Key{Seq: seq, Tag: escrow.KeyTag(pub), Public: pub}
	}
	seqs := make([]uint64, 0, len(bySeq))
	for seq := range bySeq {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	tags := map[string]uint64{zero.Tag: 0}
	for _, seq := range seqs {
		k := bySeq[seq]
		if other, dup := tags[k.Tag]; dup {
			return nil, fmt.Errorf("sharekeys: keys %d and %d of %s are one key", other, seq, dir)
		}
		tags[k.Tag] = seq
		s.keys = append(s.keys, k)
	}
	return s, nil
}

// readStanding reads key 0: the standing escrow key's file, or the record
// that took its place. A destruction begun and not finished is finished:
// the one whose record is beside the file, and a file moved out of the
// standing key's name to be destroyed.
func (s *Store) readStanding() (Key, error) {
	pending := s.standing + ".destroyed"
	raw, err := readBounded(pending)
	switch {
	case err == nil:
		if _, _, err := ParseDestroyed(raw); err != nil {
			return Key{}, fmt.Errorf("sharekeys: %s: %w", pending, err)
		}
		err = s.replaceStanding(pending)
	case errors.Is(err, fs.ErrNotExist):
		err = finishMoved(s.standing)
	default:
		return Key{}, fmt.Errorf("sharekeys: %w", err)
	}
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: finish the destruction of the standing key: %w", err)
	}
	raw, err = readBounded(s.standing)
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: the standing escrow key: %w", err)
	}
	if IsDestroyed(raw) {
		d, pub, err := ParseDestroyed(raw)
		if err != nil {
			return Key{}, fmt.Errorf("sharekeys: %s: %w", s.standing, err)
		}
		if d.Seq != 0 {
			return Key{}, fmt.Errorf("sharekeys: %s is the record of key %d; the standing key is key 0", s.standing, d.Seq)
		}
		return Key{Tag: d.EscrowKey, Public: pub, DestroyedAt: d.DestroyedAt}, nil
	}
	pub, err := s.publicOf(s.standing, raw)
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: the standing escrow key %s: %w", s.standing, err)
	}
	return Key{Tag: escrow.KeyTag(pub), Public: pub}, nil
}

// replaceStanding destroys the standing key's file and puts the record at
// pending in its place: the file is wiped first — moved out of its name,
// and overwritten and removed there —, then the record is renamed into its
// place. Renamed over the file, the record would unlink the key's bytes
// without a byte of them overwritten. A start in between finds the record
// beside a name that holds nothing, and finishes.
func (s *Store) replaceStanding(pending string) error {
	err := wipe(s.standing)
	if err == nil {
		err = os.Rename(pending, s.standing)
	}
	if err == nil {
		err = syncDir(filepath.Dir(s.standing))
	}
	return err
}

// publicOf is the public half of the key file raw is: a sealed key
// carries it in the clear; a plaintext key, which only the simulated TEE
// may have, gives it by arithmetic.
func (s *Store) publicOf(path string, raw []byte) (escrow.PublicKey, error) {
	if !escrow.IsSealed(raw) {
		if s.sealing.Provider != tee.ProviderSimulated {
			return escrow.PublicKey{}, fmt.Errorf("a plaintext escrow key on a %s host: the key must be sealed to it (sagvd escrow-provision, ADR 0016)", s.sealing.Provider)
		}
		priv, err := escrow.ReadPrivate(path)
		if err != nil {
			return escrow.PublicKey{}, err
		}
		defer priv.Clear()
		return priv.PublicKey(), nil
	}
	sealed, err := escrow.ParseSealed(raw)
	if err != nil {
		return escrow.PublicKey{}, err
	}
	return sealed.PublicKey()
}

func (s *Store) readSealedPublic(path string) (escrow.PublicKey, error) {
	raw, err := readBounded(path)
	if err != nil {
		return escrow.PublicKey{}, err
	}
	sealed, err := escrow.ParseSealed(raw)
	if err != nil {
		return escrow.PublicKey{}, err
	}
	return sealed.PublicKey()
}

func (s *Store) readDestroyed(name, digits string) (Key, error) {
	raw, err := readBounded(filepath.Join(s.dir, name))
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: %w", err)
	}
	d, pub, err := ParseDestroyed(raw)
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: %s: %w", name, err)
	}
	if seq, err := strconv.ParseUint(digits, 10, 64); err != nil || seq != d.Seq || seq == 0 {
		return Key{}, fmt.Errorf("sharekeys: %s is the record of key %d", name, d.Seq)
	}
	return Key{Seq: d.Seq, Tag: d.EscrowKey, Public: pub, DestroyedAt: d.DestroyedAt}, nil
}

// Keys returns the custodian's keys in the order they were made, the
// destroyed ones among them.
func (s *Store) Keys() []Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Key(nil), s.keys...)
}

// Standing is key 0: the standing escrow key of the operator's policy.
func (s *Store) Standing() Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys[0]
}

// Lookup finds the key a tag names.
func (s *Store) Lookup(tag string) (Key, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookup(tag)
}

func (s *Store) lookup(tag string) (Key, bool) {
	for _, k := range s.keys {
		if k.Tag == tag {
			return k, true
		}
	}
	return Key{}, false
}

// Make makes a key pair under suite on this machine, seals the private
// half to its TEE, proves that the sealed file opens here, and only then
// writes it. The new key is the last in the store's order.
func (s *Store) Make(suite kms.Suite) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	priv, err := escrow.GenerateKey(suite)
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: make a key: %w", err)
	}
	defer priv.Clear()
	sealed, err := escrow.SealKey(priv, s.sealing.Sealer, s.sealing.Provider, s.sealing.Measurement)
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: %w", err)
	}
	opened, err := sealed.Open(s.sealing.Sealer, s.sealing.Provider, s.sealing.Measurement)
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: the sealed key does not open on this host: %w", err)
	}
	opened.Clear()
	k := Key{Seq: max(s.keys[len(s.keys)-1].Seq, s.unsynced) + 1, Tag: escrow.KeyTag(priv.PublicKey()), Public: priv.PublicKey()}
	raw, err := sealed.Marshal()
	if err == nil {
		err = writeFile(s.dir, keyFile(k.Seq), raw, true)
	}
	if errors.As(err, new(unsynced)) {
		// The key's file is in its place, and may not outlive a crash: the
		// key is given to nobody, and the next is numbered after it — not
		// refused for a file that is there (finding A1-6). A restart finds
		// it among the keys.
		s.unsynced = k.Seq
	}
	if err != nil {
		return Key{}, fmt.Errorf("sharekeys: %w", err)
	}
	s.keys = append(s.keys, k)
	return k, nil
}

// Private opens the private half of the key a tag names. The caller
// clears it when it is done. ErrDestroyed for a key this custodian
// destroyed; ErrNotHeld for a key the store has none of.
func (s *Store) Private(tag string) (*escrow.PrivateKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.lookup(tag)
	switch {
	case !ok:
		return nil, fmt.Errorf("%w: %s", ErrNotHeld, tag)
	case !k.Held():
		return nil, fmt.Errorf("%w: key %d (%s), on %s", ErrDestroyed, k.Seq, tag, k.DestroyedAt.Format(time.RFC3339))
	}
	path := filepath.Join(s.dir, keyFile(k.Seq))
	if k.Seq == 0 {
		path = s.standing
	}
	raw, err := readBounded(path)
	if err != nil {
		return nil, fmt.Errorf("sharekeys: key %d: %w", k.Seq, err)
	}
	var priv *escrow.PrivateKey
	if k.Seq == 0 && !escrow.IsSealed(raw) {
		// Read as a plaintext key before: only the simulated TEE has one.
		priv, err = escrow.ReadPrivate(path)
	} else {
		var sealed escrow.SealedKey
		if sealed, err = escrow.ParseSealed(raw); err == nil {
			priv, err = sealed.Open(s.sealing.Sealer, s.sealing.Provider, s.sealing.Measurement)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("sharekeys: key %d (%s): %w", k.Seq, tag, err)
	}
	if !priv.PublicKey().Equal(k.Public) {
		priv.Clear()
		return nil, fmt.Errorf("sharekeys: the file of key %d holds another key than %s", k.Seq, tag)
	}
	return priv, nil
}

// Destroy destroys the private half of the key a tag names: the record
// of its public half is written first, then the key's file is wiped —
// moved out of its name, and overwritten and removed only once that, and
// the record, are on the disk. Destroying a key already destroyed changes
// nothing. The standing key's record takes the place of its file.
func (s *Store) Destroy(tag string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := -1
	for j, k := range s.keys {
		if k.Tag == tag {
			i = j
		}
	}
	switch {
	case i < 0:
		return fmt.Errorf("%w: %s", ErrNotHeld, tag)
	case !s.keys[i].Held():
		return nil
	case at.IsZero():
		return errors.New("sharekeys: a destruction says when")
	}
	// Room for one record more is made first: nothing that cannot be
	// undone has happened when that fails.
	if err := s.forget(); err != nil {
		return err
	}
	// forget keeps this key — it is held — and may have moved it.
	i = slices.IndexFunc(s.keys, func(k Key) bool { return k.Tag == tag })
	k := s.keys[i]
	record, err := destroyedRecord(k, at)
	if err != nil {
		return fmt.Errorf("sharekeys: destroy key %d: %w", k.Seq, err)
	}
	// The record beside the file — the standing key's — or of its own, then
	// the file gone: at every point a restart finds the public half, and a
	// record that is written is a destruction to finish (Open).
	dir, base, finish := s.dir, destroyedFile(k.Seq), func() error { return wipe(filepath.Join(s.dir, keyFile(k.Seq))) }
	if k.Seq == 0 {
		dir, base = filepath.Split(s.standing)
		if dir == "" {
			dir = "."
		}
		base += ".destroyed"
		finish = func() error { return s.replaceStanding(s.standing + ".destroyed") }
	}
	written := writeFile(dir, base, record, false)
	if written != nil && !errors.As(written, new(unsynced)) {
		return fmt.Errorf("sharekeys: destroy key %d: %w", k.Seq, written)
	}
	// The record is written: the key is destroyed from here on, and gives
	// nothing, whatever becomes of its file — as a restart finds it, and as
	// the custodian's log has it (finding A1-4).
	s.keys[i].DestroyedAt = at.UTC()
	if err := finish(); err != nil {
		return fmt.Errorf("sharekeys: destroy key %d: its record is written and the key gives nothing; the wipe of its file did not finish, and the next start finishes it: %w", k.Seq, err)
	}
	if written != nil {
		return fmt.Errorf("sharekeys: destroy key %d: the key gives nothing; its record: %w", k.Seq, written)
	}
	return nil
}

// forget removes the oldest records of destroyed keys, so that with one
// more there are at most as many as the store keeps. The standing key's
// record is not counted and not removed: the policy names the custodian
// by it.
func (s *Store) forget() error {
	var destroyed []uint64
	for _, k := range s.keys {
		if k.Seq != 0 && !k.Held() {
			destroyed = append(destroyed, k.Seq)
		}
	}
	extra := min(len(destroyed)+1-s.keep, len(destroyed))
	if extra <= 0 {
		return nil
	}
	gone := map[uint64]bool{}
	for _, seq := range destroyed[:extra] {
		if err := os.Remove(filepath.Join(s.dir, destroyedFile(seq))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sharekeys: remove the record of destroyed key %d: %w", seq, err)
		}
		gone[seq] = true
	}
	s.keys = slices.DeleteFunc(s.keys, func(k Key) bool { return gone[k.Seq] })
	if err := syncDir(s.dir); err != nil {
		return fmt.Errorf("sharekeys: %w", err)
	}
	return nil
}

// destroyedRecord is the record key k leaves when it is destroyed at at.
func destroyedRecord(k Key, at time.Time) ([]byte, error) {
	pemBytes, err := escrow.PublicPEM(k.Public)
	if err != nil {
		return nil, err
	}
	record, err := json.MarshalIndent(Destroyed{
		Schema: DestroyedSchema, Seq: k.Seq, EscrowKey: k.Tag, Suite: string(k.Public.Suite()),
		PublicKeyPEM: string(pemBytes), DestroyedAt: at.UTC(),
	}, "", "  ")
	return append(record, '\n'), err
}

// NextWordSeq returns the sequence number of the custodian's next word:
// one more than the last, which the store keeps across restarts so that a
// word never takes a number an earlier one had.
func (s *Store) NextWordSeq() (uint64, error) {
	s.words.Lock()
	defer s.words.Unlock()
	var last uint64
	raw, err := readBounded(filepath.Join(s.dir, wordSeqFile))
	switch {
	case err == nil:
		if last, err = strconv.ParseUint(string(bytes.TrimSpace(raw)), 10, 64); err != nil {
			return 0, fmt.Errorf("sharekeys: %s does not hold a number: %w", wordSeqFile, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return 0, fmt.Errorf("sharekeys: %w", err)
	}
	next := last + 1
	if err := writeFile(s.dir, wordSeqFile, []byte(strconv.FormatUint(next, 10)+"\n"), false); err != nil {
		return 0, fmt.Errorf("sharekeys: %w", err)
	}
	return next, nil
}

func readBounded(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("%s is %d bytes, over %d", filepath.Base(path), info.Size(), maxFileBytes)
	}
	return os.ReadFile(path)
}

// writeFile writes dir/name, mode 0600: to a hidden file beside it,
// synced, renamed into place, and the directory synced. With exclusive,
// an existing dir/name is an error instead. A name that is not the plain
// name of a file in dir — ".", one that filepath.IsLocal refuses (empty,
// "..", absolute), or one holding a "/" or a "\" — is refused before the
// disk is touched: what a store names some of its files by came from
// elsewhere (a key ID, a tag, a digest, the name the configuration gives
// a file).
func writeFile(dir, name string, data []byte, exclusive bool) error {
	if name == "." || !filepath.IsLocal(name) || strings.ContainsAny(name, `/\`) {
		return notAName(name)
	}
	final := filepath.Join(dir, name)
	if exclusive {
		switch _, err := os.Lstat(final); {
		case err == nil:
			return fmt.Errorf("%s already exists", name)
		case !errors.Is(err, fs.ErrNotExist): // it would be replaced
			return err
		}
	}
	tmp := filepath.Join(dir, "."+name+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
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
	if err := syncDir(dir); err != nil {
		return unsynced{err}
	}
	return nil
}

// unsynced says that a file is in its place and its directory could not be
// synced after it: the file is there for this process, and a crash may
// lose it. What the file is — a key made, a destruction recorded — is so
// from then on (finding A1-6).
type unsynced struct{ err error }

func (u unsynced) Error() string {
	return "the file is in place, and its directory could not be synced: " + u.err.Error()
}
func (u unsynced) Unwrap() error { return u.err }

// WriteFile and WipeIn are how this store writes a file and destroys one,
// for the stores a custodian keeps beside its keys — its other secrets
// (internal/vault/redeal/kept), and the operator's policies its copy of the
// chains it tends keeps (internal/vault/failover's ChainCopy) —: one way
// of doing either, in one place. Each takes the store's folder and a
// file's name, and refuses a name that is not the plain name of a file in
// it (writeFile).
func WriteFile(dir, name string, data []byte, exclusive bool) error {
	return writeFile(dir, name, data, exclusive)
}

// WipeIn destroys dir/name as the store destroys its own files (wipe); a
// file that is not there is not an error, and a name that is not the plain
// name of a file in dir is refused before the disk is touched, as by
// WriteFile. A store that wipes with it calls FinishWipes on its directory
// when it opens.
func WipeIn(dir, name string) error {
	if name == "." || !filepath.IsLocal(name) || strings.ContainsAny(name, `/\`) {
		return notAName(name)
	}
	return wipe(filepath.Join(dir, name))
}

// notAName is the error of a name that is not the plain name of a file
// in its folder.
func notAName(name string) error {
	return fmt.Errorf("sharekeys: %q is not the name of a file in its folder", name)
}

// FinishWipes finishes every destruction in dir that stopped after its
// file was moved out of its name (wipe): the file is overwritten and
// removed, whatever it holds — it is on its way out, and no store reads
// it.
func FinishWipes(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if m := movedRE.FindStringSubmatch(e.Name()); m != nil {
			if err := destroy(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("finish the destruction of %s: %w", m[1], err)
			}
		}
	}
	return nil
}

// movedSuffix ends the name a file has while it is destroyed: hidden,
// beside the file, and matched by none of the names a store reads.
const movedSuffix = ".wipe"

var movedRE = regexp.MustCompile(`^\.(.+)\.wipe$`)

func moved(path string) string {
	dir, name := filepath.Split(path)
	return filepath.Join(dir, "."+name+movedSuffix)
}

// wipeStep, when a test sets it, is called after each step of a
// destruction with the file the step was of and the step: "moved",
// "overwritten", "removed". An error it returns stops the destruction
// there, as a machine that stops would: what is on the disk then is what
// a restart meets.
var wipeStep func(path, step string) error

func stepped(path, step string) error {
	if wipeStep == nil {
		return nil
	}
	return wipeStep(path, step)
}

// wipe destroys the file at path. The file is moved out of its name
// first, and the directory synced; only then are its bytes overwritten and
// the file removed. So a file a store reads is never overwritten under its
// name: a machine that stops on the way leaves it whole there, or out of
// every name a store reads, and the next open finishes it (FinishWipes).
// And nothing is overwritten before what was written before it — the
// record of the destruction, in the same directory — is on the disk: when
// the directory cannot be synced, the destruction stops with the file
// whole under the name it was moved to. A file that is not there is not an
// error — the destruction it belongs to got further than this — once its
// directory is synced: what wipe says is done is on the disk.
func wipe(path string) error {
	// A destruction of a file of this name that stopped after the move is
	// finished first: a file moved onto it would unlink it with none of its
	// bytes overwritten.
	if err := finishMoved(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return syncDir(filepath.Dir(path))
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	aside := moved(path)
	if err := os.Rename(path, aside); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return err
	}
	if err := stepped(path, "moved"); err != nil {
		return err
	}
	return destroy(aside)
}

// finishMoved finishes the destruction of the file moved out of path's
// name, when there is one.
func finishMoved(path string) error {
	aside := moved(path)
	switch _, err := os.Lstat(aside); {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	return destroy(aside)
}

// destroy overwrites the file at path, removes it, and syncs its
// directory.
func destroy(path string) error {
	err := overwrite(path)
	if err == nil {
		err = stepped(path, "overwritten")
	}
	if err == nil {
		if err = os.Remove(path); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	}
	if err == nil {
		err = stepped(path, "removed")
	}
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	return err
}

// overwrite replaces the bytes of the file at path with zeros, in place,
// and syncs it. A file that is not there is not an error: the
// destruction it belongs to got further than this.
func overwrite(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var f *os.File
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	if err == nil {
		f, err = os.OpenFile(path, os.O_WRONLY, 0)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(make([]byte, info.Size()))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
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
