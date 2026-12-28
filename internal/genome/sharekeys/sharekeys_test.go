// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sharekeys

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func refused(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want an error with %q", err, want)
	}
}

// host is a custodian's machine: its TEE, the directory of its keys and
// its standing escrow key, sealed as `sagvd escrow-provision` seals it.
type host struct {
	t        *testing.T
	sealing  Sealing
	dir      string
	standing string
	suite    kms.Suite
}

func newHost(t *testing.T) *host {
	t.Helper()
	chip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{0x33}, 32))
	must(t, err)
	root := t.TempDir()
	h := &host{t: t, dir: filepath.Join(root, "share-keys"), standing: filepath.Join(root, "escrow.sealed.json"),
		suite: kms.PolicyForThisProcess().Writes(), sealing: Sealing{Sealer: chip, Provider: tee.ProviderSimulated, Measurement: chip.Measurement()}}
	priv, err := escrow.GenerateKey(h.suite)
	must(t, err)
	sealed, err := escrow.SealKey(priv, h.sealing.Sealer, h.sealing.Provider, h.sealing.Measurement)
	must(t, err)
	raw, err := sealed.Marshal()
	must(t, err)
	must(t, os.WriteFile(h.standing, raw, 0o600))
	return h
}

func (h *host) open() *Store {
	h.t.Helper()
	s, err := Open(h.dir, h.sealing, h.standing)
	must(h.t, err)
	return s
}

// opens proves that the store gives the private half of a key: a share's
// worth of bytes encapsulated to the public half opens under it.
func (h *host) opens(s *Store, k Key) {
	h.t.Helper()
	priv, err := s.Private(k.Tag)
	must(h.t, err)
	defer priv.Clear()
	if !priv.PublicKey().Equal(k.Public) {
		h.t.Fatalf("key %d: the private half is another key's", k.Seq)
	}
	ct, err := k.Public.Suite().Wrap(kms.PurposeEscrowShare, []byte("a share"), k.Public.Bytes(), []byte("aad"))
	must(h.t, err)
	pt, err := priv.Suite().Unwrap(kms.PurposeEscrowShare, ct, priv.Bytes(), []byte("aad"))
	must(h.t, err)
	if string(pt) != "a share" {
		h.t.Fatalf("key %d opened %q", k.Seq, pt)
	}
}

// A custodian's keys: the standing key first, then each key it makes, in
// the order it made them, the same after a restart.
func TestStoreKeepsTheKeysInTheOrderTheyWereMade(t *testing.T) {
	h := newHost(t)
	s := h.open()
	if keys := s.Keys(); len(keys) != 1 || keys[0].Seq != 0 || !keys[0].Held() || keys[0].Tag != s.Standing().Tag {
		t.Fatalf("a new store: %+v", keys)
	}
	h.opens(s, s.Standing())
	k1, err := s.Make(h.suite)
	must(t, err)
	k2, err := s.Make(h.suite)
	must(t, err)
	if k1.Seq != 1 || k2.Seq != 2 || k1.Tag == k2.Tag || k1.Tag == s.Standing().Tag {
		t.Fatalf("made %+v and %+v", k1, k2)
	}
	if info, err := os.Stat(filepath.Join(h.dir, "key-000001.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key 1's file: %v %v", info, err)
	}
	if raw, err := os.ReadFile(filepath.Join(h.dir, "key-000001.json")); err != nil || !escrow.IsSealed(raw) {
		t.Fatalf("key 1's file is not a sealed key: %v", err)
	}

	again := h.open()
	keys := again.Keys()
	if len(keys) != 3 || keys[1].Tag != k1.Tag || keys[2].Tag != k2.Tag || !keys[1].Public.Equal(k1.Public) {
		t.Fatalf("after a restart: %+v", keys)
	}
	for _, k := range keys {
		h.opens(again, k)
	}
	if got, ok := again.Lookup(k2.Tag); !ok || got.Seq != 2 {
		t.Fatalf("lookup %+v %v", got, ok)
	}
	if _, ok := again.Lookup("0123456789abcdef"); ok {
		t.Fatal("a key that never was this custodian's was found")
	}
	if _, err := again.Private("0123456789abcdef"); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("the private half of a key that is not this custodian's: %v", err)
	}
	k3, err := again.Make(h.suite)
	must(t, err)
	if k3.Seq != 3 {
		t.Fatalf("the next key after a restart is %d", k3.Seq)
	}
}

// A destroyed key opens nothing again, here or after a restart, and
// leaves its public half and the time on record.
func TestDestroyedKeyOpensNothing(t *testing.T) {
	h := newHost(t)
	s := h.open()
	k1, err := s.Make(h.suite)
	must(t, err)
	k2, err := s.Make(h.suite)
	must(t, err)
	at := time.Date(2026, 11, 18, 18, 30, 0, 0, time.FixedZone("CST", -6*3600))
	refused(t, s.Destroy(k1.Tag, time.Time{}), "says when")
	if err := s.Destroy("0123456789abcdef", at); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("destroying a key that is not this custodian's: %v", err)
	}
	must(t, s.Destroy(k1.Tag, at))
	if _, err := os.Stat(filepath.Join(h.dir, "key-000001.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key 1's file after its destruction: %v", err)
	}
	if _, err := s.Private(k1.Tag); !errors.Is(err, ErrDestroyed) || !strings.Contains(err.Error(), "2026-11-19T00:30:00Z") {
		t.Fatalf("the private half of a destroyed key: %v", err)
	}
	h.opens(s, k2)
	// Destroying it again changes nothing, the time of the first stands.
	must(t, s.Destroy(k1.Tag, at.Add(time.Hour)))

	again := h.open()
	got, ok := again.Lookup(k1.Tag)
	if !ok || got.Held() || !got.DestroyedAt.Equal(at) || !got.Public.Equal(k1.Public) || got.Seq != 1 {
		t.Fatalf("the destroyed key after a restart: %+v %v", got, ok)
	}
	if _, err := again.Private(k1.Tag); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("after a restart: %v", err)
	}
	h.opens(again, k2)
	// The numbers go on: a destroyed key's is not given again.
	k3, err := again.Make(h.suite)
	must(t, err)
	must(t, again.Destroy(k3.Tag, at))
	k4, err := h.open().Make(h.suite)
	must(t, err)
	if k3.Seq != 3 || k4.Seq != 4 {
		t.Fatalf("keys %d and %d", k3.Seq, k4.Seq)
	}
}

// The records of destroyed keys are bounded. Before a key is destroyed the
// oldest records beyond the bound go, from the directory and from the
// store; the standing key's record is never among them, and the numbers
// of the keys go on.
func TestRecordsOfDestroyedKeysAreBounded(t *testing.T) {
	h := newHost(t)
	s := h.open()
	if s.keep != MaxDestroyedKept {
		t.Fatalf("a store keeps %d records, want %d", s.keep, MaxDestroyedKept)
	}
	s.keep = 2
	at := time.Date(2026, 11, 18, 20, 0, 0, 0, time.UTC)
	must(t, s.Destroy(s.Standing().Tag, at))
	var made []Key
	for range 5 {
		k, err := s.Make(h.suite)
		must(t, err)
		made = append(made, k)
	}
	for _, k := range made[:4] {
		must(t, s.Destroy(k.Tag, at))
	}
	check := func(s *Store) {
		t.Helper()
		for i, k := range made[:4] {
			_, statErr := os.Stat(filepath.Join(h.dir, fmt.Sprintf("key-%06d.destroyed.json", k.Seq)))
			_, known := s.Lookup(k.Tag)
			_, err := s.Private(k.Tag)
			if old := i < 2; old != errors.Is(statErr, os.ErrNotExist) || old == known || old != errors.Is(err, ErrNotHeld) || old == errors.Is(err, ErrDestroyed) {
				t.Fatalf("destroyed key %d: record on disk %v, in the store %v, its private half %v", k.Seq, statErr, known, err)
			}
		}
		if standing := s.Standing(); standing.Held() || standing.Seq != 0 {
			t.Fatalf("the standing key %+v", standing)
		}
		if keys := s.Keys(); len(keys) != 4 || keys[1].Seq != 3 || keys[2].Seq != 4 || keys[3].Seq != 5 {
			t.Fatalf("the store's keys %+v", keys)
		}
		h.opens(s, made[4])
	}
	check(s)
	again := h.open()
	check(again)
	next, err := again.Make(h.suite)
	must(t, err)
	if next.Seq != 6 {
		t.Fatalf("the next key is key %d, want 6", next.Seq)
	}
}

// A record that cannot be removed, or a directory that cannot be synced
// after: the key that was to be destroyed is still held, and is destroyed
// when the directory lets it.
func TestBoundedRecordsThatCannotBeRemoved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where the mode says no one may")
	}
	h := newHost(t)
	s := h.open()
	s.keep = 1
	at := time.Date(2026, 11, 18, 20, 0, 0, 0, time.UTC)
	k1, err := s.Make(h.suite)
	must(t, err)
	k2, err := s.Make(h.suite)
	must(t, err)
	k3, err := s.Make(h.suite)
	must(t, err)
	must(t, s.Destroy(k1.Tag, at))

	must(t, os.Chmod(h.dir, 0o500))
	refused(t, s.Destroy(k2.Tag, at), "remove the record of destroyed key 1")
	must(t, os.Chmod(h.dir, 0o700))
	if _, err := s.Private(k1.Tag); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("key 1, whose record could not be removed: %v", err)
	}
	h.opens(s, k2)

	// The record goes and the directory cannot be read to be synced.
	must(t, os.Chmod(h.dir, 0o300))
	refused(t, s.Destroy(k2.Tag, at), "permission denied")
	must(t, os.Chmod(h.dir, 0o700))
	if _, known := s.Lookup(k1.Tag); known {
		t.Fatal("key 1's record was removed and the store still has it")
	}
	h.opens(s, k2)
	must(t, s.Destroy(k2.Tag, at))
	if _, err := s.Private(k2.Tag); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("key 2 after its destruction: %v", err)
	}
	h.opens(s, k3)
}

// The standing key of the policy is destroyed as the others are, and its
// record takes the file's place: the custodian still has its public half,
// by which the policy names it.
func TestStandingKeyIsDestroyedInPlace(t *testing.T) {
	for _, form := range []string{"sealed", "plaintext"} {
		t.Run(form, func(t *testing.T) {
			h := newHost(t)
			if form == "plaintext" {
				priv, err := escrow.GenerateKey(h.suite)
				must(t, err)
				must(t, os.WriteFile(h.standing, escrow.PrivatePEM(priv), 0o600))
			}
			s := h.open()
			standing := s.Standing()
			h.opens(s, standing)
			at := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)
			must(t, s.Destroy(standing.Tag, at))
			if _, err := s.Private(standing.Tag); !errors.Is(err, ErrDestroyed) {
				t.Fatalf("the standing key after its destruction: %v", err)
			}
			raw, err := os.ReadFile(h.standing)
			must(t, err)
			if !IsDestroyed(raw) || bytes.Contains(raw, []byte("sealed")) || bytes.Contains(raw, []byte("PRIVATE")) {
				t.Fatalf("the standing key's file holds %s", raw)
			}
			d, pub, err := ParseDestroyed(raw)
			must(t, err)
			if d.Seq != 0 || !pub.Equal(standing.Public) || !d.DestroyedAt.Equal(at) {
				t.Fatalf("record %+v", d)
			}
			if _, err := os.Stat(h.standing + ".destroyed"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the record beside the file was left: %v", err)
			}
			again := h.open()
			if got := again.Standing(); got.Held() || got.Tag != standing.Tag || !got.Public.Equal(standing.Public) {
				t.Fatalf("the standing key after a restart: %+v", got)
			}
			k1, err := again.Make(h.suite)
			must(t, err)
			h.opens(again, k1)
		})
	}
}

// A destruction that was interrupted is finished when the store is next
// opened: a key on record as destroyed is not held after a restart.
func TestInterruptedDestructionIsFinished(t *testing.T) {
	h := newHost(t)
	s := h.open()
	k1, err := s.Make(h.suite)
	must(t, err)
	standing := s.Standing()
	keyPath := filepath.Join(h.dir, "key-000001.json")
	sealedKey, err := os.ReadFile(keyPath)
	must(t, err)
	sealedStanding, err := os.ReadFile(h.standing)
	must(t, err)
	at := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)
	must(t, s.Destroy(k1.Tag, at))
	must(t, s.Destroy(standing.Tag, at))
	record, err := os.ReadFile(h.standing)
	must(t, err)

	// The machine stopped after the records were written and before the
	// files were gone.
	must(t, os.WriteFile(keyPath, sealedKey, 0o600))
	must(t, os.WriteFile(h.standing, sealedStanding, 0o600))
	must(t, os.WriteFile(h.standing+".destroyed", record, 0o600))

	again := h.open()
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key 1's file after the restart: %v", err)
	}
	for _, tag := range []string{k1.Tag, standing.Tag} {
		if _, err := again.Private(tag); !errors.Is(err, ErrDestroyed) {
			t.Fatalf("%s after the restart: %v", tag, err)
		}
	}
	if raw, err := os.ReadFile(h.standing); err != nil || !IsDestroyed(raw) {
		t.Fatalf("the standing key's file after the restart: %v", err)
	}

	// Stopped later still: the standing key's file overwritten, its record
	// not yet in its place.
	must(t, os.WriteFile(h.standing, make([]byte, len(sealedStanding)), 0o600))
	must(t, os.WriteFile(h.standing+".destroyed", record, 0o600))
	if got := h.open().Standing(); got.Held() || got.Tag != standing.Tag {
		t.Fatalf("the standing key: %+v", got)
	}
}

// The word's sequence number rises across restarts.
func TestWordSeqRisesAcrossRestarts(t *testing.T) {
	h := newHost(t)
	s := h.open()
	for want := uint64(1); want <= 3; want++ {
		got, err := s.NextWordSeq()
		must(t, err)
		if got != want {
			t.Fatalf("seq %d, want %d", got, want)
		}
	}
	got, err := h.open().NextWordSeq()
	must(t, err)
	if got != 4 {
		t.Fatalf("after a restart seq %d, want 4", got)
	}
	must(t, os.WriteFile(filepath.Join(h.dir, "word-seq"), []byte("soon\n"), 0o600))
	_, err = s.NextWordSeq()
	refused(t, err, "does not hold a number")
	must(t, os.Remove(filepath.Join(h.dir, "word-seq")))
	must(t, os.Mkdir(filepath.Join(h.dir, "word-seq"), 0o700))
	_, err = s.NextWordSeq()
	refused(t, err, "not a regular file")
}

// What a store is not opened on, and what it does not take for a key.
func TestStoreRefusals(t *testing.T) {
	h := newHost(t)
	_, err := Open("", h.sealing, h.standing)
	refused(t, err, "the directory of the keys and the standing escrow key's file required")
	_, err = Open(h.dir, h.sealing, "")
	refused(t, err, "the directory of the keys and the standing escrow key's file required")
	_, err = Open(h.dir, Sealing{Provider: h.sealing.Provider, Measurement: h.sealing.Measurement}, h.standing)
	refused(t, err, "the host's TEE required")
	_, err = Open(h.dir, h.sealing, filepath.Join(t.TempDir(), "no-such-key"))
	refused(t, err, "the standing escrow key")

	open := filepath.Join(t.TempDir(), "open")
	must(t, os.Mkdir(open, 0o755))
	_, err = Open(open, h.sealing, h.standing)
	refused(t, err, "is open to other users")
	_, err = Open(filepath.Join(h.standing, "under-a-file"), h.sealing, h.standing)
	if err == nil {
		t.Fatal("a store was opened under a file")
	}

	// A plaintext standing key is the simulated TEE's alone.
	plain := filepath.Join(t.TempDir(), "escrow.key")
	priv, err := escrow.GenerateKey(h.suite)
	must(t, err)
	must(t, os.WriteFile(plain, escrow.PrivatePEM(priv), 0o600))
	hardware := h.sealing
	hardware.Provider = tee.ProviderGCPSEVSNP
	_, err = Open(h.dir, hardware, plain)
	refused(t, err, "a plaintext escrow key on a gcp-sev-snp host")
	must(t, os.Chmod(plain, 0o644))
	_, err = Open(h.dir, h.sealing, plain)
	refused(t, err, "open to other users")
	must(t, os.WriteFile(plain, []byte(`{"schema":"vault-genome/sealed-escrow-key/v9"}`), 0o600))
	_, err = Open(h.dir, h.sealing, plain)
	refused(t, err, "sealed key schema")

	// Files that are not what their names say.
	s := h.open()
	k1, err := s.Make(h.suite)
	must(t, err)
	_, err = s.Make(h.suite)
	must(t, err)
	file := func(name string) string { return filepath.Join(h.dir, name) }
	key1, err := os.ReadFile(file("key-000001.json"))
	must(t, err)
	key2, err := os.ReadFile(file("key-000002.json"))
	must(t, err)
	for name, tc := range map[string]struct {
		file, content, want string
	}{
		"one key under two numbers": {"key-000007.json", string(key1), "are one key"},
		"the standing key again":    {"key-000007.json", readString(t, h.standing), "are one key"},
		"a key numbered 0":          {"key-000000.json", string(key1), "numbered from 1"},
		"not a sealed key":          {"key-000007.json", "{}", "sealed key schema"},
		"a record of another key":   {"key-000007.destroyed.json", recordOf(t, k1, 1), "is the record of key 1"},
		"a record numbered 0":       {"key-000000.destroyed.json", recordOf(t, k1, 0), "is the record of key 0"},
		"a record that is none":     {"key-000007.destroyed.json", `{"schema":"x"}`, "the record of a destroyed key"},
		"a record with a field":     {"key-000007.destroyed.json", `{"schema":"` + DestroyedSchema + `","mood":"fine"}`, "the record of a destroyed key"},
		"a record without a key":    {"key-000007.destroyed.json", strings.Replace(recordOf(t, k1, 7), "BEGIN", "BEGAN", 1), "the record of a destroyed key"},
		"a record of another tag":   {"key-000007.destroyed.json", strings.Replace(recordOf(t, k1, 7), k1.Tag, "0123456789abcdef", 1), "names another key"},
	} {
		must(t, os.WriteFile(file(tc.file), []byte(tc.content), 0o600))
		_, err := Open(h.dir, h.sealing, h.standing)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		must(t, os.Remove(file(tc.file)))
	}
	must(t, os.Mkdir(file("key-000007.json"), 0o700))
	_, err = Open(h.dir, h.sealing, h.standing)
	refused(t, err, "not a regular file")
	must(t, os.Remove(file("key-000007.json")))
	must(t, os.WriteFile(file("key-000007.json"), make([]byte, maxFileBytes+1), 0o600))
	_, err = Open(h.dir, h.sealing, h.standing)
	refused(t, err, "over 65536")
	must(t, os.Remove(file("key-000007.json")))

	// The file of a key put in another's place: the store finds it by its
	// number and holds it to the key it knows under that number.
	must(t, os.WriteFile(file("key-000001.json"), key2, 0o600))
	_, err = s.Private(k1.Tag)
	refused(t, err, "holds another key")
	must(t, os.WriteFile(file("key-000001.json"), []byte("{}"), 0o600))
	_, err = s.Private(k1.Tag)
	refused(t, err, "sealed key schema")
	must(t, os.Remove(file("key-000001.json")))
	_, err = s.Private(k1.Tag)
	refused(t, err, "key 1")

	// A record of the standing key under another number, and one that does
	// not read, in the standing key's place.
	other := newHost(t)
	must(t, os.WriteFile(other.standing, []byte(recordOf(t, k1, 4)), 0o600))
	_, err = Open(other.dir, other.sealing, other.standing)
	refused(t, err, "the standing key is key 0")
	must(t, os.WriteFile(other.standing, []byte(`{"schema":"`+DestroyedSchema+`"}`), 0o600))
	_, err = Open(other.dir, other.sealing, other.standing)
	refused(t, err, "says when")
	must(t, os.WriteFile(other.standing+".destroyed", []byte("{"), 0o600))
	_, err = Open(other.dir, other.sealing, other.standing)
	refused(t, err, "the record of a destroyed key")
	must(t, os.Remove(other.standing+".destroyed"))
	must(t, os.Mkdir(other.standing+".destroyed", 0o700))
	_, err = Open(other.dir, other.sealing, other.standing)
	refused(t, err, "not a regular file")
}

func readString(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	must(t, err)
	return string(raw)
}

// recordOf is the record key k would leave if it were destroyed as key seq.
func recordOf(t *testing.T, k Key, seq uint64) string {
	t.Helper()
	root := t.TempDir()
	chip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{0x33}, 32))
	must(t, err)
	s := &Store{dir: root, standing: filepath.Join(root, "standing"), sealing: Sealing{Sealer: chip, Provider: tee.ProviderSimulated, Measurement: chip.Measurement()},
		keys: []Key{{Seq: 0, Tag: "standing"}, {Seq: seq, Tag: k.Tag, Public: k.Public}}}
	if seq == 0 {
		s.keys = []Key{{Seq: 0, Tag: k.Tag, Public: k.Public}}
	}
	must(t, s.Destroy(k.Tag, time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)))
	if seq == 0 {
		return readString(t, s.standing)
	}
	return readString(t, filepath.Join(root, destroyedFile(seq)))
}

// A machine whose TEE will not seal, or whose sealed file does not open
// again, writes no key.
func TestMakeWritesNothingItCannotOpen(t *testing.T) {
	h := newHost(t)
	s := h.open()
	s.sealing.Sealer = brokenSealer{}
	_, err := s.Make(h.suite)
	refused(t, err, "will not seal")
	s.sealing.Sealer = forgetfulSealer{}
	_, err = s.Make(h.suite)
	refused(t, err, "does not open on this host")
	_, err = s.Make("abacus-v1")
	refused(t, err, "make a key")
	entries, err := os.ReadDir(h.dir)
	must(t, err)
	if len(entries) != 0 {
		t.Fatalf("the store holds %d files after three keys that were not made", len(entries))
	}
	if len(s.Keys()) != 1 {
		t.Fatalf("keys %+v", s.Keys())
	}
}

type brokenSealer struct{}

func (brokenSealer) Seal([]byte, []byte) ([]byte, error)   { return nil, errors.New("will not seal") }
func (brokenSealer) Unseal([]byte, []byte) ([]byte, error) { return nil, errors.New("will not unseal") }

type forgetfulSealer struct{}

func (forgetfulSealer) Seal(p, _ []byte) ([]byte, error)      { return append([]byte(nil), p...), nil }
func (forgetfulSealer) Unseal([]byte, []byte) ([]byte, error) { return nil, errors.New("forgot") }

// A disk that will not be written to, or a file that will not be
// overwritten: each failure is said, and a key is destroyed once the record
// of its destruction is written — before that, it is held.
func TestStoreSaysWhatItCouldNotWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where the mode says no one may")
	}
	at := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)

	// The directory read-only: no key is made, no word is numbered, no key
	// is destroyed.
	h := newHost(t)
	s := h.open()
	k1, err := s.Make(h.suite)
	must(t, err)
	must(t, os.Chmod(h.dir, 0o500))
	_, err = s.Make(h.suite)
	refused(t, err, "permission denied")
	_, err = s.NextWordSeq()
	refused(t, err, "permission denied")
	refused(t, s.Destroy(k1.Tag, at), "destroy key 1")
	if got, _ := s.Lookup(k1.Tag); !got.Held() {
		t.Fatal("a key whose record could not be written is on record as destroyed")
	}
	h.opens(s, k1)
	must(t, os.Chmod(h.dir, 0o700))

	// The key's file read-only: the record is written, and the key is
	// destroyed from then on — it gives nothing, as a restart finds it and
	// as the custodian's log has it (finding A1-4) —; the file is not
	// overwritten, and that is said. It was moved out of its name before
	// (finding A9-6): the store reads nothing there. A restart finishes the
	// destruction, and refuses for as long as the file cannot be destroyed.
	keyPath := filepath.Join(h.dir, "key-000001.json")
	must(t, os.Chmod(keyPath, 0o400))
	refused(t, s.Destroy(k1.Tag, at), "destroy key 1: its record is written and the key gives nothing")
	if _, err := os.Lstat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key 1's file, not overwritten, under its name: %v", err)
	}
	if _, err := s.Private(k1.Tag); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("key 1, its record written and its file not gone: %v", err)
	}
	if got, _ := s.Lookup(k1.Tag); got.Held() || !got.DestroyedAt.Equal(at) {
		t.Fatalf("key 1, its record written and its file not gone: %+v", got)
	}
	_, err = Open(h.dir, h.sealing, h.standing)
	refused(t, err, "finish the destruction of key 1")
	must(t, os.Chmod(moved(keyPath), 0o600))
	again := h.open()
	if _, err := again.Private(k1.Tag); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("after the file could be destroyed: %v", err)
	}

	// The same for the standing key.
	standing := again.Standing()
	must(t, os.Chmod(h.standing, 0o400))
	refused(t, again.Destroy(standing.Tag, at), "destroy key 0: its record is written and the key gives nothing")
	if _, err := again.Private(standing.Tag); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("the standing key, its record written beside its file: %v", err)
	}
	_, err = Open(h.dir, h.sealing, h.standing)
	refused(t, err, "finish the destruction of the standing key")
	must(t, os.Chmod(moved(h.standing), 0o600))
	if got := h.open().Standing(); got.Held() {
		t.Fatal("the standing key is held after its destruction was finished")
	}

	// The directory the standing key stands in read-only.
	other := newHost(t)
	os2 := other.open()
	must(t, os.Chmod(filepath.Dir(other.standing), 0o500))
	refused(t, os2.Destroy(os2.Standing().Tag, at), "destroy key 0")
	must(t, os.Chmod(filepath.Dir(other.standing), 0o700))
	other.opens(os2, os2.Standing())

	// A directory that cannot be listed.
	must(t, os.Chmod(other.dir, 0o300))
	_, err = Open(other.dir, other.sealing, other.standing)
	refused(t, err, "permission denied")
	must(t, os.Chmod(other.dir, 0o700))
}

// A file in its place, and its directory not synced after it — the
// directory can be written to and not opened —: the key made is given to
// nobody, for its file may not outlive a crash, and the next is made all the
// same, numbered after it, where it was refused for a file that is there
// until a restart (finding A1-6). A restart finds both. A destruction whose
// record is in its place so is a destruction: the key gives nothing.
func TestAFileInItsPlaceTheDirectoryNotSynced(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a directory the mode says no one may")
	}
	at := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)
	h := newHost(t)
	s := h.open()
	must(t, os.Chmod(h.dir, 0o300))
	_, err := s.Make(h.suite)
	must(t, os.Chmod(h.dir, 0o700))
	refused(t, err, "its directory could not be synced")
	if keys := s.Keys(); len(keys) != 1 {
		t.Fatalf("a key whose directory was not synced after its file is among the keys: %+v", keys)
	}
	k2, err := s.Make(h.suite)
	must(t, err)
	if k2.Seq != 2 {
		t.Fatalf("the key made after it is numbered %d", k2.Seq)
	}
	h.opens(s, k2)
	again := h.open()
	if keys := again.Keys(); len(keys) != 3 || keys[1].Seq != 1 || keys[2].Seq != 2 {
		t.Fatalf("after a restart: %+v", keys)
	}

	must(t, os.Chmod(h.dir, 0o300))
	err = again.Destroy(k2.Tag, at)
	must(t, os.Chmod(h.dir, 0o700))
	refused(t, err, "destroy key 2")
	if _, err := again.Private(k2.Tag); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("key 2, the record of its destruction in its place unsynced: %v", err)
	}
	if _, err := h.open().Private(k2.Tag); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("key 2 after a restart: %v", err)
	}
}

// What stands in a file's way.
func TestStoreFilesInTheWay(t *testing.T) {
	h := newHost(t)
	s := h.open()
	at := time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)

	// A file where the next key's would go.
	must(t, os.WriteFile(filepath.Join(h.dir, "key-000001.json"), []byte("{}"), 0o600))
	_, err := s.Make(h.suite)
	refused(t, err, "already exists")
	must(t, os.Remove(filepath.Join(h.dir, "key-000001.json")))
	// One of a name that cannot be looked for: it is too long.
	refused(t, writeFile(h.dir, strings.Repeat("a", 300), []byte("{}"), true), "lstat ")
	k1, err := s.Make(h.suite)
	must(t, err)

	// A directory where the record of a destroyed key would go.
	must(t, os.Mkdir(filepath.Join(h.dir, "key-000001.destroyed.json"), 0o700))
	refused(t, s.Destroy(k1.Tag, at), "destroy key 1")
	if got, _ := s.Lookup(k1.Tag); !got.Held() {
		t.Fatal("a key whose record could not be written is on record as destroyed")
	}
	_, err = Open(h.dir, h.sealing, h.standing)
	refused(t, err, "not a regular file")
	must(t, os.Remove(filepath.Join(h.dir, "key-000001.destroyed.json")))

	// A record, and a directory where the key's file was: it stays where it
	// is — what is no file is not moved to be destroyed.
	must(t, s.Destroy(k1.Tag, at))
	must(t, os.Mkdir(filepath.Join(h.dir, "key-000001.json"), 0o700))
	_, err = Open(h.dir, h.sealing, h.standing)
	refused(t, err, "finish the destruction of key 1: key-000001.json is not a regular file")
	if info, err := os.Lstat(filepath.Join(h.dir, "key-000001.json")); err != nil || !info.IsDir() {
		t.Fatalf("what is in a key's place and is no file was moved: %v", err)
	}

	// The helpers by themselves.
	if err := overwrite(filepath.Join(h.standing, "under-a-file")); err == nil {
		t.Fatal("a file under a file was overwritten")
	}
	if err := wipe(filepath.Join(h.dir, "no-such-dir", "key")); err == nil {
		t.Fatal("a file in a directory that is not there was wiped")
	}
	if _, err := destroyedRecord(Key{Seq: 9}, at); err == nil {
		t.Fatal("a key with no public half left a record")
	}
	if _, err := (&Store{dir: h.dir, standing: h.standing, keys: []Key{{Seq: 0, Tag: "none"}}}).Private("none"); err == nil {
		t.Fatal("a key the store does not know the public half of was opened")
	}
}

// A standing key named without a directory is one in the directory the
// custodian runs in.
func TestStandingKeyWithoutADirectory(t *testing.T) {
	h := newHost(t)
	t.Chdir(filepath.Dir(h.standing))
	s, err := Open(h.dir, h.sealing, filepath.Base(h.standing))
	must(t, err)
	must(t, s.Destroy(s.Standing().Tag, time.Date(2026, 11, 18, 19, 0, 0, 0, time.UTC)))
	if raw, err := os.ReadFile(h.standing); err != nil || !IsDestroyed(raw) {
		t.Fatalf("the standing key's file: %v", err)
	}
}

// A word's number stands in no line for a key: while the store makes one,
// seals it or opens it — on a host that seals to its chip and its vTPM,
// seconds —, a word takes its number.
func TestWordSeqWaitsForNoKey(t *testing.T) {
	h := newHost(t)
	s := h.open()
	s.mu.Lock()
	defer s.mu.Unlock()
	took := make(chan error, 1)
	go func() {
		_, err := s.NextWordSeq()
		took <- err
	}()
	select {
	case err := <-took:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a word waited for a key to take its number")
	}
}
