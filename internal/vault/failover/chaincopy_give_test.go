// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// policyName is the name a chain's copy keeps a policy under.
func policyName(serial uint64) string { return fmt.Sprintf("policy-%d.json", serial) }

// givenChain is a chain as a custodian keeps it in its own copy, after two
// generations: the rig, its keepers, the copy, the sentinel's ID, and the
// two generations.
func givenChain(t *testing.T) (*quorum, []*Keeper, *ChainCopy, string, []sentinel.SealRecord) {
	t.Helper()
	q := newQuorum(t)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	copies, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	cfg := q.keeperConfig(1, clock)
	cfg.CopyTo = copies
	k, err := NewKeeper(cfg)
	must(t, err)
	ks[0] = k
	q.words.(*keeperWords).answer(q.pol.Custody.Custodians[0].Endpoint, k)
	q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	_, sid := q.pol.Sentinel()
	return q, ks, copies, sid, []sentinel.SealRecord{gen0, gen1}
}

// What a custodian gives of its copy of a chain is what authenticates
// itself and nothing else: each policy the chain was tended under, each
// seal record, and the sentinel's heartbeat — not the shares files, each
// sealed to its custodians. A name that is none of those is refused, and
// what is asked of a sentinel the copy keeps no chain of makes nothing in
// the copy.
func TestChainCopy_GivesWhatAuthenticatesItself(t *testing.T) {
	q, _, copies, sid, gens := givenChain(t)
	files, err := copies.Files(sid)
	must(t, err)
	want := []string{policyName(q.pol.Serial), sentinel.RecordName(gens[0].Generation), sentinel.RecordName(gens[1].Generation), sentinel.HeartbeatFile}
	if !slices.Equal(files, want) {
		t.Fatalf("the files given of the chain: %v, want %v", files, want)
	}
	raw, err := copies.File(sid, sentinel.RecordName(gens[1].Generation))
	must(t, err)
	if have, err := os.ReadFile(filepath.Join(q.outbox, sentinel.RecordName(gens[1].Generation))); err != nil || !bytes.Equal(raw, have) {
		t.Fatalf("the record given is not the sentinel's: %v", err)
	}
	for _, bad := range []string{sentinel.SharesName(0), "../" + sentinel.RecordName(0), "notes", "policy-x.json"} {
		if _, err := copies.File(sid, bad); err == nil {
			t.Fatalf("%q was given", bad)
		}
	}
	if _, err := copies.File("sentinel-00000000deadbeef", sentinel.RecordName(0)); !os.IsNotExist(err) {
		t.Fatalf("a record of a chain the copy keeps none of: %v", err)
	}
	// What the copy gives is read under its own directory, and under the
	// chain's inside it: a file there that is a link out of the copy is not
	// given, whatever it points at.
	outside := filepath.Join(t.TempDir(), "outside")
	must(t, os.WriteFile(outside, []byte("not of the copy"), 0o600))
	linked := filepath.Join(copies.dir, sid, sentinel.RecordName(gens[0].Generation))
	held, err := os.ReadFile(linked)
	must(t, err)
	must(t, os.Remove(linked))
	must(t, os.Symlink(outside, linked))
	if raw, err := copies.File(sid, sentinel.RecordName(gens[0].Generation)); err == nil {
		t.Fatalf("a link out of the copy was followed: %q was given", raw)
	}
	must(t, os.Remove(linked))
	must(t, os.WriteFile(linked, held, 0o600))
	if raw, err := copies.File(sid, sentinel.RecordName(gens[0].Generation)); err != nil || !bytes.Equal(raw, held) {
		t.Fatalf("the record put back as it was: %v", err)
	}
	chains, err := copies.Chains()
	must(t, err)
	if !slices.Equal(chains, []string{sid}) {
		t.Fatalf("asking of another sentinel's chain made %v", chains)
	}

	// Over HTTP, as a machine of a re-dealing gives it to another.
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+ChainsPath, copies.ServeChains)
	mux.HandleFunc("GET "+ChainPath, copies.ServeChain)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	from := Custodian{SigningKeyID: "custodian-1", Endpoint: srv.URL}
	list, err := HTTPCarrier{}.Chains(context.Background(), from)
	must(t, err)
	if len(list) != 1 || list[0].Sentinel != sid || !slices.Equal(list[0].Files, want) {
		t.Fatalf("the chains given over HTTP: %+v", list)
	}
	got, err := HTTPCarrier{}.ChainFile(context.Background(), from, sid, sentinel.HeartbeatFile)
	must(t, err)
	if have, err := os.ReadFile(filepath.Join(copies.dir, sid, sentinel.HeartbeatFile)); err != nil || !bytes.Equal(got, have) {
		t.Fatalf("the heartbeat given over HTTP is not the copy's: %v", err)
	}
	if _, err := (HTTPCarrier{}).ChainFile(context.Background(), from, sid, sentinel.SharesName(0)); err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("a shares file asked for over HTTP: %v", err)
	}
	if _, err := (HTTPCarrier{}).ChainFile(context.Background(), from, "sentinel-00000000deadbeef", sentinel.RecordName(0)); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("a record of a chain the copy keeps none of, over HTTP: %v", err)
	}

	// A machine that names more chains than are taken is not taken.
	many := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		list := struct {
			Chains []ChainFiles `json:"chains"`
		}{}
		for range maxChains + 1 {
			list.Chains = append(list.Chains, ChainFiles{Sentinel: sid})
		}
		raw, _ := json.Marshal(list)
		_, _ = w.Write(raw)
	}))
	defer many.Close()
	if _, err := (HTTPCarrier{}).Chains(context.Background(), Custodian{SigningKeyID: "custodian-2", Endpoint: many.URL}); err == nil {
		t.Fatal("a machine that names more chains than are taken was taken")
	}
}

// What a machine cannot give of its copies, for a reason of its own, it tells
// whoever keeps its log, with where that is.
func TestChainCopy_TellsWhatItCannotGive(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "chains")
	copies, err := OpenChainCopy(dir)
	must(t, err)
	const sid = "sentinel-00000000000000b4"
	must(t, os.Mkdir(filepath.Join(dir, sid), 0o700))
	asks := func() (int, string) {
		w := httptest.NewRecorder()
		copies.ServeChains(w, httptest.NewRequest(http.MethodGet, ChainsPath, nil))
		return w.Code, w.Body.String()
	}
	if code, said := asks(); code != http.StatusOK || !strings.Contains(said, sid) {
		t.Fatalf("the chains given: %d %s", code, said)
	}
	must(t, os.Rename(dir, dir+".aside"))
	if code, said := asks(); code != http.StatusInternalServerError {
		t.Fatalf("a copy that is gone, and nobody to tell: %d %s", code, said)
	}
	var told []string
	copies.Unserved = func(what string, err error) { told = append(told, what+": "+err.Error()) }
	if code, said := asks(); code != http.StatusInternalServerError {
		t.Fatalf("a copy that is gone: %d %s", code, said)
	}
	if len(told) != 1 || !strings.HasPrefix(told[0], "which chains it keeps a copy of: ") || !strings.Contains(told[0], dir) {
		t.Fatalf("told of a copy that is gone: %q", told)
	}
	must(t, os.Rename(dir+".aside", dir))
	if code, said := asks(); code != http.StatusOK || len(told) != 1 {
		t.Fatalf("a copy that is there again: %d %s, told %q", code, said, told)
	}

	notRoot(t)
	must(t, os.Chmod(filepath.Join(dir, sid), 0))
	defer func() { _ = os.Chmod(filepath.Join(dir, sid), 0o700) }()
	if code, said := asks(); code != http.StatusInternalServerError {
		t.Fatalf("a chain that does not read: %d %s", code, said)
	}
	if len(told) != 2 || !strings.HasPrefix(told[1], "which chains it keeps a copy of: ") || !strings.Contains(told[1], filepath.Join(dir, sid)) {
		t.Fatalf("told of a chain that does not read: %q", told)
	}
}

// A machine takes into its own copy what another gives of a chain only as
// it holds: a policy the operator signed, of a serial before the policy in
// force, that names that chain's sentinel as the primary's; a seal record
// under that sentinel's key, of the generation its name says; a heartbeat
// under that key, later than the copy's. The records it then holds of the
// chain are those of its generations that are the sentinel's under that
// policy (ChainRecords): none before the heartbeat is there.
func TestChainCopy_TakesWhatIsGivenOnlyAsItHolds(t *testing.T) {
	q, ks, given, sid, gens := givenChain(t)
	file := func(name string) []byte {
		t.Helper()
		raw, err := given.File(sid, name)
		must(t, err)
		return raw
	}
	pub := q.sentinelKey.Public()
	taker, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	dir, err := taker.Outbox(sid)
	must(t, err)
	kid, serial := q.pol.SigningKeyID, q.pol.Serial
	signed := file(policyName(serial))

	// The policy.
	otherKey, _ := operatorKey(t)
	if _, err := taker.AdoptPolicy(sid, signed, otherKey, kid, serial+1); err == nil {
		t.Fatal("a policy was taken under another key than the operator's")
	}
	if _, err := taker.AdoptPolicy(sid, signed, q.operator.Public(), kid, serial); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("not one before serial %d", serial)) {
		t.Fatalf("a policy of the serial in force was taken as one before it: %v", err)
	}
	if _, err := taker.AdoptPolicy("sentinel-00000000deadbeef", signed, q.operator.Public(), kid, serial+1); err == nil || !strings.Contains(err.Error(), "as the primary's sentinel") {
		t.Fatalf("a policy was taken with the chain of a sentinel it does not name: %v", err)
	}
	p, err := taker.AdoptPolicy(sid, signed, q.operator.Public(), kid, serial+1)
	must(t, err)
	if !bytes.Equal(p.Digest(), q.pol.Digest()) {
		t.Fatal("the policy taken is not the operator's")
	}
	if kept, err := os.ReadFile(filepath.Join(dir, policyName(serial))); err != nil || !bytes.Equal(kept, signed) {
		t.Fatalf("the policy taken is not kept as it was given: %v", err)
	}
	records := NewChainRecords(dir, p, q.keeperConfig(1, shared_time.NewSystemClock()).Primary)

	// The records.
	otherSentinel, _ := operatorKey(t)
	name0, name1 := sentinel.RecordName(gens[0].Generation), sentinel.RecordName(gens[1].Generation)
	if err := taker.AdoptRecord(sid, name0, file(name0), otherSentinel, nil); err == nil {
		t.Fatal("a record was taken under another key than the sentinel's")
	}
	if err := taker.AdoptRecord(sid, name0, file(name1), pub, nil); err == nil || !strings.Contains(err.Error(), "the record of generation 1") {
		t.Fatalf("the record of generation 1 was taken as generation 0's: %v", err)
	}
	// The record of a generation has one name. The same number in another
	// spelling names no seal record, and nothing is kept under it: a second
	// file of one generation would end the chain there for whoever reads
	// the copy.
	held, err := taker.Outbox(sid)
	must(t, err)
	for _, odd := range []string{fmt.Sprintf("gen-%07d.seal.json", gens[0].Generation), fmt.Sprintf("gen-%020d.seal.json", gens[0].Generation)} {
		if err := taker.AdoptRecord(sid, odd, file(name0), pub, nil); err == nil || !strings.Contains(err.Error(), "names no seal record") {
			t.Fatalf("the record of generation %d was taken under the name %s: %v", gens[0].Generation, odd, err)
		}
		if _, err := os.Stat(filepath.Join(held, odd)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is kept in the copy: %v", odd, err)
		}
	}
	for _, name := range []string{name0, name1} {
		must(t, taker.AdoptRecord(sid, name, file(name), pub, nil))
		must(t, taker.AdoptRecord(sid, name, file(name), pub, nil))
	}
	if _, ok := records.Sealed(gens[0].KeyID); ok {
		t.Fatal("records were held as the sentinel's before its heartbeat was there")
	}

	// The heartbeat, forward only.
	if err := taker.AdoptHeartbeat(sid, file(sentinel.HeartbeatFile), otherSentinel, nil); err == nil {
		t.Fatal("a heartbeat was taken under another key than the sentinel's")
	}
	older := file(sentinel.HeartbeatFile)
	must(t, taker.AdoptHeartbeat(sid, older, pub, nil))
	for _, rec := range gens {
		s, ok := records.Sealed(rec.KeyID)
		if !ok || s.Commitments.ID() != rec.Custody.Commitments.ID() {
			t.Fatalf("the sentinel's record of generation %d, as taken: %v", rec.Generation, ok)
		}
	}
	if _, ok := records.Sealed("genome-none"); ok {
		t.Fatal("a record of a generation the chain has none of")
	}
	q.next(ks, 3, "weights v3")
	newer, _, err := sentinel.ReadHeartbeat(q.outbox, pub)
	must(t, err)
	newerRaw, err := os.ReadFile(filepath.Join(q.outbox, sentinel.HeartbeatFile))
	must(t, err)
	if newer.Seq == 0 {
		t.Fatal("no later heartbeat")
	}
	must(t, taker.AdoptHeartbeat(sid, newerRaw, pub, nil))
	must(t, taker.AdoptHeartbeat(sid, older, pub, nil))
	if have, err := os.ReadFile(filepath.Join(dir, sentinel.HeartbeatFile)); err != nil || bytes.Equal(have, older) {
		t.Fatalf("an older heartbeat given took the place of the later one: %v", err)
	}
}
