// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/copies"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// copierOf is a holder's copier of the chains given: fleet server s
// (holder "server-s") under its sentinel's key, taking the bundles; or
// custodian i ("custodian-i") under its signing key, taking none.
func (r *ring) copierOf(holder string, open copies.Opener, chains ...copies.Chain) *copies.Copier {
	r.t.Helper()
	return r.copierFor(holder, open, func() []copies.Chain { return chains })
}

// copierFor is copierOf of the chains its host says at each pass.
func (r *ring) copierFor(holder string, open copies.Opener, chains func() []copies.Chain) *copies.Copier {
	r.t.Helper()
	cfg := copies.Config{PolicySerial: r.pol.Serial, PolicySHA256: fmt.Sprintf("%x", r.pol.Digest()), Open: open, Clock: r.clock.Now,
		Chains: chains}
	var s, i int
	switch {
	case func() bool { _, err := fmt.Sscanf(holder, "server-%d", &s); return err == nil }():
		key := r.servers[s-1].key
		cfg.Asker, cfg.SigningKey, cfg.Sign = sentinel.Asker{Server: uint32(s)}, key.Public(), key.Sign
	case func() bool { _, err := fmt.Sscanf(holder, "custodian-%d", &i); return err == nil }():
		c, m := r.custodians[i-1], r.pol.Custody.Custodians[i-1]
		cfg.Asker, cfg.SigningKey = sentinel.Asker{Custodian: m.SigningKeyID, Index: m.Index}, m.SigningKey()
		cfg.Sign = func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) }
	default:
		r.t.Fatalf("no holder %q", holder)
	}
	cp, err := copies.New(cfg)
	must(r.t, err)
	return cp
}

// carry has every holder of the drill — the three fleet servers and the
// three custodians — take what it lacks of every chain a sentinel of the
// fleet has sealed in, as the product carries it (ADR 0044, decision 7),
// a fleet server of every chain but its own sentinel's. Nothing a sentinel
// sealed is refused. It does nothing while the servers read the
// sentinels' outboxes where they stand (ownCopies).
func (r *ring) carry() {
	r.t.Helper()
	if !r.ownCopies {
		return
	}
	if r.carriers == nil {
		r.carriers = map[string]*copies.Copier{}
	}
	for _, holder := range []string{"server-1", "server-2", "server-3", "custodian-1", "custodian-2", "custodian-3"} {
		c, ok := r.carriers[holder]
		if !ok {
			c = r.copierFor(holder, r.custodians[0].transport, r.everyChain(holder))
			r.carriers[holder] = c
		}
		if rep := c.Pass(context.Background()); len(rep.Refused) != 0 {
			r.t.Fatalf("%s's copier refused %v", holder, rep.Refused)
		}
	}
}

// goneServers is the way to the servers of a fleet of which some are gone:
// it counts what is asked of each. Both go by the server's endpoint.
type goneServers struct {
	copies.Opener
	gone  map[string]bool
	asked map[string]int
}

func (g *goneServers) OpenCopy(ctx context.Context, endpoint string, question []byte) (io.ReadCloser, error) {
	if g.asked[endpoint]++; g.gone[endpoint] {
		return nil, errors.New("no answer")
	}
	return g.Opener.OpenCopy(ctx, endpoint, question)
}

// everyChain are the chains a holder keeps, as the policy in force now has
// them: of every turn whose sentinel wrote, but a fleet server's own
// sentinel's, and those of a fleet server cut off from it (cuts, lost).
func (r *ring) everyChain(holder string) func() []copies.Chain {
	p := r.pol
	return func() []copies.Chain {
		var out []copies.Chain
		for s := uint32(1); int(s) <= len(r.servers); s++ {
			if holder == fmt.Sprintf("server-%d", s) || r.cutOff(s, holder) {
				continue
			}
			for turn := uint64(0); turn < 8; turn++ {
				if info, err := os.Stat(filepath.Join(r.base, fmt.Sprintf("server-%d-turn-%d", s, turn))); err == nil && info.IsDir() {
					out = append(out, r.chainUnder(p, holder, s, turn))
				}
			}
		}
		return out
	}
}

// chainFor is the chain a fleet server's sentinel sealed in a turn as the
// policy has it, kept by holder in its own place.
func (r *ring) chainFor(holder string, server uint32, turn uint64) copies.Chain {
	r.t.Helper()
	return r.chainUnder(r.pol, holder, server, turn)
}

// chainUnder is chainFor for a holder that is under the policy given.
func (r *ring) chainUnder(p Policy, holder string, server uint32, turn uint64) copies.Chain {
	r.t.Helper()
	ch, err := p.CopyChain(server, turn, simulatedAnchor)
	must(r.t, err)
	ch.Dir, ch.Bundles = r.copyOf(holder, server, turn), strings.HasPrefix(holder, "server-")
	return ch
}

// sameFiles says which of the names a copy holds as the sentinel's outbox
// holds them, byte for byte, and fails on any it holds otherwise.
func sameFiles(t *testing.T, copy, outbox string, names ...string) {
	t.Helper()
	for _, name := range names {
		want, err := os.ReadFile(filepath.Join(outbox, name))
		must(t, err)
		got, err := os.ReadFile(filepath.Join(copy, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("the copy's %s: %d bytes, %v; the outbox holds %d", name, len(got), err, len(want))
		}
	}
}

// took says whether a pass took a file of that name.
func took(rep copies.Report, name string) bool {
	return slices.ContainsFunc(rep.Taken, func(s string) bool { return strings.HasSuffix(s, "/"+name) })
}

// A fleet server takes the chain of the turn from its primary — the
// records, the shares, the bundles, the heartbeat — and what it holds
// whole, as its statement says, is its copy; a custodian takes the records
// and the shares, and no bundle. A pass takes what is new, and nothing
// else.
func TestCopies_AFleetServerAndACustodianTakeTheChainOfTheTurn(t *testing.T) {
	r := newRing(t)
	r.ownCopies = true
	ctx := context.Background()
	_, _, _, gen0 := r.atWork()
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	outbox := r.outboxOf(1, 0)
	two := r.copierOf("server-2", r.custodians[0].transport, r.chainFor("server-2", 1, 0))
	copyTwo := r.copyOf("server-2", 1, 0)

	// Before it takes anything, it holds nothing whole.
	said, err := r.asksAs(1).Of(ctx, 2)
	must(t, err)
	if said.Statement.Whole != nil {
		t.Fatalf("fleet server 2 holds %+v whole before it took anything", said.Statement.Whole)
	}
	rep := two.Pass(ctx)
	for _, name := range []string{sentinel.HeartbeatFile, sentinel.RecordName(0), sentinel.SharesName(0), gen0.Bundle} {
		if !took(rep, name) {
			t.Errorf("the pass took %v, and not %s; refused %v, missed %v", rep.Taken, name, rep.Refused, rep.Missed)
		}
	}
	if len(rep.Refused) != 0 {
		t.Errorf("the pass refused %v", rep.Refused)
	}
	sameFiles(t, copyTwo, outbox, sentinel.RecordName(0), sentinel.SharesName(0), gen0.Bundle)
	r.pass(time.Second)
	said, err = r.asksAs(1).Of(ctx, 2)
	must(t, err)
	if w := said.Statement.Whole; w == nil || w.Generation != 0 || w.BundleSHA256 != gen0.BundleSHA256 {
		t.Fatalf("fleet server 2, its copy taken, holds %+v whole; the primary sealed %+v", w, gen0)
	}

	// The next generation: it is taken, and only it.
	writeModel(t, r.state, "weights v2", 1.5, -2)
	gen1 := r.sealed(1, 0, 1)
	rep = two.Pass(ctx)
	for _, name := range []string{sentinel.RecordName(1), sentinel.SharesName(1), gen1.Bundle} {
		if !took(rep, name) {
			t.Errorf("the next pass took %v, and not %s", rep.Taken, name)
		}
	}
	for _, name := range []string{sentinel.RecordName(0), sentinel.SharesName(0), gen0.Bundle} {
		if took(rep, name) {
			t.Errorf("the next pass took %s again", name)
		}
	}
	sameFiles(t, copyTwo, outbox, sentinel.RecordName(1), sentinel.SharesName(1), gen1.Bundle)
	rep = two.Pass(ctx)
	if slices.ContainsFunc(rep.Taken, func(s string) bool { return !strings.HasSuffix(s, "/"+sentinel.HeartbeatFile) }) || len(rep.Refused) != 0 || len(rep.Missed) != 0 {
		t.Errorf("a pass with nothing new took %v, refused %v, missed %v", rep.Taken, rep.Refused, rep.Missed)
	}
	r.pass(time.Second)
	said, err = r.asksAs(1).Of(ctx, 2)
	must(t, err)
	if w := said.Statement.Whole; w == nil || w.Generation != 1 {
		t.Fatalf("fleet server 2 holds %+v whole; the primary sealed generation 1", w)
	}

	// Custodian 1 takes the records and the shares, and no bundle; what it
	// holds is the sentinel's chain as every reader reads one.
	one := r.copierOf("custodian-1", r.custodians[0].transport, r.chainFor("custodian-1", 1, 0))
	copyOne := r.copyOf("custodian-1", 1, 0)
	rep = one.Pass(ctx)
	if len(rep.Refused) != 0 || len(rep.Missed) != 0 || took(rep, gen0.Bundle) || took(rep, gen1.Bundle) {
		t.Fatalf("custodian 1's pass took %v, refused %v, missed %v", rep.Taken, rep.Refused, rep.Missed)
	}
	sameFiles(t, copyOne, outbox, sentinel.RecordName(0), sentinel.SharesName(0), sentinel.RecordName(1), sentinel.SharesName(1))
	for _, g := range []string{gen0.Bundle, gen1.Bundle} {
		if _, err := os.Lstat(filepath.Join(copyOne, g)); err == nil {
			t.Errorf("custodian 1's copy holds %s", g)
		}
	}
	chain, rejected, err := sentinel.ReadChain(copyOne, r.servers[0].key.Public())
	must(t, err)
	if len(chain) != 2 || len(rejected) != 0 || chain[1].BundleSHA256 != gen1.BundleSHA256 {
		t.Fatalf("custodian 1's copy read as the sentinel's chain: %d records, rejected %v", len(chain), rejected)
	}
}

// When the primary does not answer, a holder takes the chain from another
// server of the fleet that holds a copy of it.
func TestCopies_FromAnotherServerWhenThePrimaryDoesNotAnswer(t *testing.T) {
	r := newRing(t)
	r.ownCopies = true
	ctx := context.Background()
	_, _, _, gen0 := r.atWork()
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	r.copierOf("server-2", r.custodians[0].transport, r.chainFor("server-2", 1, 0)).Pass(ctx)
	r.sites[0].routes.Store(nil) // fleet server 1 answers nothing
	rep := r.copierOf("server-3", r.custodians[0].transport, r.chainFor("server-3", 1, 0)).Pass(ctx)
	for _, name := range []string{sentinel.HeartbeatFile, sentinel.RecordName(0), sentinel.SharesName(0), gen0.Bundle} {
		if !took(rep, name) {
			t.Errorf("fleet server 3 took %v, and not %s; missed %v", rep.Taken, name, rep.Missed)
		}
	}
	sameFiles(t, r.copyOf("server-3", 1, 0), r.outboxOf(1, 0), sentinel.RecordName(0), sentinel.SharesName(0), gen0.Bundle)
	// The heartbeat is the one fleet server 2's copy holds: the primary has
	// gone on beating since, where no one is asked. Asked again, fleet
	// server 2 gives it again, and it is no newer than the one held.
	sameFiles(t, r.copyOf("server-3", 1, 0), r.copyOf("server-2", 1, 0), sentinel.HeartbeatFile)
	if rep := r.copierOf("server-3", r.custodians[0].transport, r.chainFor("server-3", 1, 0)).Pass(ctx); len(rep.Taken) != 0 || len(rep.Refused) != 0 {
		t.Errorf("a pass with nothing new from fleet server 2: taken %v, refused %v", rep.Taken, rep.Refused)
	}
	// No server answers: what is missed is said, and why.
	r.sites[1].routes.Store(nil)
	r.sites[2].routes.Store(nil)
	rep = r.copierOf("custodian-1", r.custodians[0].transport, r.chainFor("custodian-1", 1, 0)).Pass(ctx)
	if len(rep.Taken) != 0 || len(rep.Missed) != 1 || !strings.Contains(rep.Missed[0], sentinel.HeartbeatFile+": ") {
		t.Errorf("a pass no server answers: %+v", rep)
	}
}

// lyingWay is a holder's way to the fleet on which what some server answers
// for some file is changed before the holder reads it; it keeps every
// question asked.
type lyingWay struct {
	via    copies.Opener
	number func(sentinel string) uint32 // a server's in the policy, by its sentinel
	mu     sync.Mutex
	lies   map[string]func(real []byte) []byte // by "<server>/<file>"
	fails  map[string]error                    // by "<server>/<file>": answered so, and nothing asked
	broken map[string]bool                     // by "<server>/<file>": the answer breaks off
	asks   func(askedCopy)                     // told each question before it goes
	asked  []askedCopy
}

// askedCopy is a question for a file as it went, the server it is to by its
// number in the policy.
type askedCopy struct {
	sentinel.CopyQuery
	Server uint32
}

func (r *ring) lyingWay() *lyingWay {
	return &lyingWay{via: r.custodians[0].transport, number: func(sid string) uint32 {
		return uint32(slices.IndexFunc(r.servers, func(s ringServer) bool { return s.id() == sid }) + 1)
	}}
}

func (l *lyingWay) breaks(server uint32, file string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken == nil {
		l.broken = map[string]bool{}
	}
	l.broken[fmt.Sprintf("%d/%s", server, file)] = true
}

// breaking is an answer that breaks off after a few bytes.
type breaking struct{ n int }

func (b *breaking) Read(p []byte) (int, error) {
	if b.n >= 8 {
		return 0, fmt.Errorf("the answer broke off")
	}
	p[0], b.n = '{', b.n+1
	return 1, nil
}

func (l *lyingWay) fail(server uint32, file string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fails == nil {
		l.fails = map[string]error{}
	}
	l.fails[fmt.Sprintf("%d/%s", server, file)] = err
}

func (l *lyingWay) lie(server uint32, file string, change func(real []byte) []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lies == nil {
		l.lies = map[string]func([]byte) []byte{}
	}
	l.lies[fmt.Sprintf("%d/%s", server, file)] = change
}

func (l *lyingWay) truth() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lies, l.fails, l.broken, l.asks, l.asked = nil, nil, nil, nil, nil
}

func (l *lyingWay) questions() []askedCopy {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]askedCopy(nil), l.asked...)
}

func (l *lyingWay) OpenCopy(ctx context.Context, endpoint string, question []byte) (io.ReadCloser, error) {
	var q askedCopy
	if err := json.Unmarshal(question, &q.CopyQuery); err != nil {
		return nil, err
	}
	q.Server = l.number(q.CopyQuery.Server)
	l.mu.Lock()
	l.asked = append(l.asked, q)
	at := fmt.Sprintf("%d/%s", q.Server, q.Name)
	change, failed, broken, asks := l.lies[at], l.fails[at], l.broken[at], l.asks
	l.mu.Unlock()
	if asks != nil {
		asks(q)
	}
	switch {
	case failed != nil:
		return nil, failed
	case broken:
		return io.NopCloser(&breaking{}), nil
	}
	body, err := l.via.OpenCopy(ctx, endpoint, question)
	if err != nil || change == nil {
		return body, err
	}
	raw, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(change(raw))), nil
}

// What comes and is not the sentinel's — a record its chip did not report
// on, one of another turn, shares that are not the record's, a bundle that
// is not, a file longer than such a file may be — is not kept; what an
// honest server gives in its place is. A bundle that comes short from one
// server is gone on with from another, from where it stopped.
func TestCopies_WhatComesAndIsNotTheSentinelsIsNotKept(t *testing.T) {
	r := newRing(t)
	r.ownCopies = true
	ctx := context.Background()
	_, _, _, gen0 := r.atWork()
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	outbox := r.outboxOf(1, 0)
	// Fleet server 3 holds an honest copy: the second server fleet server 2
	// asks.
	r.copierOf("server-3", r.custodians[0].transport, r.chainFor("server-3", 1, 0)).Pass(ctx)
	rec, _, err := sentinel.ReadRecord(outbox, 0, r.servers[0].key.Public())
	must(t, err)
	key := r.servers[0].key
	remade := func(change func(*sentinel.SealRecord), chip *tee.Simulated) func([]byte) []byte {
		return func([]byte) []byte {
			made := rec
			change(&made)
			made.Signature, made.Attestation, made.Alg = nil, nil, ""
			made, err := sentinel.AttestRecord(made, chip, tee.ProviderSimulated)
			must(t, err)
			made, err = sentinel.SignRecord(made, key)
			must(t, err)
			out, err := json.Marshal(made)
			must(t, err)
			return out
		}
	}
	flip := func(at int) func([]byte) []byte {
		return func(real []byte) []byte {
			out := append([]byte(nil), real...)
			out[at%len(out)] ^= 1
			return out
		}
	}
	way := r.lyingWay()
	var two *copies.Copier
	copyTwo := r.copyOf("server-2", 1, 0)

	// A record under the sentinel's key that its chip did not report on:
	// another server's sentinel's chip, and the server's own machine.
	for name, chip := range map[string]*tee.Simulated{"another server's sentinel": r.servers[2].watch, "the server's machine": r.servers[0].chip} {
		way.truth()
		must(t, os.RemoveAll(copyTwo))
		copyTwo = r.copyOf("server-2", 1, 0)
		two = r.copierOf("server-2", way, r.chainFor("server-2", 1, 0))
		way.lie(1, sentinel.RecordName(0), remade(func(*sentinel.SealRecord) {}, chip))
		rep := two.Pass(ctx)
		if !slices.ContainsFunc(rep.Refused, func(s string) bool {
			return strings.Contains(s, sentinel.RecordName(0)+" from fleet server 1")
		}) || !took(rep, sentinel.RecordName(0)) {
			t.Errorf("a record reported on by %s: taken %v, refused %v", name, rep.Taken, rep.Refused)
		}
		sameFiles(t, copyTwo, outbox, sentinel.RecordName(0))
	}

	// A record of another turn: an answer, and no record of this chain.
	way.truth()
	must(t, os.RemoveAll(copyTwo))
	copyTwo = r.copyOf("server-2", 1, 0)
	two = r.copierOf("server-2", way, r.chainFor("server-2", 1, 0))
	way.lie(1, sentinel.RecordName(0), remade(func(rec *sentinel.SealRecord) {
		custody, one := *rec.Custody, uint64(1)
		custody.Turn, rec.Custody = &one, &custody
	}, r.servers[0].watch))
	rep := two.Pass(ctx)
	if len(rep.Refused) != 0 || !took(rep, sentinel.RecordName(0)) {
		t.Errorf("a record of another turn from fleet server 1: taken %v, refused %v", rep.Taken, rep.Refused)
	}
	sameFiles(t, copyTwo, outbox, sentinel.RecordName(0))

	// Shares that are not the record's, and a record longer than a record
	// may be.
	way.truth()
	must(t, os.RemoveAll(copyTwo))
	copyTwo = r.copyOf("server-2", 1, 0)
	two = r.copierOf("server-2", way, r.chainFor("server-2", 1, 0))
	way.lie(1, sentinel.SharesName(0), flip(40))
	way.lie(1, sentinel.HeartbeatFile, func([]byte) []byte {
		return bytes.Repeat([]byte(" "), int(sentinel.MaxPublicFileBytes(sentinel.HeartbeatFile))+1)
	})
	rep = two.Pass(ctx)
	for _, name := range []string{sentinel.SharesName(0), sentinel.HeartbeatFile} {
		if !slices.ContainsFunc(rep.Refused, func(s string) bool { return strings.Contains(s, name+" from fleet server 1") }) || !took(rep, name) {
			t.Errorf("%s that is not the sentinel's from fleet server 1: taken %v, refused %v", name, rep.Taken, rep.Refused)
		}
	}
	if want := fmt.Sprintf("%s from fleet server 1: more than the %d bytes such a file may be", sentinel.HeartbeatFile, sentinel.MaxPublicFileBytes(sentinel.HeartbeatFile)); !slices.ContainsFunc(rep.Refused, func(s string) bool { return strings.HasSuffix(s, want) }) {
		t.Errorf("a heartbeat longer than a heartbeat may be: refused %v", rep.Refused)
	}
	sameFiles(t, copyTwo, outbox, sentinel.SharesName(0))

	// A bundle that is not the record's: not kept, and taken anew at the
	// next pass.
	way.truth()
	must(t, os.RemoveAll(copyTwo))
	copyTwo = r.copyOf("server-2", 1, 0)
	two = r.copierOf("server-2", way, r.chainFor("server-2", 1, 0))
	way.lie(1, gen0.Bundle, flip(int(gen0.BundleBytes)-1))
	rep = two.Pass(ctx)
	if slices.IndexFunc(rep.Refused, func(s string) bool { return strings.Contains(s, gen0.Bundle) }) < 0 || took(rep, gen0.Bundle) {
		t.Fatalf("a bundle that is not the record's: taken %v, refused %v", rep.Taken, rep.Refused)
	}
	if n := len(slices.DeleteFunc(slices.Clone(rep.Refused), func(s string) bool { return !strings.Contains(s, gen0.Bundle) })); n != 1 {
		t.Errorf("a bundle that is not the record's was refused %d times in one pass: %v", n, rep.Refused)
	}
	if slices.ContainsFunc(way.questions(), func(q askedCopy) bool { return q.Name == gen0.Bundle && q.Server == 3 }) {
		t.Error("after a bundle that is not the record's another server was asked for it in the same pass")
	}
	if _, err := os.Lstat(filepath.Join(copyTwo, gen0.Bundle)); err == nil {
		t.Fatal("a bundle that is not the record's stands in the copy")
	}
	way.truth()
	rep = two.Pass(ctx)
	if !took(rep, gen0.Bundle) {
		t.Fatalf("the next pass took %v; missed %v", rep.Taken, rep.Missed)
	}
	sameFiles(t, copyTwo, outbox, gen0.Bundle)

	// A bundle that comes short from fleet server 1 is gone on with from
	// fleet server 3, from where it stopped.
	way.truth()
	must(t, os.RemoveAll(copyTwo))
	copyTwo = r.copyOf("server-2", 1, 0)
	two = r.copierOf("server-2", way, r.chainFor("server-2", 1, 0))
	half := gen0.BundleBytes / 2
	way.lie(1, gen0.Bundle, func(real []byte) []byte { return real[:half] })
	rep = two.Pass(ctx)
	if !took(rep, gen0.Bundle) || len(rep.Refused) != 0 {
		t.Fatalf("a bundle that came short: taken %v, refused %v, missed %v", rep.Taken, rep.Refused, rep.Missed)
	}
	sameFiles(t, copyTwo, outbox, gen0.Bundle)
	var from []int64
	for _, q := range way.questions() {
		if q.Name == gen0.Bundle {
			from = append(from, q.From, int64(q.Server))
		}
	}
	if !slices.Equal(from, []int64{0, 1, half, 3}) {
		t.Errorf("the bundle was asked for from byte and of server %v; want from 0 of 1, then from %d of 3", from, half)
	}
}

// A holder takes the chain from its first generation on, whatever it held
// of it: the records and the shares of every generation, and the bundles
// of those a failover under the policy may restore — and every reader
// reads the copy as the sentinel's chain.
func TestCopies_TheChainFromItsFirstGeneration(t *testing.T) {
	r := newRing(t)
	r.ownCopies = true
	ctx := context.Background()
	_, _, _, _ = r.atWork()
	for g := uint64(1); g <= 4; g++ {
		writeModel(t, r.state, fmt.Sprintf("weights v%d", g+1), 1.5, float32(g))
		r.sealed(1, 0, g)
	}
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	outbox, key := r.outboxOf(1, 0), r.servers[0].key.Public()
	copyTwo := r.copyOf("server-2", 1, 0)
	// It held the record of generation 2 alone.
	raw, err := os.ReadFile(filepath.Join(outbox, sentinel.RecordName(2)))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(copyTwo, sentinel.RecordName(2)), raw, 0o600))

	rep := r.copierOf("server-2", r.custodians[0].transport, r.chainFor("server-2", 1, 0)).Pass(ctx)
	if len(rep.Refused) != 0 {
		t.Fatalf("the pass refused %v", rep.Refused)
	}
	chain, rejected, err := sentinel.ReadChain(copyTwo, key)
	must(t, err)
	held, _, err := sentinel.ReadChain(outbox, key)
	must(t, err)
	if len(chain) != len(held) || len(rejected) != 0 || len(chain) < 5 {
		t.Fatalf("the copy read as the sentinel's chain: %d records, rejected %v; the outbox holds %d", len(chain), rejected, len(held))
	}
	named := map[uint64]bool{}
	hb, _, err := sentinel.ReadHeartbeat(copyTwo, key)
	must(t, err)
	for _, g := range r.pol.Retention().Named(held, hb.At.Add(-r.pol.Retention().Quarantine), 0, false) {
		named[g] = true
	}
	if len(named) == 0 || len(named) == len(held) {
		t.Fatalf("the policy names %v of %d generations for a failover: no test of which bundles are taken", named, len(held))
	}
	for _, rec := range held {
		sameFiles(t, copyTwo, outbox, sentinel.RecordName(rec.Generation), sentinel.SharesName(rec.Generation))
		_, err := os.Lstat(filepath.Join(copyTwo, rec.Bundle))
		switch {
		case named[rec.Generation]:
			sameFiles(t, copyTwo, outbox, rec.Bundle)
		case err == nil:
			t.Errorf("the copy holds the bundle of generation %d, which no failover under the policy restores", rec.Generation)
		}
	}
}

// A compromise report of the sentinel's, in the chain's turn, is taken as
// the records are; one that is not the sentinel's is not.
func TestCopies_TheCompromiseReport(t *testing.T) {
	r := newRing(t)
	r.ownCopies = true
	ctx := context.Background()
	_, canary, results, _ := r.atWork()
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of fleet server 1 ended %+v", res)
	}
	outbox := r.outboxOf(1, 0)
	way := r.lyingWay()
	// A report signed under another sentinel's key: refused; fleet server 3
	// answers nothing of it, and it is taken at the next pass.
	other := r.servers[2].key
	way.lie(1, sentinel.CompromiseFile, func(real []byte) []byte {
		c, err := sentinel.ParseCompromise(real, r.servers[0].key.Public())
		must(t, err)
		c.Signature, c.Alg, c.Sentinel = nil, "", sentinel.KeyID(other.Public())
		c, err = sentinel.SignCompromise(c, other)
		must(t, err)
		out, err := json.Marshal(c)
		must(t, err)
		return out
	})
	two := r.copierOf("custodian-2", way, r.chainFor("custodian-2", 1, 0))
	rep := two.Pass(ctx)
	if !slices.ContainsFunc(rep.Refused, func(s string) bool { return strings.Contains(s, sentinel.CompromiseFile+" from fleet server 1") }) || took(rep, sentinel.CompromiseFile) {
		t.Fatalf("a compromise report under another key: taken %v, refused %v", rep.Taken, rep.Refused)
	}
	// One the sentinel's key signed and another chip reported on.
	way.truth()
	way.lie(1, sentinel.CompromiseFile, func(real []byte) []byte {
		c, err := sentinel.ParseCompromise(real, r.servers[0].key.Public())
		must(t, err)
		c.Signature, c.Attestation, c.Alg = nil, nil, ""
		c, err = sentinel.AttestCompromise(c, r.servers[2].watch, tee.ProviderSimulated)
		must(t, err)
		c, err = sentinel.SignCompromise(c, r.servers[0].key)
		must(t, err)
		out, err := json.Marshal(c)
		must(t, err)
		return out
	})
	rep = two.Pass(ctx)
	if !slices.ContainsFunc(rep.Refused, func(s string) bool { return strings.Contains(s, sentinel.CompromiseFile+" from fleet server 1") }) || took(rep, sentinel.CompromiseFile) {
		t.Fatalf("a compromise report another chip reported on: taken %v, refused %v", rep.Taken, rep.Refused)
	}
	way.truth()
	rep = two.Pass(ctx)
	if !took(rep, sentinel.CompromiseFile) {
		t.Fatalf("the sentinel's compromise report: taken %v, refused %v, missed %v", rep.Taken, rep.Refused, rep.Missed)
	}
	sameFiles(t, r.copyOf("custodian-2", 1, 0), outbox, sentinel.CompromiseFile)
	if rep = two.Pass(ctx); took(rep, sentinel.CompromiseFile) || slices.ContainsFunc(way.questions(), func(q askedCopy) bool { return q.Name == sentinel.CompromiseFile && len(way.questions()) > 3 }) {
		t.Errorf("the report the copy holds was taken again: %v", rep.Taken)
	}
}

// What a server gives in the place of a record — no record, the record of
// another generation, one of another turn from every server —, what a
// server cannot give, and a copy that takes nothing written: each is said,
// and nothing is kept that is not the sentinel's.
func TestCopies_WhatCannotBeKept(t *testing.T) {
	r := newRing(t)
	r.ownCopies = true
	ctx := context.Background()
	_, _, _, gen0 := r.atWork()
	writeModel(t, r.state, "weights v2", 1.5, -2)
	r.sealed(1, 0, 1)
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	outbox := r.outboxOf(1, 0)
	r.copierOf("server-3", r.custodians[0].transport, r.chainFor("server-3", 1, 0)).Pass(ctx)
	rec1, raw1, err := sentinel.ReadRecord(outbox, 1, r.servers[0].key.Public())
	must(t, err)
	way := r.lyingWay()
	fresh := func() (*copies.Copier, string) {
		way.truth()
		must(t, os.RemoveAll(r.copyPath("server-2", 1, 0)))
		return r.copierOf("server-2", way, r.chainFor("server-2", 1, 0)), r.copyOf("server-2", 1, 0)
	}

	// No record, and the record of another generation under the name.
	two, copyTwo := fresh()
	way.lie(1, sentinel.RecordName(0), func([]byte) []byte { return []byte("no record") })
	way.lie(3, sentinel.RecordName(0), func([]byte) []byte { return raw1 })
	rep := two.Pass(ctx)
	for _, want := range []string{sentinel.RecordName(0) + " from fleet server 1", sentinel.RecordName(0) + " from fleet server 3: copies: the record of generation 1 is under the name of generation 0"} {
		if !slices.ContainsFunc(rep.Refused, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("refused %v, and not %q", rep.Refused, want)
		}
	}
	if took(rep, sentinel.RecordName(0)) || !took(rep, sentinel.RecordName(1)) {
		t.Errorf("taken %v", rep.Taken)
	}
	if _, err := os.Lstat(filepath.Join(copyTwo, sentinel.RecordName(0))); err == nil {
		t.Error("the copy holds a record of generation 0 that no server gave")
	}

	// A record of another turn from every server: an answer, and nothing
	// kept; below the sentinel's last word the walk ends there.
	two, copyTwo = fresh()
	remade := func([]byte) []byte {
		made := rec1
		custody, one := *made.Custody, uint64(1)
		custody.Turn, made.Custody = &one, &custody
		made.Signature, made.Attestation, made.Alg = nil, nil, ""
		made, err := sentinel.AttestRecord(made, r.servers[0].watch, tee.ProviderSimulated)
		must(t, err)
		made, err = sentinel.SignRecord(made, r.servers[0].key)
		must(t, err)
		out, err := json.Marshal(made)
		must(t, err)
		return out
	}
	way.lie(1, sentinel.RecordName(1), remade)
	way.lie(3, sentinel.RecordName(1), remade)
	rep = two.Pass(ctx)
	if len(rep.Refused) != 0 || len(rep.Missed) != 0 || took(rep, sentinel.RecordName(1)) || !took(rep, sentinel.RecordName(0)) {
		t.Errorf("a record of another turn from every server: taken %v, refused %v, missed %v", rep.Taken, rep.Refused, rep.Missed)
	}
	// What the copy holds of generation 0 reads as the start of the chain.
	if chain, _, err := sentinel.ReadChain(copyTwo, r.servers[0].key.Public()); err != nil || len(chain) != 1 {
		t.Errorf("the copy without generation 1: %d records, %v", len(chain), err)
	}

	// A record no server holds below the last word ends the walk; one that
	// no server can give is missed, with why.
	two, _ = fresh()
	way.fail(1, sentinel.RecordName(0), kmsAbsent())
	way.fail(3, sentinel.RecordName(0), kmsAbsent())
	rep = two.Pass(ctx)
	if took(rep, sentinel.RecordName(0)) || !took(rep, sentinel.RecordName(1)) || len(rep.Missed) != 0 {
		t.Errorf("a record no server holds: taken %v, missed %v", rep.Taken, rep.Missed)
	}
	two, _ = fresh()
	way.fail(1, sentinel.RecordName(0), fmt.Errorf("the line is down"))
	way.fail(3, sentinel.RecordName(0), fmt.Errorf("the line is down"))
	rep = two.Pass(ctx)
	if took(rep, sentinel.RecordName(0)) || !slices.ContainsFunc(rep.Missed, func(s string) bool { return strings.Contains(s, sentinel.RecordName(0)+": the line is down") }) {
		t.Errorf("a record no server can give: taken %v, missed %v", rep.Taken, rep.Missed)
	}

	// A bundle no server can give: missed, and what came of it stays to be
	// gone on with; one the copy holds under a link to it is not taken.
	two, copyTwo = fresh()
	way.fail(1, gen0.Bundle, fmt.Errorf("the line is down"))
	way.fail(3, gen0.Bundle, fmt.Errorf("the line is down"))
	rep = two.Pass(ctx)
	if took(rep, gen0.Bundle) || !slices.ContainsFunc(rep.Missed, func(s string) bool { return strings.Contains(s, gen0.Bundle+": the line is down") }) {
		t.Errorf("a bundle no server can give: taken %v, missed %v", rep.Taken, rep.Missed)
	}
	if _, err := os.Lstat(filepath.Join(copyTwo, "."+gen0.Bundle+".copy")); err != nil {
		t.Errorf("what came of the bundle: %v", err)
	}
	two, copyTwo = fresh()
	must(t, os.Symlink(filepath.Join(outbox, gen0.Bundle), filepath.Join(copyTwo, gen0.Bundle)))
	rep = two.Pass(ctx)
	if took(rep, gen0.Bundle) || len(rep.Refused) != 0 || len(rep.Missed) != 0 || slices.ContainsFunc(way.questions(), func(q askedCopy) bool { return q.Name == gen0.Bundle }) {
		t.Errorf("a bundle the copy holds under a link: taken %v, refused %v, missed %v", rep.Taken, rep.Refused, rep.Missed)
	}

	// A question its holder cannot sign: missed, and the next server is
	// asked.
	way.truth()
	must(t, os.RemoveAll(r.copyPath("server-2", 1, 0)))
	key := r.servers[1].key
	cfg := copies.Config{PolicySerial: r.pol.Serial, PolicySHA256: fmt.Sprintf("%x", r.pol.Digest()), Open: way, Clock: r.clock.Now,
		Asker: sentinel.Asker{Server: 2}, SigningKey: key.Public(),
		Sign: func(msg []byte) ([]byte, error) {
			if bytes.Contains(msg, []byte(`"name":"`+gen0.Bundle+`"`)) {
				return nil, fmt.Errorf("the key will not sign for a bundle")
			}
			return key.Sign(msg)
		}}
	ch := r.chainFor("server-2", 1, 0)
	cfg.Chains = func() []copies.Chain { return []copies.Chain{ch} }
	signer, err := copies.New(cfg)
	must(t, err)
	rep = signer.Pass(ctx)
	if took(rep, gen0.Bundle) || !took(rep, sentinel.RecordName(0)) || !slices.ContainsFunc(rep.Missed, func(s string) bool { return strings.Contains(s, "the key will not sign for a bundle") }) {
		t.Errorf("a bundle's question its holder cannot sign: taken %v, missed %v", rep.Taken, rep.Missed)
	}

	// A heartbeat another chip reported on, and an answer that breaks off:
	// neither kept, and fleet server 3's taken.
	two, copyTwo = fresh()
	way.lie(1, sentinel.HeartbeatFile, func(real []byte) []byte {
		h, err := sentinel.ParseHeartbeat(real, r.servers[0].key.Public())
		must(t, err)
		h.Signature, h.Attestation, h.Alg = nil, nil, ""
		h, err = sentinel.AttestHeartbeat(h, r.servers[2].watch, tee.ProviderSimulated)
		must(t, err)
		h, err = sentinel.SignHeartbeat(h, r.servers[0].key)
		must(t, err)
		out, err := json.Marshal(h)
		must(t, err)
		return out
	})
	way.breaks(1, sentinel.SharesName(0))
	rep = two.Pass(ctx)
	if !slices.ContainsFunc(rep.Refused, func(s string) bool { return strings.Contains(s, sentinel.HeartbeatFile+" from fleet server 1") }) ||
		!took(rep, sentinel.HeartbeatFile) || !took(rep, sentinel.SharesName(0)) {
		t.Errorf("a heartbeat another chip reported on, and shares whose answer broke off: taken %v, refused %v", rep.Taken, rep.Refused)
	}
	sameFiles(t, copyTwo, r.copyOf("server-3", 1, 0), sentinel.HeartbeatFile)

	// A pass whose context ends as a bundle is asked for asks for no other.
	two, copyTwo = fresh()
	stopped, stop := context.WithCancel(ctx)
	way.asks = func(q askedCopy) {
		if strings.HasSuffix(q.Name, ".genome") {
			stop()
		}
	}
	two.Pass(stopped)
	var bundles []string
	for _, q := range way.questions() {
		if strings.HasSuffix(q.Name, ".genome") {
			bundles = append(bundles, q.Name)
		}
	}
	if len(bundles) != 1 || bundles[0] != rec1.Bundle {
		t.Errorf("a pass whose context ended at a bundle asked for %v", bundles)
	}
	if _, err := os.Lstat(filepath.Join(copyTwo, "."+gen0.Bundle+".copy")); err == nil {
		t.Error("a pass whose context ended at a bundle began the next")
	}

	// A pass whose context ends as a file is asked for asks no other
	// server for it.
	two, _ = fresh()
	stopped, stop = context.WithCancel(ctx)
	way.asks = func(q askedCopy) {
		if q.Name == sentinel.HeartbeatFile {
			stop()
		}
	}
	if rep := two.Pass(stopped); len(rep.Taken) != 0 || len(way.questions()) != 1 {
		t.Errorf("a pass whose context ended at the heartbeat: taken %v, asked %v", rep.Taken, way.questions())
	}

	// What the copy holds and is not the chain's — a heartbeat and a record
	// another chip reported on — gives way to the sentinel's.
	two, copyTwo = fresh()
	otherChip := func(raw []byte, heartbeat bool) []byte {
		if heartbeat {
			h, err := sentinel.ParseHeartbeat(raw, r.servers[0].key.Public())
			must(t, err)
			h.Signature, h.Attestation, h.Alg = nil, nil, ""
			h.At = h.At.Add(time.Hour) // newer than any the sentinel said
			h, err = sentinel.AttestHeartbeat(h, r.servers[2].watch, tee.ProviderSimulated)
			must(t, err)
			h, err = sentinel.SignHeartbeat(h, r.servers[0].key)
			must(t, err)
			out, err := json.Marshal(h)
			must(t, err)
			return out
		}
		rec, err := sentinel.ParseRecord(raw, r.servers[0].key.Public())
		must(t, err)
		rec.Signature, rec.Attestation, rec.Alg = nil, nil, ""
		rec, err = sentinel.AttestRecord(rec, r.servers[2].watch, tee.ProviderSimulated)
		must(t, err)
		rec, err = sentinel.SignRecord(rec, r.servers[0].key)
		must(t, err)
		out, err := json.Marshal(rec)
		must(t, err)
		return out
	}
	for name, heartbeat := range map[string]bool{sentinel.HeartbeatFile: true, sentinel.RecordName(0): false} {
		raw, err := os.ReadFile(filepath.Join(outbox, name))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(copyTwo, name), otherChip(raw, heartbeat), 0o600))
	}
	rep = two.Pass(ctx)
	if !took(rep, sentinel.HeartbeatFile) || !took(rep, sentinel.RecordName(0)) || len(rep.Refused) != 0 {
		t.Errorf("what the copy held and was not the chain's: taken %v, refused %v", rep.Taken, rep.Refused)
	}
	sameFiles(t, copyTwo, outbox, sentinel.RecordName(0))
	if h, _, err := sentinel.ReadHeartbeat(copyTwo, r.servers[0].key.Public()); err != nil {
		t.Errorf("the copy's heartbeat after a pass: %v", err)
	} else if _, err := h.Attested(r.servers[0].sentinelVerifier()); err != nil {
		t.Errorf("the copy's heartbeat after a pass is not reported on by the sentinel's chip: %v", err)
	}

	// A heartbeat the copy holds that is not the chain's says nothing of how
	// far the chain goes: when no server gives one, no record is asked for.
	two, copyTwo = fresh()
	raw, err := os.ReadFile(filepath.Join(outbox, sentinel.HeartbeatFile))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(copyTwo, sentinel.HeartbeatFile), otherChip(raw, true), 0o600))
	for _, s := range []uint32{1, 3} {
		way.fail(s, sentinel.HeartbeatFile, fmt.Errorf("the line is down"))
	}
	if rep := two.Pass(ctx); len(rep.Taken) != 0 || len(rep.Missed) != 1 || !strings.Contains(rep.Missed[0], sentinel.HeartbeatFile) ||
		slices.ContainsFunc(way.questions(), func(q askedCopy) bool { return q.Name != sentinel.HeartbeatFile }) {
		t.Errorf("with a heartbeat that is not the chain's, and no server's: taken %v, missed %v, asked %v", rep.Taken, rep.Missed, way.questions())
	}

	// A bundle a run kept is held to its record once: what becomes of the
	// file after is no reason to take it again in the run.
	skipAsRoot(t)
	two, copyTwo = fresh()
	two.Pass(ctx)
	must(t, os.Chmod(filepath.Join(copyTwo, rec1.Bundle), 0))
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(copyTwo, rec1.Bundle), 0o600) })
	way.truth()
	if rep := two.Pass(ctx); took(rep, rec1.Bundle) || len(rep.Missed) != 0 || slices.ContainsFunc(way.questions(), func(q askedCopy) bool { return q.Name == rec1.Bundle }) {
		t.Errorf("a bundle the run kept, its file closed to reading: taken %v, missed %v", rep.Taken, rep.Missed)
	}
	must(t, os.Chmod(filepath.Join(copyTwo, rec1.Bundle), 0o600))

	// A record of the sentinel's whose parent is not the generation before
	// — a chain its key and chip forked —: the run that ends at the newest
	// begins with it, and the bundles named are of that run.
	two, copyTwo = fresh()
	raw0, err := os.ReadFile(filepath.Join(outbox, sentinel.RecordName(0)))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(copyTwo, sentinel.RecordName(0)), raw0, 0o600))
	forked := rec1
	forked.ParentBundleSHA256 = strings.Repeat("ab", 32)
	forked.Signature, forked.Attestation, forked.Alg = nil, nil, ""
	forked, err = sentinel.AttestRecord(forked, r.servers[0].watch, tee.ProviderSimulated)
	must(t, err)
	forked, err = sentinel.SignRecord(forked, r.servers[0].key)
	must(t, err)
	rawForked, err := json.Marshal(forked)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(copyTwo, sentinel.RecordName(1)), rawForked, 0o600))
	forkRep := two.Pass(ctx)
	if slices.ContainsFunc(way.questions(), func(q askedCopy) bool { return q.Name == gen0.Bundle || q.Name == sentinel.RecordName(1) }) {
		t.Errorf("past a fork the copy asked for %v; taken %v, refused %v", way.questions(), forkRep.Taken, forkRep.Refused)
	}

	// A copy that takes nothing written: what came is refused — a newer
	// heartbeat than the one it holds, the records —, and no bundle is
	// begun.
	two, copyTwo = fresh()
	raw, err = os.ReadFile(filepath.Join(outbox, sentinel.HeartbeatFile))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(copyTwo, sentinel.HeartbeatFile), raw, 0o600))
	for deadline := time.Now().Add(10 * time.Second); ; {
		now, err := os.ReadFile(filepath.Join(outbox, sentinel.HeartbeatFile))
		must(t, err)
		if !bytes.Equal(now, raw) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the primary's sentinel said no newer heartbeat")
		}
		time.Sleep(10 * time.Millisecond)
	}
	must(t, os.Chmod(copyTwo, 0o500))
	t.Cleanup(func() { _ = os.Chmod(copyTwo, 0o700) })
	rep = two.Pass(ctx)
	for _, name := range []string{sentinel.HeartbeatFile, sentinel.RecordName(1)} {
		if !slices.ContainsFunc(rep.Refused, func(s string) bool { return strings.Contains(s, name+" from fleet server 1") }) {
			t.Errorf("into a copy that takes nothing written %s was not refused: refused %v", name, rep.Refused)
		}
	}
	if len(rep.Taken) != 0 {
		t.Errorf("a copy that takes nothing written: taken %v", rep.Taken)
	}
	if slices.ContainsFunc(way.questions(), func(q askedCopy) bool { return strings.HasSuffix(q.Name, ".genome") }) {
		t.Error("a bundle was asked for into a copy that holds no record")
	}
	// The records held, and the copy closed to writing again: the bundle
	// is not begun, and that is said.
	must(t, os.Chmod(copyTwo, 0o700))
	two, copyTwo = fresh()
	for _, name := range []string{sentinel.HeartbeatFile, sentinel.RecordName(0), sentinel.RecordName(1), sentinel.SharesName(0), sentinel.SharesName(1)} {
		raw, err := os.ReadFile(filepath.Join(outbox, name))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(copyTwo, name), raw, 0o600))
	}
	must(t, os.Chmod(copyTwo, 0o500))
	rep = two.Pass(ctx)
	if !slices.ContainsFunc(rep.Missed, func(s string) bool { return strings.Contains(s, rec1.Bundle+": ") }) || took(rep, rec1.Bundle) {
		t.Errorf("a bundle into a copy closed to writing: taken %v, missed %v", rep.Taken, rep.Missed)
	}
	must(t, os.Chmod(copyTwo, 0o700))
}

// kmsAbsent is what a server answers of a file it does not hold.
func kmsAbsent() error { return fmt.Errorf("asked: %w", kms.ErrCopyAbsent) }

// The chain a holder copies is the policy's: the server's sentinel key,
// the turn under this policy, the reports held to that sentinel's chip as
// the policy pins it, the policy's retention, and the servers asked —
// that server first, then the others by their indices.
func TestPolicy_CopyChain(t *testing.T) {
	r := newRing(t)
	ch, err := r.pol.CopyChain(2, 5, simulatedAnchor)
	must(t, err)
	if ch.Server != 2 || !bytes.Equal(ch.Key.Bytes, r.servers[1].key.Public().Bytes) || ch.Of != r.pol.RingChain(5) ||
		ch.Retention != r.pol.Retention() || ch.Dir != "" || ch.Bundles {
		t.Fatalf("the chain of fleet server 2 in turn 5: %+v", ch)
	}
	var order []uint32
	for _, s := range ch.Sources {
		order = append(order, s.Server)
		if s.Endpoint != r.pol.Fleet.Servers[s.Server-1].Endpoint {
			t.Errorf("fleet server %d is asked at %s", s.Server, s.Endpoint)
		}
	}
	if !slices.Equal(order, []uint32{2, 1, 3}) {
		t.Errorf("the servers asked, in order: %v", order)
	}
	for name, tc := range map[string]struct {
		a    copies.Attestable
		want string
	}{
		"its sentinel's chip":        {attestsAs{m: r.servers[1].watch.Measurement()}, ""},
		"its machine":                {attestsAs{m: r.servers[1].chip.Measurement()}, "pins fleet server 2's sentinel at"},
		"another server's sentinel":  {attestsAs{m: r.servers[2].watch.Measurement()}, "pins fleet server 2's sentinel at"},
		"a report that verifies not": {attestsAs{err: fmt.Errorf("no report")}, "no report"},
	} {
		err := ch.Held(tc.a)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("a report of %s: %v; want %q", name, err, tc.want)
		}
	}
	if _, err := r.pol.CopyChain(4, 0, simulatedAnchor); err == nil || !strings.Contains(err.Error(), "names no fleet server of index 4") {
		t.Errorf("the chain of a server the fleet has not: %v", err)
	}
	if _, err := r.pol.CopyChain(2, 0, func(tee.Provider) *tee.VerifierSpec { return nil }); err == nil {
		t.Error("the chain of a server whose chip no anchor verifies is made")
	}
}

// attestsAs is a report that attests a measurement, or does not verify.
type attestsAs struct {
	m   tee.Measurement
	err error
}

func (a attestsAs) Attested(tee.Verifier) (tee.Measurement, error) { return a.m, a.err }

// Of a chain of a later turn a holder asks its server alone, while that
// server gives it. The chain begins with the generation after the one
// restored in that turn, as the custodians' words beside its shares say:
// what is before stands in the chain of the turn before, no server has it
// in this one, and nobody is asked for it — not the primary that is gone,
// whose answer every pass would wait for —, by a holder started again
// neither.
func TestCopies_AChainOfALaterTurnIsAskedOfItsServerAlone(t *testing.T) {
	r, ks := handsAtWork(t)
	ctx := context.Background()
	chain := r.chainOf(1, 0)
	last := chain[len(chain)-1]
	r.tendAll(ks)
	done := make(chan executorRun, 3)
	for i := 1; i <= 3; i++ {
		r.watching(i, "state=watching", done)
	}
	r.goes.Store(2)
	r.receives(2, 0, 1)
	r.givesWords(0, &keeperWords{keepers: map[string]*Keeper{}})
	r.pass(time.Duration(r.pol.Triggers.HeartbeatTimeoutSeconds) * time.Second)
	runs := r.restoredBy(done, 3, last)
	first, next := r.goesOn(2, 0, 1, 2, 3)
	r.moveDone(runs, last, first)
	r.tendAll(next)
	r.wordsTaken(2, 1, next)
	writeModel(t, r.modelOf(2), "more weights trained in turn 1", 1.5, -2)
	r.settled(2, 1)
	outbox := r.chainOf(2, 1)
	if first.Generation != last.Generation+1 || len(outbox) < 2 {
		t.Fatalf("the chain of turn 1 begins with generation %d after %d, and has %d", first.Generation, last.Generation, len(outbox))
	}
	for _, holder := range []string{"custodian-1", "server-3"} {
		ch := r.chainFor(holder, 2, 1)
		for _, held := range []string{"nothing", "all of it, started again"} {
			if held == "nothing" {
				ch.Dir = t.TempDir()
			}
			way := r.lyingWay()
			c := r.copierOf(holder, way, ch)
			for range 2 {
				if rep := c.Pass(ctx); len(rep.Refused) != 0 || len(rep.Missed) != 0 {
					t.Fatalf("%s, holding %s: refused %v, missed %v", holder, held, rep.Refused, rep.Missed)
				}
			}
			copied, rejected, err := sentinel.ReadChain(ch.Dir, r.servers[1].key.Public())
			must(t, err)
			if len(copied) != len(outbox) || len(rejected) != 0 || copied[0].Generation != first.Generation {
				t.Fatalf("%s, holding %s: its copy has %d records, rejected %v; the outbox has %d", holder, held, len(copied), rejected, len(outbox))
			}
			for _, q := range way.questions() {
				if q.Server != 2 || q.Name == sentinel.RecordName(last.Generation) {
					t.Errorf("%s, holding %s, asked fleet server %d for %s", holder, held, q.Server, q.Name)
				}
			}
		}
	}
}

// Below the sentinel's last word, a record no server gives ends the walk
// of a pass: what is below it is taken once the gap is filled, at a later
// pass. Of the last word itself the servers may be behind, and what is
// below it is taken meanwhile.
func TestCopies_TheWalkEndsBelowWhatNoServerGives(t *testing.T) {
	r := newRing(t)
	r.ownCopies = true
	ctx := context.Background()
	_, _, _, _ = r.atWork()
	for g := uint64(1); g <= 2; g++ {
		writeModel(t, r.state, fmt.Sprintf("weights v%d", g+1), 1.5, float32(g))
		r.sealed(1, 0, g)
	}
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	way := r.lyingWay()
	asked := func(name string) bool {
		return slices.ContainsFunc(way.questions(), func(q askedCopy) bool { return q.Name == name })
	}
	one := r.copierOf("custodian-1", way, r.chainFor("custodian-1", 1, 0))
	for _, s := range []uint32{1, 2, 3} {
		way.fail(s, sentinel.RecordName(1), kmsAbsent())
	}
	rep := one.Pass(ctx)
	if !took(rep, sentinel.RecordName(2)) || took(rep, sentinel.RecordName(1)) || asked(sentinel.RecordName(0)) {
		t.Fatalf("with generation 1 at no server: taken %v, asked %v", rep.Taken, way.questions())
	}
	way.truth()
	rep = one.Pass(ctx)
	if !took(rep, sentinel.RecordName(1)) || !took(rep, sentinel.RecordName(0)) || took(rep, sentinel.RecordName(2)) {
		t.Fatalf("once the gap is filled: taken %v", rep.Taken)
	}
	// The servers behind on the last word: what is below it is taken.
	two := r.copierOf("custodian-2", way, r.chainFor("custodian-2", 1, 0))
	for _, s := range []uint32{1, 2, 3} {
		way.fail(s, sentinel.RecordName(2), kmsAbsent())
	}
	rep = two.Pass(ctx)
	if took(rep, sentinel.RecordName(2)) || !took(rep, sentinel.RecordName(1)) || !took(rep, sentinel.RecordName(0)) {
		t.Fatalf("with the last word's record at no server: taken %v", rep.Taken)
	}
}

// A server that gave no answer is asked after the others, until it answers
// again. The first a holder asks for a file is the server whose sentinel
// sealed the chain, and that is the one that is gone after a failure: a
// server whose copy is behind then takes the whole chain from another, and
// waits for the one that is gone once, not once for every file. None is
// given up: each is asked again, the later the longer it was waited for, and
// the first in its place again once it has answered.
func TestCopies_AServerThatIsGoneIsAskedOnce(t *testing.T) {
	r := newRing(t)
	r.ownCopies = true
	ctx := context.Background()
	_, _, _, gen0 := r.atWork()
	writeModel(t, r.state, "weights v2", 1.5, -2)
	gen1 := r.sealed(1, 0, 1)
	for s := uint32(1); s <= 3; s++ {
		r.receives(s, 0, 1)
	}
	three := r.copierOf("server-3", r.custodians[0].transport, r.chainFor("server-3", 1, 0))
	if rep := three.Pass(ctx); !took(rep, gen0.Bundle) || !took(rep, gen1.Bundle) {
		t.Fatalf("fleet server 3 took %v, missed %v", rep.Taken, rep.Missed)
	}

	first, other := r.pol.Fleet.Servers[0].Endpoint, r.pol.Fleet.Servers[2].Endpoint
	way := &goneServers{Opener: r.custodians[0].transport, gone: map[string]bool{first: true}, asked: map[string]int{}}
	two := r.copierOf("server-2", way, r.chainFor("server-2", 1, 0))
	rep := two.Pass(ctx)
	for _, name := range []string{sentinel.HeartbeatFile, sentinel.RecordName(0), sentinel.SharesName(0), gen0.Bundle, sentinel.RecordName(1), sentinel.SharesName(1), gen1.Bundle} {
		if !took(rep, name) {
			t.Errorf("with fleet server 1 gone, the pass took %v, and not %s; missed %v", rep.Taken, name, rep.Missed)
		}
	}
	if way.asked[first] != 1 {
		t.Errorf("fleet server 1, which is gone, was asked %d times in one pass", way.asked[first])
	}

	// It is back, with a new generation that no other holds yet: it is asked
	// for it, and nobody else is.
	way.gone[first] = false
	clear(way.asked)
	writeModel(t, r.state, "weights v3", 2.5, -3)
	gen2 := r.sealed(1, 0, 2)
	if rep = two.Pass(ctx); !took(rep, sentinel.HeartbeatFile) || !took(rep, gen2.Bundle) || way.asked[other] != 0 {
		t.Errorf("fleet server 1 back, the pass took %v, missed %v, and asked fleet server 3 %d times", rep.Taken, rep.Missed, way.asked[other])
	}

	// Both are gone, and what is new waits; the one that holds it is asked
	// again at a later pass, and gives it.
	writeModel(t, r.state, "weights v4", 3.5, -4)
	gen3 := r.sealed(1, 0, 3)
	if rep = three.Pass(ctx); !took(rep, gen3.Bundle) {
		t.Fatalf("fleet server 3 took %v, missed %v", rep.Taken, rep.Missed)
	}
	way.gone[first], way.gone[other] = true, true
	if rep = two.Pass(ctx); len(rep.Taken) != 0 {
		t.Errorf("with both servers gone, the pass took %v", rep.Taken)
	}
	way.gone[other] = false
	for end := time.Now().Add(10 * time.Second); !took(rep, sentinel.HeartbeatFile) || !took(rep, gen3.Bundle); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("fleet server 3 back, the passes took %v, and the last missed %v", rep.Taken, rep.Missed)
		}
		next := two.Pass(ctx)
		next.Taken = slices.Concat(rep.Taken, next.Taken)
		rep = next
	}
}
