// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/compute/returnpath/server"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// asReserve makes a machine of the policy's reserve this authority as it
// is, in the place named: its escrow key, the key it signs under, and the
// simulated TEE it attests with.
func (f *failoverFixture) asReserve(t *testing.T, place string) failover.Custodian {
	t.Helper()
	esc, err := escrow.ReadPrivate(f.cfg.CrossCloud.KeyEscrowPath)
	require.NoError(t, err)
	pub, err := escrow.PublicPEM(esc.PublicKey())
	require.NoError(t, err)
	mat, err := LoadMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	chip, ok := mat.Producer.(*tee.Simulated)
	require.True(t, ok)
	return failover.Custodian{
		SigningKeyID: string(mat.AuthoritySigningKeyID), SigningPublicKey: mat.AuthoritySigningPublicKey, EscrowPublicKeyPEM: string(pub),
		Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(chip.Measurement())}, AttestorPublicKey: chip.PublicKey(),
		Place: place,
	}
}

// wordAt is the word the custodian at addr answers with, decoded; false
// while it has none.
func wordAt(t *testing.T, addr string) (sentinel.Word, bool) {
	t.Helper()
	resp, err := http.Get("http://" + addr + sentinel.WordPath)
	if err != nil {
		return sentinel.Word{}, false
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		return sentinel.Word{}, false
	}
	var w sentinel.Word
	require.NoError(t, json.Unmarshal(raw, &w))
	return w, true
}

// askedAt is a custodian's endpoint that answers nothing, and keeps what
// it was asked: the method and path of each request.
type askedAt struct {
	mu    sync.Mutex
	asked []string
}

func (a *askedAt) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.asked = append(a.asked, r.Method+" "+r.URL.Path)
	a.mu.Unlock()
	http.Error(w, "not now", http.StatusServiceUnavailable)
}

// all is what the endpoint was asked, in order.
func (a *askedAt) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.asked)
}

// questionsAsked keeps the questions the machines of a policy ask each
// other at the endpoints the policy gives, in the order they came: who
// asked whom, about what — whether it is there, whether it holds a
// custodian lost, or for a key —, when each was first asked; and those the
// machine asked answered with 200. A question that was refused, or that the
// machine could not take, was asked and was not answered.
type questionsAsked struct {
	mu       sync.Mutex
	asked    []string
	first    map[string]time.Time
	answered []string
}

// relay stands at the endpoint the policy gives the machine to, and passes
// what that machine is asked to its own listener, keeping each question
// and whether it was answered.
func (qs *questionsAsked) relay(t *testing.T, to, listening string) string {
	t.Helper()
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: listening})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked := ""
		if r.Method == http.MethodPost && (r.URL.Path == hearing.QuestionPath || r.URL.Path == failover.OfferPath) {
			raw, err := io.ReadAll(io.LimitReader(r.Body, statement.MaxBytes+1))
			if err == nil {
				if q, err := statement.PeekQuestion(raw); err == nil {
					asked = q.From + " " + q.About + " " + to
					qs.mu.Lock()
					qs.asked = append(qs.asked, asked)
					if _, ok := qs.first[asked]; !ok {
						if qs.first == nil {
							qs.first = map[string]time.Time{}
						}
						qs.first[asked] = time.Now()
					}
					qs.mu.Unlock()
				}
			}
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
		}
		got := &statusOf{ResponseWriter: w, status: http.StatusOK}
		proxy.ServeHTTP(got, r)
		if asked != "" && got.status == http.StatusOK {
			qs.mu.Lock()
			qs.answered = append(qs.answered, asked)
			qs.mu.Unlock()
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// all is what was asked, in order.
func (qs *questionsAsked) all() []string {
	qs.mu.Lock()
	defer qs.mu.Unlock()
	return slices.Clone(qs.asked)
}

// answers is what was asked and answered with 200, in order.
func (qs *questionsAsked) answers() []string {
	qs.mu.Lock()
	defer qs.mu.Unlock()
	return slices.Clone(qs.answered)
}

// firstAsked is when the last of these questions was first asked.
func (qs *questionsAsked) firstAsked(questions ...string) time.Time {
	qs.mu.Lock()
	defer qs.mu.Unlock()
	var at time.Time
	for _, q := range questions {
		if first := qs.first[q]; first.After(at) {
			at = first
		}
	}
	return at
}

// statusOf passes a response on and keeps its status.
type statusOf struct {
	http.ResponseWriter
	status int
}

func (s *statusOf) WriteHeader(status int) {
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusOf) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// replacementLostSeconds is how long a custodian goes unanswered before
// the others hold it lost, in the tests of a replacement. The protocol
// takes it to be much longer than a replacement takes to stand for every
// member of the new set (ADR 0042, "What a silence is"): while it stands
// for some and not yet for others, those still behind refuse the machine
// that came in, and it counts that as their silence — and these tests hold
// that nobody is held lost but the machine that is. Under the race
// detector a replacement stands slower: on GitHub's runner the second
// replacement of TestFailoverCmd_TheHostsReplaceASecondLostCustodian
// stood for its three members 36.2 s apart (run 46267906806,
// 2026-11-29), past the 20 s these tests gave it, and the machine that came
// in held the last of them lost until the replacement stood for it too.
// Under the race detector it is 90 s, two and a half times that.
func replacementLostSeconds() int64 {
	if raceDetector {
		return 90
	}
	return 20
}

// heardOf is what a host's audit log holds of its hearing of the others,
// once the host is stopped: each holding of a custodian lost and each end
// of one, by kind, the custodian and the ground.
func heardOf(t *testing.T, f *failoverFixture) []string {
	t.Helper()
	xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	defer func() { _ = xcc.Close() }()
	out := []string{}
	for _, e := range audittest.Events(t, xcc.AuditChain) {
		if e.Kind != audit_event.KindCustodianLost && e.Kind != audit_event.KindCustodianHeard {
			continue
		}
		var p struct {
			SubjectKey string `json:"subject_key"`
			Ground     string `json:"ground"`
		}
		require.NoError(t, json.Unmarshal(e.Payload, &p))
		out = append(out, string(e.Kind)+" "+p.SubjectKey+" "+p.Ground)
	}
	return out
}

// hostsOf are n hosts of `sagvd failover` under one operator — its policy
// and its stop list trusted by each —, each signing under a key of its own
// by the ID authority-<i+1> and keeping the re-dealings of its set, with
// the addresses their listeners take.
func hostsOf(t *testing.T, n int) ([]*failoverFixture, []string) {
	t.Helper()
	fs, addrs := make([]*failoverFixture, n), make([]string, n)
	for i := range fs {
		fs[i] = newFailoverFixture(t)
		addrs[i] = fs[i].asCustodianHost(t)
		fs[i].cfg.CrossCloud.Custody.RedealingsDir = filepath.Join(fs[i].dir, "re-dealings")
		fs[i].cfg.Keys.AuthoritySigning.KeyID = fmt.Sprintf("authority-%d", i+1)
		fs[i].write(t, "sagvd.json")
	}
	operator := fs[0].operator
	for _, f := range fs {
		f.operator = operator
		require.NoError(t, os.WriteFile(f.cfg.CrossCloud.OperatorStop.PublicKeyPath, operator.Public().Bytes, 0o644))
		writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, operator, revocation.List{Serial: 1})
		f.write(t, "sagvd.json")
	}
	return fs, addrs
}

// runHosts runs the command on each host, on its own configuration and the
// one outbox. stops[i] stops host i, once; each is stopped when the test is
// over.
func runHosts(t *testing.T, fs []*failoverFixture, policy, outbox string) []func() {
	t.Helper()
	stops := make([]func(), len(fs))
	for i, f := range fs {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", outbox, "-poll", "20ms",
				"-ask-standby-every", "20ms", "-report", filepath.Join(f.dir, "report.json")})
			done <- err
		}()
		stopped := false
		stops[i] = func() {
			if !stopped {
				stopped = true
				cancel()
				require.NoError(t, <-done, "host %d", i+1)
			}
		}
		t.Cleanup(stops[i])
	}
	return stops
}

// sentinelOf is the primary's sentinel, dealing by the custodians' words
// and following the set in force by the lineage a custodian gives: it seals
// generation 0 of the state it returns, and seals what is written there.
// Whoever reads the canary it returns is an intruder.
func sentinelOf(t *testing.T, pol failover.Policy, f *failoverFixture, outbox string) (state string, gen0 sentinel.SealRecord, canary string) {
	t.Helper()
	machines, err := pol.MachineVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	custody, err := pol.SentinelCustody(machines)
	require.NoError(t, err)
	// Each asking has the time the product gives one: how its set came to be a
	// custodian reads back from what it keeps, the longer the more often the
	// set changed.
	custody.Ask, custody.AskEvery, custody.Lineage = sentinel.HTTPWords{}, 10*time.Millisecond, sentinel.HTTPLineage{}
	state = modelState(t, "weights v1")
	gen0, canary = sealing(t, sentinel.Config{Source: stateDir{state}, Outbox: outbox, Key: f.sentinel, Custody: custody}, 0)
	return state, gen0, canary
}

// heldAt waits for the custodian at each address to hold a generation by
// the sharing its record names.
func heldAt(t *testing.T, addrs []string, rec sentinel.SealRecord, msg string) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, addr := range addrs {
			if w, ok := wordAt(t, addr); !ok || holds(w, rec.Generation) != rec.Custody.Commitments.ID() {
				return false
			}
		}
		return true
	}, 120*time.Second, 50*time.Millisecond, msg)
}

// replacedAt waits for a re-dealing to stand for the machine at each
// address, by its word, with each generation named held by all of them in
// one sharing the re-dealing made: another than the one they held it by
// before. It returns those sharings.
func replacedAt(t *testing.T, addrs []string, r statement.Redealing, before map[uint64]string) map[uint64]string {
	t.Helper()
	var anew map[uint64]string
	// The loss is held first — a custodian is held lost after the policy's
	// time (replacementLostSeconds) —, then the re-dealing stands for every
	// member: the wait is the one, and two minutes more.
	require.Eventually(t, func() bool {
		anew = map[uint64]string{}
		for _, addr := range addrs {
			w, ok := wordAt(t, addr)
			if !ok || w.InForce != r.ID() {
				return false
			}
			for g, was := range before {
				sharing := holds(w, g)
				if sharing == "" || sharing == was || (anew[g] != "" && sharing != anew[g]) {
					return false
				}
				anew[g] = sharing
			}
		}
		return true
	}, time.Duration(replacementLostSeconds())*time.Second+120*time.Second, 100*time.Millisecond, "the re-dealing %.12s never stood for the machines at %v, with every generation in force in a sharing it made", r.ID(), addrs)
	return anew
}

// followed waits for the sentinel's heartbeat to say that it deals to the
// set a re-dealing left.
func followed(t *testing.T, f *failoverFixture, outbox string, r statement.Redealing) {
	t.Helper()
	require.Eventually(t, func() bool {
		h, _, err := sentinel.ReadHeartbeat(outbox, f.sentinel.Public())
		return err == nil && h.Custody != nil && h.Custody.InForce == r.ID()
	}, 60*time.Second, 50*time.Millisecond, "the sentinel never came to deal to the set the re-dealing %.12s left", r.ID())
}

// sealedTo has the sentinel seal generation g of what is written, and holds
// it to the set a re-dealing left (stays).
func sealedTo(t *testing.T, f *failoverFixture, state, outbox string, g uint64, weights string, r statement.Redealing, addrs []string) sentinel.SealRecord {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(state, "adapter.safetensors"), []byte(weights), 0o644))
	rec := recordAt(t, f, outbox, g)
	if g > 0 {
		require.NotEqual(t, recordAt(t, f, outbox, g-1).PayloadSHA256, rec.PayloadSHA256, "generation %d is the state of generation %d, not what was written", g, g-1)
	}
	stays(t, rec, r, addrs)
	return rec
}

// sealedAnewTo waits for the sentinel to seal the state of generation was
// anew, as generation g, for the set a re-dealing left — as it does once it
// deals to that set with the state unchanged (ADR 0042, decision 8) —, and
// holds it to that set (stays).
func sealedAnewTo(t *testing.T, f *failoverFixture, outbox string, g uint64, was sentinel.SealRecord, r statement.Redealing, addrs []string) sentinel.SealRecord {
	t.Helper()
	rec := recordAt(t, f, outbox, g)
	require.Equal(t, was.PayloadSHA256, rec.PayloadSHA256, "generation %d, the first dealt to the set the re-dealing left, is not the state of generation %d sealed anew", g, was.Generation)
	stays(t, rec, r, addrs)
	return rec
}

// recordAt waits for the sentinel's record of generation g.
func recordAt(t *testing.T, f *failoverFixture, outbox string, g uint64) sentinel.SealRecord {
	t.Helper()
	var rec sentinel.SealRecord
	require.Eventually(t, func() bool {
		var err error
		rec, _, err = sentinel.ReadRecord(outbox, g, f.sentinel.Public())
		return err == nil
	}, 60*time.Second, 50*time.Millisecond, "the sentinel never sealed generation %d", g)
	return rec
}

// stays holds a generation to the set a re-dealing left: its record names
// that set, every machine of it holds the generation by the sentinel's
// sharing, and still does seconds on, while the rounds go on.
func stays(t *testing.T, rec sentinel.SealRecord, r statement.Redealing, addrs []string) {
	t.Helper()
	g := rec.Generation
	require.NotNil(t, rec.Custody)
	require.Equal(t, r.ID(), rec.Custody.InForce, "the sentinel dealt generation %d to another set than the one the re-dealing left", g)
	heldAt(t, addrs, rec, fmt.Sprintf("a machine of the set the re-dealing left never held generation %d by the sentinel's sharing", g))
	for until := time.Now().Add(6 * time.Second); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
		for _, addr := range addrs {
			w, ok := wordAt(t, addr)
			require.True(t, ok, "the custodian at %s gave no word", addr)
			require.Equal(t, rec.Custody.Commitments.ID(), holds(w, g), "the custodian at %s holds generation %d by another sharing than the sentinel dealt: a re-dealing dealt it anew", addr, g)
		}
	}
}

// lineageAt holds the lineage the machine at each address gives to the
// re-dealings named, in their order.
func lineageAt(t *testing.T, addrs []string, rs ...statement.Redealing) {
	t.Helper()
	for _, addr := range addrs {
		raw := got(t, "http://"+addr+sentinel.LineagePath, http.StatusOK)
		var l replace.Lineage
		require.NoError(t, json.Unmarshal(raw, &l))
		require.Len(t, l.Steps, len(rs), "the lineage %s gives", addr)
		for i, r := range rs {
			require.Equal(t, r.ID(), l.Steps[i].Redealing.ID(), "the lineage %s gives, step %d", addr, i+1)
		}
	}
}

// handshakesAt is a standby that keeps the handshake requests the
// custodians bring it and answers none of them: each is refused at once,
// and so is everything else asked of it.
type handshakesAt struct {
	mu   sync.Mutex
	seen []cchr.CrossCloudHandshakeRequest
}

func (h *handshakesAt) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == "/v1/crosscloud/handshake" {
		var req cchr.CrossCloudHandshakeRequest
		if raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<20)); err == nil && json.Unmarshal(raw, &req) == nil {
			h.mu.Lock()
			h.seen = append(h.seen, req)
			h.mu.Unlock()
		}
	}
	http.Error(w, "not now", http.StatusServiceUnavailable)
}

// of is the last handshake request signed under kid; false while none came.
func (h *handshakesAt) of(kid string) (cchr.CrossCloudHandshakeRequest, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.seen) - 1; i >= 0; i-- {
		if string(h.seen[i].SigningKeyID) == kid {
			return h.seen[i], true
		}
	}
	return cchr.CrossCloudHandshakeRequest{}, false
}

// signersOf resolves the signing key of every machine a policy names, a
// custodian or a machine of its reserve.
func signersOf(t *testing.T, pol failover.Policy) keys.Resolver {
	t.Helper()
	vks := map[ids.KeyID]keys.VerifyingKey{}
	for _, m := range append(slices.Clone(pol.Custody.Custodians), pol.Custody.Reserve...) {
		k := m.SigningKey()
		vks[ids.KeyID(m.SigningKeyID)] = keys.VerifyingKey{KeyID: ids.KeyID(m.SigningKeyID), Purpose: keys.PurposeSigningAuthority, Suite: k.Suite, PublicKey: k.Bytes}
	}
	return server.NewPublicKeyResolver(vks)
}

// holds says of a word what sharing of a generation it names held: "" for
// none.
func holds(w sentinel.Word, generation uint64) string {
	i := slices.IndexFunc(w.Held, func(h sentinel.HeldShare) bool { return h.Generation == generation })
	if i < 0 {
		return ""
	}
	return w.Held[i].Sharing
}

// The plan's step 11, by the programs themselves: four `sagvd failover`
// hosts — three custodians and a machine of the reserve — and the
// primary's sentinel, over HTTP at the endpoints the policy gives (three
// of them relays that keep what each is asked), one operator's policy and
// stop list trusted by each. The sentinel deals generation 0 to the three
// custodians. Custodian 3 is lost: custodians 1 and 2 each hold it lost,
// decide with the other that it is — each only until it has opened its
// replacement —, and open its replacement by the machine of the reserve;
// that machine, asked in, takes the place the replacement gives it, and
// the three carry it out by their rounds: the replacement stands, and
// generation 0 is held by all three in the sharing it made. The sentinel,
// told of it by a custodian's word, takes the lineage and comes to deal to
// the set the replacement left: generation 1 goes to that set, the machine
// that came in holds it too, and all three hold it by the sentinel's
// sharing still while the rounds go on.
func TestFailoverCmd_TheHostsReplaceALostCustodianByThemselves(t *testing.T) {
	fs, addrs := hostsOf(t, 4)
	mine := []func(c *failover.Custody){fs[0].mine(t, 1), fs[1].mine(t, 2), fs[2].mine(t, 3)}
	spare := fs[3].asReserve(t, "site-4")
	// The endpoints of custodians 1 and 2 and of the machine of the reserve
	// are relays to their listeners, that keep what each is asked.
	var asked questionsAsked
	policy := fs[0].custodyPolicyWith(t, "failover-quorum.json", func(c *failover.Custody) {
		for i, m := range mine {
			m(c)
			c.Custodians[i].Endpoint = "http://" + addrs[i]
		}
		c.Custodians[0].Endpoint = asked.relay(t, "authority-1", addrs[0])
		c.Custodians[1].Endpoint = asked.relay(t, "authority-2", addrs[1])
		spare.Endpoint = asked.relay(t, "authority-4", addrs[3])
		c.Reserve = []failover.Custodian{spare}
		// A custodian is held lost after much longer than a replacement takes
		// to stand for every member of the new set, as the protocol takes it to
		// be (replacementLostSeconds).
		c.LostSeconds = replacementLostSeconds()
	})
	pol := fs[0].readPolicy(t, policy)
	outbox := fs[0].outbox
	stops := runHosts(t, fs, policy, outbox)
	for _, addr := range addrs[:3] {
		ask(t, http.DefaultClient, "http://"+addr)
	}
	state, gen0, _ := sentinelOf(t, pol, fs[0], outbox)
	heldAt(t, addrs[:3], gen0, "the three custodians never held generation 0")

	// Custodian 3 is lost. The replacement the two that stay come to is the
	// one by the first machine of the reserve, to place 3.
	stops[2]()
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	set := []string{addrs[0], addrs[1], addrs[3]}
	replacedAt(t, set, r, map[uint64]string{0: gen0.Custody.Commitments.ID()})

	// A custodian that stays decides the lost one lost only until it has
	// opened its replacement; from then on its rounds carry it, and it asks
	// nobody again whether the lost one is lost: its last such question
	// comes before its last question for a key.
	questions := asked.all()
	for _, stays := range []string{"authority-1", "authority-2"} {
		lastLost, lastOffer := -1, -1
		for i, q := range questions {
			switch {
			case strings.HasPrefix(q, stays+" "+statement.AboutLost+" "):
				lastLost = i
			case strings.HasPrefix(q, stays+" "+statement.AboutOffer+" "):
				lastOffer = i
			}
		}
		require.GreaterOrEqual(t, lastLost, 0, "%s asked nobody whether custodian 3 is lost", stays)
		require.Less(t, lastLost, lastOffer, "%s asked whether custodian 3 is lost after it opened its replacement:\n%s", stays, strings.Join(questions, "\n"))
	}

	// How the set came to be, as each of the three gives it: one
	// replacement, to the set it left.
	lineageAt(t, set, r)

	// The sentinel learns the set from a custodian's word, takes the lineage,
	// and says in its heartbeat that it deals to the set the replacement
	// left. (A generation sealed before that goes to the set as it was, and
	// the replacement deals it anew: the protocol has that too.) It seals the
	// state anew for that set, and the next generation goes there too: the
	// machine that came in, in place 3, holds each by the sentinel's sharing
	// as the two that stay do, and so it stays while the rounds of the
	// replacement go on.
	followed(t, fs[0], outbox, r)
	sealedAnewTo(t, fs[0], outbox, 1, gen0, r, set)
	sealedTo(t, fs[0], state, outbox, 2, "weights v2", r, set)

	// The custodians hear the set in force: the machine that came in asks
	// the two that stay whether they are there, and they ask it.
	pairs := [][2]string{{"authority-4", "authority-1"}, {"authority-4", "authority-2"}, {"authority-1", "authority-4"}, {"authority-2", "authority-4"}}
	questions = asked.all()
	for _, pair := range pairs {
		require.Contains(t, questions, pair[0]+" "+statement.AboutHere+" "+pair[1], "%s never asked %s whether it is there", pair[0], pair[1])
	}
	// And each answers the other: a question of a member of the set in
	// force goes to the hearing of that set, and each member's report
	// verifies as the policy names it, the machine of the reserve's too. A
	// question refused would count as silence only after the policy's time,
	// which is longer than this test.
	unanswered := func() (out []string) {
		answers := asked.answers()
		for _, pair := range pairs {
			if q := pair[0] + " " + statement.AboutHere + " " + pair[1]; !slices.Contains(answers, q) {
				out = append(out, q)
			}
		}
		return out
	}
	for deadline := time.Now().Add(30 * time.Second); len(unanswered()) > 0 && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	require.Empty(t, unanswered(), "questions of the set in force that were never answered")
	// And each takes the other's answer: one whose report does not verify
	// as the policy names its machine is silence, and that only the
	// policy's time shows. The two that stay ask the machine that came in
	// for that long, and two rounds more, before the hosts are stopped.
	lostAfter := pol.Custody.LostAfter()
	since := asked.firstAsked("authority-1 "+statement.AboutHere+" authority-4", "authority-2 "+statement.AboutHere+" authority-4")
	time.Sleep(time.Until(since.Add(lostAfter + 2*lostAfter/6)))
	// And so their logs say: the two that stay held custodian 3 lost and
	// ended that as replaced; nobody else was held lost by anybody.
	for _, stop := range stops {
		stop()
	}
	for _, i := range []int{0, 1} {
		require.Equal(t, []string{"CUSTODIAN_LOST authority-3 silence", "CUSTODIAN_HEARD authority-3 replaced"}, heardOf(t, fs[i]), "what custodian %d holds of the others", i+1)
	}
	require.Empty(t, heardOf(t, fs[3]), "what the machine that came in holds of the others")
}

// The operator removes a custodian that answers (ADR 0042, decision 8).
// Four hosts — three custodians and a machine of the reserve — and the
// primary's sentinel, as in the replacement of a lost custodian; the
// sentinel deals generation 0 to the three custodians. Custodian 3 goes
// on answering, and the operator's next stop list removes it: custodians
// 1 and 2 each hold it lost on the removal — never on its silence —,
// decide with the other that it is, and open its replacement by the
// machine of the reserve, which stands, generation 0 held by the set it
// left in the sharing it made. Custodian 3 holds nobody lost on the
// removal of itself.
func TestFailoverCmd_TheHostsReplaceACustodianTheOperatorRemoves(t *testing.T) {
	fs, addrs := hostsOf(t, 4)
	mine := []func(c *failover.Custody){fs[0].mine(t, 1), fs[1].mine(t, 2), fs[2].mine(t, 3)}
	spare := fs[3].asReserve(t, "site-4")
	policy := fs[0].custodyPolicyWith(t, "failover-removed.json", func(c *failover.Custody) {
		for i, m := range mine {
			m(c)
			c.Custodians[i].Endpoint = "http://" + addrs[i]
		}
		spare.Endpoint = "http://" + addrs[3]
		c.Reserve = []failover.Custodian{spare}
		c.LostSeconds = replacementLostSeconds()
	})
	pol := fs[0].readPolicy(t, policy)
	outbox := fs[0].outbox
	stops := runHosts(t, fs, policy, outbox)
	for _, addr := range addrs[:3] {
		ask(t, http.DefaultClient, "http://"+addr)
	}
	_, gen0, _ := sentinelOf(t, pol, fs[0], outbox)
	heldAt(t, addrs[:3], gen0, "the three custodians never held generation 0")

	// The operator's next stop list removes custodian 3, which answers.
	removal := revocation.Removal{PolicySerial: pol.Serial, PolicySHA256: hex.EncodeToString(pol.Digest()), Place: 3, SigningKeyID: "authority-3"}
	for _, f := range fs {
		writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, revocation.List{Serial: 2, RemovedCustodians: []revocation.Removal{removal}})
	}
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	set := []string{addrs[0], addrs[1], addrs[3]}
	replacedAt(t, set, r, map[uint64]string{0: gen0.Custody.Commitments.ID()})
	lineageAt(t, set, r)

	for _, stop := range stops {
		stop()
	}
	for _, i := range []int{0, 1} {
		require.Equal(t, []string{"CUSTODIAN_LOST authority-3 operator", "CUSTODIAN_HEARD authority-3 replaced"}, heardOf(t, fs[i]), "what custodian %d holds of the others", i+1)
	}
	for _, held := range heardOf(t, fs[2]) {
		require.NotContains(t, held, " operator", "custodian 3 holds a custodian lost on the removal of itself")
	}
	require.Empty(t, heardOf(t, fs[3]), "what the machine that came in holds of the others")
}

// A machine of the reserve before a replacement brings it into the
// custodians' set (ADR 0042, decision 8). Its command arms as the policy's
// machine of the reserve, and answers at the endpoint the policy gives it.
// Until a replacement asks it in it has no word, takes no custodian's
// question whether it is there, and asks none of them anything. Custodian
// 1, dealing in the replacement of custodian 3 by it, asks it for a key:
// it offers one, in place 3, and from then on keeps shares in that place —
// its word says so. Stopped before the replacement stands for it, it ends
// as a custodian stopped ends: exit code 0, its report "stopped". Started
// again, it is in place 3 again before anybody asks it anything: it reads
// that from where it keeps the replacement. Under the next policy, which
// names it in the reserve again, it is in no place until a replacement under
// that policy asks it in.
func TestFailoverCmd_AMachineOfTheReserveBeforeItComesIn(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	f.cfg.CrossCloud.Custody.RedealingsDir = filepath.Join(f.dir, "re-dealings")
	f.write(t, "sagvd.json")
	spare := f.asReserve(t, "site-4")
	one := newNeighbour(t, 1)
	endpoints := []*askedAt{{}, {}, {}}
	policy := f.custodyPolicyWith(t, "failover-reserve-before.json", func(c *failover.Custody) {
		one.named(c, 1)
		for i, e := range endpoints {
			srv := httptest.NewServer(e)
			t.Cleanup(srv.Close)
			c.Custodians[i].Endpoint = srv.URL
		}
		spare.Endpoint = "http://" + addr
		c.Reserve = []failover.Custodian{spare}
		c.LostSeconds = 2
	})
	pol := f.readPolicy(t, policy)
	at := "http://" + addr
	report := filepath.Join(f.dir, "report.json")

	// start runs the command; the func it returns stops it, and gives the
	// exit code and the report it ended with.
	start := func() func() (int, failoverOutput) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		type result struct {
			code int
			err  error
		}
		done := make(chan result, 1)
		go func() {
			code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms", "-report", report})
			done <- result{code, err}
		}()
		var (
			once sync.Once
			r    result
		)
		end := func() { once.Do(func() { cancel(); r = <-done }) }
		t.Cleanup(end)
		return func() (int, failoverOutput) {
			t.Helper()
			end()
			require.NoError(t, r.err)
			raw, err := os.ReadFile(report)
			require.NoError(t, err)
			var out failoverOutput
			require.NoError(t, json.Unmarshal(raw, &out), string(raw))
			return r.code, out
		}
	}
	answers := func() {
		t.Helper()
		require.Eventually(t, func() bool {
			resp, err := http.Get(at + sentinel.WordPath)
			if err != nil {
				return false
			}
			_ = resp.Body.Close()
			return true
		}, 10*time.Second, 10*time.Millisecond, "the machine of the reserve never answered at the endpoint the policy gives it")
	}
	stop := start()
	answers()
	require.Contains(t, string(got(t, at+sentinel.WordPath, http.StatusNotFound)), "no word yet")
	resp, err := http.Post(at+hearing.QuestionPath, "application/json", strings.NewReader("{}"))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode, "a machine of the reserve takes a custodian's question whether it is there")
	// In twice the time a custodian goes silent before it is held lost — a
	// custodian asks the others six times in that time —, it asked nothing.
	time.Sleep(2 * pol.Custody.LostAfter())
	for i, e := range endpoints {
		require.Empty(t, e.all(), "custodian %d was asked something by a machine of the reserve that no replacement asked in", i+1)
	}

	// Custodian 1 deals in the replacement of another custodian by the first
	// machine of the reserve, and asks it for a key.
	askedInto := func(pol failover.Policy, place uint32) {
		t.Helper()
		r, err := pol.Replacement(pol.Set(), place, 1)
		require.NoError(t, err)
		q, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, From: "custodian-1",
			SigningKey: statement.KeyDigest(one.key.Public()), Place: 1, To: spare.SigningKeyID, About: statement.AboutOffer,
			Redealing: &r, Number: bytes.Repeat([]byte{3}, statement.NumberSize), At: time.Now().UTC()}, one.key.Public(), one.key.Sign)
		require.NoError(t, err)
		question, err := statement.EncodeQuestion(q)
		require.NoError(t, err)
		resp, err := http.Post(at+failover.OfferPath, "application/json", bytes.NewReader(question))
		require.NoError(t, err)
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s", raw)
		var offer struct {
			From      string `json:"from"`
			Place     uint32 `json:"place"`
			To        string `json:"to"`
			Redealing string `json:"redealing"`
		}
		require.NoError(t, json.Unmarshal(raw, &offer))
		require.Equal(t, spare.SigningKeyID, offer.From)
		require.Equal(t, place, offer.Place, "the machine of the reserve offers a key in the place the replacement gives it")
		require.Equal(t, "custodian-1", offer.To)
		require.Equal(t, r.ID(), offer.Redealing)
	}
	inPlace := func(pol failover.Policy, place uint32) {
		t.Helper()
		require.Eventually(t, func() bool {
			w, ok := wordAt(t, addr)
			return ok && w.PolicySerial == pol.Serial && w.Custodian == spare.SigningKeyID && w.Index == place && len(w.Held) == 0
		}, 10*time.Second, 20*time.Millisecond, "the machine of the reserve never kept shares in place %d under policy serial %d", place, pol.Serial)
	}
	askedInto(pol, 3)
	inPlace(pol, 3)
	for i, e := range endpoints {
		require.NotContains(t, e.all(), "POST "+hearing.QuestionPath, "custodian %d was asked whether it is there by a machine of the reserve", i+1)
	}

	code, out := stop()
	require.Equal(t, failoverExitRestored, code, "a machine of the reserve stopped before it is a custodian")
	require.Equal(t, "stopped", out.Status)
	require.Equal(t, pol.Serial, out.PolicySerial)

	stop = start()
	inPlace(pol, 3)
	code, out = stop()
	require.Equal(t, failoverExitRestored, code)
	require.Equal(t, "stopped", out.Status)

	// The replacement came to nothing, and the next policy names the machine
	// in the reserve again. What it keeps of that replacement gives it no place
	// under this policy: it is in none, until a replacement under this policy
	// asks it in — custodian 2's, to place 2.
	next := pol
	next.Schema, next.Signature, next.Serial = "", nil, pol.Serial+1
	next, err = failover.Sign(next, f.operator)
	require.NoError(t, err)
	signed, err := json.Marshal(next)
	require.NoError(t, err)
	policy = writeFile(t, f.dir, "failover-reserve-after.json", signed)
	stop = start()
	answers()
	require.Never(t, func() bool {
		_, ok := wordAt(t, addr)
		return ok
	}, time.Second, 20*time.Millisecond, "the machine of the reserve has a word under the next policy, and nothing under it asked it in")
	askedInto(next, 2)
	inPlace(next, 2)
	code, out = stop()
	require.Equal(t, failoverExitRestored, code)
	require.Equal(t, next.Serial, out.PolicySerial)
}

// The plan's step 11, a second loss after the first, by the programs: five
// `sagvd failover` hosts — three custodians and two machines of the
// reserve — and the primary's sentinel. Custodian 3 is lost and replaced by
// the first machine of the reserve; the sentinel comes to deal to that set,
// seals the state anew for it as generation 1, and deals it generation 2.
// Then custodian 1 is lost: custodian 2 and the machine that came in — the
// two of the set in force that remain — hold it lost, decide with each
// other that it is, and open its replacement by the second machine of the
// reserve, to place 1. That machine is asked for a key before it was shown
// how its set came to be: it asks the custodian whose question it was for
// the lineage, holds it to the policy, and comes in. The replacement
// stands for the three, generations 1 and 2 — those in count — in force in
// the sharings it made; each gives the lineage of the two replacements;
// the sentinel comes to deal to the set the second left, seals the state
// anew for it as generation 3, and generation 4 goes there; each stays by
// the sentinel's sharing. Then the primary is lost
// to an intruder: the three of the set in force each decide by themselves
// and come to the standby — the machines that came in as custodians in the
// places they took — and each carries in its handshake, under its own key,
// the lineage of the two replacements (ADR 0042, decision 9), which holds
// to the policy and ends in that set. On the logs, custodian 2 held 3 lost
// and then 1, and ended each as replaced; the first machine of the reserve
// held 1 lost and ended that as replaced; the second held nobody lost.
func TestFailoverCmd_TheHostsReplaceASecondLostCustodian(t *testing.T) {
	fs, addrs := hostsOf(t, 5)
	standby := &handshakesAt{}
	srv := httptest.NewServer(standby)
	t.Cleanup(srv.Close)
	fs[0].standby = srv.URL
	mine := []func(c *failover.Custody){fs[0].mine(t, 1), fs[1].mine(t, 2), fs[2].mine(t, 3)}
	spares := []failover.Custodian{fs[3].asReserve(t, "site-4"), fs[4].asReserve(t, "site-5")}
	policy := fs[0].custodyPolicyWith(t, "failover-second-loss.json", func(c *failover.Custody) {
		for i, m := range mine {
			m(c)
			c.Custodians[i].Endpoint = "http://" + addrs[i]
		}
		for i := range spares {
			spares[i].Endpoint = "http://" + addrs[3+i]
		}
		c.Reserve = spares
		// A custodian is held lost after much longer than a replacement takes
		// to stand for every member of the new set, as the protocol takes it to
		// be (replacementLostSeconds).
		c.LostSeconds = replacementLostSeconds()
	})
	pol := fs[0].readPolicy(t, policy)
	outbox := fs[0].outbox
	stops := runHosts(t, fs, policy, outbox)
	for _, addr := range addrs[:3] {
		ask(t, http.DefaultClient, "http://"+addr)
	}
	state, gen0, canary := sentinelOf(t, pol, fs[0], outbox)
	heldAt(t, addrs[:3], gen0, "the three custodians never held generation 0")

	// Custodian 3 is lost, and the first machine of the reserve comes into
	// place 3; the sentinel follows, seals the state anew for that set, as
	// generation 1, and deals generation 2 to it.
	stops[2]()
	r1, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	first := []string{addrs[0], addrs[1], addrs[3]}
	replacedAt(t, first, r1, map[uint64]string{0: gen0.Custody.Commitments.ID()})
	followed(t, fs[0], outbox, r1)
	gen1 := sealedAnewTo(t, fs[0], outbox, 1, gen0, r1, first)
	gen2 := sealedTo(t, fs[0], state, outbox, 2, "weights v2", r1, first)
	// The generations in count when the next replacement opens.
	sharings := map[uint64]string{1: gen1.Custody.Commitments.ID(), 2: gen2.Custody.Commitments.ID()}

	// Custodian 1 is lost: custodian 2 and the machine that came in decide
	// that it is, and the second machine of the reserve comes into place 1.
	stops[0]()
	r2, err := pol.Replacement(r1.To, 1, 2)
	require.NoError(t, err)
	second := []string{addrs[4], addrs[1], addrs[3]}
	replacedAt(t, second, r2, sharings)
	lineageAt(t, second, r1, r2)
	followed(t, fs[0], outbox, r2)
	sealedAnewTo(t, fs[0], outbox, 3, gen2, r2, second)
	sealedTo(t, fs[0], state, outbox, 4, "weights v3", r2, second)

	// The primary is lost to an intruder. Each of the three of the set in
	// force — custodian 2, and the first and second machines of the reserve
	// in places 3 and 1 — decides by itself and comes to the standby,
	// carrying the lineage of its set under its own key.
	require.NoError(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	inForce := []string{"authority-2", "authority-4", "authority-5"}
	require.Eventually(t, func() bool {
		for _, kid := range inForce {
			if _, came := standby.of(kid); !came {
				return false
			}
		}
		return true
	}, 60*time.Second, 50*time.Millisecond, "the machines of the set in force did not all come to the standby")
	signers := signersOf(t, pol)
	machines, err := pol.MachineVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	for _, kid := range inForce {
		req, _ := standby.of(kid)
		require.NoError(t, req.VerifySignature(signers), "the handshake of %s", kid)
		require.Equal(t, cchr.SchemaVersionLineage, req.SchemaVersion, "the handshake of %s carries a lineage", kid)
		members, redealings, err := pol.HoldLineage(machines, req.CustodyLineage)
		require.NoError(t, err, "the lineage %s carried", kid)
		require.Equal(t, []string{r1.ID(), r2.ID()}, redealings, "the lineage %s carried", kid)
		places := map[string]uint32{}
		for _, m := range members {
			places[m.SigningKeyID] = m.Index
		}
		require.Equal(t, map[string]uint32{"authority-5": 1, "authority-2": 2, "authority-4": 3}, places, "the set the lineage %s carried ends in", kid)
	}

	for _, stop := range stops {
		stop()
	}
	require.Equal(t, []string{"CUSTODIAN_LOST authority-3 silence", "CUSTODIAN_HEARD authority-3 replaced", "CUSTODIAN_LOST authority-1 silence", "CUSTODIAN_HEARD authority-1 replaced"},
		heardOf(t, fs[1]), "what custodian 2 holds of the others")
	require.Equal(t, []string{"CUSTODIAN_LOST authority-1 silence", "CUSTODIAN_HEARD authority-1 replaced"}, heardOf(t, fs[3]), "what the first machine of the reserve holds of the others")
	require.Empty(t, heardOf(t, fs[4]), "what the second machine of the reserve holds of the others")

	// The operator signs the next policy (ADR 0042, decisions 4 and 8): its
	// custodians the set the second replacement left, and no reserve. Each
	// machine of that set, its host made under the next policy on what it
	// keeps, inherits the second replacement — and not the first, whose set
	// is not the next policy's —, gives its keeper what it inherits and a
	// way to ask that again, and goes on with the second replacement, which
	// stands for it with every generation in force already: it opens none,
	// there being no machine of the reserve to bring in.
	next := pol
	next.Schema, next.Signature, next.Serial = "", nil, pol.Serial+1
	custody := *pol.Custody
	in1, in2 := custody.Reserve[0], custody.Reserve[1]
	in1.Index, in2.Index = 3, 1
	custody.Custodians, custody.Reserve = []failover.Custodian{in2, custody.Custodians[1], in1}, nil
	next.Custody = &custody
	next, err = failover.Sign(next, fs[0].operator)
	require.NoError(t, err)
	for _, f := range []*failoverFixture{fs[1], fs[3], fs[4]} {
		clock := shared_time.NewSystemClock()
		mat, err := LoadMaterials(f.cfg, clock)
		require.NoError(t, err)
		require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
		keys, err := openCustodianKeys(f.cfg, mat, next)
		require.NoError(t, err)
		host, err := newCustodianHost(f.cfg, clock, mat, next, keys, slog.New(slog.DiscardHandler))
		require.NoError(t, err)
		me := string(mat.AuthoritySigningKeyID)
		require.Equal(t, []string{r2.ID()}, host.inherited, "what %s inherits under the next policy", me)
		kc := host.keeperConfig()
		require.Equal(t, host.inherited, kc.Inherited, "what %s's keeper is given", me)
		require.NotNil(t, kc.Inherits, "%s's keeper is given no way to ask what the next policy inherits", me)
		asked, err := kc.Inherits()
		require.NoError(t, err)
		require.Equal(t, host.inherited, asked, "what %s's keeper is told when it asks what the next policy inherits", me)
		require.NoError(t, host.redeal())
		require.NotNil(t, host.replacing, "%s goes on with no re-dealing under a policy that names no reserve", me)
		taking, err := host.replacing.Taking()
		require.NoError(t, err)
		var goesOn []string
		for _, r := range taking {
			goesOn = append(goesOn, r.ID())
		}
		require.Equal(t, []string{r2.ID()}, goesOn, "what %s goes on with under the next policy", me)
		mat.Store.Zeroize()
		require.NoError(t, mat.Close())
	}
}
