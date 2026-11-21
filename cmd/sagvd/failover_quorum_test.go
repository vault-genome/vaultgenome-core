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

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// asReserve makes the policy's first machine of the reserve this authority
// as it is: its escrow key, the key it signs under, and the simulated TEE
// it attests with.
func (f *failoverFixture) asReserve(t *testing.T) failover.Custodian {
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
		Place: "site-4",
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
// custodian lost, or for a key.
type questionsAsked struct {
	mu    sync.Mutex
	asked []string
}

// relay stands at the endpoint the policy gives the machine to, and passes
// what that machine is asked to its own listener, keeping each question.
func (qs *questionsAsked) relay(t *testing.T, to, listening string) string {
	t.Helper()
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: listening})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (r.URL.Path == hearing.QuestionPath || r.URL.Path == failover.OfferPath) {
			raw, err := io.ReadAll(io.LimitReader(r.Body, statement.MaxBytes+1))
			if err == nil {
				if q, err := statement.PeekQuestion(raw); err == nil {
					qs.mu.Lock()
					qs.asked = append(qs.asked, q.From+" "+q.About+" "+to)
					qs.mu.Unlock()
				}
			}
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
		}
		proxy.ServeHTTP(w, r)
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

// heardOf is what a host's audit log holds of its hearing of the others,
// once the host is stopped: each holding of a custodian lost and each end
// of one, by kind, the custodian and the ground.
func heardOf(t *testing.T, f *failoverFixture) []string {
	t.Helper()
	xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	defer func() { _ = xcc.Close() }()
	out := []string{}
	for _, e := range xcc.AuditChain.Events() {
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
	fs := make([]*failoverFixture, 4)
	addrs := make([]string, 4)
	for i := range fs {
		fs[i] = newFailoverFixture(t)
		addrs[i] = fs[i].asCustodianHost(t)
		fs[i].cfg.CrossCloud.Custody.RedealingsDir = filepath.Join(fs[i].dir, "re-dealings")
		// Each machine signs under a key of its own, by an ID of its own.
		fs[i].cfg.Keys.AuthoritySigning.KeyID = fmt.Sprintf("authority-%d", i+1)
		fs[i].write(t, "sagvd.json")
	}
	// One operator: the policy and the stop list are its, for every host.
	operator := fs[0].operator
	for _, f := range fs {
		f.operator = operator
		require.NoError(t, os.WriteFile(f.cfg.CrossCloud.OperatorStop.PublicKeyPath, operator.Public().Bytes, 0o644))
		writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, operator, revocation.List{Serial: 1})
		f.write(t, "sagvd.json")
	}
	mine := []func(c *failover.Custody){fs[0].mine(t, 1), fs[1].mine(t, 2), fs[2].mine(t, 3)}
	spare := fs[3].asReserve(t)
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
		c.LostSeconds = 2
	})
	pol := fs[0].readPolicy(t, policy)
	outbox := fs[0].outbox

	// The four commands, each on its own configuration and the one outbox.
	stops := make([]func(), 4)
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
	for _, addr := range addrs[:3] {
		ask(t, http.DefaultClient, "http://"+addr)
	}

	// The primary's sentinel, dealing by the custodians' words and following
	// the set in force by the lineage a custodian gives.
	machines, err := pol.MachineVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	custody, err := pol.SentinelCustody(machines)
	require.NoError(t, err)
	custody.Ask, custody.AskEvery, custody.AskTimeout, custody.Lineage = sentinel.HTTPWords{}, 10*time.Millisecond, 500*time.Millisecond, sentinel.HTTPLineage{}
	state := modelState(t, "weights v1")
	gen0, _ := sealing(t, sentinel.Config{Source: stateDir{state}, Outbox: outbox, Key: fs[0].sentinel, Custody: custody}, 0)
	require.Eventually(t, func() bool {
		for _, addr := range addrs[:3] {
			if w, ok := wordAt(t, addr); !ok || holds(w, gen0.Generation) != gen0.Custody.Commitments.ID() {
				return false
			}
		}
		return true
	}, 60*time.Second, 50*time.Millisecond, "the three custodians never held generation 0")

	// Custodian 3 is lost. The replacement the two that stay come to is the
	// one by the first machine of the reserve, to place 3.
	stops[2]()
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	set := []string{addrs[0], addrs[1], addrs[3]}
	var anew string
	require.Eventually(t, func() bool {
		anew = ""
		for _, addr := range set {
			w, ok := wordAt(t, addr)
			if !ok || w.InForce != r.ID() {
				return false
			}
			sharing := holds(w, gen0.Generation)
			if sharing == "" || sharing == gen0.Custody.Commitments.ID() || (anew != "" && sharing != anew) {
				return false
			}
			anew = sharing
		}
		return true
	}, 120*time.Second, 100*time.Millisecond, "the replacement of custodian 3 never stood for the two that stay and the machine that came in, with generation 0 in force in its sharing")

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
	for _, addr := range set {
		raw := got(t, "http://"+addr+sentinel.LineagePath, http.StatusOK)
		var l replace.Lineage
		require.NoError(t, json.Unmarshal(raw, &l))
		require.Len(t, l.Steps, 1)
		require.Equal(t, r.ID(), l.Steps[0].Redealing.ID())
	}

	// The sentinel learns the set from a custodian's word, takes the lineage,
	// and says in its heartbeat that it deals to the set the replacement
	// left. (A generation sealed before that goes to the set as it was, and
	// the replacement deals it anew: the protocol has that too.)
	require.Eventually(t, func() bool {
		h, _, err := sentinel.ReadHeartbeat(outbox, fs[0].sentinel.Public())
		return err == nil && h.Custody != nil && h.Custody.InForce == r.ID()
	}, 60*time.Second, 50*time.Millisecond, "the sentinel never came to deal to the set the replacement left")

	// The next generation goes to that set: the machine that came in, in
	// place 3, holds it by the sentinel's sharing as the two that stay do.
	require.NoError(t, os.WriteFile(filepath.Join(state, "adapter.safetensors"), []byte("weights v2"), 0o644))
	var rec sentinel.SealRecord
	require.Eventually(t, func() bool {
		var err error
		rec, _, err = sentinel.ReadRecord(outbox, 1, fs[0].sentinel.Public())
		return err == nil
	}, 60*time.Second, 50*time.Millisecond, "the sentinel never sealed generation 1")
	require.NotNil(t, rec.Custody)
	require.Equal(t, r.ID(), rec.Custody.InForce, "the sentinel dealt generation 1 to another set than the one the replacement left")
	require.Eventually(t, func() bool {
		for _, addr := range set {
			if w, ok := wordAt(t, addr); !ok || holds(w, 1) != rec.Custody.Commitments.ID() {
				return false
			}
		}
		return true
	}, 120*time.Second, 100*time.Millisecond, "a machine of the set the replacement left never held generation 1 by the sentinel's sharing")
	// And so it stays: the rounds of the replacement go on, and deal nothing
	// of a generation the sentinel dealt to the set it left — each of the
	// three holds generation 1 by the sentinel's sharing still, seconds on.
	for until := time.Now().Add(6 * time.Second); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
		for _, addr := range set {
			w, ok := wordAt(t, addr)
			require.True(t, ok, "the custodian at %s gave no word", addr)
			require.Equal(t, rec.Custody.Commitments.ID(), holds(w, 1), "the custodian at %s holds generation 1 by another sharing than the sentinel dealt: the replacement dealt it anew", addr)
		}
	}

	// The custodians hear the set in force: the machine that came in asks
	// the two that stay whether they are there, and they ask it.
	questions = asked.all()
	for _, pair := range [][2]string{{"authority-4", "authority-1"}, {"authority-4", "authority-2"}, {"authority-1", "authority-4"}, {"authority-2", "authority-4"}} {
		require.Contains(t, questions, pair[0]+" "+statement.AboutHere+" "+pair[1], "%s never asked %s whether it is there", pair[0], pair[1])
	}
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
// that from where it keeps the replacement.
func TestFailoverCmd_AMachineOfTheReserveBeforeItComesIn(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	f.cfg.CrossCloud.Custody.RedealingsDir = filepath.Join(f.dir, "re-dealings")
	f.write(t, "sagvd.json")
	spare := f.asReserve(t)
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
	stop := start()
	require.Eventually(t, func() bool {
		resp, err := http.Get(at + sentinel.WordPath)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return true
	}, 10*time.Second, 10*time.Millisecond, "the machine of the reserve never answered at the endpoint the policy gives it")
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

	// Custodian 1 deals in the replacement of custodian 3 by the first
	// machine of the reserve, and asks it for a key.
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	q, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, From: "custodian-1",
		SigningKey: statement.KeyDigest(one.key.Public()), Place: 1, To: spare.SigningKeyID, About: statement.AboutOffer,
		Redealing: &r, Number: bytes.Repeat([]byte{3}, statement.NumberSize), At: time.Now().UTC()}, one.key.Public(), one.key.Sign)
	require.NoError(t, err)
	question, err := statement.EncodeQuestion(q)
	require.NoError(t, err)
	resp, err = http.Post(at+failover.OfferPath, "application/json", bytes.NewReader(question))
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
	require.EqualValues(t, 3, offer.Place, "the machine of the reserve offers a key in the place the replacement gives it")
	require.Equal(t, "custodian-1", offer.To)
	require.Equal(t, r.ID(), offer.Redealing)
	inPlace := func() {
		t.Helper()
		require.Eventually(t, func() bool {
			w, ok := wordAt(t, addr)
			return ok && w.Custodian == spare.SigningKeyID && w.Index == 3 && len(w.Held) == 0
		}, 10*time.Second, 20*time.Millisecond, "the machine of the reserve never kept shares in place 3")
	}
	inPlace()
	for i, e := range endpoints {
		require.NotContains(t, e.all(), "POST "+hearing.QuestionPath, "custodian %d was asked whether it is there by a machine of the reserve", i+1)
	}

	code, out := stop()
	require.Equal(t, failoverExitRestored, code, "a machine of the reserve stopped before it is a custodian")
	require.Equal(t, "stopped", out.Status)
	require.Equal(t, pol.Serial, out.PolicySerial)

	stop = start()
	inPlace()
	code, out = stop()
	require.Equal(t, failoverExitRestored, code)
	require.Equal(t, "stopped", out.Status)
}
