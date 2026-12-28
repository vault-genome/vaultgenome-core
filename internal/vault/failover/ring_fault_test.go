// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// moves carries custodian i's move of the turn out as its host does
// (cmd/sagvd): on its own board, and, where a decision was closed with the
// turn still to be moved, on the next. It gives every report, the last of
// them one that is no closed decision's.
func (d *boardsDrill) moves(i int, edit ...func(*Config)) <-chan []executorRun {
	d.t.Helper()
	cfg := d.executorConfig(i)
	cfg.Chooser = d.boards[i]
	for _, f := range edit {
		f(&cfg)
	}
	out := make(chan []executorRun, 1)
	beside(d.t, func(ctx context.Context) {
		var runs []executorRun
		for {
			ex, err := New(cfg)
			if err != nil {
				out <- append(runs, executorRun{i: i, err: err})
				return
			}
			rep, err := ex.Run(ctx)
			runs = append(runs, executorRun{i: i, ex: ex, rep: rep, err: err})
			if err != nil || rep.Status != StatusNotCompleted {
				out <- runs
				return
			}
		}
	})
	return out
}

// tended has every board of the drill ask what it is due to ask, for as
// long as the test runs, as a custodian's host has its own.
func (d *boardsDrill) tended() {
	for _, b := range d.boards {
		beside(d.t, func(ctx context.Context) {
			for ctx.Err() == nil {
				b.Tend(ctx)
				time.Sleep(20 * time.Millisecond)
			}
			b.Wait()
		})
	}
}

// restoredOn waits for the moves of the custodians given and holds each to
// end with a restore confirmed on fleet server on.
func (d *boardsDrill) restoredOn(on uint32, moving map[int]<-chan []executorRun) {
	d.t.Helper()
	for i, of := range moving {
		c := d.custodians[i-1]
		var runs []executorRun
		d.until(fmt.Sprintf("the end of custodian %d's move", i), func() bool {
			select {
			case runs = <-of:
				return true
			default:
				return false
			}
		})
		last := runs[len(runs)-1]
		if last.err != nil || last.rep.Status != StatusRestored {
			d.t.Fatalf("custodian %d's move: %+v, %v\n%s", i, last.rep, last.err, logEnd(c.log.String()))
		}
		pr, err := ReadProgress(d.pol, c.audit.Events())
		must(d.t, err)
		if pr.Bound != nil || pr.Open == nil || pr.Open.Server != on || pr.Released == nil {
			d.t.Fatalf("custodian %d's log read: open %+v, released %+v, bound %+v", i, pr.Open, pr.Released, pr.Bound)
		}
	}
}

// decisionsOf are the servers a custodian's log says its decisions of the
// ring went to, one after another, and the records that closed them. Each
// decision says until when it stands open: under a policy after this one, by
// which it may be found on the log, that is known from nowhere else.
func decisionsOf(t *testing.T, c *custodian) (servers []uint32, closings []notCompletedPayload) {
	t.Helper()
	for _, e := range c.audit.Events() {
		switch e.Kind {
		case audit_event.KindFailoverDecided:
			var d decidedPayload
			must(t, json.Unmarshal(e.Payload, &d))
			if d.Decision == DecisionFailover {
				if d.OpenUntil == nil || !d.OpenUntil.After(d.DecidedAt) {
					t.Fatalf("decision %s for server %d, decided at %s, stands open until %v", d.DecisionID, d.Server, d.DecidedAt, d.OpenUntil)
				}
				servers = append(servers, d.Server)
			}
		case audit_event.KindFailoverNotCompleted:
			var c notCompletedPayload
			must(t, json.Unmarshal(e.Payload, &c))
			closings = append(closings, c)
		}
	}
	return servers, closings
}

// leftOut are the servers a custodian's last decision of the ring left out
// of its choice, each with the filter it did not pass.
func leftOut(t *testing.T, c *custodian) map[uint32]string {
	t.Helper()
	out := map[uint32]string{}
	for _, e := range c.audit.Events() {
		if e.Kind != audit_event.KindFailoverDecided {
			continue
		}
		var d decidedPayload
		must(t, json.Unmarshal(e.Payload, &d))
		clear(out)
		if d.Chosen == nil {
			continue
		}
		for _, s := range d.Chosen.Servers {
			if s.Failed != "" {
				out[s.Server] = s.Failed
			}
		}
	}
	return out
}

// brokenGate is a gate whose backend cannot run: every restore under it
// fails.
func brokenGate() *restorer.GateConfig {
	return &restorer.GateConfig{Command: []string{"sh", "-c", "exit 7"}, Required: true}
}

// A server whose restore fails is left by every custodian once its TEE has
// signed that it did (ADR 0044, decision 5): the server gives each its
// share up, the decision is closed on that with what the move came to, and
// the turn is decided anew at once, to the next server. Nobody waits a
// decision's life out, and nobody brings the server a share twice.
func TestRing_AMoveLeavesAServerWhoseRestoreFailed(t *testing.T) {
	r := newRing(t)
	r.gates = map[uint32]*restorer.GateConfig{2: brokenGate()}
	d := boardsOf(t, r)
	d.intruded()
	began := d.clock.Now()
	d.restoredOn(3, map[int]<-chan []executorRun{1: d.moves(1), 2: d.moves(2), 3: d.moves(3)})
	for i := 1; i <= 3; i++ {
		c := d.custodians[i-1]
		servers, closings := decisionsOf(t, c)
		if !reflect.DeepEqual(servers, []uint32{2, 3}) || len(closings) != 1 || closings[0].ServerFault != FaultRestoreFailed || closings[0].GaveUp == nil || closings[0].GaveUp.Server != 2 {
			t.Fatalf("custodian %d decided for servers %v and closed %+v", i, servers, closings)
		}
		if took := closings[0].ClosedAt.Sub(began); took > 30*time.Second {
			t.Errorf("custodian %d left the server %s after the alarm", i, took)
		}
		if reason := closings[0].Reason; !strings.Contains(reason, "the move of turn 0 came to nothing on fleet server 2, and it gave custodian") || !strings.Contains(reason, "could not run") {
			t.Errorf("custodian %d's reason: %s", i, reason)
		}
	}
	d.oneShareToEach()
	if d.held(2) != 0 {
		t.Errorf("the server that was left holds %d shares", d.held(2))
	}
}

// oneShareToEach holds the custodians' logs to a move that left one server
// for the next: each released its share once under each of two decisions.
func (d *boardsDrill) oneShareToEach() {
	d.t.Helper()
	want := []audit_event.Kind{audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindFailoverNotCompleted,
		audit_event.KindFailoverDecided, audit_event.KindKeyReleaseAuthorized, audit_event.KindCrossCloudRestoreCompleted}
	for i, c := range d.custodians[:3] {
		if got := kinds(c.audit.Events()); !reflect.DeepEqual(got, want) {
			d.t.Fatalf("custodian %d's log: %v; want %v", i+1, got, want)
		}
	}
}

// A restore that fails between a custodian's two questions — is there a
// receipt? what do you hold? — has the server say that it holds nothing of
// the custodian's: it signed that it failed, and let go of the key. The
// custodian hears what was signed before it brings its share again, and
// leaves the server.
func TestRing_AShareDoesNotComeAgainToAServerThatFailed(t *testing.T) {
	r := newRing(t)
	fails := filepath.Join(t.TempDir(), "fails")
	r.gates = map[uint32]*restorer.GateConfig{2: {Command: []string{"sh", "-c", "until [ -e '" + fails + "' ]; do sleep 0.01; done; exit 7"}, Required: true}}
	d := boardsOf(t, r)
	server := func(req *http.Request, path string) *httptest.ResponseRecorder {
		answer, asked := httptest.NewRecorder(), req.Clone(req.Context())
		asked.URL.Path = path
		d.sites[1].routes.Load().ServeHTTP(answer, asked)
		return answer
	}
	gone := func(req *http.Request) bool {
		return server(req, req.URL.Path).Code == http.StatusUnprocessableEntity && !strings.Contains(server(req, "/v1/crosscloud/custody").Body.String(), `"assembled"`)
	}
	var first sync.Once
	d.between(2, func(w http.ResponseWriter, req *http.Request) (answered bool) {
		if req.URL.Path == "/v1/genome/receipt" {
			first.Do(func() {
				notYet := server(req, req.URL.Path)
				must(t, os.WriteFile(fails, nil, 0o600))
				for !gone(req) && req.Context().Err() == nil {
					time.Sleep(time.Millisecond)
				}
				maps.Copy(w.Header(), notYet.Header())
				w.WriteHeader(notYet.Code)
				_, _ = w.Write(notYet.Body.Bytes())
				answered = true
			})
		}
		return answered
	})
	d.intruded()
	d.restoredOn(3, map[int]<-chan []executorRun{1: d.moves(1), 2: d.moves(2), 3: d.moves(3)})
	d.oneShareToEach()
}

// releasesNothingTo is a release policy that refuses the machine of the
// measurement given, and answers of every other as the policy under it.
type releasesNothingTo struct {
	kms.KeyReleasePolicy
	measurement []byte
}

func (p releasesNothingTo) AuthorizeKeyRelease(kind tee.Provider, measurement []byte, decision ids.DecisionID, keyIDs []ids.KeyID) (kms.PolicyVerdict, error) {
	if bytes.Equal(measurement, p.measurement) {
		return kms.PolicyVerdict{Reason: "the machine is no server of the fleet"}, nil
	}
	return p.KeyReleasePolicy.AuthorizeKeyRelease(kind, measurement, decision, keyIDs)
}

// A server that attests a machine the policy releases nothing to ends no
// custodian's run: the decision is closed at once with that, nothing having
// been released under it, and the turn goes to the next server.
func TestRing_AMoveLeavesAServerNothingIsReleasedTo(t *testing.T) {
	r := newRing(t)
	m := r.servers[1].chip.Measurement()
	r.gateWrap = func(p kms.KeyReleasePolicy) kms.KeyReleasePolicy { return releasesNothingTo{p, m[:]} }
	d := boardsOf(t, r)
	d.intruded()
	d.restoredOn(3, map[int]<-chan []executorRun{1: d.moves(1), 2: d.moves(2), 3: d.moves(3)})
	for i, c := range d.custodians[:3] {
		servers, closings := decisionsOf(t, c)
		if !reflect.DeepEqual(servers, []uint32{2, 3}) || len(closings) != 1 || closings[0].ServerFault != FaultReleaseRefused || closings[0].GaveUp != nil ||
			!strings.Contains(closings[0].Reason, "the machine is no server of the fleet") {
			t.Fatalf("custodian %d decided for servers %v and closed %+v", i+1, servers, closings)
		}
	}
}

// A server that takes no share is waited for as long as what a server says
// of itself stands, and left: nothing was released to it, so nothing binds
// the custodian to it, and no statement of its is asked for. It is looked at
// when that time is over, however far off the next try would be.
func TestRing_AMoveLeavesAServerThatTakesNoShare(t *testing.T) {
	r := newRing(t)
	r.resign(func(p *Policy) { p.Fleet.Rule.FreshSeconds, p.Fleet.Rule.AnswerSeconds = 3, 3 })
	r.between(2, func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path != "/v1/crosscloud/handshake" {
			return false
		}
		http.Error(w, "the machine is out of memory", http.StatusServiceUnavailable)
		return true
	})
	d := boardsOf(t, r)
	d.tended()
	d.intruded()
	seldom := func(cfg *Config) { cfg.Poll = 4 * time.Second } // its second try would come after eight
	d.restoredOn(3, map[int]<-chan []executorRun{1: d.moves(1, seldom), 2: d.moves(2), 3: d.moves(3)})
	for i := 1; i <= 3; i++ {
		servers, closings := decisionsOf(t, d.custodians[i-1])
		if !reflect.DeepEqual(servers, []uint32{2, 3}) || len(closings) != 1 || closings[0].ServerFault != FaultNotTaken || closings[0].GaveUp != nil {
			t.Fatalf("custodian %d decided for servers %v and closed %+v", i, servers, closings)
		}
		if waited := closings[0].ClosedAt.Sub(closings[0].DecidedAt); waited < 3*time.Second || waited > 7*time.Second {
			t.Errorf("custodian %d waited %s for a server that takes no share", i, waited)
		}
		if reason := closings[0].Reason; !strings.Contains(reason, "nothing was released to it under this decision: it took no share since ") || !strings.Contains(reason, "for 3s and more: ") || !strings.Contains(reason, "the machine is out of memory") {
			t.Errorf("custodian %d's reason: %s", i, reason)
		}
	}
}

// A server that does not state that it gave the share up binds the
// custodian, also once its TEE signed that the restore failed: the share
// may be there still. The decision stays where it went, that is said once,
// however often the server is asked — no more often than it answers one
// asker —, and it is closed when its life has run out, with what the move
// came to.
func TestRing_AServerThatFailedAndDoesNotGiveUpIsWaitedOut(t *testing.T) {
	r := newRing(t)
	r.gates = map[uint32]*restorer.GateConfig{2: brokenGate()}
	d := boardsOf(t, r)
	d.intruded()
	const took = 300 * time.Millisecond // from a question to its answer; the next comes a second after that
	var asked atomic.Int32
	times := &looks{}
	of := d.boards[1]
	one := d.executorConfig(1)
	one.Chooser = besides{firstTo: firstTo{2, of}, looked: new(atomic.Int32), asked: &asked,
		giveUp: func(context.Context, uint32, uint64) (AskedStatement, error) {
			times.began()
			time.Sleep(took)
			return AskedStatement{}, errors.New("the line to the server is down")
		}}
	ex, err := New(one)
	must(t, err)
	done := make(chan executorRun, 1)
	go func() {
		rep, err := ex.Run(t.Context())
		done <- executorRun{i: 1, rep: rep, err: err}
	}()
	two := d.moves(2)
	c := d.custodians[0]
	d.until("custodian 1 to ask for its share a third time", func() bool { return asked.Load() >= 3 })
	if apart := times.apart(); apart < took+sentinel.StatementEvery {
		t.Errorf("custodian 1 asked for its share twice within %s", apart)
	}
	const stays = "the move came to nothing on the server it went to, and this custodian's decision stays where it went"
	if servers, closings := decisionsOf(t, c); len(servers) != 1 || len(closings) != 0 || strings.Count(c.log.String(), stays) != 1 {
		t.Fatalf("while the server does not give the share up: decisions to %v, closed %+v\n%s", servers, closings, logEnd(c.log.String()))
	}
	d.pass(d.life())
	got := <-done
	must(t, got.err)
	_, closings := decisionsOf(t, c)
	if got.rep.Status != StatusNotCompleted || len(closings) != 1 || closings[0].ServerFault != FaultRestoreFailed || closings[0].GaveUp != nil ||
		!strings.Contains(closings[0].Reason, "no confirmed restore on fleet server 2 within ") {
		t.Fatalf("once the decision's life ran out: %+v, closed %+v", got.rep, closings)
	}
	<-two
}

// Once the move came to nothing where it went, that is what closes the
// decision: the turn seen to come together on another server is no other
// reason beside it, whose record would say nothing of the server and have
// the custodian choose it again.
func TestRing_AServerThatFailedIsLeftForThat(t *testing.T) {
	r := newRing(t)
	r.gates = map[uint32]*restorer.GateConfig{3: brokenGate()}
	d := boardsOf(t, r)
	d.intruded()
	ctx, stop := context.WithCancel(t.Context())
	c, of := d.custodians[0], d.boards[1]
	in := func() bool {
		return strings.Contains(c.log.String(), "the move came to nothing on the server it went to, and this custodian's decision stays where it went")
	}
	var asked atomic.Int32
	one, two := d.executorConfig(1), d.executorConfig(2)
	one.Chooser = besides{firstTo: firstTo{3, of}, looked: new(atomic.Int32), asked: &asked,
		// The server is asked for the share in vain once; and in the moment
		// after, the turn is seen to come together elsewhere.
		giveUp: func(ctx context.Context, server uint32, turn uint64) (AskedStatement, error) {
			if asked.Load() == 1 {
				return AskedStatement{}, errors.New("the line to the server is down")
			}
			return of.GiveUp(ctx, server, turn, "custodian-1-d-dec-1")
		},
		elsewhere: func(ctx context.Context) (Chosen, bool, error) {
			for !in() && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			return Chosen{Server: 2}, true, ctx.Err()
		}}
	two.Chooser = firstTo{3, d.boards[2]}
	var ran sync.WaitGroup
	defer ran.Wait()
	defer stop()
	for _, cfg := range []Config{one, two} {
		ex, err := New(cfg)
		must(t, err)
		ran.Go(func() { _, _ = ex.Run(ctx) })
	}
	d.until("custodian 1's decision to be closed", func() bool { _, closings := decisionsOf(t, c); return len(closings) == 1 })
	if servers, closings := decisionsOf(t, c); !reflect.DeepEqual(servers, []uint32{3}) || closings[0].ServerFault != FaultRestoreFailed || closings[0].GaveUp == nil {
		t.Fatalf("custodian 1 decided for servers %v and closed %+v", servers, closings)
	}
}

// A server that had the key whole, by its own word alone, and whose receipt
// did not come before the decision ended: the record that closes the
// decision says so.
func TestRing_AServerWhoseReceiptDoesNotComeIsNamed(t *testing.T) {
	d := boardsAtWork(t)
	d.between(2, func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path != "/v1/genome/receipt" {
			return false
		}
		http.Error(w, "the machine is out of memory", http.StatusServiceUnavailable)
		return true
	})
	d.intruded()
	done := make(chan executorRun, 2)
	for i := 1; i <= 2; i++ {
		cfg := d.executorConfig(i)
		cfg.Chooser = firstTo{2, d.boards[i]}
		ex, err := New(cfg)
		must(t, err)
		go func() {
			rep, err := ex.Run(t.Context())
			done <- executorRun{i: i, ex: ex, rep: rep, err: err}
		}()
	}
	d.until("the restore on fleet server 2", func() bool {
		_, err := os.Stat(filepath.Join(d.sites[1].fleet.RestoreDir(0), d.gen0.KeyID+".receipt.json"))
		return err == nil
	})
	time.Sleep(200 * time.Millisecond) // some ten looks of a custodian
	d.pass(d.life())
	for range 2 {
		ran := d.ended(done)
		_, closings := decisionsOf(t, d.custodians[ran.i-1])
		if ran.rep.Status != StatusNotCompleted || len(closings) != 1 || closings[0].ServerFault != FaultNotRestored || closings[0].GaveUp != nil {
			t.Fatalf("custodian %d ended %+v and closed %+v", ran.i, ran.rep, closings)
		}
	}
}

// A server that did not go on from the restore a custodian confirmed is
// named by whoever closes the decision at the end of its life: the custodian
// that waits for the server, and one that was not there, and comes to the
// alarm after that end.
func TestRingExecutor_AServerThatDidNotGoOnIsNamed(t *testing.T) {
	r := newRing(t)
	r.goes.Store(0) // no server to decide anew for
	gen := sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}
	primary := r.servers[0].watch.Measurement()
	for i, closes := range []func(ex *Executor, rel Released){
		func(ex *Executor, rel Released) {
			if _, done, _, err := ex.ContinueOnce(rel); done || !errors.Is(err, ErrDidNotGoOn) {
				t.Fatalf("the wait for the server: done %t, %v", done, err)
			}
		},
		func(ex *Executor, _ Released) {
			alarm := Trigger{Kind: TriggerCompromise, At: r.clock.Now().UTC(), Evidence: []byte("the sentinel's report"), PrimaryMeasurement: primary}
			if rep, err := ex.Failover(t.Context(), alarm); rep.Status == StatusRestored {
				t.Fatalf("the alarm decided on after the end: %+v, %v", rep, err)
			}
		},
	} {
		c := r.custodians[i]
		r.confirmedOn(c, "d-1", 3, primary, gen)
		r.pass(r.life())
		ex, pr, err := Resume(r.executorConfig(i + 1))
		must(t, err)
		closes(ex, *pr.Released)
		if _, closings := decisionsOf(t, c); len(closings) != 1 || closings[0].DecisionID != "d-1" || closings[0].ServerFault != FaultNotGoneOn {
			t.Fatalf("custodian %d closed %+v", i+1, closings)
		}
	}
}

// The operator withdraws the software of the server a share went to: no
// restore there is confirmed any more, and once the server has given the
// share up the turn is decided anew at once, to another server (ADR 0045,
// decision 7). The list is not in force for the ring, whose primary is
// another machine; that it was issued since the decision takes nothing
// from the record.
func TestRing_AMoveLeavesAServerTheOperatorWithdrew(t *testing.T) {
	d := boardsAtWork(t)
	d.intruded()
	var list atomic.Pointer[revocation.List]
	list.Store(new(revocation.List))
	d.moves(1, func(cfg *Config) { cfg.Stop = func() (revocation.List, error) { return *list.Load(), nil } })
	d.until("custodian 1's share to be on fleet server 2", func() bool { return d.held(2) == 1 })
	m := d.servers[1].chip.Measurement()
	list.Store(&revocation.List{Serial: 2, IssuedAt: d.clock.Now().Add(time.Second), RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(m[:])}}, Reason: "image withdrawn"})
	d.until("custodian 1's share to be on fleet server 3", func() bool { return d.held(3) == 1 })
	servers, closings := decisionsOf(t, d.custodians[0])
	if !reflect.DeepEqual(servers, []uint32{2, 3}) || len(closings) != 1 || closings[0].ServerFault != FaultReleaseRefused || closings[0].GaveUp == nil || closings[0].StopSerial != 0 ||
		!strings.Contains(closings[0].Reason, "the operator's stop list serial 2 is in force (it revokes the measurement fleet server 2 attests, which the move of turn 0 goes to: image withdrawn): no restore there is confirmed") {
		t.Fatalf("custodian 1 decided for servers %v and closed %+v", servers, closings)
	}
	if d.held(2) != 0 {
		t.Errorf("the server that was withdrawn holds %d shares", d.held(2))
	}
}

// The operator withdraws the software of the server a move went to once the
// restore there is confirmed, and before the server went on: no custodian
// gives its sentinel a word, and it seals nothing for as long as it runs
// (ADR 0045, decision 7) — a generation it sealed would make it the primary
// of the next turn, stopped by the same list. The decisions run out their
// life, their records blame the server for nothing, and the turn goes to
// another server: the list leaves the one withdrawn out.
func TestRing_AServerWithdrawnOnceItRestoredDoesNotGoOn(t *testing.T) {
	d := boardsAtWork(t)
	d.intruded()
	d.restoredOn(2, map[int]<-chan []executorRun{1: d.moves(1), 2: d.moves(2), 3: d.moves(3)})
	m := d.servers[1].chip.Measurement()
	next, words := map[int]*Keeper{}, &keeperWords{keepers: map[string]*Keeper{}}
	for i, c := range d.custodians[:3] {
		c.stop = revocation.List{Serial: 2, IssuedAt: d.clock.Now().Add(time.Second), RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(m[:])}}, Reason: "image withdrawn"}
		next[i+1] = d.turnKeeper(i+1, 1, 2)
		tend(t, next[i+1])
		words.answer(d.pol.Custody.Custodians[i].Endpoint, next[i+1])
	}
	restored := filepath.Join(d.sites[1].fleet.RestoreDir(0), d.gen0.KeyID)
	d.primary(2, 1, restored, filepath.Join(d.outboxOf(1, 0), d.gen0.Bundle), words)
	d.heard(2, 1, next)
	writeModel(t, restored, "weights trained on fleet server 2", 1.5, -2)
	outbox, pub := d.outboxOf(2, 1), d.servers[1].key.Public()
	beat := func() uint64 { h, _, err := sentinel.ReadHeartbeat(outbox, pub); must(t, err); return h.Seq }
	began := beat()
	d.until("the sentinel of fleet server 2 to look at the model some thirty times", func() bool { return beat() > began+30 })
	if rec, _, err := sentinel.ReadRecord(outbox, d.gen0.Generation+1, pub); !errors.Is(err, sentinel.ErrAbsent) {
		t.Fatalf("the server the operator withdrew went on: %+v, %v", rec, err)
	}

	d.pass(d.life())
	for i, c := range d.custodians[:3] {
		pr, err := ReadProgress(d.pol, c.audit.Events())
		must(t, err)
		ex, _, err := Resume(d.executorConfig(i + 1))
		must(t, err)
		if _, done, _, err := ex.ContinueOnce(*pr.Released); done || !errors.Is(err, ErrDidNotGoOn) {
			t.Fatalf("custodian %d's decision ran out: done %t, %v", i+1, done, err)
		}
		asksServers(t, d.boards[i+1])
	}
	d.restoredOn(3, map[int]<-chan []executorRun{1: d.moves(1), 2: d.moves(2), 3: d.moves(3)})
	for i, c := range d.custodians[:3] {
		servers, closings := decisionsOf(t, c)
		if !reflect.DeepEqual(servers, []uint32{2, 3}) || len(closings) != 1 || closings[0].ServerFault != "" || closings[0].GaveUp != nil || closings[0].StopSerial != 0 {
			t.Fatalf("custodian %d decided for servers %v and closed %+v", i+1, servers, closings)
		}
		if out := leftOut(t, c); out[2] != FilterStop || len(out[3]) != 0 {
			t.Fatalf("custodian %d left servers out by %v", i+1, out)
		}
	}
}

// What a server signs nothing of ends no move. Somebody on the way answers
// for the receipt in the server's place: that it failed, that it is no
// receipt at all, that there is none. The custodians ask again, and confirm
// the restore the server did, under their first decision.
func TestRing_AnAnswerNobodySignedEndsNoMove(t *testing.T) {
	d := boardsAtWork(t)
	var asked atomic.Int32
	d.between(2, func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path != "/v1/genome/receipt" {
			return false
		}
		switch asked.Add(1) % 5 {
		case 0:
			return false
		case 1:
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":{"category":"integrity","code":"restore_failed","message":"restore failed: so somebody says"}}`))
		case 2:
			_, _ = w.Write([]byte(`{"receipt":"e30=","evidence":"e30="}`))
		case 3:
			w.WriteHeader(http.StatusNotFound)
		case 4:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"category":"authority","code":"attestation_denied","message":"no"}}`))
		}
		return true
	})
	d.intruded()
	d.restoredOn(2, map[int]<-chan []executorRun{1: d.moves(1), 2: d.moves(2), 3: d.moves(3)})
	if asked.Load() < 5 {
		t.Fatalf("the receipt was asked for %d times: too few for every answer in its place to come", asked.Load())
	}
	for i := 1; i <= 3; i++ {
		if servers, closings := decisionsOf(t, d.custodians[i-1]); !reflect.DeepEqual(servers, []uint32{2}) || len(closings) != 0 {
			t.Errorf("custodian %d decided for servers %v and closed %+v", i, servers, closings)
		}
	}
}

// What a custodian makes of a server as it carries its decision out: what
// the server's TEE signed ends the move there at once, and is what the
// record says; what it did not sign, or did not do, ends it by time; and
// this custodian's own errors, and shares that were too few, say nothing of
// the server.
func TestAtServer_WhatAMoveCameToThere(t *testing.T) {
	const within = 10 * time.Second
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	attested := func(err error) error { return &kms.DestinationError{Err: err, Attested: true} }
	answered := func(err error) error { return &kms.DestinationError{Err: err} }
	refused := shared_errors.Authority(shared_errors.CodeAttestationDenied, "the allow-list does not name it", nil)
	failed := shared_errors.Integrity(receipt.CodeRestoreFailed, "restore failed: the disk is full", nil)
	silent := shared_errors.Operational(shared_errors.CodeResourceExhausted, "connection refused", nil)
	own := errors.New("the chip maker's service does not answer")
	type step func(s *atServer)
	released := func(err error, sec int) step { return func(s *atServer) { s.released(err, at(sec)) } }
	confirms := func(err error) step {
		return func(s *atServer) {
			var of *kms.DestinationError
			if !errors.As(err, &of) {
				t.Fatalf("%v is no destination's", err)
			}
			s.answered(of)
		}
	}
	for name, tc := range map[string]struct {
		steps []step
		over  map[int]ServerFault // by the second it is looked at
		says  string              // what the last of those says
		end   ServerFault         // at the end of the decision's life, a share released
		none  ServerFault         // and with none released
	}{
		"nothing happened":               {over: map[int]ServerFault{0: "", 60: ""}},
		"a share was taken":              {steps: []step{released(nil, 0)}, over: map[int]ServerFault{60: ""}},
		"its restore failed":             {steps: []step{released(nil, 0), confirms(attested(failed))}, over: map[int]ServerFault{0: FaultRestoreFailed}, says: "the disk is full", end: FaultRestoreFailed, none: FaultRestoreFailed},
		"its restore is of another":      {steps: []step{released(nil, 0), confirms(attested(refused))}, over: map[int]ServerFault{0: FaultRestoreRefused}, says: "the allow-list", end: FaultRestoreRefused, none: FaultRestoreRefused},
		"the operator withdrew it":       {steps: []step{released(nil, 0), confirms(attested(errWithdrawn))}, over: map[int]ServerFault{0: FaultReleaseRefused}, says: "revokes", end: FaultReleaseRefused, none: FaultReleaseRefused},
		"nothing is released to it":      {steps: []step{released(attested(refused), 0)}, over: map[int]ServerFault{0: FaultReleaseRefused}, says: "the allow-list", end: FaultReleaseRefused, none: FaultReleaseRefused},
		"somebody says it failed":        {steps: []step{released(nil, 0), confirms(answered(&kms.RestoreFailed{Said: failed}))}, over: map[int]ServerFault{60: ""}, end: FaultNotRestored, none: FaultNotRestored},
		"it answers nothing whole":       {steps: []step{released(nil, 0), confirms(answered(silent))}, over: map[int]ServerFault{60: ""}},
		"it takes no share":              {steps: []step{released(answered(silent), 5), released(answered(silent), 9)}, over: map[int]ServerFault{14: "", 15: FaultNotTaken}, says: "it took no share since 2026", none: FaultNotTaken},
		"it takes one at last":           {steps: []step{released(answered(silent), 5), released(nil, 9)}, over: map[int]ServerFault{60: ""}},
		"this custodian's own came":      {steps: []step{released(answered(silent), 5), released(own, 9), released(answered(silent), 12)}, over: map[int]ServerFault{21: "", 22: FaultNotTaken}, says: "connection refused", none: FaultNotTaken},
		"this custodian's own came last": {steps: []step{released(answered(silent), 5), released(own, 9)}, over: map[int]ServerFault{60: ""}},
	} {
		s := atServer{within: within}
		for _, does := range tc.steps {
			does(&s)
		}
		last, why := 0, error(nil)
		for sec, want := range tc.over {
			fault, err := s.over(at(sec))
			if fault != want || (err != nil) != (want != "") {
				t.Errorf("%s: at second %d: %q, %v; want %q", name, sec, fault, err, want)
			}
			if sec >= last {
				last, why = sec, err
			}
		}
		if tc.says != "" && (why == nil || !strings.Contains(why.Error(), tc.says)) {
			t.Errorf("%s: says %v; want %q in it", name, why, tc.says)
		}
		if got := s.atTheEnd(true, false); got != tc.end {
			t.Errorf("%s: at the end of the decision: %q, want %q", name, got, tc.end)
		}
		if got := s.atTheEnd(false, false); got != tc.none {
			t.Errorf("%s: at the end of the decision, nothing released: %q, want %q", name, got, tc.none)
		}
	}
	// The restore this custodian confirmed is gone, and it confirmed no other.
	if s := (atServer{hadKey: true}); s.atTheEnd(true, true) != FaultNotGoneOn {
		t.Errorf("a restore confirmed, and gone: %q", s.atTheEnd(true, true))
	}
	// Under a policy that names one standby nothing is left for its silence.
	s := atServer{}
	s.released(answered(silent), at(0))
	if fault, err := s.over(at(3600)); fault != "" || err != nil {
		t.Errorf("one standby, silent for an hour: %q, %v", fault, err)
	}
}

// The record that closes a decision says what the move came to on its
// server, and not where that may be the operator's doing: while the stop is
// in force for the ring; and, of what was found by time alone, when the list
// in force was issued since the decision was taken. What the server's TEE
// signed stands whatever list came since.
func TestRingExecutor_WhenARecordNamesTheServersFault(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	byTime := []ServerFault{FaultNotTaken, FaultNotRestored, FaultNotGoneOn}
	signed := []ServerFault{FaultRestoreFailed, FaultRestoreRefused, FaultReleaseRefused}
	decidedAt := r.clock.Now().UTC()
	open := OpenDecision{DecisionID: "d-1", DecidedAt: decidedAt, Server: 2}
	for name, tc := range map[string]struct {
		stop         revocation.List
		time, signed bool // whether the record names a fault found by time, and one signed
	}{
		"no list":                            {time: true, signed: true},
		"a list from before the decision":    {stop: revocation.List{Serial: 2, IssuedAt: decidedAt.Add(-time.Hour)}, time: true, signed: true},
		"a list issued since the decision":   {stop: revocation.List{Serial: 3, IssuedAt: decidedAt.Add(time.Second)}, signed: true},
		"the stop, from before the decision": {stop: revocation.List{Serial: 4, IssuedAt: decidedAt.Add(-time.Hour), StopAll: true}},
	} {
		c.stop = tc.stop
		ex, err := New(r.executorConfig(1))
		must(t, err)
		for _, fault := range append(append([]ServerFault{""}, byTime...), signed...) {
			must(t, ex.closeDecision(open, "closed by the drill", fault))
			_, closings := decisionsOf(t, c)
			want := ServerFault("")
			if (fault.byTime() && tc.time) || (fault != "" && !fault.byTime() && tc.signed) {
				want = fault
			}
			if got := closings[len(closings)-1].ServerFault; got != want {
				t.Errorf("%s: closed for %q: the record names %q, want %q", name, fault, got, want)
			}
		}
	}
}

// A custodian leaves a server out for as long as a decision lives from the
// record that a move came to nothing there by that server's doing: by its
// own log, of this policy's decisions, the last such record of each server.
func TestCameToNothing(t *testing.T) {
	r := newRing(t)
	c, other := r.custodians[0], r.custodians[1]
	life := r.life()
	closes := func(c *custodian, id string, turn *uint64, fault ServerFault) {
		r.emit(c, audit_event.KindFailoverNotCompleted, notCompletedPayload{DecisionID: ids.DecisionID(id), PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(), Turn: turn,
			ClosedAt: r.clock.Now().UTC(), ServerFault: fault})
	}
	turn := uint64(0)
	r.decided(c, "d-1", 0, 2)
	closes(c, "d-1", &turn, FaultNotTaken)
	first := r.clock.Now().UTC()
	r.pass(time.Minute)
	r.decided(c, "d-2", 0, 3)
	closes(c, "d-2", &turn, "") // the shares were too few: nothing is said of the server
	r.decided(c, "d-3", 0, 2)
	closes(c, "d-3", &turn, FaultRestoreFailed)
	again := r.clock.Now().UTC()
	r.emit(c, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: r.pol.Serial, PolicySHA256: []byte("another policy"),
		DecisionID: "d-of-another-policy", DecidedAt: again, Turn: &turn, Server: 3})
	closes(c, "d-of-another-policy", &turn, FaultRestoreFailed)
	closes(c, "d-2", nil, FaultRestoreFailed) // a record of a policy with one standby
	got := cameToNothing(r.pol, c.audit.Events(), again)
	if len(got) != 1 || !strings.Contains(got[2], "the move of turn 0 went to it and came to nothing there at "+again.Format(time.RFC3339)+": its restore failed") {
		t.Fatalf("by the log: %v (the first came to nothing at %s)", got, first)
	}
	if got := cameToNothing(r.pol, c.audit.Events(), again.Add(life-time.Second)); len(got) != 1 {
		t.Errorf("within a decision's life of it: %v", got)
	}
	if got := cameToNothing(r.pol, c.audit.Events(), again.Add(life)); len(got) != 0 {
		t.Errorf("a decision's life later: %v", got)
	}
	if got := cameToNothing(r.pol, other.audit.Events(), again); len(got) != 0 {
		t.Errorf("by the log of a custodian that saw nothing: %v", got)
	}
	for fault, says := range map[ServerFault]string{FaultRestoreRefused: "what it restored is not what was released to it", FaultReleaseRefused: "it is a machine the policy releases nothing to",
		FaultNotTaken: "it took no share", FaultNotRestored: "it had the key and no restore was confirmed", FaultNotGoneOn: "it did not go on from its restore", "of_a_later_version": "of_a_later_version"} {
		if got := fault.says(); got != says {
			t.Errorf("%q says %q", string(fault), got)
		}
	}
}
