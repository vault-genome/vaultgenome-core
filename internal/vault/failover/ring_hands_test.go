// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/fleet"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/hand"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/validation/equivalence"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The ring's rig with the hands (ring.hands): every fleet server runs as
// acp-bootstrap runs it on a server of the ring — fleet's Run, its restores
// gated, the ring's hand making the sentinel of each turn and running the
// model under it.

// handsOn makes a fleet server's daemon as acp-bootstrap makes it: with the
// ring's hand (handOf), which says what the server is; a gate on its
// restores — the hand goes on only from one that passed —; at the drill's
// pace; its log kept on its site.
func (r *ring) handsOn(cfg *fleet.Config, server, on uint32, site *ringSite) {
	cfg.Role, cfg.Hand = nil, r.handOf(server, on)
	cfg.Gate = &restorer.GateConfig{Command: door(r.t, 1.5, -2), Tolerance: equivalence.Tolerance{Atol: 1e-2, Rtol: 1e-3}, Timeout: 30 * time.Second, Required: true}
	cfg.RequireGate = receipt.GateEquivalent
	cfg.Every, cfg.Logger = 20*time.Millisecond, slog.New(slog.NewTextHandler(&site.log, nil))
}

// handInterval and handSettle are the pace of the sentinels the hands
// make: a heartbeat every handInterval, and a state sealed once it has not
// changed for handSettle.
const handInterval, handSettle = 20 * time.Millisecond, 40 * time.Millisecond

// handOf is the ring's hand of fleet server server on the machine of fleet
// server on, as acp-bootstrap makes it: the machine's model directory; the
// sentinel of a turn under the policy's custody of the ring in that turn,
// asking the custodians' words of the turn, under the server's key and its
// chip, its canary armed in the turn once (canaryOf), keeping the time the
// server's daemon keeps — the drill's, which it moves (pass) —; training a
// process that writes the weights once, and answering one that runs until
// it is stopped — each says what it did in the machine's marks.
func (r *ring) handOf(server, on uint32) *fleet.Hand {
	model, marks, s := r.modelOf(on), r.marksOf(on), r.servers[server-1]
	return &fleet.Hand{ModelDir: model, Start: r.pol.Fleet.Primary,
		Sentinel: func(turn uint64, outbox string, parent *bundle.Identity) (fleet.HandSentinel, error) {
			custody, err := r.pol.RingSentinelCustody(r.machineVerifiers(), turn, server)
			if err != nil {
				return nil, err
			}
			custody.Ask, custody.AskEvery, custody.Lineage = turnWords{r, turn}, 5*time.Millisecond, r.lineageOf()
			canary, err := r.canaryOf(server, turn)
			if err != nil {
				return nil, err
			}
			sn, err := sentinel.New(sentinel.Config{Source: diskOf{contentdir.Source{Dir: model}, r, on}, Outbox: outbox, Key: s.key, Custody: custody,
				Attestor: s.watch, AttestorKind: tee.ProviderSimulated, Parent: parent,
				Wires: []sentinel.Wire{&sentinel.PathWire{Path: canary}}, Interval: handInterval, Settle: handSettle,
				Clock: r.clock.Now})
			if err != nil {
				return nil, err
			}
			run := &handRunOf{Sentinel: sn, canary: canary, results: make(chan sentinel.Result, 1)}
			r.handRuns.Store(handKey{server, turn}, run)
			return run, nil
		},
		Train: &hand.Command{Argv: []string{"sh", "-c",
			`printf 'weights trained by the hand, run %s' "$$" > "$1/adapter/adapter_model.safetensors" && echo trained >> "$2"`, "train", model, marks}},
		Answer: &hand.Command{Argv: []string{"sh", "-c",
			`echo answers >> "$1"; trap 'echo stopped >> "$1"; exit 0' TERM; while :; do sleep 0.02; done`, "answer", marks}},
		Grace: 5 * time.Second, Deaf: time.Duration(r.pol.Triggers.HeartbeatTimeoutSeconds) * time.Second, Every: 20 * time.Millisecond,
		Out: io.Discard}
}

// diskOf is the model on the disk of the machine of fleet server on, as the
// server's sentinel reads it: while that disk hangs no reading ends.
type diskOf struct {
	contentdir.Source
	r  *ring
	on uint32
}

func (d diskOf) Fingerprint() (string, error) {
	if disk, hangs := d.r.hung.Load(d.on); hangs {
		disk.(*hungDisk).wait()
	}
	return d.Source.Fingerprint()
}

// hungDisk answers no reading before answers is closed; asked is closed once
// a reading waits for it.
type hungDisk struct {
	once           sync.Once
	asked, answers chan struct{}
}

func (h *hungDisk) wait() {
	h.once.Do(func() { close(h.asked) })
	<-h.answers
}

// hangs has the disk of the machine of fleet server on answer nothing until
// the function it returns is called, or the drill ends; it returns once the
// server's sentinel waits for that disk.
func (r *ring) hangs(on uint32) (answers func()) {
	r.t.Helper()
	disk := &hungDisk{asked: make(chan struct{}), answers: make(chan struct{})}
	r.hung.Store(on, disk)
	answers = sync.OnceFunc(func() {
		r.hung.Delete(on)
		close(disk.answers)
	})
	r.t.Cleanup(answers)
	select {
	case <-disk.asked:
	case <-time.After(10 * time.Second):
		r.t.Fatalf("the sentinel of fleet server %d reads nothing", on)
	}
	return answers
}

// handKey names a sentinel a hand made: by the server, and the turn.
type handKey struct {
	server uint32
	turn   uint64
}

// handRunOf is a sentinel a hand made, as the drill sees it: its canary,
// and where its run ends.
type handRunOf struct {
	*sentinel.Sentinel
	canary  string
	results chan sentinel.Result
}

func (h *handRunOf) Run(ctx context.Context) (sentinel.Result, error) {
	res, err := h.Sentinel.Run(ctx)
	h.results <- res
	return res, err
}

// handRun waits until the hand of fleet server server has made the
// sentinel of a turn — another than gone, when that is given, which ended
// with its daemon — and returns the latest it made. One that came after gone
// has written a heartbeat of its own by then (beats).
func (r *ring) handRun(server uint32, turn uint64, gone *handRunOf) *handRunOf {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if v, ok := r.handRuns.Load(handKey{server, turn}); ok && v.(*handRunOf) != gone {
			if gone != nil {
				r.beats(server, turn)
			}
			return v.(*handRunOf)
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("the hand of fleet server %d made no sentinel of turn %d", server, turn)
		}
	}
}

// turnWords are the custodians' words a hand's sentinel asks in a turn:
// those the drill has the custodians give in that turn (givesWords), and
// none before.
type turnWords struct {
	r    *ring
	turn uint64
}

func (w turnWords) Word(ctx context.Context, endpoint string) ([]byte, error) {
	if words, ok := w.r.wordsByTurn.Load(w.turn); ok {
		return words.(*keeperWords).Word(ctx, endpoint)
	}
	return nil, fmt.Errorf("no custodian gives its word in turn %d yet", w.turn)
}

// givesWords has the custodians give the hands' sentinels their words of a
// turn: those of the keepers words answers by.
func (r *ring) givesWords(turn uint64, words *keeperWords) { r.wordsByTurn.Store(turn, words) }

// canaryOf is the canary the sentinel of a fleet server watches in a turn:
// one a turn, made the first time — a server started again in the turn
// holds its sentinel's tripwire to the one it was armed on.
func (r *ring) canaryOf(server uint32, turn uint64) (string, error) {
	path := filepath.Join(r.base, fmt.Sprintf("canary-server-%d-turn-%d", server, turn))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case errors.Is(err, fs.ErrExist):
		return path, nil
	case err != nil:
		return "", err
	}
	_, err = f.WriteString("no process reads this")
	return path, errors.Join(err, f.Close())
}

// modelOf is the model's directory on the machine of fleet server on, and
// marksOf where its training and its answering say what they did.
func (r *ring) modelOf(on uint32) string { return filepath.Join(r.base, fmt.Sprintf("model-%d", on)) }
func (r *ring) marksOf(on uint32) string { return filepath.Join(r.base, fmt.Sprintf("marks-%d", on)) }

// provisions puts on the machine of fleet server on the model the ring
// starts on: the drill's state, copied.
func (r *ring) provisions(on uint32) {
	r.t.Helper()
	_, err := contentdir.Copy(r.state, r.modelOf(on))
	must(r.t, err)
}

// marks counts the times the training or the answering on the machine of
// fleet server on said what it did: "trained", "answers", "stopped".
func (r *ring) marks(on uint32, what string) int {
	r.t.Helper()
	raw, err := os.ReadFile(r.marksOf(on))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.t.Fatal(err)
	}
	return strings.Count(string(raw), what+"\n")
}

// marked waits until it said so n times.
func (r *ring) marked(on uint32, what string, n int) {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); r.marks(on, what) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatalf("on the machine of fleet server %d %q was said %d times, not %d", on, what, r.marks(on, what), n)
		}
	}
}

// payloadOf is the payload of a directory as a bundle of it holds it.
func (r *ring) payloadOf(dir string) string {
	r.t.Helper()
	snap, _, err := contentdir.CapturePayload(dir)
	must(r.t, err)
	return snap.PayloadSHA256
}

// settled waits until the sentinel of a fleet server has sealed, in a
// turn, the model on its machine as it is now, and its heartbeat names
// that generation; and returns the record.
func (r *ring) settled(server uint32, turn uint64) sentinel.SealRecord {
	r.t.Helper()
	payload := r.payloadOf(r.modelOf(server))
	outbox, pub := r.outboxOf(server, turn), r.servers[server-1].key.Public()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		chain, _, err := sentinel.ReadChain(outbox, pub)
		if err != nil || len(chain) == 0 || chain[len(chain)-1].PayloadSHA256 != payload {
			continue
		}
		if h, _, err := sentinel.ReadHeartbeat(outbox, pub); err == nil && h.Last != nil && h.Last.Generation >= chain[len(chain)-1].Generation {
			return chain[len(chain)-1]
		}
	}
	r.t.Fatalf("the sentinel of fleet server %d did not seal the model as it is in turn %d", server, turn)
	return sentinel.SealRecord{}
}

// runs runs a site's fleet server as acp-bootstrap runs it — its Run —
// until it is stopped (stopped) or the test ends.
func (r *ring) runs(site *ringSite) {
	ctx, cancel := context.WithCancel(context.Background())
	done, srv := make(chan struct{}), site.fleet
	go func() { srv.Run(ctx); close(done) }()
	site.stop = func() { cancel(); <-done }
	r.t.Cleanup(site.stop)
}

// stopped stops a site's fleet server: its Run, with the hands, and the
// server.
func (r *ring) stopped(site *ringSite) {
	if site.stop != nil {
		site.stop()
		site.stop = nil
	}
	site.fleet.Close()
}

// took waits until a site's fleet server, running, has taken the move of
// the turn the drill shows it.
func (r *ring) took(site *ringSite, turn uint64, primary uint32) {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if at, from := site.fleet.Taking(); at == turn && from == primary {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("the fleet server did not take the move of turn %d on fleet server %d", turn, primary)
		}
	}
}

// tendAll carries what every sentinel sealed to every holder, and has
// each custodian's keeper tend it.
func (r *ring) tendAll(ks map[int]*Keeper) {
	r.t.Helper()
	r.carry()
	for i := 1; i <= 3; i++ {
		ks[i].Changed()
		tend(r.t, ks[i])
	}
}

// stops has the operator give every custodian a stop list, and every
// keeper say its word anew: the list goes in the words, to the sentinel.
func (r *ring) stops(ks map[int]*Keeper, list revocation.List) {
	r.t.Helper()
	for _, c := range r.custodians {
		c.stop = list
	}
	r.tendAll(ks)
}

// counted says whether the sentinel the hand of a fleet server made for a
// turn counts a heartbeat of at, by its clock, or a later one as its last
// (sentinel.LastHeartbeat). The hand goes by that count, and a heartbeat
// is in the outbox before it counts: the write ends once the disk has it.
// A drill that read a heartbeat there and moved its clock on before it
// counted had the hand add the silence before that heartbeat to the one
// after, and stop a sentinel the policy's timeout still allows.
func (r *ring) counted(server uint32, turn uint64, at time.Time) bool {
	run, ok := r.handRuns.Load(handKey{server, turn})
	if !ok {
		return false
	}
	last, beat := run.(*handRunOf).LastHeartbeat()
	return beat && !last.Before(at)
}

// haltedBy waits until the sentinel of a fleet server says, in the newest
// heartbeat of a turn, that it is halted for the reason given under the
// stop list of the serial given, counts that heartbeat as written
// (counted), and the server says it is halted; it returns that heartbeat.
func (r *ring) haltedBy(server uint32, turn uint64, reason string, serial uint64) sentinel.Heartbeat {
	r.t.Helper()
	outbox, pub := r.outboxOf(server, turn), r.servers[server-1].key.Public()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		h, _, err := sentinel.ReadHeartbeat(outbox, pub)
		role, _, _ := r.sites[server-1].fleet.Role()
		says := err == nil && h.Status == sentinel.StatusStopped && h.Halt != nil && h.Halt.Reason == reason && h.StopSerial == serial
		if says && role == sentinel.RoleHalted && r.counted(server, turn, h.At) {
			return h
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("fleet server %d's sentinel of turn %d did not halt (%s) under stop serial %d: heartbeat %+v (%v), role %q", server, turn, reason, serial, h, err, role)
		}
	}
}

// haltSealed waits until the sentinel of a fleet server, halted as h says,
// has sealed its halt: until it writes a heartbeat a settle and a beat
// after h. The state as it is once it settles from the halt is what the
// halt seals, and nothing after it (ADR 0045, decision 3).
func (r *ring) haltSealed(server uint32, turn uint64, h sentinel.Heartbeat) {
	r.t.Helper()
	r.beatsAt(server, turn, h.At.Add(handSettle+handInterval))
}

// chainOf is what the sentinel of a fleet server sealed in a turn.
func (r *ring) chainOf(server uint32, turn uint64) []sentinel.SealRecord {
	r.t.Helper()
	chain, _, err := sentinel.ReadChain(r.outboxOf(server, turn), r.servers[server-1].key.Public())
	must(r.t, err)
	return chain
}

// decidedNothing holds every custodian's log to the ring in a turn on its
// primary, with no decision open and nothing released.
func (r *ring) decidedNothing(turn uint64, primary uint32) {
	r.t.Helper()
	for i, c := range r.custodians {
		pr, err := ReadProgress(r.pol, c.audit.Events())
		must(r.t, err)
		if pr.Ring.Turn != turn || pr.Ring.Primary != primary || pr.Open != nil || pr.Released != nil {
			r.t.Fatalf("custodian %d's log: ring %+v, open %+v, released %+v", i+1, pr.Ring, pr.Open, pr.Released)
		}
		all, err := kms.AuthorizedReleases(c.audit.Events())
		must(r.t, err)
		if len(all) != 0 {
			r.t.Fatalf("custodian %d released %+v", i+1, all)
		}
	}
}

// watchSays waits until custodian i's watch has said, as many times as
// it had not before, the state given.
func (r *ring) watchSays(i, before int, state string) {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); strings.Count(r.custodians[i-1].log.String(), state) <= before; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			said := r.custodians[i-1].log.String()
			r.t.Fatalf("custodian %d's watch did not say %q; the end of what its daemons said:\n%s", i, state, said[max(0, len(said)-4096):])
		}
	}
}

// executorRun is the run of a custodian's executor as a drill watches it:
// the custodian, its executor, and how the run ended.
type executorRun struct {
	i   int
	ex  *Executor
	rep Report
	err error
}

// watching runs custodian i's executor as its host runs it, and waits until
// its watch says the state given. The run ends on done — or when the drill
// does.
func (r *ring) watching(i int, state string, done chan<- executorRun) {
	r.t.Helper()
	before := strings.Count(r.custodians[i-1].log.String(), state)
	ex, err := New(r.executorConfig(i))
	must(r.t, err)
	beside(r.t, func(ctx context.Context) {
		rep, err := ex.Run(ctx)
		done <- executorRun{i, ex, rep, err}
	})
	r.watchSays(i, before, state)
}

// ended waits for the next run on done to end, and holds it to have ended
// with no error.
func (r *ring) ended(done <-chan executorRun) executorRun {
	r.t.Helper()
	select {
	case d := <-done:
		if d.err != nil {
			r.t.Fatalf("custodian %d's executor: %v", d.i, d.err)
		}
		return d
	case <-time.After(10 * time.Second):
		r.t.Fatal("no custodian's executor ended its run")
		return executorRun{}
	}
}

// restoredBy waits for n runs on done to end, each with the restore of
// generation g confirmed on the server the move went to, and returns them
// by the custodian.
func (r *ring) restoredBy(done <-chan executorRun, n int, g sentinel.SealRecord) map[int]executorRun {
	r.t.Helper()
	runs := map[int]executorRun{}
	for range n {
		d := r.ended(done)
		if d.rep.Status != StatusRestored || d.rep.Genome == nil || d.rep.Genome.Generation != g.Generation || d.rep.Genome.BundleSHA256 != g.BundleSHA256 {
			r.t.Fatalf("custodian %d's move: %+v, genome %+v; generation %d is the one moved", d.i, d.rep, d.rep.Genome, g.Generation)
		}
		runs[d.i] = d
	}
	return runs
}

// moveDone holds the first generation of the turn a move went on in,
// first, to go on from the genome moved, from; and has each custodian of
// runs record the move done (Continue).
func (r *ring) moveDone(runs map[int]executorRun, from, first sentinel.SealRecord) {
	r.t.Helper()
	if first.ParentBundleSHA256 != from.BundleSHA256 {
		r.t.Fatalf("the first generation of the turn goes on from %s; the genome moved is %s", first.ParentBundleSHA256, from.BundleSHA256)
	}
	for i, d := range runs {
		released, err := ReleasedBy(d.rep)
		must(r.t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cr, err := d.ex.Continue(ctx, released)
		cancel()
		if err != nil {
			r.t.Fatalf("custodian %d did not record the move done: %v", i, err)
		}
		if cr.Generation != first.Generation || cr.ParentGeneration != from.Generation {
			r.t.Fatalf("custodian %d recorded the move as %+v; the first generation is %d, after %d", i, cr, first.Generation, from.Generation)
		}
	}
}

// cuts cuts fleet server server off from the custodians given: nothing its
// sentinel writes reaches their copies (carry). Given none, it is heard
// again.
func (r *ring) cuts(server uint32, custodians ...int) {
	off := map[string]bool{}
	for _, i := range custodians {
		off[fmt.Sprintf("custodian-%d", i)] = true
	}
	r.cut.Store(server, off)
}

// cutOff says whether fleet server server is cut off from holder (cuts,
// lost).
func (r *ring) cutOff(server uint32, holder string) bool {
	off, ok := r.cut.Load(server)
	return ok && off.(map[string]bool)[holder]
}

// lost loses the machine of fleet server server: what its sentinel wrote
// until now reaches every holder, and nothing it writes after does — a
// machine lost says no last word —; then its daemon, its hand and its
// sentinel are gone, and nothing answers at its endpoint.
func (r *ring) lost(server uint32) {
	r.t.Helper()
	r.carry()
	off := map[string]bool{}
	for i := 1; i <= len(r.custodians); i++ {
		off[fmt.Sprintf("custodian-%d", i)] = true
	}
	for s := 1; s <= len(r.servers); s++ {
		off[fmt.Sprintf("server-%d", s)] = true
	}
	r.cut.Store(server, off)
	site := r.sites[server-1]
	r.stopped(site)
	site.routes.Store(nil)
}

// beatsAt waits until the sentinel of a fleet server has written, in a
// turn, a heartbeat at a time no earlier than at by its clock, and counts
// it as written (counted).
func (r *ring) beatsAt(server uint32, turn uint64, at time.Time) {
	r.t.Helper()
	outbox, pub := r.outboxOf(server, turn), r.servers[server-1].key.Public()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if h, _, err := sentinel.ReadHeartbeat(outbox, pub); err == nil && !h.At.Before(at) && r.counted(server, turn, at) {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("the sentinel of fleet server %d wrote no heartbeat at %s or later in turn %d", server, at, turn)
		}
	}
}

// keepsUp has the keepers given answer the newest heartbeat of the
// sentinel of a fleet server in a turn, as a host's keeper answers each it
// reads, and waits until that sentinel holds their words.
func (r *ring) keepsUp(server uint32, turn uint64, ks map[int]*Keeper) {
	r.t.Helper()
	r.carry()
	for _, k := range ks {
		k.Changed()
		tend(r.t, k)
	}
	r.wordsTaken(server, turn, ks)
}

// keptSentinel is a sentinel a drill keeps under its custodians' words
// while it moves the clock: the fleet server's, of a turn, and the keepers
// that answer it.
type keptSentinel struct {
	server uint32
	turn   uint64
	ks     map[int]*Keeper
}

// passKept moves the drill's clock by d in steps the lease outlasts; at
// each, every sentinel given has its keepers answer its newest heartbeat,
// and holds their words (keepsUp).
func (r *ring) passKept(d time.Duration, sentinels ...keptSentinel) {
	r.t.Helper()
	for step := 5 * time.Second; d > 0; d -= step {
		r.pass(min(step, d))
		now := r.clock.Now()
		for _, s := range sentinels {
			r.beatsAt(s.server, s.turn, now)
			r.keepsUp(s.server, s.turn, s.ks)
		}
	}
}

// standsBy waits until a fleet server says it stands by.
func (r *ring) standsBy(server uint32) {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		role, _, _ := r.sites[server-1].fleet.Role()
		if role == sentinel.RoleStandingBy {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("fleet server %d says %q, and does not stand by", server, role)
		}
	}
}

// attackerOf is custodian i's keeper of the chain of a turn on fleet server
// server in the attacker's hands: the custodian's key and chip, and its log
// as it stood when the attacker took it — what the keeper writes goes to
// that log, not to the custodian's —, keeping the chain from the server's
// outbox where it stands.
func (r *ring) attackerOf(i int, turn uint64, server uint32) *Keeper {
	r.t.Helper()
	taken := &memAudit{events: r.custodians[i-1].audit.Events()}
	cfg := r.turnKeeperConfig(i, turn, server)
	cfg.Outbox, cfg.CopyTo = r.outboxOf(server, turn), nil
	cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return act(taken.Events(), func(kind audit_event.Kind, payload []byte) error {
			_, err := taken.Emit(kind, payload, "", "", "")
			return err
		})
	}
	k, err := NewKeeper(cfg)
	must(r.t, err)
	return k
}

// goesOn has the custodians given give their words of the turn after the
// one their move was of to the fleet server it went to, and waits until its
// hand runs the sentinel of that turn under them and its training's weights
// are sealed. It returns the first generation of the turn — what was
// restored, or the training's weights where they came before the seal —
// with the keepers, once every holder has the chain (carry).
func (r *ring) goesOn(to uint32, turn uint64, custodians ...int) (sentinel.SealRecord, map[int]*Keeper) {
	r.t.Helper()
	next := map[int]*Keeper{}
	words := &keeperWords{keepers: map[string]*Keeper{}}
	for _, i := range custodians {
		next[i] = r.turnKeeper(i, turn+1, to)
		tend(r.t, next[i])
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, next[i])
	}
	trained := r.marks(to, "trained")
	r.givesWords(turn+1, words)
	r.handRun(to, turn+1, nil)
	r.heard(to, turn+1, next)
	r.wordsTaken(to, turn+1, next)
	r.marked(to, "trained", trained+1)
	r.settled(to, turn+1)
	chain, _, err := sentinel.ReadChain(r.outboxOf(to, turn+1), r.servers[to-1].key.Public())
	must(r.t, err)
	r.carry()
	return chain[0], next
}
