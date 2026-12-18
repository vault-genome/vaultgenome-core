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
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/fleet"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/hand"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/validation/equivalence"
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
	cfg.Every, cfg.Logger = 20*time.Millisecond, slog.New(slog.NewTextHandler(&site.log, nil))
}

// handOf is the ring's hand of fleet server server on the machine of fleet
// server on, as acp-bootstrap makes it: the machine's model directory; the
// sentinel of a turn under the policy's custody of the ring in that turn,
// asking the custodians' words of the turn, under the server's key and its
// chip, its canary armed in the turn once (canaryOf); training a process
// that writes the weights once, and answering one that runs until it is
// stopped — each says what it did in the machine's marks.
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
			sn, err := sentinel.New(sentinel.Config{Source: contentdir.Source{Dir: model}, Outbox: outbox, Key: s.key, Custody: custody,
				Attestor: s.watch, AttestorKind: tee.ProviderSimulated, Parent: parent,
				Wires: []sentinel.Wire{&sentinel.PathWire{Path: canary}}, Interval: 20 * time.Millisecond, Settle: 40 * time.Millisecond})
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
// sentinel of a turn — another than gone, when that is given — and returns
// the latest it made.
func (r *ring) handRun(server uint32, turn uint64, gone *handRunOf) *handRunOf {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if v, ok := r.handRuns.Load(handKey{server, turn}); ok && v.(*handRunOf) != gone {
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
