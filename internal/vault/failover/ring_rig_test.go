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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// ring is the quorum's rig under a policy that names a fleet (ADR 0044):
// the quorum's three custodians, and three fleet servers the drill holds
// the sentinel key and the chip of. Fleet server 1 is the primary of turn
// 0. An outbox is of one turn: what a server's sentinel writes in a turn,
// and each custodian's copy of it, stands where outboxOf says.
type ring struct {
	*quorum
	servers []ringServer
	base    string
}

func newRing(t *testing.T) *ring {
	t.Helper()
	r := &ring{quorum: newQuorum(t), base: t.TempDir()}
	fleet := &Fleet{Primary: 1}
	for i := uint32(1); i <= 3; i++ {
		key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		must(t, err)
		chip, err := tee.NewSimulated([]byte("fleet-server-v1"), bytes.Repeat([]byte{byte(0x10 + i)}, 32))
		must(t, err)
		measurements := []string{hex.EncodeToString(chip.Measurement())}
		fleet.Servers = append(fleet.Servers, FleetServer{
			Index: i, Label: fmt.Sprintf("server-%d", i), Place: fmt.Sprintf("cloud-%d", i), Kind: string(tee.ProviderSimulated),
			Endpoint: fmt.Sprintf("https://server-%d.example:8443", i), Measurements: measurements,
			Sentinel: FleetSentinel{PublicKey: key.Public().Bytes, Measurements: measurements, AttestorPublicKey: chip.PublicKey()},
		})
		r.servers = append(r.servers, ringServer{key: key, chip: chip})
	}
	// The lease of a fleet's rule is shorter than the silence the custodians
	// move at (ADR 0044, decision 7): the rule's own lease, under a silence
	// of thirty seconds.
	r.resign(func(p *Policy) {
		p.SentinelPublicKey, p.Standby, p.Fleet = nil, Standby{}, fleet
		p.Triggers.HeartbeatTimeoutSeconds = 30
	})
	var err error
	r.verifiers, err = r.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	return r
}

// outboxOf is where the sentinel of a fleet server writes in a turn, and
// each custodian's copy of it.
func (r *ring) outboxOf(server uint32, turn uint64) string {
	r.t.Helper()
	dir := filepath.Join(r.base, fmt.Sprintf("server-%d-turn-%d", server, turn))
	must(r.t, os.MkdirAll(dir, 0o755))
	return dir
}

// under is what the sentinel of a turn of the ring names itself under.
func (r *ring) under(turn uint64) said {
	return said{named: true, serial: r.pol.Serial, digest: hex.EncodeToString(r.pol.Digest()), turn: &turn}
}

// keeperConfigOf is custodian i's keeper of the chain of a turn of the
// ring, on the fleet server that is the primary in it, as its host wires
// it: under a fleet no standby is asked what it holds.
func (r *ring) keeperConfigOf(i int, turn uint64, server uint32) KeeperConfig {
	r.t.Helper()
	cfg := r.keeperConfig(i, shared_time.NewSystemClock())
	cfg.Standby, cfg.StandbyVerifier = nil, nil
	cfg.Turn, cfg.Server, cfg.Outbox = &turn, server, r.outboxOf(server, turn)
	if server >= 1 && int(server) <= len(r.servers) {
		cfg.Primary = r.servers[server-1].verifier()
	}
	return cfg
}

func (r *ring) keeperOf(i int, turn uint64, server uint32) *Keeper {
	r.t.Helper()
	k, err := NewKeeper(r.keeperConfigOf(i, turn, server))
	must(r.t, err)
	return k
}

// primary starts the sentinel of a fleet server as the primary's of a turn
// (Policy.RingSentinelCustody), in the outbox of that turn, its chip
// vouching for every record: in turn 0 on the state it is given, in a later
// turn on a tree restored from parentBundle. It asks words for the
// custodians' words, and deals by them.
func (r *ring) primary(server uint32, turn uint64, state, parentBundle string, words sentinel.WordSource) <-chan sentinel.Result {
	r.t.Helper()
	custody, err := r.pol.RingSentinelCustody(r.machineVerifiers(), turn)
	must(r.t, err)
	custody.Ask, custody.AskEvery, custody.Lineage = words, 5*time.Millisecond, r.lineageOf()
	return r.sentinelOf(server, r.outboxOf(server, turn), state, parentBundle, custody)
}

// sentinelOf starts the sentinel of a fleet server in an outbox, dealing by
// the custody it is given.
func (r *ring) sentinelOf(server uint32, outbox, state, parentBundle string, custody *sentinel.CustodyConfig) <-chan sentinel.Result {
	r.t.Helper()
	s := r.servers[server-1]
	canary := filepath.Join(r.t.TempDir(), "canary")
	must(r.t, os.WriteFile(canary, []byte("no process reads this"), 0o600))
	cfg := sentinel.Config{
		Source: dirSource{state}, Outbox: outbox, Key: s.key, Custody: custody,
		Attestor: s.chip, AttestorKind: tee.ProviderSimulated,
		Wires: []sentinel.Wire{&sentinel.PathWire{Path: canary}}, Interval: 20 * time.Millisecond, Settle: 40 * time.Millisecond,
	}
	if parentBundle != "" {
		parent, err := bundle.Identify(parentBundle)
		must(r.t, err)
		cfg.Parent = &parent
	}
	sn, err := sentinel.New(cfg)
	must(r.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan sentinel.Result, 1)
	done := make(chan struct{})
	r.t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		res, err := sn.Run(ctx)
		if err != nil {
			r.t.Errorf("the sentinel of fleet server %d in %s: %v", server, outbox, err)
		}
		out <- res
	}()
	return out
}

// sealed waits until the sentinel of a fleet server has sealed generation g
// in a turn and its heartbeat names it — a keeper takes what the heartbeat
// names —, and returns the record.
func (r *ring) sealed(server uint32, turn, g uint64) sentinel.SealRecord {
	r.t.Helper()
	return r.sealedIn(server, r.outboxOf(server, turn), g)
}

// sealedIn is sealed for the outbox the server's sentinel writes in.
func (r *ring) sealedIn(server uint32, outbox string, g uint64) sentinel.SealRecord {
	r.t.Helper()
	pub := r.servers[server-1].key.Public()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		rec, _, err := sentinel.ReadRecord(outbox, g, pub)
		switch {
		case err == nil:
			if h, _, err := sentinel.ReadHeartbeat(outbox, pub); err == nil && h.Last != nil && h.Last.Generation >= g {
				return rec
			}
		case !errors.Is(err, sentinel.ErrAbsent):
			r.t.Fatalf("generation %d of fleet server %d in %s: %v", g, server, outbox, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.t.Fatalf("fleet server %d did not seal generation %d in %s", server, g, outbox)
	return sentinel.SealRecord{}
}

// wordsTaken waits until the sentinel of a fleet server has taken, in a
// turn, the word of each of the keepers as it stands.
func (r *ring) wordsTaken(server uint32, turn uint64, ks map[int]*Keeper) {
	r.t.Helper()
	outbox := r.outboxOf(server, turn)
	for i, k := range ks {
		want := wordOf(r.t, k.Word()).Seq
		deadline := time.Now().Add(10 * time.Second)
		for {
			raw, err := os.ReadFile(filepath.Join(outbox, sentinel.WordFile(uint32(i))))
			if err == nil && wordOf(r.t, raw).Seq >= want {
				break
			}
			if time.Now().After(deadline) {
				r.t.Fatalf("the sentinel of fleet server %d did not take word %d of custodian %d in turn %d", server, want, i, turn)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// The ring's records on a custodian's log, as its executor writes them
// (ADR 0044, decision 2): the drill writes them where a test is of the
// keeper alone.

func (r *ring) emit(c *custodian, kind audit_event.Kind, payload any) {
	r.t.Helper()
	raw, err := json.Marshal(payload)
	must(r.t, err)
	_, err = c.audit.Emit(kind, raw, "", "", "")
	must(r.t, err)
}

// decided records custodian c's decision to move the genome, in a turn, to
// a fleet server.
func (r *ring) decided(c *custodian, id string, turn uint64, server uint32) {
	r.t.Helper()
	now := time.Now().UTC()
	r.emit(c, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(),
		DecisionID: ids.DecisionID(id), DecidedAt: now, TriggerAt: now, Turn: &turn, Server: server})
}

// restoredThere records that c confirmed, under a decision, the restore of
// a generation on the server the decision moves to.
func (r *ring) restoredThere(c *custodian, id string, of sentinel.SealRecord) {
	r.t.Helper()
	r.emit(c, audit_event.KindCrossCloudRestoreCompleted, restoredOn{id, of.Generation, of.BundleSHA256, time.Now().UTC()})
}

// cameToNothing records that c closed a decision whose move was not done.
func (r *ring) cameToNothing(c *custodian, id string, turn uint64) {
	r.t.Helper()
	r.emit(c, audit_event.KindFailoverNotCompleted, notCompletedPayload{DecisionID: ids.DecisionID(id), PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(), Turn: &turn})
}

// continued records on c's log that the move of a turn is done: the
// sentinel of the fleet server it went to sealed first after parent, the
// generation restored there — under c's decision id, or, where id is
// empty, by the words of the custodians it follows.
func (r *ring) continued(c *custodian, id string, turn uint64, server uint32, parent, first sentinel.SealRecord, followed ...FollowedWord) {
	r.t.Helper()
	r.emit(c, audit_event.KindChainContinued, continuedPayload{PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(), DecisionID: ids.DecisionID(id),
		Sentinel: r.servers[server-1].id(), StandbyKind: tee.ProviderSimulated, Generation: first.Generation, BundleSHA256: first.BundleSHA256,
		KeyID: ids.KeyID(first.KeyID), SealedAt: first.SealedAt, ParentGeneration: parent.Generation, ParentBundleSHA256: parent.BundleSHA256,
		RecordedAt: time.Now().UTC(), Turn: &turn, Server: server, FollowedBy: followed})
}
