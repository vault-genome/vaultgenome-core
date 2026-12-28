// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/fleet"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/copies"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	hostmachine "github.com/vault-genome/vaultgenome-core/internal/shared/machine"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// ring is the quorum's rig under a policy that names a fleet (ADR 0044):
// the quorum's three custodians, and three fleet servers the drill holds
// the sentinel key and the chip of, each at an endpoint of its own. Fleet
// server 1 is the primary of turn 0. An outbox is of one turn: what a
// server's sentinel writes in a turn, and each custodian's copy of it,
// stands where outboxOf says.
type ring struct {
	*quorum
	servers []ringServer
	sites   []*ringSite
	base    string
	// sentinels are the sentinels the drill made itself, the latest of each
	// outbox, by the outbox (sentinelOf).
	sentinels map[string]madeSentinel
	// goes is the fleet server the drill has every custodian choose for the
	// move it decides on next (drillChooser).
	goes atomic.Uint32
	// registry, when set, is the verifier registry of every custodian's
	// coordinator in place of one that verifies any chip of the fleet's: a
	// fleet server is verified by the verifier its policy's entry builds,
	// and the registry is not asked.
	registry *tee.Registry
	// copies are the custodians' own copies of the chains they tend, by the
	// custodian's number: a keeper of a custodian that has one keeps its
	// chain there (KeeperConfig.CopyTo).
	copies map[int]*ChainCopy
	// machines are what the drill has a fleet server say of its machine, by
	// the server's index (hostmachine.Resources): a server with none says
	// what the system the tests run on says of itself.
	machines sync.Map
	// ownCopies has every fleet server keep a copy of its own of the chains
	// it does not seal, and give them and its own (ADR 0044, decision 7):
	// what a server restores from, and says it holds whole, is its copy;
	// and every custodian reads its own copy of each outbox. Without it
	// every reader reads the sentinel's outbox where it stands.
	ownCopies bool
	// carriers are the copiers of the drill's holders, by holder (carry).
	carriers map[string]*copies.Copier
	// roles are what a fleet server answering at its endpoint says it is,
	// by its index (crosscloud.StatementConfig.Role), as the drill sets it
	// from one question to the next; one with none says it stands by.
	roles sync.Map
	// hands has every fleet server run as acp-bootstrap runs it on a
	// server of the ring (ring_hands_test.go): the sentinel of each turn is
	// its hand's to make. handRuns are the sentinels the hands made, the
	// latest by server and turn; wordsByTurn the custodians' words a
	// hand's sentinel asks in a turn, by the turn; hung the machines whose
	// disk hangs (hangs).
	hands       bool
	handRuns    sync.Map
	wordsByTurn sync.Map
	hung        sync.Map
	// cut names the holders each fleet server is cut off from, by the
	// server's number (cuts, lost): nothing its sentinel writes reaches
	// their copies.
	cut sync.Map
	// gateWrap, when set, wraps the release policy of every custodian's
	// coordinator the rig wires (executorConfigOf): what has a test come in
	// at the moment a release is asked.
	gateWrap func(kms.KeyReleasePolicy) kms.KeyReleasePolicy
	// gates are the gates the drill has a fleet server's restores pass, by
	// the server's number (fleet.Config.Gate): one it names for no server
	// restores with none.
	gates map[uint32]*restorer.GateConfig
}

// role is what fleet server i says it is now, by the drill's roles.
func (r *ring) role(i uint32) (sentinel.ServerRole, uint64, [][]byte) {
	if f, ok := r.roles.Load(i); ok {
		return f.(func() (sentinel.ServerRole, uint64, [][]byte))()
	}
	return sentinel.RoleStandingBy, 0, nil
}

// primaryOf has fleet server i say it is the primary of turn, with the
// custodians' words its sentinel holds in that turn's outbox.
func (r *ring) primaryOf(i uint32, turn uint64) {
	r.roles.Store(i, func() (sentinel.ServerRole, uint64, [][]byte) {
		var words [][]byte
		for c := 1; c <= len(r.pol.Custody.Custodians); c++ {
			if raw, err := os.ReadFile(filepath.Join(r.outboxOf(i, turn), sentinel.WordFile(uint32(c)))); err == nil {
				words = append(words, raw)
			}
		}
		return sentinel.RolePrimary, turn, words
	})
}

// halted has fleet server i say its sentinel stopped.
func (r *ring) halted(i uint32) {
	r.roles.Store(i, func() (sentinel.ServerRole, uint64, [][]byte) { return sentinel.RoleHalted, 0, nil })
}

// madeSentinel is a sentinel a drill made itself: the canary it watches, and
// what ends it.
type madeSentinel struct {
	canary string
	ends   func()
}

// ringSite is a fleet server at its endpoint: what answers there while a
// move goes to it (receives), and nothing before.
type ringSite struct {
	srv    *httptest.Server
	routes atomic.Pointer[http.ServeMux]
	// between, when set, stands on the way to the server (between): it says
	// whether it answered in the server's place.
	between atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
	taking  atomic.Pointer[crosscloud.Receiver]
	// fleet is the server's receiving side, on the machine of fleet server
	// on; view is the turn the drill shows it; roots are where each machine
	// at the endpoint keeps its restores, by the machine — its disk, which
	// a daemon started again finds as it left it.
	fleet *fleet.Server
	on    uint32
	view  atomic.Pointer[shownTurn]
	roots map[uint32]string
	// stop ends the Run of the server's daemon, with the hands (runs);
	// log is what its daemons said.
	stop func()
	log  lockedBuffer
}

func newRing(t *testing.T) *ring {
	t.Helper()
	// Each server is its own image under its own chip: what one attests is
	// not what another does.
	return newRingOf(t, eachItsOwnImage)
}

// between has the drill stand on the way to a fleet server: answers says
// whether it answered a request in the server's place.
func (r *ring) between(server uint32, answers func(w http.ResponseWriter, req *http.Request) bool) {
	r.sites[server-1].between.Store(&answers)
}

// eachItsOwnImage is the image of each fleet server of the rig its own.
func eachItsOwnImage(server uint32) string { return fmt.Sprintf("fleet-server-%d-v1", server) }

// newRingOfThree is newRing with a key that all three custodians' shares
// give, and no two of them.
func newRingOfThree(t *testing.T) *ring {
	t.Helper()
	return newRingWith(t, 3, 3, eachItsOwnImage)
}

// newRingOf is newRing with the image each server runs: with one image for
// all, every server attests the same measurement, and what tells one from
// another is its chip alone.
func newRingOf(t *testing.T, image func(server uint32) string) *ring {
	t.Helper()
	return newRingWith(t, 2, 3, image)
}

// newRingWith is newRingOf with the number of shares that give the key
// and the number of the fleet's servers, each in a place of its own.
func newRingWith(t *testing.T, threshold, servers int, image func(server uint32) string) *ring {
	t.Helper()
	r := &ring{quorum: newQuorumOf(t, threshold), base: t.TempDir(), sentinels: map[string]madeSentinel{}}
	fleet := &Fleet{Primary: 1}
	for i := uint32(1); i <= uint32(servers); i++ {
		server := newRingServer(t, image(i), byte(0x10+i))
		site := &ringSite{}
		site.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if between := site.between.Load(); between != nil && (*between)(w, req) {
				return
			}
			mux := site.routes.Load()
			if mux == nil {
				http.Error(w, "no move goes to this server", http.StatusServiceUnavailable)
				return
			}
			mux.ServeHTTP(w, req)
		}))
		t.Cleanup(site.srv.Close)
		entry := FleetServer{
			Index: i, Label: fmt.Sprintf("server-%d", i), Place: fmt.Sprintf("cloud-%d", i), Kind: string(tee.ProviderSimulated),
			Endpoint: site.srv.URL,
		}
		server.entry(&entry)
		fleet.Servers = append(fleet.Servers, entry)
		r.servers, r.sites = append(r.servers, server), append(r.sites, site)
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

// anyChip verifies the report of whichever of the fleet's simulated chips
// made it: a family of chips is verified by one verifier, and what tells
// one server from another is what its report attests.
type anyChip []tee.Verifier

func (a anyChip) Verify(ev tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	var first error
	for _, v := range a {
		m, err := v.Verify(ev, nonce)
		if err == nil {
			return m, nil
		}
		if first == nil {
			first = err
		}
	}
	return tee.Measurement{}, first
}

// executorConfig is custodian i's wiring under the fleet, as its host makes
// it: what it holds of each fleet server in a turn (Fleet), the drill's
// choice of the server a move goes to (goes), and a release narrowed to the
// open decision of the turn the ring is in (NewRingGate) inside its stop
// list.
func (r *ring) executorConfig(i int) Config {
	r.t.Helper()
	return r.executorConfigOf(r.custodians[i-1], fmt.Sprintf("custodian-%d", i))
}

// executorConfigOf is executorConfig for a machine of the drill — a
// custodian, or a machine of the reserve — that reads its copies as holder
// (holderOutbox).
func (r *ring) executorConfigOf(c *custodian, holder string) Config {
	r.t.Helper()
	chips, measurements := anyChip{}, [][]byte{}
	for _, s := range r.servers {
		chips = append(chips, s.verifier())
		m := s.chip.Measurement()
		measurements = append(measurements, m[:])
	}
	allow, err := kms.NewAllowListPolicy("allow-v1", map[tee.Provider][][]byte{tee.ProviderSimulated: measurements})
	must(r.t, err)
	gate, err := NewRingGate(allow, r.pol, c.audit.read)
	must(r.t, err)
	registry := tee.NewRegistryOf(map[tee.Provider]tee.Verifier{tee.ProviderSimulated: chips})
	if r.registry != nil {
		registry = r.registry
	}
	policy := kms.KeyReleasePolicy(revocation.NewGate(gate, c.stop))
	if r.gateWrap != nil {
		policy = r.gateWrap(policy)
	}
	coord, err := kms.NewCoordinator(kms.Config{
		AuditChain: c.audit, Signer: c.signer, Verifiers: registry,
		Policy:      policy,
		Transport:   c.transport,
		IDGenerator: c.ids(string(c.kid)),
		NonceSource: func(n int) ([]byte, error) { b := make([]byte, n); _, err := rand.Read(b); return b, err },
		Clock:       r.clock, SigningKeyID: c.kid, Receipts: c.transport,
	})
	must(r.t, err)
	return Config{
		Policy: r.pol, Coordinator: coord, Audit: c.audit, Events: c.audit.read,
		IDs: c.ids(string(c.kid) + "-d"), Clock: r.clock, Poll: 20 * time.Millisecond,
		Standby: c.transport, Custodian: &CustodianKeys{Keys: r.store(c), Verifiers: r.verifiers},
		Log: slog.New(slog.NewTextHandler(&c.log, nil)),
		Fleet: func(server uint32, turn uint64) string {
			if server < 1 || int(server) > len(r.servers) {
				return ""
			}
			return r.holderOutbox(holder, server, turn)
		},
		Anchors: simulatedAnchor,
		Chooser: drillChooser{r},
		Stop:    r.stopList(c),
	}
}

// drillChooser chooses for a custodian of the drill the server the drill
// names (ring.goes); it sees the turn come together nowhere else, and asks
// no server to give a share up.
type drillChooser struct{ r *ring }

func (c drillChooser) Choose(context.Context) (Chosen, error) {
	if to := c.r.goes.Load(); to != 0 {
		return Chosen{Server: to}, nil
	}
	return Chosen{}, errors.New("the drill names no server")
}

func (drillChooser) Elsewhere(context.Context, uint32) (Chosen, bool, error) {
	return Chosen{}, false, nil
}

func (drillChooser) GiveUp(context.Context, uint32, uint64, ids.DecisionID) (AskedStatement, error) {
	return AskedStatement{}, errors.New("the drill asks no server to give a share up")
}

// receives has a fleet server take the move of a turn, as the daemon of a
// fleet server does: a restorer over its copy of the outbox the turn's
// primary has, and a receiver that takes the custodians' shares released in
// a turn of this policy. It returns where the server restores.
func (r *ring) receives(server uint32, turn uint64, primary uint32) string {
	r.t.Helper()
	return r.receivesAs(server, server, turn, primary)
}

// receivesAs is receives with another machine answering at the server's
// endpoint: the chip of fleet server on, where the custodians reach server.
// The server is the fleet package's, as acp-bootstrap runs it: the first
// call for an endpoint, or one for another machine there, starts it — a
// daemon started —, and a later one has it look at the turn the drill
// now shows it.
func (r *ring) receivesAs(server, on uint32, turn uint64, primary uint32) string {
	r.t.Helper()
	site := r.sites[server-1]
	site.view.Store(&shownTurn{turn: turn, primary: primary})
	if site.fleet == nil || site.on != on {
		if site.fleet != nil {
			r.stopped(site)
		}
		site.fleet, site.on = r.fleetServer(server, on), on
		srv := site.fleet
		r.t.Cleanup(srv.Close)
		if r.hands {
			r.runs(site)
		}
	} else if r.hands {
		r.took(site, turn, primary)
	} else {
		must(r.t, site.fleet.Look())
	}
	site.taking.Store(site.fleet.Receiver())
	mux := http.NewServeMux()
	mux.Handle("/", site.fleet)
	site.routes.Store(mux)
	return site.fleet.RestoreDir(turn)
}

// startedAgain starts fleet server server's daemon again, on the machine
// that answers at its endpoint: its receiving side made anew over what it
// left on its disk.
func (r *ring) startedAgain(server uint32) {
	r.t.Helper()
	site := r.sites[server-1]
	r.stopped(site)
	site.fleet = r.fleetServer(server, site.on)
	r.t.Cleanup(site.fleet.Close)
	if r.hands {
		r.runs(site)
	}
	site.taking.Store(site.fleet.Receiver())
	mux := http.NewServeMux()
	mux.Handle("/", site.fleet)
	site.routes.Store(mux)
}

// shownTurn is the turn the drill shows a fleet server, and its primary.
type shownTurn struct {
	turn    uint64
	primary uint32
}

// fleetServer is fleet server server's receiving side on the machine of
// fleet server on, taking the move of the turn the drill shows its site:
// from the primary's outbox where every reader reads it, or from the
// server's own copy (ownCopies).
func (r *ring) fleetServer(server, on uint32) *fleet.Server {
	r.t.Helper()
	site, s := r.sites[server-1], r.servers[on-1]
	clock := shared_time.NewSystemClock()
	resolver, indices := r.signers()
	if site.roots == nil {
		site.roots = map[uint32]string{}
	}
	root, kept := site.roots[on]
	if !kept {
		root = r.t.TempDir()
		site.roots[on] = root
	}
	cfg := fleet.Config{
		PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), From: r.pol.RingFrom(), Began: r.pol.RingBegan(),
		Threshold:  r.pol.Custody.Threshold,
		Custodians: indices, Signers: resolver,
		// Under the key of its own sentinel, whichever machine answers at
		// its endpoint.
		Index: server, SentinelKey: r.servers[server-1].key,
		FleetServer: func(index uint32) (crypto.SuitePublicKey, bool) {
			if index < 1 || int(index) > len(r.servers) || index == server {
				return crypto.SuitePublicKey{}, false
			}
			return r.servers[index-1].key.Public(), true
		},
		View: func() (uint64, uint32) {
			at := site.view.Load()
			return at.turn, at.primary
		},
		SentinelOf: func(i uint32) (crypto.SuitePublicKey, bool) {
			if i < 1 || int(i) > len(r.servers) {
				return crypto.SuitePublicKey{}, false
			}
			return r.servers[i-1].key.Public(), true
		},
		ChainDir: func(primary uint32, turn uint64) string {
			if r.ownCopies && server != primary {
				return r.copyOf(fmt.Sprintf("server-%d", server), primary, turn)
			}
			return r.outboxOf(primary, turn)
		},
		RestoreRoot: root,
		Keys:        keys.NewInMemoryStore(clock), TEE: s.chip, Kind: tee.ProviderSimulated,
		Machine: func() (hostmachine.Resources, error) {
			if said, ok := r.machines.Load(server); ok {
				return said.(hostmachine.Resources), nil
			}
			return hostmachine.Read(root)
		},
		Role:        func() (sentinel.ServerRole, uint64, [][]byte) { return r.role(server) },
		Retention:   func() sentinel.Retention { return r.pol.Retention() },
		Rescan:      20 * time.Millisecond,
		BearerToken: "drill-token",
		Every:       time.Second, Clock: r.clock, Logger: slog.New(slog.DiscardHandler),
	}
	if len(r.reserve) > 0 {
		// Under a policy that names a reserve the set of custodians in force
		// is the ring's: the server hears it as acp-bootstrap has it (ADR
		// 0044, decision 9).
		cfg.SetOf = heardSet(r.pol, r.machineVerifiers())
	}
	if r.ownCopies {
		cfg.Copies = r.chainsOf(server)
	}
	if r.hands {
		r.handsOn(&cfg, server, on, site)
	}
	if gate := r.gates[server]; gate != nil {
		cfg.Gate, cfg.RequireGate = gate, receipt.GateEquivalent
	}
	srv, err := fleet.New(cfg)
	must(r.t, err)
	return srv
}

// keepsACopy gives custodian i a copy of its own of the chains it tends.
func (r *ring) keepsACopy(i int) *ChainCopy {
	r.t.Helper()
	c, err := OpenChainCopy(filepath.Join(r.t.TempDir(), "chains"))
	must(r.t, err)
	if r.copies == nil {
		r.copies = map[int]*ChainCopy{}
	}
	r.copies[i] = c
	return c
}

// recordsIn are the generations whose seal records a directory holds, by
// their file names, in their order.
func recordsIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	var out []string
	for _, e := range entries {
		if recordFileRE.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

// copyPath is where a holder — "server-2", "custodian-1" — keeps its
// copy of the chain a fleet server's sentinel sealed in a turn, and
// copyOf that place, made.
func (r *ring) copyPath(holder string, server uint32, turn uint64) string {
	return filepath.Join(r.base, "copies", holder, fmt.Sprintf("server-%d-turn-%d", server, turn))
}

func (r *ring) copyOf(holder string, server uint32, turn uint64) string {
	r.t.Helper()
	dir := r.copyPath(holder, server, turn)
	must(r.t, os.MkdirAll(dir, 0o700))
	return dir
}

// chainsOf are the chains a fleet server gives (CopiesConfig.Chain): its
// own sentinel's of a turn where that sentinel wrote, and those it keeps a
// copy of.
func (r *ring) chainsOf(server uint32) func(sid string, turn uint64) (string, bool) {
	return func(sid string, turn uint64) (string, bool) {
		for i, s := range r.servers {
			if s.id() != sid {
				continue
			}
			k := uint32(i + 1)
			dir := filepath.Join(r.base, fmt.Sprintf("server-%d-turn-%d", k, turn))
			if k != server {
				dir = r.copyPath(fmt.Sprintf("server-%d", server), k, turn)
			}
			info, err := os.Stat(dir)
			return dir, err == nil && info.IsDir()
		}
		return "", false
	}
}

// custodianOutbox is where custodian i reads the outbox of a fleet server
// in a turn: its own copy of it, which the product carries (ownCopies),
// or the sentinel's outbox where it stands.
func (r *ring) custodianOutbox(i int, server uint32, turn uint64) string {
	r.t.Helper()
	return r.holderOutbox(fmt.Sprintf("custodian-%d", i), server, turn)
}

// holderOutbox is custodianOutbox for a holder of the drill by its name: a
// custodian, or a machine of the reserve.
func (r *ring) holderOutbox(holder string, server uint32, turn uint64) string {
	r.t.Helper()
	if r.ownCopies {
		return r.copyOf(holder, server, turn)
	}
	return r.outboxOf(server, turn)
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

// turnKeeperConfig is custodian i's keeper of the chain of a turn of the
// ring, on the fleet server that is the primary in it, as its host wires
// it: under a fleet no standby is asked what it holds.
func (r *ring) turnKeeperConfig(i int, turn uint64, server uint32) KeeperConfig {
	r.t.Helper()
	cfg := r.turnKeeperConfigOf(r.custodians[i-1], fmt.Sprintf("custodian-%d", i), turn, server)
	cfg.CopyTo = r.copies[i]
	return cfg
}

// turnKeeperConfigOf is turnKeeperConfig for a machine of the drill — a
// custodian, or a machine of the reserve — that reads its copies as holder
// (holderOutbox).
func (r *ring) turnKeeperConfigOf(c *custodian, holder string, turn uint64, server uint32) KeeperConfig {
	r.t.Helper()
	cfg := r.keeperConfigOf(c, shared_time.NewSystemClock())
	cfg.Standby, cfg.StandbyVerifier = nil, nil
	cfg.Turn, cfg.Server, cfg.Outbox = &turn, server, r.holderOutbox(holder, server, turn)
	cfg.Primary, cfg.Anchors = nil, simulatedAnchor
	return cfg
}

// turnKeeper is the keeper turnKeeperConfig wires.
func (r *ring) turnKeeper(i int, turn uint64, server uint32) *Keeper {
	r.t.Helper()
	k, err := NewKeeper(r.turnKeeperConfig(i, turn, server))
	must(r.t, err)
	return k
}

// primary starts the sentinel of a fleet server as the primary's of a turn
// (Policy.RingSentinelCustody), in the outbox of that turn, its chip
// vouching for every record: in turn 0 on the state it is given, in a later
// turn on a tree restored from parentBundle, which is what it seals first
// there. It asks words for the custodians' words, and deals by them.
func (r *ring) primary(server uint32, turn uint64, state, parentBundle string, words sentinel.WordSource) (canary string, results <-chan sentinel.Result) {
	r.t.Helper()
	custody, err := r.pol.RingSentinelCustody(r.machineVerifiers(), turn, server)
	must(r.t, err)
	custody.Ask, custody.AskEvery, custody.Lineage = words, 5*time.Millisecond, r.lineageOf()
	return r.sentinelOf(server, r.outboxOf(server, turn), state, parentBundle, custody)
}

// sentinelOf starts the sentinel of a fleet server in an outbox, dealing by
// the custody it is given. It returns the canary the sentinel watches, and
// where its run ends.
func (r *ring) sentinelOf(server uint32, outbox, state, parentBundle string, custody *sentinel.CustodyConfig) (canary string, results <-chan sentinel.Result) {
	r.t.Helper()
	s := r.servers[server-1]
	// One made again in its outbox watches what the one before was armed with.
	canary = r.sentinels[outbox].canary
	if canary == "" {
		canary = filepath.Join(r.t.TempDir(), "canary")
		must(r.t, os.WriteFile(canary, []byte("no process reads this"), 0o600))
	}
	cfg := sentinel.Config{
		Source: dirSource{state}, Outbox: outbox, Key: s.key, Custody: custody,
		Attestor: s.watch, AttestorKind: tee.ProviderSimulated,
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
	ends := func() { cancel(); <-done }
	r.t.Cleanup(ends)
	r.sentinels[outbox] = madeSentinel{canary, ends}
	go func() {
		defer close(done)
		res, err := sn.Run(ctx)
		if err != nil {
			r.t.Errorf("the sentinel of fleet server %d in %s: %v", server, outbox, err)
		}
		out <- res
	}()
	return canary, out
}

// sentinelEnds ends the sentinel the drill made last for a fleet server in a
// turn (primary), as the server's daemon does when it is stopped.
func (r *ring) sentinelEnds(server uint32, turn uint64) {
	r.t.Helper()
	r.sentinels[r.outboxOf(server, turn)].ends()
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
		for !heldBySentinel(outbox, r.servers[server-1].key.Public(), i, want) {
			if time.Now().After(deadline) {
				r.t.Fatalf("the sentinel of fleet server %d did not take word %d of custodian %d in turn %d", server, want, i, turn)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// beats waits for another heartbeat of a fleet server's sentinel in a turn
// than the one that lies there: once the server was started again, for one
// of the sentinel that runs now. A word that answers a heartbeat of the one
// before lets it do nothing.
func (r *ring) beats(server uint32, turn uint64) {
	r.t.Helper()
	outbox, pub := r.outboxOf(server, turn), r.servers[server-1].key.Public()
	was, _, _ := sentinel.ReadHeartbeat(outbox, pub) // where none can be read, any is another
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if h, _, err := sentinel.ReadHeartbeat(outbox, pub); err == nil && !bytes.Equal(h.Nonce, was.Nonce) {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("the sentinel of fleet server %d wrote no other heartbeat in turn %d", server, turn)
		}
	}
}

// heard has the keepers of a turn answer the first heartbeat of the
// sentinel of the fleet server that is the turn's primary, as a host's
// keeper answers each heartbeat it reads: the sentinel of a ring goes on
// only under words that answer a heartbeat it wrote within the lease (ADR
// 0045, decision 5). It waits for that heartbeat, brings it to every
// holder's copy (carry), and tends the keepers.
func (r *ring) heard(server uint32, turn uint64, ks map[int]*Keeper) {
	r.t.Helper()
	outbox, pub := r.outboxOf(server, turn), r.servers[server-1].key.Public()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, _, err := sentinel.ReadHeartbeat(outbox, pub); err == nil {
			break
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("the sentinel of fleet server %d wrote no heartbeat in turn %d", server, turn)
		}
	}
	if r.ownCopies && r.sites[server-1].fleet == nil {
		// The custodians' copies take the heartbeat from the servers' copies
		// of the chain: the primary's own server gives its chain from its
		// start, as acp-bootstrap runs it.
		r.receives(server, turn, server)
	}
	r.carry()
	for i := 1; i <= len(r.pol.Custody.Custodians); i++ {
		tend(r.t, ks[i]) // one the turn has not is nil, and passed
	}
}

// wordsOf gives, at the endpoint of each custodian of keepers, the word its
// keeper last said made over to policy p — and to whatever else edit
// makes it over to, when given —: of p, answering the first heartbeat of
// the sentinel in outbox, holding nothing, under the custodian's chip and
// signing key. It is what a custodian of p says to the sentinel of a turn
// of p, which goes on only under such words (ADR 0045, decision 5), where
// the drill has no keeper that says it.
type wordsOf struct {
	p        Policy
	outbox   string
	sentinel crypto.SuitePublicKey
	edit     func(*sentinel.Word)
	keepers  map[string]*Keeper
	of       map[string]*custodian
	mu       sync.Mutex
	said     map[string][]byte
}

func (w *wordsOf) Word(_ context.Context, endpoint string) ([]byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if raw, ok := w.said[endpoint]; ok {
		return raw, nil
	}
	k, c := w.keepers[endpoint], w.of[endpoint]
	if k == nil || k.Word() == nil {
		return nil, errors.New("the custodian gives no word here")
	}
	h, _, err := sentinel.ReadHeartbeat(w.outbox, w.sentinel)
	if err != nil {
		return nil, err
	}
	var word sentinel.Word
	if err := json.Unmarshal(k.Word(), &word); err != nil {
		return nil, err
	}
	word.PolicySHA256, word.Answers, word.Held, word.Faults = hex.EncodeToString(w.p.Digest()), h.Nonce, nil, nil
	if w.edit != nil {
		w.edit(&word)
	}
	word.Signature, word.Alg, word.Attestation = nil, "", nil
	if word, err = sentinel.AttestWord(word, c.chip, tee.ProviderSimulated); err != nil {
		return nil, err
	}
	sign := func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) }
	if word, err = sentinel.SignWord(word, crypto.SuitePublicKey{Suite: c.vk.Suite, Bytes: c.vk.PublicKey}, sign); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(word)
	if err == nil {
		w.said[endpoint] = raw
	}
	return raw, err
}

// wordsBy gives each endpoint's word from the source it names, and none at
// another.
type wordsBy map[string]sentinel.WordSource

func (w wordsBy) Word(ctx context.Context, endpoint string) ([]byte, error) {
	if src, ok := w[endpoint]; ok {
		return src.Word(ctx, endpoint)
	}
	return nil, errors.New("the custodian gives no word here")
}

// dealtUnderOneWord deals the key of generation rec of a fleet server's
// sentinel, in outbox, anew as a server that went on under the word of
// the custodian in place keep alone would have dealt it: that custodian's
// share to the key its word beside the share offers, with the word, and
// every other share to its custodian's escrow key of the policy, with
// none — under the server's sentinel key and chip. The shares of the
// places open give the key. An honest sentinel goes on under no fewer
// words than give a key back (ADR 0045, decision 5): what a server that
// did not would have left is made here, for the custodians to be held to.
func (r *ring) dealtUnderOneWord(server uint32, outbox string, rec sentinel.SealRecord, keep int, open ...int) {
	r.t.Helper()
	doc, err := sentinel.CheckShares(outbox, rec)
	must(r.t, err)
	var shares []keyshare.Share
	for _, i := range open {
		sh, err := openShare(r.store(r.custodians[i-1]), doc, uint32(i))
		must(r.t, err)
		shares = append(shares, sh)
	}
	dek, err := keyshare.Combine(shares, rec.Custody.Commitments)
	must(r.t, err)
	to := make([]escrow.Recipient, len(doc.Shares))
	for i := range doc.Shares {
		c := r.custodians[i]
		if i+1 != keep {
			to[i] = escrow.Recipient{Key: c.escrow.PublicKey()}
			continue
		}
		priv, err := r.store(c).Private(doc.Shares[i].Custodian)
		must(r.t, err)
		to[i] = escrow.Recipient{Key: priv.PublicKey(), Word: doc.Shares[i].Word}
		priv.Clear()
	}
	anew, err := escrow.SealSharesTo(dek, rec.KeyID, doc.Threshold, to, rand.Reader)
	must(r.t, err)
	raw, err := json.Marshal(anew)
	must(r.t, err)
	must(r.t, os.WriteFile(filepath.Join(outbox, rec.Custody.Shares), raw, 0o644))
	custody := *rec.Custody
	custody.Commitments, custody.Custodians = anew.Commitments, slices.Clone(custody.Custodians)
	for i := range custody.Custodians {
		custody.Custodians[i].EscrowKey = anew.Shares[i].Custodian
	}
	rec.Custody = &custody
	s := r.servers[server-1]
	namedByItsRecord(r.t, s.key, s.watch, outbox, rec)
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
	now := r.clock.Now().UTC()
	r.emit(c, audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: r.pol.Serial, PolicySHA256: r.pol.Digest(),
		DecisionID: ids.DecisionID(id), DecidedAt: now, TriggerAt: now, Turn: &turn, Server: server})
}

// restoredThere records that c confirmed, under a decision, the restore of
// a generation on the server the decision moves to.
func (r *ring) restoredThere(c *custodian, id string, of sentinel.SealRecord) {
	r.t.Helper()
	r.emit(c, audit_event.KindCrossCloudRestoreCompleted, restoredOn{DecisionID: id, Generation: of.Generation, BundleSHA256: of.BundleSHA256, RestoredAt: r.clock.Now().UTC()})
}

// restoredIn is restoredThere with the TEE of the fleet server the move
// went to on the record.
func (r *ring) restoredIn(c *custodian, id string, of sentinel.SealRecord, server uint32) {
	r.t.Helper()
	m := r.servers[server-1].chip.Measurement()
	r.emit(c, audit_event.KindCrossCloudRestoreCompleted, restoredOn{DecisionID: id, Generation: of.Generation, BundleSHA256: of.BundleSHA256, RestoredAt: r.clock.Now().UTC(),
		Kind: tee.ProviderSimulated, Measurement: m[:]})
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
		RecordedAt: r.clock.Now().UTC(), Turn: &turn, Server: server, FollowedBy: followed})
}
