// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/internal/vault/trust"
)

// custodianHost is what `sagvd failover` is beside its watch when the
// operator's policy names this host a custodian (ADR 0042, decisions 4,
// 8 and 9): the keys its shares are encapsulated to, the keeper that takes
// the shares a sentinel deals and destroys the keys the policy no longer
// has it keep, the listener a sentinel asks for its word, and its hearing
// of the other custodians — it asks them whether they are there, at the
// endpoints the policy gives, and answers them at that listener.
//
// It tends one chain at a time. Before a failover, the primary's: the
// shares the primary's sentinel deals. After a failover whose restore was
// confirmed, under a policy that names the standby's own sentinel, the
// chain the standby continues (ADR 0041; ADR 0042, step 9a): the shares
// the standby's sentinel deals, with nothing destroyed.
type custodianHost struct {
	cfg    Config
	clock  shared_time.Clock
	mat    *materials
	pol    failover.Policy
	logger *slog.Logger
	keys   failover.CustodianKeys
	// auditKeys verifies this host's audit log by the audit key's public
	// half alone (readLog): taken once, when the host is made.
	auditKeys keys.Resolver

	server *http.Server
	ln     net.Listener
	served chan struct{}
	// faults is what the log was told of what this custodian could not give
	// another (unserved).
	faults trouble.Kinds

	// floor is held by whatever changes this custodian's log, its keys or
	// its word, one thing at a time: an act of the keeper that tends, a
	// failover for as long as it is carried out, what the run records
	// after it, or what this custodian records of the others.
	floor sync.Mutex
	// hearing is how this custodian hears the others of the set in force
	// for it (decision 8), heard the seats of that set, and hears stops its
	// asking and waits for the round under way. It asks them from the
	// moment it listens until it is closed — through a failover too —, and
	// once a re-dealing has changed the set, a hearing of the new one goes
	// on from it (followTheSet). Under mu: the listener answers the others
	// by it while the tending goroutine makes it anew. None on a machine
	// of the reserve before it comes into the set.
	hearing *hearing.Hearing
	heard   []statement.Seat
	hears   func()
	// current is the tending whose word the custodian answers with; nil
	// while there is none. primary is how tendPrimary last made the keeper
	// of the primary's chain, and tendsPrimary that it did: what a failover
	// builds a keeper of its own from (holding).
	mu           sync.Mutex
	current      *tending
	primary      failover.KeeperConfig
	tendsPrimary bool

	// kept is what this machine keeps of the re-dealings of its set, and
	// machines what verifies every machine the policy names — the reserve
	// with the custodians —, when crosscloud.custody.redealings_dir is
	// set; nil otherwise (openRedealings). inherited are the re-dealings of
	// a policy before this one that it inherits (failover.
	// InheritedRedealings). replacing is this machine as a member of the
	// re-dealings of its set, when the policy names a reserve and it tends
	// the primary's chain (redeal).
	kept      *kept.Store
	machines  failover.MachineVerifiers
	inherited []string
	replacing *failover.Replacements
	// chains is this custodian's own copy of the chains it tends
	// (failover.ChainCopy), in crosscloud.custody.keys_dir/chains: every
	// keeper of a sentinel's chain keeps it, and under a policy after the one
	// a chain was dealt under that chain is tended on from it, closed
	// (chainsBefore).
	chains *failover.ChainCopy
	// records are the records of the chains before this policy that this
	// machine keeps a copy of, by the chain's name on its log
	// (refreshRecords), and fetched the re-dealings whose dealers' copies of
	// the chains it has taken what it lacked of (chainsFrom); both under mu.
	records map[string]*failover.ChainRecords
	fetched map[string]bool
	// reserve says that this host is a machine of the policy's reserve, and
	// place the place a re-dealing that brings it in gives it — zero until
	// one does, and for a custodian of the policy, which has its own
	// (comeIn).
	reserve bool
	place   uint32
	// carrier is how this machine asks the others of its re-dealings. What
	// the rounds of the tending goroutine keep from one to the next: the
	// records that something is in force each last round of a re-dealing
	// gave, when this run took its first round in each, and what it last
	// said under each head (rounds).
	carrier failover.Carrier
	giver   failover.HTTPCarrier
	// stops reads the operator's stop list as it stands, verified, for
	// everything on this host that goes by it: a release of its failover,
	// its keepers' destructions, the rounds of its re-dealings and its
	// hearing of removals. One reader, with one memory: a list older than
	// one any of them has gone by is refused to all of them (operatorStop).
	// Each of those below reads by it, and is made where it is
	// (newCustodianHost): stops gives the list, stopsAll says whether the
	// operator's stop of everything stands, for the rounds; removals gives
	// what the list removes, for the hearing; and every keeper's
	// configuration takes its stop from it (keeperConfig). The console
	// shows the list by it, and puts the operator's next one in its place.
	stop     *operatorStop
	stops    trust.StopListSource
	stopsAll func() (bool, string, error)
	removals func() (hearing.Removals, error)
	inForce  map[string]int
	began    map[string]time.Time
	said     map[string]string

	// ring is this host's side of a ring, under a policy that names a fleet
	// (openRing): its copies of the fleet's outboxes, its board, what
	// verifies a fleet server's report. Nil under a policy that names one
	// standby. logOpen is the log as what holds the floor has it open, for
	// what reads the log beside the acts that change it (readLog).
	ring    *ringSide
	logOpen lentLog
}

// tending is one keeper of this host, and whether it has left its shares
// — a trigger fired, or its watch was stopped: from then on that keeper
// changes nothing, whatever it was waiting for. A keeper that comes after
// it has a gate of its own, so a pass of the first that is still on its
// way does nothing under the second's.
type tending struct {
	host   *custodianHost
	keeper *failover.Keeper
	// closed are the keepers of the chains closed beside the one that tends:
	// once this policy's failover is carried out, of the primary's chain it
	// closed, beside the keeper of the standby's (tendStandby); and, under
	// a policy after the one a chain was dealt under, of that chain, from
	// this custodian's own copy of it (chainsBefore); under a fleet, of each
	// turn whose move is done (tendTurn). What the custodian holds of a
	// closed chain it holds still, and its set is dealt anew with it.
	// earlier are those of them whose chains the keeper that counts counts
	// with its own: of the chains before this policy, and under a fleet of
	// the turns before.
	closed  []*failover.Keeper
	earlier []*failover.Keeper
	// after says that the keeper is the turn after's, while the move of the
	// turn the ring is in is under way (tendAfter): it holds a part of what
	// this machine holds, and no round of a re-dealing is taken beside it.
	after bool
	left  bool // under host.floor
	// word is held while the tending's word is renewed (renews); over,
	// under it, says that the custodian has left this tending: no word of
	// it is renewed after.
	word sync.Mutex
	over bool
	// failed is what the log was told of the passes over its shares that failed
	// (tend, passing). What takes the passes alone touches it.
	failed trouble.Said
}

// keepers are the tending's keepers: the one whose word is answered with,
// and the keepers of the closed chains beside it — one machine's keepers,
// as what they hold goes into its rounds (failover.Keepers).
func (t *tending) keepers() failover.Keepers {
	return append(failover.Keepers{t.keeper}, t.closed...)
}

// tend is a pass of every keeper of the tending, one after the other, each
// told of what a pass before it put on the custodian's log
// (failover.Keepers.Tend).
func (t *tending) tend(ctx context.Context) error { return t.keepers().Tend(ctx) }

// before is what the custodian's keys open in the chains before this
// policy that the tending tends closed, as each one's keeper has it from
// the custodian's copy of that chain (failover.Keeper.Opens): what the
// keeper of this policy's chain counts them by — the one that tends it, or
// after this policy's failover the one of it closed —
// (failover.KeeperConfig.Before). It is asked during that keeper's pass,
// and the passes of a tending are one after the other.
func (t *tending) before() map[string]map[ids.KeyID]uint64 {
	out := map[string]map[ids.KeyID]uint64{}
	for _, k := range t.earlier {
		for tag, of := range k.Opens() {
			if out[tag] == nil {
				out[tag] = map[ids.KeyID]uint64{}
			}
			maps.Copy(out[tag], of)
		}
	}
	return out
}

// chains are, under a policy that names one standby, the chains before it as
// this custodian's log names them (failover.KeeperConfig.Earlier): those this
// machine keeps a copy of, as of now (custodianHost.refreshRecords).
func (t *tending) chains() []string {
	t.host.mu.Lock()
	defer t.host.mu.Unlock()
	return slices.Sorted(maps.Keys(t.host.records))
}

// changed tells every keeper of the tending that something was put on the
// custodian's log beside it (failover.Keepers.Changed).
func (t *tending) changed() { t.keepers().Changed() }

// between is what a custodian does between two decisions of its own, once
// one has run out its life with no restore confirmed and before it watches
// again (ADR 0042, decisions 5 and 8): the keeper it tends with takes a
// pass, and its word is renewed for as long as the rest takes (renewing); its
// hearing takes a round in full and puts on the log what it heard — the
// failover has let the log go —; and the keeper takes its rounds, the
// decision on each custodian it holds lost among them, its passes going on a
// poll apart while the rounds wait (passing). Each round waits as long as its
// own answers take, and no trigger cuts it short: a trigger that stands
// still is a new decision, on what the custodian knows then. As first built
// it watched again at once: on servers a trigger that still stood began
// the next decision within a poll, while a question to a machine that is
// gone waits a sixth of the policy's time to hold a custodian lost for its
// answer, and between its decisions what the custodian heard of the others
// came on no log, nor was any custodian it held lost decided. After that the
// hearing's round came first, and for as long as it waited for a machine that
// is gone the primary had no word of this custodian's to go on by.
func (h *custodianHost) between(ctx context.Context, poll time.Duration) error {
	t := h.tendingNow()
	defer h.renewing(ctx, t, poll)()
	errs := []error{t.tend(ctx)}
	if hh := h.hearingNow(); hh != nil {
		errs = append(errs, hh.Pass(ctx))
	}
	return errors.Join(append(errs, h.rounds(ctx, t, h.passing(ctx, t, poll)))...)
}

// recordedBeside tells the keepers of the tending, when there is one, that
// the run put something on the custodian's log beside them (tending.changed;
// failoverRun.onTheHostsLog). It takes no floor: the run calls it once it
// has let the floor go.
func (h *custodianHost) recordedBeside() {
	if t := h.tendingNow(); t != nil {
		t.changed()
	}
}

// held is what a round deals: the genome keys every keeper of the tending
// holds, each once — the keeper of the standby's chain's, then the closed
// chain's —, as many as one opening names (failover.Keepers.Held).
func (t *tending) held() ([]string, error) { return t.keepers().Held() }

// holdings is what this machine's opening names: what every keeper of the
// tending holds, as one machine holds it (failover.Keepers.Holdings).
func (t *tending) holdings() ([]statement.Holding, error) { return t.keepers().Holdings() }

// shareOf is this machine's share of a generation in one of its sharings,
// from whichever keeper of the tending holds it (failover.Keepers.ShareOf).
func (t *tending) shareOf(keyID, sharing string) (keyshare.Share, error) {
	return t.keepers().ShareOf(keyID, sharing)
}

// sealed is what the sentinel's record of a generation says of its sharing,
// from whichever keeper of the tending holds the record
// (failover.Keepers.Sealed) — or, of a chain before this policy, from the
// records this machine keeps a copy of (custodianHost.refreshRecords): of one
// it has no keeper of, and of a record under a later policy than its keeper
// of the chain was made under, which it took from the others since.
func (t *tending) sealed(keyID string) (replace.Sealed, bool) {
	if s, ok := t.keepers().Sealed(keyID); ok {
		return s, true
	}
	return t.host.recordsSealed(keyID)
}

// chainOf is the chain a genome key's generation is of, as the keepers of
// the tending have it from the machine's log (failover.Keepers.ChainOf).
func (t *tending) chainOf(keyID string) replace.Chain { return t.keepers().ChainOf(keyID) }

// errLeft is what a keeper is told once this custodian has left the
// shares that keeper tends.
var errLeft = errors.New("failover: this custodian has left the tending of its shares")

// acts is the keeper's Acts: one act at a time on this host, and none once
// the custodian has left this tending.
func (t *tending) acts(act func() error) error {
	t.host.floor.Lock()
	defer t.host.floor.Unlock()
	if t.left {
		return errLeft
	}
	return act()
}

// renews is the keeper's Renews: a renewal of the tending's word, which
// waits for no act on this host's log, and none once the custodian has
// left this tending.
func (t *tending) renews(renew func() error) error {
	t.word.Lock()
	defer t.word.Unlock()
	if t.over {
		return errLeft
	}
	return renew()
}

// leave ends the tending: a renewal of its word and an act under way are
// let finish, and none is begun after it. A custodian decides on a failover
// only after it: no word of its extends the lease of the primary it decides
// against.
func (t *tending) leave() {
	t.word.Lock()
	t.over = true
	t.word.Unlock()
	t.host.floor.Lock()
	defer t.host.floor.Unlock()
	t.left = true
}

// setIn is the set of custodians a re-dealing left in force for this
// machine, by the re-dealing's ID, as the keeper that tends knows it: what
// a record of the chain the standby continues is held to when this host
// looks for that chain, to record it or to follow it (failover.SetResolver)
// — the policy's own for none, and the policy's own alone before any
// keeper.
func (h *custodianHost) setIn(by string) ([]failover.Custodian, failover.CustodianVerifiers, bool) {
	if t := h.tendingNow(); t != nil {
		return t.keeper.SetIn(by)
	}
	return failover.OwnSet(h.pol, h.keys.Verifiers)(by)
}

// tookBy says whether this custodian took its share of a generation by
// this very record, as its keeper has read its log (failover.Keeper.
// TookBy); nothing before a tending has begun.
func (h *custodianHost) tookBy(rec sentinel.SealRecord) bool {
	if t := h.tendingNow(); t != nil {
		return t.keeper.TookBy(rec)
	}
	return false
}

// tendingNow is the tending whose word is answered with.
func (h *custodianHost) tendingNow() *tending {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.current
}

// openCustodianKeys opens this host's keys as a custodian's: the
// directory crosscloud.custody.keys_dir names, with the escrow key of
// the policy — key_escrow_path — as its first key, and what verifies the
// reports of the custodians' chips, from this authority's verifier
// registry.
//
// From then on the store holds the escrow key: it opens the key from its
// file when a share needs it, and destroys it when the policy no longer
// has the custodian keep the shares dealt to it. The copy LoadMaterials
// opened — what proved, before anything was watched, that the key opens on
// this TEE — is cleared, so that no copy of the key outlives its
// destruction in this process (finding A9-6); mat keeps its public half.
func openCustodianKeys(cfg Config, mat *materials, pol failover.Policy) (failover.CustodianKeys, error) {
	h := cfg.CrossCloud.Custody
	if h.KeysDir == "" || h.ListenAddress == "" {
		return failover.CustodianKeys{}, fmt.Errorf("failover: policy serial %d names custodians: crosscloud.custody.keys_dir and crosscloud.custody.listen_address required (a custodian keeps a key for each share, and answers the sentinel that asks what it holds)", pol.Serial)
	}
	sealer, err := mat.TEESealer()
	if err != nil {
		return failover.CustodianKeys{}, err
	}
	store, err := sharekeys.Open(h.KeysDir, sharekeys.Sealing{Sealer: sealer, Provider: mat.Provider, Measurement: mat.Producer.Measurement()}, cfg.EscrowKeyPath())
	if err != nil {
		return failover.CustodianKeys{}, fmt.Errorf("failover: crosscloud.custody.keys_dir: %w", err)
	}
	anchors, err := verifierAnchors(cfg)
	if err != nil {
		return failover.CustodianKeys{}, err
	}
	verifiers, err := pol.CustodianVerifiers(anchors)
	if err != nil {
		return failover.CustodianKeys{}, fmt.Errorf("%w (a custodian verifies the reports on the other custodians' words: this authority's verifier registry needs an entry of each custodian's TEE kind)", err)
	}
	if mat.Escrow != nil {
		mat.Escrow.Clear()
		mat.Escrow = nil
	}
	return failover.CustodianKeys{Keys: store, Verifiers: verifiers}, nil
}

// startCustodian is a custodian between failovers: the keeper of the
// primary's chain over this host's keys and its audit log, and the
// listener that answers for its word. Nothing is listened on before the
// keeper stands.
func startCustodian(cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy, custodianKeys failover.CustodianKeys, outbox string, primary tee.Verifier, askStandbyEvery time.Duration, logger *slog.Logger) (*custodianHost, error) {
	h, err := newCustodianHost(cfg, clock, mat, pol, custodianKeys, logger)
	if err != nil {
		return nil, err
	}
	if err := h.tendPrimary(outbox, primary, askStandbyEvery); err != nil {
		return nil, err
	}
	if err := h.redeal(); err != nil {
		return nil, err
	}
	if err := h.listen(); err != nil {
		return nil, err
	}
	return h, nil
}

// errNoShareYet is what a machine of the reserve that no re-dealing has
// asked in says of a share it is asked for: it holds none.
var errNoShareYet = errors.New("failover: this machine of the reserve has come into no set yet, and holds no share")

// startReserve has h, a machine of the policy's reserve, wait until a
// re-dealing of the custodians brings it into their set (ADR 0042, decision
// 8): it keeps the re-dealings it is asked into, answers at its listener the
// custodians that deal — for a key, for what its parcel holds and each
// statement of it, for how its set came to be —, and comes in (comeIn),
// doing then what come does in the place it was given. It returns once a
// re-dealing stands for it: from then on it is a custodian in that place,
// and is run as one.
func startReserve(ctx context.Context, h *custodianHost, poll time.Duration, come func() error) error {
	h.reserve = true
	if err := h.redeal(); err != nil {
		return err
	}
	if err := h.listen(); err != nil {
		return err
	}
	if err := h.comeIn(ctx, poll, come); err != nil {
		h.Close()
		return err
	}
	// From here on it is a custodian of the set: it hears the set in force
	// for it, and is heard by it, as the others are.
	set, seats, err := h.setInForce()
	if err == nil {
		var hh *hearing.Hearing
		if hh, err = h.hearingOf(set, nil); err == nil {
			h.useHearing(hh, seats)
			h.runHearing()
		}
	}
	if err != nil {
		h.Close()
		return err
	}
	return nil
}

// comeIn waits for a re-dealing to bring this machine of the reserve into
// the custodians' set. A machine comes into one place under a policy: the
// one the first re-dealing under it that asks it in gives it — kept where it
// keeps that re-dealing, and read from there when it is started again. From
// then on it keeps shares in that place — come is what it does then: under a
// policy that names one standby it keeps the primary's chain there, under
// one that names a fleet it takes its place in the ring —, and it takes its
// rounds after each pass of its keeper, the passes going on while they wait
// for the others (passing). It asks how the set it is asked into came to
// be, when it was not shown that. It returns once a re-dealing stands for it,
// and with ctx's error when ctx ends first.
func (h *custodianHost) comeIn(ctx context.Context, poll time.Duration, come func() error) error {
	trouble := ""
	for {
		err := errors.Join(h.replacing.Learn(ctx, h.carrier, h.passing(ctx, h.tendingNow(), poll)))
		if h.place == 0 {
			var kerr error
			h.place, kerr = h.placeKept()
			err = errors.Join(err, kerr)
			if h.place != 0 {
				h.logger.Info("this machine of the reserve is asked into the custodians' set", slog.Uint64("place", uint64(h.place)))
				if err := come(); err != nil {
					return err
				}
			}
		}
		if t := h.tendingNow(); t != nil {
			err = errors.Join(err, t.tend(ctx), h.rounds(ctx, t, h.passing(ctx, t, poll)))
			if _, standing := t.keeper.Lineage(); len(standing) > 0 {
				h.logger.Info("a re-dealing stands for this machine of the reserve: it is a custodian", slog.Uint64("place", uint64(h.place)), slog.String("redealing", standing[0]))
				return nil
			}
		}
		if said := shared_errors.Unported(fmt.Sprint(err)); err != nil && said != trouble {
			trouble = said
			h.logger.Info("this machine of the reserve has not come in yet", slog.String("why", logSafe(said)))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// placeKept is the place the first re-dealing under this policy that this
// machine of the reserve keeps asks it into: 0 while it keeps none that does,
// and on a host that keeps no re-dealings. One of a policy before is none:
// what it asked this machine into came to nothing, since the operator's next
// policy names the machine in the reserve again.
func (h *custodianHost) placeKept() (uint32, error) {
	place, _, err := h.cameInto(h.pol)
	return place, err
}

// cameInto is the place the first re-dealing under policy p that this machine
// keeps asks it into, and whether it keeps one.
func (h *custodianHost) cameInto(p failover.Policy) (uint32, bool, error) {
	if h.kept == nil {
		return 0, false, nil
	}
	all, err := h.kept.Redealings()
	if err != nil {
		return 0, false, err
	}
	me, digest := string(h.mat.AuthoritySigningKeyID), hex.EncodeToString(p.Digest())
	for _, r := range all {
		if come, ok := r.Comes(); ok && come.ID == me && r.PolicySerial == p.Serial && r.PolicySHA256 == digest {
			return come.Place, true, nil
		}
	}
	return 0, false, nil
}

// startAfterFailover is a custodian started after this policy's failover,
// which its own log has carried out or followed: the custodian it was
// (startCustodian), but for the primary's chain, which it keeps closed. It
// keeps that chain and the chains before this policy beside the chain the
// standby continues, which it tends; it is a member of the re-dealings of
// its set, with all it holds of those chains; and it hears the set in force
// for it, by its keepers' reading of its log, and is heard by it. A machine
// of the reserve that a re-dealing brought into a place is that custodian,
// in that place: the place is the one the re-dealing it keeps gave it.
func startAfterFailover(cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy, custodianKeys failover.CustodianKeys, ofReserve bool,
	outbox string, primary tee.Verifier, askStandbyEvery time.Duration, standbyOutbox string, standbySentinel tee.Verifier, restored failover.Released, logger *slog.Logger) (*custodianHost, error) {
	h, err := newCustodianHost(cfg, clock, mat, pol, custodianKeys, logger)
	if err != nil {
		return nil, err
	}
	if ofReserve {
		h.reserve = true
		if h.place, err = h.placeKept(); err != nil {
			return nil, fmt.Errorf("failover: crosscloud.custody.redealings_dir: %w", err)
		}
		if h.place == 0 {
			return nil, fmt.Errorf("failover: this machine's log has the failover of policy serial %d carried out, and the policy names it in the reserve: it keeps no re-dealing that brought it into a custodian's place", pol.Serial)
		}
	}
	if err := h.keptPrimary(outbox, primary, askStandbyEvery); err != nil {
		return nil, err
	}
	if err := h.redeal(); err != nil {
		return nil, err
	}
	if err := h.tendStandby(standbyOutbox, standbySentinel, restored); err != nil {
		return nil, err
	}
	if err := h.listen(); err != nil {
		return nil, err
	}
	if ofReserve {
		// It hears the set in force for it, and is heard by it, as the
		// others are (startReserve).
		set, seats, err := h.setInForce()
		if err == nil {
			var hh *hearing.Hearing
			if hh, err = h.hearingOf(set, nil); err == nil {
				h.useHearing(hh, seats)
				h.runHearing()
			}
		}
		if err != nil {
			h.Close()
			return nil, err
		}
	}
	return h, nil
}

// newCustodianHost is a custodian's host that tends nothing yet, answers
// nobody yet and asks nobody yet. Under a policy that names a reserve it
// opens what it keeps of the re-dealings of its set: every keeper of the
// host reads them.
func newCustodianHost(cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy, custodianKeys failover.CustodianKeys, logger *slog.Logger) (*custodianHost, error) {
	h := &custodianHost{cfg: cfg, clock: clock, mat: mat, pol: pol, logger: logger, keys: custodianKeys, served: make(chan struct{}),
		records: map[string]*failover.ChainRecords{}, fetched: map[string]bool{}}
	// Every act on its log is taken with the cross-cloud keys the command
	// holds from its start, and what reads the log often verifies it by
	// the audit key's public half.
	if mat.crossCloud == nil {
		return nil, errors.New("failover: a custodian's host acts on its log with the cross-cloud keys its command holds from its start, and it holds none (materials.holdCrossCloud)")
	}
	h.auditKeys = mat.crossCloud.resolver()
	sigPol, err := cfg.Crypto.SignaturePolicy()
	if err != nil {
		return nil, fmt.Errorf("failover: crypto: %w", err)
	}
	// A custodian does not start on a stop list it cannot verify, or on an
	// older one than its log names: without a valid list nothing is
	// released, and nothing destroyed.
	events, err := h.readLog()
	if err != nil {
		return nil, fmt.Errorf("failover: the stop lists on this host's audit log: %w", err)
	}
	if h.stop, err = openOperatorStop(cfg.CrossCloud.OperatorStop, sigPol, revocation.OnRecord(events), logger); err != nil {
		return nil, fmt.Errorf("failover: crosscloud.operator_stop: %w", err)
	}
	h.stops = h.stop.list
	h.stopsAll = func() (bool, string, error) {
		list, err := h.stops()
		if err != nil || !list.StopAll {
			return false, "", err
		}
		_, why := list.Denies("", nil)
		return true, why, nil
	}
	h.removals = operatorRemovals(h.stops)
	if err := h.openRedealings(); err != nil {
		return nil, err
	}
	chains, err := failover.OpenChainCopy(filepath.Join(cfg.CrossCloud.Custody.KeysDir, chainsDir))
	if err != nil {
		return nil, fmt.Errorf("failover: crosscloud.custody.keys_dir: %w", err)
	}
	h.chains, chains.Unserved = chains, h.unserved
	return h, nil
}

// unserved says in this custodian's log what it could not give another that
// asked for it, and why: a file of its own that does not read, most often.
// The other asks again and again: it is said the first few times, and then
// once a minute (trouble.Kinds).
func (h *custodianHost) unserved(what string, err error) {
	if h.faults.New(what, err.Error(), h.clock.Now()) {
		h.logger.Log(context.Background(), levelOf(err), "this custodian could not give another what it asked for", slog.String("what", what), slog.String("err", err.Error()))
	}
}

// auditKeyResolver is this host's audit key by its public half: what
// verifies its log, and signs nothing.
type auditKeyResolver struct{ key keys.VerifyingKey }

// Resolve implements keys.Resolver: the audit key alone, for audit records.
func (r auditKeyResolver) Resolve(kid ids.KeyID, want keys.Purpose) (keys.VerifyingKey, error) {
	if kid != r.key.KeyID {
		return keys.VerifyingKey{}, shared_errors.Authority(shared_errors.CodeRequiredFieldMissing,
			fmt.Sprintf("sagvd: the audit log names the key %q; this host's audit key is %q", kid, r.key.KeyID), nil)
	}
	if want != keys.PurposeSigningAudit {
		return keys.VerifyingKey{}, shared_errors.Integrity(shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("sagvd: the audit key verifies audit records alone, not %s", want), nil)
	}
	return r.key, nil
}

// chainsDir is where in crosscloud.custody.keys_dir a custodian keeps its
// own copy of the chains it tends (failover.ChainCopy): records, shares and
// heartbeats as the sentinels signed them, and the operator's policies,
// none of them secret — the share keys of the directory read nothing there.
const chainsDir = "chains"

// openRedealings opens where this machine keeps the re-dealings of its set
// — crosscloud.custody.redealings_dir, sealed to this host's TEE; required
// under a policy that names a reserve — and what verifies every machine
// the policy names: this authority's verifier registry, an entry for each
// kind of TEE among the custodians and the reserve. Under a policy that
// names none it is opened all the same when it is set: what a re-dealing
// under a policy before made is there, and this policy may inherit it
// (failover.InheritedRedealings; ADR 0042, decisions 4 and 8).
func (h *custodianHost) openRedealings() error {
	dir := h.cfg.CrossCloud.Custody.RedealingsDir
	switch {
	case dir == "" && len(h.pol.Custody.Reserve) > 0:
		return fmt.Errorf("failover: policy serial %d names a reserve: crosscloud.custody.redealings_dir required (a custodian keeps there what it says and is dealt when its set is dealt anew)", h.pol.Serial)
	case dir == "":
		return nil
	}
	sealer, err := h.mat.TEESealer()
	if err != nil {
		return err
	}
	store, err := kept.Open(dir, sharekeys.Sealing{Sealer: sealer, Provider: h.mat.Provider, Measurement: h.mat.Producer.Measurement()})
	if err != nil {
		return fmt.Errorf("failover: crosscloud.custody.redealings_dir: %w", err)
	}
	anchors, err := verifierAnchors(h.cfg)
	if err != nil {
		return err
	}
	machines, err := h.pol.MachineVerifiers(anchors)
	if err != nil {
		return fmt.Errorf("%w (a machine of a re-dealing verifies the reports of every machine the policy names: this authority's verifier registry needs an entry of each kind of TEE among the custodians and the reserve)", err)
	}
	inherited, err := failover.InheritedRedealings(h.pol, machines, store, string(h.mat.AuthoritySigningKeyID), h.logger)
	if err != nil {
		return fmt.Errorf("failover: crosscloud.custody.redealings_dir: %w", err)
	}
	if len(inherited) > 0 {
		h.logger.Info("this policy inherits what re-dealings under a policy before made: their set is its own", slog.Any("redealings", inherited))
	}
	h.kept, h.machines, h.inherited = store, machines, inherited
	return nil
}

// goesOnWith says whether this machine keeps a re-dealing of a policy before
// this one that left this policy's own set, each machine in its place.
func (h *custodianHost) goesOnWith() (bool, error) {
	all, err := h.kept.Redealings()
	if err != nil {
		return false, fmt.Errorf("failover: crosscloud.custody.redealings_dir: %w", err)
	}
	set := h.pol.Set()
	for _, r := range all {
		if r.PolicySerial < h.pol.Serial && slices.Equal(r.To, set) {
			return true, nil
		}
	}
	return false, nil
}

// redeal makes this machine, under a policy that names a reserve, a member
// of the re-dealings of its set (ADR 0042, decision 8): what it says there
// is under the key the policy names for it and its chip's report, what it
// holds is what its keepers say — the keeper of the primary's chain, and
// after this policy's failover the keeper of the standby's with the
// primary's, closed, beside it —, and what it keeps is in
// crosscloud.custody.redealings_dir. It answers the others at its listener.
// Under a policy without a reserve no re-dealing is opened, and nothing is
// made of this: unless this machine keeps a re-dealing of a policy before
// that left this policy's own set — it goes on with that one under this
// policy, reserve or none (failover.Replacing), and answers the others of
// it, until it stands for each of them with every generation in force.
func (h *custodianHost) redeal() error {
	if h.kept == nil {
		return nil
	}
	if len(h.pol.Custody.Reserve) == 0 {
		goesOn, err := h.goesOnWith()
		if err != nil {
			return err
		}
		if !goesOn {
			return nil
		}
	}
	kc := h.keeperConfig()
	// A machine of the reserve that no re-dealing has asked in yet has no
	// keeper: it holds nothing, its set is the policy's, and nothing stands
	// for it. After this policy's failover what it holds is what the keeper
	// of the standby's chain and the keeper of the primary's, closed, hold
	// together; its lineage is its log's, which both read alike.
	rs, err := failover.NewReplacements(failover.Replacing{
		Policy: h.pol, Machines: h.machines, SigningKeyID: kc.SigningKeyID, SigningKey: kc.SigningKey, Sign: kc.Sign,
		Chip: kc.Chip, ChipKind: kc.ChipKind, Store: h.kept,
		Holds: func() ([]statement.Holding, error) {
			if t := h.tendingNow(); t != nil {
				return t.holdings()
			}
			return nil, nil
		},
		Share: func(keyID, sharing string) (keyshare.Share, error) {
			if t := h.tendingNow(); t != nil {
				return t.shareOf(keyID, sharing)
			}
			return keyshare.Share{}, errNoShareYet
		},
		Sealed: func(keyID string) (replace.Sealed, bool) {
			if t := h.tendingNow(); t != nil {
				return t.sealed(keyID)
			}
			return replace.Sealed{}, false
		},
		Lineage: func() ([][]statement.Seat, []string) {
			if t := h.tendingNow(); t != nil {
				return t.keeper.Lineage()
			}
			return nil, nil
		},
		Chain: func(keyID string) replace.Chain {
			if t := h.tendingNow(); t != nil {
				return t.chainOf(keyID)
			}
			return replace.Chain{}
		},
		Stop:    kc.Stop,
		Journal: h.redealJournal(kc.Journal),
		Clock:   h.clock, Unserved: h.unserved,
	})
	if err != nil {
		return err
	}
	client, err := peerClient(h.cfg.CrossCloud.Custody)
	if err != nil {
		return err
	}
	h.replacing, h.carrier, h.giver = rs, failover.HTTPCarrier{Client: client}, failover.HTTPCarrier{Client: client}
	h.inForce, h.began, h.said = map[string]int{}, map[string]time.Time{}, map[string]string{}
	return nil
}

// rounds takes this machine's rounds in the re-dealings of its set (ADR
// 0042, decision 8), after a pass of its keeper and never beside one
// (failover.Replacements): none while the operator's stop stands, which it
// asks again before each step, since the rounds wait for the others between
// them (stands; failover.Replacements.Stopped). It asks
// how its set came to be when a question reached it of a set it had not
// been shown (Learn); opens the replacement of a custodian it holds lost,
// once as many custodians as the threshold have decided with it that it is
// (hearing.Hearing.Decide) — the replacement by the next machine of the
// reserve of the machine in that place of the set in force
// (Replacements.Next), none when that machine was replaced already —; and
// takes a round in each re-dealing it takes part in (Replacements.Taking):
// a custodian that stays, in one it opened — until then only when it has
// decided, with that decision —; the machine that comes in, in one it was
// asked into. What a round puts in force for this custodian its
// keeper reads on before its next pass (Keeper.Changed). What could not be
// done now is said when it changes, and comes again with the next: so it is
// with all that another machine did not give (sayLeft). An error is what this
// machine could not do itself. While
// it waits for the others — for the lineage of its set, for their word on
// a custodian it holds lost, for what a round asked of them, for the
// copies of chains its dealers keep — it does what meanwhile has it do
// (failover.Meanwhile): the keeper's passes go on there (passing), and
// nothing of the rounds runs beside them.
func (h *custodianHost) rounds(ctx context.Context, t *tending, meanwhile failover.Meanwhile) error {
	rs := h.replacing
	if rs == nil {
		return nil
	}
	// The tending has ended — on a trigger, or the watch was stopped —: no
	// round begins (finding A9-4).
	if err := ctx.Err(); err != nil {
		return err
	}
	if stopped, err := h.stands(); err != nil || stopped {
		return err
	}
	if err := rs.Refresh(); err != nil {
		return err
	}
	later, err := rs.Learn(ctx, h.carrier, meanwhile)
	h.sayLeft("lineage", later)
	errs := []error{err}
	// It hears the set in force for it, whatever a round before put in
	// force: what its keeper read of its log at the pass before.
	if err := h.followTheSet(); err != nil {
		errs = append(errs, err)
	}
	var held []hearing.Holding
	hh := h.hearingNow()
	if hh != nil {
		held = hh.Lost()
	}
	for _, lost := range held {
		r, past, err := rs.Next(lost.Place, lost.ID)
		for _, s := range past {
			h.saySilent(s)
		}
		if err != nil {
			h.sayOnce(fmt.Sprintf("next %d", lost.Place), "a custodian held lost has no replacement to open", err.Error())
			continue
		}
		if opened, err := rs.Opened(r); err != nil || opened {
			// Opened: its rounds are taken below.
			errs = append(errs, err)
			continue
		}
		if stopped, err := h.stands(); err != nil || stopped {
			return errors.Join(append(errs, err)...)
		}
		if err := decide(ctx, hh, lost.Place, meanwhile); err != nil {
			h.sayOnce(fmt.Sprintf("decide %d", lost.Place), "a custodian held lost is not decided lost yet", err.Error())
			continue
		}
		h.sayOnce(fmt.Sprintf("decided %d", lost.Place), "the custodians decided a custodian lost: this custodian opens its replacement", fmt.Sprintf("%s in place %d, by the re-dealing %.12s to the machine at rank %d of the reserve", lost.ID, lost.Place, r.ID(), r.Rank))
		errs = append(errs, h.round(ctx, t, r, meanwhile))
	}
	taking, err := rs.Taking()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, r := range taking {
		// What it is dealt of a chain before this policy it holds to that
		// chain's records: taken from the dealers when it keeps no copy.
		errs = append(errs, h.chainsFrom(ctx, r, meanwhile))
		if h.stays(r) {
			// A custodian that stays deals in a re-dealing it opened; until it
			// has, it answers those that deal, and deals nothing but by its
			// own decision (above).
			if opened, err := rs.Opened(r); err != nil || !opened {
				errs = append(errs, err)
				continue
			}
		}
		errs = append(errs, h.round(ctx, t, r, meanwhile))
	}
	return errors.Join(errs...)
}

// stands says whether the operator's stop stands now, and says it once on
// this host's log: again when it stands anew, or for another reason.
func (h *custodianHost) stands() (bool, error) {
	stopped, why, err := h.stopsAll()
	if err != nil {
		return false, fmt.Errorf("%w: %w", failover.ErrStopUnread, err)
	}
	h.sayOnce("stop", "no re-dealing goes on while the operator's stop stands", why)
	return stopped, nil
}

// decide has this custodian decide with the others that the custodian in
// place is lost (hearing.Hearing.Decide). While it waits for their word it
// does what meanwhile has it do: the keeper's passes go on there
// (passing).
func decide(ctx context.Context, hh *hearing.Hearing, place uint32, meanwhile failover.Meanwhile) error {
	var err error
	meanwhile.Wait(func() { _, err = hh.Decide(ctx, place) })
	return err
}

// round is one round of this machine in a re-dealing, dealing the
// generations its keepers hold — after a failover, those of the closed chain
// beside the standby's (ADR 0042, decision 8: every share of every
// generation); its keepers are told when the round put something more in
// force for it. While it waits for the others it does what meanwhile has
// it do.
func (h *custodianHost) round(ctx context.Context, t *tending, r statement.Redealing, meanwhile failover.Meanwhile) error {
	held, err := t.held()
	if err != nil {
		return err
	}
	turned, err := h.replacing.Round(ctx, r, h.carrier, held, meanwhile)
	switch {
	case errors.Is(err, failover.ErrStopStands):
		// It came while the round waited, or since the one before.
		_, err = h.stands()
		return err
	case err != nil:
		return fmt.Errorf("failover: a round in the re-dealing %.12s: %w", r.ID(), err)
	}
	if n := len(turned.Parcel.InForce); n != h.inForce[r.ID()] {
		h.inForce[r.ID()] = n
		t.changed()
	}
	h.sayRound(r, turned)
	h.sayWaiting(r, held)
	return nil
}

// sayRound says once what a round in a re-dealing came to that is for the
// operator to know: what it left for the next round; and that it is of the
// other side. A re-dealing of the set that leaves out another holder than
// one whose openings this machine accepted it takes no part in, and that
// re-dealing stands for nobody (internal/vault/redeal, the rule of one
// side). Where the holders that stay chose two sides, none stands: the set
// opens its generations by its old sharing, and the operator's next policy
// carries it on (ADR 0042, decision 8).
func (h *custodianHost) sayRound(r statement.Redealing, turned replace.Turned) {
	h.sayLeft("round "+r.ID(), turned.Later...)
	if turned.OtherSide {
		h.sayOnce("side "+r.ID(), "this custodian accepted the openings of a re-dealing of the set that leaves another custodian out, and takes no part in this one", fmt.Sprintf("the re-dealing %.12s: %s", r.ID(), turned.Side))
	}
}

// sayLeft says once, under that head, what a round left for the next one because
// another machine did not give it, or what it gave does not hold.
func (h *custodianHost) sayLeft(head string, later ...error) {
	var what []string
	for _, err := range later {
		if err != nil {
			what = append(what, err.Error())
		}
	}
	h.sayOnce(head, "a round in a re-dealing left something for the next", shared_errors.Brief(strings.Join(what, "; "), mostLeft))
}

// mostLeft is how much of that the log is told, in bytes: a machine that gives none
// of the files of a chain says so of each.
const mostLeft = 8 << 10

// saySilent says once that the machine of the reserve a replacement brings
// in has kept silent to this custodian, which stays, for longer than the
// policy's time to hold a custodian lost, and since when: it is gone past,
// and the replacement into the same place is the one by the machine after
// it in the reserve (failover.Replacements.Next). Should it answer again
// and keep silent anew, that is said again.
func (h *custodianHost) saySilent(s failover.Silence) {
	r := s.Redealing
	come, _ := r.Comes()
	h.sayOnce("silent "+r.ID(), "the machine of the reserve a replacement brings in has kept silent to this custodian longer than the policy's time to hold a custodian lost, and is gone past",
		fmt.Sprintf("%s, by the re-dealing %.12s to the machine at rank %d of the reserve, into place %d: silent since %s", come.ID, r.ID(), r.Rank, come.Place, s.Since.UTC().Format(time.RFC3339)))
}

// sayWaiting says, once for each change, what of a re-dealing this machine
// takes part in has kept generations it holds from coming in force for it
// longer than the policy's time since this run took its first round in it
// (failover.Replacements.Waiting; waited).
func (h *custodianHost) sayWaiting(r statement.Redealing, held []string) {
	began, ok := h.began[r.ID()]
	if !ok {
		began = h.clock.Now()
		h.began[r.ID()] = began
	}
	w, err := h.replacing.Waiting(r, held)
	if err != nil {
		// What could not be read of the re-dealing the round says.
		return
	}
	head := "waiting " + r.ID()
	said, what := waited(w, r.To, began, h.clock.Now(), h.pol.Custody.LostAfter())
	if h.said[head] == what {
		return
	}
	h.said[head] = what
	if what == "" {
		return
	}
	h.logger.Warn("generations this custodian holds have not come in force for it by a re-dealing it takes part in, in the policy's time: until they do, it holds its share of each by the sharing the re-dealing replaces, and the share of the machine replaced opens them with it; a member that answers and takes no part holds them back for as long as it does, and the operator's stop list removes it (ADR 0042, decision 8)",
		slog.String("redealing", r.ID()), slog.Time("began_at", began), slog.Any("waiting", said))
}

// waitingSaid is what the host says of a re-dealing that waits: since when
// it stands for this machine, or while it does not, the machines whose
// opening and whose acceptance of the openings it has not seen; and each
// generation that waits, with the machines that hold it back. Machines are
// named with their places.
type waitingSaid struct {
	StoodAt         *time.Time `json:"stood_at,omitempty"`
	NoOpeningFrom   []string   `json:"no_opening_from,omitempty"`
	NoAgreementFrom []string   `json:"no_agreement_from,omitempty"`
	Generations     []awaited  `json:"generations"`
}

// awaited is one generation a re-dealing keeps waiting, as the host says
// it: what holds it back, by machine and place.
type awaited struct {
	Generation       uint64   `json:"generation"`
	NoDealingFrom    []string `json:"no_dealing_from,omitempty"`
	NoAcceptanceFrom []string `json:"no_acceptance_from,omitempty"`
}

// waited is what is said, at now, of what waits in a re-dealing that deals
// to the set to, in which this run took its first round at began
// (replace.Waiting): nothing while no generation this machine holds waits,
// nor before the policy's time has passed since began — a re-dealing every
// member takes part in comes in force within seconds, and a member that
// does not answer is held lost in that time. what says it all once, to be
// said when it changes.
func waited(w replace.Waiting, to []statement.Seat, began, now time.Time, lostAfter time.Duration) (*waitingSaid, string) {
	if len(w.Generations) == 0 || now.Sub(began) < lostAfter {
		return nil, ""
	}
	name := func(place uint32) string {
		for _, s := range to {
			if s.Place == place {
				return fmt.Sprintf("%s in place %d", s.ID, place)
			}
		}
		return fmt.Sprintf("place %d", place)
	}
	names := func(places []uint32) []string {
		var out []string
		for _, place := range places {
			out = append(out, name(place))
		}
		return out
	}
	said := &waitingSaid{NoOpeningFrom: names(w.Openings), NoAgreementFrom: names(w.Agreements), Generations: make([]awaited, 0, len(w.Generations))}
	if !w.Stood.IsZero() {
		stood := w.Stood
		said.StoodAt = &stood
	}
	for _, g := range w.Generations {
		said.Generations = append(said.Generations, awaited{Generation: g.Generation, NoDealingFrom: names(g.Dealings), NoAcceptanceFrom: names(g.Acceptances)})
	}
	raw, err := json.Marshal(said)
	if err != nil {
		return said, fmt.Sprintf("%+v", *said)
	}
	return said, string(raw)
}

// stays says whether this machine deals in the re-dealing: a custodian of
// the set it deals anew that is in the set it deals to.
func (h *custodianHost) stays(r statement.Redealing) bool {
	for _, d := range r.Dealers() {
		if d.ID == string(h.mat.AuthoritySigningKeyID) {
			return true
		}
	}
	return false
}

// sayOnce says in the log what the rounds came to under that head, when it
// is not what was said last; nothing when it is empty.
func (h *custodianHost) sayOnce(head, msg, what string) {
	what = shared_errors.Unported(what)
	if h.said[head] == what {
		return
	}
	h.said[head] = what
	if what != "" {
		h.logger.Info(msg, slog.String("what", what))
	}
}

// errFloorTaken is what the hearing is told when this custodian's audit
// log is another's for longer than a moment.
var errFloorTaken = fmt.Errorf("%w: a failover is being carried out on it, and what this custodian hears of the others is recorded when the failover has let it go", hearing.ErrLater)

// floorWait is how long the hearing waits for the floor: a second, and no
// more than half the time between two of its rounds, so that waiting never
// keeps it from asking at its pace. An act of the keeper is over in less;
// a failover holds the floor for as long as its decision is open.
func (h *custodianHost) floorWait() time.Duration {
	hh := h.hearingNow()
	if hh == nil {
		return time.Second
	}
	return min(time.Second, hh.Every()/2)
}

// whenTheFloorIsFree is the hearing's Acts. What this custodian records of
// the others it records when nothing else has its log, and it does not
// stand in line behind a failover: it goes on asking the others, and at a
// later round records what it has heard by then.
func (h *custodianHost) whenTheFloorIsFree(act func() error) error {
	const look = 2 * time.Millisecond
	for waited, wait := time.Duration(0), h.floorWait(); !h.floor.TryLock(); waited += look {
		if waited >= wait {
			return errFloorTaken
		}
		time.Sleep(look)
	}
	defer h.floor.Unlock()
	return act()
}

// journal is how a custodian's log is written: the act is given the
// events on it, and what adds one.
type (
	journalAct = func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error
	journal    = func(act journalAct) error
)

// onItsLog is this custodian's log for one act on it (journal), under the
// floor: opened, verified end to end, for each thing there is to record, and
// closed again, so that other releases can run meanwhile. It is opened with
// the keys the command holds, and nothing is unsealed.
func (h *custodianHost) onItsLog(act journalAct) error {
	xcc, err := openCrossCloudMaterials(h.cfg, h.clock, h.mat.crossCloud)
	if err != nil {
		return err
	}
	defer func() { _ = xcc.Close() }()
	events, err := xcc.AuditChain.Events()
	if err != nil {
		return err
	}
	return act(events, xcc.record)
}

// redealJournal is the re-dealings' Journal. What a round puts on the log
// it puts there when nothing else has the log (whenTheFloorIsFree): a
// failover holds it for as long as it is carried out. And nothing once the
// custodian has left the tending its rounds are taken in: from a trigger
// on, no round opens, deals, puts in force or destroys anything until the
// custodian tends again (finding A9-4). Whether it has left is read under
// the floor, as the keeper's acts read it (tending.acts).
func (h *custodianHost) redealJournal(write journal) journal {
	return func(act journalAct) error {
		return h.whenTheFloorIsFree(func() error {
			if t := h.tendingNow(); t != nil && t.left {
				return errLeft
			}
			return write(act)
		})
	}
}

// setInForce is the set of custodians in force for this machine: the last
// of its keeper's lineage — the policy's own until a re-dealing stands for
// it —, each machine as the policy names it, with its seats; the policy's
// while it keeps no shares.
func (h *custodianHost) setInForce() ([]failover.Custodian, []statement.Seat, error) {
	if t := h.tendingNow(); t != nil {
		sets, _ := t.keeper.Lineage()
		seats := sets[len(sets)-1]
		set, err := h.pol.InForce(seats)
		return set, seats, err
	}
	return h.pol.Custody.Custodians, h.pol.Set(), nil
}

// hearingOf builds this custodian's hearing of a set (ADR 0042, decision
// 8): from the hearing before it in this run, when there is one, which it
// goes on from (hearing.Config.Before); else from what its audit log holds
// of an earlier run. The threshold and how long a silent custodian goes
// before it is held lost are the policy's, and so is the pace: every
// custodian of a policy asks and answers at one. Each member is verified
// as the policy names it — the machines of the reserve too, once one is a
// member. The questions go to the endpoints the policy gives, verified
// under crosscloud.custody.peer_ca. What it holds lost goes on its audit
// log, when the floor is free. It reads the operator's stop list at every
// round, and holds lost a member the list removes (operatorRemovals).
func (h *custodianHost) hearingOf(set []failover.Custodian, before *hearing.Hearing) (*hearing.Hearing, error) {
	if len(set) == 0 {
		return nil, fmt.Errorf("failover: policy serial %d names no custodians: there is nobody for this host to hear", h.pol.Serial)
	}
	i := slices.IndexFunc(set, func(c failover.Custodian) bool { return c.SigningKeyID == string(h.mat.AuthoritySigningKeyID) })
	if i < 0 {
		return nil, fmt.Errorf("failover: this machine, %s, is no member of the set in force for it: there is nobody for it to hear", h.mat.AuthoritySigningKeyID)
	}
	verifiers := h.keys.Verifiers
	if h.machines != nil {
		verifiers = h.machines.In(set)
	}
	hc, err := h.pol.Hearing(set, set[i], verifiers)
	if err != nil {
		return nil, err
	}
	client, err := peerClient(h.cfg.CrossCloud.Custody)
	if err != nil {
		return nil, err
	}
	kc := h.keeperConfig()
	hc.Sign, hc.Chip, hc.ChipKind = kc.Sign, kc.Chip, kc.ChipKind
	hc.Ask, hc.Clock, hc.Journal, hc.Acts, hc.Log = hearing.HTTP{Client: client}, h.clock, kc.Journal, h.whenTheFloorIsFree, h.logger
	hc.Removals = h.removals
	hc.Before = before
	return hearing.New(hc)
}

// hearingNow is this custodian's hearing of the set in force for it, and
// useHearing makes one that: none before it hears anybody.
func (h *custodianHost) hearingNow() *hearing.Hearing {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hearing
}

func (h *custodianHost) useHearing(hh *hearing.Hearing, seats []statement.Seat) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hearing, h.heard = hh, seats
}

// runHearing starts the rounds of questions of the hearing in use, and
// stopHearing stops them and waits for the round under way.
func (h *custodianHost) runHearing() {
	asking, stop := context.WithCancel(context.Background())
	asked := make(chan struct{})
	h.mu.Lock()
	hh := h.hearing
	h.hears = func() {
		stop()
		<-asked
	}
	h.mu.Unlock()
	go func() {
		defer close(asked)
		hh.Run(asking)
	}()
}

func (h *custodianHost) stopHearing() {
	h.mu.Lock()
	hears := h.hears
	h.hears = nil
	h.mu.Unlock()
	if hears != nil {
		hears()
	}
}

// followTheSet has this custodian hear the set in force for it. When its
// keeper's lineage has come to another set than the one it hears — a
// re-dealing stands for it —, the rounds of the hearing of the set before
// are stopped, and a hearing of the new set goes on from it: the machine
// that came in is asked and answered, the one it replaced is not, and of
// each member that stays it counts on (hearing.Config.Before). A machine
// that hears nobody yet — of the reserve, before it comes in — has nothing
// to follow.
func (h *custodianHost) followTheSet() error {
	before := h.hearingNow()
	if before == nil {
		return nil
	}
	set, seats, err := h.setInForce()
	if err != nil {
		return err
	}
	h.mu.Lock()
	heard := h.heard
	h.mu.Unlock()
	if slices.Equal(heard, seats) {
		return nil
	}
	h.stopHearing()
	next, err := h.hearingOf(set, before)
	if err != nil {
		// Nothing of the hearing before was taken: it goes on, and the new
		// set is tried again at the next rounds.
		h.runHearing()
		return fmt.Errorf("failover: the hearing of the set in force for this custodian: %w", err)
	}
	h.useHearing(next, seats)
	h.runHearing()
	h.logger.Info("this custodian hears the set in force for it", slog.Any("set", seats))
	return nil
}

// question is the route of the others' questions whether this custodian is
// there, and whether it holds one lost: to its hearing of the set in force,
// none before it hears anybody.
func (h *custodianHost) question(w http.ResponseWriter, r *http.Request) {
	hh := h.hearingNow()
	if hh == nil {
		http.Error(w, "this machine hears no custodian yet: it is of the reserve, and has come into no set", http.StatusNotFound)
		return
	}
	hh.ServeHTTP(w, r)
}

// peerClient is the HTTP client this custodian asks the others with: the
// system's roots, or the bundle crosscloud.custody.peer_ca names. It
// shows no certificate of its own: a question is under its asker's
// signature. How long an answer is waited for is the hearing's to say,
// with each question. It lets go of an idle connection before the other
// custodian's server does (internal/shared/idle).
func peerClient(hc CustodianHostConfig) (*http.Client, error) {
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}, MaxIdleConnsPerHost: 2, IdleConnTimeout: idle.Asker}
	if hc.PeerCA != "" {
		pemBytes, err := os.ReadFile(hc.PeerCA)
		if err != nil {
			return nil, fmt.Errorf("failover: crosscloud.custody.peer_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("failover: crosscloud.custody.peer_ca: %s holds no certificate", hc.PeerCA)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	// No redirect is followed: a machine of the set answers at the endpoint
	// the operator's policy names, and an answer that sends this custodian
	// to another address is that answer, with its status.
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// sign signs under the key the policy names for this machine.
func (h *custodianHost) sign(msg []byte) ([]byte, error) {
	return h.mat.Store.Sign(h.mat.AuthoritySigningKeyID, keys.PurposeSigningAuthority, msg)
}

// keeperConfig is what every keeper of this host has: the policy, its
// keys, the key it signs its word under, its chip, and its audit log.
func (h *custodianHost) keeperConfig() failover.KeeperConfig {
	mat := h.mat
	kc := failover.KeeperConfig{
		Policy: h.pol, CustodianKeys: h.keys,
		SigningKeyID: mat.AuthoritySigningKeyID,
		SigningKey:   crypto.SuitePublicKey{Suite: mat.AuthoritySigningSuite, Bytes: mat.AuthoritySigningPublicKey},
		Sign:         h.sign,
		Chip:         mat.Producer, ChipKind: mat.Provider, Clock: h.clock, Log: h.logger,
		// The operator's stop, under which a keeper destroys nothing: by the
		// host's one reader of the list.
		Stop: failover.StopList(h.stops),
		// Its own copy of the chain it tends, which a policy after this one
		// tends that chain on from (chainsBefore).
		CopyTo:  h.chains,
		Journal: h.onItsLog,
	}
	if h.kept != nil {
		// What a re-dealing put in force for it, the lineage it was shown when
		// it came into its set, and what verifies the machines of a set a
		// re-dealing left.
		kc.Machines, kc.Redealt, kc.Shown = h.machines, failover.KeptShares(h.kept), h.kept.Lineage
		// What this policy inherits of re-dealings under a policy before it,
		// and as of now: a re-dealing of a policy before it that this machine
		// goes on with under it may come to stand for it only then
		// (failover.KeeperConfig.Inherits). Asked at each pass while that is
		// so, and said by the keeper when it is: nothing said here.
		kc.Inherited = h.inherited
		me := string(mat.AuthoritySigningKeyID)
		kc.Inherits = func() ([]string, error) {
			return failover.InheritedRedealings(h.pol, h.machines, h.kept, me, nil)
		}
		// Its word names what it can show of its lineage (Replacements.Shows):
		// nothing before its re-dealings are opened (redeal).
		kc.Shows = func() string {
			if h.replacing == nil {
				return ""
			}
			return h.replacing.Shows()
		}
	}
	kc.Place = h.place
	return kc
}

// tendPrimary makes this host the keeper of the primary's chain: outbox
// is its copy of the primary's outbox, and primary verifies the primary
// chip's reports when the policy pins it. The keeper asks the standby what
// it holds whole before it destroys a key, no more often than
// askStandbyEvery: by the transport and the verifier a release to that
// standby uses. And it destroys nothing while the operator's stop list,
// read anew each time, stops everything or refuses that standby.
func (h *custodianHost) tendPrimary(outbox string, primary tee.Verifier, askStandbyEvery time.Duration) error {
	kc, err := h.primaryKeeper(outbox, primary, askStandbyEvery)
	if err != nil {
		return err
	}
	before, err := h.chainsBefore(kc.Stop)
	if err != nil {
		return err
	}
	if err := h.take(kc, before...); err != nil {
		return err
	}
	h.mu.Lock()
	h.primary, h.tendsPrimary = kc, true
	h.mu.Unlock()
	return nil
}

// primaryKeeper is the keeper of the primary's chain as this host makes it
// (tendPrimary), not made yet: on its copy of the primary's outbox, with the
// way to the standby and the operator's stop.
func (h *custodianHost) primaryKeeper(outbox string, primary tee.Verifier, askStandbyEvery time.Duration) (failover.KeeperConfig, error) {
	registry, err := loadVerifierRegistry(h.cfg.CrossCloud.VerifierRegistryPath, h.cfg.CrossCloud.InsecureSimulatedDestinations)
	if err != nil {
		return failover.KeeperConfig{}, err
	}
	standby, err := registry.Resolve(tee.Provider(h.pol.Standby.Kind))
	if err != nil {
		return failover.KeeperConfig{}, fmt.Errorf("failover: the policy's standby is %s, and this authority has no verifier for it: %w", h.pol.Standby.Kind, err)
	}
	kc := h.keeperConfig()
	kc.Outbox, kc.Primary = outbox, primary
	// The standby is asked by the transport the command holds
	// (crossCloudKeys).
	kc.Standby, kc.StandbyVerifier, kc.AskStandbyEvery = h.mat.crossCloud.transport, standby, askStandbyEvery
	return kc, nil
}

// keptPrimary has a host that is started after this policy's failover keep
// the primary's chain as it kept it before: the keeper of that chain is not
// made — what the primary's sentinel deals after the failover is no
// generation of the chain the standby continues, and no pass of an open
// keeper takes it —, and tendStandby makes it closed, beside the keeper of
// the standby's chain, with the chains before this policy (ADR 0042,
// decision 11).
func (h *custodianHost) keptPrimary(outbox string, primary tee.Verifier, askStandbyEvery time.Duration) error {
	kc, err := h.primaryKeeper(outbox, primary, askStandbyEvery)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.primary, h.tendsPrimary = kc, true
	h.mu.Unlock()
	return nil
}

// chainsBefore are the keepers of the chains before this policy's that this
// custodian keeps its own copy of (failover.ChainCopy.ChainsBefore), each
// closed: of a sentinel this policy names neither as the primary's nor as the
// standby's, and, of a ring that goes on under this policy, of the turns before
// the one it takes the ring up in. Each is under the newest policy before this
// one that the chain was sealed under, kept with the copy and verified under
// the operator's key, and tended from the copy, under this policy
// (failover.KeeperConfig.Under). The key of a share a re-dealing replaced
// goes once the new share is in force, as it went — a re-dealing under that
// policy, or under one after it up to this one. What opens a generation
// this policy no longer keeps goes by this policy's count, on its standby's
// word, or on what the fleet holds whole: the keeper of a chain before counts
// nothing and is given no standby — the standby of the policy before answers
// for nothing under this one —, and the keeper of this policy's chain, or
// after this policy's failover the keeper of it closed, counts the keys of
// that chain by what the copy shows them to open (failover.KeeperConfig.Before,
// take), and the shares a re-dealing made of its generations by their
// generations. A replacement under this policy deals its generations anew with
// this policy's (held), and holds what is dealt of them to the sentinel's
// records there (sealed) — ADR 0042, decision 8, under the operator's next
// policy. A machine that came into its place by a re-dealing under that policy
// keeps shares of that chain in the place the re-dealing gave it; one that
// has no place in that policy's set holds nothing of the chain by its
// sentinel's sharing, and no keeper of it is made: what a re-dealing deals it
// of the chain, the keeper of this policy's chain keeps.
func (h *custodianHost) chainsBefore(stop failover.StopList) ([]failover.KeeperConfig, error) {
	chains, err := h.refreshRecords()
	if err != nil {
		return nil, err
	}
	var out []failover.KeeperConfig
	for _, b := range chains {
		kc, placed, err := h.keeperBefore(b, stop)
		if err != nil {
			return nil, fmt.Errorf("failover: the chain of %s, under policy serial %d: %w", b.Chain(), b.Policy.Serial, err)
		}
		if placed {
			out = append(out, kc)
		}
	}
	return out, nil
}

// keeperBefore is the keeper of a chain before this policy as chainsBefore
// has it. False when this machine had no place under the chain's policy.
func (h *custodianHost) keeperBefore(b failover.ChainBefore, stop failover.StopList) (failover.KeeperConfig, bool, error) {
	place, placed, err := h.placeUnder(b.Policy)
	if err != nil || !placed {
		return failover.KeeperConfig{}, false, err
	}
	anchors, err := verifierAnchors(h.cfg)
	if err != nil {
		return failover.KeeperConfig{}, false, err
	}
	kc := h.keeperConfig()
	kc.Policy, kc.Place, kc.Inherits = b.Policy, place, nil
	kc.Closed, kc.CopyTo, kc.Stop, kc.Under = true, nil, stop, h.pol.Serial
	if kc.Outbox, err = h.chains.Outbox(b.Name); err != nil {
		return failover.KeeperConfig{}, false, err
	}
	if kc.Verifiers, err = b.Policy.CustodianVerifiers(anchors); err != nil {
		return failover.KeeperConfig{}, false, err
	}
	if b.Turn != nil {
		kc.Turn, kc.Server, kc.Anchors = b.Turn, b.Server, anchors
	} else if kc.Primary, err = primaryVerifier(h.cfg, b.Policy); err != nil {
		return failover.KeeperConfig{}, false, err
	}
	if h.kept != nil {
		// The re-dealings of its set this machine keeps are held to the
		// machines that policy names; a machine that keeps none — this
		// policy names no reserve, and goes on with no re-dealing — reads
		// none, and its keeper is given no machines (keeperConfig).
		if kc.Machines, err = b.Policy.MachineVerifiers(anchors); err != nil {
			return failover.KeeperConfig{}, false, err
		}
		if kc.Inherited, err = failover.InheritedRedealings(b.Policy, kc.Machines, h.kept, string(h.mat.AuthoritySigningKeyID), nil); err != nil {
			return failover.KeeperConfig{}, false, fmt.Errorf("crosscloud.custody.redealings_dir: %w", err)
		}
	}
	return kc, true, nil
}

// placeUnder is where this machine keeps shares under a policy before this
// one: its place among that policy's custodians, or, for a machine of that
// policy's reserve, the place a re-dealing under it brought it into (0, for
// one of its custodians: the policy says). False when it had none there.
func (h *custodianHost) placeUnder(p failover.Policy) (uint32, bool, error) {
	me := string(h.mat.AuthoritySigningKeyID)
	for _, c := range p.Custody.Custodians {
		if c.SigningKeyID == me {
			return 0, true, nil
		}
	}
	place, came, err := h.cameInto(p)
	if err != nil {
		return 0, false, fmt.Errorf("failover: crosscloud.custody.redealings_dir: %w", err)
	}
	return place, came, nil
}

// refreshRecords makes what this machine reads of the records of the chains
// before this policy (failover.ChainRecords): of each chain its own copy keeps
// that was closed before it, under the newest policy before it that the chain
// was sealed under (failover.ChainCopy.ChainsBefore). They are what a machine
// has of a chain it holds nothing of by its sentinel's sharing — it came into
// its place under a later policy, or was away while the others had the ring in
// that turn —: what a re-dealing deals it of the chain's generations is held to
// them (tending.sealed). Under a policy that names one standby they also say
// which chains the policy's count goes over beside its own (tending.chains). It
// returns the chains.
func (h *custodianHost) refreshRecords() ([]failover.ChainBefore, error) {
	operator, err := loadSigningPublicKey(h.cfg.CrossCloud.OperatorStop.PublicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failover: crosscloud.operator_stop.public_key_path: %w", err)
	}
	chains, err := h.chains.ChainsBefore(h.pol, operator, h.cfg.CrossCloud.OperatorStop.KeyID)
	if err != nil {
		return nil, err
	}
	views := make(map[string]*failover.ChainRecords, len(chains))
	for _, b := range chains {
		if views[b.Chain()], err = h.recordsOf(b); err != nil {
			return nil, fmt.Errorf("failover: the chain of %s, under policy serial %d: %w", b.Chain(), b.Policy.Serial, err)
		}
	}
	h.mu.Lock()
	h.records = views
	h.mu.Unlock()
	return chains, nil
}

// recordsOf reads the records of a chain before this policy, from this
// custodian's copy of it.
func (h *custodianHost) recordsOf(b failover.ChainBefore) (*failover.ChainRecords, error) {
	dir, err := h.chains.Outbox(b.Name)
	if err != nil {
		return nil, err
	}
	if b.Turn == nil {
		primary, err := primaryVerifier(h.cfg, b.Policy)
		if err != nil {
			return nil, err
		}
		return failover.NewChainRecords(dir, b.Policy, primary), nil
	}
	anchors, err := verifierAnchors(h.cfg)
	if err != nil {
		return nil, err
	}
	return failover.NewTurnRecords(dir, b.Policy, *b.Turn, b.Server, anchors)
}

// recordsSealed is what the sentinel's record of a generation of a chain
// before this policy says of its sharing, from the records this machine
// holds of that chain (refreshRecords): none when it holds no such record.
func (h *custodianHost) recordsSealed(keyID string) (replace.Sealed, bool) {
	h.mu.Lock()
	views := slices.Collect(maps.Values(h.records))
	h.mu.Unlock()
	for _, v := range views {
		if s, ok := v.Sealed(keyID); ok {
			return s, true
		}
	}
	return replace.Sealed{}, false
}

// chainsFrom has this machine keep its own copy of each chain before this
// policy that a dealer of a re-dealing it takes part in keeps a copy of,
// and hold what it is dealt of those chains' generations to their records
// (refreshRecords; ADR 0042, decision 6: what one holder of a copy may give
// another). A machine that comes into a place under this policy was in no
// set a chain before it was dealt to, and has no other way to the records
// a dealing of their generations is held to (replace.Member). Each file is
// held, as it is taken, to the operator's key or to the key of the
// sentinel the policy names (failover.ChainCopy.TakeFrom): who gives it
// does not matter. Every dealer is asked at once, and waited for no longer
// than the policy's time for an answer (Custody.AnswerWait), the machine
// doing meanwhile what meanwhile has it do; a dealer that did not give all
// by then is asked again at the next round, for what is still not here; and so
// is every one, where this machine could not keep what was given. Once all is
// here that the dealers keep, the re-dealing is not asked of again.
func (h *custodianHost) chainsFrom(ctx context.Context, r statement.Redealing, meanwhile failover.Meanwhile) error {
	h.mu.Lock()
	done := h.fetched[r.ID()]
	h.mu.Unlock()
	if done {
		return nil
	}
	members, err := h.pol.InForce(r.To)
	if err != nil {
		return err
	}
	operator, err := loadSigningPublicKey(h.cfg.CrossCloud.OperatorStop.PublicKeyPath)
	if err != nil {
		return fmt.Errorf("failover: crosscloud.operator_stop.public_key_path: %w", err)
	}
	me := string(h.mat.AuthoritySigningKeyID)
	var dealers []failover.Custodian
	for _, d := range r.Dealers() {
		if d.ID != me {
			dealers = append(dealers, members[d.Place-1])
		}
	}
	took, later, err := h.chains.TakeFrom(ctx, h.giver, dealers, failover.ChainsTake{
		Policy: h.pol, Operator: operator, OperatorKID: h.cfg.CrossCloud.OperatorStop.KeyID,
		Wait: h.pol.Custody.AnswerWait(), Meanwhile: meanwhile, Say: h.sayOnce,
	})
	h.sayLeft("chains "+r.ID(), later...)
	if took {
		_, unread := h.refreshRecords()
		err = errors.Join(err, unread)
	}
	if err != nil {
		return fmt.Errorf("failover: the copies of the chains the dealers of the re-dealing %.12s keep: %w", r.ID(), err)
	}
	if len(later) > 0 {
		return nil
	}
	h.mu.Lock()
	h.fetched[r.ID()] = true
	h.mu.Unlock()
	return nil
}

// holding is what this custodian holds between failovers, for a failover to
// hold the generation the standby names to (failover.Config.Held): a keeper
// of the primary's chain of its own, as tendPrimary last made one (under a
// fleet, of the chain of the turn the ring is in, as tendTurn last made
// one), on this host's keys — not the keeper that tends the shares, whose
// knowledge is its passes', and a pass may still be on its way when the
// watch ends. It opens no audit log of its own: the log is one handle's at
// a time, the failover's while it runs, and the keeper reads it through
// the failover's handle (events) when it is made — under a fleet a keeper
// holds its turn to the log then — and before each thing the failover asks
// (failover.Holder.ReadOn). It writes nothing there. Nil when the host has
// not tended the primary's chain.
func (h *custodianHost) holding(events func() ([]audit_event.AuditEvent, error)) (*failover.Keeper, error) {
	h.mu.Lock()
	kc, ok := h.primary, h.tendsPrimary
	h.mu.Unlock()
	if !ok {
		return nil, nil
	}
	kc.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		log, err := events()
		if err != nil {
			return err
		}
		return act(log, nil)
	}
	// The keeper that tends the chain keeps the copy of it: this one, made
	// beside it for a failover, writes nothing there.
	kc.CopyTo = nil
	return failover.NewKeeper(kc)
}

// lineage is how the set in force for this machine came to be, as it gives
// it to whoever asks (failover.Replacements.Lineage): what the failover
// carries in its handshake with the standby (failover.Config.Lineage).
// None on a host that takes part in no re-dealings.
func (h *custodianHost) lineage() ([]byte, error) {
	if h.replacing == nil {
		return nil, nil
	}
	return h.replacing.Lineage()
}

// tendStandby makes this host the keeper of the chain the standby
// continues, once the standby's restore is confirmed: standbyOutbox is its
// copy of the standby's own outbox, standbySentinel verifies the standby
// chip's reports on the records of the standby's sentinel, and restored is
// the generation that chain goes on from — the restore this custodian
// confirmed, or the parent of the record it follows —, which its words to
// that sentinel name. From then on the custodian answers that sentinel. It destroys no key on the
// policy's count; the key of a share a re-dealing replaced it destroys,
// and nothing while the operator's stop list, read anew each time, stops
// everything.
//
// Beside it the host keeps the primary's chain, closed (ADR 0042, decision
// 11): what the custodian holds of it — the shares the policy's count has
// it keep — it holds still, by a keeper made as tendPrimary last made one
// and closed. Its set is dealt anew with those generations too, so that
// once the new shares are in force the lost machine's share of them opens
// nothing (decision 8). A host that never tended the primary's chain holds
// nothing of it.
func (h *custodianHost) tendStandby(standbyOutbox string, standbySentinel tee.Verifier, restored failover.Released) error {
	kc := h.keeperConfig()
	kc.Continued, kc.Outbox, kc.Primary = true, standbyOutbox, standbySentinel
	kc.Restored = &sentinel.RestoredGeneration{Generation: restored.Generation, BundleSHA256: restored.BundleSHA256}
	h.mu.Lock()
	pc, tended := h.primary, h.tendsPrimary
	h.mu.Unlock()
	var closed []failover.KeeperConfig
	if tended {
		pc.Closed = true
		closed = append(closed, pc)
		before, err := h.chainsBefore(kc.Stop)
		if err != nil {
			return err
		}
		closed = append(closed, before...)
	}
	return h.take(kc, closed...)
}

// take builds a keeper behind a gate of its own and makes it the one whose
// word is answered with; and, when closed is given, the keepers of the
// closed chains beside it, behind the same gate. The keeper it makes, and
// the keeper of this policy's chain closed after its failover, count the
// keys of the chains before their own by what the keepers of those have
// of them (tending.before). A ring has a chain for every turn it was ever in:
// of a turn before the one this policy took it up in, a keeper is kept where
// this custodian's log has it hold something of the chain still.
func (h *custodianHost) take(kc failover.KeeperConfig, closed ...failover.KeeperConfig) error {
	t := &tending{host: h}
	kc, closed = t.given(kc, closed)
	keeper, err := failover.NewKeeper(kc)
	if err != nil {
		return err
	}
	t.keeper = keeper
	for _, cc := range closed {
		k, err := failover.NewKeeper(cc)
		if err != nil {
			of := "a chain"
			if cc.Turn != nil {
				of = fmt.Sprintf("the chain of turn %d", *cc.Turn)
			}
			return fmt.Errorf("failover: the keeper of %s closed, under policy serial %d: %w", of, cc.Policy.Serial, err)
		}
		if cc.Under != 0 && cc.Turn != nil && !k.HoldsOfItsChain() {
			continue
		}
		t.closed = append(t.closed, k)
		if !countsClosed(cc) {
			t.earlier = append(t.earlier, k)
		}
	}
	h.mu.Lock()
	h.current = t
	h.mu.Unlock()
	return nil
}

// given is what the keepers of a tending are made with: the keeper that
// tends, and the keepers of the closed chains beside it (beside), each
// under the tending's gate. The keeper that tends counts the generations of
// the chains before its own with its own — under a policy that names one
// standby it is told which those are (chains), and under a fleet it knows them
// by their turns —, and the keys of those chains by what their keepers have of
// them (before).
func (t *tending) given(kc failover.KeeperConfig, closed []failover.KeeperConfig) (failover.KeeperConfig, []failover.KeeperConfig) {
	kc.Acts, kc.Renews, kc.Before = t.acts, t.renews, t.before
	if kc.Turn == nil {
		kc.Earlier = t.chains
	}
	beside := make([]failover.KeeperConfig, len(closed))
	for i, cc := range closed {
		beside[i] = t.beside(cc)
	}
	return kc, beside
}

// beside is a keeper of a closed chain as the tending takes it beside the
// keeper that tends: under the tending's gate. The keeper of this policy's
// chain, closed after its failover, counts on this policy's standby's word
// as the keeper of the chain did before the failover, and the chains before
// this policy with it (countsClosed): the keeper of the chain the standby
// continues counts nothing. Any other keeper of a closed chain counts
// nothing.
func (t *tending) beside(cc failover.KeeperConfig) failover.KeeperConfig {
	cc.Acts = t.acts
	if countsClosed(cc) {
		cc.Before, cc.Earlier = t.before, t.chains
	}
	return cc
}

// countsClosed says whether the keeper of a closed chain keeps a policy's
// count: that of this policy's chain after its failover to the one standby. A
// chain before this policy is on this policy's count (the keeper's Under), and
// the chain of a turn whose move is done on that of the keeper of the turn the
// ring is in.
func countsClosed(cc failover.KeeperConfig) bool { return cc.Under == 0 && cc.Turn == nil }

// listen starts answering at the address the custodian's configuration
// names — a sentinel for its word, the other custodians' questions — and
// starts asking the other custodians whether they are there. Nothing is
// listened on when its hearing of them cannot be built.
func (h *custodianHost) listen() error {
	if !h.reserve {
		set, seats, err := h.setInForce()
		if err != nil {
			return err
		}
		hh, err := h.hearingOf(set, nil)
		if err != nil {
			return err
		}
		h.useHearing(hh, seats)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+sentinel.WordPath, h.word)
	mux.HandleFunc("POST "+hearing.QuestionPath, h.question)
	// Its own copy of the chains it tends, to whoever asks: what it gives
	// authenticates itself (failover.ChainCopy; ADR 0042, decision 6).
	mux.HandleFunc("GET "+failover.ChainsPath, h.chains.ServeChains)
	mux.HandleFunc("GET "+failover.ChainPath, h.chains.ServeChain)
	if h.ring != nil {
		// Its board, to the other custodians of its set: what they rank the
		// fleet by beside their own (ADR 0044, decision 4).
		mux.HandleFunc("POST "+failover.BoardPath, h.serveBoard)
	}
	if rs := h.replacing; rs != nil {
		// What it says in the re-dealings of its set: an offer for a key,
		// what its parcel holds and each statement of it, and how its set
		// came to be — asked by the other machines, and by the sentinel.
		mux.HandleFunc("POST "+failover.OfferPath, rs.ServeOffer)
		mux.HandleFunc("GET "+failover.ContentsPath, rs.ServeContents)
		mux.HandleFunc("GET "+failover.StatementPath, rs.ServeStatement)
		mux.HandleFunc("GET "+sentinel.LineagePath, rs.ServeLineage)
	}
	h.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: idle.Server, MaxHeaderBytes: 8 << 10}
	hc := h.cfg.CrossCloud.Custody
	var err error
	if h.ln, err = net.Listen("tcp", hc.ListenAddress); err != nil {
		return fmt.Errorf("failover: crosscloud.custody.listen_address %q: %w", hc.ListenAddress, err)
	}
	if hc.TLS.Enabled {
		pair, err := loadCustodianTLS(h.cfg.TEE, hc.TLS)
		if err != nil {
			_ = h.ln.Close()
			return err
		}
		h.ln = tls.NewListener(h.ln, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	}
	logger := h.logger
	go func() {
		defer close(h.served)
		if err := h.server.Serve(h.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("the custodian's listener stopped", slog.String("err", err.Error()))
		}
	}()
	if h.hearingNow() == nil {
		// A machine of the reserve hears no custodian before it is one.
		return nil
	}
	// It asks only once it answers: a custodian that hears the others and
	// cannot be heard would be held lost by them while it holds none.
	h.runHearing()
	return nil
}

// operatorRemovals gives what the operator's stop list removes of the
// custodians of failover policies (ADR 0042, decision 8), and the list as a
// record names it. The list is read, and verified under the pinned
// operator key, each time it is asked: the hearing holds lost a member its
// policy's removal names, and its holding ends when the operator's newer
// list no longer has the removal. read is the host's one reader of the
// list (custodianHost.stops).
func operatorRemovals(read trust.StopListSource) func() (hearing.Removals, error) {
	return func() (hearing.Removals, error) {
		list, err := read()
		if err != nil {
			return hearing.Removals{}, err
		}
		u := list.Under()
		out := hearing.Removals{Serial: u.StopSerial, SHA256: u.StopSHA256, KeyID: u.StopKeyID, KeySHA256: u.StopKeySHA256}
		for _, r := range list.RemovedCustodians {
			out.Of = append(out.Of, hearing.Removal{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, Place: r.Place, ID: r.SigningKeyID})
		}
		return out, nil
	}
}

// loadCustodianTLS reads the certificate the custodian answers under; the
// key file may be sealed to this host (`sagvd seal-keys`, ADR 0023).
func loadCustodianTLS(teeCfg TEEConfig, cfg TLSConfig) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(cfg.ServerCert)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failover: crosscloud.custody.tls.server_cert: %w", err)
	}
	keyPEM, err := readSecret(teeCfg, cfg.ServerKey, 0, "crosscloud.custody.tls.server_key")
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failover: crosscloud.custody.tls.server_key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failover: crosscloud.custody.tls: %w", err)
	}
	return pair, nil
}

// word answers the sentinel that asks: the word of the chain this
// custodian tends now, as it stands, or 404 before it has one. A word is
// addressed to one sentinel, so the primary's is no answer to the
// standby's: between a failover and its confirmed restore the standby's
// sentinel is given a word it does not take, and asks again. Under a fleet
// the chain is the turn's, and while a move is under way the turn after's,
// on the server the move went to (tendAfter): the sentinel of the turn's
// primary is given that word then, and takes none.
func (h *custodianHost) word(w http.ResponseWriter, _ *http.Request) {
	var raw []byte
	if t := h.tendingNow(); t != nil {
		raw = t.keeper.Word()
	}
	if raw == nil {
		http.Error(w, "this custodian has no word yet", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// Addr is the address the custodian answers at.
func (h *custodianHost) Addr() string { return h.ln.Addr().String() }

// Close stops asking the other custodians, and answering.
func (h *custodianHost) Close() {
	h.stopHearing()
	if h.ring != nil {
		h.ring.close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = h.server.Shutdown(ctx)
	<-h.served
}

// watch is the custodian's watch. It looks at the outbox for a trigger at
// every poll, as the one release authority does, and nothing else stands
// in that line: the tending of its shares goes on beside it. So what the
// tending waits for from outside — the standby's answer, the certificate
// of a chip seen for the first time — never keeps the custodian from
// seeing the primary fail. When the watch ends, on a trigger or because
// it was stopped, the tending is over: a question to the standby is
// dropped, an act under way is let finish, a pass still waiting for
// something changes nothing when it comes, and the watch returns once the
// pass and the rounds under way are over (tendBeside): a round begins
// nothing after the end and records nothing, and a decision in it does not
// wait for the hearing's round of questions (finding A9-4). Nothing of the
// tending runs after it: what a pass or a round signs with, the command
// lets go of when the watch has returned.
func (h *custodianHost) watch(ctx context.Context, w *failover.Watcher, poll time.Duration, logger *slog.Logger) (*failover.Trigger, error) {
	stop := h.tendBeside(ctx, poll)
	trig, err := w.Watch(ctx, poll, logger)
	stop()
	return trig, err
}

// tendBeside tends this host's shares — the keeper in use, of the primary's
// chain or of the one the standby continues (tendStandby) — and renews its
// word beside (renewing), until ctx ends or the returned function is
// called. That function ends the tending: an act and a renewal under way
// are let finish and none is begun after, and it returns once the pass and
// the rounds under way are over.
func (h *custodianHost) tendBeside(ctx context.Context, poll time.Duration) (stop func()) {
	t := h.tendingNow()
	tending, cancel := context.WithCancel(ctx)
	renewed := h.renewing(tending, t, poll)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.tend(tending, t, poll)
	}()
	return func() {
		cancel()
		t.leave()
		renewed()
		<-done
	}
}

// renewing renews the word of tending t beside its passes and its rounds
// (failover.Keeper.Renew), a poll apart, until ctx ends or the returned
// function is called, which returns once a renewal under way is over.
// Under a fleet the primary goes on only while its custodians' words answer
// its newest heartbeats, and the custodian's work on its log and on the
// re-dealings of its set takes as long as its chip does. On servers, with
// the word said by the passes alone, a custodian in the first round of a
// replacement gave no new word for ten seconds, of the two whose words the
// sentinel needed; and a sentinel halted when all of its custodians' words
// paused for eleven to twelve. Nothing under a policy that names one
// standby: its words answer no heartbeat.
func (h *custodianHost) renewing(ctx context.Context, t *tending, poll time.Duration) (stop func()) {
	if !h.pol.NamesFleet() {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var failed trouble.Said
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(poll):
			}
			if err := t.keeper.Renew(); !errors.Is(err, errLeft) {
				h.says(&failed, "the custodian could not renew its word; it will try again", err)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// passing is what the custodian does while its rounds wait for the others
// (rounds; failover.Meanwhile): the passes of tending t's keepers, a poll
// apart, until the wait is over. A pass takes what the sentinel dealt and
// says the custodian's word; between two passes the word is renewed
// (renewing), for as long as the last one vouches for it. As first built the
// rounds held the passes back while they waited — a round waits for a
// member as long as the policy's time for an answer —, and on servers the
// sentinel of the turn, its lease run out, halted, not heard, while a
// member of a re-dealing answered slowly. A pass that fails is said as one at
// the tending's own pace is (tend). Nothing, for a host that tends nothing yet.
func (h *custodianHost) passing(ctx context.Context, t *tending, poll time.Duration) failover.Meanwhile {
	if t == nil {
		return nil
	}
	return func(over <-chan struct{}) {
		passesUntil(ctx, over, poll, t.tend, func(err error) { h.says(&t.failed, untended, err) })
	}
}

// passesUntil takes pass a poll apart until over is closed or ctx ends —
// the first a poll after it begins, none once over is closed — and has
// what each came to said, but what a pass under an ended ctx came to.
func passesUntil(ctx context.Context, over <-chan struct{}, poll time.Duration, pass func(context.Context) error, said func(error)) {
	for {
		select {
		case <-over:
			return
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
		select {
		case <-over:
			return
		default:
		}
		err := pass(ctx)
		if ctx.Err() != nil {
			return
		}
		said(err)
	}
}

// says tells the log what this machine takes up again at every poll came to
// nothing for: once for as long as the reason stays the same (trouble.Said); and,
// once, that it is over.
func (h *custodianHost) says(said *trouble.Said, what string, err error) {
	switch {
	case err == nil && said.Over():
		h.logger.Info("this is over", slog.String("what", what))
	case err != nil && said.New(err.Error(), h.clock.Now()):
		h.logger.Log(context.Background(), levelOf(err), what, slog.String("err", err.Error()))
	}
}

// untended is what the log has of a pass over this custodian's shares that failed.
const untended = "the custodian could not tend its shares; it will try again"

// tend tends the custodian's shares, a pass and its rounds and then a
// poll's rest, until ctx ends; while the rounds wait for the others the
// passes go on, a poll apart (passing). What fails is said once, a pass and the
// rounds each for itself, and tried again at the next: a custodian that cannot
// record goes on with what it can.
func (h *custodianHost) tend(ctx context.Context, t *tending, poll time.Duration) {
	var failed trouble.Said
	for {
		if err := t.tend(ctx); ctx.Err() == nil {
			h.says(&t.failed, untended, err)
		}
		if !t.after {
			if err := h.rounds(ctx, t, h.passing(ctx, t, poll)); ctx.Err() == nil {
				h.says(&failed, "this custodian could not take its rounds in the re-dealings of its set; it takes them again", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}
