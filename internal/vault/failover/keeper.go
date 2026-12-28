// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A custodian between failovers (ADR 0042, decisions 4 and 9). For every
// generation the sentinel deals it a share, in an envelope to a key the
// custodian named. The keeper opens each envelope, holds the share to the
// seal record's commitments and records that it holds it; it says so to
// the sentinel in a word that also names the key of its next share; and
// it destroys the keys the policy no longer has it keep.
//
// What it holds to be the sentinel's is what a failover would: records
// under the sentinel's key, no newer than the sentinel's last heartbeat
// and, when the policy pins the primary, under its chip's report. A
// record that is none of these is neither held nor counted, so whoever
// can write to this custodian's copy of the outbox puts nothing into it
// that moves anything.
//
// A re-dealing changes what the custodian holds of a generation (ADR 0042,
// decision 8): once the new shares are in force for it, its share is of
// the new sharing, where it keeps the re-dealing, and the one in the
// envelope is of a sharing that is replaced. The keeper reads that from
// the custodian's log, where the re-dealing put it, and holds the two
// apart: what the sentinel dealt it, by the key of its envelope, and what a
// re-dealing put in force for it, by the re-dealing.
//
// No key is destroyed without the standby's word that it holds whole a
// generation later than every one the key may open: until then one of
// those may be the last the standby could restore. One kind of key goes
// otherwise: a key that opens nothing but shares of sharings a re-dealing
// replaced (replaced). Every generation it opens is held still, by the
// re-dealing, and what the key opens is what the share of the machine that
// was lost could still be put together with. What a key may open is
// what the sentinel's records in this custodian's copy of the outbox deal
// to it, what this custodian's own log says it holds under it, and, for a
// key with neither, the last generation before the copy begins: the copy
// is not this custodian's memory, and what was taken out of it destroys
// nothing. And no key is destroyed while the operator's stop stands.

// StandbyAsker carries a custodian's question to the standby — which is
// the newest generation you hold whole? — and the answer back, as they
// are (kms.HTTPTransport.FetchHolding).
type StandbyAsker interface {
	FetchHolding(ctx context.Context, endpoint string, query []byte) ([]byte, error)
}

// DefaultAskStandbyEvery is the least time between two questions of a
// custodian to the standby. It asks only when it has a key to destroy
// that a generation was dealt to; a standby that is behind is asked again
// at this pace until it has caught up.
const DefaultAskStandbyEvery = 30 * time.Second

// CustodianKeys is what makes an executor, or a keeper, one of its
// policy's custodians: its keys, and what verifies the custodians' words.
type CustodianKeys struct {
	// Keys are this custodian's keys: key 0 is its escrow key in the
	// policy.
	Keys *sharekeys.Store
	// Verifiers verify the reports on the custodians' words, by index.
	Verifiers CustodianVerifiers
}

// KeeperConfig wires a keeper.
type KeeperConfig struct {
	Policy Policy
	// Outbox is this custodian's copy of the primary's outbox.
	Outbox string
	CustodianKeys
	// Primary verifies the primary TEE's reports on the outbox's records;
	// required when the policy pins the primary.
	Primary tee.Verifier
	// SigningKeyID, SigningKey and Sign are the key this custodian signs
	// its word under: the key the policy names for it.
	SigningKeyID ids.KeyID
	SigningKey   crypto.SuitePublicKey
	Sign         func(msg []byte) ([]byte, error)
	// Chip is this custodian's TEE: its report goes on every word.
	Chip     tee.Producer
	ChipKind tee.Provider
	Clock    shared_time.Clock
	// Journal opens this custodian's audit log, verified end to end, for
	// the time of act: act reads what is on it and appends to it.
	Journal func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error
	// Standby asks the policy's standby what it holds whole, at the
	// endpoint the policy gives, and StandbyVerifier verifies the report
	// of its TEE on the answer.
	Standby         StandbyAsker
	StandbyVerifier tee.Verifier
	// AskStandbyEvery is the least time between two questions to the
	// standby; zero selects DefaultAskStandbyEvery.
	AskStandbyEvery time.Duration
	// Nonce gives the number of a question; the system's randomness when
	// nil.
	Nonce func(n int) ([]byte, error)
	// Stop reads the operator's stop list as it stands now. While it stops
	// everything, or refuses the standby of that kind at that measurement,
	// no key is destroyed. Every keeper has it.
	Stop StopList
	// Place is the place of a machine of the policy's reserve among the
	// custodians: the one it takes in the re-dealing that deals to it. A
	// custodian the policy names has its place from the policy. Machines
	// verify the reports of every machine the policy names, the reserve
	// with the custodians: what the words beside the shares of a set a
	// re-dealing left in force are held to.
	Place    uint32
	Machines MachineVerifiers
	// Shown gives the lineage this machine was shown when it came into its
	// set, as it keeps it (kept.Store.Lineage, which Replacements.Learn
	// fills): how the set it came into came to be, by re-dealings it was no
	// member of. It returns nil when none is kept, and so does a nil Shown:
	// the machine is a custodian the policy names, or came into the
	// policy's own set.
	Shown func() ([]byte, error)
	// Redealt is where this custodian keeps the shares re-dealings made
	// for it: what it holds of a generation whose new shares a re-dealing
	// has put in force. Without it the custodian's word names no such
	// generation.
	Redealt RedealtShares
	// Shows gives the last re-dealing of its lineage the custodian can show
	// whoever asks how its set came to be (Replacements.Shows): its word
	// names its set by that, when it is one that stands for it on its own
	// log. Required with Machines: a word names no set its maker cannot
	// show.
	Shows func() string
	// Inherited are the re-dealings of a policy before this one that this
	// policy inherits (InheritedRedealings): each stood for this machine and
	// left in force the set this policy names, its statements held to this
	// policy's machines (replace.Named.Inherited; ADR 0042, decisions 4 and
	// 8). The keeper reads their records on its log as records of this
	// policy's own set: the set they left is that set (SetIn), and the
	// shares they made are this custodian's shares of their generations
	// (Redealt).
	Inherited []string
	// Inherits, when set, says which re-dealings of a policy before this one
	// this policy inherits as of now (InheritedRedealings, by what this
	// machine keeps). A re-dealing of a policy before that left this
	// policy's own set may come to stand for this machine only under this
	// policy, its round going on under it (Replacing.inherits): it is
	// inherited once this policy inherits it. Asked at each pass while this
	// custodian's log has a record of such a re-dealing that it does not
	// inherit yet.
	Inherits func() ([]string, error)
	// CopyTo, when set, is the custodian's own copy of the chains it tends
	// (ChainCopy): the keeper has it hold every record of this sentinel's
	// chain as it reads them and the shares of each — each held again, as it
	// is copied, where it is read —, the latest heartbeat of the sentinel's
	// it has read, and the policy it tends the chain under: what a policy
	// after this one tends the chain on from, closed. A keeper that tends a
	// chain from that copy is given none.
	CopyTo *ChainCopy
	// Before, when set, gives what this custodian's keys open in the chains
	// it tends closed beside this one — under a policy after the one a chain
	// was dealt under, from its own copy of that chain, and under a fleet of
	// the turns before this keeper's —: of each key whose run there that
	// copy shows whole, the generations it opens, by their genome keys
	// (Keeper.Opens). The policy's count goes by what a key opens, and of a
	// key this keeper's own copy of the outbox and log know nothing of, by
	// what it opens there (outlived). It is asked during a pass of this
	// keeper, while no pass of those keepers is under way.
	Before func() map[string]map[ids.KeyID]uint64
	// Earlier, when set, gives the chains that were closed before this
	// keeper's policy, as this custodian's log names them
	// (ChainBefore.Chain). The policy's count of what the custodian keeps is
	// of the generations of this keeper's chain and of those, and of no other
	// chain's (counted): a generation's number says how old it is in its own
	// chain, and in the chains that end where that one begins. A chain is
	// named whether this custodian tends it closed or holds nothing of it by
	// its sentinel's sharing: a machine that came into its place under a
	// later policy keeps the shares a re-dealing dealt it of the chain's
	// generations, and they go with the others'. It is asked at each count:
	// the copy such a machine takes of a chain comes while it runs
	// (ChainCopy.TakeFrom). Not given under a policy that names a fleet: the
	// custodian's log says of each chain which turn's it is.
	Earlier func() []string
	// Continued makes this the keeper of the chain the standby continues
	// after this policy's failover (ADR 0041; ADR 0042, step 9a). Outbox is
	// then this custodian's copy of the standby's own outbox, the sentinel
	// whose shares are tended is the standby's own, as the policy names it,
	// and Primary verifies the reports of the standby's TEE on that
	// sentinel's records: they count only at a measurement the policy pins
	// for it. Such a keeper destroys no key on the policy's count — until a
	// new policy names a standby there is none to say it holds a later
	// generation whole —, and needs neither Standby nor StandbyVerifier. The
	// key of a share that a re-dealing replaced it destroys as every keeper
	// does (replaced): that rests on no standby's word. Its first word to
	// the standby's sentinel offers a key no word offered before.
	Continued bool
	// Restored is, for the keeper of the chain the standby continues, the
	// generation of the primary's chain that chain goes on from, as this
	// custodian holds it: the restore it confirmed, or the parent of the
	// record it followed. Every word it gives the standby's sentinel names
	// it (sentinel.Word.Restored): a custodian that released nothing
	// follows by such words, and that sentinel takes no other. Required with
	// Continued.
	Restored *sentinel.RestoredGeneration
	// Turn and Server, under a policy that names a fleet (ADR 0044, decision
	// 2): the turn of the ring whose chain this keeper tends, and the index
	// of the fleet server that is the primary in it. The chain is that
	// server's sentinel's in that turn, and nothing the sentinel said or
	// sealed in another turn is part of it — a server may be the primary of
	// more than one turn under one sentinel key —: Outbox is this custodian's
	// copy of the outbox the sentinel has in the turn, every word names the
	// turn, and so does every record the keeper makes of a share. The
	// sentinel's reports are held to the server as the policy pins it — its
	// sentinel's measurements, and the chip or the provider the server is
	// pinned to (Policy.FleetVerifiers) —, with Anchors, this custodian's own
	// verifier configuration: Primary is not given.
	//
	// A keeper is of a turn by this custodian's own log, and by nothing it
	// is told (Keeper.heldToTheRing): it tends the chain of the turn the ring
	// is in; closed (Closed), the chain of a turn whose move is done; and the
	// chain of the turn after the one the ring is in, on the server this
	// custodian's open decision moves to, once the restore there is
	// confirmed — that server's sentinel seals under the custodians' words,
	// and the move is done by that. In a turn after the one this policy took
	// the ring up in (Policy.RingFrom) the sentinel goes on from a generation
	// restored: every word names it, as the log has it. Neither Continued nor
	// Restored is given. The word of a turn offers a key this keeper made
	// itself: no key is offered in two turns.
	//
	// Under a fleet no one server's word says that a later generation is
	// held whole: the keeper is given no standby to ask. A key goes on the
	// policy's count by what servers in two places hold whole, by this
	// custodian's own count (Held), and by the keeper of the turn the ring is
	// in alone, which counts the chains of the turns before with its own
	// (counted, Before); a closed chain's keeper counts nothing. The set of
	// custodians in force is the ring's, not a turn's (ADR 0044, decision
	// 9): the keeper of every turn tends what a re-dealing of that set put
	// in force of its chain's generations (Redealt), a machine of the
	// reserve that came into the set tends its place in every turn (Place,
	// Shown), and a keeper that gives words says in them the set it can
	// show (Machines, Shows). What a re-dealing has the custodian destroy —
	// a share it kept, past the policy's count; the key of a share whose
	// sharing it replaced; the keys offered in it, once it is over — the
	// keeper of the turn the ring is in destroys as it destroys a key on the
	// count: over the chains of the turns before, while no decision of its
	// turn is open, and never while the operator's stop is in force for the
	// ring. Its own copy of the chain (CopyTo) is kept by the turn: the chain
	// of each turn in a place of its own. Nil and 0 under a policy that names
	// one standby.
	Turn    *uint64
	Server  uint32
	Anchors func(kind tee.Provider) *tee.VerifierSpec
	// Held, under a policy that names a fleet, is what the fleet holds whole
	// by this custodian's own count: its board's (Board.HeldWhole). The
	// keeper of the turn the ring is in destroys a key on the policy's count
	// by it (ADR 0044, decision 8), and with none destroys nothing.
	Held func() (FleetHeld, error)
	// Closed makes this the keeper of the primary's chain once this policy's
	// failover is carried out and its restore confirmed, or followed: the
	// chain is closed there — what the primary's sentinel deals after the
	// failover is no generation of the chain the standby continues — and
	// what the custodian holds of it is kept beside the standby's chain,
	// which a keeper of its own tends (Continued). A closed keeper takes no
	// share and gives the sentinel no word. It destroys what a keeper of the
	// primary's chain destroys, as it does: a key on the policy's count, on
	// the standby's word, and the key of a share a re-dealing replaced, whose
	// run is over since the chain is closed — of a chain before the policy in
	// force (Under), the last alone. Its generations are dealt when the
	// custodian's set is dealt anew (Held, Holdings, ShareOf, Sealed).
	Closed bool
	// Under, when not 0, is the serial of the policy in force, after the one
	// this chain was dealt under (Policy): the keeper tends a chain before
	// the policy in force, closed, from the custodian's own copy of it
	// (ChainCopy). The count of the chain is that policy's then, on that
	// policy's standby's word, and the keeper of that policy's chain keeps
	// it (Before): this keeper counts nothing, and is given no way to a
	// standby — the standby of the chain's policy answers for nothing under
	// the policy in force. A re-dealing under a policy after the chain's, up
	// to the one in force, deals the chain's generations anew with that
	// policy's (ADR 0042, decision 8, under the operator's next policy):
	// what it put in force of them for this machine, its record on this
	// custodian's log says (laterInForce), and the key of the share it
	// replaced goes as under the chain's own policy (replaced). Under a fleet
	// it is the chain of a turn before the one the policy in force took the
	// ring up in (Turn, Server), under a policy the turn stood under.
	Under uint64
	// Acts runs whatever changes this custodian's log, its keys or what
	// its word says of them: one such thing at a time, and none once the
	// custodian has left its shares for a failover — then it returns an
	// error and act is not run. Nil runs act as it is. What a pass waits
	// for from outside, the standby's answer or a chip's certificate, it
	// waits for outside Acts.
	Acts func(act func() error) error
	// Renews runs a renewal of the word (Keeper.Renew), which waits for
	// nothing of Acts: none once the custodian has left its shares for a
	// failover, as Acts has it. Nil runs it as it is.
	Renews func(renew func() error) error
	Log    *slog.Logger
}

// RedealtShares is where a custodian keeps the shares that re-dealings made
// for it, each by the re-dealing and the genome key
// (internal/vault/redeal/kept).
type RedealtShares interface {
	// Share opens the custodian's share of a genome key where it keeps the
	// re-dealing named, with the commitments the share is kept with.
	Share(redealing, keyID string) (keyshare.Share, keyshare.Commitments, error)
	// Destroy destroys that share. The caller has put the destruction on
	// the custodian's log, and at is when that record says. A share that
	// is destroyed already, or that was never kept there, is nothing to
	// destroy, and no error. The keys of its generation there go after it,
	// outside the log (SpendGone).
	Destroy(redealing, keyID string, at time.Time) error
	// Kept lists the shares the custodian keeps of re-dealings and has not
	// destroyed: those by which it holds a generation, and those it made
	// in a re-dealing that never put them in force for it.
	Kept() ([]KeptShare, error)
	// SpendOver destroys the keys the custodian offered the dealers of the
	// re-dealing named when no share it made there is kept — every one
	// destroyed, or none made (replace.Gone, replace.SpendOffered) —, each
	// on the log by journal first; index is the custodian's place. That
	// the re-dealing is over by the count is the keeper's to judge.
	SpendOver(redealing string, index uint32, at time.Time, journal replace.Journal) error
	// SpendGone destroys the keys the custodian offered in the re-dealing
	// named for each generation whose share it made there is destroyed,
	// each on the log by journal first (replace.SpendGone): what they were
	// offered for is gone, and with them gone the dealings kept there make
	// that share again nowhere. Asked outside the log, as SpendOver is.
	SpendGone(redealing string, index uint32, at time.Time, journal replace.Journal) error
}

// KeptShare is a share a custodian keeps of a re-dealing: the re-dealing,
// the genome key, and the sharing the share is of.
type KeptShare struct {
	Redealing, KeyID, Sharing string
}

// shareHeldPayload is the JSON payload of a KindKeyShareHeld audit event.
type shareHeldPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	Sentinel     string `json:"sentinel"`
	// Turn is, under a policy that names a fleet, the turn of the ring the
	// share's generation was sealed in (ADR 0044, decision 2): with the
	// sentinel, it names the chain the generation is of (chainName). Absent
	// under a policy that names one standby.
	Turn       *uint64   `json:"turn,omitempty"`
	Index      uint32    `json:"index"`
	Generation uint64    `json:"generation"`
	KeyID      ids.KeyID `json:"key_id"`
	Sharing    string    `json:"sharing"`
	// EscrowKey is the tag of this custodian's key the share was dealt to.
	EscrowKey string `json:"escrow_key"`
	// RecordSHA256 names the record the share was taken by, whole
	// (sentinel.SealRecord.Digest): one of the keeper's chain, whose report
	// the chain held to a chip then, live (chainSource.heldToAChip).
	// Whoever reads that record of this custodian's long after holds it to
	// this log, and not to its report again (TookBy). None where the chain
	// holds no report to a chip, and on a record made before records were
	// named so.
	RecordSHA256 string    `json:"record_sha256,omitempty"`
	HeldAt       time.Time `json:"held_at"`
}

// shareDestroyedPayload is the JSON payload of a KindKeyShareDestroyed
// audit event: a key of this custodian's destroyed, and with it the
// shares of the generations dealt to it.
type shareDestroyedPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	Sentinel     string `json:"sentinel"`
	// Turn is, under a policy that names a fleet, the turn of the chain
	// whose keeper destroyed the key: the turn the ring was in. Absent under
	// a policy that names one standby.
	Turn        *uint64     `json:"turn,omitempty"`
	Index       uint32      `json:"index"`
	EscrowKey   string      `json:"escrow_key"`
	Generations []uint64    `json:"generations"`
	KeyIDs      []ids.KeyID `json:"key_ids"`
	Reason      string      `json:"reason"`
	// Standby is the standby's word the destruction rests on: the newest
	// generation it held whole, under its chip's report. Fleet is, under a
	// policy that names a fleet, what the fleet held whole by this
	// custodian's own count (ADR 0044, decision 8).
	Standby *standbyGround `json:"standby,omitempty"`
	Fleet   *fleetGround   `json:"fleet,omitempty"`
	// Replaced is what the destruction rests on when the key goes because
	// every share it opens is of a sharing that a re-dealing replaced: one
	// for each of the generations.
	Replaced    []replacedGround `json:"replaced,omitempty"`
	DestroyedAt time.Time        `json:"destroyed_at"`
}

// redealtDestroyedPayload is the JSON payload of a KindKeyShareDestroyed
// audit event for a share this custodian kept of a re-dealing, destroyed
// because the policy no longer has it keep the generation. It names the
// re-dealing, as the record of every share destroyed where a re-dealing is
// kept does (replace.GoneSharePayload).
type redealtDestroyedPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	Sentinel     string `json:"sentinel"`
	// Turn is, under a policy that names a fleet, the turn of the chain
	// whose keeper destroyed the share: the turn the ring was in. Absent
	// under a policy that names one standby.
	Turn       *uint64   `json:"turn,omitempty"`
	Index      uint32    `json:"index"`
	Redealing  string    `json:"redealing"`
	Generation uint64    `json:"generation"`
	KeyID      ids.KeyID `json:"key_id"`
	Sharing    string    `json:"sharing"`
	Reason     string    `json:"reason"`
	// Standby is the standby's word the destruction rests on. Fleet is,
	// under a policy that names a fleet, what the fleet held whole by this
	// custodian's own count (ADR 0044, decision 8).
	Standby     *standbyGround `json:"standby,omitempty"`
	Fleet       *fleetGround   `json:"fleet,omitempty"`
	DestroyedAt time.Time      `json:"destroyed_at"`
}

// replacedGround is one generation whose share a destroyed key opened, as
// the destruction's record keeps what replaced it: the re-dealing whose
// shares are in force for this custodian, and the sharing they are of.
type replacedGround struct {
	Generation uint64    `json:"generation"`
	KeyID      ids.KeyID `json:"key_id"`
	Redealing  string    `json:"redealing"`
	Sharing    string    `json:"sharing"`
}

// offering is the key this keeper's word offers for the custodian's next
// share: its tag, its number among the custodian's keys, and the number of
// the first word of this keeper's that offered it.
type offering struct {
	key   string
	seq   uint64
	since uint64
}

// standbyGround is the standby's word as a destruction's record keeps it.
type standbyGround struct {
	Generation   uint64    `json:"generation"`
	KeyID        ids.KeyID `json:"key_id"`
	BundleSHA256 string    `json:"bundle_sha256"`
	// At is the standby's time on its answer; MeasurementHex what its
	// report was attested at; EvidenceSHA256 names the report.
	At             time.Time `json:"at"`
	MeasurementHex string    `json:"measurement_hex"`
	EvidenceSHA256 string    `json:"evidence_sha256"`
}

// standbyWord is the standby's answer as this custodian took it: the
// place, among the sentinel's generations it trusts, of the newest the
// standby holds whole.
type standbyWord struct {
	index       int
	holding     sentinel.Holding
	measurement tee.Measurement
}

// fleetGround is what the fleet held whole by this custodian's own count,
// as a destruction's record keeps it (ADR 0044, decision 8): the turn the
// ring was in and its primary; the newest generation servers in two places
// or more held whole, or a later one, as this custodian's record has it;
// when it counted; and every server it counted, with the statement it
// verified.
type fleetGround struct {
	Turn         uint64        `json:"turn"`
	Primary      uint32        `json:"primary"`
	Generation   uint64        `json:"generation"`
	KeyID        ids.KeyID     `json:"key_id"`
	BundleSHA256 string        `json:"bundle_sha256"`
	CountedAt    time.Time     `json:"counted_at"`
	Holders      []FleetHolder `json:"holders"`
}

// destructionGround is what a destruction on the policy's count rests on,
// and what its record's reason says of it: the standby's word under a
// policy that names one standby, and under a fleet what the fleet holds
// whole by this custodian's own count.
type destructionGround struct {
	standby *standbyGround
	fleet   *fleetGround
	says    string
}

// standbyGroundOf is the standby's word as a destruction rests on it.
func standbyGroundOf(word *standbyWord) destructionGround {
	w := word.holding.Whole
	return destructionGround{
		standby: &standbyGround{Generation: w.Generation, KeyID: ids.KeyID(w.KeyID), BundleSHA256: w.BundleSHA256,
			At: word.holding.At, MeasurementHex: hex.EncodeToString(word.measurement), EvidenceSHA256: word.holding.EvidenceSHA256()},
		says: fmt.Sprintf("the standby holds generation %d whole", w.Generation),
	}
}

// fleetGroundOf is what the fleet holds whole by this custodian's own
// count, as a destruction rests on it.
func fleetGroundOf(held FleetHeld) destructionGround {
	w := held.Whole
	return destructionGround{
		fleet: &fleetGround{Turn: held.Turn, Primary: held.Primary, Generation: w.Generation, KeyID: ids.KeyID(w.KeyID),
			BundleSHA256: w.BundleSHA256, CountedAt: held.At, Holders: held.Holders},
		says: fmt.Sprintf("servers in two places or more hold generation %d whole, or a later one, by statements this custodian verified itself", w.Generation),
	}
}

// heldShare is one generation whose share the sentinel dealt this
// custodian, and it took: of which sharing, and in the envelope to which of
// its keys.
type heldShare struct {
	generation uint64
	sharing    string
	tag        string
}

// inForce is one set of custodians of this machine's lineage: each machine
// in its place, as the policy names it, and the verifiers of their TEEs by
// those places — for the policy's own set, the first, those the keeper was
// given for it (CustodianKeys.Verifiers).
type inForce struct {
	custodians []Custodian
	verifiers  CustodianVerifiers
	// by is the re-dealing by which the set came to be in force for this
	// machine — none, of the policy's own —, and from the set it dealt
	// anew.
	by   string
	from []statement.Seat
}

// redealtShare is one generation whose new shares a re-dealing has put in
// force for this custodian (ADR 0042, decision 8): the new sharing, and the
// re-dealing — the share is where the custodian keeps that re-dealing.
type redealtShare struct {
	generation uint64
	sharing    string
	redealing  string
}

// standing is where a re-dealing that stands for this machine comes in the
// order of what the machine holds of a generation (checked): by the serial
// of the policy it was made under, and among those of one policy by the
// place on the machine's log of its record that it stands for the machine,
// 1 for the first event. A re-dealing of a policy before this one that this
// policy inherits comes before every re-dealing of this policy — this
// policy's lineage begins at the set it left —, and a re-dealing of a
// policy after the chain's, which the keeper of a chain before the policy
// in force takes (laterInForce), after every re-dealing of the chain's own.
// Every keeper of the machine reads the one log, and gives a re-dealing it
// takes the records of the same standing (MergeHeld). The zero standing is
// before every one: it is what the sentinel dealt.
type standing struct {
	serial uint64
	at     int
}

// onLog is a record of a re-dealing on this custodian's log, and its place
// there (standing).
type onLog struct {
	p  replace.StoodPayload
	at int
}

// compare orders two standings, the earlier first.
func (s standing) compare(o standing) int {
	return cmp.Or(cmp.Compare(s.serial, o.serial), cmp.Compare(s.at, o.at))
}

// after says whether s comes after o.
func (s standing) after(o standing) bool { return s.compare(o) > 0 }

// Keeper is a custodian between failovers.
type Keeper struct {
	// lastWordAt is when the sentinel said its last word, as this
	// custodian's copy of the outbox held it at the last pass, and wholeSaid
	// the generation the standby last said it holds whole: what the
	// generations it names are counted by when it holds more than a word
	// names (named).
	lastWordAt time.Time
	wholeSaid  *uint64
	cfg        KeeperConfig
	me         Custodian
	sid        string
	pub        crypto.SuitePublicKey
	// pin is the sentinel whose chain this keeper tends, as the policy pins
	// it — the primary's, or, for the chain the standby continues, the
	// standby's own —: sid and pub are its ID and its key. to is where the
	// policy's move goes: the standby this keeper asks what it holds whole.
	pin SentinelPin
	to  Destination
	// turn is, under a policy that names a fleet, the turn whose chain this
	// keeper tends (KeeperConfig.Turn); nil under a policy that names one
	// standby. chain names that chain on this custodian's log, as its records
	// of shares name the chain a generation is of (chainName): the sentinel's
	// ID, and under a fleet the turn with it.
	turn  *sentinel.RingChain
	chain string
	// restored is, for the keeper of a turn the ring came into by a move under
	// this policy, that gives words, the generation the turn's chain goes on
	// from, as this custodian's own log has it (heldToTheRing): every word
	// names it; and cause the alarm the move it was restored by was made on,
	// by that log, which every such word names beside it.
	restored *sentinel.RestoredGeneration
	cause    *sentinel.MoveCause
	// moving is, for the keeper of the turn after the one the ring is in,
	// the move it gives words on (heldToTheRing): under the operator's stop
	// in force for the ring those words are not given (say), nor to a server
	// the operator's list revokes.
	moving *underWay
	// counts says that this is the keeper of the turn the ring is in, with no
	// decision of that turn open on this custodian's log, by the last read
	// of the log (heldToTheRing): under a fleet that keeper, and no other,
	// destroys a key on the policy's count (dueOnTheFleet).
	counts bool
	// unsaid is why the keeper last gave no word, said once.
	unsaid string
	log    *slog.Logger
	// digest is the policy's, in hex: computed once, the policy being the
	// keeper's for its life.
	digest string

	// What is on this custodian's audit log, by genome key ID: the shares
	// it took from the sentinel's records, the generations a re-dealing put
	// in force for it, when it first recorded a generation — taken or
	// refused — by its own clock, and the faults and destructions already
	// there. read is how many events of the log that is, and changed says
	// that the keeper was told of more (Changed).
	held    map[string]heldShare
	redealt map[string]redealtShare
	// byRecord are the records this custodian took its shares by, by their
	// digests (shareHeldPayload.RecordSHA256), as its log has them; under
	// recordsMu, for TookBy is asked beside the passes.
	recordsMu sync.Mutex
	byRecord  map[string]bool
	// chains is the chain each generation is of, by its genome key: the ID
	// of the sentinel that sealed it and, under a fleet, the turn — by the
	// chain's name (chainName) —, as this custodian's own log has it — on
	// the record of the share it took of the generation or of the fault it
	// found, and on its records of the re-dealings that dealt it anew
	// (chainOf). A generation whose share has gone stays in it, and one that
	// two records of the log give to two chains is in it as of none.
	// chainIDs gives each chain so named as its sentinel and its turn.
	chains   map[string]string
	chainIDs map[string]replace.Chain
	// took are the shares this custodian's log has it take, of whichever
	// sentinel's dealing, by the tag of the key of its own each was dealt
	// to: their genome keys, each with its generation's number. Which chain
	// each is of, chains says. A key's are gone from it when the key is
	// destroyed.
	took map[string]map[string]uint64
	// stood are the re-dealings that stand for this machine by its log, of
	// those its policy takes the records of (inForceBy), each with its
	// standing: what orders the sharings it holds of a generation (checked).
	stood map[string]standing
	// inherited are the re-dealings of KeeperConfig.Inherited, by ID, and
	// those this policy came to inherit since (inheritNow); notYet the
	// records on this custodian's log of re-dealings of a policy before this
	// one, each leaving this policy's own set, that are none of them yet, by
	// re-dealing, oldest first, each with its place on the log.
	inherited map[string]bool
	notYet    map[string][]onLog
	seen      map[string]time.Time
	faulted   map[string]string
	destroyed map[string]bool
	read      int
	changed   atomic.Bool
	// put is how many events this keeper has put on the log (Recorded).
	put uint64
	// toCopy are the generations of this sentinel's chain, as last read,
	// that the custodian's copy does not hold whole yet (KeeperConfig.CopyTo);
	// copySeq the sequence of the heartbeat the copy holds, 0 before it is
	// read; policyKept that the copy keeps the policy; copyFault the last
	// fault in keeping it, said once.
	toCopy     []sentinel.SealRecord
	copySeq    uint64
	policyKept bool
	copyFault  string
	// sets are the sets of custodians of this machine's lineage, oldest
	// first: the policy's, and the set each re-dealing that stands for it
	// left in force, as its own log has them. others are the generations
	// whose share for this machine's place was dealt to the machine that
	// had the place before it: nothing of its own, and no fault.
	sets   []inForce
	others map[string]bool
	// cameIn: this machine came into its place by a re-dealing — it is a
	// machine of the policy's reserve, or its log has a re-dealing stand for
	// it with another machine in its place before —, and not by the
	// operator's policy alone (takeBefore).
	cameIn bool
	// unkept are the shares of re-dealings whose destruction is on the log
	// and not known to be carried out, by re-dealing and genome key, with
	// the time on the record.
	unkept map[[2]string]time.Time
	// spendIn are the re-dealings in which this run destroyed a share of
	// the custodian's — or carried out such a destruction its log has
	// (unfinished) —, whose keys of the generations gone are still to go
	// (spendGone).
	spendIn map[string]bool
	// shown are the sets of the lineage this machine was shown, oldest
	// first: between the policy's and the one it came into, which it was no
	// member of (KeeperConfig.Shown). shownSum is the digest of what they
	// were read from: they are read again when that changes.
	shown    []inForce
	shownSum [32]byte
	// setsMu is held to change sets and shown, and to read them from
	// outside a pass (SetIn): the one is done by a pass alone, the other
	// may be done beside one.
	setsMu sync.RWMutex
	// unknown are the re-dealings whose sets the sentinel has dealt to and
	// this machine does not know, as it has said once of each (errNotKnown).
	// unsure are the generations whose share the last pass could not hold to
	// the record, and why, as it said (take): what is no fault.
	unknown map[string]bool
	unsure  map[string]string

	// nextAsk is when the standby may be asked again, by this custodian's
	// clock, and waiting why nothing that is due was destroyed: said once for
	// as long as it stands (waits). staying is why a key whose shares a
	// re-dealing replaced was not destroyed: said once too.
	nextAsk time.Time
	waiting string
	waits   trouble.Said
	staying string
	// offers is the key this keeper's word offers. sentinelHolds is the
	// number of this custodian's word that the sentinel's last heartbeat
	// says the sentinel holds: 0 when that heartbeat is not the sentinel's
	// as a failover would hold it, names none, or this custodian's copy of
	// the outbox does not hold the chain up to the sentinel's last link.
	offers        offering
	sentinelHolds uint64
	// offered says that this keeper of a standby's chain has made the key
	// its first word offers. mine is the tag of the last key this keeper
	// made for the custodian's next share: under a fleet its word offers
	// that key and no other (say).
	offered bool
	mine    string

	// sc is the sentinel's chain as this custodian's copy of the outbox
	// holds it, held to the policy (sentinelChain): read and verified anew
	// only when the sentinel has sealed another generation, not at every
	// pass.
	sc sentinelChain
	// chainBegins is the generation the sentinel's chain begins at: 0, or —
	// for a sentinel that went on with a chain after a failover — the one
	// this custodian's log has the chain continued with (CHAIN_CONTINUED),
	// the last such record of this sentinel's it holds. Under a fleet, of a
	// turn the ring moved into, it is the one that move went on with, as the
	// record of the move on this custodian's log names it, under whichever
	// policy of the ring's; until that record is there it is 0, and the run of
	// no key shows where it began.
	// It says where what the sentinel dealt to a key may begin (whole).
	chainBegins uint64
	// ended is where this sentinel's chain ends, for the keeper of a chain
	// that a failover closed — this policy's, or, of a chain before the
	// policy in force, the failover of the policy the chain was dealt under:
	// the generation the standby went on from, as this custodian's own
	// record that the chain was continued names it (CHAIN_CONTINUED) — the
	// generation it released its share of and saw restored, or the one the
	// custodians it followed did. Nil until that record is on its log and
	// the keeper has read it — it reads the log on when the custodian's
	// other keeper has put something there, the share of the standby's
	// first generation as a rule (Changed) —, for a chain no failover
	// closed, and for a keeper of a chain that is not closed. Up to it the
	// chain is the one the standby continues, whatever
	// its sentinel signed after: the copy's records to that generation are
	// the sentinel's (trusted), the custodian takes its shares of them when
	// they reach its copy late (beforeTheRestore), and what the sentinel
	// dealt to a key is shown whole only by a copy that reaches it (whole).
	ended *sentinel.Link

	// giving is held while a word is given or taken back: by a pass, and by
	// a renewal beside it (Renew). Under it: says is what the word says by
	// the last pass, nil before the first and while no word is given; and
	// answers, under a fleet, the number of the sentinel's heartbeat the
	// word answers (sentinel.Heartbeat.Nonce).
	// told is what the log was told of the word given last: all that it
	// says but the heartbeat it answers.
	giving  sync.Mutex
	says    *wordOfPass
	answers []byte
	told    []byte

	mu      sync.Mutex
	word    []byte
	content []byte
}

// wordOfPass is what a custodian's word says by a pass of its keeper: all of
// it but the heartbeat it answers and the operator's stop list, which are
// read as the word is given (Keeper.give). moving is the move under way the
// pass read on the custodian's log, whose word is taken back under a stop;
// passed is when the pass was over.
type wordOfPass struct {
	word   sentinel.Word
	next   string // the tag of the key it offers
	moving *underWay
	passed time.Time
}

// NewKeeper checks the wiring, finds this custodian's place in the policy
// and reads back from its audit log what it holds.
func NewKeeper(cfg KeeperConfig) (*Keeper, error) {
	pin, to := cfg.Policy.primarySentinel(), cfg.Policy.standby()
	// Under a policy that names a fleet the chain is a turn's: the sentinel
	// is the turn's primary's, and there is no standby.
	var turn *sentinel.RingChain
	fleet := cfg.Policy.NamesFleet()
	switch {
	case fleet && cfg.Turn == nil:
		return nil, fmt.Errorf("failover: policy serial %d names a fleet: a keeper tends the chain of one turn of its ring, and was told no turn", cfg.Policy.Serial)
	case fleet && (cfg.Continued || cfg.Restored != nil):
		return nil, errors.New("failover: under a policy that names a fleet a keeper is of a turn, and the generation its chain goes on from is on this custodian's own log: neither Continued nor Restored is given")
	case fleet && (cfg.Standby != nil || cfg.StandbyVerifier != nil):
		return nil, errors.New("failover: under a policy that names a fleet no one server's word says that a later generation is held whole: a keeper is given no standby to ask, and destroys by what the fleet holds whole by its custodian's own count (Held)")
	case fleet && cfg.Closed && (cfg.Held != nil || cfg.Before != nil):
		return nil, errors.New("failover: under a policy that names a fleet a closed chain's keeper counts nothing: the keeper of the turn the ring is in counts its keys (Held, Before)")
	case fleet && cfg.Earlier != nil:
		return nil, errors.New("failover: under a policy that names a fleet the chains a keeper counts are those of the turns its custodian's log names, up to its own: it is given no names of chains (Earlier)")
	case fleet && (cfg.Primary != nil || cfg.Anchors == nil):
		return nil, errors.New("failover: under a policy that names a fleet a keeper holds the sentinel's reports to the server as the policy pins it: it is given what verifies a report of its kind (Anchors), and no verifier ready made (Primary)")
	case !fleet && (cfg.Turn != nil || cfg.Server != 0 || cfg.Anchors != nil):
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: its keeper is of no turn", cfg.Policy.Serial)
	case !fleet && cfg.Held != nil:
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: there is no count of what a fleet holds whole to destroy by", cfg.Policy.Serial)
	case fleet:
		var err error
		if pin, err = cfg.Policy.sentinelOf(cfg.Server); err != nil {
			return nil, err
		}
		if _, cfg.Primary, err = cfg.Policy.FleetVerifiers(cfg.Server, cfg.Anchors); err != nil {
			return nil, err
		}
		of := cfg.Policy.RingChain(*cfg.Turn)
		turn = &of
	}
	switch {
	case cfg.Outbox == "" || cfg.Keys == nil || cfg.Sign == nil || cfg.Chip == nil || cfg.ChipKind == "" || cfg.Clock == nil || cfg.Journal == nil:
		return nil, errors.New("failover: a custodian's outbox, keys, signing key, TEE, clock and audit log required")
	case cfg.Closed && cfg.Continued:
		return nil, errors.New("failover: a keeper tends the primary's chain, closed or not, or the chain the standby continues, and not both")
	case cfg.Stop == nil:
		return nil, errors.New("failover: a custodian destroys a key only while the operator's stop does not stand: the stop list required")
	case cfg.Under != 0 && (!cfg.Closed || cfg.Under <= cfg.Policy.Serial):
		return nil, fmt.Errorf("failover: a keeper of a chain before the policy in force, serial %d, tends it closed, under a policy before that one; this one is serial %d", cfg.Under, cfg.Policy.Serial)
	case cfg.Under != 0 && (cfg.Standby != nil || cfg.StandbyVerifier != nil || cfg.Before != nil || cfg.Earlier != nil || cfg.CopyTo != nil):
		return nil, errors.New("failover: a keeper of a chain before the policy in force counts nothing and copies nothing: it is given no standby, no chains before its own and no copy to keep")
	case !fleet && !cfg.Continued && cfg.Under == 0 && (cfg.Standby == nil || cfg.StandbyVerifier == nil):
		return nil, errors.New("failover: a custodian destroys a key on the standby's word: the way to the standby and a verifier for its TEE required")
	case cfg.AskStandbyEvery < 0:
		return nil, errors.New("failover: the time between two questions to the standby must not be negative")
	case cfg.Policy.Custody == nil:
		return nil, fmt.Errorf("failover: policy serial %d names no custodians", cfg.Policy.Serial)
	case cfg.Machines != nil && cfg.Shows == nil:
		return nil, errors.New("failover: a keeper of the re-dealings of its set says in its word the set it can show: Shows required with Machines")
	case cfg.Continued && to.Sentinel == nil:
		return nil, fmt.Errorf("failover: policy serial %d names no standby sentinel: there is no chain of the standby's for a custodian to tend", cfg.Policy.Serial)
	case cfg.Continued && cfg.Primary == nil:
		return nil, fmt.Errorf("failover: the records of the standby's sentinel count only with the report of the standby's %s TEE, and no verifier for it was given", to.Kind)
	case cfg.Continued && cfg.Restored == nil:
		return nil, errors.New("failover: the keeper of the chain the standby continues names, in every word to the standby's sentinel, the generation that chain goes on from: Restored required")
	case !cfg.Continued && pin.Pinned && cfg.Primary == nil:
		return nil, fmt.Errorf("failover: the policy pins the primary's %s TEE, and no verifier for it was given", pin.Kind)
	}
	if cfg.Continued {
		pin = *to.Sentinel
	}
	me, err := cfg.Policy.custodianOf(cfg.Keys.Standing().Public, cfg.SigningKeyID)
	switch spare, reserve := cfg.Policy.reserveOf(cfg.Keys.Standing().Public, cfg.SigningKeyID); {
	case err != nil && !reserve:
		return nil, err
	case err != nil && (cfg.Place < 1 || int(cfg.Place) > len(cfg.Policy.Custody.Custodians)):
		return nil, fmt.Errorf("failover: policy serial %d names %s in its reserve: it keeps shares in the place it takes, one of %d, and was given the place %d", cfg.Policy.Serial, cfg.SigningKeyID, len(cfg.Policy.Custody.Custodians), cfg.Place)
	case err != nil:
		me = spare
		me.Index = cfg.Place
	case cfg.Place != 0 && cfg.Place != me.Index:
		return nil, fmt.Errorf("failover: policy serial %d names %s as custodian %d, and it was given the place %d", cfg.Policy.Serial, cfg.SigningKeyID, me.Index, cfg.Place)
	}
	// A machine of the policy's reserve has its place by a re-dealing.
	ofReserve := err != nil
	if !bytes.Equal(me.SigningPublicKey, cfg.SigningKey.Bytes) || me.SigningKey().Suite != cfg.SigningKey.Suite {
		return nil, fmt.Errorf("failover: the policy names another signing key for %s than the one this custodian signs under", me.SigningKeyID)
	}
	if err := cfg.Policy.checkWordVerifiers(cfg.Verifiers); err != nil {
		return nil, err
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.AskStandbyEvery == 0 {
		cfg.AskStandbyEvery = DefaultAskStandbyEvery
	}
	if cfg.Nonce == nil {
		cfg.Nonce = func(n int) ([]byte, error) {
			b := make([]byte, n)
			_, err := rand.Read(b)
			return b, err
		}
	}
	k := &Keeper{
		cfg: cfg, me: me, sid: pin.ID, pub: pin.Key, pin: pin, to: to, turn: turn, chain: chainName(pin.ID, cfg.Turn), digest: hex.EncodeToString(cfg.Policy.Digest()), cameIn: ofReserve,
		log:  cfg.Log.With(slog.Uint64("policy_serial", cfg.Policy.Serial), slog.Uint64("custodian", uint64(me.Index))),
		held: map[string]heldShare{}, redealt: map[string]redealtShare{}, byRecord: map[string]bool{}, inherited: map[string]bool{}, notYet: map[string][]onLog{},
		chains: map[string]string{}, chainIDs: map[string]replace.Chain{}, took: map[string]map[string]uint64{},
		seen: map[string]time.Time{}, faulted: map[string]string{}, destroyed: map[string]bool{}, stood: map[string]standing{},
		unkept: map[[2]string]time.Time{}, spendIn: map[string]bool{}, others: map[string]bool{}, unknown: map[string]bool{},
		sets: []inForce{{custodians: cfg.Policy.Custody.Custodians}},
	}
	for _, id := range cfg.Inherited {
		k.inherited[id] = true
	}
	if err := cfg.Journal(k.readOn); err != nil {
		return nil, err
	}
	if err := k.readShown(); err != nil {
		return nil, err
	}
	return k, nil
}

// readShown reads the lineage this machine was shown when it came into its
// set (KeeperConfig.Shown), when what is kept has changed since it was last
// read, and holds it to the policy as whoever is given a lineage does
// (Policy.Named): every re-dealing of the set the one before it left, on
// the word of the members of its new set. The sets it shows are those of
// this machine's lineage before the one it came into, and the first
// re-dealing that stands for this machine on its own log deals anew the set
// it ends in. A lineage that does not hold, or that ends in another set,
// is no part of this machine's: an error, and the keeper goes by none.
func (k *Keeper) readShown() error {
	if k.cfg.Shown == nil {
		return nil
	}
	raw, err := k.cfg.Shown()
	if err != nil {
		return fmt.Errorf("failover: the lineage this machine keeps as shown to it: %w", err)
	}
	if raw == nil {
		if k.shown != nil {
			return errors.New("failover: the lineage this machine kept as shown to it is no longer kept")
		}
		return nil
	}
	sum := sha256.Sum256(raw)
	if k.shown != nil && sum == k.shownSum {
		return nil
	}
	l, err := replace.ParseLineage(raw)
	if err != nil {
		return fmt.Errorf("failover: the lineage this machine keeps as shown to it: %w", err)
	}
	p := k.cfg.Policy
	if shownBefore(l, p.Serial) {
		// Shown under a policy before this one: that policy's lineage, held
		// to it when it was kept, and none of this one's — this policy names
		// its own set, and this machine's lineage begins there.
		k.setsMu.Lock()
		k.shown, k.shownSum = []inForce{}, sum
		k.setsMu.Unlock()
		return nil
	}
	end, err := p.Named(k.cfg.Machines).Set(l)
	if err != nil {
		return fmt.Errorf("failover: the lineage this machine keeps as shown to it: %w", err)
	}
	if len(k.sets) > 1 && !slices.Equal(k.sets[1].from, end) {
		return errors.New("failover: the lineage this machine keeps as shown to it ends in another set than the one the first re-dealing that stands for it deals anew")
	}
	// Each set it shows has been held to the policy by then, machine by
	// machine: each is one the policy names, with a verifier given for it.
	shown := make([]inForce, 0, len(l.Steps))
	for _, s := range l.Steps {
		set, err := p.InForce(s.Redealing.To)
		if err != nil {
			return err
		}
		shown = append(shown, inForce{custodians: set, verifiers: k.cfg.Machines.In(set), by: s.Redealing.ID(), from: s.Redealing.From})
	}
	k.setsMu.Lock()
	k.shown, k.shownSum = shown, sum
	k.setsMu.Unlock()
	return nil
}

// readOn takes into what the keeper knows every event of this custodian's
// log that it has not read yet.
func (k *Keeper) readOn(events []audit_event.AuditEvent, _ func(audit_event.Kind, []byte) error) error {
	if len(events) < k.read {
		return fmt.Errorf("failover: this custodian's audit log has %d events, and its keeper has read %d of it", len(events), k.read)
	}
	for _, e := range events[k.read:] {
		if err := k.readBack(e); err != nil {
			return err
		}
		k.read++
	}
	return k.heldToTheRing(events)
}

// heldToTheRing holds the turn this keeper was told (KeeperConfig.Turn,
// Server) to the ring as this custodian's own log has it (ReadProgress;
// ADR 0044, decision 2), when the keeper is made and each time it reads
// the log on: a keeper is of a turn by that log, and by nothing it is told.
// It tends
//
//   - the chain of the turn the ring is in, which is that turn's primary's;
//   - closed, the chain of a turn whose move is done, which is the server's
//     that move left;
//   - closed, under a policy after its own (Under), the chain of a turn
//     before the one that policy took the ring up in: the ring has gone on
//     from it, with this custodian or without it, and nothing moves it any
//     more;
//   - the chain of the turn after the one the ring is in, on the server this
//     custodian's open decision moves to, once the restore there is
//     confirmed: that server's sentinel seals its first generation under the
//     custodians' words — the move is done by that —, and is given this
//     custodian's for as long as the decision stands open.
//
// Any other is no chain of the ring's: an error, and the word the keeper
// had is given no more. So a keeper whose turn is over — the move of its
// turn was done beside it, or the decision it gave words on was closed —
// says nothing from the pass that reads so, until it is made again as what
// the log has it be.
func (k *Keeper) heldToTheRing(events []audit_event.AuditEvent) error {
	if k.turn == nil {
		return nil
	}
	if k.cfg.Under != 0 {
		// A chain before the policy in force: the ring has gone on from it,
		// and no state the ring is in is this keeper's to be held to. What it
		// keeps of the chain, its log says (HoldsOfItsChain).
		return nil
	}
	pr, err := readRingProgress(k.cfg.Policy, events)
	var restored *sentinel.RestoredGeneration
	var cause *sentinel.MoveCause
	var moving *underWay
	if err == nil {
		restored, cause, moving, err = k.ofTheRing(pr)
	}
	if err != nil {
		k.giving.Lock()
		k.says = nil
		k.takeBack()
		k.giving.Unlock()
		k.counts = false
		return err
	}
	k.restored, k.cause, k.moving = restored, cause, moving
	// A move under way needs what it restores: the keeper of the turn the
	// ring is in counts while no decision of that turn is open.
	k.counts = !k.cfg.Closed && k.turn.Turn == pr.Ring.Turn && pr.Open == nil
	return nil
}

// underWay is a move whose restore a custodian confirmed under its open
// decision, and whose server has not gone on: from fleet server from, the
// primary of turn, which attested measurement as the decision's record
// names it — nothing, where the record names nothing —, to fleet server to,
// whose TEE is in as the record of the restore names it.
type underWay struct {
	from        uint32
	turn        uint64
	measurement []byte
	to          uint32
	in          RestoredIn
}

// stopped says why list, the operator's stop list as the custodian reads it
// now, has it give no word to the sentinel the move goes to: the list is in
// force for the ring (ringStopIn), or it revokes that server (withdrawn).
// Empty where it is neither.
func (m *underWay) stopped(p Policy, list revocation.List) (string, error) {
	s, err := ringStopIn(p, list, m.from, m.turn, m.measurement)
	if err != nil || s.stops {
		return s.why, err
	}
	return withdrawn(list, m.to, m.turn, m.in), nil
}

// ofTheRing is heldToTheRing's reading of the ring on this custodian's log:
// the generation the chain of this keeper's turn goes on from, and the
// alarm the move there was made on, when the keeper gives words in a turn
// a move under this policy made — with the move under way, when its turn is
// the one after the ring's —; and an error when its turn and server are not
// what the log has. In the turn the policy took the ring up in a word names
// neither: what that chain goes on from, a word named under the policy the
// move was made under, and the chain has gone on since.
func (k *Keeper) ofTheRing(pr Progress) (*sentinel.RestoredGeneration, *sentinel.MoveCause, *underWay, error) {
	p := k.cfg.Policy
	ring, turn, server := pr.Ring, k.turn.Turn, k.cfg.Server
	primary := func(of uint32) error {
		if of != server {
			return fmt.Errorf("failover: by this custodian's log the primary of turn %d of policy serial %d is fleet server %d; the keeper of that turn's chain was told server %d", turn, p.Serial, of, server)
		}
		return nil
	}
	switch {
	case turn < ring.Turn:
		if !k.cfg.Closed {
			return nil, nil, nil, fmt.Errorf("failover: by this custodian's log the move of turn %d of policy serial %d is done, and the ring is in turn %d: the chain of turn %d is tended closed", turn, p.Serial, ring.Turn, turn)
		}
		m := ring.moveOf(turn)
		if m == nil {
			return nil, nil, nil, fmt.Errorf("failover: policy serial %d took the ring up in turn %d: the chain of turn %d is of a policy before it, and is tended under that one", p.Serial, ring.Since, turn)
		}
		return nil, nil, nil, primary(m.From)
	case turn == ring.Turn:
		switch {
		case k.cfg.Closed:
			return nil, nil, nil, fmt.Errorf("failover: by this custodian's log the ring is in turn %d of policy serial %d: no move closed that turn's chain", turn, p.Serial)
		case turn == ring.Since:
			return nil, nil, nil, primary(ring.Primary)
		}
		m := ring.moveOf(turn - 1)
		return &sentinel.RestoredGeneration{Generation: m.Continued.ParentGeneration, BundleSHA256: m.Continued.ParentBundleSHA256}, m.Cause, nil, primary(ring.Primary)
	case turn == ring.Turn+1 && !k.cfg.Closed && pr.Open != nil && pr.Released != nil:
		// The restore of the move of the turn before is confirmed under this
		// custodian's open decision: its words are what the server's sentinel
		// seals the first generation of this turn under — while the
		// operator's stop is not in force for the ring (say).
		measurement, err := pr.Open.measurement()
		if err != nil {
			return nil, nil, nil, err
		}
		return &sentinel.RestoredGeneration{Generation: pr.Released.Generation, BundleSHA256: pr.Released.BundleSHA256}, pr.Open.cause(),
			&underWay{from: ring.Primary, turn: ring.Turn, measurement: measurement, to: pr.Open.Server, in: pr.RestoredIn}, primary(pr.Open.Server)
	}
	return nil, nil, nil, fmt.Errorf("failover: by this custodian's log the ring is in turn %d of policy serial %d; turn %d has no chain for a custodian to tend: a chain is of that turn, of a turn before it, or of the turn after it once a restore is confirmed under an open decision", ring.Turn, p.Serial, turn)
}

// Changed tells the keeper that something was put on this custodian's log
// beside it — a re-dealing put new shares in force for the custodian,
// another keeper of the custodian took a share, found a fault or destroyed
// a key, or the custodian's failover recorded what it did, the chain the
// standby continues among it. The keeper reads the log on before its next
// pass does anything else. Until then it goes by what it had read: it holds
// what it held, and nothing it does on that is wrong, only late — but for a
// destruction, which it records on no log read short (recordDestructions).
// The keeper of a chain a failover closed learns that the chain ended from
// that log alone, and destroys the key of a share a re-dealing replaced
// only then.
func (k *Keeper) Changed() { k.changed.Store(true) }

// Unread says whether something was put on this custodian's log beside the
// keeper since it last read the log (Changed): it reads the log on before
// its next pass does anything else.
func (k *Keeper) Unread() bool { return k.changed.Load() }

// inheritNow asks which re-dealings of a policy before this one this policy
// inherits now (KeeperConfig.Inherits), while this custodian's log has a
// record of one that left this policy's own set and is not inherited yet:
// one that came to stand for this machine only under this policy, its round
// going on under it. Each this policy inherits now is inherited from here
// on: what its records say is taken, as of a re-dealing inherited from the
// start, and what is recorded of it later as it is recorded.
func (k *Keeper) inheritNow() error {
	if len(k.notYet) == 0 || k.cfg.Inherits == nil {
		return nil
	}
	ids, err := k.cfg.Inherits()
	if err != nil {
		return fmt.Errorf("failover: which re-dealings of a policy before this one this policy inherits: %w", err)
	}
	k.setsMu.Lock()
	defer k.setsMu.Unlock()
	for _, id := range ids {
		records, waits := k.notYet[id]
		if !waits || k.inherited[id] {
			continue
		}
		k.inherited[id] = true
		for _, r := range records {
			k.inForceBy(r.p, r.at)
		}
		delete(k.notYet, id)
		k.log.Info("this policy inherits a re-dealing of a policy before it, which came to stand for this custodian under this policy", slog.String("redealing", id))
	}
	return nil
}

// inForceBy takes a record that a re-dealing put new shares in force for
// this custodian — of this policy, of a re-dealing of a policy before it
// that this policy inherits, or, of a chain before the policy in force, of
// a re-dealing under a policy after the chain's (laterInForce): of each
// generation it names, this custodian holds its share of the new sharing
// from that record on, and it first recorded the generation then, if it
// had taken no share of it before. A record that names no generation says
// that the re-dealing stands for this machine: at is its place on the
// custodian's log, 1 for the first event, and with the serial of the
// policy the re-dealing was made under it is where the re-dealing comes in
// the order of what the machine holds (standing).
func (k *Keeper) inForceBy(p replace.StoodPayload, at int) {
	for _, g := range p.Generations {
		k.redealt[g.KeyID] = redealtShare{generation: g.Generation, sharing: g.NewSharing, redealing: p.Redealing}
		k.first(g.KeyID, p.At)
	}
	if _, in := k.stood[p.Redealing]; !in && len(p.Generations) == 0 {
		k.stood[p.Redealing] = standing{serial: p.PolicySerial, at: at}
	}
}

// laterInForce takes, for the keeper of a chain before the policy in force
// (KeeperConfig.Under), a record of a re-dealing under a policy after the
// chain's, up to the one in force. Such a re-dealing deals the chain's
// generations anew with that policy's own (ADR 0042, decision 8, under the
// operator's next policy), and what it put in force of them for this
// machine is this custodian's share of them (inForceBy): the key of the
// share it replaced goes as under the chain's own policy (replaced). The
// record is this machine's when the set it deals to has this machine, by
// its signing key, in the place the record is of — its place there, not
// the one it had in the chain's set; of one that is not, nothing is taken,
// and no key goes on it. A record that the re-dealing stands names no
// generation: it gives the re-dealing its place in the order of what the
// machine holds (standing), after every re-dealing of the chain's own
// policy, and the sets in force under that policy are its own keeper's to
// follow. at is the record's place on the custodian's log (inForceBy).
func (k *Keeper) laterInForce(p replace.StoodPayload, at int) {
	if p.PolicySerial > k.cfg.Under || p.Index < 1 || int(p.Index) > len(p.To) || p.To[p.Index-1].ID != string(k.cfg.SigningKeyID) {
		return
	}
	k.inForceBy(p, at)
}

// reread reads this custodian's log on when the keeper was told that
// something was put there beside it. What the keeper put there itself
// since is read with it and changes nothing: each of its records says what
// the keeper did on it.
func (k *Keeper) reread() error {
	if !k.changed.Swap(false) {
		return nil
	}
	err := k.acts(func() error { return k.cfg.Journal(k.readOn) })
	if err != nil {
		k.changed.Store(true)
	}
	return err
}

// readBack takes one event of this custodian's log into what the keeper
// knows: what it holds of this sentinel's generations, and what it has
// already recorded.
func (k *Keeper) readBack(e audit_event.AuditEvent) error {
	bad := func(err error) error {
		return fmt.Errorf("failover: audit event %s does not decode: %w", e.EventID, err)
	}
	switch e.Kind {
	case audit_event.KindKeyShareHeld:
		var p shareHeldPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		chain := chainName(p.Sentinel, p.Turn)
		k.chainOf(string(p.KeyID), p.Sentinel, p.Turn)
		k.tookWith(p.EscrowKey, string(p.KeyID), p.Generation)
		if chain == k.chain {
			k.held[string(p.KeyID)] = heldShare{generation: p.Generation, sharing: p.Sharing, tag: p.EscrowKey}
			k.tookBy(p.RecordSHA256)
			k.first(string(p.KeyID), p.HeldAt)
			// A share taken ends the fault recorded of that generation before.
			delete(k.faulted, string(p.KeyID))
		}
	case audit_event.KindCustodyFault:
		var p custodyFaultPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		chain := chainName(p.Sentinel, p.Turn)
		k.chainOf(string(p.KeyID), p.Sentinel, p.Turn)
		if chain == k.chain {
			// The reason as a word carries it (bounded): a fault this
			// custodian found at a failover is on its log with the reason
			// whole (Executor.fault), and is the fault the keeper finds at
			// its next pass — one fault, on the log once, and in the word
			// with a reason the sentinel takes.
			k.faulted[string(p.KeyID)] = bounded(p.Reason)
			k.first(string(p.KeyID), p.FoundAt)
			// A fault found of a share after it was taken ends the holding, as
			// a share taken ends the fault before it: the custodian can give
			// that share no more — the key it took it with is gone (Tend), or
			// its envelope did not open at a failover (Executor.fault).
			delete(k.held, string(p.KeyID))
		}
	case audit_event.KindChainContinued:
		// The chain this sentinel seals was continued after a failover: it
		// begins at the generation the record names, the one after the
		// generation the standby restored. The record is this custodian's
		// own, made on the sentinel's record and the restore its log confirms
		// (RecordContinuation), or on the words of the custodians it followed.
		var p continuedPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		if k.turn != nil {
			// Under a fleet a sentinel's key may be the primary's of more than
			// one turn, and more than one move is on the log: the chain of
			// this keeper's turn is closed by the move of its own turn, which
			// went on from the generation the record names as its parent; and
			// it begins where the move into its turn went on, at the generation
			// the record of that move names: the first the turn's sentinel
			// sealed. Under whichever policy of the ring's the move was made.
			// That it went to this keeper's server, the log holds it to as it
			// holds the keeper to its turn (heldToTheRing).
			if p.Turn == nil {
				break
			}
			if k.cfg.Closed && *p.Turn == k.turn.Turn {
				k.ended = &sentinel.Link{Generation: p.ParentGeneration, BundleSHA256: p.ParentBundleSHA256}
			}
			if *p.Turn+1 == k.turn.Turn {
				k.chainBegins = p.Generation
			}
			break
		}
		if p.Sentinel == k.sid {
			k.chainBegins = p.Generation
		}
		if k.cfg.Closed && p.PolicySerial == k.cfg.Policy.Serial && p.Sentinel != k.sid {
			// The failover of this keeper's policy closed its chain: another
			// sentinel went on from the generation the record names.
			k.ended = &sentinel.Link{Generation: p.ParentGeneration, BundleSHA256: p.ParentBundleSHA256}
		}
	case audit_event.KindCustodySetChanged:
		// A re-dealing put new shares in force for this custodian: from this
		// record on it holds, of each generation named, its share of the new
		// sharing. A record that names none says that the re-dealing stands.
		var p replace.StoodPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		// Which chain each generation is of is said by the record itself, of
		// whatever policy and place it is: it is this machine's own.
		for _, g := range p.Generations {
			k.chainOf(g.KeyID, g.Sentinel, g.Turn)
		}
		if me := string(k.cfg.SigningKeyID); len(p.Generations) == 0 && p.Index == k.me.Index && int(p.Index) <= min(len(p.To), len(p.From)) &&
			p.To[p.Index-1].ID == me && p.From[p.Index-1].ID != me {
			// A re-dealing — of this policy or one before — brought this machine
			// into its place: what was dealt to that place before it is the
			// share of the machine it replaced (takeBefore).
			k.cameIn = true
		}
		// The record's place on the log: where a re-dealing that stands for
		// this machine comes in the order of what it holds (standing), the
		// same for every keeper of the machine.
		at := k.read + 1
		if k.cfg.Under != 0 && p.PolicySerial > k.cfg.Policy.Serial {
			// Of a chain before the policy in force: a re-dealing under a
			// policy after the chain's (laterInForce).
			k.laterInForce(p, at)
			return nil
		}
		// Of this custodian's place, and under this policy — its digest names
		// it, its serial with it —; or of a re-dealing of a policy before that
		// this policy inherits (KeeperConfig.Inherited): the set it left is
		// this policy's own, and the shares it made of each generation are
		// this custodian's.
		if p.Index != k.me.Index {
			return nil
		}
		if p.PolicySHA256 != k.digest {
			switch {
			case k.inherited[p.Redealing]:
				k.inForceBy(p, at)
			case p.PolicySerial < k.cfg.Policy.Serial && slices.Equal(p.To, k.cfg.Policy.Set()):
				// Of a re-dealing of a policy before this one that left this
				// policy's own set, and that this policy does not inherit yet:
				// it may come to stand for this machine only under this policy
				// (Inherits), and what it put in force is taken then. Of any
				// other, nothing: what it made is no share under this policy.
				k.notYet[p.Redealing] = append(k.notYet[p.Redealing], onLog{p: p, at: at})
			}
			return nil
		}
		if len(p.Generations) == 0 {
			// The re-dealing stands for this machine: the set it deals to is
			// in force for it from here on.
			set, err := k.cfg.Policy.InForce(p.To)
			if err != nil {
				return fmt.Errorf("failover: audit event %s: %w", e.EventID, err)
			}
			if int(k.me.Index) > len(set) || set[k.me.Index-1].SigningKeyID != k.me.SigningKeyID {
				return fmt.Errorf("failover: audit event %s has a re-dealing stand for this machine in place %d, and the set it deals to has another machine there", e.EventID, k.me.Index)
			}
			verifiers := k.cfg.Machines.In(set)
			if len(verifiers) != len(set) {
				return fmt.Errorf("failover: audit event %s has a re-dealing stand for this machine, and its keeper was given no verifier for the TEE of every machine of the set it deals to", e.EventID)
			}
			k.setsMu.Lock()
			k.sets = append(k.sets, inForce{custodians: set, verifiers: verifiers, by: p.Redealing, from: p.From})
			k.setsMu.Unlock()
		}
		k.inForceBy(p, at)
	case audit_event.KindKeySharesRedealt:
		// This machine accepted shares of a re-dealing: the record says which
		// chain each generation is of, and the keeper takes that alone of it —
		// what a share kept of a re-dealing that never came in force is
		// counted by (outlivedShares). A dealer's record of what it dealt is
		// of the same kind, and names no chain — its dealing does —: nothing
		// is taken of it.
		var p replace.RedealtPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		for _, g := range p.Generations {
			k.chainOf(g.KeyID, g.Sentinel, g.Turn)
		}
	case audit_event.KindKeyShareDestroyed:
		// A share destroyed where the custodian keeps a re-dealing is no key
		// of its store destroyed: the record names the re-dealing. When the
		// share is the one by which the custodian holds the generation — of
		// that re-dealing, of that sharing — it holds the generation no more,
		// and the destruction is carried out if it was not (unfinished).
		// The record of the keeper's own — a share past the policy's count,
		// on the standby's word or on what the fleet held whole — has what a
		// re-dealing's record of a destroyed share has
		// (replace.GoneSharePayload), and that ground.
		var of redealtDestroyedPayload
		if err := json.Unmarshal(e.Payload, &of); err != nil {
			return bad(err)
		}
		if of.Redealing != "" {
			keyID := string(of.KeyID)
			r, ok := k.redealt[keyID]
			held := ok && r.redealing == of.Redealing && r.sharing == of.Sharing
			if held {
				delete(k.redealt, keyID)
			}
			// It is carried out if it was not: of the share by which the
			// custodian held the generation, whoever recorded it; and of any
			// share where the record is a keeper's own — on the standby's word,
			// or on what the fleet held whole. What a re-dealing records of
			// another share is that re-dealing's to finish.
			if held || of.Standby != nil || of.Fleet != nil {
				k.unkept[[2]string{of.Redealing, keyID}] = of.DestroyedAt
			}
			return nil
		}
		var p shareDestroyedPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return bad(err)
		}
		k.destroyed[p.EscrowKey] = true
		delete(k.took, p.EscrowKey)
		for _, id := range p.KeyIDs {
			delete(k.held, string(id))
		}
	}
	return nil
}

// noChain is what a generation is of when two records of this custodian's
// log give it to two sentinels: of no chain a keeper counts. No sentinel
// has that ID.
const noChain = "of two chains"

// chainName names a chain on a custodian's log: the ID of the sentinel that
// seals it, and — under a policy that names a fleet — the turn it is sealed
// in (ADR 0044, decision 2). A server may be the primary of more than one
// turn under one sentinel key: what the sentinel seals in each is a chain of
// its own, in an outbox of its own. The turns are numbered on for as long as
// the ring goes round, under every policy of the operator's, and a custodian's
// log is of one ring (Policy.takesUp): a turn has one name on it. A record of
// a share names the sentinel and, under a fleet, the turn
// (shareHeldPayload.Turn); a name with a turn is no sentinel's ID.
func chainName(sentinelID string, turn *uint64) string {
	if turn == nil || sentinelID == "" {
		return sentinelID
	}
	return fmt.Sprintf("%s in turn %d", sentinelID, *turn)
}

// chainOf takes from a record of this custodian's log which chain a
// generation is of: the sentinel the record names for its genome key and,
// under a fleet, the turn it names (chainName). A record that names no
// sentinel says nothing. One that names another chain than a record before it
// leaves the generation of no chain: an honest log has no such two, and what
// nothing settles no keeper counts.
func (k *Keeper) chainOf(keyID, sentinelID string, turn *uint64) {
	if sentinelID == "" {
		return
	}
	name := chainName(sentinelID, turn)
	if was, known := k.chains[keyID]; known && was != name {
		name = noChain
	}
	k.chains[keyID] = name
	if name != noChain {
		id := replace.Chain{Sentinel: sentinelID}
		if turn != nil {
			t := *turn
			id.Turn = &t
		}
		k.chainIDs[name] = id
	}
}

// ChainOf is the chain a generation is of — the ID of its sentinel and,
// under a fleet, its turn — as this custodian's own log has it for the
// generation's genome key (chainOf): none when its log says nothing of it,
// or gives it to two. It is what the keeper has read of the log, and is
// asked while no pass of this keeper is under way.
func (k *Keeper) ChainOf(keyID string) replace.Chain {
	name := k.chains[keyID]
	if name == "" || name == noChain {
		return replace.Chain{}
	}
	id := k.chainIDs[name]
	if id.Turn != nil {
		t := *id.Turn
		id.Turn = &t
	}
	return id
}

// tookWith takes from a record of this custodian's log that it took, with
// the key of its own that has that tag, its share of the generation with
// that genome key: of whichever sentinel's dealing.
func (k *Keeper) tookWith(tag, keyID string, generation uint64) {
	if k.took[tag] == nil {
		k.took[tag] = map[string]uint64{}
	}
	k.took[tag][keyID] = generation
}

// ofOthers are the shares this custodian's log has it take, with the key of
// its own that has that tag, of another sentinel's dealing than this
// keeper's: their genome keys, each with its generation's number. A key of
// the custodian's is for one share, but the escrow key of the policy takes
// one from every sentinel that holds no word of the custodian yet: the
// primary's at its first generation, the standby's own at the first it
// deals after this policy's failover, and those of the chains before.
func (k *Keeper) ofOthers(tag string) map[ids.KeyID]uint64 {
	out := map[ids.KeyID]uint64{}
	for id, generation := range k.took[tag] {
		if k.chains[id] != k.chain {
			out[ids.KeyID(id)] = generation
		}
	}
	return out
}

// ofOneChain says whether the shares named are all of one chain, by this
// custodian's log.
func (k *Keeper) ofOneChain(of map[ids.KeyID]uint64) bool {
	chains := map[string]bool{}
	for id := range of {
		chains[k.chains[string(id)]] = true
	}
	return len(chains) <= 1
}

// restoredIn says where, among the generations this custodian's copy holds
// as the sentinel's, the one the standby went on from is (ended): false
// when no failover closed this keeper's chain, when the custodian's record
// of the continuation is not on its log yet, when the copy does not reach
// that generation, and when what it holds as that generation is another
// bundle than the one restored.
func (k *Keeper) restoredIn(trusted []sentinel.SealRecord) (int, bool) {
	if k.ended == nil {
		return 0, false
	}
	for i, rec := range trusted {
		if rec.Generation == k.ended.Generation {
			return i, rec.BundleSHA256 == k.ended.BundleSHA256
		}
	}
	return 0, false
}

// beforeTheRestore are the generations of a closed chain whose shares this
// custodian still takes: of a chain a failover closed, those up to the
// generation the standby went on from, once its copy holds that generation
// as the one restored. They are generations of the chain the standby
// continues — each names the one before it as its parent, up to the one
// restored — and were sealed before the failover; the custodian may have
// released its share of the newest of them without having taken it, from a
// record that reached it by the standby (ADR 0042, decision 6). What the
// sentinel signed after that generation is none of them. Of a chain that no
// failover closed — the operator's next policy named another primary —
// nothing more is taken.
func (k *Keeper) beforeTheRestore(trusted []sentinel.SealRecord) []sentinel.SealRecord {
	i, ok := k.restoredIn(trusted)
	if !ok {
		return nil
	}
	return trusted[:i+1]
}

// counted gives, as of now, which generations the policy's count that this
// keeper keeps is of, by their genome keys (ADR 0042, decisions 9 and 11). A
// generation's number says how old it is in its own chain. So the count of
// a chain is of that chain's generations, and of the chains before its
// policy (KeeperConfig.Earlier), which end where it begins and are counted
// by their generations with it. It is of no generation of the chain the
// standby continues after this policy's failover: that chain begins at the
// generation after the one restored, a number the primary's chain may have
// reached before it was closed, and the standby's word that it holds a
// generation of the primary's whole says nothing of it. What opens a
// generation of that chain is kept until the operator's next policy names
// a standby.
//
// Which chain a generation is of, this custodian's own log says (chainOf),
// and nothing else does: not the number in its key, and no record under a
// sentinel's key read now — the primary's sentinel signs what it likes
// after a failover, and it moves no destruction here. A generation the log
// says nothing of is counted by nobody: its share stays, and what stays
// can be destroyed later.
//
// Under a fleet the log says of each chain which turn's it is, and a log is of
// one ring (Policy.takesUp). The count is of the chains of every turn up to
// this keeper's, which the ring is in. Those of the turns before have ended. So
// has the chain of a server a move went to that sealed there and did not go
// on: the turn went to another server, and nobody restores what that one
// sealed.
func (k *Keeper) counted() func(keyID string) bool {
	if k.turn != nil {
		return func(keyID string) bool {
			of := k.ChainOf(keyID)
			return of.Turn != nil && *of.Turn <= k.turn.Turn
		}
	}
	chains := map[string]bool{k.chain: true}
	if k.cfg.Earlier != nil {
		for _, name := range k.cfg.Earlier() {
			chains[name] = true
		}
	}
	// Two chains is none (chainOf), whatever a name given says.
	delete(chains, noChain)
	return func(keyID string) bool {
		name, known := k.chains[keyID]
		return known && chains[name]
	}
}

// first remembers when this custodian first recorded a generation.
func (k *Keeper) first(keyID string, at time.Time) {
	if was, ok := k.seen[keyID]; !ok || at.Before(was) {
		k.seen[keyID] = at
	}
}

// turnOfRecords is the turn every record this keeper makes of a share
// names: its own under a policy that names a fleet, none otherwise.
func (k *Keeper) turnOfRecords() *uint64 {
	if k.turn == nil {
		return nil
	}
	turn := k.turn.Turn
	return &turn
}

// goesOnFrom is the generation this keeper's chain goes on from, when its
// sentinel went on with a chain after a move: what KeeperConfig.Restored
// gives the keeper of the chain a standby continues, and under a fleet what
// this custodian's own log has for the keeper's turn (heldToTheRing). Every
// word names it; nil for a chain its sentinel began.
func (k *Keeper) goesOnFrom() *sentinel.RestoredGeneration {
	if k.turn != nil {
		return k.restored
	}
	return k.cfg.Restored
}

// Word is the custodian's word as it stands: what the sentinel is given
// when it asks. Nil before the first.
func (k *Keeper) Word() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.word
}

// Index is this custodian's place among the policy's custodians.
func (k *Keeper) Index() uint32 { return k.me.Index }

// entry is one event to append to the custodian's log, and what the
// keeper does once it is there. An entry of no kind is one already on
// the log, whose act is still to do.
type entry struct {
	kind    audit_event.Kind
	payload any
	then    func() error
}

// toDestroy is what a pass decided to destroy: the record of each and the
// act that follows it, and what the operator's stop list is asked before the
// first of them and again with the log open, before each (recordOn).
type toDestroy struct {
	entries []entry
	stopped stopAsked
}

// stopAsked says why the operator's stop list, as it stands when this is
// called, lets a custodian destroy nothing; empty where it lets it.
type stopAsked func() (why string, err error)

// destroysUnder is what the operator's stop list is asked before a
// destruction (ADR 0042, decision 10). Under a fleet: whether it is in force
// for the ring, at what the newest of trusted attests (stopOfTheRing; ADR
// 0045, decision 3). A custodian that trusts no record of the turn's primary
// — its heartbeat is gone, or does not verify — does not know what that one
// attests, nor so whether the list revokes it: it destroys nothing. Without a
// fleet: whether the list stops everything, or refuses the standby whose word
// the destruction rests on, by its measurement — nil where it rests on none.
func (k *Keeper) destroysUnder(trusted []sentinel.SealRecord, standby tee.Measurement) stopAsked {
	return func() (string, error) {
		if k.turn != nil {
			if len(trusted) == 0 {
				return fmt.Sprintf("this custodian trusts no record of fleet server %d in turn %d: whether the operator's stop list revokes what that server attests is not known", k.cfg.Server, k.turn.Turn), nil
			}
			s, err := k.stopOfTheRing(trusted)
			if err != nil {
				return "", err
			}
			if !s.stops {
				return "", nil
			}
			return fmt.Sprintf("the operator's stop list serial %d is in force for the ring (%s)", s.list.Serial, s.why), nil
		}
		stopped, why, _, err := k.cfg.Stop.Denies(tee.Provider(k.to.Kind), standby)
		if err != nil {
			return "", fmt.Errorf("failover: the operator's stop list: %w", err)
		}
		if stopped {
			return "the operator's stop: " + why, nil
		}
		return "", nil
	}
}

// errKept ends the destruction of a key that the operator's stop came before
// (unlessStopped): the key is kept, and goes after the stop.
var errKept = errors.New("failover: the operator's stop came before the destruction")

// unlessStopped is this custodian's log for the destructions a re-dealing
// makes of its keys: the stop list is asked before each of their records, with
// the log open. One that is on the log already is carried out.
func (k *Keeper) unlessStopped(stopped stopAsked) replace.Journal {
	return func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return k.cfg.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			return act(events, func(kind audit_event.Kind, payload []byte) error {
				why, err := stopped()
				if err != nil {
					return err
				}
				if why != "" {
					return errKept
				}
				return emit(kind, payload)
			})
		})
	}
}

// Tend is one pass: carry out a destruction the last run recorded and did
// not finish, take the shares the sentinel has dealt since the last pass,
// destroy the keys the policy no longer has this custodian keep — each
// only on the standby's word that it holds whole a generation later than
// every one the key may open — and say the word again when what it says
// has changed. Every taking, fault and destruction is on the custodian's
// log before the keeper acts on it, and each is dated when it is recorded
// (now).
func (k *Keeper) Tend(ctx context.Context) error {
	if err := k.reread(); err != nil {
		return err
	}
	if err := k.readShown(); err != nil {
		return err
	}
	if err := k.inheritNow(); err != nil {
		return err
	}
	if err := k.record(k.unfinished(k.now())); err != nil {
		return err
	}
	trusted, at, err := k.trusted()
	if err != nil {
		return err
	}
	k.lastWordAt = at
	from := k.keepFrom(trusted, at)
	var entries []entry
	// unsure are the generations of this pass whose share this custodian
	// could not hold to its record, and why: said when the reason changes.
	unsure := map[string]string{}
	takes := trusted
	if k.cfg.Closed {
		// The chain is closed: what its sentinel deals after this policy's
		// failover is no generation of the chain the standby continues, and
		// nothing of it is taken — nor is anything found at fault. What it
		// dealt up to the generation the standby went on from is of that
		// chain, and a share of it that reaches this custodian late is taken.
		takes = k.beforeTheRestore(trusted)
	}
	for _, rec := range takes {
		if rec.Generation < from {
			continue
		}
		if _, ok := k.redealt[rec.KeyID]; ok {
			// In force by a re-dealing: this custodian's share of the generation
			// is the one the re-dealing made, and the sentinel's record deals it
			// nothing more to take.
			continue
		}
		var (
			tag string
			err error
		)
		if h, ok := k.held[rec.KeyID]; ok {
			if _, has := k.cfg.Keys.Lookup(h.tag); has {
				continue
			}
			// The key it took this share with is gone from its keys, and no
			// record of the key destroyed stands in its place: its log would
			// hold that destruction, and would not hold the share. It can give
			// the share no more. That is found as it is of a share dealt to a
			// key it never had — a fault, on its log and in its word in the
			// place of the holding, on which the sentinel seals the state anew.
			err = noRecordOf(k.me.Index, rec.KeyID, h.tag)
		} else {
			if k.others[rec.KeyID] {
				continue
			}
			tag, err = k.take(rec)
		}
		now := k.now() // once the share is taken and checked, or found at fault
		switch {
		case errors.Is(err, errNotYet):
			continue
		case errors.Is(err, errNotKnown):
			// Dealt to a set this machine does not know yet: nothing is
			// recorded, and the dealing is held to the set once it does. Said
			// once for the re-dealing that left the set.
			if by := rec.Custody.InForce; !k.unknown[by] {
				k.unknown[by] = true
				k.log.Info("the sentinel deals to a set of custodians this machine does not know yet: its dealings are held to that set once it does",
					slog.String("in_force", by), slog.Uint64("generation", rec.Generation))
			}
			continue
		case errors.Is(err, errAnothers):
			// Dealt to a set in which the machine this one replaced had its
			// place: the share of the place is at a key of that machine. The
			// generation comes to this one by the re-dealing, or not at all,
			// and nobody is at fault.
			k.others[rec.KeyID] = true
			continue
		case err != nil && (k.cfg.Closed || !errors.As(err, new(found))):
			// What this custodian could not find out — a file or a key of its
			// own it could not read, a chip's maker that did not answer — is no
			// word on what it was dealt: nothing is recorded, and the dealing is
			// held again at the next pass. The reason is said whole: it goes
			// in no word. Nor is a fault recorded of a closed chain: a fault is
			// the custodian's word to the sentinel, which then seals anew, and
			// the sentinel of a closed chain is given no word.
			reason := err.Error()
			if k.unsure[rec.KeyID] != reason {
				k.log.Warn("this custodian could not hold its share to the record: it holds it again at its next pass",
					slog.Uint64("generation", rec.Generation), slog.String("reason", reason))
			}
			unsure[rec.KeyID] = reason
			continue
		case err != nil:
			reason := bounded(err.Error())
			if k.faulted[rec.KeyID] == reason {
				continue
			}
			entries = append(entries, entry{
				kind: audit_event.KindCustodyFault,
				payload: custodyFaultPayload{PolicySerial: k.cfg.Policy.Serial, Sentinel: k.sid, Turn: k.turnOfRecords(), Index: k.me.Index, Generation: rec.Generation,
					KeyID: ids.KeyID(rec.KeyID), Sharing: rec.Custody.Commitments.ID(), Reason: reason, FoundAt: now},
				then: func() error {
					k.chainOf(rec.KeyID, k.sid, k.turnOfRecords())
					k.faulted[rec.KeyID] = reason
					// A fault found of a share it had taken ends the holding.
					_, had := k.held[rec.KeyID]
					delete(k.held, rec.KeyID)
					k.first(rec.KeyID, now)
					if had {
						k.log.Error("this custodian can give a share it held no more", slog.Uint64("generation", rec.Generation), slog.String("reason", reason))
						return nil
					}
					k.log.Error("this custodian could not take its share", slog.Uint64("generation", rec.Generation), slog.String("reason", reason))
					return nil
				},
			})
		default:
			sharing := rec.Custody.Commitments.ID()
			// The record is named where the chain held its report to a chip
			// as it read it; a record whose report nobody held so names
			// nothing a later reader could go by (TookBy).
			digest := ""
			if k.source().heldToAChip() {
				var err error
				if digest, err = rec.Digest(); err != nil {
					return fmt.Errorf("failover: generation %d: the digest of its record: %w", rec.Generation, err)
				}
			}
			entries = append(entries, entry{
				kind: audit_event.KindKeyShareHeld,
				payload: shareHeldPayload{PolicySerial: k.cfg.Policy.Serial, Sentinel: k.sid, Turn: k.turnOfRecords(), Index: k.me.Index, Generation: rec.Generation,
					KeyID: ids.KeyID(rec.KeyID), Sharing: sharing, EscrowKey: tag, RecordSHA256: digest, HeldAt: now},
				then: func() error {
					k.chainOf(rec.KeyID, k.sid, k.turnOfRecords())
					k.tookWith(tag, rec.KeyID, rec.Generation)
					k.tookBy(digest)
					k.held[rec.KeyID] = heldShare{generation: rec.Generation, sharing: sharing, tag: tag}
					k.first(rec.KeyID, now)
					delete(k.faulted, rec.KeyID)
					k.log.Info("this custodian holds its share", slog.Uint64("generation", rec.Generation), slog.String("key_id", rec.KeyID))
					return nil
				},
			})
		}
	}
	k.unsure = unsure
	if err := k.record(entries); err != nil {
		return err
	}
	gone, err := k.replaced(trusted)
	if err != nil {
		return err
	}
	if _, err := k.recordDestructions(gone); err != nil {
		return err
	}
	due, err := k.due(ctx, trusted, from)
	if err != nil {
		return err
	}
	recorded, err := k.recordDestructions(due)
	if err != nil {
		return err
	}
	if err := k.spendGone(trusted); err != nil {
		return err
	}
	if err := k.spendOver(trusted, from); err != nil {
		return err
	}
	if !recorded {
		// The standby's word these rested on was asked for nothing: it is
		// asked again at the next pass, not after the time between two
		// questions.
		k.nextAsk = time.Time{}
	}
	if k.cfg.Closed {
		// No word goes to the sentinel of a closed chain: the custodian's word
		// is addressed to the standby's, by the keeper of its chain.
		return nil
	}
	return k.acts(func() error { return k.say(trusted, from) })
}

// spendGone has the keys this custodian offered in a re-dealing for a
// generation destroyed once its share of that generation made there is
// gone (RedealtShares.SpendGone): in each re-dealing in which this run
// destroyed a share — a share past the policy's count, or a destruction on
// its log carried out after a restart (unfinished), so that what a restart
// fell between is finished. It is done outside the log, after the
// destructions are carried out, and like them not while the operator's stop
// stands: a pass after it does it then.
func (k *Keeper) spendGone(trusted []sentinel.SealRecord) error {
	if len(k.spendIn) == 0 {
		return nil
	}
	stopped := k.destroysUnder(trusted, nil)
	if why, err := stopped(); err != nil || why != "" {
		return err
	}
	for _, r := range slices.Sorted(maps.Keys(k.spendIn)) {
		switch err := k.cfg.Redealt.SpendGone(r, k.me.Index, k.now(), k.unlessStopped(stopped)); {
		case errors.Is(err, errKept):
			return nil
		case err != nil:
			return err
		}
		delete(k.spendIn, r)
	}
	return nil
}

// spendOver has the keys this custodian offered the dealers of a re-dealing
// destroyed once the re-dealing is over for it by the policy's count (ADR
// 0042, decision 8, *Who comes in*): no share it made there is kept, and
// every generation of its chain the set that re-dealing dealt anew held is
// past what it keeps (from) — nothing a dealer of it comes to hold later
// is a generation kept here, to be dealt to it there. That set held every
// generation dealt to a set before the one the re-dealing left: dealt to
// it, or dealt anew to it. A re-dealing whose shares a later one of the
// set put out of force is over for it at once (replace.Member's
// settling). The keys of a re-dealing not in force for it are left to
// that.
//
// Nothing goes while the operator's stop stands (destroysUnder). Under a
// fleet the keeper of the turn the ring is in judges it, while no decision of
// its turn is open (ADR 0044, decisions 8 and 9): what the custodian keeps is
// the ring's, and while it reaches past this keeper's chain into the turns
// before (keepsBefore) — whose generations were dealt to sets this keeper does
// not see — no re-dealing is over by the count.
func (k *Keeper) spendOver(trusted []sentinel.SealRecord, from uint64) error {
	if k.cfg.Redealt == nil {
		return nil
	}
	if k.turn != nil && (!k.counts || len(trusted) == 0 || k.keepsBefore(trusted, from)) {
		return nil
	}
	k.setsMu.Lock()
	sets := slices.Clone(k.sets)
	k.setsMu.Unlock()
	stopped := k.destroysUnder(trusted, nil)
	for i := 1; i < len(sets); i++ {
		// The sets that came in force by this re-dealing and after it: what
		// was dealt to those, it does not deal.
		after := map[string]bool{}
		for _, s := range sets[i:] {
			after[s.by] = true
		}
		kept := false
		for _, rec := range trusted {
			if rec.Custody != nil && !after[rec.Custody.InForce] && rec.Generation >= from {
				kept = true
				break
			}
		}
		if kept {
			continue
		}
		if why, err := stopped(); err != nil || why != "" {
			return err
		}
		switch err := k.cfg.Redealt.SpendOver(sets[i].by, k.me.Index, k.now(), k.unlessStopped(stopped)); {
		case errors.Is(err, errKept):
			return nil
		case err != nil:
			return err
		}
	}
	return nil
}

// keepsBefore says whether, under a fleet, what this custodian keeps by the
// sentinel's records and its clock (from, keepFrom) reaches past the start
// of this keeper's chain into the chains of the turns before: the turn is
// above 0, and its chain holds fewer generations than the policy keeps, or
// none the policy's quarantine has passed. A generation's number goes on
// from one turn to the next, and what is kept is the ring's. Trusted holds
// a record.
func (k *Keeper) keepsBefore(trusted []sentinel.SealRecord, from uint64) bool {
	return k.turn.Turn > 0 && (len(trusted) < k.cfg.Policy.Custody.Retain() || from < trusted[0].Generation)
}

// acts runs what changes this custodian's log, its keys or its word:
// under its host's Acts, when the host gave one. A pass reads, checks and
// asks outside it, so what the pass waits for keeps nothing else waiting;
// and a host that has left its shares for a failover refuses, so a pass
// still at work then changes nothing.
func (k *Keeper) acts(act func() error) error {
	if k.cfg.Acts == nil {
		return act()
	}
	return k.cfg.Acts(act)
}

// now is this custodian's clock, read where a record is made. A pass reads
// and checks the sentinel's records and asks the standby, and either can
// take long; so a share is dated once it is taken and checked, a
// destruction once the standby's word is in hand, a word once it is made
// — none of them when the pass began. No record of this custodian's is
// dated before what it rests on.
func (k *Keeper) now() time.Time { return k.cfg.Clock.Now().UTC() }

// unfinished returns the destructions on this custodian's log that were
// not carried out: it stopped between the record and the act. Nothing is
// recorded again; the act is done. The record stands, on the word it was
// made on, whatever this custodian's copy of the outbox, the standby and
// the operator's stop say now.
func (k *Keeper) unfinished(now time.Time) []entry {
	var entries []entry
	for _, key := range k.cfg.Keys.Keys() {
		tag := key.Tag
		if !key.Held() || !k.destroyed[tag] {
			continue
		}
		entries = append(entries, entry{then: func() error {
			if err := k.cfg.Keys.Destroy(tag, now); err != nil {
				return err
			}
			k.log.Info("this custodian carried out a destruction on its record", slog.String("escrow_key", tag))
			return nil
		}})
	}
	// And the shares of re-dealings, each at the time its record says.
	for _, of := range slices.SortedFunc(maps.Keys(k.unkept), func(a, b [2]string) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) }) {
		at := k.unkept[of]
		entries = append(entries, entry{then: func() error {
			if k.cfg.Redealt == nil {
				return fmt.Errorf("failover: this custodian's log has its share of %s in the re-dealing %.12s destroyed, and its keeper has no way to what it keeps of re-dealings", of[1], of[0])
			}
			if err := k.cfg.Redealt.Destroy(of[0], of[1], at); err != nil {
				return err
			}
			delete(k.unkept, of)
			k.spendIn[of[0]] = true
			k.log.Info("this custodian carried out a destruction on its record", slog.String("redealing", of[0]), slog.String("key_id", of[1]))
			return nil
		}})
	}
	return entries
}

// due returns the destructions to carry out now. A key outlived by the
// sentinel's records and this custodian's clock (outlived) is destroyed
// when, beside that, the standby holds whole a generation later than
// every one the key may open — the standby is asked, and what opens the
// generation it names and the policy's retain_generations − 1 before it
// is kept — and the operator's stop does not stand. No key goes without
// the standby's word: not one this custodian knows of no generation
// under, for its copy of the outbox may have lost the record that dealt
// to it. Under a fleet the word is what the fleet holds whole
// (dueOnTheFleet).
func (k *Keeper) due(ctx context.Context, trusted []sentinel.SealRecord, from uint64) (toDestroy, error) {
	if k.turn != nil {
		return k.dueOnTheFleet(trusted, from)
	}
	if k.cfg.Continued {
		// After a failover no key is destroyed on the policy's count: the
		// standby is the primary now, and no machine is named to say it holds
		// a later generation whole. The key of a share a re-dealing replaced
		// goes otherwise (replaced).
		return toDestroy{}, nil
	}
	if k.cfg.Under != 0 {
		// Of a chain before the policy in force the count is that policy's, on
		// its standby's word: the keeper of its chain counts this chain's keys
		// by what they open here (Before), and the shares a re-dealing made of
		// this chain's generations by their generations. This keeper has no
		// way to a standby.
		return toDestroy{}, nil
	}
	now := k.now()
	keys := k.outlived(trusted, from, now)
	shares, err := k.outlivedShares(trusted, from, now)
	if err != nil {
		return toDestroy{}, err
	}
	if len(keys) == 0 && len(shares) == 0 {
		return toDestroy{}, nil
	}
	word := k.askStandby(ctx, trusted, now)
	if word == nil {
		return toDestroy{}, nil
	}
	if w := word.holding.Whole; w != nil {
		g := w.Generation
		k.wholeSaid = &g
	}
	p := k.cfg.Policy
	bound := keptFrom(trusted, word.index, p.Custody.Retain())
	kept := 0
	keys = slices.DeleteFunc(keys, func(o outlivedKey) bool {
		keep := o.opens && o.last >= bound
		if keep {
			kept++
		}
		return keep
	})
	shares = slices.DeleteFunc(shares, func(o outlivedShare) bool {
		keep := o.generation >= bound
		if keep {
			kept++
		}
		return keep
	})
	if kept > 0 {
		k.wait(fmt.Sprintf("the standby holds generation %d whole: what opens it and the %d before it is kept", word.holding.Whole.Generation, p.Custody.Retain()-1))
	}
	if len(keys) == 0 && len(shares) == 0 {
		return toDestroy{}, nil
	}
	stopped := k.destroysUnder(trusted, word.measurement)
	switch why, err := stopped(); {
	case err != nil:
		return toDestroy{}, err
	case why != "":
		k.wait(why)
		return toDestroy{}, nil
	}
	k.waitsNoMore()
	// Dated now: with the standby's word in hand and the operator's stop
	// read, not when the standby was asked.
	at := k.now()
	entries := make([]entry, 0, len(keys)+len(shares))
	ground := standbyGroundOf(word)
	for _, o := range keys {
		entries = append(entries, k.destruction(o, ground, at))
	}
	for _, o := range shares {
		entries = append(entries, k.unkeeping(o, ground, at))
	}
	return toDestroy{entries, stopped}, nil
}

// keptFrom is the oldest generation a custodian keeps what opens on the
// word it destroys by — the standby's, or what the fleet holds whole —:
// the generation named, at index among the sentinel's generations this
// custodian trusts, the policy's retain_generations − 1 before it, and
// every later one. Those before it are counted among the trusted
// generations and, where the copy of the outbox does not reach that far
// back, by their numbers.
func keptFrom(trusted []sentinel.SealRecord, index int, retain int) uint64 {
	if i := index - (retain - 1); i >= 0 {
		return trusted[i].Generation
	}
	named, back := trusted[index].Generation, uint64(retain-1)
	if named < back {
		return 0
	}
	return named - back
}

// dueOnTheFleet is due under a policy that names a fleet (ADR 0044,
// decision 8): a key outlived by the sentinel's records and this
// custodian's clock (outlived), and a share kept of a re-dealing of a
// generation the policy no longer keeps (outlivedShares), is destroyed
// when, beside that, servers in two places or more hold whole, by
// statements this custodian verified itself (Held), a generation later than
// every one the key may open — what opens the newest such generation and the
// policy's retain_generations − 1 before it is kept —, and the operator's
// stop is not in force for the ring. The keeper of the turn the ring is in
// destroys, while no decision of that turn is open on this custodian's log
// (counts): its count goes over the chains of the turns before with its own
// (counted, Before), for a generation's number goes on from one turn to the
// next. Nothing goes without that count.
func (k *Keeper) dueOnTheFleet(trusted []sentinel.SealRecord, from uint64) (toDestroy, error) {
	if k.cfg.Held == nil || !k.counts {
		return toDestroy{}, nil
	}
	now := k.now()
	keys := k.outlived(trusted, from, now)
	shares, err := k.outlivedShares(trusted, from, now)
	if err != nil {
		return toDestroy{}, err
	}
	if len(keys) == 0 && len(shares) == 0 {
		return toDestroy{}, nil
	}
	held, err := k.cfg.Held()
	switch {
	case err != nil:
		k.wait("what the fleet holds whole was not counted: " + err.Error())
		return toDestroy{}, nil
	case held.Turn != k.turn.Turn || held.Primary != k.cfg.Server:
		k.wait(fmt.Sprintf("what the fleet holds whole was counted in turn %d on fleet server %d; this keeper is of turn %d on fleet server %d", held.Turn, held.Primary, k.turn.Turn, k.cfg.Server))
		return toDestroy{}, nil
	case held.Whole == nil:
		k.wait("servers in two places do not hold a generation whole: " + notHeldWhole(held))
		return toDestroy{}, nil
	}
	w := held.Whole
	index := slices.IndexFunc(trusted, func(rec sentinel.SealRecord) bool {
		return rec.Generation == w.Generation && rec.KeyID == w.KeyID && rec.BundleSHA256 == w.BundleSHA256
	})
	if index < 0 {
		k.wait(fmt.Sprintf("servers in two places hold generation %d whole (%s), which is none of the sentinel's generations in this custodian's copy of the outbox", w.Generation, w.KeyID))
		return toDestroy{}, nil
	}
	p := k.cfg.Policy
	bound := keptFrom(trusted, index, p.Custody.Retain())
	kept := 0
	keys = slices.DeleteFunc(keys, func(o outlivedKey) bool {
		keep := o.opens && o.last >= bound
		if keep {
			kept++
		}
		return keep
	})
	shares = slices.DeleteFunc(shares, func(o outlivedShare) bool {
		keep := o.generation >= bound
		if keep {
			kept++
		}
		return keep
	})
	if kept > 0 {
		k.wait(fmt.Sprintf("servers in two places hold generation %d whole: what opens it and the %d before it is kept", w.Generation, p.Custody.Retain()-1))
	}
	if len(keys) == 0 && len(shares) == 0 {
		return toDestroy{}, nil
	}
	stopped := k.destroysUnder(trusted, nil)
	switch why, err := stopped(); {
	case err != nil:
		return toDestroy{}, err
	case why != "":
		k.wait(why)
		return toDestroy{}, nil
	}
	k.waitsNoMore()
	// Dated now: with the count in hand and the operator's stop read.
	at := k.now()
	ground := fleetGroundOf(held)
	entries := make([]entry, 0, len(keys)+len(shares))
	for _, o := range keys {
		entries = append(entries, k.destruction(o, ground, at))
	}
	for _, o := range shares {
		entries = append(entries, k.unkeeping(o, ground, at))
	}
	return toDestroy{entries, stopped}, nil
}

// stopOfTheRing reads the operator's stop list and says whether it is in
// force for the ring (ringStopIn), for the keeper of the turn the ring is
// in: at the measurement the newest of trusted — the records of the turn's
// primary this custodian trusts, one at least, for what is destroyed rests
// on them — attests, held to the server's chip, as the executor reads it.
// While it is, the custodian destroys nothing (ADR 0045, decision 3).
func (k *Keeper) stopOfTheRing(trusted []sentinel.SealRecord) (ringStop, error) {
	list, err := k.cfg.Stop()
	if err != nil {
		return ringStop{}, fmt.Errorf("failover: the operator's stop list: %w", err)
	}
	var m tee.Measurement
	if src := k.source(); src.heldToAChip() {
		if m, err = trusted[len(trusted)-1].Attested(src.verifier); err != nil {
			return ringStop{}, fmt.Errorf("failover: the measurement the newest record of fleet server %d attests: %w", k.cfg.Server, err)
		}
	}
	return ringStopIn(k.cfg.Policy, list, k.cfg.Server, k.turn.Turn, m)
}

// notHeldWhole says why a count holds no generation whole in two places:
// where the servers it counts stand, and every server it does not count,
// with why.
func notHeldWhole(held FleetHeld) string {
	var places []string
	for _, h := range held.Holders {
		if !slices.Contains(places, h.Place) {
			places = append(places, h.Place)
		}
	}
	says := "no server is counted"
	if len(places) > 0 {
		says = "the servers counted stand in " + strings.Join(places, ", ") + " alone"
	}
	for _, n := range held.Not {
		says += fmt.Sprintf("; fleet server %d is not counted: %s", n.Server, n.Why)
	}
	return says
}

// wait notes why a key that is due is not destroyed, and says it in the log:
// once for as long as it stands, and a few times and then once a minute where it
// reads otherwise at every pass (trouble.Said), as a reason does that says how
// old a server's statement is.
func (k *Keeper) wait(reason string) {
	k.waiting = reason
	if k.waits.New(reason, k.now()) {
		k.log.Info("no key is destroyed yet", slog.String("reason", reason))
	}
}

// waitsNoMore notes that nothing stands in the way of what is due.
func (k *Keeper) waitsNoMore() {
	k.waiting = ""
	k.waits.Over()
}

// askStandby asks the standby what it holds whole, no more often than
// AskStandbyEvery, and returns its word; nil when it is not asked now,
// does not answer, or names no generation this custodian holds a trusted
// record of. Why not is said once — but not of a question that was
// dropped because the pass was called off: that is no answer of the
// standby's, and no reason.
func (k *Keeper) askStandby(ctx context.Context, trusted []sentinel.SealRecord, now time.Time) *standbyWord {
	if now.Before(k.nextAsk) {
		return nil
	}
	k.nextAsk = now.Add(k.cfg.AskStandbyEvery)
	word, err := k.ask(ctx, trusted, now)
	if err != nil {
		if ctx.Err() == nil {
			k.wait(err.Error())
		}
		return nil
	}
	return word
}

// ask is one question and its answer: a number of this custodian's own,
// the question under its signing key, and the answer held to the report
// of the standby's TEE at a measurement the policy pins, to the policy,
// to this custodian and to that number. The generation the answer names
// counts when it is one of the sentinel's this custodian trusts: the same
// key, the same bundle.
func (k *Keeper) ask(ctx context.Context, trusted []sentinel.SealRecord, now time.Time) (*standbyWord, error) {
	p, digest := k.cfg.Policy, k.digest
	nonce, err := k.cfg.Nonce(tee.NonceMinBytes)
	if err != nil {
		return nil, fmt.Errorf("the question to the standby: %w", err)
	}
	q, err := sentinel.SignHoldingQuery(sentinel.HoldingQuery{
		PolicySerial: p.Serial, PolicySHA256: digest, Sentinel: k.sid,
		Custodian: k.me.SigningKeyID, SigningKey: sentinel.SigningKeyDigest(k.cfg.SigningKey), Index: k.me.Index,
		Nonce: nonce, At: now,
	}, k.cfg.SigningKey, k.cfg.Sign)
	var raw []byte
	if err == nil {
		raw, err = sentinel.EncodeHoldingQuery(q)
	}
	if err != nil {
		return nil, fmt.Errorf("the question to the standby: %w", err)
	}
	answer, err := k.cfg.Standby.FetchHolding(ctx, k.to.Endpoint, raw)
	if err != nil {
		return nil, fmt.Errorf("the standby did not say what it holds whole: %w", err)
	}
	h, m, err := sentinel.ParseHolding(answer, sentinel.HoldingCheck{
		PolicySerial: p.Serial, PolicySHA256: digest, Sentinel: k.sid, Custodian: k.me.SigningKeyID, Nonce: nonce,
		Verifier: k.cfg.StandbyVerifier, Measurements: k.to.Measurements,
	})
	if err != nil {
		return nil, fmt.Errorf("the standby's word of what it holds whole is not taken: %w", err)
	}
	if h.Whole == nil {
		return nil, errors.New("the standby holds no generation whole")
	}
	for i, rec := range trusted {
		if rec.Generation == h.Whole.Generation && rec.KeyID == h.Whole.KeyID && rec.BundleSHA256 == h.Whole.BundleSHA256 {
			return &standbyWord{index: i, holding: h, measurement: m}, nil
		}
	}
	return nil, fmt.Errorf("the standby holds generation %d (%s) whole, which is none of the sentinel's generations in this custodian's copy of the outbox", h.Whole.Generation, h.Whole.KeyID)
}

// record appends the entries to the custodian's log, each followed by
// what the keeper does on it: an entry that is not on the log has no
// effect. What the keeper puts on the log it has read, when the log held
// nothing it had not read: after something that was put there beside it,
// its own records are read with that, in their order (reread).
func (k *Keeper) record(entries []entry) error {
	_, err := k.recordOn(entries, nil)
	return err
}

// recordDestructions records the destructions a pass decided, and says whether
// it did, of all of them. A destruction cannot be undone, and it is decided by
// what this custodian's log says: which shares it took with a key, of which
// chains, and what a re-dealing put in force for it. The log is every keeper's
// of the custodian, and its re-dealings': another may have put there, since
// this keeper last read it, a share taken with the very key that is to go. So
// nothing is destroyed on a log read short. With the log open and the
// custodian's one act at a time in hand (Acts), the keeper looks whether it
// has read the log to its end; when it has not, it reads it on, says so, and
// records none of these destructions: its next pass decides them again, on all
// the log says. What was decided on a log read whole is recorded as it was
// decided: nothing is put on the log between the look and the record. And
// before each of them the operator's stop list is read once more: the pass
// asked it before it waited for the log, and a stop that came since keeps what
// is left.
func (k *Keeper) recordDestructions(d toDestroy) (bool, error) {
	return k.recordOn(d.entries, d.stopped)
}

// recordOn is record; stopped, which is given with destructions, has it
// record nothing when the log holds what the keeper has not read, and none
// once the stop stands (recordDestructions). It says whether it recorded all.
func (k *Keeper) recordOn(entries []entry, stopped stopAsked) (bool, error) {
	if len(entries) == 0 {
		return true, nil
	}
	recorded := true
	err := k.acts(func() error {
		return k.cfg.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			if stopped != nil && len(events) != k.read {
				recorded = false
				k.log.Info("something was put on this custodian's log beside its keeper since the keeper read it: nothing is destroyed on a log read short, and what is due is decided again at the next pass",
					slog.Int("read", k.read), slog.Int("events", len(events)))
				return k.readOn(events, nil)
			}
			next := len(events) == k.read
			for _, e := range entries {
				if stopped != nil {
					why, err := stopped()
					if err != nil {
						return err
					}
					if why != "" {
						recorded = false
						k.wait(why)
						return nil
					}
				}
				var err error
				if e.kind != "" {
					var raw []byte
					if raw, err = json.Marshal(e.payload); err == nil {
						err = emit(e.kind, raw)
					}
					if err == nil {
						k.put++
					}
					if err == nil && next {
						k.read++
					}
				}
				if err == nil {
					err = e.then()
				}
				if err != nil {
					return err
				}
			}
			return nil
		})
	})
	return recorded && err == nil, err
}

// Recorded is how many events this keeper has put on its custodian's log.
// A custodian that has more keepers than one tells the others when one of
// them has put something there (Changed): each reads the one log, and what
// one took with a key the others count that key by. It is asked while no
// pass of this keeper is under way.
func (k *Keeper) Recorded() uint64 { return k.put }

// trusted returns the generations of this custodian's copy of the outbox
// that are the sentinel's — under its key, no newer than its last
// heartbeat, under the primary's chip when the policy pins it — and held
// in shares, oldest first, and when the sentinel last spoke, by its own
// clock. Without a heartbeat that verifies, nothing is. The heartbeat is
// read at every pass; the records, once for each generation the sentinel
// seals.
func (k *Keeper) trusted() ([]sentinel.SealRecord, time.Time, error) {
	k.sentinelHolds = 0
	r, ok, err := k.sc.read(k.source())
	if err != nil || !ok {
		return nil, time.Time{}, err
	}
	if k.sc.reached {
		k.sentinelHolds = k.wordHeld(r.heartbeat)
	}
	if r.anew {
		k.toCopy = r.all
	}
	k.keepCopy(r.heartbeat, r.raw)
	return k.sc.trusted, r.heartbeat.At, nil
}

// copyName is where the custodian's own copy keeps the chain this keeper
// tends: by its sentinel, and under a fleet by its turn with it (copyName).
func (k *Keeper) copyName() string { return copyName(k.sid, k.turn) }

// keepCopy has the custodian's own copy of this sentinel's chain
// (KeeperConfig.CopyTo) hold what this custodian's copy of the outbox holds
// of it, as last read — each generation it does not hold whole yet, its
// record and its shares (ChainCopy.Keep), and the sentinel's heartbeat h,
// read from raw, when it is later than the copy's (ChainCopy.KeepHeartbeat)
// —, and the policy this keeper tends the chain under. What cannot be
// copied is said, once, and tried again at the next pass: the copy is what
// a policy after this one tends the chain on from, and the shares this
// custodian holds now do not wait for it.
func (k *Keeper) keepCopy(h sentinel.Heartbeat, raw []byte) {
	c := k.cfg.CopyTo
	if c == nil {
		return
	}
	var faults []error
	if !k.policyKept {
		if err := c.KeepPolicy(k.copyName(), k.cfg.Policy); err != nil {
			faults = append(faults, err)
		} else {
			k.policyKept = true
		}
	}
	pending, err := c.Keep(k.copyName(), k.cfg.Outbox, k.pub, k.toCopy)
	k.toCopy = pending
	if err != nil {
		faults = append(faults, err)
	}
	seq, err := c.KeepHeartbeat(k.copyName(), h, raw, k.pub, k.copySeq)
	k.copySeq = seq
	if err != nil {
		faults = append(faults, err)
	}
	fault := ""
	if len(faults) > 0 {
		fault = faults[0].Error()
	}
	if fault != k.copyFault {
		if k.copyFault = fault; fault != "" {
			k.log.Warn("this custodian's own copy of the chain does not hold all of it yet; it is tried again at the next pass", slog.String("reason", fault))
		}
	}
}

// wordHeld is the number of this custodian's word that a heartbeat says the
// sentinel holds: 0 when it says so of none.
func (k *Keeper) wordHeld(h sentinel.Heartbeat) uint64 {
	if h.Custody == nil || h.Custody.PolicySHA256 != hex.EncodeToString(k.cfg.Policy.Digest()) {
		return 0
	}
	for _, holder := range h.Custody.Holders {
		if holder.Index == k.me.Index && holder.Custodian == string(k.me.SigningKeyID) {
			return holder.Word
		}
	}
	return 0
}

// keepFrom is the oldest generation this custodian keeps what opens its
// share of, by the sentinel's records and its clock: the policy's
// retain_generations newest, and everything since the newest generation
// older than the policy's quarantine at the sentinel's last word — the
// oldest a failover could choose. When this custodian's copy of the
// outbox shows no generation that old, the one a failover would choose is
// not in it — the chain is younger than the quarantine, or the copy has
// lost its oldest records — and everything is kept.
func (k *Keeper) keepFrom(trusted []sentinel.SealRecord, at time.Time) uint64 {
	if len(trusted) == 0 {
		return 0
	}
	p := k.cfg.Policy
	from := trusted[0].Generation
	if n := len(trusted) - p.Custody.Retain(); n > 0 {
		from = trusted[n].Generation
	}
	cutoff := at.Add(-time.Duration(p.QuarantineSeconds) * time.Second)
	// Under a quarantine, from the anchor on: the first of the generations
	// sealed, up to the newest by the cutoff, in that one's segment of time
	// (sentinel.Retention.Anchor). A standby that knows an earlier last word
	// of the sentinel names a generation of that segment, and finds it kept.
	if anchor, ok := k.retention().Anchor(trusted, cutoff); ok {
		return min(from, anchor)
	}
	choosable := uint64(0)
	for _, rec := range trusted {
		if !rec.SealedAt.After(cutoff) {
			choosable = rec.Generation
		}
	}
	return min(from, choosable)
}

// retention is the policy's rule of what a custodian keeps and names.
func (k *Keeper) retention() sentinel.Retention { return k.cfg.Policy.Retention() }

// named are the generations of the chain this custodian names — in its
// word, in what a re-dealing deals of it and in an opening — when it holds
// more than a word names: as many as a word names, by the policy's rule
// (sentinel.Retention.Named), counted from the sentinel's records and its
// last word as the last pass read them, and the standby's last answer. Nil
// when it holds no more than that, or has made no pass yet: then it names
// what it holds. A word that named the newest of them alone, as it did,
// left out the generation a failover under a quarantine restores; and a
// re-dealing that dealt all it held left the next an opening of more than
// a reader takes.
func (k *Keeper) named(held int) map[uint64]bool {
	if held <= sentinel.MaxWordHeld || len(k.sc.trusted) == 0 {
		return nil
	}
	r := k.retention()
	var whole uint64
	if k.wholeSaid != nil {
		whole = *k.wholeSaid
	}
	out := map[uint64]bool{}
	for _, g := range r.Named(k.sc.trusted, k.lastWordAt.Add(-r.Quarantine), whole, k.wholeSaid != nil) {
		out[g] = true
	}
	return out
}

// errNotYet says that a generation's shares have not reached this
// custodian's copy of the outbox: nothing to take yet, and no fault.
var errNotYet = errors.New("the shares have not reached this custodian's copy of the outbox")

// errAnothers says that a generation was dealt to a set of this machine's
// lineage in which another machine had its place: the one it replaced.
var errAnothers = errors.New("the share of this machine's place was dealt to the machine it replaced")

// errNotKnown says that a generation was dealt to a set of custodians this
// machine does not know yet — of a re-dealing that has not come to stand for
// it, or of one before it came in that it was not shown —: nothing it holds
// says whether that dealing is right. It is no fault, and the dealing is held
// to the set at a later pass, once the machine knows it.
var errNotKnown = errors.New("the generation was dealt to a set of custodians this machine does not know yet")

// take opens this custodian's share of a generation and holds it to the
// record: dealt to the set of custodians the record names
// (sentinel.Custody.InForce) — the policy's, or one a re-dealing left in
// force; what was dealt to a set before it changed is its custodians'
// still —, in an envelope a key of this custodian's opens, and valid against
// the record's commitments. It returns the tag of the key the share was
// dealt to. A set this machine does not know yet is errNotKnown; a set in
// which another machine has this machine's place, errAnothers.
//
// What it finds against the dealing is marked found: the shares file the
// record names — by its digest: the file the sentinel wrote — that is not
// what the record says, a dealing that is not what the set the record
// names is, an envelope dealt to a key it does not have, a share that does
// not open or does not check. What it could not find out is not: a file it
// could not read, a file of its copy that is another than the one the
// record names (sentinel.ErrOtherShares: whoever carries the copy can put
// one there, and it is no dealing of the sentinel's), the maker of a chip
// that did not answer, a key of its own it could not read. Only what it
// found is a fault (Tend).
func (k *Keeper) take(rec sentinel.SealRecord) (string, error) {
	if c := rec.Custody; c.PolicySerial != k.cfg.Policy.Serial && !k.inheritedSet(c.InForce) {
		return k.takeBefore(rec)
	}
	set, known := k.setBy(rec.Custody.InForce)
	if !known {
		return "", errNotKnown
	}
	doc, err := sentinel.CheckShares(k.cfg.Outbox, rec)
	var unread *fs.PathError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", errNotYet
	case errors.As(err, &unread):
		// The file is there, and could not be read: nothing is found of it.
		return "", err
	case errors.Is(err, sentinel.ErrOtherShares):
		// Its copy holds another file than the one the record names: not
		// what the sentinel dealt, and nothing is found against the dealing
		// by it. The file the record names is held when it comes.
		return "", err
	case err != nil:
		return "", found{err}
	}
	if err := k.cfg.Policy.dealtTo(set.custodians, rec.Custody, doc, k.sid, set.verifiers); err != nil {
		return "", fmt.Errorf("generation %d: %w", rec.Generation, err)
	}
	if set.custodians[k.me.Index-1].SigningKeyID != k.me.SigningKeyID {
		return "", errAnothers
	}
	// The share is opened and checked, and not kept: what this custodian
	// holds is the key that opens its envelope.
	if _, err := openShare(k.cfg.Keys, doc, k.me.Index); err != nil {
		return "", err
	}
	return doc.Shares[k.me.Index-1].Custodian, nil
}

// inheritedSet says whether a record's set is one this policy inherits: the
// set a re-dealing of a policy before this one left in force, which is this
// policy's own (KeeperConfig.Inherited).
func (k *Keeper) inheritedSet(by string) bool {
	k.setsMu.RLock()
	defer k.setsMu.RUnlock()
	return by != "" && k.inherited[by]
}

// takeBefore takes this custodian's share of a generation the sentinel
// dealt under another policy than this one, to a set this policy does not
// inherit (take): a set of that policy's, by which only that policy holds
// the dealing — never by this policy's own set, whose machines may not be
// that policy's in a place. A record of a policy after this one this
// keeper holds to no set yet (errNotKnown). Of a policy before this one,
// the share of this machine's place is its own when it is dealt to a key of
// its own: it is opened, and checked against the record. Dealt to a key
// this custodian has no record of, it is the share of the machine that had
// the place under that policy: when this machine came into the place by a
// re-dealing (cameIn), the generation comes to it by that re-dealing, and
// the share is nothing of its own and no fault (errAnothers; ADR 0042,
// decision 8). When it came into it by the operator's policy alone, with
// no re-dealing (decision 4), it is a fault: the machine says it cannot
// take its share, and the sentinel seals the state anew for the set the
// policy names now. A record names the policy it was dealt under under the
// sentinel's signature (sentinel.Custody), so what the sentinel deals under
// this policy is held to this policy's set, whole, and nothing else.
func (k *Keeper) takeBefore(rec sentinel.SealRecord) (string, error) {
	if rec.Custody.PolicySerial > k.cfg.Policy.Serial {
		return "", errNotKnown
	}
	doc, err := sentinel.CheckShares(k.cfg.Outbox, rec)
	var unread *fs.PathError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", errNotYet
	case errors.As(err, &unread), errors.Is(err, sentinel.ErrOtherShares):
		return "", err
	case err != nil:
		return "", found{err}
	}
	if int(k.me.Index) > len(doc.Shares) {
		return "", errAnothers
	}
	tag := doc.Shares[k.me.Index-1].Custodian
	if _, mine := k.cfg.Keys.Lookup(tag); !mine && k.cameIn {
		return "", errAnothers
	}
	if _, err := openShare(k.cfg.Keys, doc, k.me.Index); err != nil {
		return "", err
	}
	return tag, nil
}

// setBy is the set of custodians of this machine's lineage that a re-dealing
// left in force, by the re-dealing's ID, and the policy's own for none: from
// this custodian's own log, or from the lineage its machine was shown when it
// came in. The policy's own set is verified with what the keeper was given
// for it (KeeperConfig.Verifiers).
func (k *Keeper) setBy(by string) (inForce, bool) {
	k.setsMu.RLock()
	defer k.setsMu.RUnlock()
	if by == "" || k.inherited[by] {
		set := k.sets[0]
		set.verifiers = k.cfg.Verifiers
		return set, true
	}
	for _, set := range k.sets[1:] {
		if set.by == by {
			return set, true
		}
	}
	for _, set := range k.shown {
		if set.by == by {
			return set, true
		}
	}
	return inForce{}, false
}

// openShare opens the share of the custodian with that index with the
// key of the store its envelope was dealt to. What it finds is marked
// found: an envelope dealt to a key this custodian destroyed or has no
// record of, and one that does not open with its key or holds a share that
// does not check. A key of its own it could not read or unseal is not: that
// says nothing of what it was dealt.
func openShare(keys *sharekeys.Store, doc escrow.Shares, index uint32) (keyshare.Share, error) {
	tag := doc.Shares[index-1].Custodian
	priv, err := keys.Private(tag)
	switch {
	case errors.Is(err, sharekeys.ErrDestroyed):
		return keyshare.Share{}, found{fmt.Errorf("share %d of %s is dealt to a key this custodian has destroyed: %w", index, doc.KeyID, err)}
	case errors.Is(err, sharekeys.ErrNotHeld):
		return keyshare.Share{}, noRecordOf(index, doc.KeyID, tag)
	case err != nil:
		return keyshare.Share{}, err
	}
	defer priv.Clear()
	sh, err := doc.Open(priv)
	if err != nil {
		return keyshare.Share{}, found{err}
	}
	return sh, nil
}

// noRecordOf is what is found of a share dealt to a key the custodian's
// store has no record of, held or destroyed: at the taking, at a failover,
// and of a share on its log as held when the key's file is gone from its
// keys (Tend). One wording, so that what is found twice is one fault.
func noRecordOf(index uint32, keyID, tag string) error {
	return found{fmt.Errorf("share %d of %s is dealt to the key %s, which this custodian has no record of: not a key of its own, one it destroyed long ago, or one that is gone from its keys", index, keyID, tag)}
}

// dealtTo is the tag of the key a record deals this custodian's share to,
// and whether it deals it one: a record that names fewer custodians than
// this one's place has no share for it.
func (k *Keeper) dealtTo(rec sentinel.SealRecord) (string, bool) {
	if rec.Custody == nil || int(k.me.Index) > len(rec.Custody.Custodians) {
		return "", false
	}
	return rec.Custody.Custodians[k.me.Index-1].EscrowKey, true
}

// outlivedKey is a key of this custodian's that the sentinel's records and
// this custodian's own clock no longer have it keep.
type outlivedKey struct {
	key         sharekeys.Key
	generations []uint64    // the generations it is known to open, in the statements' order
	keyIDs      []ids.KeyID // their keys: two of one number, of two chains, each named
	after       uint64      // a generation dealt to a later key since
	// last is the newest generation the key may open, when opens says it
	// may open any: the newest it is known to open or, for a key known to
	// open none, the last before this custodian's copy of the outbox
	// begins.
	last  uint64
	opens bool
}

// outlived returns every key of this custodian's that the sentinel has
// moved on from — a generation after the last the key may open is dealt
// to a later key — and whose shares the policy no longer has it keep, by
// the sentinel's records (from) and by this custodian's own clock: that
// later generation was first recorded here at least the policy's
// quarantine ago. The second is what a primary in the attacker's hands
// cannot move: it can seal many generations at once and date them as it
// likes, and it cannot make this custodian have seen them earlier than it
// did.
//
// What a key may open is taken from everything that says so: every record
// under the sentinel's key in this custodian's copy, trusted or not, this
// custodian's own log of the shares it holds, what its own copy of a
// chain it tends closed beside this one shows a key to open there, where
// that copy shows the key's run whole (KeeperConfig.Before), and the shares
// its log has it take with the key of whichever sentinel's dealing (took).
// A key of the custodian's is for one share, but its escrow key of the
// policy takes one from every sentinel that holds no word of it yet: one
// key may open shares of more than one chain. A key that took a share of a
// chain this keeper does not count — after this policy's failover, the
// chain the standby continues — goes on no count of this keeper's
// (elsewhere). That the sentinel has moved on is taken from trusted records
// alone. What can only delay a destruction is taken on less than what
// brings one about. The guess for a key nothing says anything of — the
// last generation before this custodian's copy begins — is for a key whose
// records may have left the copy; of a key of a chain before this one,
// under a policy after the one it was dealt under, the copy of that chain
// and the custodian's log say, and the key goes with the generations it
// opens: of a generation this policy no longer keeps, the share the
// sentinel dealt goes as the shares a re-dealing made of it do
// (outlivedShares), on the same word.
func (k *Keeper) outlived(trusted []sentinel.SealRecord, from uint64, now time.Time) []outlivedKey {
	if len(trusted) == 0 {
		return nil
	}
	quarantine := time.Duration(k.cfg.Policy.QuarantineSeconds) * time.Second
	keys := k.cfg.Keys.Keys()
	seq := map[string]uint64{}
	for _, key := range keys {
		seq[key.Tag] = key.Seq
	}
	opens := k.opens()
	note := func(tag string, id ids.KeyID, generation uint64) {
		if opens[tag] == nil {
			opens[tag] = map[ids.KeyID]uint64{}
		}
		opens[tag][id] = generation
	}
	if k.cfg.Before != nil {
		for tag, of := range k.cfg.Before() {
			for id, generation := range of {
				note(tag, id, generation)
			}
		}
	}
	// And the shares this custodian's own log has it take with a key,
	// whatever a copy of their chain shows of the key's run. A key that took
	// one of a chain this keeper does not count is passed over below
	// (elsewhere), so what is counted here is of the chains it counts.
	for tag, of := range k.took {
		for id, generation := range of {
			note(tag, ids.KeyID(id), generation)
		}
	}
	var out []outlivedKey
	counted := k.counted()
	for i, key := range keys {
		if !key.Held() || i == len(keys)-1 {
			continue // destroyed already, or the key this custodian's word offers
		}
		if k.elsewhere(key.Tag, counted) {
			// It opens a share of a chain whose count is not this keeper's.
			continue
		}
		// Written as an empty list, not as nothing, for a key known to open
		// no generation.
		o := outlivedKey{key: key, generations: []uint64{}, keyIDs: []ids.KeyID{}}
		for _, id := range inOrder(opens[key.Tag]) {
			o.keyIDs = append(o.keyIDs, id)
			o.generations = append(o.generations, opens[key.Tag][id])
		}
		switch first := trusted[0].Generation; {
		case len(o.generations) > 0:
			o.last, o.opens = slices.Max(o.generations), true
		case first > 0:
			// Nothing says what this key opens, and the copy does not begin
			// at the first generation: a record that dealt to it may have
			// been taken out of the copy.
			o.last, o.opens = first-1, true
		}
		if o.opens && o.last >= from {
			continue
		}
		for _, rec := range trusted {
			tag, ok := k.dealtTo(rec)
			if s, mine := seq[tag]; !ok || !mine || s <= key.Seq || (o.opens && rec.Generation <= o.last) {
				continue
			}
			if first, ok := k.seen[rec.KeyID]; ok && now.Sub(first) >= quarantine {
				o.after = rec.Generation
				out = append(out, o)
				break
			}
		}
	}
	return out
}

// outlivedShare is a share this custodian keeps of a re-dealing, of a
// generation the policy no longer has it keep.
type outlivedShare struct {
	keyID string
	redealtShare
	after uint64 // a later generation this custodian has held for the quarantine
}

// outlivedShares returns the shares this custodian keeps of re-dealings
// that the policy no longer has it keep, oldest generation first: the
// generation is past what the custodian keeps by the sentinel's records
// (from), and the custodian itself first recorded a later generation at
// least the policy's quarantine ago — the same two things as of a key
// (outlived), for the same reasons. A share kept of a re-dealing is what
// opens the generation, as a key is of a share the sentinel dealt, and the
// policy's count of generations is of both. The generation is the one on
// this custodian's own log: a share stays no longer because the record of
// its generation has left the custodian's copy of the outbox.
//
// The count is of the generations of this keeper's chain and of the chains
// before its policy (counted): a re-dealing deals the generations of every
// chain the custodian tends in one, and the share it made of a generation of
// another chain — the one the standby continues after this policy's
// failover — is not this keeper's to count, whatever the generation's
// number.
//
// The count is of every share the custodian keeps of a re-dealing, and not
// only of the one it holds the generation by. A share it made in a
// re-dealing that never put it in force — one that did not come to stand,
// or whose generation a later re-dealing overtook — opens the generation as
// much as the other does, with enough of its kind, and nothing else has it
// destroyed.
func (k *Keeper) outlivedShares(trusted []sentinel.SealRecord, from uint64, now time.Time) ([]outlivedShare, error) {
	if k.cfg.Redealt == nil {
		// No way to what the custodian keeps of re-dealings: nothing of it
		// can be destroyed, and nothing is recorded as destroyed.
		return nil, nil
	}
	kept, err := k.cfg.Redealt.Kept()
	if err != nil {
		return nil, fmt.Errorf("failover: what this custodian keeps of re-dealings: %w", err)
	}
	quarantine := time.Duration(k.cfg.Policy.QuarantineSeconds) * time.Second
	// later is a later generation this custodian has held for the
	// quarantine.
	later := func(generation uint64) (uint64, bool) {
		for _, rec := range trusted {
			if rec.Generation <= generation {
				continue
			}
			if first, ok := k.seen[rec.KeyID]; ok && now.Sub(first) >= quarantine {
				return rec.Generation, true
			}
		}
		return 0, false
	}
	var out []outlivedShare
	counted := k.counted()
	for id, r := range k.redealt {
		if !counted(id) {
			continue
		}
		if after, ok := later(r.generation); ok && r.generation < from {
			out = append(out, outlivedShare{keyID: id, redealtShare: r, after: after})
		}
	}
	for _, s := range kept {
		if r, held := k.redealt[s.KeyID]; held && r.redealing == s.Redealing {
			continue
		}
		if !counted(s.KeyID) {
			continue
		}
		// The generation is the one its genome key names: what is kept
		// under a name that is no genome key's is of no generation, and is
		// counted with none.
		n, ok := bundle.GenerationOf(s.KeyID)
		if after, is := later(n); ok && is && n < from {
			out = append(out, outlivedShare{keyID: s.KeyID, redealtShare: redealtShare{generation: n, sharing: s.Sharing, redealing: s.Redealing}, after: after})
		}
	}
	slices.SortFunc(out, func(a, b outlivedShare) int {
		return cmp.Or(cmp.Compare(a.generation, b.generation), cmp.Compare(a.redealing, b.redealing))
	})
	return out, nil
}

// unkeeping is the record of the destruction of one share kept of a
// re-dealing and the act that follows it: the share, what it rests on —
// the standby's word, or what the fleet holds whole by this custodian's
// own count —, and when: at, this custodian's clock once it had that.
func (k *Keeper) unkeeping(o outlivedShare, on destructionGround, at time.Time) entry {
	p := k.cfg.Policy
	of := [2]string{o.redealing, o.keyID}
	return entry{
		kind: audit_event.KindKeyShareDestroyed,
		payload: redealtDestroyedPayload{PolicySerial: p.Serial, PolicySHA256: k.digest, Sentinel: k.sid, Turn: k.turnOfRecords(), Index: k.me.Index,
			Redealing: o.redealing, Generation: o.generation, KeyID: ids.KeyID(o.keyID), Sharing: o.sharing, DestroyedAt: at,
			Reason:  fmt.Sprintf("the policy has this custodian keep its shares of %d generations, and it has held generation %d, a later one, for the policy's quarantine; %s", p.Custody.Retain(), o.after, on.says),
			Standby: on.standby, Fleet: on.fleet},
		then: func() error {
			delete(k.redealt, o.keyID)
			k.unkept[of] = at
			if err := k.cfg.Redealt.Destroy(o.redealing, o.keyID, at); err != nil {
				return err
			}
			delete(k.unkept, of)
			k.spendIn[o.redealing] = true
			k.log.Info("this custodian destroyed a share it kept of a re-dealing", slog.Uint64("generation", o.generation), slog.String("redealing", o.redealing))
			return nil
		},
	}
}

// opens is what each key of this custodian's is known to open, by the key's
// tag: the generations that the records under the sentinel's key in this
// custodian's copy of the outbox deal to it, trusted or not, and those this
// custodian's own log says it holds a share of under it — each with its
// genome key.
func (k *Keeper) opens() map[string]map[ids.KeyID]uint64 {
	opens := map[string]map[ids.KeyID]uint64{}
	note := func(tag string, id ids.KeyID, generation uint64) {
		if opens[tag] == nil {
			opens[tag] = map[ids.KeyID]uint64{}
		}
		opens[tag][id] = generation
	}
	for _, rec := range k.sc.signed {
		if tag, ok := k.dealtTo(rec); ok {
			note(tag, ids.KeyID(rec.KeyID), rec.Generation)
		}
	}
	for id, h := range k.held {
		note(h.tag, ids.KeyID(id), h.generation)
	}
	return opens
}

// inOrder are the genome keys of what a key opens, in the order the
// statements of a re-dealing name generations (statement.Order): by the
// number, and two of one number — of two chains — by the key's ID.
func inOrder(of map[ids.KeyID]uint64) []ids.KeyID {
	return slices.SortedFunc(maps.Keys(of), func(a, b ids.KeyID) int { return statement.Order(string(a), string(b)) })
}

// elsewhere says whether a key of this custodian's opens, by its own log, a
// share of a chain whose count this keeper does not keep (counted): after
// this policy's failover, the chain the standby continues. Such a key goes
// on no count of this keeper's, whatever else it opens: what opens a
// generation of that chain is kept until the operator's next policy names a
// standby (ADR 0042, decision 11).
func (k *Keeper) elsewhere(tag string, counted func(keyID string) bool) bool {
	for id := range k.took[tag] {
		if !counted(id) {
			return true
		}
	}
	return false
}

// HoldsOfItsChain says whether this custodian's log has it hold anything of
// the chain this keeper tends, as far as the keeper has read it: a share it
// took with a key that is not destroyed, or one a re-dealing put in force for
// it. Of a chain of which it holds nothing any more, and that nothing is sealed
// in, a keeper has nothing to keep.
func (k *Keeper) HoldsOfItsChain() bool {
	for _, of := range k.took {
		for id := range of {
			if k.chains[id] == k.chain {
				return true
			}
		}
	}
	for id := range k.redealt {
		if k.chains[id] == k.chain {
			return true
		}
	}
	return false
}

// Opens is what this custodian's keys open in the chain this keeper tends,
// of each key whose run there its copy of the outbox shows whole (whole):
// the generations, by their genome keys (opens). Of a chain it tends
// closed, the run of every key is over. A keeper of the chain after it
// counts by this (KeeperConfig.Before). It is what the keeper's last pass
// read, and is asked while no pass of this keeper is under way.
func (k *Keeper) Opens() map[string]map[ids.KeyID]uint64 {
	keys := k.cfg.Keys.Keys()
	seq := make(map[string]uint64, len(keys))
	for _, key := range keys {
		seq[key.Tag] = key.Seq
	}
	opens, out := k.opens(), map[string]map[ids.KeyID]uint64{}
	for _, key := range keys {
		of := opens[key.Tag]
		if len(of) == 0 {
			continue
		}
		if _, whole := k.whole(key, of, k.sc.trusted, seq); whole {
			out[key.Tag] = maps.Clone(of)
		}
	}
	return out
}

// replaced returns the destructions of the keys that open nothing but
// shares of sharings a re-dealing replaced (ADR 0042, decision 8): once the
// new shares of a generation are in force, the share of its old sharing is
// destroyed — and of a share the sentinel dealt, that is the key of its
// envelope (decision 9). Such a key goes without the standby's word and
// whatever the policy has the custodian keep: every generation it opens is
// held still, by the re-dealing, on a certificate that says every member of
// the new set holds its share. It goes when three things hold.
//
// This custodian's copy of the outbox shows everything the sentinel dealt
// to the key (whole). Every generation dealt to it is in force by a
// re-dealing for this custodian, and the share that re-dealing made is
// where the custodian keeps it: a destruction cannot be undone, and this
// one leaves the custodian with that share alone. And the operator's stop
// does not stop everything.
//
// A keeper of the chain a standby continues destroys such a key as well.
// What keeps it from destroying any other — no standby is named to say
// that it holds a later generation whole (decision 11) — is not asked of
// this one, and what a re-dealing gives — the share of the machine that was
// lost opens nothing — is whole only once the key is gone.
//
// A key may open shares of more than one chain: the custodian's escrow key
// of the policy takes one from every sentinel that holds no word of the
// custodian yet. What a key opens of the chains beside this keeper's the
// custodian's own log says (took). A key of one chain is that chain's
// keeper's. A key of more than one is the keeper's that tends, and no
// closed chain's: it goes when every share under it, of every chain, is in
// force by a re-dealing, and what the sentinel of the chain it tends dealt
// to the key is over — that sentinel alone may deal to the key still, and
// this keeper's copy of its chain shows whether it does.
//
// Under a fleet the keeper of the turn the ring is in destroys such keys,
// while no decision of its turn is open, and no other keeper does (ADR
// 0044, decisions 8 and 9): over its chain and the chains of the turns
// before, which the custodian tends closed. A key of those chains is its
// own once its run in each is over — the keeper of that chain shows it
// whole (Before) —; a key that opens a share of a chain it does not count,
// the chain of the turn after, is not. The operator's stop is read as it
// stands for the ring, and the record names the turn.
func (k *Keeper) replaced(trusted []sentinel.SealRecord) (toDestroy, error) {
	if len(k.redealt) == 0 {
		// Nothing a re-dealing replaced.
		return toDestroy{}, nil
	}
	if k.turn != nil && !k.counts {
		// Under a fleet the keeper of the turn the ring is in destroys: it
		// reads the operator's stop as it stands for the ring.
		return toDestroy{}, nil
	}
	var before map[string]map[ids.KeyID]uint64
	if k.turn != nil && k.cfg.Before != nil {
		before = k.cfg.Before()
	}
	keys := k.cfg.Keys.Keys()
	seq := map[string]uint64{}
	for _, key := range keys {
		seq[key.Tag] = key.Seq
	}
	opens := k.opens()
	type due struct {
		key     sharekeys.Key
		grounds []replacedGround
		over    string
	}
	var dues []due
	// stays is why a key that would go does not: said once, and forgotten at
	// the first pass with nothing of the kind.
	stays := ""
	for _, key := range keys {
		if !key.Held() {
			continue
		}
		// What the key opens of this keeper's chain, and the shares the
		// custodian took with it of another sentinel's dealing. A key of
		// one chain is that chain's keeper's to destroy. A key of more than
		// one is the keeper's that tends: its chain is the one whose sentinel
		// may still deal to the key, and it destroys it on everything the key
		// opens — a keeper of a closed chain that had it go on its own
		// generations would take with it a share nothing has replaced.
		own, others := opens[key.Tag], k.ofOthers(key.Tag)
		switch {
		case k.turn != nil:
			// Under a fleet every share the key opens in another chain is of
			// a chain before, and its run there is over: what it opens there
			// by this custodian's log is among what that chain's keeper shows
			// it to open where its run is whole — and what that keeper shows
			// is opened as much. A share of a chain no closed keeper tends,
			// the turn after's, is shown by none.
			shown := before[key.Tag]
			if len(own) == 0 && len(others) == 0 || !shownWhole(others, shown) {
				continue
			}
			maps.Copy(others, shown)
		case len(own) == 0 && (len(others) == 0 || k.cfg.Closed || k.ofOneChain(others)):
			continue
		case len(others) > 0 && k.cfg.Closed:
			continue
		}
		of := maps.Clone(others)
		maps.Copy(of, own)
		grounds, missing := k.grounds(of)
		if missing != "" && stays == "" {
			stays = missing
		}
		if grounds == nil {
			continue
		}
		over, ok := k.whole(key, own, trusted, seq)
		if !ok {
			continue
		}
		dues = append(dues, due{key, grounds, over})
	}
	p := k.cfg.Policy
	// No standby's word is rested on, so none is named to the stop list.
	stopped := k.destroysUnder(trusted, nil)
	if len(dues) > 0 {
		why, err := stopped()
		if err != nil {
			return toDestroy{}, err
		}
		if why != "" {
			stays, dues = why, nil
		}
	}
	if stays != k.staying {
		if k.staying = stays; stays != "" {
			k.log.Info("a key whose shares a re-dealing replaced is not destroyed yet", slog.String("reason", stays))
		}
	}
	at := k.now()
	entries := make([]entry, 0, len(dues))
	for _, d := range dues {
		generations, keyIDs := make([]uint64, len(d.grounds)), make([]ids.KeyID, len(d.grounds))
		for i, g := range d.grounds {
			generations[i], keyIDs[i] = g.Generation, g.KeyID
		}
		tag := d.key.Tag
		entries = append(entries, entry{
			kind: audit_event.KindKeyShareDestroyed,
			payload: shareDestroyedPayload{PolicySerial: p.Serial, Sentinel: k.sid, Turn: k.turnOfRecords(), Index: k.me.Index, EscrowKey: tag,
				Generations: generations, KeyIDs: keyIDs, DestroyedAt: at, Replaced: d.grounds,
				Reason: "every share this key opens is of a sharing that a re-dealing replaced, and its new share is in force for this custodian; " + d.over},
			then: func() error {
				if err := k.destroy(tag, keyIDs, at); err != nil {
					return err
				}
				k.log.Info("this custodian destroyed a key whose shares a re-dealing replaced", slog.String("escrow_key", tag), slog.Any("generations", generations))
				return nil
			},
		})
	}
	return toDestroy{entries, stopped}, nil
}

// shownWhole says whether every share a key opens in the chains of the
// turns before, by this custodian's log (took), is among what the keepers
// of those chains show the key to open where its run is whole (Before).
func shownWhole(took, shown map[ids.KeyID]uint64) bool {
	for id := range took {
		if _, ok := shown[id]; !ok {
			return false
		}
	}
	return true
}

// grounds holds every generation a key is known to open — at least one —
// to a re-dealing that has put its new shares in force for this custodian,
// and returns them oldest first: none, when one of the generations is in
// force by no re-dealing. Nor are there any when the share a re-dealing
// made is not where the custodian keeps it; that is something wrong with
// what the custodian keeps, and grounds says what.
func (k *Keeper) grounds(opens map[ids.KeyID]uint64) ([]replacedGround, string) {
	grounds := make([]replacedGround, 0, len(opens))
	for _, id := range inOrder(opens) {
		r, ok := k.redealt[string(id)]
		if !ok {
			return nil, ""
		}
		grounds = append(grounds, replacedGround{Generation: opens[id], KeyID: id, Redealing: r.redealing, Sharing: r.sharing})
	}
	for _, g := range grounds {
		if sharing, _ := k.holds(string(g.KeyID)); sharing == "" {
			return nil, fmt.Sprintf("generation %d is in force by a re-dealing, and the share it made is not where this custodian keeps it: the key of the share it replaced is kept", g.Generation)
		}
	}
	return grounds, ""
}

// whole says whether this custodian's copy of the outbox shows everything
// the sentinel dealt to a key — own are the generations of this chain the
// key is known to open, none of a key that took shares of other chains
// alone — and how it shows that the sentinel deals to it no more.
//
// A sentinel deals a custodian's shares to the keys of its words, and takes
// a word only when it is newer than the one it holds: it goes through a
// custodian's keys in their order and comes back to none. So what it dealt
// to one key is one run of generations. The copy shows where the run began
// when the sentinel's first generation is in it and is the key's first, or
// when an earlier generation in it deals this custodian a share — to
// another key, since the key's first is the oldest it is known to open. Of
// a key known to open nothing of this chain, the copy shows that nothing
// was dealt to it when the sentinel's first generation is in it. The
// sentinel's first generation is 0, or, for a sentinel that went on with a
// chain after a failover, the one this custodian's log has the chain
// continued with — under a fleet, of a turn the ring moved into, the one that
// move went on with (chainBegins). It shows that the run is over when a
// generation in it deals to a later key of this custodian's, or when the
// sentinel's heartbeat names a word of this custodian's that offers a later
// key and the copy holds the chain up to the heartbeat's last link — every
// generation sealed before that word was taken is in it then. Of a closed
// chain (Closed) the run of every key is over: nothing its sentinel deals is
// taken any more, or opened by anyone. Both ends are read from records that
// are the sentinel's as a failover would hold them, and the chain between
// them has no gap. A copy that records were taken out of shows less, and
// the key stays.
func (k *Keeper) whole(key sharekeys.Key, own map[ids.KeyID]uint64, trusted []sentinel.SealRecord, seq map[string]uint64) (string, bool) {
	// first is the oldest generation of this chain the key is known to
	// open: none, of a key that opens only shares of other chains.
	first, some := uint64(0), len(own) > 0
	if some {
		first = slices.Min(slices.Collect(maps.Values(own)))
	}
	began := len(trusted) > 0 && trusted[0].Generation == k.chainBegins && (!some || first == k.chainBegins)
	over := ""
	for _, rec := range trusted {
		tag, ok := k.dealtTo(rec)
		if !ok {
			continue
		}
		began = began || (some && rec.Generation < first)
		if s, mine := seq[tag]; mine && s > key.Seq && over == "" {
			over = fmt.Sprintf("the sentinel deals to a later key of this custodian's since generation %d", rec.Generation)
		}
	}
	if over == "" && k.sentinelHolds != 0 && k.offers.seq > key.Seq && k.sentinelHolds >= k.offers.since {
		over = fmt.Sprintf("the sentinel holds this custodian's word %d, which offers a later key", k.sentinelHolds)
	}
	if over == "" && k.cfg.Closed {
		// What the sentinel of a closed chain deals from here on is no
		// generation of the chain, and nobody opens it: what it dealt to any
		// key is over. Of a chain a failover closed, the copy shows all of
		// that only when it reaches the generation the standby went on from:
		// a copy that ends before it may lack a generation dealt to this key,
		// which the custodian takes when it comes (beforeTheRestore). The
		// chain this policy's failover closed has its end on the custodian's
		// log once the continuation is recorded, and is waited for; a chain
		// before the policy with none on the log was closed by no failover.
		switch i, reaches := k.restoredIn(trusted); {
		case reaches:
			over = fmt.Sprintf("the chain of this sentinel is closed: the standby went on from generation %d, which this custodian's copy holds, and nothing sealed after it is taken", trusted[i].Generation)
		case k.ended != nil || k.cfg.Under == 0:
			return "", false
		default:
			over = "the chain of this sentinel is closed: it is a chain before the policy in force that no failover closed, and nothing more of it is taken"
		}
	}
	return over, began && over != ""
}

// destroy carries out a destruction that is on this custodian's log: the
// key goes, and with it the shares of its envelopes — the generations with
// those genome keys are no longer among what the sentinel dealt this
// custodian and it holds. What a re-dealing put in force of them stays.
func (k *Keeper) destroy(tag string, keyIDs []ids.KeyID, at time.Time) error {
	k.destroyed[tag] = true
	delete(k.took, tag)
	err := k.cfg.Keys.Destroy(tag, at)
	// A key is destroyed once its record is written, whatever becomes of
	// its file (sharekeys.Store.Destroy): the shares of its envelopes are
	// held no more from then on, and this custodian's word says so (finding
	// A1-4).
	if key, ok := k.cfg.Keys.Lookup(tag); ok && !key.Held() {
		for _, id := range keyIDs {
			delete(k.held, string(id))
		}
	}
	return err
}

// destruction is the record of one key's destruction and the act that
// follows it: the key, the generations it is known to open, what it rests
// on — the standby's word, or what the fleet holds whole by this
// custodian's own count —, and when: at, this custodian's clock once it
// had that.
func (k *Keeper) destruction(o outlivedKey, on destructionGround, at time.Time) entry {
	p := k.cfg.Policy
	tag := o.key.Tag
	payload := shareDestroyedPayload{PolicySerial: p.Serial, Sentinel: k.sid, Turn: k.turnOfRecords(), Index: k.me.Index, EscrowKey: tag,
		Generations: o.generations, KeyIDs: o.keyIDs, DestroyedAt: at,
		Reason:  fmt.Sprintf("the policy has this custodian keep its shares of %d generations, and the sentinel deals to a later key of its since generation %d; %s", p.Custody.Retain(), o.after, on.says),
		Standby: on.standby, Fleet: on.fleet}
	return entry{
		kind:    audit_event.KindKeyShareDestroyed,
		payload: payload,
		then: func() error {
			if err := k.destroy(tag, o.keyIDs, at); err != nil {
				return err
			}
			k.log.Info("this custodian destroyed a key", slog.String("escrow_key", tag), slog.Any("generations", o.generations))
			return nil
		},
	}
}

// say gives the sentinel the custodian's word again when what it says has
// changed: the shares it holds, the faults on what it is to keep, and the
// key of its next share — the newest key of its store, a new one once the
// sentinel has dealt to that. What it says stands until the next pass, and
// a renewal gives it again for each newer heartbeat meanwhile (Renew).
func (k *Keeper) say(trusted []sentinel.SealRecord, from uint64) error {
	keys := k.cfg.Keys.Keys()
	next := keys[len(keys)-1]
	// A key no longer held — destroyed, its record written (sharekeys) — is
	// offered to nobody: a share dealt to it would open nowhere (finding
	// A5-6).
	used := next.Seq == 0 || !next.Held()
	if k.turn != nil {
		// Under a fleet the custodian's keys are offered by the keepers of
		// more than one turn — the one of the turn the ring is in, and the
		// one of the turn after while a move is under way —, each to the
		// sentinel of its turn, and the newest key of the store may be one
		// another turn's sentinel was offered and dealt to. A key is for one
		// share: the word of a turn offers a key this keeper made itself, a
		// new one at its first word and once the sentinel has dealt to it.
		i := slices.IndexFunc(keys, func(key sharekeys.Key) bool { return k.mine != "" && key.Tag == k.mine })
		if used = i < 0 || !keys[i].Held(); !used {
			next = keys[i]
		}
	}
	for _, rec := range trusted {
		tag, ok := k.dealtTo(rec)
		used = used || (ok && tag == next.Tag)
	}
	// The first word to the standby's sentinel offers a key no word offered
	// before. The newest key of the store was offered to the primary's
	// sentinel, which may have dealt a generation to it whose record never
	// reached this custodian: a key is for one share.
	if k.cfg.Continued && !k.offered && len(k.held) == 0 {
		used = true
	}
	if used {
		var err error
		if next, err = k.cfg.Keys.Make(k.cfg.Keys.Standing().Public.Suite()); err != nil {
			return err
		}
		k.mine = next.Tag
	}
	k.offered = true
	pemBytes, err := escrow.PublicPEM(next.Public)
	// The word names the set in force for this custodian by the re-dealing it
	// came by: one its own log has stand for it, and the last of those it
	// can show whoever asks how its set came to be (Shows). None while the
	// set is the policy's, or while it can show none yet. When it can show
	// more, the word says so, and whoever asks of it once for each word is
	// shown what it names.
	inForce := ""
	if k.cfg.Shows != nil {
		shows := k.cfg.Shows()
		for _, s := range k.sets[1:] {
			if s.by == shows {
				inForce = shows
			}
		}
	}
	w := sentinel.Word{
		PolicySerial: k.cfg.Policy.Serial, PolicySHA256: k.digest, Sentinel: k.sid,
		Custodian: k.me.SigningKeyID, SigningKey: sentinel.SigningKeyDigest(k.cfg.SigningKey), Index: k.me.Index,
		InForce: inForce, Restored: k.goesOnFrom(), NextKeyPEM: string(pemBytes),
	}
	if k.turn != nil {
		// The word is given in the turn whose chain this keeper tends: the
		// sentinel of that turn takes it, and no other (ADR 0044, decision 2).
		turn := k.turn.Turn
		w.Turn = &turn
		if k.cause != nil && k.cause.Check() == nil {
			// Beside the generation restored (ofTheRing gives the two
			// together), the alarm the move was made on (ADR 0044, decision
			// 6): a custodian that follows by this word learns from it what
			// the genome moved away from. An alarm this custodian's log does
			// not name whole is not named.
			w.Cause = k.cause
		}
		w.Primary = k.cfg.Server
	}
	for _, rec := range trusted {
		// What it holds is what it can give still: where the share is kept
		// has the last word on that. Of a generation in force by a re-dealing
		// it names the new sharing, and that alone.
		if sharing, ok := k.holds(rec.KeyID); ok {
			if sharing != "" {
				w.Held = append(w.Held, sentinel.HeldShare{Generation: rec.Generation, KeyID: rec.KeyID, Sharing: sharing})
			}
		} else if reason, ok := k.faulted[rec.KeyID]; ok && rec.Generation >= from {
			w.Faults = append(w.Faults, sentinel.ShareFault{Generation: rec.Generation, KeyID: rec.KeyID, Reason: reason})
		}
	}
	if named := k.named(len(w.Held)); named != nil {
		w.Held = slices.DeleteFunc(w.Held, func(h sentinel.HeldShare) bool { return !named[h.Generation] })
	}
	w.Held = w.Held[max(0, len(w.Held)-sentinel.MaxWordHeld):]
	w.Faults = w.Faults[max(0, len(w.Faults)-sentinel.MaxWordFaults):]
	if err != nil {
		return fmt.Errorf("failover: custodian %d's word: %w", k.me.Index, err)
	}
	k.giving.Lock()
	defer k.giving.Unlock()
	k.says = &wordOfPass{word: w, next: next.Tag, moving: k.moving, passed: k.now()}
	seq, err := k.give()
	if err != nil {
		return err
	}
	if seq != 0 && k.offers.key != next.Tag {
		k.offers = offering{key: next.Tag, seq: next.Seq, since: seq}
	}
	return nil
}

// Renew gives the word again when the sentinel has a heartbeat newer than
// the one the word answers: what the word says stands as the last pass
// left it, and the heartbeat and the operator's stop list are read now.
// Under a fleet the sentinel goes on only while the words it holds answer
// heartbeats it wrote within the policy's lease (ADR 0045, decision 5), and
// a pass can take longer than that: it waits for its turn on the
// custodian's log, and a round of a re-dealing makes keys, seals them and
// opens them, each by the chip. A renewal waits for none of it: it takes
// no log, no key of the custodian's and nothing of the re-dealings, and
// runs beside the passes.
//
// It vouches for no longer than the passes do: once the last that was over
// is older than the policy's time to hold a silent custodian lost, no word
// is renewed, and a sentinel that hears none halts. It gives nothing
// before a first pass, nothing where the word was taken back, and nothing
// to a sentinel whose word answers no heartbeat — of a policy that names
// one standby, and of a closed chain.
func (k *Keeper) Renew() error {
	if k.turn == nil || k.cfg.Closed {
		return nil
	}
	renew := func() error {
		k.giving.Lock()
		defer k.giving.Unlock()
		if k.says == nil || k.now().Sub(k.says.passed) > k.cfg.Policy.Custody.LostAfter() {
			return nil
		}
		_, err := k.give()
		return err
	}
	if k.cfg.Renews == nil {
		return renew()
	}
	return k.cfg.Renews(renew)
}

// give gives the word that stands (says) as it is to be now, when that
// says something the last one did not, and returns its number; 0 when
// nothing was given. The caller holds giving.
func (k *Keeper) give() (uint64, error) {
	w := k.says.word
	if k.turn != nil {
		// The word answers the newest heartbeat this custodian holds of the
		// turn's primary, names that primary, and carries the operator's
		// stop list as it stands (ADR 0045, decision 2). A list that cannot
		// be read gives no word: the sentinel that hears none halts.
		list, err := k.cfg.Stop()
		if err != nil {
			return 0, fmt.Errorf("failover: custodian %d's word: the operator's stop list: %w", k.me.Index, err)
		}
		if m := k.says.moving; m != nil {
			// Under the operator's stop in force for the ring the custodian
			// gives no word to the sentinel the move goes to (ADR 0045,
			// decision 7): the word it gave is withdrawn, and the server does
			// not go on; the executor closes the decision as not completed
			// (Executor.stoppedAfterConfirm). Nor where the list revokes that
			// server: the turn is moved to another when the decision ends.
			stops, err := m.stopped(k.cfg.Policy, list)
			if err != nil {
				return 0, err
			}
			if stops != "" {
				k.takeBack()
				if why := fmt.Sprintf("the operator's stop list serial %d is in force (%s): no word is given to the sentinel of turn %d the move goes to", list.Serial, stops, k.turn.Turn); why != k.unsaid {
					k.unsaid = why
					k.log.Warn("no word is given", slog.String("reason", why))
				}
				return 0, nil
			}
		}
		k.unsaid = ""
		if list.Serial != 0 {
			w.Stop = &list
		}
		// The heartbeat as the copy has it now, not as the pass found it;
		// while the copy gives none that counts, the one answered last. So a
		// word never answers a heartbeat older than the word before it did.
		at := chainSource{outbox: k.cfg.Outbox, pin: k.pin, verifier: k.cfg.Primary, turn: k.turn}
		if h, _, ok := at.heartbeat(); ok {
			k.answers = bytes.Clone(h.Nonce)
		}
		w.Answers = k.answers
	}
	// What the word says, without its number and its time: said again
	// only when that has changed.
	content, err := json.Marshal(w)
	k.mu.Lock()
	same := err == nil && bytes.Equal(content, k.content)
	k.mu.Unlock()
	if same {
		return 0, nil
	}
	if err == nil {
		w.Seq, err = k.cfg.Keys.NextWordSeq()
	}
	w.At = k.now()
	if err == nil {
		w, err = sentinel.AttestWord(w, k.cfg.Chip, k.cfg.ChipKind)
	}
	if err == nil {
		w, err = sentinel.SignWord(w, k.cfg.SigningKey, k.cfg.Sign)
	}
	var raw []byte
	if err == nil {
		raw, err = sentinel.EncodeWord(w)
	}
	if err != nil {
		return 0, fmt.Errorf("failover: custodian %d's word: %w", k.me.Index, err)
	}
	k.mu.Lock()
	k.word, k.content = raw, content
	k.mu.Unlock()
	// Said again for the next heartbeat, as it is every few seconds under a
	// ring, it says nothing new to an operator.
	level, news := slog.LevelInfo, k.says.word
	news.Stop = w.Stop
	if told, err := json.Marshal(news); err == nil {
		if bytes.Equal(told, k.told) {
			level = slog.LevelDebug
		}
		k.told = told
	}
	k.log.Log(context.Background(), level, "this custodian's word", slog.Uint64("seq", w.Seq), slog.Int("held", len(w.Held)), slog.Int("faults", len(w.Faults)), slog.String("next_key", k.says.next))
	return w.Seq, nil
}

// takeBack has the custodian answer with no word, until one is given
// again. The caller holds giving.
func (k *Keeper) takeBack() {
	k.told = nil
	k.mu.Lock()
	k.word, k.content = nil, nil
	k.mu.Unlock()
}

// source is where this keeper reads its sentinel's chain from, and by what
// rules (sentinelChain.read).
func (k *Keeper) source() chainSource {
	return chainSource{outbox: k.cfg.Outbox, pin: k.pin, verifier: k.cfg.Primary, turn: k.turn, ended: k.ended}
}

// tookBy keeps the record this custodian took a share by, as its log
// names it; nothing for a record its log does not name.
func (k *Keeper) tookBy(digest string) {
	if digest == "" {
		return
	}
	k.recordsMu.Lock()
	defer k.recordsMu.Unlock()
	k.byRecord[digest] = true
}

// TookBy says whether this custodian took its share of the record's
// generation by this very record — the record whole, by its digest
// (sentinel.SealRecord.Digest) —, as its log has it at the keeper's last
// pass: its report was held to the chip then, live (sentinelChain), and a
// later reader holds it to this log — to the sentinel's signature and to
// what the report claims —, not to the report again (ADR 0042, "What a
// later reader cannot check"). A record of the log made before records
// were named so names none, and so does a record of the same generation in
// other bytes.
func (k *Keeper) TookBy(rec sentinel.SealRecord) bool {
	digest, err := rec.Digest()
	if err != nil {
		return false
	}
	k.recordsMu.Lock()
	defer k.recordsMu.Unlock()
	return k.byRecord[digest]
}

// tookByLog is TookBy as a log says it, for whoever reads the log itself
// (Executor): a KEY_SHARE_HELD that names this record. The digest names
// the record whole — its sentinel, generation and key with the rest.
func tookByLog(events []audit_event.AuditEvent, rec sentinel.SealRecord) bool {
	digest, err := rec.Digest()
	if err != nil {
		return false
	}
	for _, e := range events {
		if e.Kind != audit_event.KindKeyShareHeld {
			continue
		}
		var p shareHeldPayload
		if json.Unmarshal(e.Payload, &p) == nil && p.RecordSHA256 == digest {
			return true
		}
	}
	return false
}

// holds says whether this custodian's log has it hold a share of the
// generation with that key, and names the sharing of the share it can give
// still — none when it cannot. Of a generation in force by a re-dealing
// that is the new sharing, when the share of it is where the custodian
// keeps the re-dealing; of any other, the sharing the sentinel dealt, while
// the key of the envelope is in the custodian's store.
func (k *Keeper) holds(keyID string) (string, bool) {
	if r, ok := k.redealt[keyID]; ok {
		if k.cfg.Redealt == nil {
			return "", true
		}
		if _, kept, err := k.cfg.Redealt.Share(r.redealing, keyID); err != nil || kept.ID() != r.sharing {
			return "", true
		}
		return r.sharing, true
	}
	h, ok := k.held[keyID]
	if !ok {
		return "", false
	}
	if key, ok := k.cfg.Keys.Lookup(h.tag); !ok || !key.Held() {
		return "", true
	}
	return h.sharing, true
}

// Share gives this custodian's share of a generation in the sharing in
// force for it, with the commitments of that sharing: the share a
// re-dealing made, where one put the generation in force; the share the
// sentinel dealt, opened from its envelope and held to the seal record,
// otherwise. It is the share its word names. A share its word would not
// name, Share does not give: of a generation it holds nothing of, one
// whose envelope's key is destroyed, or one whose share is not where the
// re-dealing is kept. The record the sentinel's share is held to is one
// the last pass trusted. What it deals when its set is dealt anew is its
// share of the sharing dealt anew, in force for it or not (ShareOf).
//
// Share, Held and Sealed read what a pass writes: the caller does not have
// them run while a pass does.
func (k *Keeper) Share(keyID string) (keyshare.Share, keyshare.Commitments, error) {
	if r, ok := k.redealt[keyID]; ok {
		if k.cfg.Redealt == nil {
			return keyshare.Share{}, nil, fmt.Errorf("failover: %s is in force by a re-dealing, and this custodian's keeper has no way to what it keeps of re-dealings", keyID)
		}
		sh, kept, err := k.cfg.Redealt.Share(r.redealing, keyID)
		if err != nil {
			return keyshare.Share{}, nil, err
		}
		if kept.ID() != r.sharing {
			return keyshare.Share{}, nil, fmt.Errorf("failover: what is kept of %s in the re-dealing %.12s is of the sharing %.12s; the one in force is %.12s", keyID, r.redealing, kept.ID(), r.sharing)
		}
		return sh, kept, nil
	}
	return k.dealt(keyID)
}

// dealt gives the share the sentinel dealt this custodian of a generation,
// opened from its envelope and held to the seal record, with the
// commitments of that sharing: of a generation it took a share of, whose
// record its last pass trusted, while the key of the envelope is in its
// store.
func (k *Keeper) dealt(keyID string) (keyshare.Share, keyshare.Commitments, error) {
	if _, ok := k.held[keyID]; !ok {
		return keyshare.Share{}, nil, fmt.Errorf("failover: this custodian holds no share of %s", keyID)
	}
	for _, rec := range k.sc.trusted {
		if rec.KeyID != keyID {
			continue
		}
		doc, err := sentinel.CheckShares(k.cfg.Outbox, rec)
		if err != nil {
			return keyshare.Share{}, nil, err
		}
		sh, err := openShare(k.cfg.Keys, doc, k.me.Index)
		if err != nil {
			return keyshare.Share{}, nil, err
		}
		return sh, rec.Custody.Commitments, nil
	}
	return keyshare.Share{}, nil, fmt.Errorf("failover: this custodian's copy of the outbox has no record of the sentinel's for %s that its last pass trusted", keyID)
}

// Sealed gives what the sentinel's record of a generation says of its
// sharing, whether this custodian holds a share of it or not, as the record
// its last pass trusted has them: the commitments; the set the sentinel
// dealt it to, the machine in each place (sentinel.Custody.Custodians); the
// re-dealing that set came by (InForce); and the policy it dealt under. It
// is what a re-dealing of the set it was dealt to replaces, whatever has
// come in force since; a re-dealing that leaves that set, as that set,
// deals nothing of it anew (replace.Sealed).
func (k *Keeper) Sealed(keyID string) (replace.Sealed, bool) {
	return k.sc.sealed(keyID)
}

// checked is one sharing of a generation that this custodian holds a checked
// share of, by where it keeps the share: the re-dealing that made it, or
// none for what the sentinel dealt.
type checked struct {
	sharing   string
	redealing string
}

// checked lists the sharings of a generation that this custodian holds a
// checked share of, the newest last. First the sharing in force for it:
// what a re-dealing put in force, or — while none has — what the sentinel
// dealt, with the key of the envelope in its store. Then the sharings it
// has joined a share of in the re-dealings that stand for it and that are
// not in force: the ones after the re-dealing by which it holds the
// generation, in the order of what the machine holds (standing) — this
// policy's own, those of a policy before it that it inherits, and, of a
// chain before the policy in force, those of a policy after the chain's. A
// share is the custodian's from the moment it joined and checked it; in
// force says only that the shares before it may go (ADR 0042, decision 8).
//
// What it keeps of a re-dealing that does not stand for it is no sharing of
// its set, and what it keeps of one before the re-dealing by which it holds
// the generation comes in force no more: neither is listed. kept is what
// its store of re-dealings keeps (RedealtShares.Kept).
func (k *Keeper) checked(keyID string, kept []KeptShare) []checked {
	var (
		out  []checked
		from standing
	)
	if r, in := k.redealt[keyID]; in {
		out, from = append(out, checked{sharing: r.sharing, redealing: r.redealing}), k.stood[r.redealing]
	} else if sharing, _ := k.holds(keyID); sharing != "" {
		out = append(out, checked{sharing: sharing})
	}
	// A re-dealing that does not stand for it has no place in that order,
	// and is after none; what the sentinel dealt is before every one that
	// does.
	var joined []KeptShare
	for _, s := range kept {
		if at, stands := k.stood[s.Redealing]; stands && s.KeyID == keyID && at.after(from) {
			joined = append(joined, s)
		}
	}
	slices.SortFunc(joined, func(a, b KeptShare) int { return k.stood[a.Redealing].compare(k.stood[b.Redealing]) })
	for _, s := range joined {
		out = append(out, checked{sharing: s.Sharing, redealing: s.Redealing})
	}
	return out
}

// share opens this custodian's share of one of the sharings it holds a
// checked share of, with the commitments of that sharing: where it keeps
// the re-dealing that made it, or from the sentinel's envelope. What it
// opens is held to the sharing asked for.
func (k *Keeper) share(keyID string, of checked) (keyshare.Share, keyshare.Commitments, error) {
	var (
		sh  keyshare.Share
		cm  keyshare.Commitments
		err error
	)
	switch {
	case of.redealing == "":
		sh, cm, err = k.dealt(keyID)
	case k.cfg.Redealt == nil:
		err = errors.New("failover: this custodian's keeper has no way to what it keeps of re-dealings")
	default:
		sh, cm, err = k.cfg.Redealt.Share(of.redealing, keyID)
	}
	if err != nil {
		return keyshare.Share{}, nil, err
	}
	if cm.ID() != of.sharing {
		return keyshare.Share{}, nil, fmt.Errorf("failover: what this custodian keeps of %s as its share of the sharing %.12s is of the sharing %.12s", keyID, of.sharing, cm.ID())
	}
	return sh, cm, nil
}

// listed is what the custodian's store of re-dealings keeps: nothing, for a
// keeper that was given no way to it.
func (k *Keeper) listed() ([]KeptShare, error) {
	if k.cfg.Redealt == nil {
		return nil, nil
	}
	return k.cfg.Redealt.Kept()
}

// Sharings gives what this custodian holds of every generation it holds a
// checked share of: the sharings, the sharing in force for it and then
// those it has joined that are not (checked), each with its commitments and
// the re-dealing that made it — none for what the sentinel dealt —; the
// generations oldest first. A sharing whose share is not where the
// custodian keeps it, or does not open, is not given: it has nothing of it
// to deal. It is this keeper's part of what its machine's opening names
// (MergeHeld, OpeningOf).
//
// A store of re-dealings that cannot say what it keeps is an error: an
// opening that named less than its dealer holds would have a generation
// dealt anew from an older sharing than the newest the dealers hold, or
// not at all.
//
// Sharings, Holdings, ShareOf, Share, Held and Sealed read what a pass
// writes: the caller does not have them run while a pass does.
func (k *Keeper) Sharings() ([]HeldGeneration, error) {
	kept, err := k.listed()
	if err != nil {
		return nil, err
	}
	var out []HeldGeneration
	for _, keyID := range k.known(kept) {
		n, ok := bundle.GenerationOf(keyID)
		if !ok {
			return nil, fmt.Errorf("failover: %q names no genome key", keyID)
		}
		g := HeldGeneration{KeyID: keyID, Generation: n}
		for _, c := range k.checked(keyID, kept) {
			_, cm, err := k.share(keyID, c)
			if err != nil {
				continue
			}
			at := k.stood[c.redealing]
			g.Sharings = append(g.Sharings, HeldSharing{Holding: statement.Holding{KeyID: keyID, Sharing: c.sharing, Commitments: cm},
				Redealing: c.redealing, Serial: at.serial, Stood: at.at})
		}
		if len(g.Sharings) > 0 {
			out = append(out, g)
		}
	}
	if named := k.named(len(out)); named != nil {
		out = slices.DeleteFunc(out, func(g HeldGeneration) bool { return !named[g.Generation] })
	}
	return out, nil
}

// Holdings gives the sharings this custodian holds a checked share of, for
// every generation of which it holds a share of a sharing that a re-dealing
// made, by the rule of OpeningOf: what its opening says when its set is
// dealt anew and this keeper is the only one of its machine
// (replace.Member.Holds). A machine with more keepers names what they hold
// together (Keepers.Holdings).
func (k *Keeper) Holdings() ([]statement.Holding, error) {
	held, err := k.Sharings()
	if err != nil {
		return nil, err
	}
	merged, err := MergeHeld(held)
	if err != nil {
		return nil, err
	}
	return OpeningOf(merged), nil
}

// ShareOf gives this custodian's share of a generation in one of the
// sharings it holds a checked share of, by the sharing's ID: what the
// sentinel dealt, while no re-dealing has put the generation in force for
// it; what a re-dealing put in force; or what it joined in a re-dealing
// that stands for it and that is not in force (checked). It is what a
// custodian that stays deals when its set is dealt anew
// (replace.Member.Held).
func (k *Keeper) ShareOf(keyID, sharing string) (keyshare.Share, error) {
	kept, err := k.listed()
	if err != nil {
		return keyshare.Share{}, err
	}
	for _, c := range k.checked(keyID, kept) {
		if c.sharing != sharing {
			continue
		}
		sh, _, err := k.share(keyID, c)
		return sh, err
	}
	return keyshare.Share{}, fmt.Errorf("failover: this custodian holds no share of %s in the sharing %.12s", keyID, sharing)
}

// Lineage gives the sets of custodians of this machine's lineage, oldest
// first — the policy's, and what each re-dealing that stands for this
// machine deals to —, and the IDs of those re-dealings in their order: one
// fewer than the sets. The last set is the one in force for this machine.
func (k *Keeper) Lineage() ([][]statement.Seat, []string) {
	sets, standing := make([][]statement.Seat, len(k.sets)), make([]string, 0, len(k.sets))
	for i, set := range k.sets {
		for _, m := range set.custodians {
			sets[i] = append(sets[i], statement.Seat{Place: m.Index, ID: m.SigningKeyID})
		}
		if i > 0 {
			standing = append(standing, set.by)
		}
	}
	return sets, standing
}

// known are the genome keys of the generations this custodian's log and its
// store of re-dealings have anything of, in the order of the generations:
// oldest first.
func (k *Keeper) known(kept []KeptShare) []string {
	generations := map[string]uint64{}
	for _, s := range kept {
		if n, ok := bundle.GenerationOf(s.KeyID); ok {
			generations[s.KeyID] = n
		}
	}
	for id, h := range k.held {
		generations[id] = h.generation
	}
	for id, r := range k.redealt {
		generations[id] = r.generation
	}
	return slices.SortedFunc(maps.Keys(generations), func(a, b string) int {
		return cmp.Or(cmp.Compare(generations[a], generations[b]), cmp.Compare(a, b))
	})
}

// Held are the genome keys of the generations this custodian holds a
// checked share of — what the sentinel dealt, what a re-dealing put in
// force, or what it joined in a re-dealing that stands for it (checked) —
// in the order of the generations: what it deals when its set is dealt
// anew. A store of re-dealings that cannot say what it keeps is an error.
func (k *Keeper) Held() ([]string, error) {
	kept, err := k.listed()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, keyID := range k.known(kept) {
		if len(k.checked(keyID, kept)) > 0 {
			out = append(out, keyID)
		}
	}
	if named := k.named(len(out)); named != nil {
		out = slices.DeleteFunc(out, func(keyID string) bool {
			n, _ := bundle.GenerationOf(keyID)
			return !named[n]
		})
	}
	return out, nil
}

// ReadOn takes into what the keeper knows every event of this custodian's
// log, as given, that it has not read yet, the lineage this machine keeps
// as shown to it when that has changed, and what its policy has come to
// inherit (inheritNow): what a failover holds this custodian's generations
// to is what its log says when it asks (SetIn, Redealt), not what the
// keeper's last pass read. A re-dealing that came to stand for this machine
// since that pass, or put new shares in force for it, counts — and so does
// one of the policy before that came to stand for it only under this
// policy: a keeper that takes no pass, as the one a failover holds this
// custodian's generations by takes none, learns of it here or nowhere. The
// caller does not have it run while a pass does.
func (k *Keeper) ReadOn(events []audit_event.AuditEvent) error {
	if err := k.readOn(events, nil); err != nil {
		return err
	}
	if err := k.readShown(); err != nil {
		return err
	}
	return k.inheritNow()
}

// InForce is the set of custodians in force for this machine, as its log
// has it: the set the last re-dealing that stands for it left, each machine
// in its place, or the policy's own while none stands; with the verifiers
// of its machines' TEEs. It is what a failover holds the standby's account
// of who refused a generation to (Executor.steppedBack), and a record dealt
// to a set this machine does not know, in its own place (Executor.shares).
func (k *Keeper) InForce() ([]Custodian, CustodianVerifiers) {
	k.setsMu.RLock()
	by := k.sets[len(k.sets)-1].by
	k.setsMu.RUnlock()
	set, _ := k.setBy(by)
	return slices.Clone(set.custodians), set.verifiers
}

// SetIn is the set of custodians of this machine's lineage that a
// re-dealing left in force, by the re-dealing's ID — the policy's own for
// none —, with the verifiers of its machines' TEEs: what a failover holds a
// generation's record to, as the record names it (sentinel.Custody.InForce).
// False when this machine does not know that set yet. It may be asked
// beside a pass: what it says is what the keeper had read when asked.
func (k *Keeper) SetIn(redealing string) ([]Custodian, CustodianVerifiers, bool) {
	set, known := k.setBy(redealing)
	return set.custodians, set.verifiers, known
}

// Made are a custodian's checked shares of a generation that re-dealings
// made it, each with the commitments of its sharing, the oldest first, and
// why one it holds checked could not be opened now.
type Made struct {
	Shares []keyshare.Share
	Of     []keyshare.Commitments
	// Unopened is why a share of a sharing the custodian holds a checked
	// share of could not be opened — not where it keeps it, or its seal
	// would not open —: nil when every one opened. That is no finding of
	// the generation's.
	Unopened error
}

// Redealt gives this custodian's checked shares of a generation that
// re-dealings made — the one in force for it, and those it joined that are
// not (checked) —: what it releases in a failover beside the share the
// sentinel dealt it. A store of re-dealings that cannot say what it keeps
// is an error.
func (k *Keeper) Redealt(keyID string) (Made, error) {
	kept, err := k.listed()
	if err != nil {
		return Made{}, err
	}
	var made Made
	for _, c := range k.checked(keyID, kept) {
		if c.redealing == "" {
			continue
		}
		sh, cm, err := k.share(keyID, c)
		if err != nil {
			made.Unopened = errors.Join(made.Unopened, fmt.Errorf("the share of %s in the sharing %.12s: %w", keyID, c.sharing, err))
			continue
		}
		made.Shares, made.Of = append(made.Shares, sh), append(made.Of, cm)
	}
	return made, nil
}

// bounded cuts a reason to what a word may carry, between two characters: what is
// left of one that is cut in two is written as another, longer one, and the
// sentinel takes no word whose reason is longer than that.
func bounded(reason string) string {
	reason = string([]rune(reason)) // as it is written, and read again
	if len(reason) > sentinel.MaxWordFaultReason {
		reason = strings.ToValidUTF8(reason[:sentinel.MaxWordFaultReason], "")
	}
	return reason
}
