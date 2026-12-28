// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"

	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A destination under custody takes a genome key in shares (ADR 0042,
// decision 6). No custodian holds the key, so none can release it: each
// releases its own share, by the attested release as it is, and the key
// comes to be here, inside the TEE the shares were released to, when as
// many shares as the threshold have come from as many custodians.
//
// What a share is held to before it counts:
//
//   - its token is signed by a custodian the operator's policy names, and
//     came under that custodian's own handshake;
//   - it carries that custodian's index and no other;
//   - it opens only under the handshake's key, as a share, bound to its
//     token, this TEE, its key, its index and the sharing it names;
//   - it checks against the commitments its token names.
//
// Shares count together only when their tokens name the same commitments:
// with fewer custodians than the threshold in an attacker's hands, at
// least one of those tokens is an honest custodian's, which took the
// commitments from the sentinel's signed record. The key the shares give
// is then held to the first commitment and to the tag in its own ID.
//
// A custodian may hold a share of more than one sharing of a key: during a
// re-dealing, the old sharing and the new (ADR 0042, decision 8). It
// releases each, and they wait here side by side, one for each sharing; a
// later release of a sharing takes the place of the custodian's earlier
// one of that sharing. A key is assembled from as many shares of one
// sharing, each from another custodian, as the threshold — whichever
// sharing that is.

// DefaultMaxKeysPerCustodian bounds the keys one custodian may have a
// share, or a refused share, here for.
const DefaultMaxKeysPerCustodian = 8

// MaxSharingsPerCustodian bounds the sharings of one key a custodian may
// have a share of here. A custodian may hold a checked share of more than
// one sharing of a generation — the one the sentinel dealt, the one a
// re-dealing put in force for it, one it joined that is not in force yet —
// and releases each (ADR 0042, decision 8); its opening of a re-dealing
// names them, no more than this many (statement.MaxHeld). A share of a
// further sharing is refused.
const MaxSharingsPerCustodian = 4

// DefaultHoldingEvery is the least time between two answers to one
// custodian that asks what this destination holds whole. Every answer is
// a report of the TEE. A custodian asks when it has a key to destroy; one
// that asks without pause is answered at this pace, and the others at
// theirs.
const DefaultHoldingEvery = time.Second

// DefaultShareLife is the longest a destination keeps a share it has
// taken when it is not told: the default life of a custodian's decision.
const DefaultShareLife = 15 * time.Minute

// Custody is the set of custodians a destination takes a genome key's
// shares from, as the operator's failover policy names it.
type Custody struct {
	// Threshold is how many shares, each from another custodian, give a
	// key.
	Threshold int
	// Custodians maps the ID of each custodian's signing key to the index
	// that custodian's shares carry. Config.SourceAuthorityKeys resolves
	// the keys.
	Custodians map[ids.KeyID]uint32
	// MaxKeys bounds, for each custodian, the keys it may have a share
	// here for, so that a faulty custodian cannot fill this destination's
	// memory; zero selects DefaultMaxKeysPerCustodian.
	MaxKeys int
	// Assembling, when set, says which key this destination is assembling:
	// the newest generation it holds whole (decision 6). Every handshake
	// asks it; the answer goes into the handshake's answer under the TEE's
	// quote, and only shares of the key named are taken. When the answer
	// moves on to another key, what was held for the earlier one is
	// dropped; once a key is assembled the name stays with it. An error
	// refuses the handshake: there is nothing here to assemble. Nil: this
	// destination names no key and takes the shares of any.
	//
	// setAside says of a generation held whole that this destination has
	// stepped back from it: so many custodians have refused it that as
	// many as the threshold can no longer release it. Such a generation is
	// not named, and the newest held whole before it is. It is asked only
	// of generations that are held whole, the newest first.
	Assembling func(setAside func(ids.KeyID) bool) (ids.KeyID, error)

	// Words, when set, says which words of the sentinel's this
	// destination's copy of the outbox holds: its latest heartbeat and its
	// report of a compromise, each by its file's name and the SHA-256 of
	// the file's bytes (decision 6). Every handshake that names a key
	// asks it, and the answer goes out under the TEE's quote beside the
	// key's name: a custodian whose own copy is behind the sentinel's last
	// word takes the word named here, and refuses nothing for want of
	// reading it. An error refuses the handshake: what this destination
	// holds could not be read, and it says nothing of it under its quote.
	// Nil: this destination names no word.
	Words func() ([]kms.OutboxWord, error)

	// Whole, when set, has this destination answer a custodian that asks
	// what it holds whole (decision 9): the newest generation whose seal
	// record, shares and bundle — with the digest the record names — are
	// here, or false. A custodian destroys what opens its shares of
	// earlier generations on the answer, so it is given under the TEE's
	// report, to a custodian of the policy alone and to its question
	// alone. PolicySerial, PolicySHA256 and Sentinel are the operator's
	// policy this destination stands under and the sentinel it names: a
	// question under another policy is not answered. Nil: no such
	// question is answered.
	Whole        func() (sentinel.WholeGeneration, bool, error)
	PolicySerial uint64
	PolicySHA256 string
	Sentinel     string
	// Ring says that the operator's policy this destination stands under
	// names a fleet (ADR 0044): it is a server of that fleet, and a genome
	// key comes to it as the move of a turn of the ring. Every share is
	// then released in a turn, which its token names under the custodian's
	// signature (krt.SchemaVersionRing), and is taken only under this
	// policy — PolicySerial and PolicySHA256, the digest in hex. A key is
	// assembled from shares of one turn; a share released in a turn before
	// one a key was assembled here in is not taken; and the receipt names
	// the turn. Without Ring a token that names a turn is refused.
	//
	// LastTurn, with Ring, is the latest turn of the ring of the policy's
	// serial a key was assembled here in before this daemon was started, as
	// its own records keep it; false when they keep none. A turn whose
	// records do not read may be one. A turn of another serial's ring is none
	// of it. Nil: nothing is kept across a start.
	Ring     bool
	LastTurn func() (turn uint64, known bool)
	// Statement, with Ring, is what this server says of itself with when
	// one the policy names asks (ADR 0044, decision 3; StatementConfig).
	// Nil: it answers no such question.
	Statement *StatementConfig
	// Copies, with Statement, is what this server gives the copies of
	// outboxes it holds by, to those the policy names (ADR 0044, decision
	// 7; CopiesConfig). Nil: it gives none.
	Copies *CopiesConfig
	// HoldingEvery is the least time between two answers to one
	// custodian; zero selects DefaultHoldingEvery.
	HoldingEvery time.Duration
	// ShareLife is the longest a share that was taken is kept while its
	// key is not assembled: the life of a custodian's decision, as the
	// policy names it (ADR 0042, decisions 5 and 6). A custodian releases
	// only under an open decision, and its token says how long that
	// decision stays open: the share is kept for that long, counted from
	// this destination's answer to the token's handshake, and for no
	// longer than ShareLife whatever the token says. So a key is assembled
	// only from shares whose decisions are open at one moment, and
	// decisions made at different times do not add up. A key assembled is
	// kept while one of those decisions is open — the standby restores it,
	// and tries again a restore that failed, while one of them can still
	// take the receipt —; when the last of them closes it is erased, and so
	// is what was assembled of it: a later release, under decisions open
	// then, assembles it anew (finding A8-10). Zero selects
	// DefaultShareLife.
	ShareLife time.Duration

	// Lineage and SetOf say which set of custodians is in force (ADR 0042,
	// decision 9). Custodians are those the operator's policy names; once a
	// custodian is replaced, the set in force is the one a lineage shows,
	// and nobody signs a new policy for it. Lineage reads the lineage this
	// destination's copy of the outbox keeps — the sentinel keeps the
	// lineage of the set it deals to there (sentinel.LineageFile) —, nil
	// when it keeps none; SetOf holds a lineage to the policy, as anybody
	// given one holds it, and gives the set it shows in force. With both,
	// this destination takes shares, refusals and questions from the
	// machines of that set, place by place, as far as a lineage it holds
	// goes; with neither, from Custodians for good. A lineage is taken only
	// when it carries the one held further, and the machine that was in a
	// place before is heard no more there: what it released and refused here
	// is dropped.
	//
	// KeepLineage writes a lineage this destination takes from a custodian
	// where Lineage reads it, before the set it shows is heard: a custodian
	// whose set a re-dealing made carries the lineage in its handshake
	// (cchr.CrossCloudHandshakeRequest.CustodyLineage), for the copy of the
	// outbox may not hold it — after the primary is lost the copying stops,
	// and a generation dealt to that set can be in the copy while the
	// lineage is not. Kept first, the set stays heard when this destination
	// is started again. Lineage, SetOf and KeepLineage: all three, or none.
	Lineage     func() ([]byte, error)
	SetOf       func(lineage []byte) (InForce, error)
	KeepLineage func(lineage []byte) error
}

// InForce is a set of custodians a lineage shows in force, as
// Custody.SetOf holds it to the operator's policy: the signing key ID of
// the machine in each place, with that place, and the IDs of the lineage's
// re-dealings in their order.
type InForce struct {
	Custodians map[ids.KeyID]uint32
	Redealings []string
}

// checked returns a copy of c that the Receiver keeps, or why c is not a
// set of custodians; nil for nil.
func (c *Custody) checked() (*Custody, error) {
	if c == nil {
		return nil, nil
	}
	bad := func(msg string) (*Custody, error) {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "crosscloud.NewReceiver: custody: "+msg, nil)
	}
	switch {
	case c.Threshold < keyshare.MinThreshold:
		return bad(fmt.Sprintf("a threshold of %d: a key in shares needs at least %d", c.Threshold, keyshare.MinThreshold))
	case len(c.Custodians) < c.Threshold:
		return bad(fmt.Sprintf("%d custodians under a threshold of %d", len(c.Custodians), c.Threshold))
	case c.MaxKeys < 0:
		return bad("MaxKeys must not be negative")
	case c.HoldingEvery < 0:
		return bad("HoldingEvery must not be negative")
	case c.ShareLife < 0:
		return bad("ShareLife must not be negative")
	case c.Whole != nil && (c.PolicySerial == 0 || c.PolicySHA256 == "" || c.Sentinel == ""):
		return bad("a destination that says what it holds whole says it under a policy: its serial, its digest and the sentinel it names")
	case c.Ring && (c.PolicySerial == 0 || !isDigest(c.PolicySHA256)):
		return bad("a server of a fleet takes shares in the turns of one policy's ring: the policy's serial and the 64 hex of its digest")
	case !c.Ring && c.LastTurn != nil:
		return bad("LastTurn is a fleet server's: a destination of a policy that names no fleet takes shares of no turn")
	}
	statement, why := c.Statement.checked(c.Ring)
	if why != "" {
		return bad(why)
	}
	copies, why := c.Copies.checked(statement)
	switch {
	case why != "":
		return bad(why)
	case (c.Lineage == nil) != (c.SetOf == nil) || (c.Lineage == nil) != (c.KeepLineage == nil):
		return bad("a destination that follows the set in force reads a lineage, holds it to the policy and keeps one a custodian brings: all three, or none")
	}
	out := &Custody{Threshold: c.Threshold, Custodians: make(map[ids.KeyID]uint32, len(c.Custodians)), MaxKeys: c.MaxKeys, Assembling: c.Assembling, Words: c.Words,
		Whole: c.Whole, PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Sentinel: c.Sentinel, HoldingEvery: c.HoldingEvery, ShareLife: c.ShareLife,
		Ring: c.Ring, LastTurn: c.LastTurn, Statement: statement, Copies: copies, Lineage: c.Lineage, SetOf: c.SetOf, KeepLineage: c.KeepLineage}
	if out.MaxKeys == 0 {
		out.MaxKeys = DefaultMaxKeysPerCustodian
	}
	if out.ShareLife == 0 {
		out.ShareLife = DefaultShareLife
	}
	if out.HoldingEvery == 0 {
		out.HoldingEvery = DefaultHoldingEvery
	}
	indices := map[uint32]ids.KeyID{}
	for kid, index := range c.Custodians {
		switch other, taken := indices[index]; {
		case kid.IsZero():
			return bad("a custodian without a signing key ID")
		case index < 1 || index > keyshare.MaxShares:
			return bad(fmt.Sprintf("custodian %q has index %d: an index is 1 to %d", kid, index, keyshare.MaxShares))
		case taken:
			return bad(fmt.Sprintf("custodians %q and %q both have index %d", min(kid, other), max(kid, other), index))
		}
		indices[index], out.Custodians[kid] = kid, index
	}
	return out, nil
}

// isDigest says whether s is a SHA-256 in hex, as a record names a policy.
func isDigest(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == sha256.Size && s == hex.EncodeToString(raw)
}

// sendsBack is how many custodians' refusals of a generation make this
// destination step back from it: with that many refusing, fewer than the
// threshold are left to release it. n − k + 1: two of three.
func (c *Custody) sendsBack() int { return len(c.Custodians) - c.Threshold + 1 }

// custodianOf returns the index of the custodian that signs under kid: the
// place of the machine of the set in force that does. Without custody every
// key the resolver knows is the one authority's, and the index is zero.
func (r *Receiver) custodianOf(kid ids.KeyID, where string) (uint32, error) {
	if r.custody == nil {
		return 0, nil
	}
	r.follow()
	r.mu.Lock()
	index, ok := r.inForce[kid]
	r.mu.Unlock()
	if !ok {
		return 0, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: signing key %q is not a custodian's in this destination's failover policy: no machine of the set in force signs under it", where, kid), nil)
	}
	return index, nil
}

// custodianKey gives the signing key and the place of the custodian that
// signs under kid: a machine of the set in force, as the policy names it.
func (r *Receiver) custodianKey(kid string) (crypto.SuitePublicKey, uint32, bool) {
	r.follow()
	r.mu.Lock()
	index, ok := r.inForce[ids.KeyID(kid)]
	r.mu.Unlock()
	if !ok {
		return crypto.SuitePublicKey{}, 0, false
	}
	key, ok := r.signingKeyOf(ids.KeyID(kid))
	return key, index, ok
}

// signingKeyOf gives the key that is signed under by that ID, as this
// destination was given it; false for an ID it was given no key of.
func (r *Receiver) signingKeyOf(kid ids.KeyID) (crypto.SuitePublicKey, bool) {
	vk, err := r.sourceKeys.Resolve(kid, keys.PurposeSigningAuthority)
	if err != nil {
		return crypto.SuitePublicKey{}, false
	}
	return crypto.SuitePublicKey{Suite: vk.Suite, Bytes: vk.PublicKey}, true
}

// follow has this destination hear the set in force that the lineage its
// copy of the outbox keeps shows, when what it keeps has changed since it
// was taken (Custody.Lineage): held to the policy (Custody.SetOf), and
// taken only when it shows a set of as many places as the policy's, each
// place once, and carries the lineage held further. What is not taken
// changes nothing, is said in the custody view and, whole, in this host's
// own log, and is read again at the next call: a lineage that could not be
// read or held now may be later.
// One following runs at a time, and the lineage is read and held outside
// the lock the rest of the destination goes by.
//
// Every question, handshake and token of a custodian comes by here, and
// what the copy keeps is mostly what was held before: bytes the
// destination knows are not held to the policy again, nor wait for a
// following under way (knowsKept) — the lineage held, and the last that
// held to the policy and did not carry it further. The copy has two
// writers once a custodian carried a lineage here (bring): the copying of
// the outbox may put the sentinel's bytes of the same re-dealings over the
// custodian's, and they show the set heard, which is no fault.
func (r *Receiver) follow() {
	c := r.custody
	if c == nil || c.Lineage == nil {
		return
	}
	if raw, err := c.Lineage(); err == nil && r.knowsKept(raw) {
		return
	}
	r.followMu.Lock()
	defer r.followMu.Unlock()
	raw, err := c.Lineage()
	if err == nil && r.knowsKept(raw) {
		return
	}
	sum := sha256.Sum256(raw)
	r.mu.Lock()
	held := r.lineage
	r.mu.Unlock()
	var in InForce
	if err == nil && len(raw) > sentinel.MaxLineageBytes {
		err = fmt.Errorf("a lineage of %d bytes; one is at most %d", len(raw), sentinel.MaxLineageBytes)
	}
	if err == nil {
		in, err = c.SetOf(raw)
	}
	if err == nil {
		err = c.placesOf(in)
	}
	r.mu.Lock()
	switch {
	case err != nil:
	case len(in.Redealings) > len(held) && slices.Equal(in.Redealings[:len(held)], held):
		r.inForceNowLocked(in, sum)
	case len(held) > 0 && slices.Equal(in.Redealings, held):
		// Other bytes of the lineage held. What holds to the policy and does
		// not carry the lineage held further does not as it grows either.
		r.keptHeld, r.keptRefused = sum, nil
	default:
		err = errors.New("it does not carry further the lineage of the set this destination holds in force")
		r.keptHeld, r.keptRefused = sum, err
	}
	r.mu.Unlock()
	r.saysOfTheCopy(err)
}

// knowsKept reports whether the copy of the outbox, as it was read just now,
// keeps the lineage this destination holds, or the last it held to the policy
// that did not carry it further (follow), or none: the set held stays then.
func (r *Receiver) knowsKept(raw []byte) bool {
	sum := sha256.Sum256(raw)
	r.mu.Lock()
	known, refused := true, error(nil)
	switch {
	case raw == nil, sum == r.lineageSum:
	case sum == r.keptHeld:
		refused = r.keptRefused
	default:
		known = false
	}
	r.mu.Unlock()
	if known {
		r.saysOfTheCopy(refused)
	}
	return known
}

// saysOfTheCopy has the custody view and the log say why the lineage that the
// copy of the outbox keeps is not taken: the log once for as long as it is so,
// and once that it is over.
func (r *Receiver) saysOfTheCopy(refused error) {
	const not = "the lineage this destination's copy of the outbox keeps is not taken"
	r.mu.Lock()
	begins, ends := false, false
	if refused != nil {
		begins = r.untaken.New(refused.Error(), r.clock.Now())
	} else {
		ends = r.untaken.Over()
	}
	r.refuseLineageLocked("", not, refused)
	r.mu.Unlock()
	switch {
	case begins:
		r.log.Warn("crosscloud: "+not, "err", oneLine(refused.Error()))
	case ends:
		r.log.Info("crosscloud: nothing stands in the way of the lineage this destination's copy of the outbox keeps any more")
	}
}

// refuseLineageLocked keeps for the custody view that the lineage a machine
// carried is not taken, or the one the copy keeps, and why; that it is no longer
// so where there is no reason. The caller holds the lock.
func (r *Receiver) refuseLineageLocked(of ids.KeyID, not string, why error) {
	if why == nil {
		delete(r.lineageRefused, of)
		return
	}
	if r.lineageRefused == nil {
		r.lineageRefused = map[ids.KeyID]string{}
	}
	r.lineageRefused[of] = oneLine(not + ": " + shared_errors.ForPeer(why))
}

// bring has this destination take the lineage a custodian carried in its
// handshake, once the handshake's signature has verified (ADR 0042,
// decision 9): a custodian whose set a re-dealing made shows how that set
// came to be, which this destination's copy of the outbox may not show. It
// is held as follow holds the lineage of the copy — to the policy
// (Custody.SetOf), as a set of as many places as the policy's, each place
// once — and taken when it carries the lineage held further: it is then
// written where the copy keeps a lineage (Custody.KeepLineage), and only
// then is the set it shows heard, so that it is heard still when this
// destination is started again. A lineage that shows the set heard, or a
// set before it, has nothing to take, and is no fault. It returns whether
// the lineage was taken, and why not when it was one to take and was not:
// what is not taken changes nothing and is said in the custody view, which
// custodians read, without where this host keeps its files. One following runs
// at a time.
//
// What the destination knows already costs nothing and waits for no
// following under way (knows): the lineage it holds, and the bytes the
// signer carried before that had nothing to take. Each machine of a set
// gives its own bytes of the lineage — its own records that the
// re-dealings stand — and comes again with them; and a machine the policy
// names, which may have been lost and be in other hands, can neither have
// the destination hold the same bytes to the policy again and again nor
// keep the others waiting while it does: one such digest is kept for each
// signer, and no signer's puts out another's.
func (r *Receiver) bring(signer ids.KeyID, raw []byte) (bool, error) {
	c := r.custody
	sum := sha256.Sum256(raw)
	if r.knows(signer, sum) {
		return false, nil
	}
	r.followMu.Lock()
	defer r.followMu.Unlock()
	if r.knows(signer, sum) {
		return false, nil
	}
	r.mu.Lock()
	held := r.lineage
	r.mu.Unlock()
	in, err := c.SetOf(raw)
	if err == nil {
		err = c.placesOf(in)
	}
	switch {
	case err != nil:
	case len(in.Redealings) <= len(held) && slices.Equal(in.Redealings, held[:len(in.Redealings)]):
		// What it shows stays so as the lineage held grows: it is the set
		// heard or one before it, and is so of every lineage held later.
		r.mu.Lock()
		if r.carried == nil {
			r.carried = map[ids.KeyID][32]byte{}
		}
		r.carried[signer] = sum
		r.refuseLineageLocked(signer, "", nil)
		r.mu.Unlock()
		return false, nil
	case len(in.Redealings) <= len(held) || !slices.Equal(in.Redealings[:len(held)], held):
		err = errors.New("it goes another way than the lineage of the set this destination holds in force")
	default:
		err = c.KeepLineage(raw)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.refuseLineageLocked(signer, "the lineage a custodian carried in its handshake is not taken", err)
		return false, err
	}
	r.inForceNowLocked(in, sum)
	return true, nil
}

// knows reports whether the lineage of that digest is the one this
// destination holds, or the last the signer carried that had nothing to
// take (bring).
func (r *Receiver) knows(signer ids.KeyID, sum [32]byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sum != r.lineageSum && sum != r.carried[signer] {
		return false
	}
	r.refuseLineageLocked(signer, "", nil)
	return true
}

// placesOf says why a set is not one of as many places as the policy's,
// each held once by a machine of its own; nil when it is.
func (c *Custody) placesOf(in InForce) error {
	if len(in.Custodians) != len(c.Custodians) {
		return fmt.Errorf("it shows a set of %d custodians; the policy names %d", len(in.Custodians), len(c.Custodians))
	}
	seen := make(map[uint32]bool, len(in.Custodians))
	for kid, index := range in.Custodians {
		if kid.IsZero() || index < 1 || int(index) > len(c.Custodians) || seen[index] {
			return fmt.Errorf("it shows a set whose places are not each of 1 to %d once, each with a machine", len(c.Custodians))
		}
		seen[index] = true
	}
	return nil
}

// inForceNowLocked has this destination hear the set a lineage shows from
// now on. A place whose machine changed is heard from the new machine
// alone: the shares the machine before released here, and its refusals,
// are dropped — a machine that was replaced has no word here any more. A
// key assembled holds no share any more. The caller holds the lock.
func (r *Receiver) inForceNowLocked(in InForce, sum [32]byte) {
	was := make(map[uint32]ids.KeyID, len(r.inForce))
	for kid, index := range r.inForce {
		was[index] = kid
	}
	for kid, index := range in.Custodians {
		if was[index] == kid {
			continue
		}
		for _, a := range r.assemblies {
			a.dropOf(index)
		}
		for key, live := range r.refusals {
			if delete(live, index); len(live) == 0 {
				delete(r.refusals, key)
			}
		}
	}
	r.inForce = maps.Clone(in.Custodians)
	r.lineage, r.lineageSum, r.lineageRefused = slices.Clone(in.Redealings), sum, nil
}

// HandleHoldingQuery answers a custodian that asks which is the newest
// generation this destination holds whole (ADR 0042, decision 9). The
// question is taken only under the signature of a custodian of the
// policy, under that policy; each custodian is answered no more often
// than HoldingEvery; and the answer — the policy, who asked, the
// question's number, the generation — goes out under the TEE's report.
// Nothing is changed here by a question: what this destination is
// assembling, and the shares it holds, stay as they are.
func (r *Receiver) HandleHoldingQuery(raw []byte) ([]byte, error) {
	c := r.custody
	if c == nil || c.Whole == nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
			"crosscloud.HandleHoldingQuery: this destination takes whole keys from one authority, or was not given what it says of the generations it holds; it answers no such question", nil)
	}
	q, err := sentinel.ParseHoldingQuery(raw, sentinel.HoldingQueryCheck{
		PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Sentinel: c.Sentinel, Custodian: r.custodianKey,
	})
	if err != nil {
		return nil, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			"crosscloud.HandleHoldingQuery: the question is not one of this destination's custodians', under its policy", err)
	}
	now := r.clock.Now().UTC()
	r.mu.Lock()
	last, asked := r.heldAsked[q.Custodian]
	if asked && now.Sub(last) < c.HoldingEvery {
		r.mu.Unlock()
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.HandleHoldingQuery: custodian %d was answered %s ago; a custodian is answered once in %s", q.Index, now.Sub(last).Round(time.Millisecond), c.HoldingEvery), nil)
	}
	r.heldAsked[q.Custodian] = now
	r.mu.Unlock()

	whole, ok, err := c.Whole()
	if err != nil {
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			"crosscloud.HandleHoldingQuery: what this destination holds could not be read", err)
	}
	// The answer is dated when it is given: what it says was read just
	// now, and reading a bundle to its last byte can take long. The pace
	// above is counted from the question.
	h := sentinel.Holding{
		PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Sentinel: c.Sentinel,
		Custodian: q.Custodian, Nonce: q.Nonce, At: r.clock.Now().UTC(),
	}
	if ok {
		h.Whole = &whole
	}
	if h, err = sentinel.AttestHolding(h, r.localTEE, r.kind); err != nil {
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			"crosscloud.HandleHoldingQuery: the answer could not be put under the TEE's report", err)
	}
	return sentinel.EncodeHolding(h)
}

// name says which key this destination is assembling, for one handshake;
// zero when it names none. A key already assembled keeps the name: one
// policy performs one failover, and a custodian that comes afterwards is
// told what was assembled. When the name moves to another key, the shares
// held for any other are dropped: they will not be needed, and a share
// that came long ago does not hold the destination to an old generation.
//
// The key named is of the newest generation held whole that this
// destination has not stepped back from (decision 6): one that so many
// custodians have refused that as many as the threshold can no longer
// release it is stepped over, for as long as those refusals stand. What
// was stepped over on the way to the name is kept, with the refusals that
// stood then, for the receipt of the key that is assembled under it. No
// more generations are stepped over than a receipt can name.
func (r *Receiver) name() (ids.KeyID, error) {
	if r.custody == nil || r.custody.Assembling == nil {
		return "", nil
	}
	r.mu.Lock()
	r.expireLocked(r.clock.Now().UTC())
	for _, kid := range r.assembling {
		if r.assemblies[kid].done != nil {
			r.mu.Unlock()
			return kid, nil
		}
	}
	r.mu.Unlock()
	var over []receipt.SteppedBack
	kid, err := r.custody.Assembling(func(whole ids.KeyID) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.expireLocked(r.clock.Now().UTC())
		back, aside := r.steppedBackLocked(whole)
		if aside {
			over = append(over, back)
		}
		return aside
	})
	switch {
	case err != nil:
	case !bundle.IsKeyID(string(kid)):
		err = fmt.Errorf("%q is not a genome key's ID", kid)
	case len(over) > receipt.MaxSteppedBack:
		err = fmt.Errorf("it has stepped back from %d generations, and steps back from no more than a receipt can name (%d): what is older than those is not assembled while the custodians' refusals stand", len(over), receipt.MaxSteppedBack)
	}
	if err != nil {
		return "", shared_errors.Operational(shared_errors.CodeResourceExhausted,
			"crosscloud.HandleHandshakeRequest: this destination has no generation to assemble a key for", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// The chain was read with the lock let go: a key assembled meanwhile
	// keeps the name, as a key assembled does, and nothing of it is dropped
	// for another generation the chain showed (finding A8-3).
	for _, other := range r.assembling {
		if r.assemblies[other].done != nil {
			return other, nil
		}
	}
	if kid != r.named {
		// Nothing is assembled, so everything held is of a key named before
		// this one.
		for _, other := range r.assembling {
			r.assemblies[other].dropAll()
			delete(r.assemblies, other)
		}
		r.assembling, r.named = nil, kid
	}
	r.back = over
	return kid, nil
}

// words says which words of the sentinel's this destination holds, for a
// handshake that names the key assembling; none when it names no key, or
// was not given what it holds.
func (r *Receiver) words(assembling ids.KeyID) ([]kms.OutboxWord, error) {
	if assembling.IsZero() || r.custody == nil || r.custody.Words == nil {
		return nil, nil
	}
	words, err := r.custody.Words()
	if err != nil {
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			"crosscloud.HandleHandshakeRequest: the words of the sentinel's this destination holds could not be read", err)
	}
	return words, nil
}

// tokenOfAnotherLocked is the index of another custodian than the one
// given whose release of the key, held here, is under the token ID given;
// zero when there is none.
func (r *Receiver) tokenOfAnotherLocked(kid ids.KeyID, custodian uint32, tokenID string) uint32 {
	a := r.assemblies[kid]
	if a == nil {
		return 0
	}
	for index, of := range a.held {
		if index == custodian {
			continue
		}
		for _, h := range of {
			if h.release.TokenID == tokenID {
				return index
			}
		}
	}
	return 0
}

// countedRefusal is a custodian's refusal of a generation that stands
// here: as a receipt names it, and until when.
type countedRefusal struct {
	rec receipt.Refusal
	// until is when the custodian's decision is closed, by this
	// destination's count: as for a share (keptUntil).
	until time.Time
}

// steppedBackLocked says whether this destination has stepped back from
// the generation whose key is kid — so many custodians' refusals of it
// stand that as many as the threshold can no longer release it — and
// returns those refusals as a receipt names them.
func (r *Receiver) steppedBackLocked(kid ids.KeyID) (receipt.SteppedBack, bool) {
	live := r.refusals[kid]
	if len(live) < r.custody.sendsBack() {
		return receipt.SteppedBack{}, false
	}
	generation, _ := bundle.GenerationOf(string(kid))
	out := receipt.SteppedBack{KeyID: string(kid), Generation: generation}
	for _, index := range sortedKeys(live) {
		out.Refusals = append(out.Refusals, live[index].rec)
	}
	return out, true
}

// RefusalOutcome is what became of a custodian's refusal here.
type RefusalOutcome struct {
	// Counted is how many custodians' refusals of the generation stand
	// now, this one among them.
	Counted int `json:"counted"`
	// SteppedBack: that many are enough. As many custodians as the
	// threshold can no longer release the generation, and this destination
	// names it no more while the refusals stand: its next handshake names
	// the newest it holds whole before it.
	SteppedBack bool `json:"stepped_back"`
}

// HandleKeyReleaseRefusal takes a custodian's refusal of the generation
// this destination named in that custodian's handshake (ADR 0042,
// decision 6). What it is held to before it counts:
//
//   - it is well formed, and signed by a custodian the operator's policy
//     names, under that custodian's index;
//   - it is for this TEE;
//   - it was given in a handshake this destination answered and that
//     nothing has used: it names the request, the decision the handshake
//     was made under, and the key this destination made for it. The
//     handshake is used up by it, as by a token;
//   - it is of the key this destination named in that handshake.
//
// A refusal is counted as a share is kept: one for a custodian, until the
// decision it was given under is closed — for as long as the refusal says
// is left of it, counted from this destination's answer to the handshake,
// and for no longer than the policy lets a decision live. A custodian's
// later refusal of a generation takes the place of its earlier one, and
// its refusal takes the place of a share of that generation it released
// before: a custodian has one word on a generation.
//
// When the refusals that stand of the generation being assembled are as
// many as leave fewer custodians than the threshold to release it, this
// destination steps back: it erases the shares it holds of that
// generation and names it no more while those refusals stand. Its next
// handshake names the newest generation it holds whole before it. A key
// that is assembled is not stepped back from.
func (r *Receiver) HandleKeyReleaseRefusal(ref rr.ReleaseRefusal) (RefusalOutcome, error) {
	const where = "crosscloud.HandleKeyReleaseRefusal"
	if r.custody == nil || r.custody.Assembling == nil {
		return RefusalOutcome{}, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			where+": this destination names no generation it is assembling from custodians' shares; it counts no refusals", nil)
	}
	if err := ref.Validate(); err != nil {
		return RefusalOutcome{}, err
	}
	if err := ref.VerifySignature(r.sourceKeys); err != nil {
		return RefusalOutcome{}, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, where+": the custodian's signature is invalid", err)
	}
	if !bytes.Equal(ref.DestinationMeasurement, r.localMeasurement[:]) {
		return RefusalOutcome{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			where+": the refusal's DestinationMeasurement does not match the local TEE Measurement", nil)
	}
	custodian, err := r.custodianOf(ref.SigningKeyID, where)
	if err != nil {
		return RefusalOutcome{}, err
	}
	if ref.Index != custodian {
		return RefusalOutcome{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: the refusal names index %d; the custodian that signed it has index %d", where, ref.Index, custodian), nil)
	}
	pk, err := r.take(ref.RequestID, ref.SigningKeyID, where, "refusal")
	if err != nil {
		return RefusalOutcome{}, err
	}
	zeroize(pk.priv)
	switch {
	case ref.DecisionID != pk.decisionID:
		return RefusalOutcome{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: the refusal's decision %q does not match the handshake's decision %q", where, ref.DecisionID, pk.decisionID), nil)
	case subtle.ConstantTimeCompare(ref.RecipientKeySHA256, pk.keySHA256[:]) != 1:
		return RefusalOutcome{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: the refusal names another key than the one this destination made for the handshake of request %q", where, ref.RequestID), nil)
	case ref.KeyID != pk.assembling:
		return RefusalOutcome{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: the refusal is of key %q; in its handshake this destination said it is assembling %q", where, ref.KeyID, pk.assembling), nil)
	}

	now := r.clock.Now().UTC()
	until := pk.answered.Add(min(time.Duration(ref.DecisionOpenMillis)*time.Millisecond, r.custody.ShareLife)).UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireLocked(now)
	if !now.Before(until) {
		return RefusalOutcome{}, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("%s: the decision this refusal was given under is closed by this destination's count (%s after its answer to the handshake; the refusal gave it %s more): it is not counted, and the custodian's next decision brings its word again",
				where, now.Sub(pk.answered).Round(time.Millisecond), time.Duration(ref.DecisionOpenMillis)*time.Millisecond), nil)
	}
	live := r.refusals[ref.KeyID]
	for other, c := range live {
		if other != custodian && c.rec.RefusalID == string(ref.RefusalID) {
			// The receipt names each refusal of a generation by its ID, one
			// to a refusal (receipt.Validate).
			return RefusalOutcome{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
				fmt.Sprintf("%s: the refusal's ID %q is that of custodian %d's refusal of the key", where, ref.RefusalID, other), nil)
		}
	}
	if _, has := live[custodian]; !has && r.refusedKeysLocked(custodian) >= r.custody.MaxKeys {
		return RefusalOutcome{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: custodian %d has refusals of %d generations here already; no more are counted from it", where, custodian, r.custody.MaxKeys), nil)
	}
	if live == nil {
		live = map[uint32]*countedRefusal{}
		r.refusals[ref.KeyID] = live
	}
	live[custodian] = &countedRefusal{until: until, rec: receipt.Refusal{
		Index: custodian, Custodian: string(ref.SigningKeyID), DecisionID: string(ref.DecisionID), RequestID: string(ref.RequestID),
		RefusalID: string(ref.RefusalID), Reason: oneLine(ref.Reason),
	}}
	out := RefusalOutcome{Counted: len(live)}
	a := r.assemblies[ref.KeyID]
	if a != nil && a.done != nil {
		// The key is assembled: it came of shares that were released, and a
		// refusal that comes after them undoes none.
		return out, nil
	}
	// A custodian has one word on a generation: its shares of this one, if
	// it released any before, are not kept beside its refusal.
	if a != nil {
		a.dropOf(custodian)
	}
	if ref.KeyID == r.named && len(live) >= r.custody.sendsBack() {
		if a != nil {
			a.dropAll()
			delete(r.assemblies, ref.KeyID)
			r.assembling = slices.DeleteFunc(r.assembling, func(k ids.KeyID) bool { return k == ref.KeyID })
		}
		r.named, out.SteppedBack = "", true
	}
	return out, nil
}

// stillSteppedBackLocked returns the generations this destination stepped
// over when it named kid — those after it — each with the refusals that
// stand of it now, and whether each is still one it has stepped back
// from.
func (r *Receiver) stillSteppedBackLocked(kid ids.KeyID) ([]receipt.SteppedBack, bool) {
	generation, _ := bundle.GenerationOf(string(kid))
	var over []receipt.SteppedBack
	for _, b := range r.back {
		if b.Generation <= generation {
			continue
		}
		now, aside := r.steppedBackLocked(ids.KeyID(b.KeyID))
		if !aside {
			return nil, false
		}
		over = append(over, now)
	}
	return over, true
}

// refusedKeysLocked counts the generations the custodian has a refusal
// standing here of.
func (r *Receiver) refusedKeysLocked(custodian uint32) int {
	n := 0
	for _, live := range r.refusals {
		if _, has := live[custodian]; has {
			n++
		}
	}
	return n
}

// assembly is one key on its way here in shares.
type assembly struct {
	// held are the shares the custodians released, by the custodian's index
	// and then by the sharing: one for each sharing a custodian has a share
	// of here, no more than MaxSharingsPerCustodian, until the key is
	// assembled.
	held map[uint32]map[string]*heldShare
	// failed names the sharings whose shares gave no key, and why.
	failed map[string]string
	// refused are the shares that did not pass, with who signed them: the
	// latest of each custodian, in the order of their indices, before the
	// key was assembled and after it (refuseLocked).
	refused []receipt.RefusedShare
	// done is set once the key was assembled and registered: the sharing
	// and the releases that gave it; until is when the last of their
	// decisions closes, and the key is erased with the assembly
	// (forgetLocked). late are the releases of its sharing that it was not
	// assembled from — those that came after, and those that lay here with
	// the ones it was —, the latest of each custodian whose share did not
	// give it (Late).
	done  *receipt.Custody
	until time.Time
	late  map[uint32]receipt.Release
}

// dropOf erases every share the custodian has here.
func (a *assembly) dropOf(custodian uint32) {
	for _, h := range a.held[custodian] {
		zeroize(h.raw)
	}
	delete(a.held, custodian)
}

// dropAll erases every share held here.
func (a *assembly) dropAll() {
	for index := range a.held {
		a.dropOf(index)
	}
}

// dropSharing erases every share of one sharing.
func (a *assembly) dropSharing(sharing string) {
	for index, of := range a.held {
		if h, has := of[sharing]; has {
			zeroize(h.raw)
			delete(of, sharing)
		}
		if len(of) == 0 {
			delete(a.held, index)
		}
	}
}

// heldShare is a share that passed every check and waits for the others,
// until the decision it was released under is closed.
type heldShare struct {
	sharing string
	cm      keyshare.Commitments
	raw     []byte // the share's encoding; zeroed when it is needed no longer
	release receipt.Release
	// turn is, at a server of a fleet, the turn of the ring the share was
	// released in, as its token names it; nil at a destination of a policy
	// that names no fleet.
	turn *uint64
	// until is when the custodian's decision is closed, by this
	// destination's count (keptUntil).
	until time.Time
}

// keptUntil is when a share that comes in token, under the handshake pk,
// is done with here: when the custodian's decision it was released under
// is closed. The token says how much of that decision was left when it
// was made, and this destination answered the handshake before
// that; counting from the answer, by its own clock, it is done with the
// share no later than the custodian is done with the decision. No clock
// of the custodian's is read, and none has to agree with this one. What a
// token may claim is bounded by the life the policy gives a decision.
func (r *Receiver) keptUntil(token krt.KeyReleaseToken, pk *pendingKey) time.Time {
	return pk.answered.Add(min(time.Duration(token.DecisionOpenMillis)*time.Millisecond, r.custody.ShareLife)).UTC()
}

// expireLocked erases every share whose decision is closed, and counts no
// more a refusal whose decision is: a later decision of that custodian's
// brings its share, or its refusal, again.
func (r *Receiver) expireLocked(now time.Time) {
	for kid, a := range r.assemblies {
		if a.done != nil {
			if !now.Before(a.until) {
				r.forgetLocked(kid)
			}
			continue
		}
		for index, of := range a.held {
			for sharing, h := range of {
				if !now.Before(h.until) {
					zeroize(h.raw)
					delete(of, sharing)
				}
			}
			if len(of) == 0 {
				delete(a.held, index)
			}
		}
	}
	for kid, live := range r.refusals {
		for index, f := range live {
			if !now.Before(f.until) {
				delete(live, index)
			}
		}
		if len(live) == 0 {
			delete(r.refusals, kid)
		}
	}
	for share, mark := range r.gaveUp {
		if !now.Before(mark.until) {
			delete(r.gaveUp, share)
		}
	}
}

// gaveUpKey names a share this server gave up: its custodian, by its
// place, and the decision the share was released under.
type gaveUpKey struct {
	custodian uint32
	decision  string
}

// gaveUpMark is what the server keeps of a share it gave up: the turn it
// was of, and until when the mark stands — as long as a share may be kept
// here, so that it outlives every share under that decision.
type gaveUpMark struct {
	turn  uint64
	until time.Time
}

// giveUpLocked gives up, at the asking of the custodian in that place, the
// share the custodian released to this server in a turn under a decision
// (ADR 0044, decision 5): it erases the share and marks the decision, so
// that a share under it that is still on its way is not taken either. A
// server gives up only a share it has assembled no key with: where a key
// was assembled with it nothing is given up, and the statement that
// follows shows it — unless the restore of that key failed, and the key is
// gone with what was assembled of it (LetGo). What other custodians
// released here stays as it is — each of them moves by the same rule, at
// its own asking —, so that the custodians of a turn come together on one
// server whatever the number of shares that give the key. A custodian has
// no more marks here than a statement names (sentinel.MaxGaveUp). The
// caller holds the lock, and has erased what is done with (expireLocked).
func (r *Receiver) giveUpLocked(custodian uint32, ask sentinel.GiveUpAsk, now time.Time) {
	share := gaveUpKey{custodian, ask.DecisionID}
	if _, gave := r.gaveUp[share]; gave {
		return
	}
	marks := 0
	for other := range r.gaveUp {
		if other.custodian == custodian {
			marks++
		}
	}
	if marks >= sentinel.MaxGaveUp {
		return
	}
	for _, a := range r.assemblies {
		if a.done != nil {
			for _, used := range a.done.Releases {
				if used.Index == custodian && used.DecisionID == ask.DecisionID {
					return // a key was assembled with it
				}
			}
			continue
		}
		for _, h := range a.held[custodian] {
			if h.release.DecisionID == ask.DecisionID && (h.turn == nil || *h.turn != ask.Turn) {
				return // the share under that decision is of another turn than the one asked of
			}
		}
	}
	// Held, or not held: it is erased where it is, and none under that
	// decision is taken from here on. (A place left with no share in it
	// goes with what is done with, as every place does: expireLocked.)
	for _, a := range r.assemblies {
		if a.done != nil {
			continue
		}
		of := a.held[custodian]
		for sharing, h := range of {
			if h.release.DecisionID == ask.DecisionID {
				zeroize(h.raw)
				delete(of, sharing)
			}
		}
	}
	r.gaveUp[share] = gaveUpMark{turn: ask.Turn, until: now.Add(r.custody.ShareLife)}
}

// sharesSaidLocked is what this server's statement says of shares
// (sentinel.Statement): for each genome key and each turn of the ring it
// holds a share of, the custodians whose shares those are, and whether the
// key was assembled from them — by turn, and by key within a turn —; and
// the shares it gave up at the asking of the custodian that asks now, by
// turn and decision. A statement names no more of either than its bounds:
// of what is held, the latest turns. The caller holds the lock, and has
// erased what is done with.
func (r *Receiver) sharesSaidLocked(asker sentinel.Asker) (assembling []sentinel.Assembling, gaveUp []sentinel.GaveUp) {
	for kid, a := range r.assemblies {
		if a.done != nil && a.done.Ring != nil {
			with := map[uint32]bool{}
			for _, used := range a.done.Releases {
				with[used.Index] = true
			}
			assembling = append(assembling, sentinel.Assembling{Turn: a.done.Ring.Turn, KeyID: string(kid), Custodians: sortedKeys(with), Assembled: true})
			continue
		}
		// A share at a server of a fleet names its turn (turnOf).
		byTurn := map[uint64]map[uint32]bool{}
		for index, of := range a.held {
			for _, h := range of {
				if h.turn != nil {
					if byTurn[*h.turn] == nil {
						byTurn[*h.turn] = map[uint32]bool{}
					}
					byTurn[*h.turn][index] = true
				}
			}
		}
		for turn, with := range byTurn {
			assembling = append(assembling, sentinel.Assembling{Turn: turn, KeyID: string(kid), Custodians: sortedKeys(with)})
		}
	}
	slices.SortFunc(assembling, func(x, y sentinel.Assembling) int {
		return cmp.Or(cmp.Compare(x.Turn, y.Turn), cmp.Compare(x.KeyID, y.KeyID))
	})
	if over := len(assembling) - sentinel.MaxAssembling; over > 0 {
		assembling = assembling[over:]
	}
	// A mark is a custodian's, by its place: a server of the fleet that
	// asks has none.
	for share, mark := range r.gaveUp {
		if share.custodian == asker.Index {
			gaveUp = append(gaveUp, sentinel.GaveUp{Custodian: share.custodian, Turn: mark.turn, DecisionID: share.decision})
		}
	}
	slices.SortFunc(gaveUp, func(x, y sentinel.GaveUp) int {
		return cmp.Or(cmp.Compare(x.Turn, y.Turn), cmp.Compare(x.DecisionID, y.DecisionID))
	})
	return assembling, gaveUp
}

// forgetLocked erases a key assembled here once the last of the decisions
// it was released under is closed — a restore after that is one no
// custodian takes the receipt of —, and what was assembled of it: the key
// leaves the keystore (whether a restore erased it already or not), this
// destination no longer holds it delivered, and the name goes with the
// assembly; a later release, under decisions open then, assembles it anew.
// The caller holds the lock.
func (r *Receiver) forgetLocked(kid ids.KeyID) {
	r.registrar.EraseSealing(kid)
	delete(r.delivered, kid)
	if a := r.assemblies[kid]; a != nil {
		a.dropAll()
	}
	delete(r.assemblies, kid)
	r.assembling = slices.DeleteFunc(r.assembling, func(k ids.KeyID) bool { return k == kid })
	if r.named == kid {
		r.named, r.back = "", nil
	}
}

// LetGo lets go of a key assembled here before the decisions it came under
// end — at until, as its Delivery said it —: at a server of a fleet, whose
// restore of it failed (restorer.Config.LetGo). The restore is not tried
// again under those decisions, so nothing here has a use for the key: it is
// erased with the assembly, as at their end (forgetLocked), and each
// custodian whose share gave it may have the share given up (giveUpLocked)
// and take its decision elsewhere at once, and not when its life runs out
// (ADR 0044, decision 5). An assembly with another end is another, of
// shares released since, and one that gave no key yet has none: they stay.
func (r *Receiver) LetGo(kid ids.KeyID, until time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.assemblies[kid]; a != nil && a.until.Equal(until) {
		r.forgetLocked(kid)
	}
}

// opened is one entry of a token, opened and checked.
type opened struct {
	keyID   ids.KeyID
	sharing string
	cm      keyshare.Commitments
	raw     []byte
}

// takeShares takes a token of shares that passed the token's own checks:
// signed by a custodian of the policy (its index is custodian), for this
// TEE, under that custodian's handshake (pk). Every entry is opened and
// checked first; a token is taken whole or not at all, and a share that
// fails is put on record with the custodian that signed it. It returns
// the number of keys the token's shares completed.
func (r *Receiver) takeShares(token krt.KeyReleaseToken, pk *pendingKey, custodian uint32) (int, error) {
	turn, err := r.turnOf(token)
	if err != nil {
		return 0, err
	}
	// What this destination's records keep of the turns it assembled a key
	// in is read before its own lock is taken: the records have a lock of
	// their own.
	var kept *uint64
	if turn != nil && r.custody.LastTurn != nil {
		if last, known := r.custody.LastTurn(); known {
			kept = &last
		}
	}
	entries := make([]opened, 0, len(token.Wrapped))
	defer func() {
		for _, e := range entries {
			zeroize(e.raw)
		}
	}()
	// A destination that names the key it is assembling takes shares of
	// that key: the one it named in this token's handshake, if it is
	// still the one it is assembling.
	if !pk.assembling.IsZero() {
		r.mu.Lock()
		named := r.named
		r.mu.Unlock()
		for i, w := range token.Wrapped {
			switch {
			case w.KeyID != pk.assembling:
				return 0, shared_errors.Authority(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("crosscloud.HandleKeyReleaseToken: wrapped[%d] is a share of key %q; in this token's handshake the destination said it is assembling %q", i, w.KeyID, pk.assembling), nil)
			case named.IsZero():
				// It named this key in the token's handshake and names none
				// now: it stepped back from it, or the step back it named
				// it on no longer stands.
				return 0, shared_errors.Authority(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("crosscloud.HandleKeyReleaseToken: this destination names no key at this moment — it has stepped back from key %q, or from what it named that key on; a share of it is no longer taken, and the next handshake says what is assembled", w.KeyID), nil)
			case w.KeyID != named:
				return 0, shared_errors.Authority(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("crosscloud.HandleKeyReleaseToken: this destination is now assembling key %q; a share of %q is no longer taken", named, w.KeyID), nil)
			}
		}
	}
	for i, w := range token.Wrapped {
		e, reason, err := r.openShare(token, pk, custodian, i, w)
		if err != nil {
			r.refuse(w.KeyID, custodian, token, reason)
			return 0, err
		}
		entries = append(entries, e)
	}
	release := receipt.Release{
		Index: custodian, Custodian: string(token.SigningKeyID),
		DecisionID: string(token.DecisionID), RequestID: string(token.RequestID), TokenID: string(token.TokenID),
	}

	now := r.clock.Now().UTC()
	until := r.keptUntil(token, pk)
	r.mu.Lock()
	r.expireLocked(now)
	if !now.Before(until) {
		// Checked, and of a decision that is closed by now: not a fault of
		// the share, so nothing goes on record against the custodian.
		r.mu.Unlock()
		return 0, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.HandleKeyReleaseToken: the decision this token's shares were released under is closed by this destination's count (%s after its answer to the handshake; the token gave it %s more): the shares are not taken, and the custodian's next decision brings them again",
				now.Sub(pk.answered).Round(time.Millisecond), time.Duration(token.DecisionOpenMillis)*time.Millisecond), nil)
	}
	// A share released in a turn of the ring is of the move of that turn
	// (ADR 0044, decision 2): not taken in a turn before one a key was
	// assembled here in, nor for a key assembled here in another turn. Its
	// custodian is in a turn this destination is not in; nothing goes on
	// record against it for that.
	if reason := r.notOfThisTurnLocked(turn, kept, entries); reason != "" {
		r.mu.Unlock()
		return 0, shared_errors.Authority(shared_errors.CodeAttestationDenied, "crosscloud.HandleKeyReleaseToken: "+reason, nil)
	}
	// A share under a decision whose share this server gave up at its
	// custodian's asking is not taken (ADR 0044, decision 5): on the
	// statement that said so the custodian released, or may release, to
	// another server. Nothing goes on record against it for that.
	if _, gave := r.gaveUp[gaveUpKey{custodian, release.DecisionID}]; gave {
		r.mu.Unlock()
		return 0, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("crosscloud.HandleKeyReleaseToken: this server gave up custodian %d's share under decision %q at that custodian's asking: no share under that decision is taken", custodian, release.DecisionID), nil)
	}
	// The sharings of each key this token brings, entry by entry: with what
	// is held, no more sharings of a key than a custodian may have here. A
	// token that carries a share of one sharing twice is no token
	// (key_release_token's Validate).
	bringing := map[ids.KeyID][]string{}
	for i, e := range entries {
		reason := r.placeableLocked(e, custodian, bringing[e.keyID])
		if other := r.tokenOfAnotherLocked(e.keyID, custodian, release.TokenID); reason == "" && other != 0 {
			// The receipt names each release by its token, one token to a
			// release (receipt.Validate).
			reason = fmt.Sprintf("the token's ID %q is that of custodian %d's release of the key", release.TokenID, other)
		}
		if reason != "" {
			r.mu.Unlock()
			r.refuse(e.keyID, custodian, token, reason)
			return 0, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
				fmt.Sprintf("crosscloud.HandleKeyReleaseToken: wrapped[%d] (key %q): %s", i, e.keyID, reason), nil)
		}
		bringing[e.keyID] = append(bringing[e.keyID], e.sharing)
	}
	var late []ids.KeyID
	for _, e := range entries {
		a := r.assemblyLocked(e.keyID)
		if a.done != nil {
			// The key is assembled already: the share is checked, and not
			// needed. Its release is named as late, the latest of its
			// custodian, unless that custodian's share gave the key: the
			// receipt binds the restore to this custodian's alarm by it
			// (finding A6-9).
			if !slices.ContainsFunc(a.done.Releases, func(rel receipt.Release) bool { return rel.Index == custodian }) {
				a.cameLate(custodian, release)
				late = append(late, e.keyID)
			}
			continue
		}
		// A custodian has one share of a key for each sharing it has one of:
		// its later release of a sharing takes the place of its earlier one —
		// it was started again, or its earlier decision ran out and this is
		// its next — with the life of the decision it comes under.
		of := a.held[custodian]
		if of == nil {
			of = map[string]*heldShare{}
			a.held[custodian] = of
		}
		if was, has := of[e.sharing]; has {
			zeroize(was.raw)
		}
		of[e.sharing] = &heldShare{sharing: e.sharing, cm: e.cm, raw: append([]byte(nil), e.raw...), release: release, turn: turn, until: until}
		// And one word on a generation: its share takes the place of a
		// refusal of that generation it gave before.
		if live := r.refusals[e.keyID]; live != nil {
			if delete(live, custodian); len(live) == 0 {
				delete(r.refusals, e.keyID)
			}
		}
	}
	r.mu.Unlock()

	if r.onLate != nil {
		for _, kid := range late {
			r.onLate(kid)
		}
	}
	completed := 0
	for _, e := range entries {
		if r.assemble(e.keyID) {
			completed++
		}
	}
	return completed, nil
}

// turnOf holds a token of shares to the ring this destination is of, and
// returns the turn its shares were released in: under a policy that names
// a fleet (Custody.Ring) the token names a turn of that policy's ring,
// under the custodian's signature; under any other policy it names none,
// and nil is returned.
func (r *Receiver) turnOf(token krt.KeyReleaseToken) (*uint64, error) {
	c, ring := r.custody, token.Ring
	refused := func(why string) (*uint64, error) {
		return nil, shared_errors.Authority(shared_errors.CodeAttestationDenied, "crosscloud.HandleKeyReleaseToken: "+why, nil)
	}
	switch {
	case !c.Ring && ring == nil:
		return nil, nil
	case !c.Ring:
		return refused(fmt.Sprintf("the token's shares were released in turn %d of a fleet's ring; the policy this destination stands under names no fleet (ADR 0044)", ring.Turn))
	case ring == nil:
		return refused("this destination is a server of a fleet, and takes a share released in a turn of its policy's ring (ADR 0044); the token names none")
	case ring.PolicySerial != c.PolicySerial || hex.EncodeToString(ring.PolicySHA256) != c.PolicySHA256:
		return refused(fmt.Sprintf("the token's shares were released under policy serial %d (%s); this destination stands under serial %d (%s)",
			ring.PolicySerial, short(hex.EncodeToString(ring.PolicySHA256)), c.PolicySerial, short(c.PolicySHA256)))
	}
	turn := ring.Turn
	return &turn, nil
}

// notOfThisTurnLocked says why shares released in turn are not taken here,
// or nothing: a key was assembled here in a later turn — in this run
// (r.lastTurn), or before it (kept, what the destination's records keep) —
// or a key the token brings a share of was assembled here from the shares
// of another turn. A turn that is none (a policy with no fleet) refuses
// nothing. The caller holds the lock.
func (r *Receiver) notOfThisTurnLocked(turn, kept *uint64, entries []opened) string {
	if turn == nil {
		return ""
	}
	last := r.lastTurn
	if kept != nil && (last == nil || *kept > *last) {
		last = kept
	}
	if last != nil && *turn < *last {
		return fmt.Sprintf("the token's shares were released in turn %d; a key was assembled here in turn %d, and no share of a turn before it is taken (ADR 0044, decision 2)", *turn, *last)
	}
	for _, e := range entries {
		if a := r.assemblies[e.keyID]; a != nil && a.done != nil && a.done.Ring != nil && a.done.Ring.Turn != *turn {
			return fmt.Sprintf("a share of key %q released in turn %d; the key was assembled here from shares released in turn %d, and a share of another turn is no part of that restore", e.keyID, *turn, a.done.Ring.Turn)
		}
	}
	return ""
}

// openShare opens one entry of a token of shares and holds it to what it
// has to be. It returns the share, or the reason it is refused — as the
// record keeps it — and the classified error.
func (r *Receiver) openShare(token krt.KeyReleaseToken, pk *pendingKey, custodian uint32, i int, w krt.WrappedKey) (opened, string, error) {
	refused := func(category func(string, string, error) shared_errors.Error, code, reason string, cause error) (opened, string, error) {
		return opened{}, reason, category(code, fmt.Sprintf("crosscloud.HandleKeyReleaseToken: wrapped[%d] (key %q): %s", i, w.KeyID, reason), cause)
	}
	if w.Purpose != krt.PurposeSealingShare || w.Share == nil {
		return refused(shared_errors.Structural, shared_errors.CodeFieldValueInvalid, "a token of shares carries shares only", nil)
	}
	if !bundle.IsKeyID(string(w.KeyID)) {
		return refused(shared_errors.Structural, shared_errors.CodeFieldValueInvalid, "shares are taken of genome keys, and this is not a genome key's ID", nil)
	}
	if w.Share.Scheme != keyshare.Scheme {
		return refused(shared_errors.Structural, shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("a share of scheme %q; this destination combines shares of %q", w.Share.Scheme, keyshare.Scheme), nil)
	}
	if w.Share.Index != custodian {
		return refused(shared_errors.Integrity, shared_errors.CodeAttestationDenied,
			fmt.Sprintf("names index %d; the shares of the custodian that signed it carry index %d", w.Share.Index, custodian), nil)
	}
	cm := keyshare.Commitments(w.Share.Commitments)
	if err := cm.Validate(); err != nil {
		return refused(shared_errors.Integrity, shared_errors.CodeFieldValueInvalid, "its commitments are not commitments of a sharing", err)
	}
	if cm.Threshold() != r.custody.Threshold {
		return refused(shared_errors.Integrity, shared_errors.CodeAttestationDenied,
			fmt.Sprintf("a sharing with a threshold of %d; the policy's threshold is %d", cm.Threshold(), r.custody.Threshold), nil)
	}
	sharing := cm.ID()
	if !bytes.Equal(w.AAD, shareWrapAAD(token.TokenID, token.DestinationMeasurement, w.KeyID, w.Share.Scheme, w.Share.Index, sharing)) {
		return refused(shared_errors.Integrity, shared_errors.CodeSignatureInvalid, "its additional data is not what this token, this TEE, this key, this index and this sharing give", nil)
	}
	if kms.Suite(w.Suite) != pk.suite {
		return refused(shared_errors.Integrity, shared_errors.CodeAttestationDenied,
			fmt.Sprintf("under KEM suite %q; the handshake's key is under %q", w.Suite, pk.suite), nil)
	}
	raw, err := pk.suite.Unwrap(kms.PurposeCrossCloudShare, w.Ciphertext, pk.priv, w.AAD)
	if err != nil {
		return refused(shared_errors.Integrity, shared_errors.CodeSignatureInvalid, "does not open under the handshake's key as a share", err)
	}
	share, err := keyshare.ParseShare(raw)
	if err == nil && share.Index != custodian {
		err = fmt.Errorf("the share inside has index %d", share.Index)
	}
	if err == nil {
		err = cm.Check(share)
	}
	if err != nil {
		zeroize(raw)
		return refused(shared_errors.Integrity, shared_errors.CodeAttestationDenied, "is not a share of the sharing its token names: "+err.Error(), nil)
	}
	return opened{keyID: w.KeyID, sharing: sharing, cm: cm, raw: raw}, "", nil
}

// placeableLocked says why a checked share has no place here, or "". also
// are the sharings of the same key that the custodian's token brings before
// this share.
func (r *Receiver) placeableLocked(e opened, custodian uint32, also []string) string {
	a, known := r.assemblies[e.keyID]
	if !known {
		if n := r.keysOfLocked(custodian); n >= r.custody.MaxKeys {
			return fmt.Sprintf("custodian %d has shares of %d keys here already; no more are taken from it", custodian, n)
		}
		if !slices.Contains(also, e.sharing) && len(also) >= MaxSharingsPerCustodian {
			return fmt.Sprintf("custodian %d brings shares of %d sharings of this key; no more than %d are taken from one custodian", custodian, len(also)+1, MaxSharingsPerCustodian)
		}
		return ""
	}
	if why, bad := a.failed[e.sharing]; bad {
		return fmt.Sprintf("sharing %s gives no key: %s", short(e.sharing), why)
	}
	if a.done != nil {
		if a.done.Sharing != e.sharing {
			return fmt.Sprintf("is of sharing %s; the key was assembled from sharing %s", short(e.sharing), short(a.done.Sharing))
		}
		// The custodian's share of the sharing the key was assembled from,
		// come again or come late: checked, and not needed.
		return ""
	}
	if !a.touchedBy(custodian) {
		if n := r.keysOfLocked(custodian); n >= r.custody.MaxKeys {
			return fmt.Sprintf("custodian %d has shares of %d keys here already; no more are taken from it", custodian, n)
		}
	}
	// The sharings of this key it has a share of here, with those its token
	// brings: no more than a custodian may have.
	sharings := slices.Clone(also)
	for sharing := range a.held[custodian] {
		if !slices.Contains(sharings, sharing) {
			sharings = append(sharings, sharing)
		}
	}
	if !slices.Contains(sharings, e.sharing) && len(sharings) >= MaxSharingsPerCustodian {
		return fmt.Sprintf("custodian %d has shares of %d sharings of this key here; no more than %d are taken from one custodian", custodian, len(sharings), MaxSharingsPerCustodian)
	}
	return ""
}

// touchedBy reports whether the custodian has a share in a: waiting,
// used, or refused.
func (a *assembly) touchedBy(custodian uint32) bool {
	if _, has := a.held[custodian]; has {
		return true
	}
	for _, ref := range a.refused {
		if ref.Index == custodian {
			return true
		}
	}
	if a.done != nil {
		for _, rel := range a.done.Releases {
			if rel.Index == custodian {
				return true
			}
		}
	}
	return false
}

// keysOfLocked counts the keys the custodian has a share here for:
// waiting, used, or refused.
func (r *Receiver) keysOfLocked(custodian uint32) int {
	n := 0
	for _, a := range r.assemblies {
		if a.touchedBy(custodian) {
			n++
		}
	}
	return n
}

// assemblyLocked returns the assembly of kid, starting one if there is
// none.
func (r *Receiver) assemblyLocked(kid ids.KeyID) *assembly {
	a, ok := r.assemblies[kid]
	if !ok {
		a = &assembly{held: map[uint32]map[string]*heldShare{}, failed: map[string]string{}}
		r.assemblies[kid] = a
		r.assembling = append(r.assembling, kid)
	}
	return a
}

// refuse puts a share that did not pass on record, with the custodian
// that signed its token: on the key's assembly, where the receipt and the
// custody view read it — before the key was assembled, and after it, when
// the receipt is signed again with it. A custodian that already has as
// many keys here as it may is not given another record.
func (r *Receiver) refuse(kid ids.KeyID, custodian uint32, token krt.KeyReleaseToken, reason string) {
	if !bundle.IsKeyID(string(kid)) {
		return
	}
	r.mu.Lock()
	if a, known := r.assemblies[kid]; (!known || !a.touchedBy(custodian)) && r.keysOfLocked(custodian) >= r.custody.MaxKeys {
		r.mu.Unlock()
		return
	}
	a := r.assemblyLocked(kid)
	a.refuseLocked(receipt.RefusedShare{
		Index: custodian, Custodian: string(token.SigningKeyID), TokenID: string(token.TokenID), Reason: oneLine(reason),
	})
	assembled := a.done != nil
	r.mu.Unlock()
	// After the key was assembled its receipt is signed already: it is
	// signed again, naming the refusal, as for a late release. A custodian
	// whose share of another sharing comes after the key was assembled
	// confirms the restore by its own token among the refused (finding
	// A6-9); unnamed there it would have no word, and come again until its
	// decision closed.
	if assembled && r.onLate != nil {
		r.onLate(kid)
	}
}

// refuseLocked puts a refusal on the assembly's record: the latest of each
// custodian takes the place of its earlier one, as a late release does —
// so that its custodian finds its own token there, and what one custodian
// sends again and again grows the record by nothing —, in the order of
// the custodians' indices. A receipt names them so (receipt.MaxRefused).
func (a *assembly) refuseLocked(ref receipt.RefusedShare) {
	at := slices.IndexFunc(a.refused, func(r receipt.RefusedShare) bool { return r.Index == ref.Index })
	if at >= 0 {
		a.refused[at] = ref
		return
	}
	a.refused = append(a.refused, ref)
	slices.SortFunc(a.refused, func(x, y receipt.RefusedShare) int { return cmp.Compare(x.Index, y.Index) })
}

// assemble combines the shares held for kid when as many as the threshold
// are of one sharing, holds the key they give to the tag in its ID,
// registers it and announces the delivery. A sharing whose shares give no
// key, or another key than kid names, is put on record as failed and its
// shares are dropped; the others stay. It reports whether the key was
// assembled by this call.
func (r *Receiver) assemble(kid ids.KeyID) bool {
	r.mu.Lock()
	for {
		a := r.assemblies[kid]
		if a == nil || a.done != nil {
			r.mu.Unlock()
			return false
		}
		// What is expired goes before the shares are chosen: a share whose
		// custodian's decision is closed is no share to combine, and one
		// erased after it was chosen would put its sharing on record as
		// failed, and the honest shares of it refused (finding A8-4).
		r.expireLocked(r.clock.Now().UTC())
		sharing, used := a.ready(r.custody.Threshold)
		if used == nil {
			r.mu.Unlock()
			return false
		}
		// The key of a generation this destination stepped back to is
		// assembled only while the step back stands: while every newer
		// generation it stepped over is still refused by as many custodians
		// as send it back. Shares enough are not enough when one of those
		// refusals has run out since the key was named: the decisions the
		// step back rested on are no longer open together with those the
		// shares came under. What is held of the key is then erased and the
		// name given up, as at a step back: the next handshake names what
		// is to be assembled now, and the custodians, who see that nothing
		// is named, come again.
		over, stands := r.stillSteppedBackLocked(kid)
		if !stands {
			a.dropAll()
			delete(r.assemblies, kid)
			r.assembling = slices.DeleteFunc(r.assembling, func(k ids.KeyID) bool { return k == kid })
			if r.named == kid {
				r.named, r.back = "", nil
			}
			r.mu.Unlock()
			return false
		}
		// The shares are combined, and the key registered, under the lock:
		// there is no moment at which the key is being assembled and a
		// handshake names another, a refusal steps back from it, or a share
		// it is assembled from is erased (finding A8-3). Combining is a few
		// operations of a field; registering, the keystore's own.
		cm := used[0].cm
		raws := make([][]byte, len(used))
		for i, h := range used {
			raws[i] = append([]byte(nil), h.raw...)
		}
		key, err := combine(kid, raws, cm)
		for _, raw := range raws {
			zeroize(raw)
		}
		if err == nil {
			err = r.registerLocked(kid, key)
			zeroize(key)
		}
		if err != nil {
			a.failed[sharing] = oneLine(err.Error())
			a.dropSharing(sharing)
			continue // another sharing may have shares enough
		}
		done := &receipt.Custody{Scheme: keyshare.Scheme, Threshold: r.custody.Threshold, Sharing: sharing}
		for _, h := range used {
			done.Releases = append(done.Releases, h.release)
		}
		// At a server of a fleet the shares are of one turn (ready): the
		// receipt names it, and no share of a turn before it is taken here
		// from now on.
		if turn := used[0].turn; turn != nil {
			done.Ring = &receipt.Ring{PolicySerial: r.custody.PolicySerial, PolicySHA256: r.custody.PolicySHA256, Turn: *turn}
			if r.lastTurn == nil || *turn > *r.lastTurn {
				last := *turn
				r.lastTurn = &last
			}
		}
		// What else is held gave nothing to the key. A share of the same
		// sharing and turn was not needed: its release is named as one that
		// came late is, or its custodian would find no word of its own in the
		// receipt and wait its decision out for a restore that is done. One
		// of another sharing is on record.
		for _, index := range sortedIndices(a.held) {
			for _, other := range sortedSharings(a.held[index]) {
				switch h := a.held[index][other]; {
				case h.sharing != sharing:
					a.refuseLocked(receipt.RefusedShare{
						Index: index, Custodian: h.release.Custodian, TokenID: h.release.TokenID,
						Reason: fmt.Sprintf("is of sharing %s; the key was assembled from sharing %s", short(h.sharing), short(sharing)),
					})
				case !slices.Contains(used, h) && sameTurn(h.turn, used[0].turn):
					a.cameLate(index, h.release)
				}
			}
			a.dropOf(index)
		}
		done.Refused = append([]receipt.RefusedShare(nil), a.refused...)
		done.Late = a.lateReleases()
		// What this destination stepped back from on its way to the key,
		// with the refusals that stood as its shares were combined.
		done.SteppedBack = over
		a.done = done
		// The key is kept while one of the decisions its shares came under
		// is open, and erased when the last closes, whether anything comes
		// for it or not.
		a.until = used[0].until
		for _, h := range used[1:] {
			if h.until.After(a.until) {
				a.until = h.until
			}
		}
		now := r.clock.Now().UTC()
		time.AfterFunc(max(0, a.until.Sub(now)), func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.expireLocked(r.clock.Now().UTC())
		})
		delivery := Delivery{KeyIDs: []ids.KeyID{kid}, At: now, Custody: cloneCustody(done), Until: a.until}
		r.mu.Unlock()

		if r.onDelivery != nil {
			r.onDelivery(delivery)
		}
		return true
	}
}

// sameTurn: two shares were released in one turn of the ring, or neither in
// any.
func sameTurn(one, other *uint64) bool {
	if one == nil || other == nil {
		return one == other
	}
	return *one == *other
}

// cameLate names a release of the key's sharing that did not give the key:
// the latest of its custodian takes the place of its earlier one.
func (a *assembly) cameLate(custodian uint32, release receipt.Release) {
	if a.late == nil {
		a.late = map[uint32]receipt.Release{}
	}
	a.late[custodian] = release
}

// lateReleases are those releases, in the order of their custodians'
// indices, as a receipt names them.
func (a *assembly) lateReleases() []receipt.Release {
	out := make([]receipt.Release, 0, len(a.late))
	for _, index := range slices.Sorted(maps.Keys(a.late)) {
		out = append(out, a.late[index])
	}
	return out
}

// ready returns the sharing that has shares enough, and those shares: as
// many as the threshold, each of another custodian, by the lowest indices.
// A custodian has one share of a sharing here, so the shares of a sharing
// are as many as the custodians that released one. A sharing put on record
// as failed is not looked at again.
//
// At a server of a fleet the shares that give a key are of one turn of the
// ring (ADR 0044, decision 2) — one turn performs one move, and what was
// released in one turn gives no key with what was released in another —:
// the latest turn that has shares enough. A share of a turn before it
// waits for nothing, and goes when its custodian's decision closes.
func (a *assembly) ready(threshold int) (string, []*heldShare) {
	bySharing := map[string][]*heldShare{}
	for _, index := range sortedIndices(a.held) {
		for sharing, h := range a.held[index] {
			bySharing[sharing] = append(bySharing[sharing], h)
		}
	}
	names := make([]string, 0, len(bySharing))
	for name := range bySharing {
		names = append(names, name)
	}
	sort.Strings(names)
	// The latest turn that has shares enough, of whichever sharing: a
	// custodian may hold a share of more than one sharing of a key (ADR
	// 0042, decision 8), and the sharings give the same key. Among sharings
	// whose shares are of one turn — and where no share is of a turn — the
	// first by name, as it was.
	var (
		sharing string
		best    []*heldShare
	)
	for _, name := range names {
		if _, bad := a.failed[name]; bad {
			continue
		}
		of := ofOneTurn(bySharing[name], threshold)
		if of != nil && (best == nil || (of[0].turn != nil && best[0].turn != nil && *of[0].turn > *best[0].turn)) {
			sharing, best = name, of
		}
	}
	return sharing, best
}

// ofOneTurn returns, of the shares of one sharing in the order of their
// custodians' indices, as many as threshold that were released in one turn
// — the latest turn that has that many —, or nil. The shares of a
// destination whose policy names no fleet are of no turn, all of them, and
// count together as they did.
func ofOneTurn(shares []*heldShare, threshold int) []*heldShare {
	var none, best []*heldShare
	byTurn := map[uint64][]*heldShare{}
	for _, h := range shares {
		if h.turn == nil {
			none = append(none, h)
			continue
		}
		byTurn[*h.turn] = append(byTurn[*h.turn], h)
	}
	if len(none) >= threshold {
		return none[:threshold]
	}
	var latest uint64
	for turn, of := range byTurn {
		if len(of) >= threshold && (best == nil || turn > latest) {
			best, latest = of[:threshold], turn
		}
	}
	return best
}

// combine gives the key back from the shares' encodings and holds it to
// the tag in its ID: a key that is not the one kid names is not a key.
func combine(kid ids.KeyID, raws [][]byte, cm keyshare.Commitments) ([]byte, error) {
	shares := make([]keyshare.Share, len(raws))
	// The shares' values are erased once the key is given back (or not):
	// they are held no longer than the combining (finding A8-10).
	defer func() {
		for i := range shares {
			shares[i].Wipe()
		}
	}()
	for i, raw := range raws {
		sh, err := keyshare.ParseShare(raw)
		if err != nil {
			return nil, err
		}
		shares[i] = sh
	}
	key, err := keyshare.Combine(shares, cm)
	if err != nil {
		return nil, err
	}
	if err := bundle.CheckKey(string(kid), key); err != nil {
		zeroize(key)
		return nil, fmt.Errorf("the key its shares give is not the key its ID names: %w", err)
	}
	return key, nil
}

// Refused returns the shares refused for kid so far, with the custodians
// that signed them: what a receipt for kid names beside the releases.
func (r *Receiver) Refused(kid ids.KeyID) []receipt.RefusedShare {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.assemblies[kid]
	if a == nil {
		return nil
	}
	return append([]receipt.RefusedShare(nil), a.refused...)
}

// Late are the releases of a key's sharing that were checked here and not
// needed — they came after the key was assembled from it, or lay here when it
// was, and others gave it —, the latest of each custodian whose share did not
// give the key, in the order of their indices: what a receipt names as late
// (receipt.Custody.Late). None of a key not assembled here.
func (r *Receiver) Late(kid ids.KeyID) []receipt.Release {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.assemblies[kid]
	if a == nil || a.done == nil {
		return nil
	}
	return a.lateReleases()
}

// CustodyView is where the keys a destination takes in shares stand.
type CustodyView struct {
	Threshold int `json:"threshold"`
	// Custodians are those of the set in force: the policy's, or the set a
	// lineage this destination holds shows, by the re-dealing InForce names.
	// LineageRefused is why the lineage that its copy of the outbox keeps is
	// not taken, or one that a machine carried here, for as long as it is so.
	Custodians     []CustodianView `json:"custodians"`
	InForce        string          `json:"in_force,omitempty"`
	LineageRefused string          `json:"lineage_refused,omitempty"`
	// Assembling is the key this destination last said it is assembling,
	// when it names one: none before its first handshake, and none from
	// the moment it steps back from the one it named until its next.
	Assembling string         `json:"assembling,omitempty"`
	Keys       []AssemblyView `json:"keys"`
	// Refused are the generations custodians have refused, the newest
	// first, each with the refusals that stand of it (decision 6).
	Refused []RefusedView `json:"refused,omitempty"`
}

// RefusedView is one generation custodians have refused.
type RefusedView struct {
	KeyID      string `json:"key_id"`
	Generation uint64 `json:"generation"`
	// SteppedBack: so many refusals stand that as many custodians as the
	// threshold can no longer release the generation. This destination
	// names it no more while they stand.
	SteppedBack bool          `json:"stepped_back"`
	Refusals    []RefusalView `json:"refusals"`
}

// RefusalView is one custodian's refusal that stands.
type RefusalView struct {
	receipt.Refusal
	// CountedUntil is when the refusal is counted no more: when the
	// decision it was given under is closed, by this destination's count.
	CountedUntil time.Time `json:"counted_until"`
}

// CustodianView is one custodian the destination takes shares from.
type CustodianView struct {
	Index        uint32 `json:"index"`
	SigningKeyID string `json:"signing_key_id"`
}

// AssemblyView is one key on its way in shares, or assembled.
type AssemblyView struct {
	KeyID string `json:"key_id"`
	// State is "collecting" until the key is assembled, then "assembled".
	State string `json:"state"`
	// Held are the shares waiting for the others; Custody, once the key is
	// assembled, the sharing and the releases that gave it.
	Held    []HeldView       `json:"held,omitempty"`
	Custody *receipt.Custody `json:"custody,omitempty"`
	// Refused are the shares that did not pass; FailedSharings the
	// sharings whose shares gave no key, and why.
	Refused        []receipt.RefusedShare `json:"refused,omitempty"`
	FailedSharings map[string]string      `json:"failed_sharings,omitempty"`
}

// HeldView is a share that passed its checks and waits.
type HeldView struct {
	Index     uint32 `json:"index"`
	Custodian string `json:"custodian"`
	Sharing   string `json:"sharing"`
	TokenID   string `json:"token_id"`
	// Turn is, at a server of a fleet, the turn of the ring the share was
	// released in: a key is assembled from shares of one turn.
	Turn *uint64 `json:"turn,omitempty"`
	// KeptUntil is when the share is erased if the key is not assembled by
	// then: when the decision it was released under is closed, by this
	// destination's count.
	KeptUntil time.Time `json:"kept_until"`
}

// CustodyView returns where the keys this destination takes in shares
// stand; ok is false for a destination of one authority. Nothing in it is
// secret: indices, key IDs, the names of sharings, token IDs.
func (r *Receiver) CustodyView() (view CustodyView, ok bool) {
	if r.custody == nil {
		return CustodyView{}, false
	}
	now := r.clock.Now().UTC()
	r.mu.Lock()
	r.expireLocked(now)
	defer r.mu.Unlock()
	view = CustodyView{Threshold: r.custody.Threshold, Assembling: string(r.named), Keys: []AssemblyView{}}
	if len(r.lineageRefused) > 0 { // of the copy before that of a machine: its name is the empty one
		view.LineageRefused = r.lineageRefused[slices.Min(slices.Collect(maps.Keys(r.lineageRefused)))]
	}
	if n := len(r.lineage); n > 0 {
		view.InForce = r.lineage[n-1]
	}
	for kid, index := range r.inForce {
		view.Custodians = append(view.Custodians, CustodianView{Index: index, SigningKeyID: string(kid)})
	}
	sort.Slice(view.Custodians, func(i, j int) bool { return view.Custodians[i].Index < view.Custodians[j].Index })
	for _, kid := range r.assembling {
		a := r.assemblies[kid]
		v := AssemblyView{KeyID: string(kid), State: "collecting", Refused: append([]receipt.RefusedShare(nil), a.refused...)}
		for _, index := range sortedIndices(a.held) {
			for _, sharing := range sortedSharings(a.held[index]) {
				h := a.held[index][sharing]
				held := HeldView{Index: index, Custodian: h.release.Custodian, Sharing: h.sharing, TokenID: h.release.TokenID, KeptUntil: h.until}
				if h.turn != nil {
					turn := *h.turn
					held.Turn = &turn
				}
				v.Held = append(v.Held, held)
			}
		}
		if a.done != nil {
			v.State, v.Custody = "assembled", cloneCustody(a.done)
			v.Custody.Refused, v.Custody.Late = nil, a.lateReleases() // listed once, beside it; and as they are now
		}
		if len(a.failed) > 0 {
			v.FailedSharings = make(map[string]string, len(a.failed))
			for name, why := range a.failed {
				v.FailedSharings[name] = why
			}
		}
		view.Keys = append(view.Keys, v)
	}
	for kid, live := range r.refusals {
		generation, _ := bundle.GenerationOf(string(kid))
		v := RefusedView{KeyID: string(kid), Generation: generation, SteppedBack: len(live) >= r.custody.sendsBack()}
		for _, index := range sortedKeys(live) {
			v.Refusals = append(v.Refusals, RefusalView{Refusal: live[index].rec, CountedUntil: live[index].until})
		}
		view.Refused = append(view.Refused, v)
	}
	sort.Slice(view.Refused, func(i, j int) bool {
		a, b := view.Refused[i], view.Refused[j]
		return a.Generation > b.Generation || (a.Generation == b.Generation && a.KeyID < b.KeyID)
	})
	return view, true
}

func cloneCustody(c *receipt.Custody) *receipt.Custody {
	out := *c
	if c.Ring != nil {
		ring := *c.Ring
		out.Ring = &ring
	}
	out.Releases = append([]receipt.Release(nil), c.Releases...)
	out.Refused = append([]receipt.RefusedShare(nil), c.Refused...)
	out.SteppedBack = nil
	for _, b := range c.SteppedBack {
		b.Refusals = append([]receipt.Refusal(nil), b.Refusals...)
		out.SteppedBack = append(out.SteppedBack, b)
	}
	return &out
}

func sortedIndices(held map[uint32]map[string]*heldShare) []uint32 { return sortedKeys(held) }

// sortedSharings returns the sharings one custodian has a share of here,
// in order.
func sortedSharings(of map[string]*heldShare) []string {
	out := make([]string, 0, len(of))
	for sharing := range of {
		out = append(out, sharing)
	}
	slices.Sort(out)
	return out
}

// sortedKeys returns the custodians' indices a map is keyed by, in order.
func sortedKeys[V any](m map[uint32]V) []uint32 {
	out := make([]uint32, 0, len(m))
	for index := range m {
		out = append(out, index)
	}
	slices.Sort(out)
	return out
}

// short is the first twelve characters of a sharing's name — the hex of
// a SHA-256 — for a reason a person reads; the whole name is in the token
// and in the receipt.
func short(sharing string) string { return sharing[:12] }

// oneLine fits a reason to what a receipt may carry: one line, bounded.
func oneLine(s string) string { return receipt.Reason(s) }

// shareAADLabel leads the additional data of a wrapped share.
const shareAADLabel = "vault-genome xcc-share-aad v1"

// shareWrapAAD MUST mirror the release side's derivation of a wrapped
// share's additional data (kms.shareWrapAAD): SHA-256 over the label and,
// each behind its length as four bytes, the token ID, the destination's
// measurement, the key ID, the scheme, the share's index as four bytes
// and the sharing's ID. As with canonicalWrapAAD the two are written
// apart on purpose, so that a drift in either shows as a refusal here;
// each is held by its tests to one value that neither computed.
func shareWrapAAD(tokenID ids.DecisionID, destinationMeasurement []byte, keyID ids.KeyID, scheme string, index uint32, sharing string) []byte {
	buf := []byte(shareAADLabel)
	for _, part := range [][]byte{
		[]byte(tokenID), destinationMeasurement, []byte(keyID), []byte(scheme),
		binary.BigEndian.AppendUint32(nil, index), []byte(sharing),
	} {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(part)))
		buf = append(buf, part...)
	}
	h := sha256OfBytes(buf)
	return h[:]
}
