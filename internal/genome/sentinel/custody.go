// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A sentinel that deals to custodians (ADR 0042, decisions 4 and 9) asks
// each of them for its word, deals a custodian's next share to the key
// its newest word offers, and says in every heartbeat what each of them
// holds. A share a custodian could not take cannot be dealt again — the
// key is erased when the generation is sealed — so the sentinel seals the
// state anew, once for a fault.
//
// It deals to the set of custodians in force. That is the one the
// operator's policy names until a custodian is replaced, and nobody signs
// a new policy for a replacement: the set in force is then the one a
// lineage shows — the re-dealings that came to stand since the policy,
// each with the signed records of the members of its new set. A
// custodian's word names the re-dealing its set in force came by. A word
// that names one the sentinel does not know has the sentinel ask that
// custodian how its set came to be, hold the lineage it is given to the
// policy, and — when it shows the set the sentinel deals to carried
// further — keep it in the outbox and deal to the set it shows.

// WordSource asks a custodian for its word at the endpoint the operator's
// policy gives. The bytes are taken as they come: ParseWord holds them to
// the custodian's signature and its chip's report.
type WordSource interface {
	Word(ctx context.Context, endpoint string) ([]byte, error)
}

// LineageSource asks a custodian how the set of custodians in force for it
// came to be — the lineage of its set (ADR 0042, decision 9) — at the
// endpoint the operator's policy gives. The bytes are taken as they come:
// CustodyConfig.SetOf holds them to the policy.
type LineageSource interface {
	Lineage(ctx context.Context, endpoint string) ([]byte, error)
}

// InForce is a set of custodians a lineage shows in force, as
// CustodyConfig.SetOf holds it to the operator's policy: the custodians in
// the order of their places, each as the policy names the machine there,
// and the IDs of the lineage's re-dealings in their order.
type InForce struct {
	Custodians []CustodianConfig
	Redealings []string
}

// MaxLineageBytes bounds a lineage as a sentinel asks for it and keeps it.
const MaxLineageBytes = 16 << 20

// LineageFile is the outbox file of the lineage of the set a sentinel deals
// to under the operator's policy of that serial. A policy names its own
// custodians, so the lineage of one is no lineage under the next.
func LineageFile(policySerial uint64) string {
	return fmt.Sprintf("custody-lineage-%d.json", policySerial)
}

// CustodyConfig names the custodians a sentinel deals every key to, as
// the operator's policy names them, and how it asks for their words.
type CustodyConfig struct {
	// Threshold is how many shares give a key back.
	Threshold int
	// PolicySerial and PolicySHA256 are the operator's policy the
	// sentinel deals by: a custodian's word is taken only under it.
	PolicySerial uint64
	PolicySHA256 string
	// Turn is, under a policy that names a fleet, the turn of the ring this
	// sentinel is the primary's of (ADR 0044, decision 2): every record it
	// writes names it, and a custodian's word is taken only of it. Nil under
	// a policy that names no fleet.
	//
	// From is the turn the policy takes the ring up in, and Began the policy
	// that ring began under. The ring begins with a policy in turn 0, and
	// Began is that policy; the operator's next policy goes on with it in the
	// turn it is in, and there the sentinel goes on in the outbox that holds
	// its chain. In every turn after From the sentinel is on the server the
	// move before went to, and goes on from the generation restored there
	// (Continues).
	Turn  *uint64
	From  uint64
	Began PolicyName
	// Custodians are the custodians in the order of the indices their
	// shares take from 1.
	Custodians []CustodianConfig
	// Ask asks a custodian for its word; several are asked at one time.
	Ask WordSource
	// AskEvery is the time between two askings of one custodian, the
	// sentinel's Interval when zero; AskTimeout bounds one custodian's
	// answer, ten seconds when zero.
	AskEvery   time.Duration
	AskTimeout time.Duration
	// WordsBeforeFirstSeal is how many custodians' words the sentinel must
	// hold before it seals the first generation of its outbox; zero seals
	// at once, each share to its custodian's escrow key of the policy until
	// that custodian answers. A sentinel that goes on after a failover (ADR
	// 0041) waits for as many as the threshold: by then the custodians have
	// moved their shares off the escrow keys of the policy and may have
	// destroyed them, and a generation dealt to those keys would be one
	// nobody can open.
	WordsBeforeFirstSeal int
	// Continues says that this sentinel goes on with the chain after a
	// failover — the standby's own (ADR 0042, decision 11) —: a custodian's
	// word it takes names, as the generation restored (Word.Restored), the
	// one its chain goes on from — the bundle the state was restored from
	// (Config.Parent), as its first record names it. The words beside the
	// shares of its first generation are then words a custodian that
	// released nothing can follow by.
	Continues bool
	// Lineage asks a custodian how its set in force came to be, and SetOf
	// holds what it gives to the operator's policy: the set of custodians
	// the lineage shows in force, and its re-dealings, or why it shows none.
	// With both, the sentinel deals to the set in force that the
	// custodians' words name and a lineage shows (ADR 0042, decision 9);
	// with neither, to Custodians for good. A sentinel that keeps a lineage
	// in its outbox (LineageFile) holds it to SetOf again when it starts —
	// unless it is the lineage its own last heartbeat names, by its digest:
	// that one the sentinel held to the policy when it took it, and SetTaken
	// reads the set it shows with no statement of it held to its maker a
	// second time. Neither asks a chip's maker: a lineage is held to its
	// statements' signatures and to what their reports claim (ADR 0042,
	// "What a later reader cannot check"). Lineage, SetOf and SetTaken: all
	// three, or none.
	Lineage  LineageSource
	SetOf    func(lineage []byte) (InForce, error)
	SetTaken func(lineage []byte) (InForce, error)
	// Operator and OperatorKey are, under a policy that names a fleet, the
	// key the operator signs the policy with and its ID: the operator's stop
	// list a custodian's answer carries is held to them, and to nothing the
	// custodian says (ADR 0045, decision 3). Lease is the policy's lease
	// (rule.lease_seconds): the sentinel goes on only while it holds, from
	// as many custodians as give a key back, a word that answers a heartbeat
	// it wrote no longer ago than that, by its own clock (decision 5). The
	// three under a policy that names a fleet, and under no other.
	Operator    crypto.SuitePublicKey
	OperatorKey string
	Lease       time.Duration
	// Server, for the sentinel of a fleet's ring, is the index of the fleet
	// server it runs on: a custodian's word counts toward the lease only
	// when it names this server the primary of the turn (ADR 0045,
	// decision 5). Zero under a policy that names no fleet.
	Server uint32
}

// LineageDigest names a lineage as a heartbeat names the one its sentinel
// deals by: the hex SHA-256 of its bytes.
func LineageDigest(raw []byte) string { return WordDigest(raw) }

// CustodianConfig is one custodian as the policy names it.
type CustodianConfig struct {
	// Custodian is its signing key ID and Key the key it signs under.
	Custodian string
	Key       crypto.SuitePublicKey
	// Standing is its escrow key in the policy: its shares go to it while
	// the sentinel holds no word of the custodian.
	Standing escrow.PublicKey
	// Endpoint is where it is asked for its word.
	Endpoint string
	// Verifier verifies the report of its TEE, and Measurements (hex) are
	// those the policy pins for it.
	Verifier     tee.Verifier
	Measurements []string
}

const defaultAskTimeout = 10 * time.Second

// How long a custodian's next fault waits once the state was sealed anew
// for a fault of its own: a minute after the first, twice as long after
// each one that follows, a day at the most; and after two days with no
// state sealed anew for it, it is as a custodian that never had a fault. A
// fault is said in a word, and a word costs its custodian nothing: without
// the wait one custodian that says "I hold it" and "I could not take it"
// in turn has the sentinel seal the whole state again at every second
// asking, until the outbox is full.
const (
	MinResealWait = time.Minute
	MaxResealWait = 24 * time.Hour
)

// maxDealtKept bounds the generations whose dealing the sentinel keeps in
// mind to read the custodians' words by: far more than a word may name.
const maxDealtKept = 4 * MaxWordHeld

func (c *CustodyConfig) validate() error {
	standing := make([]escrow.PublicKey, len(c.Custodians))
	for i, m := range c.Custodians {
		standing[i] = m.Standing
	}
	if err := escrow.CheckCustodians(c.Threshold, standing); err != nil {
		return err
	}
	switch {
	case c.PolicySerial == 0 || !hexDigestRE.MatchString(c.PolicySHA256):
		return errors.New("sentinel: the custodians are named by the operator's policy: its serial and its digest required")
	case c.Turn == nil && (c.From != 0 || c.Began != PolicyName{}):
		return errors.New("sentinel: the turn a policy takes a ring up in, and the policy the ring began under, are a fleet's: a sentinel of a policy that names no fleet is given none")
	case c.From > 0 && c.Began.Serial == c.PolicySerial:
		return fmt.Errorf("sentinel: a ring that begins with policy serial %d begins in turn 0, and not in turn %d", c.PolicySerial, c.From)
	case c.Turn != nil && *c.Turn < c.From:
		return fmt.Errorf("sentinel: policy serial %d takes the ring up in turn %d: it has no sentinel for turn %d", c.PolicySerial, c.From, *c.Turn)
	case c.Turn != nil && *c.Turn > c.From && !c.Continues:
		return fmt.Errorf("sentinel: the sentinel of a turn the ring moved into goes on from the generation the move before it restored (ADR 0044, decision 6): turn %d", *c.Turn)
	case c.Turn != nil && *c.Turn == c.From && c.Continues:
		return fmt.Errorf("sentinel: turn %d is where policy serial %d takes the ring up: its sentinel goes on from no generation restored under that policy (ADR 0044, decision 2)", c.From, c.PolicySerial)
	case c.Ask == nil:
		return errors.New("sentinel: a way to ask the custodians for their words required")
	case c.AskEvery < 0 || c.AskTimeout < 0:
		return errors.New("sentinel: the time between two askings and an answer's bound must not be negative")
	case c.WordsBeforeFirstSeal < 0 || c.WordsBeforeFirstSeal > len(c.Custodians):
		return fmt.Errorf("sentinel: the words to hold before the first seal are %d; there are %d custodians", c.WordsBeforeFirstSeal, len(c.Custodians))
	case (c.Lineage == nil) != (c.SetOf == nil) || (c.Lineage == nil) != (c.SetTaken == nil):
		return errors.New("sentinel: a sentinel that is told of a set in force asks a custodian for its lineage, holds it to the policy, and reads again the one it held: all three, or none")
	case c.Turn != nil && (!c.Operator.Suite.Valid() || len(c.Operator.Bytes) == 0 || c.OperatorKey == "" || c.Lease <= 0 || c.Server == 0):
		return errors.New("sentinel: the sentinel of a fleet's ring holds the operator's stop list to the key the policy is signed with, and goes on under the policy's lease while words name its server the primary: the operator's key, its ID, the lease and the server's index required (ADR 0045)")
	case c.Turn == nil && (len(c.Operator.Bytes) != 0 || c.OperatorKey != "" || c.Lease != 0 || c.Server != 0):
		return errors.New("sentinel: the operator's key, the lease and the server's index are a fleet's ring's: a sentinel of a policy that names no fleet is given none")
	}
	seen := make(map[string]bool, len(c.Custodians))
	for i, m := range c.Custodians {
		switch {
		case m.Custodian == "" || len(m.Custodian) > maxWordCustodian || seen[m.Custodian]:
			return fmt.Errorf("sentinel: custodian %d: a signing key ID of its own required", i+1)
		case !m.Key.Suite.Valid() || len(m.Key.Bytes) == 0:
			return fmt.Errorf("sentinel: custodian %d: its signing key required", i+1)
		case m.Endpoint == "":
			return fmt.Errorf("sentinel: custodian %d: the endpoint it is asked at required", i+1)
		case m.Verifier == nil || len(m.Measurements) == 0:
			return fmt.Errorf("sentinel: custodian %d: a verifier for its TEE and the measurements the policy pins for it required", i+1)
		}
		seen[m.Custodian] = true
	}
	if chain := c.chain(); chain != nil {
		return chain.Validate()
	}
	return nil
}

// chain is the chain of the ring the sentinel seals: the turn's, for as long
// as the ring goes round. Nil under a policy that names no fleet.
func (c *CustodyConfig) chain() *RingChain {
	if c.Turn == nil {
		return nil
	}
	return &RingChain{Turn: *c.Turn, Began: c.Began, Policy: PolicyName{Serial: c.PolicySerial, SHA256: c.PolicySHA256}}
}

// goesOn says whether the sentinel is the one a policy takes a ring up with
// that began under a policy before it: it goes on in the outbox that holds the
// chain of the turn, and in no other.
func (c *CustodyConfig) goesOn() bool {
	return c.Turn != nil && *c.Turn == c.From && c.Began.Serial != c.PolicySerial
}

// heldToChain holds a start to the chain the outbox is of, by what a record
// or a heartbeat in it names itself under. The outbox of a turn of the ring
// holds the records of that turn, under whatever policies of the operator's
// the turn stood: its sentinel is the primary's until the genome moves on,
// and when the ring comes back to the server — the same sentinel key, in a
// later turn — the sentinel goes on from the generation restored there, in an
// outbox of its own. So the records and the heartbeats of two turns never
// stand in one chain under one key, and whoever reads the outbox counts each
// by the turn it names. A sentinel of a policy that names no fleet goes on in
// the outbox it has under another policy's records, and is not started in one
// whose records name a turn of its own policy.
func (c *CustodyConfig) heldToChain(outbox string, named *RingTurn) error {
	chain := c.chain()
	switch {
	case chain == nil && (named == nil || named.PolicySerial != c.PolicySerial), chain != nil && chain.Has(named):
		return nil
	case chain == nil:
		return fmt.Errorf("sentinel: %s holds this sentinel's records of turn %d of a ring under policy serial %d, and it is started as the sentinel of no turn under that policy (ADR 0044, decision 2)", outbox, named.Turn, named.PolicySerial)
	case named == nil:
		return fmt.Errorf("sentinel: %s holds this sentinel's records of no turn of a ring, and it is started as the primary's of %s: a turn of the ring has an outbox of its own (ADR 0044, decision 2)", outbox, chain)
	}
	return fmt.Errorf("sentinel: %s holds this sentinel's records of turn %d under policy serial %d (%s), and it is started as the primary's of %s: a turn of the ring has an outbox of its own, and the sentinel of a later turn goes on there from the generation restored (ADR 0044, decision 2)",
		outbox, named.Turn, named.PolicySerial, shortDigest(named.PolicySHA256), chain)
}

// check is what the word of custodian m, in place i of the set (i from 0),
// is held to.
func (s *Sentinel) check(i int, m CustodianConfig) WordCheck {
	c := s.cfg.Custody
	return WordCheck{
		PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Turn: c.Turn, Sentinel: s.id,
		Custodian: m.Custodian, Index: uint32(i + 1), Key: m.Key, Suite: m.Standing.Suite(),
		Verifier: m.Verifier, Measurements: m.Measurements, Restored: s.restored,
	}
}

// heldWord is the newest word the sentinel holds of one custodian. sum
// names its bytes as the heartbeat names them (WordDigest).
type heldWord struct {
	ok   bool
	raw  []byte
	sum  string
	word Word
	next escrow.PublicKey
	// refused is why the last answer of the custodian was not taken; it is
	// logged when it changes.
	refused string
	// lineageGiven says that the custodian gave a lineage when it was asked
	// for one under this word, and that the lineage was judged: taken, or
	// refused for what asking again cannot change. It is not asked again
	// until it says another word (learn). lineageAgain is the moment before
	// which it is not asked again for the lineage of the re-dealing this word
	// names, whatever word names it: under a ring a custodian says its word
	// anew for every heartbeat.
	lineageGiven bool
	lineageAgain time.Time
}

// LineageAgainAfter is how long a custodian that gave a lineage is not
// asked for it again, while the re-dealing its word names is the same: one
// that was refused, under a word it said again since; and one that could not
// be judged — it held, and the outbox could not be written —, which says
// nothing of the lineage. The wait keeps a lineage of sixteen megabytes from
// being fetched and held at every asking.
const LineageAgainAfter = time.Minute

// dealing is one generation dealt under custody, as words name it.
type dealing struct {
	keyID   string
	sharing string
}

// custodyState is what a sentinel knows of its custodians.
type custodyState struct {
	mu sync.Mutex
	// asking is held, place by place, while the machine there is asked for
	// its word (askPlace): two askings of one place at once run one after the
	// other, and those of two places beside each other, so that a machine that
	// is gone, or whose chip's maker is slow to answer for it, keeps no
	// other's word from the sentinel.
	asking []sync.Mutex
	// holding is held from the check of a word's key against those of the
	// other custodians until the word is held (take): of two words that offer
	// one key one is taken.
	holding sync.Mutex
	// learning is held while the sentinel asks how its set came to be (learn).
	// Only that changes the set it deals to, so a lineage it takes carries
	// further the one held when it takes it.
	learning sync.Mutex
	// set are the custodians the sentinel deals to, in the order of their
	// places: those CustodyConfig names, until a lineage shows another set
	// in force; lineage are the IDs of that lineage's re-dealings, none
	// until then. refused is why the last lineage a custodian gave was not
	// taken, by custodian: logged when it changes.
	set     []CustodianConfig
	lineage []string
	// lineageSum names the lineage those re-dealings are of, by the digest
	// of its bytes as the outbox holds them: none while the set is the
	// policy's own.
	lineageSum string
	refused    map[string]string
	words      []heldWord
	dealt      map[uint64]dealing
	// asked says, place by place, that the machine there was asked for its
	// word since the sentinel started, answered or not. A sentinel that
	// continues a chain seals nothing before each was (awaitsAsking).
	asked []bool
	// unasked says, place by place, that a machine came into the set in force
	// there (inForceNow) and has not been asked since; unaskedSaid, that the
	// log has said what waits for it. The state is not sealed anew for the
	// set before (maybeResealForTheSet).
	unasked     []bool
	unaskedSaid bool
	// resealed is, for each custodian, the generation sealed anew for a
	// fault of its own: until it holds that generation or a later one, a
	// further fault of that custodian seals nothing.
	resealed []*uint64
	// anewAt is when the state was last sealed anew for a fault of each
	// custodian, and anewWait how long its next fault waits from then
	// (MinResealWait, MaxResealWait); waitSaid, that the log has said that
	// it waits. They are of this run of the sentinel: started again, it
	// answers each custodian's next fault at once.
	anewAt   []time.Time
	anewWait []time.Duration
	waitSaid []bool
}

// waits is how long the next fault of custodian i still waits at now. The
// caller holds the lock.
func (st *custodyState) waits(i int, now time.Time) time.Duration {
	if st.anewAt[i].IsZero() {
		return 0
	}
	since := now.Sub(st.anewAt[i])
	if since >= 2*MaxResealWait {
		st.anewAt[i], st.anewWait[i] = time.Time{}, 0
		return 0
	}
	return max(0, st.anewWait[i]-since)
}

// sealedAnewFor notes that the state was sealed anew at now, as generation
// g, for a fault of custodian i: its next fault waits, and twice as long
// as the one before. The caller holds the lock.
func (st *custodyState) sealedAnewFor(i int, g uint64, now time.Time) {
	st.resealed[i] = &g
	st.anewAt[i], st.waitSaid[i] = now, false
	st.anewWait[i] = min(max(2*st.anewWait[i], MinResealWait), MaxResealWait)
}

// loadCustody reads back what the outbox holds of the custodians: the
// lineage of the set in force under this policy; the dealings of the
// chain; and the newest word of each custodian of that set. A word in the
// outbox that no longer verifies — another policy, a key that changed, the
// machine that was in its place before — is left aside and said. A lineage
// of this policy that does not hold is an error: the set it showed is the
// one the sentinel deals to, and it does not go back to the policy's own
// on its own.
//
// was is the sentinel's last heartbeat in that outbox, under its own
// signature, when there is one. The lineage it names, by its digest, is
// the one the sentinel held to the policy when it took it: the lineage of
// the outbox that is those bytes is read for the set it shows
// (CustodyConfig.SetTaken), and any other is held to the policy as one a
// custodian gives (SetOf). The word it names in a place, by its digest, is
// a word the sentinel took, and one of the outbox that is those bytes is
// held as it was taken — to the policy, to the custodian the set has in
// that place and to its signature, and not to its chip's maker again
// (WordCheck.Taken). Any other word of the outbox is held to all of it,
// as one that comes from a custodian is. Nothing else of the heartbeat is
// asked: a word named for another machine, or under another policy, is
// refused as that machine's or that policy's whoever names it, and a
// lineage read again is held to this policy re-dealing by re-dealing.
func (s *Sentinel) loadCustody(chain []SealRecord, was *Heartbeat) error {
	c := s.cfg.Custody
	n := len(c.Custodians)
	st := &custodyState{set: c.Custodians, refused: map[string]string{}, words: make([]heldWord, n), dealt: map[uint64]dealing{}, resealed: make([]*uint64, n),
		asking: make([]sync.Mutex, n), asked: make([]bool, n), unasked: make([]bool, n),
		anewAt: make([]time.Time, n), anewWait: make([]time.Duration, n), waitSaid: make([]bool, n)}
	raw, err := readLineage(s.cfg.Outbox, LineageFile(c.PolicySerial))
	switch {
	case errors.Is(err, ErrAbsent):
	case err != nil:
		return fmt.Errorf("sentinel: the lineage of the custodians' set in %s: %w", s.cfg.Outbox, err)
	case c.SetOf == nil:
		return fmt.Errorf("sentinel: %s holds the lineage of the custodians' set under policy serial %d, and this sentinel was given no way to hold it to the policy", s.cfg.Outbox, c.PolicySerial)
	default:
		// The lineage its own last heartbeat names is the one the sentinel
		// held to the policy when it took it: it is read for the set it
		// shows, and none of its statements is held a second time. Any
		// other is held as one a custodian gives.
		sum, hold := LineageDigest(raw), c.SetOf
		if was != nil && was.Custody != nil && was.Custody.LineageSHA256 == sum {
			hold = c.SetTaken
		}
		in, err := hold(raw)
		if err == nil && len(in.Custodians) != len(c.Custodians) {
			err = fmt.Errorf("sentinel: it shows a set of %d custodians; the policy names %d", len(in.Custodians), len(c.Custodians))
		}
		if err != nil {
			return fmt.Errorf("sentinel: the lineage of the custodians' set in %s does not hold: %w", s.cfg.Outbox, err)
		}
		st.set, st.lineage, st.lineageSum = in.Custodians, in.Redealings, sum
	}
	if err := s.notAnEarlierSet(st.lineage, chain, was); err != nil {
		return err
	}
	for _, rec := range chain {
		if rec.Custody != nil {
			st.dealt[rec.Generation] = dealing{keyID: rec.KeyID, sharing: rec.Custody.Commitments.ID()}
		}
	}
	s.custody = st
	s.pruneDealt()
	// What the last heartbeat names, place by place.
	var named []Holder
	if was != nil && was.Custody != nil {
		named = was.Custody.Holders
	}
	for i, m := range st.set {
		name := WordFile(uint32(i + 1))
		raw, err := readRecord(s.cfg.Outbox, name)
		if errors.Is(err, ErrAbsent) {
			continue
		}
		var (
			w    Word
			next escrow.PublicKey
		)
		if err == nil {
			check := s.check(i, m)
			if i < len(named) {
				check.Taken = named[i].WordSHA256
			}
			w, next, err = ParseWord(raw, check)
		}
		if err == nil {
			err = s.clashes(i, next)
		}
		if err != nil {
			s.log.Warn("a custodian's word in the outbox is not taken up", slog.String("file", name), slog.String("err", err.Error()))
			continue
		}
		st.words[i] = heldWord{ok: true, raw: raw, sum: WordDigest(raw), word: w, next: next}
	}
	return nil
}

// notAnEarlierSet holds the lineage a sentinel goes by at a start to what
// it said of its set last, under its own signature: the re-dealing its
// last heartbeat names, and the one the record of its newest generation
// names, under this policy — each names its policy by its digest —, are
// re-dealings of that lineage. A set changes
// by a re-dealing that comes to stand and never back, so a lineage that
// does not show one of them — none in the outbox, or an earlier one put in
// its place — would have the sentinel deal to a set it had left: the
// custodians the policy names, the machine that was replaced among them.
func (s *Sentinel) notAnEarlierSet(lineage []string, chain []SealRecord, was *Heartbeat) error {
	c := s.cfg.Custody
	type naming struct{ by, redealing string }
	var named []naming
	if was != nil && was.Custody != nil && was.Custody.PolicySHA256 == c.PolicySHA256 && was.Custody.InForce != "" {
		named = append(named, naming{"its last heartbeat names", was.Custody.InForce})
	}
	if n := len(chain); n > 0 {
		if of := chain[n-1].Custody; of != nil && of.PolicySHA256 == c.PolicySHA256 && of.InForce != "" {
			named = append(named, naming{fmt.Sprintf("the record of generation %d names", chain[n-1].Generation), of.InForce})
		}
	}
	for _, n := range named {
		if slices.Contains(lineage, n.redealing) {
			continue
		}
		holds := fmt.Sprintf("the lineage in %s shows %d re-dealings and not that one", s.cfg.Outbox, len(lineage))
		if len(lineage) == 0 {
			holds = fmt.Sprintf("%s holds no lineage under policy serial %d", s.cfg.Outbox, c.PolicySerial)
		}
		return fmt.Errorf("sentinel: %s the re-dealing %s, by which the set this sentinel dealt to came to be in force, and %s: it does not go back to an earlier set by itself. Put the lineage back as a custodian of that set gives it (%s)",
			n.by, n.redealing, holds, LineageFile(c.PolicySerial))
	}
	return nil
}

// pruneDealt forgets the dealings no word can name any more.
func (s *Sentinel) pruneDealt() {
	st := s.custody
	if s.last == nil || len(st.dealt) <= maxDealtKept {
		return
	}
	for g := range st.dealt {
		if g+maxDealtKept <= s.last.Generation {
			delete(st.dealt, g)
		}
	}
}

// clashes refuses a key custodian i offers that is another custodian's:
// its escrow key in the policy, or the key its newest word offers. Two
// shares of one sharing to one key would be one holder with two shares.
// It also refuses a custodian's own escrow key offered again as the key
// of its next share: the word is there to move the shares off that key.
// The custodians are those of the set in force; the caller holds the lock,
// or has the state to itself.
func (s *Sentinel) clashes(i int, next escrow.PublicKey) error {
	for j, m := range s.custody.set {
		switch {
		case next.Equal(m.Standing) && j == i:
			return fmt.Errorf("sentinel: custodian %d's word offers its escrow key of the policy as the key of its next share", i+1)
		case next.Equal(m.Standing), j != i && s.custody.words[j].ok && next.Equal(s.custody.words[j].next):
			return fmt.Errorf("sentinel: custodian %d's word offers a key that is custodian %d's", i+1, j+1)
		}
	}
	return nil
}

// askPlace asks the machine in place i of the set in force (i from 0) for
// its word, and takes one that verifies and is newer than the one the
// sentinel holds: it is written to the outbox first, so a restart finds it.
// A custodian that does not answer, or whose answer is not taken, changes
// nothing: its next share goes where the last would have.
func (s *Sentinel) askPlace(ctx context.Context, i int) {
	c, st := s.cfg.Custody, s.custody
	st.asking[i].Lock()
	defer st.asking[i].Unlock()
	if ctx.Err() != nil {
		return
	}
	st.mu.Lock()
	m := st.set[i]
	st.mu.Unlock()
	actx, cancel := context.WithTimeout(ctx, c.askTimeout())
	raw, err := c.Ask.Word(actx, m.Endpoint)
	cancel()
	if ctx.Err() != nil {
		return
	}
	s.take(i, m, raw, err)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.has(i, m) {
		st.asked[i], st.unasked[i] = true, false
	}
}

// askTimeout is how long one custodian's answer is waited for.
func (c *CustodyConfig) askTimeout() time.Duration {
	if c.AskTimeout == 0 {
		return defaultAskTimeout
	}
	return c.AskTimeout
}

// has says whether m is the machine in place i of the set in force: an
// answer of the one that was there before a lineage put another in its place
// is no word of the one there now. The caller holds the lock.
func (st *custodyState) has(i int, m CustodianConfig) bool { return st.set[i].Custodian == m.Custodian }

// take holds the answer of custodian m, in place i of the set in force, to
// what a word must be and takes it.
//
// The word is held to its custodian's signature and to the report of its
// chip under no lock: the heartbeat and every seal read what the sentinel
// holds of its custodians (holders, recipients), and a report is verified
// for as long as the chip's maker takes to answer. Whoever holds one
// custodian's signing key can name a chip whose certificates are slow to
// come, and the heartbeat every custodian watches does not wait on that.
// It runs inside the asking of its place (askPlace), and nothing else
// changes what is held of that place but a lineage that puts another machine
// there: what it read of this custodian before the report was verified is
// what is held when it has been, or the word is nobody's in the set by then.
func (s *Sentinel) take(i int, m CustodianConfig, raw []byte, err error) {
	st := s.custody
	st.mu.Lock()
	held := st.words[i]
	if err == nil && bytes.Equal(raw, held.raw) && held.ok {
		st.words[i].refused = ""
		st.mu.Unlock()
		return
	}
	st.mu.Unlock()
	var (
		w    Word
		next escrow.PublicKey
	)
	if err == nil && len(raw) > escrow.MaxWordBytes {
		err = fmt.Errorf("sentinel: an answer of %d bytes; a word is at most %d", len(raw), escrow.MaxWordBytes)
	}
	if err == nil && s.ring != nil {
		// Under a fleet an answer brings the operator's stop list, taken or
		// not as the word is, and may be the custodian's word of a later turn
		// of the ring: what moves this sentinel off it, and no word it deals
		// by (ADR 0045, decisions 3 and 6).
		s.stopIn(raw, i+1)
		var later bool
		if later, err = s.laterWord(i, m, raw); later && err == nil {
			st.mu.Lock()
			st.words[i].refused = ""
			st.mu.Unlock()
			return
		}
	}
	if err == nil {
		w, next, err = ParseWord(raw, s.check(i, m))
	}
	if err == nil && held.ok && w.Seq <= held.word.Seq {
		err = fmt.Errorf("sentinel: custodian %d's word has sequence number %d; the sentinel holds its word %d", i+1, w.Seq, held.word.Seq)
	}
	st.holding.Lock()
	defer st.holding.Unlock()
	st.mu.Lock()
	there := st.has(i, m)
	if there && err == nil {
		err = s.clashes(i, next)
	}
	st.mu.Unlock()
	if !there {
		return
	}
	if err == nil {
		// Into the outbox first, so that a restart finds it; a disk's time
		// is no more the heartbeat's to wait for than a chip's maker's.
		err = writeAtomic(s.cfg.Outbox, WordFile(uint32(i+1)), raw, false)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err != nil {
		if reason := shared_errors.Unported(err.Error()); reason != st.words[i].refused {
			st.words[i].refused = reason
			s.log.Warn("a custodian's word was not taken", slog.Int("custodian", i+1), slog.String("err", reason))
		}
		return
	}
	now := heldWord{ok: true, raw: raw, sum: WordDigest(raw), word: w, next: next}
	if was := st.words[i]; was.ok && was.word.InForce == w.InForce {
		now.lineageAgain = was.lineageAgain
	}
	st.words[i] = now
	said := s.log.Info
	if held.ok && held.next.Equal(next) {
		// Said again, as it is under a ring for every heartbeat.
		said = s.log.Debug
	}
	said("a custodian's word taken", slog.Int("custodian", i+1), slog.Uint64("seq", w.Seq), slog.String("next_key", escrow.KeyTag(next)))
}

// learn asks how the set in force came to be, when the word of a custodian
// the sentinel holds names a re-dealing that is not of the lineage it deals
// by: it asks that custodian for its lineage (CustodyConfig.Lineage), holds
// what it is given to the policy (SetOf), and takes it when it shows the
// set the sentinel deals to carried further — its re-dealings begin with
// those of the lineage held, and are more. The lineage goes into the outbox
// first, so that a restart and whoever copies the outbox find it; then the
// sentinel deals to the set it shows. A place whose machine changed has
// that machine's word dropped: its shares go to the escrow key the policy
// names for the machine now there, until that machine gives its word.
//
// The custodians are asked one after another, until one gives a lineage
// that is taken. What is not taken is said, once for a reason. A custodian
// that is behind — its word names a re-dealing of the lineage held, or
// none — is asked nothing; nor is one that gave a lineage under the word
// the sentinel holds of it, until it says another, and no sooner than
// LineageAgainAfter where that names the same re-dealing: what it gives is
// fetched and judged once for a word, however large and however often the
// sentinel asks. One that did not answer is asked again at the next asking;
// one whose lineage could not be judged — it held, and the outbox could not
// be written — after LineageAgainAfter.
//
// It is one at a time, and nothing else changes the lineage the sentinel
// holds and the set it deals to. The words are asked for beside it: a word
// that came meanwhile and names another re-dealing is not taken for the one
// the lineage was given under.
func (s *Sentinel) learn(ctx context.Context) {
	c, st := s.cfg.Custody, s.custody
	if c.Lineage == nil {
		return
	}
	st.learning.Lock()
	defer st.learning.Unlock()
	type unknown struct {
		place                          int
		custodian, endpoint, redealing string
	}
	now := s.now()
	st.mu.Lock()
	var ask []unknown
	for i, w := range st.words {
		if w.ok && !w.lineageGiven && !now.Before(w.lineageAgain) && w.word.InForce != "" && !slices.Contains(st.lineage, w.word.InForce) {
			ask = append(ask, unknown{place: i, custodian: st.set[i].Custodian, endpoint: st.set[i].Endpoint, redealing: w.word.InForce})
		}
	}
	held := st.lineage
	st.mu.Unlock()
	for _, u := range ask {
		actx, cancel := context.WithTimeout(ctx, c.askTimeout())
		raw, err := c.Lineage.Lineage(actx, u.endpoint)
		cancel()
		if ctx.Err() != nil {
			return
		}
		answered := err == nil
		var in InForce
		if err == nil && len(raw) > MaxLineageBytes {
			err = fmt.Errorf("sentinel: a lineage of %d bytes; one is at most %d", len(raw), MaxLineageBytes)
		}
		if err == nil {
			in, err = c.SetOf(raw)
		}
		switch {
		case err != nil:
		case len(in.Custodians) != len(st.words):
			err = fmt.Errorf("sentinel: it shows a set of %d custodians; this sentinel deals to %d", len(in.Custodians), len(st.words))
		case len(in.Redealings) <= len(held) || !slices.Equal(in.Redealings[:len(held)], held):
			err = errors.New("sentinel: it does not carry further the lineage of the set this sentinel deals to")
		}
		// What a custodian gave is judged once for a word: taken, or
		// refused for good. Holding it asks no chip's maker (ADR 0042, "What
		// a later reader cannot check"), and every refusal is the lineage's
		// own; an answer that holds and that the outbox could not keep was
		// not judged, and is asked for again, and not at once.
		unjudged := false
		if err == nil {
			err = writeAtomic(s.cfg.Outbox, LineageFile(c.PolicySerial), raw, false)
			unjudged = err != nil
		}
		if answered {
			st.mu.Lock()
			if w := &st.words[u.place]; w.word.InForce == u.redealing {
				w.lineageGiven, w.lineageAgain = !unjudged, s.now().Add(LineageAgainAfter)
			}
			st.mu.Unlock()
		}
		if err != nil {
			st.mu.Lock()
			if reason := shared_errors.Unported(err.Error()); st.refused[u.custodian] != reason {
				st.refused[u.custodian] = reason
				s.log.Warn("a custodian's lineage was not taken", slog.String("custodian", u.custodian), slog.String("err", reason))
			}
			st.mu.Unlock()
			continue
		}
		s.inForceNow(in, LineageDigest(raw))
		return
	}
}

// inForceNow has the sentinel deal to the set a lineage shows in force from
// now on. A place whose machine changed starts over: no word of the machine
// there is held, it is to be asked, and no fault of the one before it counts.
func (s *Sentinel) inForceNow(in InForce, lineage string) {
	st := s.custody
	st.holding.Lock()
	defer st.holding.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	var changed []int
	for i, m := range in.Custodians {
		if st.set[i].Custodian != m.Custodian {
			st.words[i], st.unasked[i], st.resealed[i] = heldWord{}, true, nil
			st.anewAt[i], st.anewWait[i], st.waitSaid[i] = time.Time{}, 0, false
			changed = append(changed, i)
			if r := s.ring; r != nil {
				r.mu.Lock()
				r.moved[i] = RingPlace{}
				r.mu.Unlock()
			}
		}
	}
	st.set, st.lineage, st.lineageSum = in.Custodians, in.Redealings, lineage
	if len(changed) > 0 {
		st.unaskedSaid = false
	}
	s.log.Info("the sentinel deals to the set of custodians a lineage shows in force",
		slog.Int("redealings", len(in.Redealings)), slog.String("by", st.by()), slog.Any("places_changed", indices(changed)))
}

// askLoop asks the custodians for their words until ctx ends, each of them
// beside the others and AskEvery after it was asked last, or as soon as it
// has answered where that takes longer; and, beside them all, how the set
// came to be.
func (s *Sentinel) askLoop(ctx context.Context) {
	every := s.cfg.Custody.AskEvery
	if every == 0 {
		every = s.cfg.Interval
	}
	var asking sync.WaitGroup
	keep := func(ask func()) {
		asking.Go(func() {
			ticker := time.NewTicker(every)
			defer ticker.Stop()
			for {
				ask()
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		})
	}
	for i := range s.custody.asking {
		keep(func() { s.askPlace(ctx, i) })
	}
	keep(func() { s.learn(ctx) })
	asking.Wait()
}

// WordsHeld is how many of its custodians the sentinel holds a word of
// that it took: each held to its checks (WordCheck) — for a sentinel that
// goes on after a failover, a word that names the generation restored,
// and under a policy that names a fleet, one of the sentinel's turn that
// answers a heartbeat it wrote within the lease (ADR 0045, decision 5). It
// is what the ring's hand waits for before it starts the model on a fleet
// server: the words of as many custodians as give a key back, each naming
// that restore (decision 1). Zero for a sentinel that has no custodians.
func (s *Sentinel) WordsHeld() int {
	switch {
	case s.custody == nil:
		return 0
	case s.ring != nil:
		return s.fresh(s.now())
	}
	return s.wordsHeld()
}

// wordsHeld is how many custodians the sentinel holds a word of.
func (s *Sentinel) wordsHeld() int {
	st := s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for _, w := range st.words {
		if w.ok {
			n++
		}
	}
	return n
}

// awaitsAsking reports whether a sentinel that continues a chain is still
// to ask its custodians for the first time since it started, and says so
// once. Until that asking has ended — each custodian asked once, answered
// or not — it seals nothing: a word a custodian said while the sentinel was
// down, or one whose file is gone from the outbox, is taken before a share
// is dealt, so that the share goes to the key of its custodian's newest
// word and not to one the custodian has left. A custodian that does not
// answer delays the first seal by no more than an answer's bound. A state
// sealed anew for a fault waits with it: the sentinel takes the state it
// finds for the one it last sealed only at the seal this lets through
// (maybeReseal).
func (s *Sentinel) awaitsAsking() bool {
	if s.cfg.Custody == nil || !s.continues {
		return false
	}
	st := s.custody
	st.mu.Lock()
	asked := !slices.Contains(st.asked, false)
	st.mu.Unlock()
	if asked {
		return false
	}
	if !s.saidAsking {
		s.saidAsking = true
		s.log.Info("nothing is sealed yet: the sentinel was started again, and asks its custodians once before it deals a share, so that every share goes to the key of its custodian's newest word")
	}
	return true
}

// awaitsWords reports whether the first generation of this outbox is still
// to wait for the custodians' words (CustodyConfig.WordsBeforeFirstSeal),
// and says so once.
func (s *Sentinel) awaitsWords() bool {
	c := s.cfg.Custody
	if c == nil || c.WordsBeforeFirstSeal == 0 || s.last != nil {
		return false
	}
	held := s.wordsHeld()
	if held >= c.WordsBeforeFirstSeal {
		return false
	}
	if !s.saidAwaiting {
		s.saidAwaiting = true
		s.log.Info("no generation is sealed yet: the sentinel waits for the custodians' words, so that every share goes to a key its custodian holds",
			slog.Int("words_needed", c.WordsBeforeFirstSeal), slog.Int("words_held", held))
	}
	return true
}

// awaitsRest reports whether the sentinel of a turn of the ring, heard by as
// many custodians as give a key back, still waits for the words of the
// others before it seals the first generation of the turn. A custodian gives
// its word of the turn when it has confirmed the restore, each at its own
// pace; and the share of one whose word is not there goes to its escrow key
// in the policy, which it may have destroyed in a turn before. They are
// waited for no longer than a quarter of the lease from when the sentinel was
// heard: one of them may be gone, with the server the move was from.
func (s *Sentinel) awaitsRest() bool {
	r := s.ring
	if r == nil || s.last != nil || s.cfg.Custody.WordsBeforeFirstSeal == 0 || s.wordsHeld() == len(s.custody.words) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return s.now().Before(r.heardAt.Add(s.cfg.Custody.Lease / 4))
}

// recipients is where the shares of the next generation go — for each
// custodian of the set in force the key its newest word offers, with that
// word, or its escrow key in the policy while the sentinel holds no word
// of it —, the machines of that set in their places, by their signing key
// IDs, and the re-dealing that set came by, which the record of the
// generation names (Custody.Custodians, Custody.InForce). They are read
// together: the set the record names is the one the shares went to.
func (s *Sentinel) recipients() ([]escrow.Recipient, []string, string) {
	st := s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	to, machines := make([]escrow.Recipient, len(st.words)), make([]string, len(st.set))
	for i, w := range st.words {
		to[i] = escrow.Recipient{Key: st.set[i].Standing}
		if w.ok {
			to[i] = escrow.Recipient{Key: w.next, Word: w.raw}
		}
	}
	for i, m := range st.set {
		machines[i] = m.Custodian
	}
	return to, machines, st.by()
}

// by is the re-dealing the set the sentinel deals to came by: the last of
// the lineage it deals by, none while that is the policy's own set. The
// caller holds the lock.
func (st *custodyState) by() string {
	if n := len(st.lineage); n > 0 {
		return st.lineage[n-1]
	}
	return ""
}

// dealtUnder remembers a generation dealt to the custodians.
func (s *Sentinel) dealtUnder(rec SealRecord) {
	st := s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	st.dealt[rec.Generation] = dealing{keyID: rec.KeyID, sharing: rec.Custody.Commitments.ID()}
	s.pruneDealt()
}

// holders is what the heartbeat says of the custodians of the set in
// force: for each, the newest generation of this sentinel's that its word
// holds — the same key and the same sharing as the sentinel dealt — and
// the newest it reports a fault on; and the re-dealing the set came by. A
// share a re-dealing made is no sharing this sentinel dealt, and the
// heartbeat says nothing of it.
func (s *Sentinel) holders() *HeartbeatCustody {
	c, st := s.cfg.Custody, s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	out := &HeartbeatCustody{PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, InForce: st.by(), LineageSHA256: st.lineageSum, Holders: make([]Holder, len(st.set))}
	if c.Turn != nil {
		turn := *c.Turn
		out.Turn = &turn
	}
	for i, m := range st.set {
		h := Holder{Index: uint32(i + 1), Custodian: m.Custodian}
		if w := st.words[i]; w.ok {
			h.Word, h.WordSHA256 = w.word.Seq, w.sum
			if g, ok := st.heldBy(i); ok {
				h.Held = &g
			}
			for _, f := range w.word.Faults {
				if d, ok := st.dealt[f.Generation]; ok && d.keyID == f.KeyID && (h.Fault == nil || f.Generation > h.Fault.Generation) {
					h.Fault = &HolderFault{Generation: f.Generation, Reason: f.Reason}
				}
			}
		}
		out.Holders[i] = h
	}
	return out
}

// heldBy is the newest generation of this sentinel's that custodian i's
// word holds. The caller holds the lock.
func (st *custodyState) heldBy(i int) (uint64, bool) {
	held := st.words[i].word.Held
	for j := len(held) - 1; j >= 0; j-- {
		if d, ok := st.dealt[held[j].Generation]; ok && d == (dealing{keyID: held[j].KeyID, sharing: held[j].Sharing}) {
			return held[j].Generation, true
		}
	}
	return 0, false
}

// faultedOnNewest returns the custodians whose word reports that they
// could not take their share of the newest generation, and for whose
// fault the state is to be sealed anew at now: those not already answered
// with a generation they have yet to hold, and not within the wait that
// follows a state sealed anew for a fault of their own (MinResealWait). A
// fault that waits is said in the log, once for a wait; the heartbeat
// names it all the while.
func (s *Sentinel) faultedOnNewest(now time.Time) []int {
	st := s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	var faulted []int
	for i, w := range st.words {
		if g, ok := st.heldBy(i); ok && st.resealed[i] != nil && g >= *st.resealed[i] {
			st.resealed[i] = nil
		}
		if !w.ok || st.resealed[i] != nil {
			continue
		}
		if _, ok := w.word.FaultOn(s.last.Generation, s.last.KeyID); !ok {
			continue
		}
		if wait := st.waits(i, now); wait > 0 {
			if !st.waitSaid[i] {
				st.waitSaid[i] = true
				s.log.Warn("a custodian's fault waits: the state was sealed anew for a fault of its own not long ago, and is not sealed again for it yet",
					slog.Int("custodian", i+1), slog.Uint64("generation", s.last.Generation), slog.String("for", wait.Round(time.Second).String()))
			}
			continue
		}
		faulted = append(faulted, i)
	}
	return faulted
}

// maybeReseal seals the state anew when a custodian could not take its
// share of the newest generation and the state has not changed since: the
// key of that generation is erased and its share cannot be dealt again,
// so the next generation, of the same state, carries a new one. It does
// so once for a fault; a state that is changing is sealed by maybeSeal,
// and that generation serves as well. And it does so no more often for
// one custodian than its faults are far apart (faultedOnNewest): the
// first is answered at once.
func (s *Sentinel) maybeReseal() {
	if s.cfg.Custody == nil || s.last == nil || s.last.Custody == nil {
		return
	}
	at := s.now()
	faulted := s.faultedOnNewest(at)
	if len(faulted) == 0 {
		return
	}
	fp, err := s.cfg.Source.Fingerprint()
	if err != nil || fp != s.sealedFP {
		return
	}
	was := s.last.Generation
	if err := s.seal(fp, true); err != nil {
		s.log.Warn("sealing anew after a custodian's fault failed; will try again", slog.String("err", err.Error()))
		return
	}
	now := s.last.Generation
	st := s.custody
	st.mu.Lock()
	for _, i := range faulted {
		st.sealedAnewFor(i, now, at)
	}
	st.mu.Unlock()
	s.log.Warn("a custodian could not take its share: the state is sealed anew", slog.Uint64("faulted_generation", was), slog.Uint64("generation", now), slog.Any("custodians", indices(faulted)))
}

// maybeResealForTheSet seals the state anew for the set the sentinel deals
// to, once that is another set than its newest generation was dealt to —
// the set a re-dealing left (inForceNow), or, under the operator's next
// policy, a set whose machines are not, place by place, those the record
// names (ADR 0042, decision 4) — and the state has not changed since: a
// state that changed is sealed by maybeSeal, to the set in force.
// The newest generation, dealt to the set before, may be held by fewer
// machines of one sharing than the threshold now — one still being dealt
// anew when a dealer of it was lost — and the state it holds would wait for
// the next change to be dealt to the set in force (finding A3-4). Sealed
// anew, it is held by that set, the machine that came in among them. Once
// for a set: the generation it seals is dealt to the set in force.
//
// It waits until each machine that came into the set has been asked once
// (unasked), answered or not, as a sentinel started again does before it
// seals (awaitsAsking): the share of a machine that answered goes to the
// key its word offers, not to its escrow key in the policy, which a word
// is there to move the shares off. The state the set before holds waits
// no more than an asking for that. Started again, it seals nothing anew
// before its first asking either: the state it finds is taken for the one
// it last sealed only at the seal that asking lets through (awaitsAsking,
// maybeSeal), as for a fault (maybeReseal).
func (s *Sentinel) maybeResealForTheSet() {
	if s.cfg.Custody == nil || s.last == nil || s.last.Custody == nil {
		return
	}
	st := s.custody
	st.mu.Lock()
	by, set, unasked, said := st.by(), st.set, slices.Contains(st.unasked, true), st.unaskedSaid
	if unasked {
		st.unaskedSaid = true
	}
	st.mu.Unlock()
	if c, last := s.cfg.Custody, s.last.Custody; last.PolicySerial == c.PolicySerial && last.PolicySHA256 == c.PolicySHA256 {
		// Under the policy it was dealt under a record names its set by the
		// re-dealing that set came by.
		if last.InForce == by {
			return
		}
	} else if namesTheMachinesOf(last, set) {
		// A record of the policy before names a set of that policy; one with
		// the machines of the set in force in their places holds the state
		// for it.
		return
	}
	fp, err := s.cfg.Source.Fingerprint()
	if err != nil || fp != s.sealedFP {
		return
	}
	if unasked {
		if !said {
			s.log.Info("the state waits to be sealed anew for the set the sentinel deals to now: a machine came into it, and the sentinel asks that set once first, so that the share of a machine that answers goes to the key its word offers",
				slog.Uint64("dealt_to_the_set_before", s.last.Generation), slog.String("by", by))
		}
		return
	}
	was := s.last.Generation
	if err := s.seal(fp, true); err != nil {
		s.log.Warn("sealing anew for the set a re-dealing left failed; will try again", slog.String("err", err.Error()))
		return
	}
	s.log.Info("the state is sealed anew for the set the sentinel deals to now", slog.Uint64("dealt_to_the_set_before", was),
		slog.Uint64("generation", s.last.Generation), slog.String("by", by))
}

// namesTheMachinesOf says whether the set a record's shares were dealt to
// has, place by place, the machines of set, by their signing key IDs. A
// record names its custodians in the order of their places (validate).
func namesTheMachinesOf(c *Custody, set []CustodianConfig) bool {
	if len(c.Custodians) != len(set) {
		return false
	}
	for i, m := range c.Custodians {
		if m.Custodian != set[i].Custodian {
			return false
		}
	}
	return true
}

func indices(zeroBased []int) []int {
	out := make([]int, len(zeroBased))
	for i, v := range zeroBased {
		out[i] = v + 1
	}
	return out
}
