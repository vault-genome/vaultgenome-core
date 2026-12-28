// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package kept keeps, where a restart finds it, what a machine holds of
// the re-dealings it takes part in (ADR 0042, decision 8).
//
// The store is a directory of this machine alone, with a directory in it
// for each re-dealing, named by the re-dealing's ID. Three kinds of things
// are in one.
//
// The keys the machine offered. A member makes a key for each dealer's
// sub-share of each generation, and one for the dealer's opening, which
// seals nothing — one key for an envelope (finding A1-5): an accusation,
// which gives a key up, opens one envelope —, and keeps the private half
// sealed to its TEE for as long as that dealer may deal by it: until the
// re-dealing is over for this machine, or the key is given up in an
// accusation. Then the key is destroyed, and a record of its public half
// stays.
//
// What was said, as it came: the dealings — its own and the other
// dealers' —, the acceptances, the records that the re-dealing is in
// force, the accusations. A statement is kept before anything follows
// from it, and the machine's own before it leaves.
//
// What is secret and the machine's own: the sub-shares it dealt itself,
// which are in no envelope, and its shares of the new sharings — sealed to
// its TEE as its keys are, and a share only when it checks against the
// commitments it is kept with.
//
// The store holds the rule that a custodian deals its share of a
// generation once in a re-dealing: a dealing of its own that names a
// generation an earlier one of the same place named is refused here,
// whoever asks. What was begun and not finished — a destruction, a dealing
// whose statement was never written — is finished or undone when the
// re-dealing is opened again.
//
// Destruction is of a file, as in sharekeys (WipeIn): the record of the
// destruction is written first, then the file is moved out of its name,
// and overwritten and removed there. A record written is a destruction:
// what it names opens nothing from then on, whatever is left of its file,
// and opening the re-dealing again finishes the wipe. A copy of the disk
// taken before still holds the file; the directory is to be kept on
// storage that is neither snapshotted nor backed up.
package kept

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// The schemas of what the store writes of its own.
const (
	// SpentSchema names the record an offered key leaves when it is
	// destroyed.
	SpentSchema = "vault-genome/spent-offer-key/v1"
	// OwnSchema names the file of the sub-shares a dealer dealt itself.
	OwnSchema = "vault-genome/kept-own-sub-shares/v1"
	// ShareSchema names the file of a share of a new sharing, and
	// GoneSchema the record it leaves when it is destroyed.
	ShareSchema = "vault-genome/kept-share/v1"
	GoneSchema  = "vault-genome/destroyed-kept-share/v1"
	// FaultSchema names the file of a fault this machine found of a
	// dealing, kept until all that follows it is done (Fault).
	FaultSchema = "vault-genome/pending-fault/v1"
)

// Why an offered key was destroyed.
const (
	// WhyJoined: the dealing that carries its offer is joined by an
	// acceptance of this machine's — the sub-share of its generation into
	// the machine's share of it; an opening, which seals nothing, into the
	// acceptance of the openings —, and the dealer deals by it no more.
	WhyJoined = "joined"
	// WhyGivenUp: it was given up in an accusation.
	WhyGivenUp = "given up"
	// WhyOver: the re-dealing is over for this machine, and nothing dealt
	// to the key is joined into a share of its own — none came, or none
	// was joined before another re-dealing of the set stood for it.
	WhyOver = "over"
)

// MaxOffersOf bounds the keys this machine holds offered to one dealer in
// one re-dealing: one for each envelope that dealer deals it there — its
// opening, and each generation it deals, of statement.MaxGenerations at
// the most (MaxDealingsOf). A key is made for each envelope a dealer asks
// one for (finding A1-5), and none past what a dealer deals by: a dealer
// that asks for more is not what the protocol has in that place, and has
// a member make and keep no key for it.
const MaxOffersOf = 1 + statement.MaxGenerations

// MaxSpentKept bounds the records of destroyed offer keys kept for one
// dealer in one re-dealing: the keys of every generation that dealer may
// deal, and of its opening, twice over. A record holds nothing secret; the
// machine's audit log has every destruction for good.
const MaxSpentKept = 2 * MaxOffersOf

const (
	redealingFile = "redealing.json"
	maxSmallBytes = 64 << 10
)

var (
	idRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	tagRE    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	saidRE   = regexp.MustCompile(`^(dealing|refused|acceptance|in-force|accusation)-([0-9]{3})-([0-9a-f]{64})\.json$`)
	spentRE  = regexp.MustCompile(`^offer-([0-9]{3})-([0-9a-f]{16})\.spent\.json$`)
	ownRE    = regexp.MustCompile(`^own-([0-9a-f]{64})\.json$`)
	shareRE  = regexp.MustCompile(`^share-([0-9]{20})-([0-9a-f]{16})\.json$`)
	goneRE   = regexp.MustCompile(`^share-([0-9]{20})-([0-9a-f]{16})\.destroyed\.json$`)
	faultRE  = regexp.MustCompile(`^fault-([0-9]{3})-([0-9a-f]{64})\.json$`)
	whyKnown = map[string]bool{WhyJoined: true, WhyGivenUp: true, WhyOver: true}
)

// What the store has none of, or has no more.
var (
	// ErrNotOffered: this machine offered that dealer no such key in this
	// re-dealing — or one it destroyed so long ago that the record is no
	// longer kept (MaxSpentKept). ErrSpent: it did, and has destroyed it;
	// and of an envelope whose key it destroyed, it makes no other.
	ErrNotOffered = errors.New("kept: this machine offered no such key")
	ErrSpent      = errors.New("kept: this machine destroyed the key it offered")
	// ErrMostOffered: as many keys are held offered to a dealer as it deals
	// envelopes in one re-dealing (MaxOffersOf), and none is made past them.
	ErrMostOffered = errors.New("kept: a dealer is offered no more keys than it deals envelopes")
	// ErrDealtBefore: a dealing of this machine's place in this re-dealing
	// names the generation already.
	ErrDealtBefore = errors.New("kept: this machine has dealt its share of that generation in this re-dealing")
	// ErrNoShare: no share of that key is kept in this re-dealing.
	// ErrShareDestroyed: one was, and is destroyed.
	ErrNoShare        = errors.New("kept: no share of that key in this re-dealing")
	ErrShareDestroyed = errors.New("kept: the share of that key in this re-dealing is destroyed")
)

// Kind is the kind of a statement kept as it came.
type Kind string

// The kinds of statements a re-dealing's directory holds. A dealing is
// kept as one of two: Dealing when the machine took it — every sub-share
// for it opened and checked, or the dealing is its own —, Refused when the
// machine keeps it as what shows a fault, or as what it accused. What a
// dealing came to is then on the disk with it, and a restart does not ask
// again.
const (
	Dealing    Kind = "dealing"
	Refused    Kind = "refused"
	Acceptance Kind = "acceptance"
	InForce    Kind = "in-force"
	Accusation Kind = "accusation"
)

// The most statements of a kind that one machine makes in one re-dealing.
// A dealer opens the re-dealing once and deals its share of each
// generation once, of statement.MaxGenerations at the most: a second
// opening, or a second dealing of a generation, shows it wrong. A member
// accepts the openings once, and once each set of dealings that deal one
// generation at the least; and it records once of each acceptance it
// signed that it is in force.
const (
	MaxDealingsOf    = 1 + statement.MaxGenerations
	MaxAcceptancesOf = 1 + statement.MaxGenerations
)

// ErrMost says that the store keeps of one machine, of one kind, as many
// statements as a machine makes of that kind in one re-dealing (Kind.Most),
// and keeps no more of it. Each is kept under its maker's signature, so
// only that machine fills its own count; one that sends more is not what
// the protocol has in that place, and what it sends past the count is
// neither kept nor acted on.
var ErrMost = errors.New("kept: as many statements of that kind are kept of that machine as a machine makes in one re-dealing")

// Most is the most statements of the kind the store keeps of one maker in
// a re-dealing whose new set has that many members: the dealings of a
// dealer that this machine took, and as many that it did not; the
// acceptances of a member, and its records that something is in force; and
// of an accuser, an accusation of each dealing of each other member. Zero
// for a kind that is not kept.
func (k Kind) Most(members int) int {
	switch k {
	case Dealing, Refused:
		return MaxDealingsOf
	case Acceptance, InForce:
		return MaxAcceptancesOf
	case Accusation:
		return max(members-1, 0) * MaxDealingsOf
	}
	return 0
}

// Limit is the most bytes a statement of the kind is kept with — and so
// the most anybody reads of one —: zero for a kind that is not kept.
func (k Kind) Limit() int {
	switch k {
	case Dealing, Refused, Acceptance:
		return statement.MaxDealingBytes
	case InForce, Accusation:
		return statement.MaxBytes
	}
	return 0
}

// Statement is one statement as it came, with the place of its maker and
// its digest.
type Statement struct {
	Kind   Kind
	Place  uint32
	Digest string
	Raw    []byte
}

// Store is what one machine keeps of its re-dealings.
type Store struct {
	dir     string
	sealing sharekeys.Sealing
	mu      sync.Mutex
}

// Open opens the store in dir, making the directory when there is none.
func Open(dir string, sealing sharekeys.Sealing) (*Store, error) {
	switch {
	case dir == "":
		return nil, errors.New("kept: the directory of the re-dealings required")
	case sealing.Sealer == nil || sealing.Provider == "" || sealing.Measurement.IsZero():
		return nil, errors.New("kept: the host's TEE required: its sealer, its provider and its measurement")
	}
	if err := private(dir); err != nil {
		return nil, err
	}
	return &Store{dir: dir, sealing: sealing}, nil
}

// private makes dir when there is none and refuses one other users can
// open.
func private(dir string) error {
	err := os.MkdirAll(dir, 0o700)
	var info os.FileInfo
	if err == nil {
		info, err = os.Stat(dir)
	}
	if err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("kept: %s is open to other users (mode %04o); chmod 700 it", dir, perm)
	}
	return nil
}

// Redealings returns the re-dealings the store holds anything of, in the
// order of their IDs.
func (s *Store) Redealings() ([]statement.Redealing, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	var out []statement.Redealing
	for _, e := range entries {
		if !e.IsDir() || !idRE.MatchString(e.Name()) {
			continue
		}
		raw, err := readIn(filepath.Join(s.dir, e.Name()), redealingFile, maxSmallBytes)
		if errors.Is(err, fs.ErrNotExist) {
			// Its directory was made and nothing was written in it.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("kept: %w", err)
		}
		var r statement.Redealing
		if err := strict(raw, &r); err != nil {
			return nil, fmt.Errorf("kept: the re-dealing in %s: %w", e.Name(), err)
		}
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("kept: the re-dealing in %s: %w", e.Name(), err)
		}
		if r.ID() != e.Name() {
			return nil, fmt.Errorf("kept: the directory %s holds another re-dealing than its name says", e.Name())
		}
		out = append(out, r)
	}
	return out, nil
}

// lineageFile is where a store keeps the lineage its machine was shown, and
// MaxLineageBytes bounds it: the re-dealings by which a set came to be, each
// with the acceptances of its openings and the records that it stands.
const (
	lineageFile     = "lineage.json"
	MaxLineageBytes = 16 << 20
)

// PutLineage keeps the lineage the machine was shown, as it came, in place
// of the one it kept before.
//
// A machine that comes into a set is shown how that set came to be, and
// holds what it is shown to the operator's policy (replace.Named). It is
// asked for it in its turn — by the sentinel, by the standby, by the next
// machine that comes in — and when the custodians that were there from the
// first are gone, nobody else has the beginning of it. So it keeps it where
// a restart finds it. The caller has held it to the policy, and keeps none
// that shows less than the one kept.
func (s *Store) PutLineage(raw []byte) error {
	if len(raw) == 0 || len(raw) > MaxLineageBytes {
		return fmt.Errorf("kept: a lineage of %d bytes; one is 1 to %d", len(raw), MaxLineageBytes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := sharekeys.WriteFile(s.dir, lineageFile, raw, false); err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	return nil
}

// Lineage returns the lineage the store keeps, as it was shown: none when
// the machine was shown none. Whoever is given it holds it to the policy
// again: nothing is taken on the store's word.
func (s *Store) Lineage() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := readIn(s.dir, lineageFile, MaxLineageBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	return raw, nil
}

// Redealing is what the machine keeps of one re-dealing.
type Redealing struct {
	s   *Store
	r   statement.Redealing
	id  string
	dir string
}

// Of opens what the store keeps of a re-dealing, making its directory when
// the machine has kept nothing of it yet. What was begun there and not
// finished is finished or undone first.
func (s *Store) Of(r statement.Redealing) (*Redealing, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	body, err := crypto.CanonicalJSON(r)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := &Redealing{s: s, r: r, id: r.ID(), dir: filepath.Join(s.dir, r.ID())}
	if err := private(k.dir); err != nil {
		return nil, err
	}
	have, err := readIn(k.dir, redealingFile, maxSmallBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		err = sharekeys.WriteFile(k.dir, redealingFile, body, true)
	case err == nil && !bytes.Equal(have, body):
		err = fmt.Errorf("the directory %s holds another re-dealing than its name says", k.id)
	}
	if err == nil {
		err = k.finish()
	}
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	return k, nil
}

// Redealing returns the re-dealing this is kept of.
func (k *Redealing) Redealing() statement.Redealing { return k.r }

// finish finishes what a restart interrupted: the destruction of an
// offered key, or of a share, whose record is written and whose file is
// still there; every destruction that stopped after its file was moved
// out of its name (sharekeys.FinishWipes); and it wipes the sub-shares of
// a dealing whose statement was never written — that dealing never left
// this machine.
func (k *Redealing) finish() error {
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	dealt := map[string]bool{}
	for name := range names {
		if m := saidRE.FindStringSubmatch(name); m != nil && Kind(m[1]) == Dealing {
			dealt[m[3]] = true
		}
	}
	for name := range names {
		switch {
		case spentRE.MatchString(name):
			m := spentRE.FindStringSubmatch(name)
			dealer, _ := strconv.ParseUint(m[1], 10, 32)
			live, _, err := k.liveFile(uint32(dealer), m[2])
			if err != nil {
				return err
			}
			if live != "" {
				if err := sharekeys.WipeIn(k.dir, live); err != nil {
					return fmt.Errorf("finish the destruction of the key offered dealer %s: %w", m[1], err)
				}
			}
		case goneRE.MatchString(name):
			m := goneRE.FindStringSubmatch(name)
			if err := sharekeys.WipeIn(k.dir, "share-"+m[1]+"-"+m[2]+".json"); err != nil {
				return fmt.Errorf("finish the destruction of a share: %w", err)
			}
		case ownRE.MatchString(name):
			if m := ownRE.FindStringSubmatch(name); !dealt[m[1]] {
				if err := sharekeys.WipeIn(k.dir, name); err != nil {
					return fmt.Errorf("undo a dealing that never left: %w", err)
				}
			}
		}
	}
	return sharekeys.FinishWipes(k.dir)
}

// liveTag is the tag of the key in an offered key's file; empty when there
// is no file.
func liveTag(dir, name string) (string, error) {
	raw, err := readIn(dir, name, maxSmallBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	sealed, err := escrow.ParseSealed(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	pub, err := sealed.PublicKey()
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return escrow.KeyTag(pub), nil
}

func checkPlace(what string, place uint32) error {
	if place < 1 || place > keyshare.MaxShares {
		return fmt.Errorf("kept: %s in place %d; a place is 1 to %d", what, place, keyshare.MaxShares)
	}
	return nil
}

// offerFile is the file of the key offered the dealer in a place for the
// generation of keyID, or, for none, for its opening.
func offerFile(dealer uint32, keyID string) string {
	if keyID == "" {
		return fmt.Sprintf("offer-%03d.json", dealer)
	}
	return fmt.Sprintf("offer-%03d-%s.json", dealer, keyID)
}

var offerFileRE = regexp.MustCompile(`^offer-([0-9]{3})(?:-(genome-[0-9a-f]{12}-g[0-9]+-[0-9a-f]{12}))?\.json$`)

// checkKeyID holds what a key is offered for: the generation of a genome
// key's ID, or none — the opening.
func checkKeyID(keyID string) error {
	if keyID != "" && !bundle.IsKeyID(keyID) {
		return fmt.Errorf("kept: a key is offered for the generation of a genome key, or for an opening; %q is neither", keyID)
	}
	return nil
}

// envelopeOf names what a key is offered for: the generation of keyID, or
// a dealer's opening.
func envelopeOf(keyID string) string {
	if keyID == "" {
		return "its opening"
	}
	return keyID
}

// offeredFor names a key offered the dealer in a place: for the generation
// of keyID, or for its opening.
func offeredFor(dealer uint32, keyID string) string {
	if keyID == "" {
		return fmt.Sprintf("the key offered dealer %d for its opening", dealer)
	}
	return fmt.Sprintf("the key offered dealer %d for %s", dealer, keyID)
}

// liveFile is the name of the file of a key this machine holds offered
// the dealer in a place whose tag is tag, and the key ID it is for; none
// when it holds no such key.
func (k *Redealing) liveFile(dealer uint32, tag string) (string, string, error) {
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return "", "", err
	}
	// Every file of the dealer's keys is read, the one of the tag or not: a
	// file that is not a key's stops the machine whatever the order of the
	// names, and it does not go on as if it held nothing there.
	var name, keyID string
	for _, e := range entries {
		m := offerFileRE.FindStringSubmatch(e.Name())
		if m == nil || m[1] != fmt.Sprintf("%03d", dealer) {
			continue
		}
		live, err := liveTag(k.dir, e.Name())
		if err != nil {
			return "", "", err
		}
		if live == tag {
			name, keyID = e.Name(), m[2]
		}
	}
	return name, keyID, nil
}

// LiveOffer is a key this machine still holds offered to a dealer: for the
// generation of KeyID, or, for none, for its opening.
type LiveOffer struct {
	Dealer uint32
	KeyID  string
	Tag    string
}

// LiveOffers are the keys this machine still holds offered to the dealers
// of this re-dealing, in the order of their places.
func (k *Redealing) LiveOffers() ([]LiveOffer, error) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	return k.liveOffers()
}

func (k *Redealing) liveOffers() ([]LiveOffer, error) {
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	var out []LiveOffer
	for _, e := range entries {
		m := offerFileRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		dealer, _ := strconv.ParseUint(m[1], 10, 32)
		tag, err := liveTag(k.dir, e.Name())
		if err != nil {
			return nil, fmt.Errorf("kept: %w", err)
		}
		if tag == "" {
			continue
		}
		switch spent, err := k.isSpent(uint32(dealer), tag); {
		case err != nil:
			return nil, fmt.Errorf("kept: %w", err)
		case !spent:
			out = append(out, LiveOffer{Dealer: uint32(dealer), KeyID: m[2], Tag: tag})
		}
	}
	return out, nil
}

func spentFile(dealer uint32, tag string) string {
	return fmt.Sprintf("offer-%03d-%s.spent.json", dealer, tag)
}

// isSpent reports whether the record of the destruction of the key a tag
// names, offered the dealer, is written: the key is destroyed from then
// on, its file wiped or not (as in sharekeys, finding A1-4).
func (k *Redealing) isSpent(dealer uint32, tag string) (bool, error) {
	return existsIn(k.dir, spentFile(dealer, tag))
}

// existsIn says whether dir/name is there, for a plain name only, as
// readIn.
func existsIn(dir, name string) (bool, error) {
	if name == "." || !filepath.IsLocal(name) || strings.ContainsAny(name, `/\`) {
		return false, notAName(name)
	}
	switch _, err := os.Lstat(filepath.Join(dir, name)); {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// Offer returns the public half of the key this machine offers the dealer
// in a place for its sub-share of the generation of keyID in this
// re-dealing — for none, for its opening: the one it holds, or, when it
// holds none, one it makes now under suite, seals to its TEE, proves to
// open here, and writes before it returns. The caller names it in its
// offer. A key is for one envelope: one generation's key is never
// another's, and an envelope has one key — of one whose key it destroyed
// it makes none again, and says ErrSpent, for as long as the record of
// the destruction is kept (MaxSpentKept). With MaxOffersOf keys held for
// the dealer already, it makes none, and says ErrMostOffered.
func (k *Redealing) Offer(dealer uint32, keyID string, suite kms.Suite) (escrow.PublicKey, error) {
	if err := checkPlace("a dealer", dealer); err != nil {
		return escrow.PublicKey{}, err
	}
	if err := checkKeyID(keyID); err != nil {
		return escrow.PublicKey{}, err
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	what := offeredFor(dealer, keyID)
	name := offerFile(dealer, keyID)
	raw, err := readIn(k.dir, name, maxSmallBytes)
	if err == nil {
		sealed, err := escrow.ParseSealed(raw)
		if err != nil {
			return escrow.PublicKey{}, fmt.Errorf("kept: %s: %w", what, err)
		}
		pub, err := sealed.PublicKey()
		if err != nil {
			return escrow.PublicKey{}, fmt.Errorf("kept: %s: %w", what, err)
		}
		if !pub.Suite().SameFamily(suite) {
			return escrow.PublicKey{}, fmt.Errorf("kept: %s is under KEM suite %q; one under %q is asked for", what, pub.Suite(), suite)
		}
		return pub, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return escrow.PublicKey{}, fmt.Errorf("kept: %w", err)
	}
	spent, err := k.spent(dealer)
	if err != nil {
		return escrow.PublicKey{}, fmt.Errorf("kept: %w", err)
	}
	for _, s := range spent {
		if s.KeyID == keyID {
			return escrow.PublicKey{}, fmt.Errorf("%w: %s was %s, and an envelope has one key", ErrSpent, what, s.Key)
		}
	}
	live, err := k.liveOffers()
	if err != nil {
		return escrow.PublicKey{}, err
	}
	held := 0
	for _, l := range live {
		if l.Dealer == dealer {
			held++
		}
	}
	if held >= MaxOffersOf {
		return escrow.PublicKey{}, fmt.Errorf("%w: %d keys are held offered dealer %d here, one for each envelope a dealer deals by in one re-dealing — its opening, and %d generations at the most —: none is made for %s", ErrMostOffered, held, dealer, statement.MaxGenerations, envelopeOf(keyID))
	}
	priv, err := escrow.GenerateKey(suite)
	if err != nil {
		return escrow.PublicKey{}, fmt.Errorf("kept: make a key to offer: %w", err)
	}
	defer priv.Clear()
	sealed, err := escrow.SealKey(priv, k.s.sealing.Sealer, k.s.sealing.Provider, k.s.sealing.Measurement)
	if err != nil {
		return escrow.PublicKey{}, fmt.Errorf("kept: %w", err)
	}
	opened, err := sealed.Open(k.s.sealing.Sealer, k.s.sealing.Provider, k.s.sealing.Measurement)
	if err != nil {
		return escrow.PublicKey{}, fmt.Errorf("kept: the sealed key does not open on this host: %w", err)
	}
	opened.Clear()
	body, err := sealed.Marshal()
	if err == nil {
		err = sharekeys.WriteFile(k.dir, offerFile(dealer, keyID), body, true)
	}
	if err != nil {
		return escrow.PublicKey{}, fmt.Errorf("kept: %w", err)
	}
	return priv.PublicKey(), nil
}

// Offered opens the private half of the key this machine offered the
// dealer in a place for the generation of keyID — for none, for its
// opening —, which tag names. The caller clears it when it is done.
// ErrSpent for a key it destroyed; ErrNotOffered for one it never offered
// that dealer here for that generation.
func (k *Redealing) Offered(dealer uint32, keyID, tag string) (*escrow.PrivateKey, error) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	return k.offered(dealer, keyID, tag)
}

func (k *Redealing) offered(dealer uint32, keyID, tag string) (*escrow.PrivateKey, error) {
	// The tag and the key ID come out of a dealing: a key's tag and a
	// genome key's ID, or they name nothing here.
	if !tagRE.MatchString(tag) {
		return nil, fmt.Errorf("%w: %q is no key's tag", ErrNotOffered, tag)
	}
	if err := checkKeyID(keyID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotOffered, err)
	}
	name := offerFile(dealer, keyID)
	live, err := liveTag(k.dir, name)
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	spent, err := k.isSpent(dealer, tag)
	switch {
	case err != nil:
		return nil, fmt.Errorf("kept: %w", err)
	case spent:
		// Its record is written: whatever is left of its file opens nothing.
		return nil, fmt.Errorf("%w: %s, %s", ErrSpent, tag, offeredFor(dealer, keyID))
	case live != tag:
		return nil, fmt.Errorf("%w: %s, as %s", ErrNotOffered, tag, offeredFor(dealer, keyID))
	}
	raw, err := readIn(k.dir, name, maxSmallBytes)
	var sealed escrow.SealedKey
	if err == nil {
		sealed, err = escrow.ParseSealed(raw)
	}
	var priv *escrow.PrivateKey
	if err == nil {
		priv, err = sealed.Open(k.s.sealing.Sealer, k.s.sealing.Provider, k.s.sealing.Measurement)
	}
	if err != nil {
		return nil, fmt.Errorf("kept: %s (%s): %w", offeredFor(dealer, keyID), tag, err)
	}
	// What opened is the private half of the public key the file carries
	// (escrow.SealedKey.Open), and that key's tag is the one asked for.
	return priv, nil
}

// Spent is the record a destroyed offer key leaves: everything about it
// that was never secret, and why it was destroyed.
type Spent struct {
	Schema       string    `json:"schema"`
	Redealing    string    `json:"redealing"`
	Dealer       uint32    `json:"dealer"`
	KeyID        string    `json:"key_id,omitempty"`
	Key          string    `json:"key"`
	Suite        string    `json:"suite"`
	PublicKeyPEM string    `json:"public_key_pem"`
	Why          string    `json:"why"`
	At           time.Time `json:"at"`
}

// Spend destroys the key this machine offered the dealer in a place that
// tag names, whatever generation it is for: the record of its public half
// is written first, then the key's file is wiped (sharekeys.WipeIn).
// Spending a key already spent changes nothing of its record, and
// finishes the wipe of its file when that was stopped. No other key is
// offered that dealer for that envelope after it (Offer).
func (k *Redealing) Spend(dealer uint32, tag, why string, at time.Time) error {
	switch {
	case !whyKnown[why]:
		return fmt.Errorf("kept: a key is destroyed because it is %q, %q or %q; not %q", WhyJoined, WhyGivenUp, WhyOver, why)
	case at.IsZero():
		return errors.New("kept: a destruction says when")
	case !tagRE.MatchString(tag):
		return fmt.Errorf("%w: %q is no key's tag", ErrNotOffered, tag)
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	name, keyID, err := k.liveFile(dealer, tag)
	if err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	spent, err := k.isSpent(dealer, tag)
	switch {
	case err != nil:
		return fmt.Errorf("kept: %w", err)
	case spent && name != "":
		// Spent, and its file still there: the wipe is finished, and the
		// record says what it said.
		if err := sharekeys.WipeIn(k.dir, name); err != nil {
			return fmt.Errorf("kept: finish the destruction of %s: %w", offeredFor(dealer, keyID), err)
		}
		return nil
	case spent:
		return nil
	case name == "":
		return fmt.Errorf("%w: %s, to dealer %d", ErrNotOffered, tag, dealer)
	}
	raw, err := readIn(k.dir, name, maxSmallBytes)
	var sealed escrow.SealedKey
	if err == nil {
		sealed, err = escrow.ParseSealed(raw)
	}
	var record []byte
	if err == nil {
		record, err = json.MarshalIndent(Spent{Schema: SpentSchema, Redealing: k.id, Dealer: dealer, KeyID: keyID, Key: tag,
			Suite: sealed.Suite, PublicKeyPEM: sealed.PublicKeyPEM, Why: why, At: at.UTC()}, "", "  ")
	}
	if err == nil {
		err = k.forget(dealer)
	}
	if err == nil {
		err = sharekeys.WriteFile(k.dir, spentFile(dealer, tag), append(record, '\n'), false)
	}
	if err == nil {
		err = sharekeys.WipeIn(k.dir, name)
	}
	if err != nil {
		return fmt.Errorf("kept: destroy %s: %w", offeredFor(dealer, keyID), err)
	}
	return nil
}

// forget removes the oldest records of the keys spent for a dealer, so
// that with one more there are at most MaxSpentKept.
func (k *Redealing) forget(dealer uint32) error {
	spent, err := k.spent(dealer)
	if err != nil {
		return err
	}
	for i := 0; i < len(spent)+1-MaxSpentKept; i++ {
		if err := removeIn(k.dir, spentFile(dealer, spent[i].Key)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Spent returns the records of the keys this machine offered the dealer in
// a place and destroyed, oldest first.
func (k *Redealing) Spent(dealer uint32) ([]Spent, error) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	out, err := k.spent(dealer)
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	return out, nil
}

func (k *Redealing) spent(dealer uint32) ([]Spent, error) {
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return nil, err
	}
	var out []Spent
	for _, e := range entries {
		m := spentRE.FindStringSubmatch(e.Name())
		if m == nil || m[1] != fmt.Sprintf("%03d", dealer) {
			continue
		}
		raw, err := readIn(k.dir, e.Name(), maxSmallBytes)
		if err != nil {
			return nil, err
		}
		var s Spent
		if err := strict(raw, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if s.Schema != SpentSchema || s.Redealing != k.id || s.Dealer != dealer || s.Key != m[2] || s.At.IsZero() || checkKeyID(s.KeyID) != nil {
			return nil, fmt.Errorf("%s is not the record of that key's destruction", e.Name())
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}

func saidFile(kind Kind, place uint32, digest string) string {
	return fmt.Sprintf("%s-%03d-%s.json", kind, place, digest)
}

// Put keeps a statement of the machine in a place as it came, and returns
// its digest. The caller has taken it as that machine's. Keeping a
// statement that is kept changes nothing. Of one machine, of one kind, no
// more are kept than a machine makes in one re-dealing: ErrMost past that.
func (k *Redealing) Put(kind Kind, place uint32, raw []byte) (string, error) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	return k.put(kind, place, raw)
}

func (k *Redealing) put(kind Kind, place uint32, raw []byte) (string, error) {
	limit := kind.Limit()
	switch {
	case limit == 0:
		return "", fmt.Errorf("kept: a statement of kind %q is not kept", kind)
	case len(raw) == 0 || len(raw) > limit:
		return "", fmt.Errorf("kept: a statement of %d bytes; one of kind %q is 1 to %d", len(raw), kind, limit)
	}
	if err := checkPlace("a statement of the machine", place); err != nil {
		return "", err
	}
	digest := statement.Digest(raw)
	name := saidFile(kind, place, digest)
	if _, err := lstatIn(k.dir, name); err == nil {
		return digest, nil
	}
	have, err := k.count(kind, place)
	if err != nil {
		return "", fmt.Errorf("kept: %w", err)
	}
	if most := kind.Most(len(k.r.To)); have >= most {
		return "", fmt.Errorf("%w: %d of kind %q of the machine in place %d", ErrMost, have, kind, place)
	}
	if err := sharekeys.WriteFile(k.dir, name, raw, true); err != nil {
		return "", fmt.Errorf("kept: %w", err)
	}
	return digest, nil
}

// count is how many statements of a kind are kept of the machine in a
// place, by their names: it is what bounds how many more are kept, and a
// name the directory holds takes its place whatever lies under it.
func (k *Redealing) count(kind Kind, place uint32) (int, error) {
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		m := saidRE.FindStringSubmatch(e.Name())
		if m == nil || Kind(m[1]) != kind {
			continue
		}
		if at, _ := strconv.ParseUint(m[2], 10, 32); uint32(at) == place {
			n++
		}
	}
	return n, nil
}

// Any says whether a statement of a kind is kept, of whichever maker: the
// first by its name, read and held to that name as every statement read
// here is. It reads one statement, however many are kept.
func (k *Redealing) Any(kind Kind) (bool, error) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return false, fmt.Errorf("kept: %w", err)
	}
	for _, e := range entries {
		m := saidRE.FindStringSubmatch(e.Name())
		if m == nil || Kind(m[1]) != kind {
			continue
		}
		raw, err := readIn(k.dir, e.Name(), kind.Limit())
		if err != nil {
			return false, fmt.Errorf("kept: %w", err)
		}
		if statement.Digest(raw) != m[3] {
			return false, fmt.Errorf("kept: %s is not the statement its name says", e.Name())
		}
		return true, nil
	}
	return false, nil
}

// Said returns the statements of a kind that are kept, in the order of
// their makers' places and then of their digests. A file that is not what
// its name says is an error: nothing in the directory is taken on its
// word.
func (k *Redealing) Said(kind Kind) ([]Statement, error) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	out, err := k.said(kind)
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	return out, nil
}

func (k *Redealing) said(kind Kind) ([]Statement, error) {
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return nil, err
	}
	var out []Statement
	for _, e := range entries {
		m := saidRE.FindStringSubmatch(e.Name())
		if m == nil || Kind(m[1]) != kind {
			continue
		}
		raw, err := readIn(k.dir, e.Name(), kind.Limit())
		if err != nil {
			return nil, err
		}
		if statement.Digest(raw) != m[3] {
			return nil, fmt.Errorf("%s is not the statement its name says", e.Name())
		}
		place, _ := strconv.ParseUint(m[2], 10, 32)
		out = append(out, Statement{Kind: kind, Place: uint32(place), Digest: m[3], Raw: raw})
	}
	// A directory is read in the order of its names, and a statement's
	// name is its kind, its maker's place and its digest.
	return out, nil
}

// Fault is what this machine found of a dealing of the machine in a place,
// kept before anything else of it and until all that follows it is done
// (finding A2-5): the record by which the fault is on its log, and the
// accusation it makes, when it makes one. The dealing is kept as refused
// after it; then the accusation is kept, the record goes on the log and
// the key the accusation gives up is destroyed. A restart, or a log that
// does not take the record, leaves it here, and the machine finishes at its
// next turn: nothing that shows a fault is kept without what was found.
type Fault struct {
	Dealer  uint32
	Dealing string
	// Record is the payload of the record, and Accusation the accusation:
	// none when the dealing shows its dealer wrong by itself.
	Record     []byte
	Accusation []byte
}

// fault is the file of a Fault.
type fault struct {
	Schema     string `json:"schema"`
	Redealing  string `json:"redealing"`
	Dealer     uint32 `json:"dealer"`
	Dealing    string `json:"dealing"`
	Record     []byte `json:"record"`
	Accusation []byte `json:"accusation,omitempty"`
}

func faultFile(dealer uint32, dealing string) string {
	return fmt.Sprintf("fault-%03d-%s.json", dealer, dealing)
}

// maxFaultBytes is the most bytes the file of a Fault is read with: a
// record and an accusation of a statement's worth each, in base64, with
// what names them.
const maxFaultBytes = 3*statement.MaxBytes + maxSmallBytes

// checkFault holds a fault to what the store keeps of one.
func checkFault(f Fault) error {
	if err := checkPlace("a fault of the machine", f.Dealer); err != nil {
		return err
	}
	switch {
	case !idRE.MatchString(f.Dealing):
		return fmt.Errorf("kept: %q names no dealing", f.Dealing)
	case len(f.Record) == 0 || len(f.Record) > statement.MaxBytes:
		return fmt.Errorf("kept: the record of a fault of %d bytes; one is 1 to %d", len(f.Record), statement.MaxBytes)
	case len(f.Accusation) > Accusation.Limit():
		return fmt.Errorf("kept: an accusation of %d bytes; one is at most %d", len(f.Accusation), Accusation.Limit())
	}
	return nil
}

// PutFault keeps what this machine found of a dealing, before anything
// else of it. It takes the place of what is kept of the same dealing: that
// is what a restart left before the dealing was kept — nothing of it left
// the machine, and what is found now is what follows. Of one dealer no
// more are kept than it may have dealings kept as refused (Kind.Most):
// ErrMost past that.
func (k *Redealing) PutFault(f Fault) error {
	if err := checkFault(f); err != nil {
		return err
	}
	body, err := json.MarshalIndent(fault{Schema: FaultSchema, Redealing: k.id, Dealer: f.Dealer, Dealing: f.Dealing, Record: f.Record, Accusation: f.Accusation}, "", "  ")
	if err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	name := faultFile(f.Dealer, f.Dealing)
	_, err = lstatIn(k.dir, name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		entries, err := os.ReadDir(k.dir)
		if err != nil {
			return fmt.Errorf("kept: %w", err)
		}
		n := 0
		for _, e := range entries {
			if m := faultRE.FindStringSubmatch(e.Name()); m != nil && m[1] == fmt.Sprintf("%03d", f.Dealer) {
				n++
			}
		}
		if most := Refused.Most(len(k.r.To)); n >= most {
			return fmt.Errorf("%w: %d faults kept of the dealings of the machine in place %d", ErrMost, n, f.Dealer)
		}
	case err != nil:
		return fmt.Errorf("kept: %w", err)
	}
	if err := sharekeys.WriteFile(k.dir, name, append(body, '\n'), false); err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	return nil
}

// Faults returns the faults kept, in the order of their dealers' places
// and then of the dealings' digests. A file that is not what its name says
// is an error.
func (k *Redealing) Faults() ([]Fault, error) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	var out []Fault
	for _, e := range entries {
		m := faultRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		raw, err := readIn(k.dir, e.Name(), maxFaultBytes)
		if err != nil {
			return nil, fmt.Errorf("kept: %w", err)
		}
		var f fault
		if err := strict(raw, &f); err != nil {
			return nil, fmt.Errorf("kept: %s: %w", e.Name(), err)
		}
		dealer, _ := strconv.ParseUint(m[1], 10, 32)
		have := Fault{Dealer: f.Dealer, Dealing: f.Dealing, Record: f.Record, Accusation: f.Accusation}
		if f.Schema != FaultSchema || f.Redealing != k.id || uint64(f.Dealer) != dealer || f.Dealing != m[2] || checkFault(have) != nil {
			return nil, fmt.Errorf("kept: %s is not the fault its name says", e.Name())
		}
		out = append(out, have)
	}
	return out, nil
}

// DropFault takes off what is kept of a dealing's fault: all that follows
// it is done, or nothing else of it was kept. One that is not kept is not
// an error.
func (k *Redealing) DropFault(dealer uint32, dealing string) error {
	if err := checkPlace("a fault of the machine", dealer); err != nil {
		return err
	}
	if !idRE.MatchString(dealing) {
		return fmt.Errorf("kept: %q names no dealing", dealing)
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if err := sharekeys.WipeIn(k.dir, faultFile(dealer, dealing)); err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	return nil
}

// own is the file of the sub-shares a dealer dealt itself in one dealing.
type own struct {
	Schema         string `json:"schema"`
	TEE            string `json:"tee"`
	MeasurementHex string `json:"measurement_hex"`
	Redealing      string `json:"redealing"`
	Dealing        string `json:"dealing"`
	Sealed         []byte `json:"sealed"`
}

func (k *Redealing) aad(label string, parts ...string) []byte {
	b := append([]byte(label), 0)
	b = append(b, k.s.sealing.Provider...)
	b = append(b, 0)
	b = append(b, hex.EncodeToString(k.s.sealing.Measurement)...)
	b = append(b, 0)
	b = append(b, k.id...)
	for _, p := range parts {
		b = append(b, 0)
		b = append(b, p...)
	}
	return b
}

// generations are the genome keys a dealing names, and the place of its
// dealer: read from the statement as it is kept, and believed as far as
// the caller made it.
func generations(raw []byte) (uint32, []string, string, error) {
	var d statement.Dealing
	if err := json.Unmarshal(raw, &d); err != nil {
		return 0, nil, "", fmt.Errorf("a dealing: %w", err)
	}
	var out []string
	for _, g := range d.Generations {
		out = append(out, g.KeyID)
	}
	return d.Place, out, d.Redealing.ID(), nil
}

// Deal keeps a dealing of this machine's own before it leaves, with the
// sub-shares it dealt itself — one for each generation the dealing names,
// by the genome key's ID —, and returns the dealing's digest. A dealing
// that names a generation which an earlier dealing of the same place in
// this re-dealing named is refused with ErrDealtBefore: a custodian deals
// its share of a generation once. So is a second dealing of no generation:
// the members name one dealing of each dealer in what they accept, and two
// that say the same would have them accept apart. Keeping the same dealing
// again changes nothing.
func (k *Redealing) Deal(raw []byte, dealt map[string]keyshare.SubShare) (string, error) {
	place, gens, id, err := generations(raw)
	if err != nil {
		return "", fmt.Errorf("kept: %w", err)
	}
	switch {
	case id != k.id:
		return "", errors.New("kept: the dealing is of another re-dealing than this one")
	case len(dealt) != len(gens):
		return "", fmt.Errorf("kept: a dealing of %d generations is kept with the dealer's own sub-share of each; %d are given", len(gens), len(dealt))
	}
	if err := checkPlace("a dealing of the machine", place); err != nil {
		return "", err
	}
	plain := map[string][]byte{}
	defer func() {
		for _, b := range plain {
			clear(b)
		}
	}()
	for _, kid := range gens {
		ss, ok := dealt[kid]
		if !ok || ss.Dealer != place || ss.Index != place {
			return "", fmt.Errorf("kept: the dealer's own sub-share of %s is not among those given", kid)
		}
		plain[kid] = ss.Bytes()
	}
	digest := statement.Digest(raw)
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	before, err := k.said(Dealing)
	if err != nil {
		return "", fmt.Errorf("kept: %w", err)
	}
	for _, s := range before {
		if s.Place != place {
			continue
		}
		if s.Digest == digest {
			return digest, nil
		}
		_, theirs, _, err := generations(s.Raw)
		if err != nil {
			return "", fmt.Errorf("kept: %w", err)
		}
		// A dealing of no generation says that the dealer deals and has
		// nothing to deal yet: it says so once.
		if len(theirs) == 0 && len(gens) == 0 {
			return "", fmt.Errorf("%w: it has dealt no generation in the dealing %s, and says so once", ErrDealtBefore, s.Digest[:12])
		}
		for _, kid := range theirs {
			if _, again := plain[kid]; again {
				return "", fmt.Errorf("%w: %s, in the dealing %s", ErrDealtBefore, kid, s.Digest[:12])
			}
		}
	}
	body, err := json.Marshal(plain)
	if err != nil {
		return "", fmt.Errorf("kept: %w", err)
	}
	defer clear(body)
	sealed, err := k.s.sealing.Sealer.Seal(body, k.aad(OwnSchema, digest))
	var file []byte
	if err == nil {
		file, err = json.MarshalIndent(own{Schema: OwnSchema, TEE: string(k.s.sealing.Provider),
			MeasurementHex: hex.EncodeToString(k.s.sealing.Measurement), Redealing: k.id, Dealing: digest, Sealed: sealed}, "", "  ")
	}
	// The sub-shares first: a dealing is kept with them, or not at all.
	if err == nil {
		err = sharekeys.WriteFile(k.dir, "own-"+digest+".json", append(file, '\n'), false)
	}
	if err == nil {
		_, err = k.put(Dealing, place, raw)
	}
	if err != nil {
		return "", fmt.Errorf("kept: keep a dealing of this machine's own: %w", err)
	}
	return digest, nil
}

// Own opens the sub-shares this machine dealt itself in the dealing a
// digest names, by genome key. ErrNoShare when none are kept: the dealing
// is not this machine's, or what it dealt itself is joined and wiped.
func (k *Redealing) Own(digest string) (map[string]keyshare.SubShare, error) {
	if !idRE.MatchString(digest) {
		return nil, fmt.Errorf("kept: %q names no dealing", digest)
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	raw, err := readIn(k.dir, "own-"+digest+".json", statement.MaxDealingBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: no sub-shares of this machine's own for the dealing %s", ErrNoShare, digest[:12])
	}
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	var f own
	if err := strict(raw, &f); err != nil {
		return nil, fmt.Errorf("kept: the sub-shares of the dealing %s: %w", digest[:12], err)
	}
	if f.Schema != OwnSchema || f.Redealing != k.id || f.Dealing != digest {
		return nil, fmt.Errorf("kept: the file of the sub-shares of the dealing %s is of another", digest[:12])
	}
	body, err := k.s.sealing.Sealer.Unseal(f.Sealed, k.aad(OwnSchema, digest))
	if err != nil {
		return nil, fmt.Errorf("kept: the sub-shares of the dealing %s do not open on this host: %w", digest[:12], err)
	}
	defer clear(body)
	plain := map[string][]byte{}
	if err := json.Unmarshal(body, &plain); err != nil {
		return nil, fmt.Errorf("kept: the sub-shares of the dealing %s: %w", digest[:12], err)
	}
	out := map[string]keyshare.SubShare{}
	for kid, b := range plain {
		ss, err := keyshare.ParseSubShare(b)
		clear(b)
		if err != nil {
			return nil, fmt.Errorf("kept: the sub-share of %s in the dealing %s: %w", kid, digest[:12], err)
		}
		out[kid] = ss
	}
	return out, nil
}

// DropOwn wipes the sub-shares this machine dealt itself in a dealing:
// they are joined into shares that are kept, or the re-dealing is over.
// The dealing stays, as every statement does.
func (k *Redealing) DropOwn(digest string) error {
	if !idRE.MatchString(digest) {
		return fmt.Errorf("kept: %q names no dealing", digest)
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if err := sharekeys.WipeIn(k.dir, "own-"+digest+".json"); err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	return nil
}

// share is the file of this machine's share of one new sharing.
type share struct {
	Schema         string               `json:"schema"`
	TEE            string               `json:"tee"`
	MeasurementHex string               `json:"measurement_hex"`
	Redealing      string               `json:"redealing"`
	KeyID          string               `json:"key_id"`
	Sharing        string               `json:"sharing"`
	Index          uint32               `json:"index"`
	Commitments    keyshare.Commitments `json:"commitments"`
	Sealed         []byte               `json:"sealed"`
}

// Gone is the record a destroyed share leaves.
type Gone struct {
	Schema      string    `json:"schema"`
	Redealing   string    `json:"redealing"`
	KeyID       string    `json:"key_id"`
	Sharing     string    `json:"sharing"`
	Index       uint32    `json:"index"`
	DestroyedAt time.Time `json:"destroyed_at"`
}

func shareName(keyID string) (string, error) {
	n, ok := bundle.GenerationOf(keyID)
	if !ok {
		return "", fmt.Errorf("%q is not a genome key id", keyID)
	}
	sum := sha256.Sum256([]byte(keyID))
	return fmt.Sprintf("share-%020d-%s", n, hex.EncodeToString(sum[:8])), nil
}

// PutShare keeps this machine's share of the new sharing of a genome key
// in this re-dealing, sealed to its TEE, with the commitments of that
// sharing. Only a share that checks against them is kept. Keeping the
// same share again changes nothing; a share of another sharing of the key
// in the same re-dealing is refused, and so is one where a share was
// destroyed.
func (k *Redealing) PutShare(keyID string, sh keyshare.Share, cm keyshare.Commitments) error {
	name, err := shareName(keyID)
	if err == nil {
		err = cm.Check(sh)
	}
	if err != nil {
		return fmt.Errorf("kept: a share to keep: %w", err)
	}
	sharing := cm.ID()
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if have, err := k.readShare(keyID, name); err == nil {
		if have.Sharing != sharing {
			return fmt.Errorf("kept: a share of another sharing of %s is kept in this re-dealing", keyID)
		}
		return nil
	} else if !errors.Is(err, ErrNoShare) {
		return err
	}
	plain := sh.Bytes()
	defer clear(plain)
	aad := k.aad(ShareSchema, keyID, sharing, strconv.FormatUint(uint64(sh.Index), 10))
	sealed, err := k.s.sealing.Sealer.Seal(plain, aad)
	if err == nil {
		var opened []byte
		if opened, err = k.s.sealing.Sealer.Unseal(sealed, aad); err == nil {
			clear(opened)
		}
	}
	var file []byte
	if err == nil {
		file, err = json.MarshalIndent(share{Schema: ShareSchema, TEE: string(k.s.sealing.Provider),
			MeasurementHex: hex.EncodeToString(k.s.sealing.Measurement), Redealing: k.id, KeyID: keyID, Sharing: sharing,
			Index: sh.Index, Commitments: cm, Sealed: sealed}, "", "  ")
	}
	if err == nil {
		err = sharekeys.WriteFile(k.dir, name+".json", append(file, '\n'), true)
	}
	if err != nil {
		return fmt.Errorf("kept: keep the share of %s: %w", keyID, err)
	}
	return nil
}

func (k *Redealing) readShare(keyID, name string) (share, error) {
	// A share whose record of destruction is written is destroyed, whatever
	// is left of its file.
	switch gone, err := existsIn(k.dir, name+".destroyed.json"); {
	case err != nil:
		return share{}, fmt.Errorf("kept: %w", err)
	case gone:
		return share{}, fmt.Errorf("%w: %s", ErrShareDestroyed, keyID)
	}
	raw, err := readIn(k.dir, name+".json", maxSmallBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return share{}, fmt.Errorf("%w: %s", ErrNoShare, keyID)
	}
	if err != nil {
		return share{}, fmt.Errorf("kept: %w", err)
	}
	var f share
	if err := strict(raw, &f); err != nil {
		return share{}, fmt.Errorf("kept: the share of %s: %w", keyID, err)
	}
	if f.Schema != ShareSchema || f.Redealing != k.id || f.KeyID != keyID || f.Commitments.ID() != f.Sharing {
		return share{}, fmt.Errorf("kept: the file of the share of %s is of another", keyID)
	}
	return f, nil
}

// Share opens this machine's share of the new sharing of a genome key in
// this re-dealing, with the commitments of that sharing: the share checks
// against them, or it is not returned. ErrNoShare when none is kept,
// ErrShareDestroyed when it was destroyed.
func (k *Redealing) Share(keyID string) (keyshare.Share, keyshare.Commitments, error) {
	name, err := shareName(keyID)
	if err != nil {
		return keyshare.Share{}, nil, fmt.Errorf("kept: %w", err)
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	f, err := k.readShare(keyID, name)
	if err != nil {
		return keyshare.Share{}, nil, err
	}
	plain, err := k.s.sealing.Sealer.Unseal(f.Sealed, k.aad(ShareSchema, keyID, f.Sharing, strconv.FormatUint(uint64(f.Index), 10)))
	if err != nil {
		return keyshare.Share{}, nil, fmt.Errorf("kept: the share of %s does not open on this host: %w", keyID, err)
	}
	sh, err := keyshare.ParseShare(plain)
	clear(plain)
	if err == nil {
		err = f.Commitments.Check(sh)
	}
	if err != nil {
		return keyshare.Share{}, nil, fmt.Errorf("kept: the share of %s: %w", keyID, err)
	}
	return sh, f.Commitments, nil
}

// Held is one share of a new sharing as the store has it: of which key,
// of which sharing, and when it was destroyed.
type Held struct {
	KeyID       string
	Sharing     string
	Index       uint32
	DestroyedAt time.Time
}

// Shares returns the shares of new sharings kept in this re-dealing, and
// the records of those destroyed, oldest generation first.
func (k *Redealing) Shares() ([]Held, error) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return nil, fmt.Errorf("kept: %w", err)
	}
	// A directory is read in the order of its names, and a share's name
	// begins with the number of its generation.
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	var out []Held
	for _, e := range entries {
		switch {
		case shareRE.MatchString(e.Name()) && names[strings.TrimSuffix(e.Name(), ".json")+".destroyed.json"]:
			// Destroyed: its record says so, and what is left of its file is
			// wiped when the re-dealing is opened again.
		case goneRE.MatchString(e.Name()):
			raw, err := readIn(k.dir, e.Name(), maxSmallBytes)
			var g Gone
			if err == nil {
				err = strict(raw, &g)
			}
			if err == nil && (g.Schema != GoneSchema || g.Redealing != k.id || g.DestroyedAt.IsZero()) {
				err = errors.New("not the record of a share's destruction")
			}
			if err != nil {
				return nil, fmt.Errorf("kept: %s: %w", e.Name(), err)
			}
			out = append(out, Held{KeyID: g.KeyID, Sharing: g.Sharing, Index: g.Index, DestroyedAt: g.DestroyedAt})
		case shareRE.MatchString(e.Name()):
			raw, err := readIn(k.dir, e.Name(), maxSmallBytes)
			var f share
			if err == nil {
				err = strict(raw, &f)
			}
			if err == nil && (f.Schema != ShareSchema || f.Redealing != k.id) {
				err = errors.New("not the file of a share of this re-dealing")
			}
			if err != nil {
				return nil, fmt.Errorf("kept: %s: %w", e.Name(), err)
			}
			out = append(out, Held{KeyID: f.KeyID, Sharing: f.Sharing, Index: f.Index})
		}
	}
	return out, nil
}

// DestroyShare destroys this machine's share of the new sharing of a
// genome key in this re-dealing: the record is written first, then the
// file is wiped (sharekeys.WipeIn). Destroying a share already destroyed
// changes nothing of its record, and finishes the wipe of its file when
// that was stopped. The caller has put the destruction on its audit log.
func (k *Redealing) DestroyShare(keyID string, at time.Time) error {
	name, err := shareName(keyID)
	if err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	if at.IsZero() {
		return errors.New("kept: a destruction says when")
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	f, err := k.readShare(keyID, name)
	if errors.Is(err, ErrShareDestroyed) {
		if err := sharekeys.WipeIn(k.dir, name+".json"); err != nil {
			return fmt.Errorf("kept: finish the destruction of the share of %s: %w", keyID, err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	record, err := json.MarshalIndent(Gone{Schema: GoneSchema, Redealing: k.id, KeyID: keyID, Sharing: f.Sharing, Index: f.Index, DestroyedAt: at.UTC()}, "", "  ")
	if err == nil {
		err = sharekeys.WriteFile(k.dir, name+".destroyed.json", append(record, '\n'), false)
	}
	if err == nil {
		err = sharekeys.WipeIn(k.dir, name+".json")
	}
	if err != nil {
		return fmt.Errorf("kept: destroy the share of %s: %w", keyID, err)
	}
	return nil
}

func strict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if !safejson.Ended(dec) {
		return errors.New("trailing data")
	}
	return nil
}

// The files of a re-dealing are named by this package, and some of their
// names are made of what came from elsewhere — a dealer's place, a key ID,
// a tag, a digest. Each function here that touches the disk takes the
// store's folder and a file's name, and refuses a name that is not the
// plain name of a file in it — ".", one that filepath.IsLocal refuses
// (empty, "..", absolute), or one holding a "/" or a "\" — before the
// disk is touched (sharekeys.WriteFile and WipeIn alike): what a caller
// did not check stays in its folder all the same.

// notAName is the error of a name that is not the plain name of a file in
// its folder.
func notAName(name string) error {
	return fmt.Errorf("kept: %q is not the name of a file in its folder", name)
}

// lstatIn is os.Lstat of dir/name, for a plain name only.
func lstatIn(dir, name string) (fs.FileInfo, error) {
	if name == "." || !filepath.IsLocal(name) || strings.ContainsAny(name, `/\`) {
		return nil, notAName(name)
	}
	return os.Lstat(filepath.Join(dir, name))
}

// removeIn is os.Remove of dir/name, for a plain name only.
func removeIn(dir, name string) error {
	if name == "." || !filepath.IsLocal(name) || strings.ContainsAny(name, `/\`) {
		return notAName(name)
	}
	return os.Remove(filepath.Join(dir, name))
}

// readIn reads dir/name, a regular file of limit bytes at the most, for
// a plain name only.
func readIn(dir, name string, limit int) ([]byte, error) {
	if name == "." || !filepath.IsLocal(name) || strings.ContainsAny(name, `/\`) {
		return nil, notAName(name)
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	if info.Size() > int64(limit) {
		return nil, fmt.Errorf("%s is %d bytes, over %d", filepath.Base(path), info.Size(), limit)
	}
	return os.ReadFile(path)
}
