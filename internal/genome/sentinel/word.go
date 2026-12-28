// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// WordSchema names a custodian's word to the sentinel that deals to it
// (ADR 0042, decisions 4 and 9): which shares it holds, which did not
// check, and the key its next share is to be encapsulated to. A word is v2
// exactly when it names the turn of a fleet's ring it is given in (ADR
// 0044, decision 2), and the v1 it always was otherwise.
const (
	WordSchema   = "vault-genome/custody-word/v1"
	WordSchemaV2 = "vault-genome/custody-word/v2"
)

// Bounds of a word. A custodian holds the shares of the few generations
// the policy has it keep; a word that lists more is not one.
const (
	MaxWordHeld        = 64
	MaxWordFaults      = 8
	MaxWordFaultReason = 256
	maxWordCustodian   = 128
)

// WordFile is the outbox file of the newest word the sentinel holds of
// the custodian with that index.
func WordFile(index uint32) string { return fmt.Sprintf("custodian-%d.word.json", index) }

// Word is a custodian's statement to the sentinel. It is signed under
// the custodian's signing key, which the operator's policy names, and
// carries the report of the custodian's TEE over its content, as a
// sentinel's records carry the primary's (ADR 0017): the signature says
// which custodian, the report that the word was made on a machine at the
// measurement the policy pins for it. The sentinel encapsulates that
// custodian's next share to NextKeyPEM, so a word is held to both before
// anything is dealt to its key.
type Word struct {
	Schema string `json:"schema"`
	// PolicySerial and PolicySHA256 are the operator's policy the
	// custodian carries out: a word under another policy is not one this
	// sentinel deals by.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Turn is, under a policy that names a fleet, the turn of the ring the
	// custodian is in when it gives the word (ADR 0044, decisions 2 and 5):
	// the sentinel it is given to is the primary's of that turn, and takes
	// no word of another. A custodian takes up a turn once the move before
	// it is done, so its word to the sentinel the genome went to names the
	// new turn beside the generation restored there. None under a policy
	// that names no fleet.
	Turn *uint64 `json:"turn,omitempty"`
	// Sentinel is the sentinel whose generations the word speaks of.
	Sentinel string `json:"sentinel"`
	// Custodian is the custodian's signing key ID and Index its place, as
	// the policy names them. SigningKey is the hex SHA-256 of the public
	// key the word is signed under: the word names its own signer under
	// the chip's report, so the word of another machine of the same
	// image, signed again under a stolen key, is not this custodian's.
	Custodian  string `json:"custodian"`
	SigningKey string `json:"signing_key"`
	Index      uint32 `json:"index"`
	// InForce is the ID of the re-dealing by which the set of custodians in
	// force for this custodian came to be (ADR 0042, decision 9): the last
	// that stands for it on its own log whose step of its lineage it can
	// show — one carrying the records that it stands of as many members of
	// the new set as the policy's threshold. Empty while that set is the one
	// the policy names, or while the custodian can show no such step. A
	// sentinel that does not know the re-dealing asks the custodian how its
	// set came to be, once for each word, and deals to that set once it has
	// held what it is given to the policy.
	InForce string `json:"in_force,omitempty"`
	// Restored is, in a word to the sentinel the standby goes on with after
	// a failover (ADR 0042, decision 11), the generation of the primary's
	// chain that sentinel's chain goes on from, as this custodian holds it:
	// the restore it confirmed, or the parent of the record it followed. A
	// custodian that released nothing follows a record on the words of as
	// many custodians as the policy's threshold that name its parent here,
	// and that sentinel takes no word that names another. None in a word to
	// the primary's sentinel.
	Restored *RestoredGeneration `json:"restored,omitempty"`
	// Cause is, beside Restored under a policy that names a fleet, the
	// alarm the move of the turn before was made on, as this custodian's
	// own log has it (ADR 0044, decisions 5 and 6): its own decision's, or,
	// where it released nothing and followed the others, the one their
	// words named. A custodian that follows by such words learns from them
	// what the genome moved away from, and a server whose sentinel reported
	// a compromise is one it does not choose again. None where the
	// custodian's log names no alarm for that move.
	Cause *MoveCause `json:"cause,omitempty"`
	// Stop, Primary and Answers are said in a turn of a fleet's ring, beside
	// Turn, and in no other word (ADR 0045, decision 2). Stop is the
	// operator's stop list in force as the custodian holds it, whole: the
	// operator's signed document, which the sentinel holds to the
	// operator's key and not to the custodian that brings it; none while the
	// custodian holds none. Primary is the index of the turn's primary among
	// the fleet's servers, as the custodian's own log has it. Answers is the
	// number of the newest heartbeat of the sentinel the word is given to
	// that the custodian holds (Heartbeat.Nonce): the sentinel counts the
	// word from when it wrote that heartbeat, and not from when the word
	// came (decision 5); none while the custodian holds no heartbeat of it.
	Stop    *revocation.List `json:"stop,omitempty"`
	Primary uint32           `json:"primary,omitempty"`
	Answers []byte           `json:"answers,omitempty"`
	// Seq rises with every word of a custodian. The sentinel keeps the
	// word with the highest: an older word put back changes nothing.
	Seq uint64    `json:"seq"`
	At  time.Time `json:"at"`
	// Held are the generations whose share the custodian opened, checked
	// against the seal record's commitments, and can open still: in the
	// order of the generations.
	Held []HeldShare `json:"held,omitempty"`
	// Faults are the generations whose share the custodian could not
	// take: an envelope that does not open under a key it holds, or a
	// share that does not check.
	Faults []ShareFault `json:"faults,omitempty"`
	// NextKeyPEM is the public key the custodian's next share is to be
	// encapsulated to, under its KEM suite: a key made on the custodian's
	// machine for that purpose, whose private half the custodian destroys
	// when the policy no longer has it keep the shares dealt to it.
	NextKeyPEM  string       `json:"next_key_pem"`
	Attestation *Attestation `json:"attestation,omitempty"`
	// Alg is the signature suite the word was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// RestoredGeneration is a generation of the primary's chain a failover
// restored, by its number and the SHA-256 of its bundle, as the record that
// goes on from it names its parent.
type RestoredGeneration struct {
	Generation   uint64 `json:"generation"`
	BundleSHA256 string `json:"bundle_sha256"`
}

// MoveCause is the alarm a move of the ring was made on: the kind of the
// trigger, the sentinel it came from, and the hex SHA-256 of that
// sentinel's record it stood on — its compromise report, or its last
// heartbeat.
type MoveCause struct {
	Trigger        string `json:"trigger"`
	Sentinel       string `json:"sentinel"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

// Check holds the alarm to its form: a word names none that is not all of
// it.
func (c MoveCause) Check() error {
	if !alarmRE.MatchString(c.Trigger) || !sentinelIDRE.MatchString(c.Sentinel) || !hexDigestRE.MatchString(c.EvidenceSHA256) {
		return errors.New("sentinel: the alarm a move was made on is named by its kind, the sentinel it came from and the SHA-256 of that sentinel's record")
	}
	return nil
}

// HeldShare is one generation whose share a custodian holds.
type HeldShare struct {
	Generation uint64 `json:"generation"`
	KeyID      string `json:"key_id"`
	// Sharing names the dealing the share is of (keyshare.Commitments.ID).
	Sharing string `json:"sharing"`
}

// ShareFault is one generation whose share a custodian could not take.
type ShareFault struct {
	Generation uint64 `json:"generation"`
	KeyID      string `json:"key_id"`
	Reason     string `json:"reason"`
}

// SigningKeyDigest names a signing public key as a word names its own:
// the hex SHA-256 of the key's bytes.
func SigningKeyDigest(pub crypto.SuitePublicKey) string {
	sum := sha256.Sum256(pub.Bytes)
	return hex.EncodeToString(sum[:])
}

// NextKey is the key the word offers for the custodian's next share.
func (w Word) NextKey() (escrow.PublicKey, error) {
	pub, err := escrow.ParsePublicPEM([]byte(w.NextKeyPEM))
	if err != nil {
		return escrow.PublicKey{}, fmt.Errorf("sentinel: the word's next key: %w", err)
	}
	return pub, nil
}

// Newest is the newest generation the word says the custodian holds;
// false when it holds none.
func (w Word) Newest() (HeldShare, bool) {
	if len(w.Held) == 0 {
		return HeldShare{}, false
	}
	return w.Held[len(w.Held)-1], true
}

// Holds reports whether the word says the custodian holds the share of
// that generation, of that key and that sharing.
func (w Word) Holds(generation uint64, keyID, sharing string) bool {
	return slices.Contains(w.Held, HeldShare{Generation: generation, KeyID: keyID, Sharing: sharing})
}

// FaultOn returns the fault the word reports on that generation's key.
func (w Word) FaultOn(generation uint64, keyID string) (ShareFault, bool) {
	for _, f := range w.Faults {
		if f.Generation == generation && f.KeyID == keyID {
			return f, true
		}
	}
	return ShareFault{}, false
}

func checkWordGeneration(generation uint64, keyID string) error {
	if g, ok := bundle.GenerationOf(keyID); !ok || g != generation {
		return fmt.Errorf("sentinel: a word names %q as the key of generation %d", keyID, generation)
	}
	return nil
}

func (w Word) validate() error {
	_, err := w.check()
	return err
}

// check holds the word to its form and returns the key it offers.
func (w Word) check() (escrow.PublicKey, error) {
	if err := w.form(); err != nil {
		return escrow.PublicKey{}, err
	}
	next, err := w.NextKey()
	if err != nil {
		return escrow.PublicKey{}, err
	}
	return next, w.Attestation.validate()
}

// schema is the schema a word has by whether it names a turn.
func (w Word) schema() string {
	if w.Turn != nil {
		return WordSchemaV2
	}
	return WordSchema
}

func (w Word) form() error {
	switch {
	case w.Schema != WordSchema && w.Schema != WordSchemaV2:
		return fmt.Errorf("sentinel: schema %q, want %q or %q", w.Schema, WordSchema, WordSchemaV2)
	case w.Schema != w.schema():
		return fmt.Errorf("sentinel: the word is %q and says of its turn as %q does", w.Schema, w.schema())
	case w.PolicySerial == 0 || !hexDigestRE.MatchString(w.PolicySHA256):
		return errors.New("sentinel: a word names the policy it is under, by serial and digest")
	case !sentinelIDRE.MatchString(w.Sentinel):
		return fmt.Errorf("sentinel: %q is not a sentinel key id", w.Sentinel)
	case w.Custodian == "" || len(w.Custodian) > maxWordCustodian || !hexDigestRE.MatchString(w.SigningKey):
		return errors.New("sentinel: a word names its custodian and the key it is signed under")
	case w.Index < 1 || w.Index > keyshare.MaxShares:
		return fmt.Errorf("sentinel: a word of custodian index %d; an index is 1 to %d", w.Index, keyshare.MaxShares)
	case w.InForce != "" && !hexDigestRE.MatchString(w.InForce):
		return errors.New("sentinel: a word names the re-dealing its custodian's set in force came by, by its ID")
	case w.Restored != nil && !hexDigestRE.MatchString(w.Restored.BundleSHA256):
		return errors.New("sentinel: a word names the generation restored by its number and the SHA-256 of its bundle")
	case w.Cause != nil && (w.Restored == nil || w.Turn == nil):
		return errors.New("sentinel: a word names the alarm a move was made on beside the generation restored, in the turn after the move")
	case w.Cause != nil && w.Cause.Check() != nil:
		return w.Cause.Check()
	case w.Turn == nil && (w.Stop != nil || w.Primary != 0 || len(w.Answers) != 0):
		return errors.New("sentinel: a word carries the stop list, the turn's primary and the heartbeat it answers in a turn of a fleet's ring (v2), and in no other")
	case w.Turn != nil && w.Primary == 0:
		return errors.New("sentinel: a word given in a turn names that turn's primary, by its index from 1")
	case len(w.Answers) != 0 && len(w.Answers) != HeartbeatNonceBytes:
		return fmt.Errorf("sentinel: a word answers a heartbeat by its number of %d bytes, not %d", HeartbeatNonceBytes, len(w.Answers))
	case w.Stop != nil && w.Stop.Validate() != nil:
		return fmt.Errorf("sentinel: the stop list a word carries: %w", w.Stop.Validate())
	case w.Seq == 0 || w.At.IsZero():
		return errors.New("sentinel: a word's seq and at required")
	case len(w.Held) > MaxWordHeld || len(w.Faults) > MaxWordFaults:
		return fmt.Errorf("sentinel: a word of %d held shares and %d faults; at most %d and %d", len(w.Held), len(w.Faults), MaxWordHeld, MaxWordFaults)
	}
	held := make(map[uint64]bool, len(w.Held))
	for i, s := range w.Held {
		if err := checkWordGeneration(s.Generation, s.KeyID); err != nil {
			return err
		}
		if !hexDigestRE.MatchString(s.Sharing) {
			return fmt.Errorf("sentinel: a word names no sharing for generation %d", s.Generation)
		}
		if i > 0 && s.Generation <= w.Held[i-1].Generation {
			return errors.New("sentinel: a word names the shares it holds in the order of their generations, each once")
		}
		held[s.Generation] = true
	}
	faulted := make(map[uint64]bool, len(w.Faults))
	for _, f := range w.Faults {
		if err := checkWordGeneration(f.Generation, f.KeyID); err != nil {
			return err
		}
		switch {
		case f.Reason == "" || len(f.Reason) > MaxWordFaultReason:
			return fmt.Errorf("sentinel: a word's fault on generation %d gives a reason of 1 to %d bytes", f.Generation, MaxWordFaultReason)
		case held[f.Generation] || faulted[f.Generation]:
			return fmt.Errorf("sentinel: a word says of generation %d both that its share is held and that it is not, or the second twice", f.Generation)
		}
		faulted[f.Generation] = true
	}
	return nil
}

// A word attests as a sentinel's records do: the report binds its
// canonical form without signature and without the report.
func (w Word) unsigned() any             { w.Signature = nil; return w }
func (w Word) unattested() any           { w.Signature, w.Alg, w.Attestation = nil, "", nil; return w }
func (w Word) attestation() *Attestation { return w.Attestation }

// AttestWord attaches the report of the custodian's TEE over the word;
// sign it afterwards, so that the signature covers the report.
func AttestWord(w Word, producer tee.Producer, kind tee.Provider) (Word, error) {
	w.Schema = w.schema()
	att, err := attest(w, producer, kind)
	w.Attestation = att
	return w, err
}

// SignWord signs the word under the custodian's signing key, which signs
// through sign and under suite; the word must name that key (SigningKey).
func SignWord(w Word, pub crypto.SuitePublicKey, sign func(msg []byte) ([]byte, error)) (Word, error) {
	if sign == nil {
		return Word{}, errors.New("sentinel: a word is signed under its custodian's key")
	}
	w.Schema = w.schema()
	w.Alg = crypto.RecordAlg(pub.Suite)
	if err := w.validate(); err != nil {
		return Word{}, err
	}
	if w.SigningKey != SigningKeyDigest(pub) {
		return Word{}, fmt.Errorf("sentinel: the word names the signing key %s, the key is %s", w.SigningKey, SigningKeyDigest(pub))
	}
	msg, err := crypto.CanonicalJSON(w.unsigned())
	if err != nil {
		return Word{}, err
	}
	if w.Signature, err = sign(msg); err != nil {
		return Word{}, fmt.Errorf("sentinel: sign the word: %w", err)
	}
	return w, nil
}

// WordCheck is what the sentinel holds a custodian's word to: the policy
// it deals under, itself, and the custodian as that policy names it.
type WordCheck struct {
	PolicySerial uint64
	PolicySHA256 string
	// Turn is, under a policy that names a fleet, the turn the word must
	// name (ADR 0044, decision 2): the turn of the sentinel that asks, or,
	// for a word read beside a share already dealt, the turn the seal record
	// of that share names. Nil under a policy that names no fleet, where a
	// word that names a turn is not one.
	Turn *uint64
	// Earlier also accepts a word given under a policy before this one —
	// a lower serial. It is for a word that stands beside a share already
	// dealt: what such a word says is whose key the share went to, and
	// that is held to the custodian this policy names — its signing key,
	// its TEE — under whichever of the operator's policies the word was
	// given, and in whichever turn of that policy's ring. So what was dealt
	// under one policy is still released under the next. A sentinel that
	// asks a custodian takes a word under its own policy only.
	Earlier bool
	// Sentinel is the ID of the sentinel that asks.
	Sentinel string
	// Custodian, Index and Key are the custodian's signing key ID, its
	// place and its signing key.
	Custodian string
	Index     uint32
	Key       crypto.SuitePublicKey
	// Suite is the KEM suite of the custodian's standing escrow key in
	// the policy: the key a word offers must be of that suite's family,
	// so that no word moves a share to a weaker one.
	Suite kms.Suite
	// Verifier verifies the report of the custodian's TEE, and
	// Measurements (hex) are those the policy pins for it.
	Verifier     tee.Verifier
	Measurements []string
	// Restored, for the sentinel the standby goes on with, is the
	// generation of the primary's chain its chain goes on from: a word that
	// does not name it as restored (Word.Restored) is not taken. Nil for
	// the primary's sentinel, and for whoever reads a word beside a share
	// to find whose key it went to.
	Restored *RestoredGeneration
	// Later says that the word is read long after it was taken, beside a
	// share already dealt (ADR 0042, "What a later reader cannot check"):
	// its report is held to what it claims — the measurement it names, over
	// the word, is one of Measurements (tee.Claimer) —, and not to its chip
	// maker's certificates again. The sentinel that took the word checked
	// it in full then, against the certificates of that moment, some of
	// which live for hours.
	Later bool
	// Taken is the digest of a word this sentinel took before, as its own
	// last heartbeat names it under the sentinel's signature (Holder,
	// WordDigest); none for a word that comes from a custodian. A word that
	// is those bytes is held to everything else here, and the report of its
	// chip — verified when it was taken — is not verified again: at a start
	// the chip's maker may not answer, and the word the sentinel took is no
	// less its custodian's for that.
	Taken string
}

// WordDigest names a word as a heartbeat names the one its sentinel holds:
// the hex SHA-256 of its bytes.
func WordDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ParseWord decodes a custodian's word and accepts it only when it is
// well formed, is under the policy — or, with c.Earlier, under one before
// it — and for the sentinel that asks, names the custodian the policy
// names and the key it verifies under, carries the report of that
// custodian's TEE at a measurement the policy pins — or is the word the
// sentinel took before (c.Taken) —, and offers a key of the custodian's own
// suite. It returns the word and the key it offers.
func ParseWord(raw []byte, c WordCheck) (Word, escrow.PublicKey, error) {
	return parseWord(raw, c, false)
}

// ParseMovedWord accepts a custodian's word of a later turn of the ring
// than the one c is of — given to the primary of that turn —, held to all
// ParseWord holds a word to but the sentinel it is given to and the
// generation it names restored, which are that turn's: it is the word of
// the custodian c names, under its policy, and says that the custodian has
// moved on with the ring (ADR 0045, decision 6). It returns the turn the
// word is of and that turn's primary.
func ParseMovedWord(raw []byte, c WordCheck) (RingPlace, error) {
	w, _, err := parseWord(raw, c, true)
	if err != nil {
		return RingPlace{}, err
	}
	return RingPlace{Turn: *w.Turn, Server: w.Primary}, nil
}

// parseWord is ParseWord, and with later ParseMovedWord.
func parseWord(raw []byte, c WordCheck, later bool) (Word, escrow.PublicKey, error) {
	var w Word
	if err := decode(raw, &w); err != nil {
		return Word{}, escrow.PublicKey{}, err
	}
	next, err := w.check()
	if err != nil {
		return Word{}, escrow.PublicKey{}, err
	}
	switch {
	case later && (c.Turn == nil || w.Turn == nil || *w.Turn <= *c.Turn || w.PolicySerial != c.PolicySerial || w.PolicySHA256 != c.PolicySHA256):
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word is of %s under policy serial %d (%s); a later turn than %s under serial %d (%s) was asked for",
			turnName(w.Turn), w.PolicySerial, shortDigest(w.PolicySHA256), turnName(c.Turn), c.PolicySerial, shortDigest(c.PolicySHA256))
	case later:
	case c.Earlier && w.PolicySerial < c.PolicySerial:
		// Given under a policy before this one: held to the custodian
		// below, not to that policy's digest, which is not here to compare.
	case w.PolicySerial != c.PolicySerial || w.PolicySHA256 != c.PolicySHA256:
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word is under policy serial %d (%s); this sentinel deals under serial %d (%s)",
			w.PolicySerial, shortDigest(w.PolicySHA256), c.PolicySerial, shortDigest(c.PolicySHA256))
	case c.Turn == nil && w.Turn != nil:
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word is of turn %d; this sentinel deals under a policy that names no fleet", *w.Turn)
	case c.Turn != nil && w.Turn == nil:
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word names no turn; this sentinel is the primary's of turn %d", *c.Turn)
	case c.Turn != nil && *w.Turn != *c.Turn:
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word is of turn %d; this sentinel is the primary's of turn %d", *w.Turn, *c.Turn)
	}
	switch {
	case !later && w.Sentinel != c.Sentinel:
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word speaks of the generations of %s; this sentinel is %s", w.Sentinel, c.Sentinel)
	case w.Custodian != c.Custodian || w.Index != c.Index:
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word is custodian %d's (%s); it was asked of custodian %d (%s)", w.Index, w.Custodian, c.Index, c.Custodian)
	case w.SigningKey != SigningKeyDigest(c.Key):
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word names the signing key %s; the policy's custodian %d signs under %s", shortDigest(w.SigningKey), c.Index, shortDigest(SigningKeyDigest(c.Key)))
	case !later && c.Restored != nil && (w.Restored == nil || *w.Restored != *c.Restored):
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: custodian %d's word names %s as the generation restored; the chain of %s goes on from generation %d, bundle %s",
			c.Index, restoredOf(w.Restored), c.Sentinel, c.Restored.Generation, shortDigest(c.Restored.BundleSHA256))
	}
	msg, err := crypto.CanonicalJSON(w.unsigned())
	if err != nil {
		return Word{}, escrow.PublicKey{}, err
	}
	if err := c.Key.VerifyRecord(w.Alg, msg, w.Signature); err != nil {
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: the word's signature does not verify under custodian %d's key: %w", c.Index, err)
	}
	if c.Taken == "" || c.Taken != WordDigest(raw) {
		verified := verifyAttestation
		if c.Later {
			verified = claimedAttestation
		}
		m, err := verified(w, c.Verifier)
		if err != nil {
			return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: custodian %d's word: %w", c.Index, err)
		}
		if !slices.Contains(c.Measurements, hex.EncodeToString(m)) {
			return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: custodian %d's word is attested at measurement %x, which the policy does not pin for it", c.Index, m)
		}
	}
	if !next.Suite().SameFamily(c.Suite) {
		return Word{}, escrow.PublicKey{}, fmt.Errorf("sentinel: custodian %d's word offers a key under KEM suite %q; its escrow key in the policy is under %q", c.Index, next.Suite(), c.Suite)
	}
	return w, next, nil
}

// restoredOf says which generation a word names as restored.
func restoredOf(r *RestoredGeneration) string {
	if r == nil {
		return "none"
	}
	return fmt.Sprintf("generation %d, bundle %s", r.Generation, shortDigest(r.BundleSHA256))
}

// EncodeWord is the word as it is served and kept.
func EncodeWord(w Word) ([]byte, error) { return encode(w) }

func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12] + "…"
	}
	return d
}
