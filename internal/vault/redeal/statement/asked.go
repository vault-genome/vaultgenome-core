// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package statement

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// The schemas of a question and of the three answers to one.
const (
	QuestionSchema = "vault-genome/custody-question/v1"
	HereSchema     = "vault-genome/custody-here/v1"
	LostSchema     = "vault-genome/custody-lost/v1"
	OfferSchema    = "vault-genome/custody-offer/v1"
)

// What a question asks.
const (
	// AboutHere asks whether the machine asked is there.
	AboutHere = "here"
	// AboutLost asks whether the machine asked holds the custodian in the
	// place Subject lost.
	AboutLost = "lost"
	// AboutOffer asks the machine asked for a key for the asker's
	// sub-shares in the re-dealing the question names.
	AboutOffer = "offer"
)

// Question is what one machine of a policy asks another: under the
// asker's signing key, with a number of its own. The machine asked answers
// a machine of its policy and no one else, so that its TEE reports for
// nobody who merely asks; and it names the number in its answer, which is
// what makes the answer one to this question. A question carries no
// report of a TEE: what is believed is the answer.
type Question struct {
	Schema       string `json:"schema"`
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// From is the asker's signing key ID, SigningKey the digest of the key
	// the question is signed under, and Place the asker's place.
	From       string `json:"from"`
	SigningKey string `json:"signing_key"`
	Place      uint32 `json:"place"`
	// To is the signing key ID of the machine asked.
	To string `json:"to"`
	// About is what is asked. Subject is the place of the custodian a
	// question whether one is lost is about. Redealing is the re-dealing an
	// offer is asked for: the asker deals in it, and the machine asked is
	// another member of the set it deals to.
	About     string     `json:"about"`
	Subject   uint32     `json:"subject,omitempty"`
	Redealing *Redealing `json:"redealing,omitempty"`
	// KeyID is, of a question for an offer, the genome key ID of the
	// generation the key is asked for: a key is offered for one
	// generation's envelope, so that an accusation, which gives a key up,
	// opens that envelope and no other (finding A1-5). The question for
	// the key of a dealer's opening, which nothing is sealed to, names
	// none.
	KeyID string `json:"key_id,omitempty"`
	// Number is the asker's, new for every question.
	Number []byte                `json:"number"`
	At     time.Time             `json:"at"`
	Alg    crypto.SignatureSuite `json:"alg,omitempty"`
	// Signature is over the canonical form without it.
	Signature []byte `json:"signature,omitempty"`
}

func (q Question) form() error {
	h := Head{Schema: q.Schema, PolicySerial: q.PolicySerial, PolicySHA256: q.PolicySHA256, From: q.From, SigningKey: q.SigningKey, Place: q.Place, At: q.At}
	if err := h.form(QuestionSchema); err != nil {
		return err
	}
	if err := checkMachine("the machine asked", q.To); err != nil {
		return err
	}
	if err := checkNumber(q.Number); err != nil {
		return err
	}
	switch q.About {
	case AboutHere:
		if q.Subject != 0 || q.Redealing != nil || q.KeyID != "" {
			return errors.New("statement: a question whether a machine is there is about no custodian, no re-dealing and no generation")
		}
	case AboutLost:
		if q.Subject < 1 || q.Subject > keyshare.MaxShares {
			return fmt.Errorf("statement: a question about the custodian in place %d; a place is 1 to %d", q.Subject, keyshare.MaxShares)
		}
		if q.Redealing != nil || q.KeyID != "" {
			return errors.New("statement: a question whether a custodian is lost names no re-dealing and no generation")
		}
	case AboutOffer:
		if q.Subject != 0 || q.Redealing == nil {
			return errors.New("statement: a question for an offer names the re-dealing the offer is for, and no custodian")
		}
		if err := offeredFor(q.KeyID); err != nil {
			return err
		}
		return q.Redealing.asks(q.PolicySerial, q.PolicySHA256, q.Place, q.From, q.To)
	default:
		return fmt.Errorf("statement: a question about %q; it is %q, %q or %q", q.About, AboutHere, AboutLost, AboutOffer)
	}
	return nil
}

func (q Question) unsigned() any { q.Signature = nil; return q }

// SignQuestion signs the question under the asker's signing key, which the
// question must name.
func SignQuestion(q Question, pub crypto.SuitePublicKey, signer func(msg []byte) ([]byte, error)) (Question, error) {
	if signer == nil {
		return Question{}, errors.New("statement: a question is signed under its asker's key")
	}
	q.Schema = QuestionSchema
	q.Alg = crypto.RecordAlg(pub.Suite)
	if err := q.form(); err != nil {
		return Question{}, err
	}
	if q.SigningKey != KeyDigest(pub) {
		return Question{}, fmt.Errorf("statement: the question names the signing key %s, the key is %s", short(q.SigningKey), short(KeyDigest(pub)))
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	if err != nil {
		return Question{}, err
	}
	if q.Signature, err = signer(msg); err != nil {
		return Question{}, fmt.Errorf("statement: sign the question: %w", err)
	}
	return q, nil
}

// EncodeQuestion is the question as it is sent.
func EncodeQuestion(q Question) ([]byte, error) { return encode(q) }

// QuestionCheck is what the machine asked holds a question to: its
// policy, itself, and the asker as that policy names it.
type QuestionCheck struct {
	PolicySerial uint64
	PolicySHA256 string
	// To is the machine asked: this machine's signing key ID.
	To string
	// From, Place and Key are the asker's signing key ID, its place and
	// its signing key, as the policy names them.
	From  string
	Place uint32
	Key   crypto.SuitePublicKey
}

// PeekQuestion decodes a question and holds it to its form only, so that
// the machine asked can find, in its policy, the machine that says it
// asks. Nothing of what it returns is to be acted on before
// ParseQuestion has taken the question.
func PeekQuestion(raw []byte) (Question, error) {
	var q Question
	if err := decode(raw, &q); err != nil {
		return Question{}, err
	}
	return q, q.form()
}

// ParseQuestion decodes a question and accepts it only when it is well
// formed, under the policy, addressed to this machine, and signed by the
// machine the policy names as its asker.
func ParseQuestion(raw []byte, c QuestionCheck) (Question, error) {
	q, err := PeekQuestion(raw)
	if err != nil {
		return Question{}, err
	}
	switch {
	case q.PolicySerial != c.PolicySerial || q.PolicySHA256 != c.PolicySHA256:
		return Question{}, fmt.Errorf("statement: the question is under policy serial %d (%s); this machine's is serial %d (%s)",
			q.PolicySerial, short(q.PolicySHA256), c.PolicySerial, short(c.PolicySHA256))
	case q.To != c.To:
		return Question{}, fmt.Errorf("statement: the question is to %s; this machine is %s", q.To, c.To)
	case q.From != c.From || q.Place != c.Place:
		return Question{}, fmt.Errorf("statement: the question is of %s in place %d; the policy's machine there is %s in place %d", q.From, q.Place, c.From, c.Place)
	case q.SigningKey != KeyDigest(c.Key):
		return Question{}, fmt.Errorf("statement: the question names the signing key %s; the policy's %s signs under %s", short(q.SigningKey), c.From, short(KeyDigest(c.Key)))
	}
	msg, err := crypto.CanonicalJSON(q.unsigned())
	if err != nil {
		return Question{}, err
	}
	if err := c.Key.VerifyRecord(q.Alg, msg, q.Signature); err != nil {
		return Question{}, fmt.Errorf("statement: the question's signature does not verify under the key of %s: %w", c.From, err)
	}
	return q, nil
}

// Asked is what an answer names of its question: who asked, and the
// asker's number.
type Asked struct {
	To     string `json:"to"`
	Number []byte `json:"number"`
}

func (a Asked) form() error {
	if err := checkMachine("the asker", a.To); err != nil {
		return err
	}
	return checkNumber(a.Number)
}

// answers says whether the answer is to the question: its asker and its
// number.
func (a Asked) answers(q Question) error {
	switch {
	case a.To != q.From:
		return fmt.Errorf("statement: the answer is to %s; %s asked", a.To, q.From)
	case !bytes.Equal(a.Number, q.Number):
		return errors.New("statement: the answer names another number than the question's: it is an answer to another question")
	}
	return nil
}

// AnswerCheck is what an asker holds an answer to: the machine it asked,
// as the policy names it, and the question it asked.
type AnswerCheck struct {
	Check
	Question Question
}

func (c AnswerCheck) asked(about string) error {
	switch {
	case c.Question.About != about:
		return fmt.Errorf("statement: an answer %q to a question about %q", about, c.Question.About)
	case c.Question.To != c.From:
		return fmt.Errorf("statement: the question was to %s; the answer is held to %s", c.Question.To, c.From)
	}
	return nil
}

// Here is a machine's answer that it is there: to that asker, to that
// number, on its TEE.
type Here struct {
	Head
	Asked
	Seal
}

func (h *Here) head() *Head { return &h.Head }
func (h *Here) seal() *Seal { return &h.Seal }
func (h *Here) form() error {
	if err := h.Head.form(HereSchema); err != nil {
		return err
	}
	return h.Asked.form()
}

// Lost is a custodian's answer that it holds the custodian in the place
// Subject lost: it has had no answer of it for as long as the policy says.
// SubjectKey is the signing key ID of the machine it holds lost, so that
// the answer is of a machine and not of a place another machine may hold
// by then.
type Lost struct {
	Head
	Asked
	Subject    uint32 `json:"subject"`
	SubjectKey string `json:"subject_key"`
	Seal
}

func (l *Lost) head() *Head { return &l.Head }
func (l *Lost) seal() *Seal { return &l.Seal }
func (l *Lost) form() error {
	if err := l.Head.form(LostSchema); err != nil {
		return err
	}
	if err := l.Asked.form(); err != nil {
		return err
	}
	switch {
	case l.Subject < 1 || l.Subject > keyshare.MaxShares:
		return fmt.Errorf("statement: a custodian held lost in place %d; a place is 1 to %d", l.Subject, keyshare.MaxShares)
	case l.Subject == l.Place:
		return errors.New("statement: a custodian says of itself that it is lost")
	}
	return checkMachine("the custodian held lost", l.SubjectKey)
}

// Offer is the answer of a member of a new set to a custodian that will
// deal to it: a key, made on the answering machine for that custodian's
// sub-share of one generation in one re-dealing, or for its opening, which
// seals nothing. Its place is the one it takes, when it comes in from the
// reserve, or holds. An offer made in one re-dealing is no offer in
// another: not in that of the next machine of the reserve, and not in a
// later one of the same place; and an offer for one generation is no
// offer for another.
type Offer struct {
	Head
	Asked
	// Redealing is the ID of the re-dealing the key is offered in.
	Redealing string `json:"redealing"`
	// KeyID is the genome key ID of the generation the key is offered for,
	// as the question named it: the asker's sub-share of that generation
	// is sealed to it, and nothing else is. An offer for the asker's
	// opening, which seals nothing, names none.
	KeyID string `json:"key_id,omitempty"`
	// KeyPEM is the public key the asker's sub-share is to be encapsulated
	// to, under its KEM suite.
	KeyPEM string `json:"key_pem"`
	Seal
}

func (o *Offer) head() *Head { return &o.Head }
func (o *Offer) seal() *Seal { return &o.Seal }
func (o *Offer) form() error {
	if err := o.Head.form(OfferSchema); err != nil {
		return err
	}
	if err := o.Asked.form(); err != nil {
		return err
	}
	if !hexDigestRE.MatchString(o.Redealing) {
		return errors.New("statement: an offer names the re-dealing it is made in by a digest")
	}
	if err := offeredFor(o.KeyID); err != nil {
		return err
	}
	_, err := o.Key()
	return err
}

// offeredFor holds what a question for an offer, and the offer, name of
// the generation the key is for: a genome key ID, or none for an opening.
func offeredFor(keyID string) error {
	if keyID == "" {
		return nil
	}
	if _, ok := bundle.GenerationOf(keyID); !ok {
		return fmt.Errorf("statement: a key is offered for the generation of a genome key, and %q is none", keyID)
	}
	return nil
}

// Key is the key the offer names.
func (o *Offer) Key() (escrow.PublicKey, error) {
	pub, err := escrow.ParsePublicPEM([]byte(o.KeyPEM))
	if err != nil {
		return escrow.PublicKey{}, fmt.Errorf("statement: the offer's key: %w", err)
	}
	return pub, nil
}

// answer fills in what every answer takes from its question and its
// maker, has the maker's TEE report over it, and signs it.
func answer(s said, asked *Asked, q Question, schema string, pub crypto.SuitePublicKey, signer func(msg []byte) ([]byte, error), producer tee.Producer, kind tee.Provider, at time.Time) error {
	h := s.head()
	h.Schema, h.PolicySerial, h.PolicySHA256 = schema, q.PolicySerial, q.PolicySHA256
	h.From, h.SigningKey, h.At = q.To, KeyDigest(pub), at.UTC()
	asked.To, asked.Number = q.From, append([]byte(nil), q.Number...)
	*s.seal() = Seal{}
	if err := attest(s, producer, kind); err != nil {
		return err
	}
	return sign(s, pub, signer)
}

// Maker is the machine that answers: its place, its signing key, and its
// TEE.
type Maker struct {
	Place    uint32
	Key      crypto.SuitePublicKey
	Sign     func(msg []byte) ([]byte, error)
	Producer tee.Producer
	Kind     tee.Provider
}

// AnswerHere answers a question the caller has parsed: this machine is
// there.
func (m Maker) AnswerHere(q Question, at time.Time) ([]byte, error) {
	if q.About != AboutHere {
		return nil, fmt.Errorf("statement: the question is about %q", q.About)
	}
	h := &Here{Head: Head{Place: m.Place}}
	if err := answer(h, &h.Asked, q, HereSchema, m.Key, m.Sign, m.Producer, m.Kind, at); err != nil {
		return nil, err
	}
	return encode(h)
}

// AnswerLost answers a question the caller has parsed: this machine holds
// the custodian the question is about lost. subjectKey is that
// custodian's signing key ID in the policy. The caller answers so only
// when it does hold it lost.
func (m Maker) AnswerLost(q Question, subjectKey string, at time.Time) ([]byte, error) {
	if q.About != AboutLost {
		return nil, fmt.Errorf("statement: the question is about %q", q.About)
	}
	l := &Lost{Head: Head{Place: m.Place}, Subject: q.Subject, SubjectKey: subjectKey}
	if err := answer(l, &l.Asked, q, LostSchema, m.Key, m.Sign, m.Producer, m.Kind, at); err != nil {
		return nil, err
	}
	return encode(l)
}

// AnswerOffer answers a question the caller has parsed with a key for the
// asker's sub-share of the generation the question names, or for its
// opening. The caller made the key on this machine for this asker, this
// re-dealing, in which it has the seat the question gives it, and that
// generation, and keeps the private half where a restart finds it before
// the answer leaves.
func (m Maker) AnswerOffer(q Question, key escrow.PublicKey, at time.Time) ([]byte, error) {
	if q.About != AboutOffer || q.Redealing == nil {
		return nil, fmt.Errorf("statement: the question is about %q, and no question for an offer in a re-dealing", q.About)
	}
	if !seated(q.Redealing.To, m.Place, q.To) {
		return nil, fmt.Errorf("statement: the re-dealing asked about does not seat %s in place %d", q.To, m.Place)
	}
	pemBytes, err := escrow.PublicPEM(key)
	if err != nil {
		return nil, fmt.Errorf("statement: the key to offer: %w", err)
	}
	o := &Offer{Head: Head{Place: m.Place}, Redealing: q.Redealing.ID(), KeyID: q.KeyID, KeyPEM: string(pemBytes)}
	if err := answer(o, &o.Asked, q, OfferSchema, m.Key, m.Sign, m.Producer, m.Kind, at); err != nil {
		return nil, err
	}
	return encode(o)
}

// ParseHere decodes an answer and accepts it only as the answer of the
// machine asked — under its signature and its TEE's report at a
// measurement the policy pins — to this question.
func ParseHere(raw []byte, c AnswerCheck) (Here, error) {
	var h Here
	if err := c.asked(AboutHere); err != nil {
		return Here{}, err
	}
	if err := decode(raw, &h); err != nil {
		return Here{}, err
	}
	if err := held(&h, c.Check); err != nil {
		return Here{}, err
	}
	return h, h.Asked.answers(c.Question)
}

// ParseLost decodes an answer and accepts it only as the statement of the
// custodian asked that it holds lost the custodian the question was
// about: subjectKey is that custodian's signing key ID in the policy.
func ParseLost(raw []byte, c AnswerCheck, subjectKey string) (Lost, error) {
	var l Lost
	if err := c.asked(AboutLost); err != nil {
		return Lost{}, err
	}
	if err := decode(raw, &l); err != nil {
		return Lost{}, err
	}
	if err := held(&l, c.Check); err != nil {
		return Lost{}, err
	}
	if err := l.Asked.answers(c.Question); err != nil {
		return Lost{}, err
	}
	if l.Subject != c.Question.Subject || l.SubjectKey != subjectKey {
		return Lost{}, fmt.Errorf("statement: the answer is about %s in place %d; the question was about %s in place %d", l.SubjectKey, l.Subject, subjectKey, c.Question.Subject)
	}
	return l, nil
}

// ParseOffer decodes an answer and accepts it only as the offer of the
// machine asked, for this asker, this number and the re-dealing the
// question named, of a key of the family of suite: that of the machine's
// escrow key in the policy, so that no offer moves a sub-share to a weaker
// one. It returns the offer and its key.
func ParseOffer(raw []byte, c AnswerCheck, suite kms.Suite) (Offer, escrow.PublicKey, error) {
	if err := c.asked(AboutOffer); err != nil {
		return Offer{}, escrow.PublicKey{}, err
	}
	if c.Question.Redealing == nil {
		return Offer{}, escrow.PublicKey{}, errors.New("statement: the question named no re-dealing")
	}
	var o Offer
	if err := decode(raw, &o); err != nil {
		return Offer{}, escrow.PublicKey{}, err
	}
	if err := held(&o, c.Check); err != nil {
		return Offer{}, escrow.PublicKey{}, err
	}
	if err := o.Asked.answers(c.Question); err != nil {
		return Offer{}, escrow.PublicKey{}, err
	}
	if o.Redealing != c.Question.Redealing.ID() {
		return Offer{}, escrow.PublicKey{}, fmt.Errorf("statement: the offer of %s is made in another re-dealing than the one it was asked for", c.From)
	}
	if o.KeyID != c.Question.KeyID {
		return Offer{}, escrow.PublicKey{}, fmt.Errorf("statement: the offer of %s is for the key of another generation (%q) than the one it was asked for (%q)", c.From, o.KeyID, c.Question.KeyID)
	}
	key, _ := o.Key() // the offer's form has held it
	if !key.Suite().SameFamily(suite) {
		return Offer{}, escrow.PublicKey{}, fmt.Errorf("statement: the offer of %s is of a key under KEM suite %q; its escrow key in the policy is under %q", c.From, key.Suite(), suite)
	}
	return o, key, nil
}

// peekOffer decodes an offer and holds it to its form only: what a dealing
// that carries it is held to before anything in it is believed.
func peekOffer(raw []byte) (Offer, error) {
	var o Offer
	if err := decode(raw, &o); err != nil {
		return Offer{}, err
	}
	return o, o.form()
}
