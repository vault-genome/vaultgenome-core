// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A sentinel that deals to custodians (ADR 0042, decisions 4 and 9) asks
// each of them for its word, deals a custodian's next share to the key
// its newest word offers, and says in every heartbeat what each of them
// holds. A share a custodian could not take cannot be dealt again — the
// key is erased when the generation is sealed — so the sentinel seals the
// state anew, once for a fault.

// WordSource asks a custodian for its word at the endpoint the operator's
// policy gives. The bytes are taken as they come: ParseWord holds them to
// the custodian's signature and its chip's report.
type WordSource interface {
	Word(ctx context.Context, endpoint string) ([]byte, error)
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
	// Custodians are the custodians in the order of the indices their
	// shares take from 1.
	Custodians []CustodianConfig
	// Ask asks a custodian for its word.
	Ask WordSource
	// AskEvery is the time between two rounds of asking, the sentinel's
	// Interval when zero; AskTimeout bounds one custodian's answer, ten
	// seconds when zero.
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
}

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
	case c.Ask == nil:
		return errors.New("sentinel: a way to ask the custodians for their words required")
	case c.AskEvery < 0 || c.AskTimeout < 0:
		return errors.New("sentinel: the time between two askings and an answer's bound must not be negative")
	case c.WordsBeforeFirstSeal < 0 || c.WordsBeforeFirstSeal > len(c.Custodians):
		return fmt.Errorf("sentinel: the words to hold before the first seal are %d; there are %d custodians", c.WordsBeforeFirstSeal, len(c.Custodians))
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
	return nil
}

// check is what custodian i's word (i from 0) is held to.
func (s *Sentinel) check(i int) WordCheck {
	c, m := s.cfg.Custody, s.cfg.Custody.Custodians[i]
	return WordCheck{
		PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Sentinel: s.id,
		Custodian: m.Custodian, Index: uint32(i + 1), Key: m.Key, Suite: m.Standing.Suite(),
		Verifier: m.Verifier, Measurements: m.Measurements,
	}
}

// heldWord is the newest word the sentinel holds of one custodian.
type heldWord struct {
	ok   bool
	raw  []byte
	word Word
	next escrow.PublicKey
	// refused is why the last answer of the custodian was not taken; it is
	// logged when it changes.
	refused string
}

// dealing is one generation dealt under custody, as words name it.
type dealing struct {
	keyID   string
	sharing string
}

// custodyState is what a sentinel knows of its custodians.
type custodyState struct {
	mu    sync.Mutex
	words []heldWord
	dealt map[uint64]dealing
	// resealed is, for each custodian, the generation sealed anew for a
	// fault of its own: until it holds that generation or a later one, a
	// further fault of that custodian seals nothing.
	resealed []*uint64
}

// loadCustody reads back what the outbox holds of the custodians: the
// dealings of the chain and the newest word of each. A word in the outbox
// that no longer verifies — another policy, a key that changed — is left
// aside and said.
func (s *Sentinel) loadCustody(chain []SealRecord) {
	c := s.cfg.Custody
	st := &custodyState{words: make([]heldWord, len(c.Custodians)), dealt: map[uint64]dealing{}, resealed: make([]*uint64, len(c.Custodians))}
	for _, rec := range chain {
		if rec.Custody != nil {
			st.dealt[rec.Generation] = dealing{keyID: rec.KeyID, sharing: rec.Custody.Commitments.ID()}
		}
	}
	s.custody = st
	s.pruneDealt()
	for i := range c.Custodians {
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
			w, next, err = ParseWord(raw, s.check(i))
		}
		if err == nil {
			err = s.clashes(i, next)
		}
		if err != nil {
			s.log.Warn("a custodian's word in the outbox is not taken up", slog.String("file", name), slog.String("err", err.Error()))
			continue
		}
		st.words[i] = heldWord{ok: true, raw: raw, word: w, next: next}
	}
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
func (s *Sentinel) clashes(i int, next escrow.PublicKey) error {
	for j, m := range s.cfg.Custody.Custodians {
		switch {
		case next.Equal(m.Standing) && j == i:
			return fmt.Errorf("sentinel: custodian %d's word offers its escrow key of the policy as the key of its next share", i+1)
		case next.Equal(m.Standing), j != i && s.custody.words[j].ok && next.Equal(s.custody.words[j].next):
			return fmt.Errorf("sentinel: custodian %d's word offers a key that is custodian %d's", i+1, j+1)
		}
	}
	return nil
}

// AskCustodians asks every custodian for its word, once, and takes each
// word that verifies and is newer than the one the sentinel holds: it is
// written to the outbox first, so a restart finds it. A custodian that
// does not answer, or whose answer is not taken, changes nothing: its
// next share goes where the last would have.
func (s *Sentinel) AskCustodians(ctx context.Context) {
	c := s.cfg.Custody
	if c == nil {
		return
	}
	timeout := c.AskTimeout
	if timeout == 0 {
		timeout = defaultAskTimeout
	}
	for i, m := range c.Custodians {
		actx, cancel := context.WithTimeout(ctx, timeout)
		raw, err := c.Ask.Word(actx, m.Endpoint)
		cancel()
		if ctx.Err() != nil {
			return
		}
		s.take(i, raw, err)
	}
}

// take holds custodian i's answer to what a word must be and takes it.
func (s *Sentinel) take(i int, raw []byte, err error) {
	st := s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	held := &st.words[i]
	if err == nil && bytes.Equal(raw, held.raw) && held.ok {
		held.refused = ""
		return
	}
	var (
		w    Word
		next escrow.PublicKey
	)
	if err == nil && len(raw) > escrow.MaxWordBytes {
		err = fmt.Errorf("sentinel: an answer of %d bytes; a word is at most %d", len(raw), escrow.MaxWordBytes)
	}
	if err == nil {
		w, next, err = ParseWord(raw, s.check(i))
	}
	if err == nil && held.ok && w.Seq <= held.word.Seq {
		err = fmt.Errorf("sentinel: custodian %d's word has sequence number %d; the sentinel holds its word %d", i+1, w.Seq, held.word.Seq)
	}
	if err == nil {
		err = s.clashes(i, next)
	}
	if err == nil {
		err = writeAtomic(s.cfg.Outbox, WordFile(uint32(i+1)), raw, false)
	}
	if err != nil {
		if reason := err.Error(); reason != held.refused {
			held.refused = reason
			s.log.Warn("a custodian's word was not taken", slog.Int("custodian", i+1), slog.String("err", reason))
		}
		return
	}
	*held = heldWord{ok: true, raw: raw, word: w, next: next}
	s.log.Info("a custodian's word taken", slog.Int("custodian", i+1), slog.Uint64("seq", w.Seq), slog.String("next_key", escrow.KeyTag(next)))
}

// askLoop asks the custodians until ctx ends.
func (s *Sentinel) askLoop(ctx context.Context) {
	every := s.cfg.Custody.AskEvery
	if every == 0 {
		every = s.cfg.Interval
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		s.AskCustodians(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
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

// recipients is where the shares of the next generation go: for each
// custodian the key its newest word offers, with that word, or its escrow
// key in the policy while the sentinel holds no word of it.
func (s *Sentinel) recipients() []escrow.Recipient {
	st := s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	to := make([]escrow.Recipient, len(st.words))
	for i, w := range st.words {
		to[i] = escrow.Recipient{Key: s.cfg.Custody.Custodians[i].Standing}
		if w.ok {
			to[i] = escrow.Recipient{Key: w.next, Word: w.raw}
		}
	}
	return to
}

// dealtUnder remembers a generation dealt to the custodians.
func (s *Sentinel) dealtUnder(rec SealRecord) {
	st := s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	st.dealt[rec.Generation] = dealing{keyID: rec.KeyID, sharing: rec.Custody.Commitments.ID()}
	s.pruneDealt()
}

// holders is what the heartbeat says of the custodians: for each, the
// newest generation of this sentinel's that its word holds — the same key
// and the same sharing as the sentinel dealt — and the newest it reports
// a fault on.
func (s *Sentinel) holders() *HeartbeatCustody {
	c, st := s.cfg.Custody, s.custody
	st.mu.Lock()
	defer st.mu.Unlock()
	out := &HeartbeatCustody{PolicySerial: c.PolicySerial, Holders: make([]Holder, len(c.Custodians))}
	for i, m := range c.Custodians {
		h := Holder{Index: uint32(i + 1), Custodian: m.Custodian}
		if w := st.words[i]; w.ok {
			h.Word = w.word.Seq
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
// fault the state is to be sealed anew: those not already answered with a
// generation they have yet to hold.
func (s *Sentinel) faultedOnNewest() []int {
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
		if _, ok := w.word.FaultOn(s.last.Generation, s.last.KeyID); ok {
			faulted = append(faulted, i)
		}
	}
	return faulted
}

// maybeReseal seals the state anew when a custodian could not take its
// share of the newest generation and the state has not changed since: the
// key of that generation is erased and its share cannot be dealt again,
// so the next generation, of the same state, carries a new one. It does
// so once for a fault; a state that is changing is sealed by maybeSeal,
// and that generation serves as well.
func (s *Sentinel) maybeReseal() {
	if s.cfg.Custody == nil || s.last == nil || s.last.Custody == nil {
		return
	}
	faulted := s.faultedOnNewest()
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
		g := now
		st.resealed[i] = &g
	}
	st.mu.Unlock()
	s.log.Warn("a custodian could not take its share: the state is sealed anew", slog.Uint64("faulted_generation", was), slog.Uint64("generation", now), slog.Any("custodians", indices(faulted)))
}

func indices(zeroBased []int) []int {
	out := make([]int, len(zeroBased))
	for i, v := range zeroBased {
		out[i] = v + 1
	}
	return out
}
