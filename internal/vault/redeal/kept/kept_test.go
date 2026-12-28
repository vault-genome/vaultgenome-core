// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kept

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

var at = time.Date(2026, 11, 20, 18, 0, 0, 0, time.UTC)

// host is one machine: a directory of its own, and the chip its secrets
// are sealed to.
type host struct {
	t       *testing.T
	dir     string
	sealing sharekeys.Sealing
	suite   kms.Suite
}

// chip is the TEE of a machine that runs an image. The simulated one
// seals to its measurement, as a real one seals to its chip at its
// measurement: what is sealed under one image opens under no other.
func chip(t *testing.T, image string) sharekeys.Sealing {
	t.Helper()
	c, err := tee.NewSimulated([]byte(image), bytes.Repeat([]byte{0x33}, 32))
	require.NoError(t, err)
	return sharekeys.Sealing{Sealer: c, Provider: tee.ProviderSimulated, Measurement: c.Measurement()}
}

func newHost(t *testing.T) *host {
	t.Helper()
	return &host{t: t, dir: filepath.Join(t.TempDir(), "re-dealings"), sealing: chip(t, "custodian-v1"), suite: kms.PolicyForThisProcess().Writes()}
}

// open is the store as the machine finds it when it starts.
func (h *host) open() *Store {
	h.t.Helper()
	s, err := Open(h.dir, h.sealing)
	require.NoError(h.t, err)
	return s
}

func (h *host) of(r statement.Redealing) *Redealing {
	h.t.Helper()
	k, err := h.open().Of(r)
	require.NoError(h.t, err)
	return k
}

// replaces is the re-dealing in which the machine of the reserve at a rank
// takes the place of custodian 1, and custodians 2 and 3 deal.
func replaces(rank uint32) statement.Redealing {
	name := "reserve-1"
	if rank == 2 {
		name = "reserve-2"
	}
	return statement.Redealing{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Rank: rank,
		From: []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}},
		To:   []statement.Seat{{Place: 1, ID: name}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}}
}

// generation is one generation's key in shares, two of three, and what
// custodian 2 deals of its own share to the three places.
type generation struct {
	kid    string
	old    keyshare.Commitments
	shares []keyshare.Share
	subs   []keyshare.SubShare
	fresh  [][]byte
}

func newGeneration(t *testing.T, n uint64) generation {
	t.Helper()
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	require.NoError(t, err)
	payload := sha256.Sum256(dek)
	g := generation{kid: bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), n, dek)}
	g.shares, g.old, err = keyshare.Split(dek, 2, 3, rand.Reader)
	require.NoError(t, err)
	var dealing keyshare.Dealing
	g.subs, dealing, err = keyshare.Deal(g.shares[1], g.old, 2, []uint32{1, 2, 3}, rand.Reader)
	require.NoError(t, err)
	g.fresh = dealing.Fresh
	return g
}

// dealing is a dealing of the custodian in a place that names those
// generations, as the store reads one: who deals, in which re-dealing, and
// which generations. Whether it is that custodian's is not the store's to
// say.
func dealing(t *testing.T, r statement.Redealing, place uint32, gens ...generation) []byte {
	t.Helper()
	d := statement.Dealing{Head: statement.Head{Schema: statement.DealingSchema, PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256,
		From: r.To[place-1].ID, SigningKey: strings.Repeat("5c", 32), Place: place, At: at}, Redealing: r, Generations: []statement.GenerationDealing{}}
	for _, g := range gens {
		d.Generations = append(d.Generations, statement.GenerationDealing{KeyID: g.kid, Sharing: g.old.ID(), Fresh: g.fresh})
	}
	raw, err := json.MarshalIndent(d, "", "  ")
	require.NoError(t, err)
	return raw
}

// ownOf are the sub-shares custodian 2 dealt itself of those generations.
func ownOf(gens ...generation) map[string]keyshare.SubShare {
	out := map[string]keyshare.SubShare{}
	for _, g := range gens {
		out[g.kid] = g.subs[1]
	}
	return out
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// oneWay is a TEE that seals and opens nothing again.
type oneWay struct{ tee.Sealer }

func (oneWay) Unseal([]byte, []byte) ([]byte, error) { return nil, os.ErrPermission }

// Nothing secret is written that was not seen to open here first: a key
// that is named in an offer, or a share whose old one is then destroyed,
// and that the machine cannot open again would be lost with nobody
// knowing.
func TestStore_WritesOnlyWhatOpensHere(t *testing.T) {
	h := newHost(t)
	h.sealing.Sealer = oneWay{h.sealing.Sealer}
	k := h.of(replaces(1))
	_, err := k.Offer(2, "", h.suite)
	require.ErrorContains(t, err, "the sealed key does not open on this host")
	require.Equal(t, []string{redealingFile}, names(t, k.dir))
	g := newGeneration(t, 4)
	require.ErrorContains(t, k.PutShare(g.kid, g.shares[1], g.old), "keep the share of "+g.kid)
	require.Equal(t, []string{redealingFile}, names(t, k.dir))
}

func TestStore_KeepsEachRedealingUnderItsName(t *testing.T) {
	h := newHost(t)
	s := h.open()
	none, err := s.Redealings()
	require.NoError(t, err)
	require.Empty(t, none)

	first, second := replaces(1), replaces(2)
	k, err := s.Of(first)
	require.NoError(t, err)
	require.Equal(t, first, k.Redealing())
	_, err = s.Of(second)
	require.NoError(t, err)
	info, err := os.Stat(filepath.Join(h.dir, first.ID()))
	require.NoError(t, err)
	require.EqualValues(t, 0o700, info.Mode().Perm())
	require.Equal(t, []string{redealingFile}, names(t, filepath.Join(h.dir, first.ID())))

	// The machine is started again: both are there, by their names.
	all, err := h.open().Redealings()
	require.NoError(t, err)
	require.Len(t, all, 2)
	ids := map[string]bool{all[0].ID(): true, all[1].ID(): true}
	require.True(t, ids[first.ID()] && ids[second.ID()])
	require.Less(t, all[0].ID(), all[1].ID())
	_, err = h.open().Of(first)
	require.NoError(t, err)

	// A directory that was made and never written in is none yet, and is
	// one once the re-dealing is opened.
	third := replaces(1)
	third.PolicySerial = 8
	require.NoError(t, os.Mkdir(filepath.Join(h.dir, third.ID()), 0o700))
	all, err = h.open().Redealings()
	require.NoError(t, err)
	require.Len(t, all, 2)
	_, err = h.open().Of(third)
	require.NoError(t, err)
	all, err = h.open().Redealings()
	require.NoError(t, err)
	require.Len(t, all, 3)
	// What is no re-dealing's directory is passed over.
	require.NoError(t, os.Mkdir(filepath.Join(h.dir, "notes"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(h.dir, strings.Repeat("0", 64)), []byte("a file"), 0o600))
	all, err = h.open().Redealings()
	require.NoError(t, err)
	require.Len(t, all, 3)
}

func TestStore_WhatItDoesNotOpen(t *testing.T) {
	h := newHost(t)
	_, err := Open("", h.sealing)
	require.ErrorContains(t, err, "the directory of the re-dealings required")
	for name, sealing := range map[string]sharekeys.Sealing{
		"no sealer":      {Provider: h.sealing.Provider, Measurement: h.sealing.Measurement},
		"no provider":    {Sealer: h.sealing.Sealer, Measurement: h.sealing.Measurement},
		"no measurement": {Sealer: h.sealing.Sealer, Provider: h.sealing.Provider},
	} {
		_, err := Open(h.dir, sealing)
		require.ErrorContains(t, err, "the host's TEE required", name)
	}
	// A directory other users can open is no place for what is kept here;
	// nor is a file where the directory should be.
	open := filepath.Join(t.TempDir(), "open")
	require.NoError(t, os.Mkdir(open, 0o755))
	_, err = Open(open, h.sealing)
	require.ErrorContains(t, err, "is open to other users (mode 0755)")
	file := filepath.Join(t.TempDir(), "a-file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err = Open(file, h.sealing)
	require.ErrorContains(t, err, "kept:")

	s := h.open()
	none := replaces(1)
	none.Rank = 0
	_, err = s.Of(none)
	require.ErrorContains(t, err, "a renewal deals to the set that holds the shares")

	// A directory that holds another re-dealing than its name says: what is
	// in it is not this one's, whoever put it there.
	r := replaces(1)
	_, err = s.Of(r)
	require.NoError(t, err)
	path := filepath.Join(h.dir, r.ID(), redealingFile)
	other, err := os.ReadFile(filepath.Join(h.of(replaces(2)).dir, redealingFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, other, 0o600))
	_, err = h.open().Of(r)
	require.ErrorContains(t, err, "holds another re-dealing than its name says")
	_, err = h.open().Redealings()
	require.ErrorContains(t, err, "holds another re-dealing than its name says")
	for name, c := range map[string]struct{ body, says string }{
		"what is no re-dealing":        {`{"policy_serial": 7}`, "names the policy it is under"},
		"what is no statement at all":  {`{`, "the re-dealing in"},
		"a re-dealing with more to it": {string(other[:len(other)-1]) + `,"more":1}`, "the re-dealing in"},
	} {
		require.NoError(t, os.WriteFile(path, []byte(c.body), 0o600))
		_, err = h.open().Redealings()
		require.ErrorContains(t, err, c.says, name)
	}
	// Its directory open to other users.
	require.NoError(t, os.Chmod(filepath.Join(h.dir, replaces(2).ID()), 0o750))
	_, err = h.open().Of(replaces(2))
	require.ErrorContains(t, err, "is open to other users (mode 0750)")
}

// A member has one key for an envelope of a dealer — here, of its opening.
// It is made when the dealer first asks, sealed before it is named, and
// the same until it is destroyed; after that the envelope has none, and
// the dealer's other envelopes, and the other dealers', are as they were.
func TestOffer_OneKeyForAnEnvelope(t *testing.T) {
	h := newHost(t)
	k := h.of(replaces(1))
	two, err := k.Offer(2, "", h.suite)
	require.NoError(t, err)
	again, err := k.Offer(2, "", h.suite)
	require.NoError(t, err)
	require.True(t, again.Equal(two))
	three, err := k.Offer(3, "", h.suite)
	require.NoError(t, err)
	require.False(t, three.Equal(two), "a key is for one dealer")
	elsewhere, err := h.of(replaces(2)).Offer(2, "", h.suite)
	require.NoError(t, err)
	require.False(t, elsewhere.Equal(two), "and for one re-dealing")

	tag := escrow.KeyTag(two)
	priv, err := k.Offered(2, "", tag)
	require.NoError(t, err)
	require.True(t, priv.PublicKey().Equal(two))
	// The machine is started again: the key is the one it named.
	k = h.of(replaces(1))
	restarted, err := k.Offer(2, "", h.suite)
	require.NoError(t, err)
	require.True(t, restarted.Equal(two))
	priv2, err := k.Offered(2, "", tag)
	require.NoError(t, err)
	require.True(t, priv2.Equal(priv))

	for name, c := range map[string]struct {
		dealer uint32
		tag    string
	}{
		"the key offered another dealer":     {3, tag},
		"a key it never offered":             {2, strings.Repeat("0", 16)},
		"what is no tag":                     {2, "../" + redealingFile},
		"no tag":                             {2, ""},
		"a dealer it offered nothing":        {4, tag},
		"the key of another re-dealing here": {2, escrow.KeyTag(elsewhere)},
	} {
		_, err := k.Offered(c.dealer, "", c.tag)
		require.ErrorIs(t, err, ErrNotOffered, name)
		require.ErrorIs(t, k.Spend(c.dealer, c.tag, WhyJoined, at), ErrNotOffered, name)
	}
	_, err = k.Offer(0, "", h.suite)
	require.ErrorContains(t, err, "a dealer in place 0")
	_, err = k.Offer(256, "", h.suite)
	require.ErrorContains(t, err, "a dealer in place 256")
	other := kms.SuiteHPKEP384
	if h.suite.SameFamily(other) {
		other = kms.SuiteHPKEMLKEM768
	}
	_, err = k.Offer(2, "", other)
	require.ErrorContains(t, err, "the key offered dealer 2 for its opening is under KEM suite")
	_, err = k.Offer(4, "", "no-such-suite")
	require.ErrorContains(t, err, "make a key to offer")

	// Sealed to this machine: the same files open on no other.
	moved := &host{t: t, dir: h.dir, sealing: chip(t, "another-image"), suite: h.suite}
	_, err = moved.of(replaces(1)).Offered(2, "", tag)
	require.ErrorContains(t, err, "the key offered dealer 2")
	require.NotErrorIs(t, err, ErrNotOffered)

	// Destroyed: the record first, then the file. What is left says which
	// key it was, and why.
	require.ErrorContains(t, k.Spend(2, tag, "lost", at), `a key is destroyed because it is "joined", "given up" or "over"`)
	require.ErrorContains(t, k.Spend(2, tag, WhyJoined, time.Time{}), "a destruction says when")
	require.NoError(t, k.Spend(2, tag, WhyGivenUp, at))
	_, err = k.Offered(2, "", tag)
	require.ErrorIs(t, err, ErrSpent)
	require.NoError(t, k.Spend(2, tag, WhyGivenUp, at.Add(time.Hour)), "a key is destroyed once")
	spent, err := k.Spent(2)
	require.NoError(t, err)
	require.Len(t, spent, 1)
	pemBytes, err := escrow.PublicPEM(two)
	require.NoError(t, err)
	require.Equal(t, Spent{Schema: SpentSchema, Redealing: replaces(1).ID(), Dealer: 2, Key: tag, Suite: string(two.Suite()), PublicKeyPEM: string(pemBytes), Why: WhyGivenUp, At: at}, spent[0])
	_, err = k.Offer(2, "", h.suite)
	require.ErrorIs(t, err, ErrSpent, "a key given up is offered no more, and none other for its envelope")
	g := newGeneration(t, 4)
	ofG, err := k.Offer(2, g.kid, h.suite)
	require.NoError(t, err, "another envelope of the same dealer")
	require.False(t, ofG.Equal(two))
	_, err = k.Offered(3, "", escrow.KeyTag(three))
	require.NoError(t, err, "the key of another dealer is as it was")
}

// A member makes a key for each envelope a dealer asks one for, and none
// past what one dealer deals by in one re-dealing (MaxOffersOf): its
// opening, and statement.MaxGenerations generations. Past that it makes
// none, for whatever key ID; a key it holds it still gives; another dealer
// is not held back by it; and a key destroyed leaves room for one. Without
// the bound a dealer could have a member make and keep a key for each key
// ID it named, without end.
func TestOffer_NoMoreKeysThanADealerDealsBy(t *testing.T) {
	h := newHost(t)
	k := h.of(replaces(1))
	kid := func(n int) string { return fmt.Sprintf("genome-%012x-g%d-%012x", n+1, n, n+1) }
	opening, err := k.Offer(2, "", h.suite)
	require.NoError(t, err)
	var last escrow.PublicKey
	for n := range statement.MaxGenerations {
		last, err = k.Offer(2, kid(n), h.suite)
		require.NoError(t, err, "generation %d", n)
	}
	live, err := k.LiveOffers()
	require.NoError(t, err)
	require.Len(t, live, MaxOffersOf)
	past := kid(statement.MaxGenerations)
	_, err = k.Offer(2, past, h.suite)
	require.ErrorIs(t, err, ErrMostOffered)
	require.ErrorContains(t, err, fmt.Sprintf("%d keys are held offered dealer 2 here", MaxOffersOf))
	require.ErrorContains(t, err, "none is made for "+past)
	// A key it holds it still gives, of a generation and of the opening.
	again, err := k.Offer(2, kid(statement.MaxGenerations-1), h.suite)
	require.NoError(t, err)
	require.True(t, again.Equal(last))
	again, err = k.Offer(2, "", h.suite)
	require.NoError(t, err)
	require.True(t, again.Equal(opening))
	// Another dealer is asked as before.
	_, err = k.Offer(3, past, h.suite)
	require.NoError(t, err)
	live, err = k.LiveOffers()
	require.NoError(t, err)
	require.Len(t, live, MaxOffersOf+1)
	// A key destroyed leaves room for one of another envelope, and for no
	// more; its own envelope has none again.
	require.NoError(t, k.Spend(2, escrow.KeyTag(last), WhyGivenUp, at))
	_, err = k.Offer(2, kid(statement.MaxGenerations-1), h.suite)
	require.ErrorIs(t, err, ErrSpent)
	_, err = k.Offer(2, past, h.suite)
	require.NoError(t, err)
	_, err = k.Offer(2, kid(statement.MaxGenerations+1), h.suite)
	require.ErrorContains(t, err, "none is made for "+kid(statement.MaxGenerations+1))
	// Started again, it holds what it held.
	k = h.of(replaces(1))
	live, err = k.LiveOffers()
	require.NoError(t, err)
	require.Len(t, live, MaxOffersOf+1)
}

// A member offers a dealer a key for each generation the dealer deals it,
// and one for the dealer's opening (finding A1-5): one key for one
// envelope. Each is made when it is first asked for and is the same until
// it is destroyed; the key of one generation opens nothing as another's;
// the keys held are listed by what they are for; a destruction names the
// generation and touches no other key; and a key is offered for a genome
// key's generation or for an opening, nothing else.
func TestOffer_AKeyForEachGeneration(t *testing.T) {
	h := newHost(t)
	k := h.of(replaces(1))
	a, b := newGeneration(t, 4), newGeneration(t, 5)
	opening, err := k.Offer(2, "", h.suite)
	require.NoError(t, err)
	ofA, err := k.Offer(2, a.kid, h.suite)
	require.NoError(t, err)
	ofB, err := k.Offer(2, b.kid, h.suite)
	require.NoError(t, err)
	require.False(t, ofA.Equal(opening), "a generation's key is not the opening's")
	require.False(t, ofA.Equal(ofB), "a key is for one generation")
	again, err := k.Offer(2, a.kid, h.suite)
	require.NoError(t, err)
	require.True(t, again.Equal(ofA))
	otherDealer, err := k.Offer(3, a.kid, h.suite)
	require.NoError(t, err)
	require.False(t, otherDealer.Equal(ofA), "and for one dealer")

	priv, err := k.Offered(2, a.kid, escrow.KeyTag(ofA))
	require.NoError(t, err)
	require.True(t, priv.PublicKey().Equal(ofA))
	priv.Clear()
	for name, c := range map[string]struct {
		keyID, tag string
	}{
		"the key of one generation as another's":   {b.kid, escrow.KeyTag(ofA)},
		"the key of a generation as the opening's": {"", escrow.KeyTag(ofA)},
		"the opening's key as a generation's":      {a.kid, escrow.KeyTag(opening)},
	} {
		_, err := k.Offered(2, c.keyID, c.tag)
		require.ErrorIs(t, err, ErrNotOffered, name)
	}
	_, err = k.Offered(2, "a key", escrow.KeyTag(ofA))
	require.ErrorIs(t, err, ErrNotOffered)
	_, err = k.Offer(2, "a key", h.suite)
	require.ErrorContains(t, err, `a key is offered for the generation of a genome key, or for an opening; "a key" is neither`)

	live, err := k.LiveOffers()
	require.NoError(t, err)
	require.ElementsMatch(t, []LiveOffer{{2, "", escrow.KeyTag(opening)}, {2, a.kid, escrow.KeyTag(ofA)}, {2, b.kid, escrow.KeyTag(ofB)}, {3, a.kid, escrow.KeyTag(otherDealer)}}, live)
	// Given up, the key of one generation goes, its record names the
	// generation, and the dealer's other keys stay.
	require.NoError(t, k.Spend(2, escrow.KeyTag(ofA), WhyGivenUp, at))
	_, err = k.Offered(2, a.kid, escrow.KeyTag(ofA))
	require.ErrorIs(t, err, ErrSpent)
	spent, err := k.Spent(2)
	require.NoError(t, err)
	require.Len(t, spent, 1)
	require.Equal(t, a.kid, spent[0].KeyID)
	for keyID, pub := range map[string]escrow.PublicKey{"": opening, b.kid: ofB} {
		priv, err := k.Offered(2, keyID, escrow.KeyTag(pub))
		require.NoError(t, err, "the key for %q", keyID)
		priv.Clear()
	}
	// An envelope has one key: of one whose key is destroyed, none is made
	// again — the dealer asks for it again, and is answered that the key
	// is destroyed; another dealer's envelope of that generation is its own.
	_, err = k.Offer(2, a.kid, h.suite)
	require.ErrorIs(t, err, ErrSpent)
	require.ErrorContains(t, err, "the key offered dealer 2 for "+a.kid+" was "+escrow.KeyTag(ofA)+", and an envelope has one key")
	theirs, err := k.Offer(3, a.kid, h.suite)
	require.NoError(t, err)
	require.True(t, theirs.Equal(otherDealer))
	// Started again, the machine holds the same keys, and makes none for the
	// envelope whose key it destroyed.
	k = h.of(replaces(1))
	live, err = k.LiveOffers()
	require.NoError(t, err)
	require.ElementsMatch(t, []LiveOffer{{2, "", escrow.KeyTag(opening)}, {2, b.kid, escrow.KeyTag(ofB)}, {3, a.kid, escrow.KeyTag(otherDealer)}}, live)
	_, err = k.Offer(2, a.kid, h.suite)
	require.ErrorIs(t, err, ErrSpent)
}

// A destruction that a restart interrupted is finished when the
// re-dealing is opened again: a key the machine recorded as destroyed is
// not held after it.
func TestOffer_ADestructionInterruptedIsFinished(t *testing.T) {
	h := newHost(t)
	k := h.of(replaces(1))
	pub, err := k.Offer(2, "", h.suite)
	require.NoError(t, err)
	tag := escrow.KeyTag(pub)
	live := filepath.Join(k.dir, offerFile(2, ""))
	sealed, err := os.ReadFile(live)
	require.NoError(t, err)
	require.NoError(t, k.Spend(2, tag, WhyJoined, at))
	// The record is written, and the file is still there: the key opens
	// nothing and is no live offer — a record written is a destruction, as
	// in sharekeys (finding A1-4) —; spending it again finishes the wipe,
	// and its record says what it said.
	require.NoError(t, os.WriteFile(live, sealed, 0o600))
	_, err = k.Offered(2, "", tag)
	require.ErrorIs(t, err, ErrSpent)
	offers, err := k.LiveOffers()
	require.NoError(t, err)
	require.Empty(t, offers)
	record, err := os.ReadFile(filepath.Join(k.dir, spentFile(2, tag)))
	require.NoError(t, err)
	require.NoError(t, k.Spend(2, tag, WhyOver, at.Add(time.Hour)))
	require.NoFileExists(t, live)
	again, err := os.ReadFile(filepath.Join(k.dir, spentFile(2, tag)))
	require.NoError(t, err)
	require.Equal(t, string(record), string(again))
	// Put back once more: opening the re-dealing again finishes the wipe.
	require.NoError(t, os.WriteFile(live, sealed, 0o600))
	k = h.of(replaces(1))
	_, err = k.Offered(2, "", tag)
	require.ErrorIs(t, err, ErrSpent)
	require.NoFileExists(t, live)
	// A later key of the same dealer, of another envelope, is not touched
	// by an old record; the envelope of the old one has none again.
	_, err = k.Offer(2, "", h.suite)
	require.ErrorIs(t, err, ErrSpent)
	g := newGeneration(t, 4)
	next, err := k.Offer(2, g.kid, h.suite)
	require.NoError(t, err)
	k = h.of(replaces(1))
	_, err = k.Offered(2, g.kid, escrow.KeyTag(next))
	require.NoError(t, err)

	// What is in the place of a key's file and is none stops the machine
	// there: it does not go on as if it held nothing.
	require.NoError(t, os.WriteFile(live, []byte("{}"), 0o600))
	_, err = h.open().Of(replaces(1))
	require.ErrorContains(t, err, offerFile(2, ""))
	_, err = k.Offer(2, "", h.suite)
	require.ErrorContains(t, err, "the key offered dealer 2")
	_, err = k.Offered(2, "", tag)
	require.ErrorContains(t, err, offerFile(2, ""))
	require.ErrorContains(t, k.Spend(2, escrow.KeyTag(next), WhyOver, at), offerFile(2, ""))
	// A sealed key whose name is not its key's; and a directory where the
	// file should be.
	require.NoError(t, os.WriteFile(live, []byte(strings.Replace(string(sealed), `"escrow_key": "`+tag, `"escrow_key": "`+strings.Repeat("0", 16), 1)), 0o600))
	_, err = k.Offer(2, "", h.suite)
	require.ErrorContains(t, err, "the key offered dealer 2")
	_, err = k.Offered(2, "", strings.Repeat("0", 16))
	require.ErrorContains(t, err, offerFile(2, ""))
	require.NoError(t, os.Remove(live))
	require.NoError(t, os.Mkdir(live, 0o700))
	_, err = k.Offer(2, "", h.suite)
	require.ErrorContains(t, err, "is not a regular file")
	_, err = k.Offered(2, "", tag)
	require.ErrorContains(t, err, "is not a regular file")
}

func TestOffer_TheRecordsOfSpentKeysAreBounded(t *testing.T) {
	h := newHost(t)
	k := h.of(replaces(1))
	// Each of another envelope: an envelope has one key.
	kid := func(n int) string { return fmt.Sprintf("genome-%012x-g%d-%012x", n+1, n, n+1) }
	var first string
	for i := 0; i < MaxSpentKept+2; i++ {
		pub, err := k.Offer(2, kid(i), h.suite)
		require.NoError(t, err)
		if i == 0 {
			first = escrow.KeyTag(pub)
		}
		require.NoError(t, k.Spend(2, escrow.KeyTag(pub), WhyJoined, at.Add(time.Duration(i)*time.Second)))
	}
	spent, err := k.Spent(2)
	require.NoError(t, err)
	require.Len(t, spent, MaxSpentKept)
	require.Equal(t, at.Add(2*time.Second), spent[0].At, "the oldest are the ones forgotten")
	_, err = k.Offered(2, kid(0), first)
	require.ErrorIs(t, err, ErrNotOffered, "a record no longer kept names nothing")
	_, err = k.Offer(2, kid(2), h.suite)
	require.ErrorIs(t, err, ErrSpent, "an envelope whose record is kept has no key again")
	// A record that is not what its name says.
	path := filepath.Join(k.dir, spentFile(2, spent[0].Key))
	require.NoError(t, os.WriteFile(path, []byte(`{"schema":"`+SpentSchema+`"}`), 0o600))
	_, err = k.Spent(2)
	require.ErrorContains(t, err, "is not the record of that key's destruction")
	require.NoError(t, os.WriteFile(path, []byte(`{"more":1}`), 0o600))
	_, err = k.Spent(2)
	require.ErrorContains(t, err, "unknown field")
	// The record of a key offered another dealer, laid under this dealer's
	// name.
	other, err := json.Marshal(Spent{Schema: SpentSchema, Redealing: replaces(1).ID(), Dealer: 3, Key: spent[0].Key, Suite: spent[0].Suite, PublicKeyPEM: spent[0].PublicKeyPEM, Why: WhyJoined, At: at})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, other, 0o600))
	_, err = k.Spent(2)
	require.ErrorContains(t, err, "is not the record of that key's destruction")
	for _, after := range []string{` {}`, `}`, `]`, "\n}"} {
		require.NoError(t, os.WriteFile(path, []byte(`{"schema":"`+SpentSchema+`"}`+after), 0o600))
		_, err = k.Spent(2)
		require.ErrorContains(t, err, "trailing data", "%q after the record", after)
	}
	require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte(" "), maxSmallBytes+1), 0o600))
	_, err = k.Spent(2)
	require.ErrorContains(t, err, "over 65536")
}

func TestSaid_IsKeptAsItCame(t *testing.T) {
	h := newHost(t)
	k := h.of(replaces(1))
	g := newGeneration(t, 4)
	two, three := dealing(t, replaces(1), 2, g), dealing(t, replaces(1), 3, g)
	d2, err := k.Put(Dealing, 2, two)
	require.NoError(t, err)
	require.Equal(t, statement.Digest(two), d2)
	again, err := k.Put(Dealing, 2, two)
	require.NoError(t, err)
	require.Equal(t, d2, again)
	d3, err := k.Put(Dealing, 3, three)
	require.NoError(t, err)
	later := dealing(t, replaces(1), 2, newGeneration(t, 5))
	dl, err := k.Put(Dealing, 2, later)
	require.NoError(t, err)
	_, err = k.Put(Acceptance, 1, []byte("an acceptance"))
	require.NoError(t, err)
	// A dealing the machine did not take is kept apart from those it took.
	_, err = k.Put(Refused, 2, []byte("a dealing that shows a fault"))
	require.NoError(t, err)
	_, err = k.Put(InForce, 3, []byte("a record in force"))
	require.NoError(t, err)
	_, err = k.Put(Accusation, 1, []byte("an accusation"))
	require.NoError(t, err)

	// Started again: what was said is there, by place and by digest.
	k = h.of(replaces(1))
	said, err := k.Said(Dealing)
	require.NoError(t, err)
	want := []Statement{{Dealing, 2, d2, two}, {Dealing, 2, dl, later}, {Dealing, 3, d3, three}}
	if dl < d2 {
		want[0], want[1] = want[1], want[0]
	}
	require.Equal(t, want, said)
	for kind, raw := range map[Kind]string{Acceptance: "an acceptance", InForce: "a record in force", Accusation: "an accusation", Refused: "a dealing that shows a fault"} {
		said, err := k.Said(kind)
		require.NoError(t, err)
		require.Len(t, said, 1)
		require.Equal(t, raw, string(said[0].Raw))
		require.Equal(t, statement.Digest([]byte(raw)), said[0].Digest)
	}
	none, err := h.of(replaces(2)).Said(Dealing)
	require.NoError(t, err)
	require.Empty(t, none, "of another re-dealing")

	for name, c := range map[string]struct {
		kind  Kind
		place uint32
		raw   []byte
		says  string
	}{
		"of no kind the store keeps":          {"offer", 2, two, `a statement of kind "offer" is not kept`},
		"that says nothing":                   {Dealing, 2, nil, "a statement of 0 bytes"},
		"a record in force too long":          {InForce, 2, bytes.Repeat([]byte(" "), statement.MaxBytes+1), `one of kind "in-force" is 1 to 65536`},
		"an accusation too long":              {Accusation, 2, bytes.Repeat([]byte(" "), statement.MaxBytes+1), `one of kind "accusation" is 1 to 65536`},
		"a dealing too long":                  {Dealing, 2, bytes.Repeat([]byte(" "), statement.MaxDealingBytes+1), `one of kind "dealing" is 1 to 4194304`},
		"a dealing it did not take, too long": {Refused, 2, bytes.Repeat([]byte(" "), statement.MaxDealingBytes+1), `one of kind "refused" is 1 to 4194304`},
		"of a machine in no place":            {Dealing, 0, two, "a statement of the machine in place 0"},
		"of a machine in a place past all":    {Acceptance, 256, two, "a statement of the machine in place 256"},
	} {
		_, err := k.Put(c.kind, c.place, c.raw)
		require.ErrorContains(t, err, c.says, name)
	}
	_, err = k.Said("offer")
	require.NoError(t, err)

	// Nothing in the directory is taken on its word: a statement changed
	// where it lies is not the one its name says.
	path := filepath.Join(k.dir, saidFile(Dealing, 3, d3))
	require.NoError(t, os.WriteFile(path, append(bytes.Clone(three), ' '), 0o600))
	_, err = k.Said(Dealing)
	require.ErrorContains(t, err, "is not the statement its name says")
	g6 := newGeneration(t, 6)
	_, err = k.Deal(dealing(t, replaces(1), 2, g6), ownOf(g6))
	require.ErrorContains(t, err, "is not the statement its name says", "and nothing is dealt on what cannot be read")
}

// A custodian deals its share of a generation once in a re-dealing. The
// store holds that: a dealing of its own is kept with the sub-shares it
// dealt itself, before it leaves, and a second that names a generation the
// first named is refused.
func TestDeal_OnceForAGeneration(t *testing.T) {
	h := newHost(t)
	r := replaces(1)
	k := h.of(r)
	g4, g5, g6 := newGeneration(t, 4), newGeneration(t, 5), newGeneration(t, 6)
	first := dealing(t, r, 2, g4, g5)
	digest, err := k.Deal(first, ownOf(g4, g5))
	require.NoError(t, err)
	require.Equal(t, statement.Digest(first), digest)
	said, err := k.Said(Dealing)
	require.NoError(t, err)
	require.Equal(t, []Statement{{Dealing, 2, digest, first}}, said)

	// Started again: the dealing and what the dealer dealt itself.
	k = h.of(r)
	mine, err := k.Own(digest)
	require.NoError(t, err)
	require.Len(t, mine, 2)
	require.Equal(t, g4.subs[1].Bytes(), mine[g4.kid].Bytes())
	require.Equal(t, g5.subs[1].Bytes(), mine[g5.kid].Bytes())
	same, err := k.Deal(first, ownOf(g4, g5))
	require.NoError(t, err, "the same dealing, kept again")
	require.Equal(t, digest, same)

	// Another dealing of a generation it has dealt: of one, of both, and
	// with a later one beside it.
	redealt := newGeneration(t, 5)
	redealt.kid = g5.kid
	for name, raw := range map[string][]byte{
		"the second generation again":     dealing(t, r, 2, redealt),
		"both again, dealt anew":          dealing(t, r, 2, newGenerationOf(t, g4), redealt),
		"a later one, and an earlier one": dealing(t, r, 2, redealt, g6),
	} {
		gens := map[string]keyshare.SubShare{}
		_, kids, _, err := generations(raw)
		require.NoError(t, err)
		for _, kid := range kids {
			gens[kid] = g6.subs[1]
		}
		_, err = k.Deal(raw, gens)
		require.ErrorIs(t, err, ErrDealtBefore, name)
	}
	said, err = k.Said(Dealing)
	require.NoError(t, err)
	require.Len(t, said, 1, "what is refused is not kept")
	// A generation it has not dealt goes in a dealing of its own; and
	// another re-dealing of the same generations is another re-dealing.
	next := dealing(t, r, 2, g6)
	later, err := k.Deal(next, ownOf(g6))
	require.NoError(t, err)
	_, err = h.of(replaces(2)).Deal(dealing(t, replaces(2), 2, g4, g5), ownOf(g4, g5))
	require.NoError(t, err)
	// The dealing of another dealer names the same generations, as it must.
	_, err = k.Put(Dealing, 3, dealing(t, r, 3, g4, g5))
	require.NoError(t, err)
	_, err = k.Deal(dealing(t, r, 2, newGeneration(t, 7)), ownOf(newGeneration(t, 7)))
	require.Error(t, err, "the sub-shares of another generation than the dealing names")
	g7 := newGeneration(t, 7)
	_, err = k.Deal(dealing(t, r, 2, g7), ownOf(g7))
	require.NoError(t, err, "what another dealer dealt is no dealing of this machine's")

	for name, c := range map[string]struct {
		raw   []byte
		dealt map[string]keyshare.SubShare
		says  string
	}{
		"with a sub-share too few":           {dealing(t, r, 2, newGeneration(t, 8), newGeneration(t, 9)), ownOf(g4), "is kept with the dealer's own sub-share of each; 1 are given"},
		"with the sub-share of another":      {dealing(t, r, 2, g4), map[string]keyshare.SubShare{g4.kid: g4.subs[0]}, "the dealer's own sub-share of " + g4.kid + " is not among those given"},
		"of another re-dealing":              {dealing(t, replaces(2), 2, g4), ownOf(g4), "the dealing is of another re-dealing than this one"},
		"what is no dealing":                 {[]byte("a dealing"), nil, "a dealing:"},
		"a dealing of a machine of no place": {[]byte(strings.Replace(string(dealing(t, r, 2)), `"place": 2`, `"place": 0`, 1)), nil, "a dealing of the machine in place 0"},
	} {
		_, err := k.Deal(c.raw, c.dealt)
		require.ErrorContains(t, err, c.says, name)
	}

	// What it dealt itself is sealed to this machine, at this dealing of
	// this re-dealing.
	moved := &host{t: t, dir: h.dir, sealing: chip(t, "another-image"), suite: h.suite}
	_, err = moved.of(r).Own(digest)
	require.ErrorContains(t, err, "do not open on this host")
	ownFile := filepath.Join(k.dir, "own-"+digest+".json")
	body, err := os.ReadFile(ownFile)
	require.NoError(t, err)
	laterBody, err := os.ReadFile(filepath.Join(k.dir, "own-"+later+".json"))
	require.NoError(t, err)
	// And in this re-dealing: the same file, said to be another re-dealing's
	// and laid in its directory, opens there no more than here.
	elsewhere := h.of(replaces(2))
	require.NoError(t, os.WriteFile(filepath.Join(elsewhere.dir, "own-"+digest+".json"), []byte(strings.Replace(string(body), r.ID(), replaces(2).ID(), 1)), 0o600))
	_, err = elsewhere.Own(digest)
	require.ErrorContains(t, err, "do not open on this host")
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, "own-"+later+".json"), body, 0o600))
	_, err = k.Own(later)
	require.ErrorContains(t, err, "is of another")
	for name, c := range map[string]struct{ body, says string }{
		"what is no file of sub-shares":                     {`{"more":1}`, "unknown field"},
		"sub-shares that are none":                          {strings.Replace(string(body), `"sealed": "`, `"sealed": "AAAA`, 1), "do not open on this host"},
		"the sub-shares of another dealing, under its name": {swap(t, body, laterBody, "sealed"), "do not open on this host"},
	} {
		require.NoError(t, os.WriteFile(ownFile, []byte(c.body), 0o600))
		_, err = k.Own(digest)
		require.ErrorContains(t, err, c.says, name)
	}
	require.NoError(t, os.WriteFile(ownFile, body, 0o600))
	_, err = k.Own("../" + redealingFile)
	require.ErrorContains(t, err, "names no dealing")
	_, err = k.Own(strings.Repeat("0", 64))
	require.ErrorIs(t, err, ErrNoShare)

	// Joined, they are wiped; the dealing stays, and is not dealt again.
	require.ErrorContains(t, k.DropOwn("the first"), "names no dealing")
	require.NoError(t, k.DropOwn(digest))
	require.NoError(t, k.DropOwn(digest))
	_, err = k.Own(digest)
	require.ErrorIs(t, err, ErrNoShare)
	_, err = k.Deal(dealing(t, r, 2, redealt), map[string]keyshare.SubShare{g5.kid: g5.subs[1]})
	require.ErrorIs(t, err, ErrDealtBefore)
	same, err = k.Deal(first, ownOf(g4, g5))
	require.NoError(t, err)
	require.Equal(t, digest, same)
	_, err = k.Own(digest)
	require.ErrorIs(t, err, ErrNoShare, "what was wiped is not written again")

	// What opens on this machine at the right place and is no sub-shares,
	// or a sub-share that is none.
	for name, c := range map[string]struct{ plain, says string }{
		"what is no sub-shares":    {"not sub-shares", "the sub-shares of the dealing " + later[:12]},
		"a sub-share that is none": {`{"` + g6.kid + `":"AAAA"}`, "the sub-share of " + g6.kid + " in the dealing " + later[:12]},
	} {
		sealed, err := h.sealing.Sealer.Seal([]byte(c.plain), k.aad(OwnSchema, later))
		require.NoError(t, err)
		file, err := json.Marshal(struct {
			Schema         string `json:"schema"`
			TEE            string `json:"tee"`
			MeasurementHex string `json:"measurement_hex"`
			Redealing      string `json:"redealing"`
			Dealing        string `json:"dealing"`
			Sealed         []byte `json:"sealed"`
		}{OwnSchema, string(h.sealing.Provider), hex.EncodeToString(h.sealing.Measurement), r.ID(), later, sealed})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(k.dir, "own-"+later+".json"), file, 0o600))
		_, err = k.Own(later)
		require.ErrorContains(t, err, c.says, name)
	}
	// A kept dealing of its own place that cannot be read as one: the
	// machine cannot say what it has dealt, and deals nothing.
	_, err = k.Put(Dealing, 2, []byte("what is no dealing"))
	require.NoError(t, err)
	g9 := newGeneration(t, 9)
	_, err = k.Deal(dealing(t, r, 2, g9), ownOf(g9))
	require.ErrorContains(t, err, "a dealing:")
}

// newGenerationOf is another dealing of the same generation.
func newGenerationOf(t *testing.T, g generation) generation {
	t.Helper()
	subs, dealing, err := keyshare.Deal(g.shares[1], g.old, 2, []uint32{1, 2, 3}, rand.Reader)
	require.NoError(t, err)
	g.subs, g.fresh = subs, dealing.Fresh
	return g
}

// A dealing is kept with what the dealer dealt itself, or not at all: the
// sub-shares of a dealing whose statement was never written are wiped when
// the machine starts again. That dealing never left.
func TestDeal_ADealingThatNeverLeftIsUndone(t *testing.T) {
	h := newHost(t)
	r := replaces(1)
	k := h.of(r)
	g := newGeneration(t, 4)
	// The other dealer has dealt the generation, as it must: that is no
	// dealing of this machine's.
	_, err := k.Put(Dealing, 3, dealing(t, r, 3, g))
	require.NoError(t, err)
	raw := dealing(t, r, 2, g)
	digest, err := k.Deal(raw, ownOf(g))
	require.NoError(t, err)
	// As a restart between the two writes leaves it.
	require.NoError(t, os.Remove(filepath.Join(k.dir, saidFile(Dealing, 2, digest))))
	_, err = k.Own(digest)
	require.NoError(t, err)
	k = h.of(r)
	_, err = k.Own(digest)
	require.ErrorIs(t, err, ErrNoShare)
	require.NoFileExists(t, filepath.Join(k.dir, "own-"+digest+".json"))
	// A dealer with nothing to deal yet says so in a dealing of no
	// generation, once: a second, made at another moment, is refused, and
	// what it has to deal later goes in a dealing of its own.
	later := h.of(replaces(2))
	empty := dealing(t, replaces(2), 2)
	_, err = later.Deal(empty, nil)
	require.NoError(t, err)
	_, err = later.Deal(empty, nil)
	require.NoError(t, err, "the same dealing, kept again")
	again := []byte(strings.Replace(string(empty), `"at": "2026-11-20T18:00:00Z"`, `"at": "2026-11-20T18:00:01Z"`, 1))
	require.NotEqual(t, empty, again)
	_, err = later.Deal(again, nil)
	require.ErrorIs(t, err, ErrDealtBefore)
	require.ErrorContains(t, err, "it has dealt no generation in the dealing")
	_, err = later.Deal(dealing(t, replaces(2), 2, g), ownOf(g))
	require.NoError(t, err)
	// And the generation is dealt, once, by a dealing that is kept.
	redealt := newGenerationOf(t, g)
	other := dealing(t, r, 2, redealt)
	_, err = k.Deal(other, ownOf(redealt))
	require.NoError(t, err)
	_, err = k.Deal(raw, ownOf(g))
	require.ErrorIs(t, err, ErrDealtBefore)
}

// A share of a new sharing is kept only when it checks, sealed to this
// chip, and destroyed once.
func TestShare_IsKeptCheckedAndDestroyedOnce(t *testing.T) {
	h := newHost(t)
	r := replaces(1)
	k := h.of(r)
	g4, g5 := newGeneration(t, 4), newGeneration(t, 5)
	require.NoError(t, k.PutShare(g4.kid, g4.shares[1], g4.old))
	require.NoError(t, k.PutShare(g4.kid, g4.shares[1], g4.old), "the same share, kept again")
	require.NoError(t, k.PutShare(g5.kid, g5.shares[1], g5.old))

	k = h.of(r)
	sh, cm, err := k.Share(g4.kid)
	require.NoError(t, err)
	require.Equal(t, g4.shares[1].Bytes(), sh.Bytes())
	require.Equal(t, g4.old.ID(), cm.ID())
	held, err := k.Shares()
	require.NoError(t, err)
	require.Equal(t, []Held{{KeyID: g4.kid, Sharing: g4.old.ID(), Index: 2}, {KeyID: g5.kid, Sharing: g5.old.ID(), Index: 2}}, held)
	_, _, err = h.of(replaces(2)).Share(g4.kid)
	require.ErrorIs(t, err, ErrNoShare, "of another re-dealing")

	other := newGeneration(t, 4)
	for name, c := range map[string]struct {
		kid   string
		share keyshare.Share
		cm    keyshare.Commitments
		says  string
	}{
		"a share that does not check":         {g4.kid, g4.shares[0], other.old, "a share to keep"},
		"commitments that are none":           {g4.kid, g4.shares[1], keyshare.Commitments{[]byte("no point")}, "a share to keep"},
		"what is no genome key":               {"a key", g4.shares[1], g4.old, `"a key" is not a genome key id`},
		"a share of another sharing of a key": {g4.kid, other.shares[1], other.old, "a share of another sharing of " + g4.kid + " is kept in this re-dealing"},
	} {
		require.ErrorContains(t, k.PutShare(c.kid, c.share, c.cm), c.says, name)
	}
	_, _, err = k.Share("a key")
	require.ErrorContains(t, err, "is not a genome key id")
	_, _, err = k.Share(other.kid)
	require.ErrorIs(t, err, ErrNoShare)

	// Sealed to this machine, at this key of this re-dealing: the file opens
	// on no other, and is no share of another key.
	moved := &host{t: t, dir: h.dir, sealing: chip(t, "another-image"), suite: h.suite}
	_, _, err = moved.of(r).Share(g4.kid)
	require.ErrorContains(t, err, "does not open on this host")
	name4, err := shareName(g4.kid)
	require.NoError(t, err)
	name5, err := shareName(g5.kid)
	require.NoError(t, err)
	body4, err := os.ReadFile(filepath.Join(k.dir, name4+".json"))
	require.NoError(t, err)
	body5, err := os.ReadFile(filepath.Join(k.dir, name5+".json"))
	require.NoError(t, err)
	for name, c := range map[string]struct{ body, says string }{
		"the file of another key's share":            {string(body5), "is of another"},
		"the commitments of another sharing":         {swap(t, body4, body5, "commitments"), "is of another"},
		"another sharing named, and its commitments": {swap(t, swap2(t, body4, body5, "sharing"), body5, "commitments"), "does not open on this host"},
		"another index":              {strings.Replace(string(body4), `"index": 2`, `"index": 3`, 1), "does not open on this host"},
		"what is no file of a share": {`{"more":1}`, "unknown field"},
	} {
		require.NoError(t, os.WriteFile(filepath.Join(k.dir, name4+".json"), []byte(c.body), 0o600))
		_, _, err = k.Share(g4.kid)
		require.ErrorContains(t, err, c.says, name)
		_, err = k.Shares()
		if strings.Contains(c.body, "more") {
			require.ErrorContains(t, err, "unknown field", name)
		}
	}
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, name4+".json"), body4, 0o600))

	// The same file, said to be another re-dealing's and laid in its
	// directory, opens there no more than here.
	next := h.of(replaces(2))
	require.NoError(t, os.WriteFile(filepath.Join(next.dir, name4+".json"), []byte(strings.Replace(string(body4), r.ID(), replaces(2).ID(), 1)), 0o600))
	_, _, err = next.Share(g4.kid)
	require.ErrorContains(t, err, "does not open on this host")
	require.NoError(t, os.Remove(filepath.Join(next.dir, name4+".json")))

	// What opens on this machine at the right place and is no share, or a
	// share that does not check against the commitments it lies with; and
	// a file of a share that is none where a share is to be kept.
	for name, plain := range map[string][]byte{"what is no share": []byte("no share"), "the share of another sharing": other.shares[1].Bytes()} {
		sealed, err := h.sealing.Sealer.Seal(plain, k.aad(ShareSchema, g4.kid, g4.old.ID(), "2"))
		require.NoError(t, err)
		var f map[string]any
		require.NoError(t, json.Unmarshal(body4, &f))
		f["sealed"] = sealed
		file, err := json.Marshal(f)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(k.dir, name4+".json"), file, 0o600))
		_, _, err = k.Share(g4.kid)
		require.ErrorContains(t, err, "the share of "+g4.kid+":", name)
	}
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, name4+".json"), []byte(`{"schema":"another"}`), 0o600))
	require.ErrorContains(t, k.PutShare(g4.kid, g4.shares[1], g4.old), "is of another")
	_, err = k.Shares()
	require.ErrorContains(t, err, "not the file of a share of this re-dealing")
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, name4+".json"), body4, 0o600))

	// Destroyed: the record first, then the file; once.
	require.ErrorContains(t, k.DestroyShare(g4.kid, time.Time{}), "a destruction says when")
	require.ErrorContains(t, k.DestroyShare("a key", at), "is not a genome key id")
	require.ErrorIs(t, k.DestroyShare(other.kid, at), ErrNoShare)
	require.NoError(t, k.DestroyShare(g4.kid, at))
	require.NoError(t, k.DestroyShare(g4.kid, at.Add(time.Hour)))
	_, _, err = k.Share(g4.kid)
	require.ErrorIs(t, err, ErrShareDestroyed)
	require.ErrorIs(t, k.PutShare(g4.kid, g4.shares[1], g4.old), ErrShareDestroyed, "a share destroyed is not kept again")
	held, err = k.Shares()
	require.NoError(t, err)
	require.Equal(t, []Held{{KeyID: g4.kid, Sharing: g4.old.ID(), Index: 2, DestroyedAt: at}, {KeyID: g5.kid, Sharing: g5.old.ID(), Index: 2}}, held)

	// The record is written, and the file is still there: the share opens
	// nothing — a record written is a destruction, as in sharekeys (finding
	// A1-4) —, it is listed once, as destroyed, and destroying it again
	// finishes the wipe and leaves its record as it was.
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, name4+".json"), body4, 0o600))
	_, _, err = k.Share(g4.kid)
	require.ErrorIs(t, err, ErrShareDestroyed)
	held, err = k.Shares()
	require.NoError(t, err)
	require.Equal(t, []Held{{KeyID: g4.kid, Sharing: g4.old.ID(), Index: 2, DestroyedAt: at}, {KeyID: g5.kid, Sharing: g5.old.ID(), Index: 2}}, held)
	record, err := os.ReadFile(filepath.Join(k.dir, name4+".destroyed.json"))
	require.NoError(t, err)
	require.NoError(t, k.DestroyShare(g4.kid, at.Add(2*time.Hour)))
	require.NoFileExists(t, filepath.Join(k.dir, name4+".json"))
	again, err := os.ReadFile(filepath.Join(k.dir, name4+".destroyed.json"))
	require.NoError(t, err)
	require.Equal(t, string(record), string(again))

	// A destruction that a restart interrupted is finished: the record is
	// written, and the file is still there.
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, name4+".json"), body4, 0o600))
	k = h.of(r)
	require.NoFileExists(t, filepath.Join(k.dir, name4+".json"))
	_, _, err = k.Share(g4.kid)
	require.ErrorIs(t, err, ErrShareDestroyed)
	_, _, err = k.Share(g5.kid)
	require.NoError(t, err)
	// A record that is none.
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, name4+".destroyed.json"), []byte(`{"schema":"`+GoneSchema+`"}`), 0o600))
	_, err = k.Shares()
	require.ErrorContains(t, err, "not the record of a share's destruction")
}

// swap puts the value of a field of one file's JSON into another's.
func swap(t *testing.T, into, from []byte, field string) string {
	t.Helper()
	var a, b map[string]any
	require.NoError(t, json.Unmarshal(into, &a))
	require.NoError(t, json.Unmarshal(from, &b))
	a[field] = b[field]
	out, err := json.Marshal(a)
	require.NoError(t, err)
	return string(out)
}

func swap2(t *testing.T, into, from []byte, field string) []byte {
	t.Helper()
	return []byte(swap(t, into, from, field))
}

// A machine that came into a set keeps the lineage it was shown, as it
// came: a restart finds it, a later one takes its place, and the store
// that was shown none has none. It lies beside the re-dealings and is none
// of them.
func TestStore_KeepsTheLineageItsMachineWasShown(t *testing.T) {
	h := newHost(t)
	s := h.open()
	got, err := s.Lineage()
	require.NoError(t, err)
	require.Nil(t, got, "a machine that was shown no lineage keeps none")

	first := []byte(`{"schema":"vault-genome/custody-lineage/v1","steps":[{"redealing":"one"}]}`)
	require.NoError(t, s.PutLineage(first))
	got, err = h.open().Lineage()
	require.NoError(t, err)
	require.Equal(t, first, got, "as it came, after a restart")
	longer := []byte(`{"schema":"vault-genome/custody-lineage/v1","steps":[{"redealing":"one"},{"redealing":"two"}]}`)
	require.NoError(t, s.PutLineage(longer))
	got, err = s.Lineage()
	require.NoError(t, err)
	require.Equal(t, longer, got, "the one shown later, in place of the one before")
	info, err := os.Stat(filepath.Join(h.dir, "lineage.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	all, err := s.Redealings()
	require.NoError(t, err)
	require.Empty(t, all, "a lineage is no re-dealing of the store's")

	// What is no lineage to keep: nothing, and more than one may be.
	require.ErrorContains(t, s.PutLineage(nil), "a lineage of 0 bytes")
	require.ErrorContains(t, s.PutLineage(make([]byte, MaxLineageBytes+1)), "one is 1 to 16777216")
	require.NoError(t, s.PutLineage(bytes.Repeat([]byte{'x'}, MaxLineageBytes)))
	got, err = s.Lineage()
	require.NoError(t, err)
	require.Len(t, got, MaxLineageBytes)
	require.NoError(t, s.PutLineage(longer))

	// What the store cannot read is said, and is not "none": a file where
	// the lineage lies that is larger than one may be, what is no file, and
	// a store that is closed.
	path := filepath.Join(h.dir, "lineage.json")
	require.NoError(t, os.WriteFile(path, make([]byte, MaxLineageBytes+1), 0o600))
	_, err = s.Lineage()
	require.ErrorContains(t, err, "lineage.json is 16777217 bytes, over 16777216")
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o700))
	_, err = s.Lineage()
	require.ErrorContains(t, err, "lineage.json is not a regular file")
	require.ErrorContains(t, s.PutLineage(longer), "kept: ")
	require.NoError(t, os.Remove(path))
	if os.Geteuid() != 0 {
		require.NoError(t, os.Chmod(h.dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(h.dir, 0o700) })
		require.ErrorContains(t, s.PutLineage(longer), "kept: ")
		require.NoError(t, os.Chmod(h.dir, 0o700))
	}
	require.NoError(t, s.PutLineage(longer))
	got, err = s.Lineage()
	require.NoError(t, err)
	require.Equal(t, longer, got)
}
