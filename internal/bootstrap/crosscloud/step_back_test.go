// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// The standby steps back (ADR 0042, decision 6). It names the newest
// generation it holds whole; a custodian that found that generation
// wanting says so, in a refusal under its signature, given in its own
// handshake. When so many have refused it that as many as the threshold
// can no longer release it — two of three — the standby names the
// generation before.

const sealedLate = "generation was sealed after the cutoff"

// answers has the custodian come to the destination as a custodian does:
// it learns the key being assembled from the destination's attested
// answer, releases its share of it when it vouches for that generation,
// and refuses it — with the reason, under its signature — when it does
// not. left is what is left of its decision.
func (f *custodyFixture) answers(index uint32, left stdtime.Duration, vouches func(ids.KeyID) bool, holds ...genomeKey) (ids.KeyID, kms.CoordinationResult, error) {
	var asked ids.KeyID
	res, err := f.coords[index].CoordinateRestore(context.Background(), kms.CoordinationRequest{
		DecisionID:          ids.DecisionID(fmt.Sprintf("dec-of-custodian-%d", index)),
		DestinationKind:     tee.ProviderSimulated,
		DestinationEndpoint: "https://standby.test",
		OpenFor:             func() stdtime.Duration { return left },
		Share: func(named kms.Named) ([]kms.KeyMaterial, error) {
			assembling := named.KeyID
			asked = assembling
			if !vouches(assembling) {
				return nil, &kms.NotVouched{KeyID: assembling, Index: index, Why: errors.New(sealedLate)}
			}
			for _, g := range holds {
				if g.kid == assembling {
					return []kms.KeyMaterial{g.material(index)}, nil
				}
			}
			return nil, fmt.Errorf("custodian %d holds no share of %s", index, assembling)
		},
	})
	return asked, res, err
}

// only vouches for the keys given, and all for every key.
func only(kids ...ids.KeyID) func(ids.KeyID) bool {
	return func(kid ids.KeyID) bool {
		for _, k := range kids {
			if k == kid {
				return true
			}
		}
		return false
	}
}

func all(ids.KeyID) bool { return true }

const tenMinutes = 10 * stdtime.Minute

// steppingFixture is a destination that holds the generations given
// whole, the newest first.
func steppingFixture(t *testing.T, tune func(*Config), held ...genomeKey) *custodyFixture {
	t.Helper()
	n := &naming{kid: held[0].kid}
	for _, g := range held[1:] {
		n.older = append(n.older, g.kid)
	}
	return makeCustodyFixture(t, func(c *Config) {
		c.Custody.Assembling = n.assembling
		if tune != nil {
			tune(c)
		}
	})
}

// The quarantine, as two of three custodians hold it: the newest
// generation was sealed too late, and the one before was not. The
// standby names the newest; two custodians refuse it; the standby steps
// back, erases what it held of it, and names the one before; the
// custodians come again and give that key. What it stepped back from,
// and on whose refusals, is in what the key is delivered with: the
// receipt's custody section.
func TestStepBack_TwoRefusalsAndTheGenerationBefore(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	f := steppingFixture(t, nil, g5, g4)

	// Custodian three vouches for both, and comes first: its share of the
	// newest generation waits.
	asked, _, err := f.answers(3, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.kid, asked)
	require.Len(t, f.view(t).Keys[0].Held, 1)
	// A handshake of custodian three's answered while the newest was the
	// name, whose token comes after the step back.
	late := &faulty{f: f, index: 3}
	lateRequest, lateDecision, lateResp, err := late.handshake(t)
	require.NoError(t, err)

	// One refusal: counted, and nothing moves.
	asked, first, err := f.answers(1, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	require.Equal(t, g5.kid, asked)
	require.NotEmpty(t, first.RefusalID)
	v := f.view(t)
	require.Equal(t, string(g5.kid), v.Assembling, "one custodian does not send the destination back")
	require.Len(t, v.Keys[0].Held, 1)
	require.Len(t, v.Refused, 1)
	require.Equal(t, string(g5.kid), v.Refused[0].KeyID)
	require.EqualValues(t, 5, v.Refused[0].Generation)
	require.False(t, v.Refused[0].SteppedBack)
	require.Equal(t, []RefusalView{{CountedUntil: f.clock.Now().Add(tenMinutes).UTC(), Refusal: receipt.Refusal{
		Index: 1, Custodian: "custodian-1", DecisionID: "dec-of-custodian-1", RequestID: string(first.HandshakeRequestID), RefusalID: string(first.RefusalID), Reason: sealedLate}}}, v.Refused[0].Refusals)

	// The second: as many as the threshold can no longer release it.
	asked, second, err := f.answers(2, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	require.Equal(t, g5.kid, asked)
	v = f.view(t)
	require.Empty(t, v.Assembling, "it names nothing until its next handshake")
	require.Empty(t, v.Keys, "what it held of that generation is erased")
	require.True(t, v.Refused[0].SteppedBack)
	require.Len(t, v.Refused[0].Refusals, 2)
	_, err = f.receiver.HandleKeyReleaseToken(late.token(t, lateRequest, lateDecision, lateResp, craft{g: g5}))
	require.ErrorContains(t, err, fmt.Sprintf("this destination names no key at this moment — it has stepped back from key %q", g5.kid))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority), "%v", err)
	require.Nil(t, f.registered.key(g5.kid))

	// The custodians come again and are told the generation before.
	asked, _, err = f.answers(1, tenMinutes, only(g4.kid), g4, g5)
	require.NoError(t, err)
	require.Equal(t, g4.kid, asked)
	require.Equal(t, string(g4.kid), f.view(t).Assembling)
	asked, _, err = f.answers(2, tenMinutes, only(g4.kid), g4, g5)
	require.NoError(t, err)
	require.Equal(t, g4.kid, asked)
	require.Equal(t, g4.key, f.registered.key(g4.kid))
	require.Nil(t, f.registered.key(g5.kid), "the newer generation's key is never here")

	got := f.deliveries.all()
	require.Len(t, got, 1)
	require.Equal(t, []receipt.SteppedBack{{KeyID: string(g5.kid), Generation: 5, Refusals: []receipt.Refusal{
		{Index: 1, Custodian: "custodian-1", DecisionID: "dec-of-custodian-1", RequestID: string(first.HandshakeRequestID), RefusalID: string(first.RefusalID), Reason: sealedLate},
		{Index: 2, Custodian: "custodian-2", DecisionID: "dec-of-custodian-2", RequestID: string(second.HandshakeRequestID), RefusalID: string(second.RefusalID), Reason: sealedLate},
	}}}, got[0].Custody.SteppedBack)
	require.Len(t, got[0].Custody.Releases, 2)
	// As a receipt carries it: a valid custody section.
	rc := receipt.Receipt{Schema: receipt.SchemaV2, KeyID: string(g4.kid), Custody: got[0].Custody, Generation: 4}
	raw, err := json.Marshal(rc)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"stepped_back":[{"key_id":"`+string(g5.kid)+`","generation":5,"refusals":[{"index":1,"custodian":"custodian-1"`)

	// Once a key is assembled the name stays with it: custodian three,
	// which vouches for the newer generation too, is told the one that
	// was assembled, and its share of it is checked and not needed.
	asked, _, err = f.answers(3, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g4.kid, asked)
	require.Len(t, f.deliveries.all(), 1)
}

// One custodian does not send the destination back, however often it
// refuses: a custodian is counted once. The other two give the key of
// the newest generation, and nothing is stepped back from.
func TestStepBack_OneCustodianDoesNotSendItBack(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	f := steppingFixture(t, nil, g5, g4)

	for range 3 {
		asked, _, err := f.answers(2, tenMinutes, only(g4.kid), g4, g5)
		require.ErrorAs(t, err, new(*kms.NotVouched))
		require.Equal(t, g5.kid, asked, "it is told the newest generation every time")
	}
	v := f.view(t)
	require.Equal(t, string(g5.kid), v.Assembling)
	require.Len(t, v.Refused[0].Refusals, 1, "three refusals of one custodian are one")
	require.False(t, v.Refused[0].SteppedBack)

	_, _, err := f.answers(1, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	_, _, err = f.answers(3, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.key, f.registered.key(g5.kid))
	got := f.deliveries.all()
	require.Len(t, got, 1)
	require.Empty(t, got[0].Custody.SteppedBack)

	// A key that is assembled is not stepped back from, whoever refuses
	// it afterwards: it came of shares that were released.
	one := &faulty{f: f, index: 1}
	requestID, decisionID, resp, err := one.handshake(t)
	require.NoError(t, err)
	require.Equal(t, g5.kid, resp.Assembling)
	out, err := f.receiver.HandleKeyReleaseRefusal(one.refusal(t, requestID, decisionID, resp, nil))
	require.NoError(t, err)
	require.Equal(t, RefusalOutcome{Counted: 2}, out)
	v = f.view(t)
	require.Equal(t, string(g5.kid), v.Assembling)
	require.Equal(t, "assembled", v.Keys[0].State)
	asked, _, err := f.answers(3, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.kid, asked, "the name stays with the key that was assembled")
}

// refusal builds and signs the refusal the custodian gives in a handshake
// it made — of the key the destination named in it, with ten minutes of
// its decision left — as edit changes it.
func (c *faulty) refusal(t *testing.T, requestID ids.RequestID, decisionID ids.DecisionID, resp HandshakeResponse, edit func(*rr.ReleaseRefusal)) rr.ReleaseRefusal {
	t.Helper()
	keyHash := sha256.Sum256(resp.RecipientPublicKey)
	ref := rr.ReleaseRefusal{
		SchemaVersion: rr.SchemaVersionCurrent, RefusalID: ids.DecisionID(fmt.Sprintf("faulty-%d-ref-%d", c.index, c.n)), DecisionID: decisionID, RequestID: requestID,
		RecipientKeySHA256: keyHash[:], DestinationMeasurement: c.f.destMeasure, KeyID: resp.Assembling, Index: c.index, Reason: sealedLate,
		DecisionOpenMillis: tenMinutes.Milliseconds(), RefusedAt: stdtime.Date(2026, 11, 19, 12, 0, 0, 0, stdtime.UTC),
		SigningKeyID: c.signer(), Signature: []byte{0}, AuditEventID: "evt-refusal",
	}
	if edit != nil {
		edit(&ref)
	}
	require.NoError(t, ref.SignWith(c.f.source))
	return ref
}

// A refusal counts only as what it is: the word of a custodian the
// policy names, under its own index, for this TEE, given in a handshake
// this destination answered and that nothing has used, and of the key
// named in that handshake. What is not that is not counted; and a
// handshake is used up by the refusal given in it, as by a token.
func TestStepBack_WhatARefusalIsHeldTo(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	f := steppingFixture(t, nil, g5, g4)
	one, two := &faulty{f: f, index: 1}, &faulty{f: f, index: 2}

	for name, tc := range map[string]struct {
		who      *faulty
		edit     func(*rr.ReleaseRefusal)
		after    func(*rr.ReleaseRefusal) // once it is signed
		want     string
		category shared_errors.Category
		used     bool // whether the handshake is used up by it
	}{
		"not well formed": {one, func(r *rr.ReleaseRefusal) { r.Reason = "one\ntwo" }, nil,
			"reason: one line", shared_errors.CategoryStructural, false},
		"of a reason that says nothing": {one, func(r *rr.ReleaseRefusal) { r.Reason = "   " }, nil,
			"of more than spaces", shared_errors.CategoryStructural, false},
		"another schema version": {one, func(r *rr.ReleaseRefusal) { r.SchemaVersion = rr.SchemaVersionMax + 1 }, nil,
			"schema_version", shared_errors.CategoryStructural, false},
		"changed after it was signed": {one, nil, func(r *rr.ReleaseRefusal) { r.Reason = "another reason" },
			"the custodian's signature is invalid", shared_errors.CategoryIntegrity, false},
		"for another TEE": {one, func(r *rr.ReleaseRefusal) { r.DestinationMeasurement = make([]byte, len(r.DestinationMeasurement)) }, nil,
			"does not match the local TEE Measurement", shared_errors.CategoryIntegrity, false},
		"under a key that is no custodian's": {one, func(r *rr.ReleaseRefusal) { r.SigningKeyID = f.sourceKID }, nil,
			"is not a custodian's in this destination's failover policy", shared_errors.CategoryAuthority, false},
		"under another custodian's index": {one, func(r *rr.ReleaseRefusal) { r.Index = 3 }, nil,
			"the refusal names index 3; the custodian that signed it has index 1", shared_errors.CategoryIntegrity, false},
		"of a request that was never answered": {one, func(r *rr.ReleaseRefusal) { r.RequestID = "never-made" }, nil,
			`no outstanding handshake for request "never-made"`, shared_errors.CategoryIntegrity, false},
		"under another decision than its handshake's": {one, func(r *rr.ReleaseRefusal) { r.DecisionID = "another-decision" }, nil,
			`the refusal's decision "another-decision" does not match the handshake's decision`, shared_errors.CategoryIntegrity, true},
		"naming another key than the handshake's": {one, func(r *rr.ReleaseRefusal) { r.RecipientKeySHA256 = make([]byte, 32) }, nil,
			"names another key than the one this destination made for the handshake", shared_errors.CategoryIntegrity, true},
		"of another generation than the one named": {one, func(r *rr.ReleaseRefusal) { r.KeyID = g4.kid }, nil,
			fmt.Sprintf("the refusal is of key %q; in its handshake this destination said it is assembling %q", g4.kid, g5.kid), shared_errors.CategoryIntegrity, true},
	} {
		requestID, decisionID, resp, err := tc.who.handshake(t)
		require.NoError(t, err, name)
		ref := tc.who.refusal(t, requestID, decisionID, resp, tc.edit)
		if tc.after != nil {
			tc.after(&ref)
		}
		_, err = f.receiver.HandleKeyReleaseRefusal(ref)
		require.ErrorContains(t, err, tc.want, name)
		require.Equal(t, tc.category, shared_errors.CategoryOf(err), "%s: %v", name, err)
		require.Empty(t, f.view(t).Refused, "%s: nothing is counted", name)
		// What the handshake is still good for: its own refusal, unless
		// the one that was refused used it up.
		_, err = f.receiver.HandleKeyReleaseRefusal(tc.who.refusal(t, requestID, decisionID, resp, func(r *rr.ReleaseRefusal) { r.SigningKeyID = custodianKID(tc.who.index) }))
		if tc.used {
			require.ErrorContains(t, err, "no outstanding handshake", name)
		} else {
			require.NoError(t, err, "%s: the handshake was not used up by what was refused", name)
			// Start the next case with nothing counted.
			f.clock.Step(tenMinutes)
		}
		require.Empty(t, f.view(t).Refused, name)
	}

	// One custodian's refusal does not use up another's handshake: it is
	// refused first, and the handshake's own custodian still answers in it.
	requestID, decisionID, resp, err := one.handshake(t)
	require.NoError(t, err)
	stolen := two.refusal(t, requestID, decisionID, resp, nil)
	_, err = f.receiver.HandleKeyReleaseRefusal(stolen)
	require.ErrorContains(t, err, `the refusal is signed under key "custodian-2"; the handshake of request "`+string(requestID)+`" was signed under "custodian-1"`)
	out, err := f.receiver.HandleKeyReleaseRefusal(one.refusal(t, requestID, decisionID, resp, nil))
	require.NoError(t, err)
	require.Equal(t, RefusalOutcome{Counted: 1}, out)

	// A refusal is given once: the same one again finds its handshake
	// used. One custodian, replaying its refusal, is not two.
	again := one.refusal(t, requestID, decisionID, resp, nil)
	_, err = f.receiver.HandleKeyReleaseRefusal(again)
	require.ErrorContains(t, err, "no outstanding handshake")
	require.Len(t, f.view(t).Refused[0].Refusals, 1)
	// And no token comes in a handshake a refusal was given in.
	_, err = f.receiver.HandleKeyReleaseToken(one.token(t, requestID, decisionID, resp, craft{g: g5}))
	require.ErrorContains(t, err, "no outstanding handshake")
	require.Empty(t, f.view(t).Keys)

	// A destination that names no generation counts no refusals; nor does
	// one that takes whole keys from one authority.
	nameless := makeCustodyFixture(t)
	_, err = nameless.receiver.HandleKeyReleaseRefusal(rr.ReleaseRefusal{})
	require.ErrorContains(t, err, "it counts no refusals")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	alone := makeReceiverFixture(t)
	_, err = alone.receiver.HandleKeyReleaseRefusal(rr.ReleaseRefusal{})
	require.ErrorContains(t, err, "it counts no refusals")
}

// A refusal has the life of the decision it was given under, as a share
// has: counted from the destination's answer to the handshake, for as
// long as the refusal says is left, and for no longer than the policy
// lets a decision live. When so few stand that the threshold can be
// reached again, the generation is named again: a step back lasts as long
// as the refusals it rests on, and decisions made at different times do
// not add up to one.
func TestStepBack_ARefusalLivesAsLongAsItsDecision(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	f := steppingFixture(t, func(c *Config) { c.Custody.ShareLife = 15 * stdtime.Minute }, g5, g4)

	_, _, err := f.answers(1, 4*stdtime.Minute, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	f.clock.Step(4 * stdtime.Minute)
	require.Empty(t, f.view(t).Refused, "the decision is closed, and its refusal is counted no more")
	_, _, err = f.answers(2, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	v := f.view(t)
	require.Equal(t, string(g5.kid), v.Assembling, "two refusals a decision's life apart are not two at once")
	require.Len(t, v.Refused[0].Refusals, 1)
	require.False(t, v.Refused[0].SteppedBack)

	// Custodian one decides again and refuses again while custodian two's
	// decision is open: the step back.
	asked, _, err := f.answers(1, 4*stdtime.Minute, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	require.Equal(t, g5.kid, asked)
	require.Empty(t, f.view(t).Assembling)
	asked, _, err = f.answers(2, tenMinutes, only(g4.kid), g4, g5)
	require.NoError(t, err)
	require.Equal(t, g4.kid, asked)
	require.Len(t, f.view(t).Keys[0].Held, 1)

	// Custodian one's refusal runs out before it has come again. The
	// generation it stepped back from is named again, and what was held
	// of the older one is dropped with the name.
	f.clock.Step(4 * stdtime.Minute)
	v = f.view(t)
	require.Len(t, v.Refused[0].Refusals, 1)
	require.False(t, v.Refused[0].SteppedBack)
	asked, _, err = f.answers(3, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.kid, asked, "the newest generation is named again")
	v = f.view(t)
	require.Equal(t, string(g5.kid), v.Assembling)
	require.Len(t, v.Keys, 1)
	require.Equal(t, string(g5.kid), v.Keys[0].KeyID)
	require.Equal(t, uint32(3), v.Keys[0].Held[0].Index)

	// The key of the generation it stepped back to is assembled only
	// while the step back stands. Custodians one and two refuse the
	// newest again, one with a minute of its decision left; the standby
	// steps back, and custodian three, which comes then, is told the
	// generation before and brings its share. Custodian two's handshake is
	// answered in that minute too, and its token comes after it: with one
	// refusal standing, two shares are not a key. What was held is erased,
	// and nothing is named until the next handshake.
	f = steppingFixture(t, func(c *Config) { c.Custody.ShareLife = 15 * stdtime.Minute }, g5, g4)
	_, _, err = f.answers(1, stdtime.Minute, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	_, _, err = f.answers(2, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	asked, _, err = f.answers(3, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g4.kid, asked)
	two := &faulty{f: f, index: 2}
	requestID, decisionID, resp, err := two.handshake(t)
	require.NoError(t, err)
	require.Equal(t, g4.kid, resp.Assembling)
	f.clock.Step(stdtime.Minute)
	_, err = f.receiver.HandleKeyReleaseToken(two.token(t, requestID, decisionID, resp, craft{g: g4, open: tenMinutes}))
	require.NoError(t, err, "the share is good, and gives no key")
	require.Nil(t, f.registered.key(g4.kid), "a key assembled on a step back that no longer stands")
	require.Empty(t, f.deliveries.all())
	v = f.view(t)
	require.Empty(t, v.Assembling)
	require.Empty(t, v.Keys, "what was held of it is erased")
	require.Len(t, v.Refused[0].Refusals, 1)
	// The next handshake names the newest generation again.
	asked, _, err = f.answers(3, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.kid, asked)

	// The life is counted from the answer to the handshake, which was
	// given before the refusal was made.
	f = steppingFixture(t, nil, g5, g4)
	slow := &faulty{f: f, index: 1}
	requestID, decisionID, resp, err = slow.handshake(t)
	require.NoError(t, err)
	answered := f.clock.Now().UTC()
	f.clock.Step(30 * stdtime.Second)
	_, err = f.receiver.HandleKeyReleaseRefusal(slow.refusal(t, requestID, decisionID, resp, func(r *rr.ReleaseRefusal) { r.DecisionOpenMillis = 60_000 }))
	require.NoError(t, err)
	require.Equal(t, answered.Add(stdtime.Minute), f.view(t).Refused[0].Refusals[0].CountedUntil)

	// A refusal that comes when, by this count, its decision is closed is
	// not counted, and nothing is held against the custodian for it.
	requestID, decisionID, resp, err = slow.handshake(t)
	require.NoError(t, err)
	f.clock.Step(stdtime.Minute)
	_, err = f.receiver.HandleKeyReleaseRefusal(slow.refusal(t, requestID, decisionID, resp, func(r *rr.ReleaseRefusal) { r.DecisionOpenMillis = 60_000 }))
	require.ErrorContains(t, err, "the decision this refusal was given under is closed by this destination's count")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.Empty(t, f.view(t).Refused)

	// The policy's life of a decision bounds what a refusal may claim.
	f = steppingFixture(t, func(c *Config) { c.Custody.ShareLife = 2 * stdtime.Minute }, g5, g4)
	_, _, err = f.answers(3, stdtime.Hour, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	require.Equal(t, f.clock.Now().Add(2*stdtime.Minute).UTC(), f.view(t).Refused[0].Refusals[0].CountedUntil)
}

// A custodian has one word on a generation at the destination: a share
// of it, or a refusal of it. Its refusal takes the place of a share it
// released before, and its share the place of a refusal it gave before —
// which is then counted no more.
func TestStepBack_OneWordOfACustodianOnAGeneration(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	f := steppingFixture(t, nil, g5, g4)

	_, _, err := f.answers(1, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Len(t, f.view(t).Keys[0].Held, 1)
	_, _, err = f.answers(1, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	v := f.view(t)
	require.Empty(t, v.Keys[0].Held, "its share is not kept beside its refusal")
	require.Len(t, v.Refused[0].Refusals, 1)

	// It releases after all: its refusal is counted no more, and one other
	// custodian's refusal alone does not send the destination back.
	_, _, err = f.answers(1, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	v = f.view(t)
	require.Len(t, v.Keys[0].Held, 1)
	require.Empty(t, v.Refused)
	_, _, err = f.answers(2, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	v = f.view(t)
	require.Equal(t, string(g5.kid), v.Assembling)
	require.Len(t, v.Refused[0].Refusals, 1)
	_, _, err = f.answers(3, tenMinutes, all, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.key, f.registered.key(g5.kid))
}

// A destination steps back from no more generations than a receipt can
// name, and counts from one custodian the refusals of no more generations
// than it takes shares of: what a custodian sends does not grow it
// without bound, and every step is on the record or is not taken.
func TestStepBack_NoFurtherThanAReceiptNames(t *testing.T) {
	t.Parallel()
	var held []genomeKey
	for generation := uint64(receipt.MaxSteppedBack + 2); generation >= 1; generation-- {
		held = append(held, dealGenomeKey(t, generation))
	}
	f := steppingFixture(t, func(c *Config) { c.Custody.MaxKeys = receipt.MaxSteppedBack + 2 }, held...)
	oldest := held[len(held)-1]

	// Custodians one and two refuse every generation but the oldest.
	for step, g := range held[:receipt.MaxSteppedBack] {
		for _, index := range []uint32{1, 2} {
			asked, _, err := f.answers(index, tenMinutes, only(oldest.kid), held...)
			require.ErrorAs(t, err, new(*kms.NotVouched), "step %d", step)
			require.Equal(t, g.kid, asked, "step %d", step)
		}
	}
	// Eight are stepped back from, and the ninth is named: it is refused
	// as the others were.
	ninth := held[receipt.MaxSteppedBack]
	for _, index := range []uint32{1, 2} {
		asked, _, err := f.answers(index, tenMinutes, only(oldest.kid), held...)
		require.ErrorAs(t, err, new(*kms.NotVouched))
		require.Equal(t, ninth.kid, asked)
	}
	// From the ninth it does not step back: it names nothing.
	_, _, err := f.answers(1, tenMinutes, only(oldest.kid), held...)
	require.ErrorContains(t, err, "this destination has no generation to assemble a key for")
	require.ErrorContains(t, err, "it has stepped back from 9 generations, and steps back from no more than a receipt can name (8)")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.Nil(t, f.registered.key(oldest.kid))

	// With the bound a destination has unless it is given another, a
	// custodian's refusals of eight generations are counted and its ninth
	// is not.
	f = steppingFixture(t, nil, held...)
	one := &faulty{f: f, index: 1}
	n := f.receiver.custody.Assembling
	for step := 0; step <= DefaultMaxKeysPerCustodian; step++ {
		// Each handshake names the next generation: a destination that held
		// them one after another.
		f.receiver.custody.Assembling = func(func(ids.KeyID) bool) (ids.KeyID, error) { return held[step].kid, nil }
		requestID, decisionID, resp, err := one.handshake(t)
		require.NoError(t, err)
		_, err = f.receiver.HandleKeyReleaseRefusal(one.refusal(t, requestID, decisionID, resp, nil))
		if step < DefaultMaxKeysPerCustodian {
			require.NoError(t, err, "generation %d", step)
			continue
		}
		require.ErrorContains(t, err, "custodian 1 has refusals of 8 generations here already; no more are counted from it")
	}
	f.receiver.custody.Assembling = n
	require.Len(t, f.view(t).Refused, DefaultMaxKeysPerCustodian)
}

// The route a refusal comes by.
func TestStepBack_OverHTTP(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	f := steppingFixture(t, nil, g5, g4)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: f.receiver, BearerToken: "tok", Logger: slog.New(slog.DiscardHandler)})
	require.NoError(t, err)
	require.Contains(t, h.Routes(), "/v1/crosscloud/refusal")
	post := func(body string, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/crosscloud/refusal", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.HandleRefusal(rec, req)
		return rec
	}
	send := func(c *faulty) *httptest.ResponseRecorder {
		requestID, decisionID, resp, err := c.handshake(t)
		require.NoError(t, err)
		raw, err := json.Marshal(c.refusal(t, requestID, decisionID, resp, nil))
		require.NoError(t, err)
		return post(string(raw), "tok")
	}

	rec := send(&faulty{f: f, index: 1})
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"counted":1,"stepped_back":false}`, rec.Body.String())
	rec = send(&faulty{f: f, index: 2})
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"counted":2,"stepped_back":true}`, rec.Body.String())

	// The view a custodian reads: what stands, and that it stepped back.
	view := httptest.NewRecorder()
	get := httptest.NewRequest(http.MethodGet, "/v1/crosscloud/custody", nil)
	get.Header.Set("Authorization", "Bearer tok")
	h.HandleCustody(view, get)
	require.Equal(t, http.StatusOK, view.Code)
	require.Contains(t, view.Body.String(), `"refused":[{"key_id":"`+string(g5.kid)+`","generation":5,"stepped_back":true,"refusals":[{"index":1,"custodian":"custodian-1"`)
	require.NotContains(t, view.Body.String(), `"assembling"`, "it names nothing until its next handshake")

	// What is not a refusal, or not for this destination to take.
	require.Equal(t, http.StatusUnauthorized, post(`{}`, "").Code)
	require.Equal(t, http.StatusUnauthorized, post(`{}`, "another").Code)
	require.Equal(t, http.StatusBadRequest, post(`{"schema_version":`, "tok").Code)
	require.Equal(t, http.StatusBadRequest, post(`{"schema_version":1,"extra":1}`, "tok").Code)
	rec = post(`{"schema_version":1}`, "tok")
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), `"category":"structural"`)
	wrong := httptest.NewRecorder()
	h.HandleRefusal(wrong, httptest.NewRequest(http.MethodGet, "/v1/crosscloud/refusal", nil))
	require.Equal(t, http.StatusMethodNotAllowed, wrong.Code)
	// A refusal whose handshake is gone: classified, as the transport of
	// the custodian that sent it reads it.
	c := &faulty{f: f, index: 3}
	requestID, decisionID, resp, err := c.handshake(t)
	require.NoError(t, err)
	raw, err := json.Marshal(c.refusal(t, requestID, decisionID, resp, func(r *rr.ReleaseRefusal) { r.RequestID = "gone" }))
	require.NoError(t, err)
	rec = post(string(raw), "tok")
	require.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	require.Contains(t, rec.Body.String(), `"category":"integrity"`)
}
