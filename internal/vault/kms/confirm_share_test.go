// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// releasedShare has the fixture's authority, as the custodian with the
// given index, release its share of d, and returns what its audit log
// recorded for that.
func releasedShare(t *testing.T, f *fixture, d dealt, index int) AuthorizedRelease {
	t.Helper()
	req := shareRequest(f, d.material(index))
	_, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	rel, err := FindAuthorizedRelease(auditEvents(f), req.DecisionID)
	require.NoError(t, err)
	return rel
}

// own is this authority's release as an honest destination names it.
func own(f *fixture, rel AuthorizedRelease, index uint32) receipt.Release {
	return receipt.Release{Index: index, Custodian: string(f.coord.signingKID), DecisionID: string(rel.DecisionID), RequestID: string(rel.RequestID), TokenID: string(rel.TokenID)}
}

// another is the release of another custodian.
func another(index uint32) receipt.Release {
	n := string(rune('0' + index))
	return receipt.Release{Index: index, Custodian: "custodian-" + n, DecisionID: "dec-other-" + n, RequestID: "req-other-" + n, TokenID: "tok-other-" + n}
}

// receiptOfShares is the receipt an honest destination signs after it
// assembled the key of d from the releases given and restored its genome.
func receiptOfShares(rel AuthorizedRelease, d dealt, releases ...receipt.Release) receipt.Receipt {
	r := receiptFor(rel, d.keyID)
	r.Schema, r.DecisionID, r.RequestID, r.TokenID = receipt.SchemaV2, "", "", ""
	if g, ok := bundle.GenerationOf(string(d.keyID)); ok {
		r.Generation = g // what it restored is of the generation the key names
	}
	r.Custody = &receipt.Custody{Scheme: keyshare.Scheme, Threshold: d.cm.Threshold(), Sharing: d.cm.ID(), Releases: releases}
	return r
}

// What the audit log recorded of a share's release is which share of
// which sharing it was.
func TestFindAuthorizedRelease_OfAShare(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	require.Equal(t, []ids.KeyID{d.keyID}, rel.KeyIDs)
	require.Equal(t, []ReleasedShare{{KeyID: d.keyID, Index: 2, Threshold: 2, Sharing: d.cm.ID()}}, rel.Shares)

	whole := released(t, makeFixture(t))
	require.Empty(t, whole.Shares, "a release of keys names no shares")
}

// A custodian confirms the restore by the destination's receipt of the
// key it gave a share of: the chip the share went to, the same sharing,
// and its own release among those the key was assembled from.
func TestConfirmRestore_OfAShareThatGaveTheKey(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	f.coord.receipts = &fakeReceipts{signed: sign(t, receiptOfShares(rel, d, another(1), own(f, rel, 2)), f.destProducer)}

	res, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID, Expect: expected()})
	require.NoError(t, err)
	require.NotNil(t, res.ShareUsed)
	require.True(t, *res.ShareUsed)
	require.True(t, res.MatchedOperatorBundle)

	last := f.auditChain.events[len(f.auditChain.events)-1]
	require.Equal(t, audit_event.KindCrossCloudRestoreCompleted, last.Kind)
	var p restoreConfirmedPayload
	require.NoError(t, json.Unmarshal(last.Payload, &p))
	require.Equal(t, rel.DecisionID, p.DecisionID)
	require.Equal(t, rel.TokenID, p.TokenID)
	require.Equal(t, d.keyID, p.KeyID)
	require.NotNil(t, p.ShareUsed)
	require.True(t, *p.ShareUsed)
	require.Equal(t, []receipt.Release{another(1), own(f, rel, 2)}, p.Custody.Releases)
	require.Equal(t, d.cm.ID(), p.Custody.Sharing)
}

// A destination that stepped back says so in its receipt, and what it
// says is held to what the custodian that confirms knows — its policy and
// its own record — by the request's SteppedBack. A receipt that names a
// step back is not confirmed by a request that was given nothing to hold
// it to, nor when what it was given refuses; confirmed, the account is on
// the custodian's record with the rest.
func TestConfirmRestore_OfADestinationThatSteppedBack(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g1-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	back := []receipt.SteppedBack{{KeyID: "genome-aaaaaaaaaaaa-g2-cccccccccccc", Generation: 2, Refusals: []receipt.Refusal{
		{Index: 1, Custodian: "custodian-1", DecisionID: "dec-other-1", RequestID: "req-other-1a", RefusalID: "ref-1", Reason: "sealed after the cutoff"},
		{Index: 2, Custodian: string(f.coord.signingKID), DecisionID: string(rel.DecisionID), RequestID: "xcc-req-0000", RefusalID: "ref-2", Reason: "sealed after the cutoff"},
	}}}
	rc := receiptOfShares(rel, d, another(1), own(f, rel, 2))
	rc.Custody.SteppedBack = back
	f.coord.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}
	req := ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID, Expect: expected()}
	before := len(f.auditChain.events)

	_, err := f.coord.ConfirmRestore(context.Background(), req)
	require.ErrorContains(t, err, "stepped back from 1 generations to this one, and this confirmation was given nothing to hold that to")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "%v", err)

	var asked []receipt.SteppedBack
	req.SteppedBack = func(b []receipt.SteppedBack) error {
		asked = b
		return errors.New("this custodian's audit log records no refusal ref-2")
	}
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.ErrorContains(t, err, "what the receipt says of the generations the destination stepped back from")
	require.ErrorContains(t, err, "records no refusal ref-2")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "%v", err)
	require.Equal(t, back, asked)

	// Or it says that the restore is none to confirm yet.
	req.SteppedBack = func([]receipt.SteppedBack) error {
		return fmt.Errorf("refusal ref-2: %w", shared_errors.Operational(shared_errors.CodeResourceExhausted, "given in the move before this one", nil))
	}
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.ErrorContains(t, err, "refusal ref-2: ")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	require.Len(t, f.auditChain.events, before, "nothing is recorded for a receipt that is refused, or put off")

	req.SteppedBack = func([]receipt.SteppedBack) error { return nil }
	res, err := f.coord.ConfirmRestore(context.Background(), req)
	require.NoError(t, err)
	require.True(t, *res.ShareUsed)
	require.Equal(t, back, res.Receipt.Custody.SteppedBack)
	var p restoreConfirmedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[len(f.auditChain.events)-1].Payload, &p))
	require.Equal(t, back, p.Custody.SteppedBack, "what the destination stepped back from is on the custodian's record")

	// A receipt that names none asks nothing of it.
	f.coord.receipts = &fakeReceipts{signed: sign(t, receiptOfShares(rel, d, another(1), own(f, rel, 2)), f.destProducer)}
	req.SteppedBack = func([]receipt.SteppedBack) error { t.Fatal("asked of a receipt that names no step back"); return nil }
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.NoError(t, err)
}

// A key needs as many shares as its threshold. With three custodians
// alive, one of them finds the key assembled from the other two: the
// restore is the one it released its share for — the same chip, the same
// sharing, and its own release named as late, by its decision, request and
// token, under the destination's signature — and it records it, saying
// its share was not needed. A receipt that names none of its releases —
// an earlier restore of the same key on the same chip is one —, or names
// as late a release of its of another alarm, is no word on its alarm, and
// nothing is recorded (finding A6-9).
func TestConfirmRestore_OfAShareThatWasNotNeeded(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	rc := receiptOfShares(rel, d, another(1), another(3))
	rc.Custody.Refused = []receipt.RefusedShare{{Index: 4, Custodian: "custodian-4", TokenID: "tok-bad", Reason: "does not check"}}
	req := ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID}

	f.coord.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}
	logged := len(f.auditChain.events)
	_, err := f.coord.ConfirmRestore(context.Background(), req)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a receipt that names none of the custodian's releases: %v", err)
	require.ErrorContains(t, err, "no word on this authority's alarm yet")
	require.Len(t, f.auditChain.events, logged, "nothing recorded of a receipt that names none of its releases")
	// Nor is one that names as late a release of this custodian's of
	// another alarm: the same share, under another decision, request and
	// token.
	earlier := own(f, rel, 2)
	earlier.DecisionID, earlier.RequestID, earlier.TokenID = "dec-vault-earlier", "xcc-req-earlier", "xcc-dec-earlier"
	rc.Custody.Late = []receipt.Release{earlier}
	f.coord.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a receipt that names another of the custodian's releases as late: %v", err)
	require.ErrorContains(t, err, "no word on this authority's alarm yet")
	require.Len(t, f.auditChain.events, logged, "nothing recorded of a receipt that names another of its releases as late")

	rc.Custody.Late = []receipt.Release{own(f, rel, 2)}
	f.coord.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}
	res, err := f.coord.ConfirmRestore(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, res.ShareUsed)
	require.False(t, *res.ShareUsed)
	require.Equal(t, rc.Custody.Refused, res.Receipt.Custody.Refused, "what the destination refused reaches the caller")

	var p restoreConfirmedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[len(f.auditChain.events)-1].Payload, &p))
	require.NotNil(t, p.ShareUsed)
	require.False(t, *p.ShareUsed)
	require.Equal(t, rc.Custody, p.Custody)
}

// A custodian may release its share of a key more than once — it was
// started again, or a decision of its own ran out — and the destination
// keeps one share of it: its receipt names the release that share came
// by. That release is this custodian's only when the custodian answers
// for it, from its own record; what it answers with is held to the
// receipt in every part, and the restore is recorded under the decision
// being confirmed with the request and the token of the release the share
// came by.
func TestConfirmRestore_OfAnEarlierReleaseOfTheSameShare(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	first := releasedShare(t, f, d, 2)
	latest := releasedShare(t, f, d, 2)
	require.NotEqual(t, first.TokenID, latest.TokenID)
	all, err := AuthorizedReleases(auditEvents(f))
	require.NoError(t, err)
	require.Equal(t, []AuthorizedRelease{latest, first}, all, "every release on the record, the latest first")

	// The destination assembled the key from the share that came first.
	f.coord.receipts = &fakeReceipts{signed: sign(t, receiptOfShares(latest, d, another(1), own(f, first, 2)), f.destProducer)}
	req := ConfirmRequest{Release: latest, DestinationEndpoint: "https://dest", KeyID: d.keyID, Expect: expected()}
	before := len(f.auditChain.events)

	// Nobody answers for the earlier release: it is not this confirmation's.
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.ErrorContains(t, err, "this authority, ")
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))

	// The custodian answers that it does not count, and why.
	req.Own = func(receipt.Release) (AuthorizedRelease, error) {
		return AuthorizedRelease{}, errors.New("it was made under a decision about another alarm")
	}
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.ErrorContains(t, err, "which does not count for decision")
	require.ErrorContains(t, err, "it was made under a decision about another alarm")
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))

	// Or that it does not count yet: the restore is one to ask for again.
	req.Own = func(receipt.Release) (AuthorizedRelease, error) {
		return AuthorizedRelease{}, fmt.Errorf("the restore of another alarm stands there: %w", shared_errors.Operational(shared_errors.CodeResourceExhausted, "until its decisions end", nil))
	}
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.ErrorContains(t, err, "the restore of another alarm stands there")
	require.Equal(t, shared_errors.CategoryOperational, shared_errors.CategoryOf(err))

	// What it answers with has to be the release the receipt names: another
	// token, another share, another key or another TEE is none.
	for name, answer := range map[string]func(r AuthorizedRelease) AuthorizedRelease{
		"another token":    func(r AuthorizedRelease) AuthorizedRelease { r.TokenID = "tok-of-nothing"; return r },
		"another request":  func(r AuthorizedRelease) AuthorizedRelease { r.RequestID = "req-of-nothing"; return r },
		"another decision": func(r AuthorizedRelease) AuthorizedRelease { r.DecisionID = "dec-of-nothing"; return r },
		"another sharing": func(r AuthorizedRelease) AuthorizedRelease {
			r.Shares = []ReleasedShare{{KeyID: d.keyID, Index: 2, Threshold: 2, Sharing: strings.Repeat("ab", 32)}}
			return r
		},
		"another index": func(r AuthorizedRelease) AuthorizedRelease {
			r.Shares = []ReleasedShare{{KeyID: d.keyID, Index: 3, Threshold: 2, Sharing: d.cm.ID()}}
			return r
		},
		"a release of keys": func(r AuthorizedRelease) AuthorizedRelease { r.Shares = nil; return r },
	} {
		req.Own = func(receipt.Release) (AuthorizedRelease, error) { return answer(first), nil }
		_, err = f.coord.ConfirmRestore(context.Background(), req)
		require.ErrorContains(t, err, "is not the release the receipt names", name)
	}
	req.Own = func(receipt.Release) (AuthorizedRelease, error) {
		r := first
		r.DestinationMeasurement = append([]byte{0xff}, first.DestinationMeasurement[1:]...)
		return r, nil
	}
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.ErrorContains(t, err, "was made to")
	req.Own = func(receipt.Release) (AuthorizedRelease, error) {
		r := first
		r.Shares = []ReleasedShare{{KeyID: "genome-cccccccccccc-g2-dddddddddddd", Index: 2, Threshold: 2, Sharing: d.cm.ID()}}
		return r, nil
	}
	_, err = f.coord.ConfirmRestore(context.Background(), req)
	require.ErrorContains(t, err, "names none of key")
	require.Len(t, f.auditChain.events, before, "nothing is recorded for a receipt that fails")

	// It answers with its recorded release: confirmed.
	var asked []receipt.Release
	req.Own = func(named receipt.Release) (AuthorizedRelease, error) {
		asked = append(asked, named)
		return first, nil
	}
	res, err := f.coord.ConfirmRestore(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []receipt.Release{own(f, first, 2)}, asked, "asked once, about the release under its own index and key, and about no other custodian's")
	require.True(t, *res.ShareUsed)
	require.Equal(t, first, res.By)
	var p restoreConfirmedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[len(f.auditChain.events)-1].Payload, &p))
	require.Equal(t, latest.DecisionID, p.DecisionID, "recorded under the decision being confirmed")
	require.Equal(t, first.RequestID, p.RequestID)
	require.Equal(t, first.TokenID, p.TokenID, "with the token the share came by")
	require.Equal(t, string(first.AuditID), p.ReleaseAuditID)

	// A receipt that names the release being confirmed, or no release of
	// this custodian's, asks nothing.
	asked = nil
	late := receiptOfShares(latest, d, another(1), another(3))
	late.Custody.Late = []receipt.Release{own(f, latest, 2)}
	for _, rc := range []receipt.Receipt{receiptOfShares(latest, d, another(1), own(f, latest, 2)), late} {
		f.coord.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}
		res, err = f.coord.ConfirmRestore(context.Background(), req)
		require.NoError(t, err)
	}
	require.Empty(t, asked)
	require.False(t, *res.ShareUsed)
	require.Equal(t, latest, res.By, "a share that was not needed: confirmed by the release being confirmed")
}

// A receipt that does not agree with the recorded release of the share is
// refused, and nothing is recorded.
func TestConfirmRestore_RefusesAReceiptThatIsNotOfThisSharesRelease(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	other := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	before := len(f.auditChain.events)
	mine := own(f, rel, 2)
	edit := func(f func(r *receipt.Release)) receipt.Release { r := mine; f(&r); return r }
	of := func(releases ...receipt.Release) receipt.Receipt { return receiptOfShares(rel, d, releases...) }
	custody := func(f func(c *receipt.Custody)) receipt.Receipt { r := of(another(1), mine); f(r.Custody); return r }
	notNamed := rel
	notNamed.Shares = []ReleasedShare{{KeyID: "genome-cccccccccccc-g2-dddddddddddd", Index: 2, Threshold: 2, Sharing: d.cm.ID()}}

	for name, tc := range map[string]struct {
		rel  AuthorizedRelease
		rc   receipt.Receipt
		want string
	}{
		"a receipt of one release of the whole key": {rel, receiptFor(rel, d.keyID), "names one release of the whole key"},
		"another sharing":                          {rel, custody(func(c *receipt.Custody) { c.Sharing = other.cm.ID() }), "receipt custody sharing"},
		"another scheme":                           {rel, custody(func(c *receipt.Custody) { c.Scheme = "shamir-gf256" }), `receipt custody scheme "shamir-gf256"`},
		"another threshold":                        {rel, custody(func(c *receipt.Custody) { c.Threshold = 3; c.Releases = append(c.Releases, another(3)) }), `receipt custody threshold "3", the recorded release says "2"`},
		"this index under another custodian's key": {rel, of(another(1), edit(func(r *receipt.Release) { r.Custodian = "custodian-9" })), `names the release of share 2 by custodian "custodian-9"`},
		"this custodian's key under another index": {rel, of(another(1), edit(func(r *receipt.Release) { r.Index = 3 })), "names the release of share 3 by custodian"},
		"its own release under another token":      {rel, of(another(1), edit(func(r *receipt.Release) { r.TokenID = "tok-other" })), `and token "tok-other"; this authority`},
		"its own release under another decision":   {rel, of(another(1), edit(func(r *receipt.Release) { r.DecisionID = "dec-other" })), `under decision "dec-other"`},
		"its own release under another request":    {rel, of(another(1), edit(func(r *receipt.Release) { r.RequestID = "req-other" })), `request "req-other"`},
		"a key the release names no share of":      {notNamed, of(another(1), mine), "is of shares and names none of key"},
		"another key than the one asked for": {rel, func() receipt.Receipt {
			r := of(another(1), mine)
			r.KeyID = "genome-cccccccccccc-g2-dddddddddddd"
			return r
		}(), "receipt key_id"},
	} {
		c := *f.coord
		c.receipts = &fakeReceipts{signed: sign(t, tc.rc, f.destProducer)}
		_, err := c.ConfirmRestore(context.Background(), ConfirmRequest{Release: tc.rel, DestinationEndpoint: "https://dest", KeyID: d.keyID})
		require.ErrorContains(t, err, tc.want, name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "%s: category of %v", name, err)
	}
	require.Len(t, f.auditChain.events, before, "a refused confirmation records nothing")
}

// A receipt of shares does not confirm the release of a whole key: one
// authority that released the key itself is shown a restore it did not
// release for.
func TestConfirmRestore_RefusesAReceiptOfSharesForAReleaseOfTheKey(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	rel := released(t, f)
	before := len(f.auditChain.events)
	d := dealt{keyID: "dek-1", cm: deal(t, "dek-1").cm}
	f.coord.receipts = &fakeReceipts{signed: sign(t, receiptOfShares(rel, d, another(1), another(2)), f.destProducer)}
	_, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"})
	require.ErrorContains(t, err, "assembled from custodians' shares")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity))
	require.Len(t, f.auditChain.events, before)
}

// The record of a confirmed release of a whole key is what it was: it
// names no custody and no share.
func TestConfirmRestore_ARecordOfAKeysReleaseNamesNoShare(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	rel := released(t, f)
	f.coord.receipts = &fakeReceipts{signed: sign(t, receiptFor(rel, "dek-1"), f.destProducer)}
	res, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: "dek-1"})
	require.NoError(t, err)
	require.Nil(t, res.ShareUsed)
	payload := string(f.auditChain.events[len(f.auditChain.events)-1].Payload)
	require.NotContains(t, payload, `"custody"`)
	require.NotContains(t, payload, `"share_used"`)
}

// A custodian may release its shares of more than one key under one
// decision; the release it confirms against is the one of the key that
// was assembled.
func TestFindAuthorizedReleaseOf(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	older, newer := deal(t, "genome-cccccccccccc-g2-dddddddddddd"), deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	first := releasedShare(t, f, older, 2)
	second := releasedShare(t, f, newer, 2)
	require.Equal(t, first.DecisionID, second.DecisionID)
	require.NotEqual(t, first.TokenID, second.TokenID)
	events := auditEvents(f)

	got, err := FindAuthorizedReleaseOf(events, first.DecisionID, older.keyID)
	require.NoError(t, err)
	require.Equal(t, first.TokenID, got.TokenID, "the release of the older key, though a later release stands under the decision")
	got, err = FindAuthorizedReleaseOf(events, first.DecisionID, newer.keyID)
	require.NoError(t, err)
	require.Equal(t, second.TokenID, got.TokenID)
	require.Equal(t, f.coord.SigningKeyID(), f.coord.signingKID)

	_, err = FindAuthorizedReleaseOf(events, first.DecisionID, "genome-eeeeeeeeeeee-g1-ffffffffffff")
	require.ErrorContains(t, err, "records no authorized release of key")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	_, err = FindAuthorizedReleaseOf(events, "dec-never", older.keyID)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority), "a key released under another decision")
	bad := append(events, audit_event.AuditEvent{EventID: "e-bad", Kind: audit_event.KindKeyReleaseAuthorized, Payload: []byte("{")})
	_, err = FindAuthorizedReleaseOf(bad, first.DecisionID, older.keyID)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "a release on the log that does not decode: %v", err)
}

// One who holds the sentinel's record and not the bundle expects the
// bundle and the payload the record names, and no tree; an expectation
// that names no bundle is none.
func TestConfirmRestore_ExpectedByTheRecordAlone(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	f.coord.receipts = &fakeReceipts{signed: sign(t, receiptOfShares(rel, d, another(1), own(f, rel, 2)), f.destProducer)}
	byRecord := expected()
	byRecord.TreeSHA256 = ""
	res, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID, Expect: byRecord})
	require.NoError(t, err)
	require.True(t, res.MatchedOperatorBundle)

	otherBundle := *byRecord
	otherBundle.BundleSHA256 = strings.Repeat("11", 32)
	_, err = f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID, Expect: &otherBundle})
	require.ErrorContains(t, err, "bundle_sha256")
	for name, e := range map[string]ExpectedGenome{
		"no bundle":  {PayloadSHA256: byRecord.PayloadSHA256, TreeSHA256: expected().TreeSHA256},
		"no payload": {BundleSHA256: byRecord.BundleSHA256},
		"nothing":    {},
	} {
		e := e
		_, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID, Expect: &e})
		require.ErrorContains(t, err, "an expected genome names its bundle and its payload", name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural), name)
	}
}

// What a custodian reads from a standby beside the release: the key it
// last said it is assembling, and the outbox's records it holds.
func TestHTTPTransport_ReadsTheStandby(t *testing.T) {
	t.Parallel()
	var custody string
	// words are the words of the sentinel's the standby gives by digest:
	// "<file>?<sha256>" to what it answers.
	words := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || (r.Method != http.MethodGet) != (r.URL.Path == "/v1/crosscloud/holding") {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/crosscloud/holding":
			question, _ := io.ReadAll(r.Body)
			_, _ = w.Write(append([]byte("the answer to "), question...))
		case "/v1/crosscloud/custody":
			_, _ = w.Write([]byte(custody))
		case "/v1/genome/outbox":
			if sum := r.URL.Query().Get("sha256"); sum != "" {
				if raw, ok := words[r.URL.Query().Get("name")+"?"+sum]; ok {
					_, _ = w.Write(raw)
					return
				}
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"this destination holds no file of that digest"}`))
				return
			}
			if r.URL.Query().Get("name") == "gen-000001.seal.json" {
				_, _ = w.Write([]byte("the record, as it stands"))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"this destination holds no ` + r.URL.Query().Get("name") + `"}`))
		}
	}))
	defer srv.Close()
	tr := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client(), BearerToken: "tok"})
	ctx := context.Background()

	const kid = ids.KeyID("genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	custody = `{"threshold":2,"assembling":"genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb","keys":[]}`
	at, err := tr.FetchAssembling(ctx, srv.URL)
	require.NoError(t, err)
	require.Equal(t, Assembling{KeyID: kid}, at)
	require.True(t, at.Lacks(2), "it names the key and holds no share of it")
	// Whose shares of the key it names it holds, and nothing of another key's.
	custody = `{"threshold":2,"assembling":"genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb","keys":[
		{"key_id":"genome-cccccccccccc-g2-dddddddddddd","state":"collecting","held":[{"index":2}]},
		{"key_id":"genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb","state":"collecting","held":[{"index":1,"custodian":"custodian-1"},{"index":3}]}]}`
	at, err = tr.FetchAssembling(ctx, srv.URL)
	require.NoError(t, err)
	require.Equal(t, Assembling{KeyID: kid, Held: []uint32{1, 3}}, at)
	require.True(t, at.Lacks(2))
	require.False(t, at.Lacks(3))
	// A key that is assembled lacks nobody's share.
	custody = `{"threshold":2,"assembling":"genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb","keys":[{"key_id":"genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb","state":"assembled"}]}`
	at, err = tr.FetchAssembling(ctx, srv.URL)
	require.NoError(t, err)
	require.Equal(t, Assembling{KeyID: kid, Assembled: true}, at)
	require.False(t, at.Lacks(2))
	custody = `{"threshold":2,"keys":[]}`
	at, err = tr.FetchAssembling(ctx, srv.URL)
	require.NoError(t, err)
	require.Empty(t, at.KeyID, "a standby that has named no key yet")
	require.False(t, at.Lacks(2), "and so lacks no share of one")
	// Whose refusals stand with it, generation by generation: it has
	// stepped back from g3, on the refusals of custodians one and three,
	// and names g2, which custodian three has refused as well.
	custody = `{"threshold":2,"assembling":"genome-cccccccccccc-g2-dddddddddddd","keys":[],"refused":[
		{"key_id":"genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb","stepped_back":true,"refusals":[{"index":1,"custodian":"custodian-1","reason":"sealed late"},{"index":3}]},
		{"key_id":"genome-cccccccccccc-g2-dddddddddddd","refusals":[{"index":3}]}]}`
	at, err = tr.FetchAssembling(ctx, srv.URL)
	require.NoError(t, err)
	require.Equal(t, Assembling{KeyID: "genome-cccccccccccc-g2-dddddddddddd", Refused: map[ids.KeyID][]uint32{kid: {1, 3}, "genome-cccccccccccc-g2-dddddddddddd": {3}}}, at)
	require.True(t, at.CountsRefusal(kid, 1))
	require.True(t, at.CountsRefusal("genome-cccccccccccc-g2-dddddddddddd", 3))
	require.False(t, at.CountsRefusal(kid, 2), "a custodian whose refusal is not there")
	require.False(t, at.CountsRefusal("genome-cccccccccccc-g2-dddddddddddd", 1))
	require.False(t, Assembling{}.CountsRefusal(kid, 1))
	custody = `{"assembling":`
	_, err = tr.FetchAssembling(ctx, srv.URL)
	require.ErrorContains(t, err, "does not decode")

	raw, err := tr.FetchOutboxFile(ctx, srv.URL, "gen-000001.seal.json", 1<<20)
	require.NoError(t, err)
	require.Equal(t, "the record, as it stands", string(raw))
	_, err = tr.FetchOutboxFile(ctx, srv.URL, "gen-000009.seal.json", 1<<20)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a record the standby does not hold: %v", err)

	// A word of the sentinel's the standby named in a handshake is asked
	// for by its file's name and its digest. What comes is taken only when
	// it has that digest: anything else is not the word named, and the
	// word then could not be had — which says nothing of it.
	word := []byte("the sentinel's word, and its signatures")
	sum := sha256.Sum256(word)
	named := OutboxWord{Name: "heartbeat.json", SHA256: hex.EncodeToString(sum[:])}
	words[named.Name+"?"+named.SHA256] = word
	raw, err = tr.FetchOutboxWord(ctx, srv.URL, named)
	require.NoError(t, err)
	require.Equal(t, word, raw)
	words[named.Name+"?"+named.SHA256] = []byte("an earlier word of the sentinel's, and its signatures")
	_, err = tr.FetchOutboxWord(ctx, srv.URL, named)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "another file in place of the word named: %v", err)
	require.ErrorContains(t, err, "the word it named has "+named.SHA256)
	delete(words, named.Name+"?"+named.SHA256)
	_, err = tr.FetchOutboxWord(ctx, srv.URL, named)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a word the standby does not give: %v", err)

	// A custodian's question goes as it is and the answer comes back as it
	// is: the transport reads neither.
	raw, err = tr.FetchHolding(ctx, srv.URL, []byte("a signed question"))
	require.NoError(t, err)
	require.Equal(t, "the answer to a signed question", string(raw))

	stranger := NewHTTPTransport(HTTPTransportConfig{HTTPClient: srv.Client()})
	_, err = stranger.FetchHolding(ctx, srv.URL, []byte("a signed question"))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	_, err = stranger.FetchAssembling(ctx, srv.URL)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	_, err = stranger.FetchOutboxFile(ctx, srv.URL, "gen-000001.seal.json", 1<<20)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	_, err = stranger.FetchOutboxWord(ctx, srv.URL, named)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
}

// A custodian that released shares of two sharings of a key — during a
// re-dealing, the one before and the new one (ADR 0042, decision 8) —
// confirms the restore whichever of the two the key came of, and holds the
// receipt to its share of that sharing. A key that came of a sharing it
// released no share of took none of its shares: confirmed, and not needed,
// when the receipt names its share among those refused, by its token; no
// word yet when the receipt names other custodians' releases only, or its
// share refused under the token of another of its releases (finding
// A6-9); refused when the receipt names a release of its own of that
// sharing.
func TestConfirmRestore_OfOneOfTheSharingsACustodianReleased(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	anew := anotherSharing(t, d)
	third := anotherSharing(t, d)
	req := shareRequest(f, d.material(2), anew.material(2))
	_, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	rel, err := FindAuthorizedRelease(auditEvents(f), req.DecisionID)
	require.NoError(t, err)
	shares, err := rel.shares(d.keyID)
	require.NoError(t, err)
	require.Len(t, shares, 2, "both shares are on the record")

	confirm := func(rc receipt.Receipt) (ConfirmResult, error) {
		c := *f.coord
		c.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}
		return c.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID})
	}
	for name, by := range map[string]dealt{"the sharing before": d, "the new sharing": anew} {
		res, err := confirm(receiptOfShares(rel, by, another(1), own(f, rel, 2)))
		require.NoError(t, err, name)
		require.True(t, *res.ShareUsed, name)
		require.Equal(t, rel.TokenID, res.By.TokenID, name)
	}
	_, err = confirm(receiptOfShares(rel, third, another(1), another(3)))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a key of a sharing this custodian released none of, the receipt naming none of its releases: %v", err)
	require.ErrorContains(t, err, "no word on this authority's alarm yet")
	refused := receiptOfShares(rel, third, another(1), another(3))
	refused.Custody.Refused = []receipt.RefusedShare{{Index: 2, Custodian: string(f.coord.signingKID), TokenID: "xcc-dec-earlier", Reason: "of another sharing"}}
	_, err = confirm(refused)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "its share among the refused under the token of another of its releases: %v", err)
	require.ErrorContains(t, err, "no word on this authority's alarm yet")
	refused.Custody.Refused[0].TokenID = string(rel.TokenID)
	res, err := confirm(refused)
	require.NoError(t, err, "a key of a sharing this custodian released none of, its share named among the refused")
	require.False(t, *res.ShareUsed)
	_, err = confirm(receiptOfShares(rel, third, another(1), own(f, rel, 2)))
	require.ErrorContains(t, err, "this authority released no share of that sharing")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity))
}

// What a receipt says of the generations its destination stepped back
// from is held to what this authority knows whatever sharing the key came
// of: a receipt in whose key this custodian's share was not needed — of
// the sharing it released, naming its release as late, or of a sharing it
// released none of, naming its share among the refused — that names a
// step back is refused when nothing was given to hold that to, and when
// what it says does not hold; it is recorded only when it does (finding
// A6-9).
func TestConfirmRestore_AStepBackIsHeldWhenTheShareWasNotNeeded(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g1-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	third := anotherSharing(t, d)
	back := []receipt.SteppedBack{{KeyID: "genome-aaaaaaaaaaaa-g2-cccccccccccc", Generation: 2, Refusals: []receipt.Refusal{
		{Index: 1, Custodian: "custodian-1", DecisionID: "dec-other-1", RequestID: "req-other-1a", RefusalID: "ref-1", Reason: "sealed after the cutoff"},
		{Index: 2, Custodian: string(f.coord.signingKID), DecisionID: string(rel.DecisionID), RequestID: "xcc-req-0000", RefusalID: "ref-2", Reason: "sealed after the cutoff"},
	}}}
	refused := []receipt.RefusedShare{{Index: 2, Custodian: string(f.coord.signingKID), TokenID: string(rel.TokenID), Reason: "of another sharing"}}
	for _, k := range []struct {
		name    string
		of      dealt
		late    []receipt.Release
		refused []receipt.RefusedShare
	}{
		{"of the sharing it released", d, []receipt.Release{own(f, rel, 2)}, nil},
		{"of a sharing it released none of", third, nil, refused},
	} {
		name := k.name
		rc := receiptOfShares(rel, k.of, another(1), another(3))
		rc.Custody.Late, rc.Custody.Refused = k.late, k.refused
		rc.Custody.SteppedBack = back
		c := *f.coord
		c.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}
		req := ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID}
		_, err := c.ConfirmRestore(context.Background(), req)
		require.ErrorContains(t, err, "this confirmation was given nothing to hold that to", name)
		req.SteppedBack = func([]receipt.SteppedBack) error {
			return errors.New("this custodian's audit log records no refusal ref-2")
		}
		_, err = c.ConfirmRestore(context.Background(), req)
		require.ErrorContains(t, err, "records no refusal ref-2", name)
		req.SteppedBack = func([]receipt.SteppedBack) error { return nil }
		res, err := c.ConfirmRestore(context.Background(), req)
		require.NoError(t, err, name)
		require.False(t, *res.ShareUsed, name)
	}
}

// A genome key's ID names its generation: a receipt that says it restored
// another generation for that key is not the key's restore, and is
// refused (finding A6-9).
func TestConfirmRestore_TheGenerationIsTheKeys(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g1-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	confirm := func(generation uint64) error {
		rc := receiptOfShares(rel, d, another(1), own(f, rel, 2))
		rc.Generation = generation
		c := *f.coord
		c.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}
		_, err := c.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID})
		return err
	}
	err := confirm(2)
	require.ErrorContains(t, err, `receipt generation "2", the recorded release says "1"`)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "%v", err)
	require.NoError(t, confirm(1))
}
