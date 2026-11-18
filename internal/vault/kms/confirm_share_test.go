// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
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

// A key needs as many shares as its threshold. With three custodians
// alive, one of them finds the key assembled from the other two: the
// restore is the one it released its share for — the same chip, the same
// sharing — and it records it, saying its share was not needed.
func TestConfirmRestore_OfAShareThatWasNotNeeded(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	d := deal(t, "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb")
	rel := releasedShare(t, f, d, 2)
	rc := receiptOfShares(rel, d, another(1), another(3))
	rc.Custody.Refused = []receipt.RefusedShare{{Index: 4, Custodian: "custodian-4", TokenID: "tok-bad", Reason: "does not check"}}
	f.coord.receipts = &fakeReceipts{signed: sign(t, rc, f.destProducer)}

	res, err := f.coord.ConfirmRestore(context.Background(), ConfirmRequest{Release: rel, DestinationEndpoint: "https://dest", KeyID: d.keyID})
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
