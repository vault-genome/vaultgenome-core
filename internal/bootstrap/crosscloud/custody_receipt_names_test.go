// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"testing"

	"github.com/stretchr/testify/require"

	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A token under the ID of another custodian's release of the key is not
// taken (finding A8-1): the receipt the key is delivered for names each
// release by its token, one token to a release, and is not signed
// otherwise — the restore would fail after the key was given, and a key
// given takes no more shares. Custodian two signs a token under custodian
// one's token ID; it is refused, and custodian three's release gives the
// key with custodian one's, under two tokens.
func TestCustody_ATokenUnderAnotherCustodiansTokenIDIsNotTaken(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 2)
	res, err := f.release(1, g)
	require.NoError(t, err)
	require.NotEmpty(t, res.TokenID)
	two := &faulty{f: f, index: 2}
	requestID, decisionID, resp, err := two.handshake(t)
	require.NoError(t, err)
	_, copied := f.receiver.HandleKeyReleaseToken(two.token(t, requestID, decisionID, resp, craft{g: g, tokenID: res.TokenID}))
	_, err = f.release(3, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	delivered := f.deliveries.all()
	require.Len(t, delivered, 1)
	tokens := map[string]bool{}
	for _, rel := range delivered[0].Custody.Releases {
		require.False(t, tokens[rel.TokenID], "the key is delivered with token %q named twice: no receipt of it is signed", rel.TokenID)
		tokens[rel.TokenID] = true
	}
	require.ErrorContains(t, copied, "is that of custodian 1's release of the key")

	// A custodian's later release under the ID of its own earlier one takes
	// the earlier one's place, as any later release of its does: the
	// receipt names one release of it.
	h := dealGenomeKey(t, 3)
	for range 2 {
		requestID, decisionID, resp, err := two.handshake(t)
		require.NoError(t, err)
		_, err = f.receiver.HandleKeyReleaseToken(two.token(t, requestID, decisionID, resp, craft{g: h, tokenID: "custodian-2-own-token"}))
		require.NoError(t, err, "a release under the ID of its own earlier one")
	}
}

// A refusal under the ID of another custodian's refusal of the generation
// is not counted (finding A8-1): the receipt names each refusal of a
// generation stepped back from by its ID, one to a refusal. Custodian one
// refuses the newest generation; custodian two's refusal under the same
// ID is refused, and the destination does not step back on it.
func TestStepBack_ARefusalUnderAnotherCustodiansRefusalIDIsNotCounted(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	f := steppingFixture(t, nil, g5, g4)
	asked, first, err := f.answers(1, tenMinutes, only(g4.kid), g4, g5)
	require.ErrorAs(t, err, new(*kms.NotVouched))
	require.Equal(t, g5.kid, asked)
	require.NotEmpty(t, first.RefusalID)
	two := &faulty{f: f, index: 2}
	requestID, decisionID, resp, err := two.handshake(t)
	require.NoError(t, err)
	_, err = f.receiver.HandleKeyReleaseRefusal(two.refusal(t, requestID, decisionID, resp, func(r *rr.ReleaseRefusal) { r.RefusalID = first.RefusalID }))
	v := f.view(t)
	require.Equal(t, string(g5.kid), v.Assembling, "the destination steps back on one custodian's refusal counted twice")
	require.Len(t, v.Refused, 1)
	require.Len(t, v.Refused[0].Refusals, 1)
	require.ErrorContains(t, err, "is that of custodian 1's refusal of the key")

	// A custodian's later refusal of the generation under the ID of its own
	// earlier one takes the earlier one's place, as any later refusal of its
	// does: one refusal of it is counted.
	f2 := steppingFixture(t, nil, g5, g4)
	three := &faulty{f: f2, index: 3}
	for range 2 {
		requestID, decisionID, resp, err := three.handshake(t)
		require.NoError(t, err)
		require.Equal(t, g5.kid, resp.Assembling)
		_, err = f2.receiver.HandleKeyReleaseRefusal(three.refusal(t, requestID, decisionID, resp, func(r *rr.ReleaseRefusal) { r.RefusalID = "custodian-3-own-refusal" }))
		require.NoError(t, err, "a refusal under the ID of its own earlier one")
	}
	v2 := f2.view(t)
	require.Equal(t, string(g5.kid), v2.Assembling)
	require.Len(t, v2.Refused, 1)
	require.Len(t, v2.Refused[0].Refusals, 1)
}
