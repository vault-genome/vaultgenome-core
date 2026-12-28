// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// releasesToNone is a policy that releases to no destination: one that is
// not its standby, or under the operator's stop.
type releasesToNone struct{}

func (releasesToNone) AuthorizeKeyRelease(tee.Provider, []byte, ids.DecisionID, []ids.KeyID) (PolicyVerdict, error) {
	return PolicyVerdict{Authorized: false, Reason: "the destination is not the policy's standby"}, nil
}

func (releasesToNone) PolicyVersion() string { return "none" }

// A custodian says nothing to a destination its policy does not release
// to (finding A8-9): neither its share nor its refusal of the generation
// — a refusal under its signature, with its reason, is a word of its
// own — and it does not hold the generation to its checks for it.
func TestCoordinateRestore_ACustodianSaysNothingToADestinationItsPolicyDoesNotReleaseTo(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.assembling = refusedKey
	c := *f.coord
	c.policy = releasesToNone{}
	req := refusing(f, sealedLate())
	held := false
	req.Share = func(Named) ([]KeyMaterial, error) { held = true; return nil, sealedLate() }
	_, err := c.CoordinateRestore(context.Background(), req)
	require.ErrorContains(t, err, "policy denied key release: the destination is not the policy's standby")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority), "%v", err)
	require.Empty(t, f.transport.sentRefusals, "a refusal to a destination the policy does not release to")
	require.Empty(t, f.transport.sentTokens)
	require.False(t, held, "the generation held to the checks for a destination the policy does not release to")
}

// What a destination names as the key it is assembling is a genome key's
// ID, or the handshake is refused before anything of it is recorded
// (finding A8-9): a name of any length went onto the custodian's log with
// the attestation verified.
func TestCoordinateRestore_TheKeyADestinationNamesIsAGenomeKeysID(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	long := strings.Repeat("x", 64<<10)
	f.transport.assembling = ids.KeyID(long)
	_, err := f.coord.CoordinateRestore(context.Background(), refusing(f, sealedLate()))
	require.ErrorContains(t, err, "is no genome key's ID")
	require.Empty(t, f.transport.sentRefusals)
	for _, e := range f.auditChain.events {
		require.False(t, bytes.Contains(e.Payload, []byte(long[:1024])), "the name went onto the log, in a %s", e.Kind)
	}
}
