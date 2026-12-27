// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package revocation_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A removal names a machine as the statements of the custodians name it.
// The test stands outside the package: the statements are read through a
// sentinel, whose custodians' words carry the operator's list (ADR 0045,
// decision 2).
func TestRemoval_ASigningKeyIDIsBoundAsAStatementBoundsIt(t *testing.T) {
	t.Parallel()
	require.Equal(t, statement.MaxMachineID, revocation.MaxKeyID)
}
