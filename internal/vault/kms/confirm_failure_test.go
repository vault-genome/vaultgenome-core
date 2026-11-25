// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"encoding/hex"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A source believes a restore failed on the destination's TEE's word on
// it, and on nothing else (finding A8-5): a failure that verifies under
// the destination's TEE family, signed by the measurement the key was
// released to and naming the key asked of, is final; one signed by
// another TEE, of another key, or not as signed, is no word, and the
// source asks again.
func TestConfirmRestore_BelievesAFailureOnlyUnderTheDestinationsTEE(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	rel := released(t, f)
	failure := func(kid string, p tee.Producer) receipt.SignedFailure {
		t.Helper()
		s, err := receipt.SignFailure(receipt.Failure{Schema: receipt.FailureSchema, KeyID: kid, DestinationKind: string(tee.ProviderSimulated),
			DestinationMeasurement: hex.EncodeToString(p.Measurement()), Reason: "restorer: the gate backend could not run: exit status 1",
			FailedAt: stdtime.Date(2026, 11, 25, 10, 0, 0, 0, stdtime.UTC)}, p)
		require.NoError(t, err)
		return s
	}
	confirm := func(s receipt.SignedFailure, of AuthorizedRelease) error {
		t.Helper()
		c := *f.coord
		c.receipts = &fakeReceipts{err: shared_errors.Operational(shared_errors.CodeResourceExhausted, "the destination says its restore failed",
			&RestoreFailed{Signed: s, Said: shared_errors.Integrity(receipt.CodeRestoreFailed, "restore failed: restorer: the gate backend could not run", nil)})}
		_, err := c.ConfirmRestore(context.Background(), ConfirmRequest{Release: of, DestinationEndpoint: "https://dest", KeyID: "dek-1"})
		return err
	}

	err := confirm(failure("dek-1", f.destProducer), rel)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "%v", err)
	require.Equal(t, receipt.CodeRestoreFailed, shared_errors.CodeOf(err))
	require.ErrorContains(t, err, "restore failed: restorer: the gate backend could not run")

	impostor, err := tee.NewSimulated([]byte("impostor"), make([]byte, 32))
	require.NoError(t, err)
	tampered := failure("dek-1", f.destProducer)
	tampered.Failure = append([]byte(nil), tampered.Failure...)
	tampered.Failure[len(tampered.Failure)-3] ^= 1
	elsewhere := rel
	elsewhere.DestinationMeasurement = make([]byte, 32)
	for name, c := range map[string]struct {
		s    receipt.SignedFailure
		of   AuthorizedRelease
		says string
	}{
		"signed by another TEE":       {failure("dek-1", impostor), rel, "does not verify"},
		"of a release to another TEE": {failure("dek-1", f.destProducer), elsewhere, "and the key was released to"},
		"of another key":              {failure("dek-2", f.destProducer), rel, `is of key "dek-2", not "dek-1"`},
		"not as its TEE signed it":    {tampered, rel, "does not verify"},
	} {
		err := confirm(c.s, c.of)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%s: %v", name, err)
		require.ErrorContains(t, err, c.says, name)
	}
}
