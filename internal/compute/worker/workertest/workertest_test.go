// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package workertest_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/compute/worker"
	"github.com/vault-genome/vaultgenome-core/internal/compute/worker/workertest"
	rjm "github.com/vault-genome/vaultgenome-core/internal/contracts/reconstruction_job_manifest"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// fixtureClock stands still at one instant, an hour before the deadline of
// sampleManifest.
func fixtureClock(t *testing.T) shared_time.Clock {
	t.Helper()
	return shared_time.NewFakeClock(time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC))
}

// sampleManifest builds a minimal valid manifest for reconstruction
// tests. Tests override individual fields as needed.
func sampleManifest() rjm.ReconstructionJobManifest {
	return rjm.ReconstructionJobManifest{
		SchemaVersion:          rjm.SchemaVersionCurrent,
		ManifestID:             ids.ManifestID("mf-001"),
		SessionID:              ids.SessionID("ses-001"),
		GenomeID:               ids.GenomeID("gen-001"),
		PolicyVersion:          ids.PolicyVersion("pol-1"),
		DisclosureIDs:          []ids.DisclosureID{"d-0", "d-1"},
		ExpectedOutputKind:     rjm.OutputKindBytesFixedLength,
		ExpectedOutputMaxBytes: 64,
		RecipientKeyID:         ids.KeyID("k-recip"),
		Deadline:               time.Date(2026, 4, 20, 13, 0, 0, 0, time.UTC),
		IssuedAt:               time.Date(2026, 4, 20, 11, 0, 0, 0, time.UTC),
		SigningKeyID:           ids.KeyID("k-sign"),
	}
}

// sampleComponents returns two component materials with distinct IDs
// and plaintexts. The SequenceIndex values mirror the manifest's
// DisclosureIDs order (0, 1).
func sampleComponents() []worker.ComponentMaterial {
	return []worker.ComponentMaterial{
		{
			ComponentID:   ids.ComponentID("c-0"),
			SequenceIndex: 0,
			Plaintext:     []byte("alpha-plaintext-bytes"),
		},
		{
			ComponentID:   ids.ComponentID("c-1"),
			SequenceIndex: 1,
			Plaintext:     []byte("beta-plaintext-bytes-9"),
		},
	}
}

func newReconstructor(t *testing.T) *workertest.Reconstructor {
	t.Helper()
	r, err := workertest.New(fixtureClock(t))
	require.NoError(t, err)
	return r
}

func TestNew_NilClockRejected(t *testing.T) {
	t.Parallel()
	_, err := workertest.New(nil)
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
}

// The identity of the answer is the manifest's, and its length the most the
// manifest allows.
func TestReconstruct_ProducesCandidateOutputShape(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()

	out, err := r.Reconstruct(context.Background(), m, sampleComponents())
	require.NoError(t, err)
	require.Equal(t, m.ManifestID, out.ManifestID)
	require.Equal(t, m.SessionID, out.SessionID)
	require.Equal(t, m.ExpectedOutputKind, out.OutputKind)
	require.Equal(t, int(m.ExpectedOutputMaxBytes), len(out.Bytes),
		"the answer is as long as the manifest allows")
	require.False(t, out.ProducedAt.IsZero(),
		"ProducedAt must be populated by the injected clock")
}

// The same job gets the same bytes each time.
func TestReconstruct_Deterministic(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()
	comps := sampleComponents()

	a, err := r.Reconstruct(context.Background(), m, comps)
	require.NoError(t, err)
	b, err := r.Reconstruct(context.Background(), m, comps)
	require.NoError(t, err)

	require.True(t, bytes.Equal(a.Bytes, b.Bytes),
		"the same job got other bytes")
}

// The order of the slice does not count: a component's place in the job is
// its SequenceIndex.
func TestReconstruct_OrderInsensitive(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()
	comps := sampleComponents()
	reversed := []worker.ComponentMaterial{comps[1], comps[0]}

	a, err := r.Reconstruct(context.Background(), m, comps)
	require.NoError(t, err)
	b, err := r.Reconstruct(context.Background(), m, reversed)
	require.NoError(t, err)

	require.True(t, bytes.Equal(a.Bytes, b.Bytes),
		"the order of the slice changed the answer")
}

// Another ManifestID gets another answer: an answer to one job does not pass
// for the answer to another.
func TestReconstruct_ManifestIDSensitive(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m1 := sampleManifest()
	m2 := sampleManifest()
	m2.ManifestID = ids.ManifestID("mf-DIFFERENT")

	a, err := r.Reconstruct(context.Background(), m1, sampleComponents())
	require.NoError(t, err)
	b, err := r.Reconstruct(context.Background(), m2, sampleComponents())
	require.NoError(t, err)

	require.False(t, bytes.Equal(a.Bytes, b.Bytes),
		"two manifests got one answer")
}

// Another SessionID gets another answer.
func TestReconstruct_SessionIDSensitive(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m1 := sampleManifest()
	m2 := sampleManifest()
	m2.SessionID = ids.SessionID("ses-DIFFERENT")

	a, err := r.Reconstruct(context.Background(), m1, sampleComponents())
	require.NoError(t, err)
	b, err := r.Reconstruct(context.Background(), m2, sampleComponents())
	require.NoError(t, err)

	require.False(t, bytes.Equal(a.Bytes, b.Bytes),
		"two sessions got one answer")
}

// One bit changed in one component gets another answer.
func TestReconstruct_ComponentPlaintextSensitive(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()

	base := sampleComponents()
	tampered := sampleComponents()
	// Flip one bit in the second component's plaintext.
	tampered[1].Plaintext = append([]byte(nil), tampered[1].Plaintext...)
	tampered[1].Plaintext[0] ^= 0x01

	a, err := r.Reconstruct(context.Background(), m, base)
	require.NoError(t, err)
	b, err := r.Reconstruct(context.Background(), m, tampered)
	require.NoError(t, err)

	require.False(t, bytes.Equal(a.Bytes, b.Bytes),
		"one bit changed in a component did not change the answer")
}

// The answer is ExpectedOutputMaxBytes long, on both sides of a digest's 32
// bytes too.
func TestReconstruct_HonorsExpectedOutputMaxBytes(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)

	for _, n := range []uint64{1, 7, 31, 32, 33, 64, 65, 127, 256, 1023} {
		n := n
		t.Run("", func(t *testing.T) {
			t.Parallel()
			m := sampleManifest()
			m.ExpectedOutputMaxBytes = n
			out, err := r.Reconstruct(context.Background(), m, sampleComponents())
			require.NoError(t, err)
			require.Equal(t, int(n), len(out.Bytes))
		})
	}
}

func TestReconstruct_EmptyComponentsRejected(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()

	_, err := r.Reconstruct(context.Background(), m, nil)
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
}

func TestReconstruct_DuplicateComponentIDRejected(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()
	dup := sampleComponents()
	dup[1].ComponentID = dup[0].ComponentID

	_, err := r.Reconstruct(context.Background(), m, dup)
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
}

func TestReconstruct_EmptyManifestIDRejected(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()
	m.ManifestID = ""

	_, err := r.Reconstruct(context.Background(), m, sampleComponents())
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
}

func TestReconstruct_ZeroMaxBytesRejected(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()
	m.ExpectedOutputMaxBytes = 0

	_, err := r.Reconstruct(context.Background(), m, sampleComponents())
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
}

// A context that is over already is refused before any work.
func TestReconstruct_CancelledContextRejected(t *testing.T) {
	t.Parallel()
	r := newReconstructor(t)
	m := sampleManifest()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := r.Reconstruct(ctx, m, sampleComponents())
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryOperational, shared_errors.CategoryOf(err))
}

func TestReconstruct_ProducedAtComesFromInjectedClock(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 5, 1, 9, 30, 0, 0, time.UTC)
	r, err := workertest.New(shared_time.NewFakeClock(fixed))
	require.NoError(t, err)
	m := sampleManifest()

	out, err := r.Reconstruct(context.Background(), m, sampleComponents())
	require.NoError(t, err)
	require.Equal(t, fixed, out.ProducedAt)
}
