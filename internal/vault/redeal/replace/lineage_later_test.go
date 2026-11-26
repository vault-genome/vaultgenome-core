// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// gone is the verifier of a TEE's reports once the moment a report was
// made has passed — its chip maker's service does not answer, the
// certificate of the chip's key is past its validity, the TCB the verifier
// accepts has risen —: it refuses every report. What a report claims is
// read as the verifier it was reads it (tee.ClaimerOf): that turns on
// nothing of the moment.
type gone struct{ was tee.Verifier }

func (gone) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, errors.New("the certificates of the report's moment are gone")
}

func (g gone) Unwrap() tee.Verifier { return g.was }

// later is the rig's policy as a reader holds it long after the statements
// of a lineage were made: its verifiers refuse every report.
func (x *rig) later(reserve []string) Named {
	n := x.named(reserve)
	now := n.Machine
	n.Machine = func(id string, place uint32) (statement.Check, bool) {
		c, ok := now(id, place)
		c.Verifier = gone{c.Verifier}
		return c, ok
	}
	return n
}

// A lineage is a record read long after its statements were made: whoever
// reads it holds each statement to its maker's signature and to the
// policy, and not to the report of its TEE again, which was checked when
// the members took it (ADR 0042, "What a later reader cannot check";
// finding A4-5). A reader to whom no report verifies any more holds the
// set the lineage shows, and the new sharing of a generation by its
// certificate. A statement signed by another key than the one the policy
// names is refused all the same, and so is one that carries no report.
func TestLineage_ALaterReaderHoldsItsStatementsByTheirSignatures(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.replaced(p)
	step, err := p[1].member().Standing()
	require.NoError(t, err)
	later := x.later([]string{"reserve-1", "reserve-2"})
	set, err := later.Set(lineage(step))
	require.NoError(t, err)
	require.Equal(t, x.r.To, set)
	certificate, err := p[3].member().Certificate(x.kids[0])
	require.NoError(t, err)
	in, err := later.Sharing(lineage(step), 1, certificate, x.kids[0], x.old[0])
	require.NoError(t, err)
	_, kept, err := p[1].member().Kept.Share(x.kids[0])
	require.NoError(t, err)
	require.Equal(t, kept.ID(), in.ID())

	// Another key's signature over an acceptance of the step.
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	forged := step
	forged.Acceptances = append([][]byte{resigned(t, step.Acceptances[0], other, func(map[string]any) {})}, step.Acceptances[1:]...)
	_, err = later.Set(lineage(forged))
	require.ErrorContains(t, err, "the signature does not verify")
	// An acceptance with no report, signed by its maker.
	bare := step
	bare.Acceptances = append([][]byte{resigned(t, step.Acceptances[0], x.machines[1].key, func(m map[string]any) { delete(m, "attestation") })}, step.Acceptances[1:]...)
	_, err = later.Set(lineage(bare))
	require.ErrorContains(t, err, "carries no report")
}
