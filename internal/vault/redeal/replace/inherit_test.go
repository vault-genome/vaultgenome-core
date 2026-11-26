// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a re-dealing made outlives its policy for the operator's next, when
// the next names the set it left (ADR 0042, decisions 4 and 8; the models
// redeal-next-policy*.pv): its step, each statement held to the machine
// the next policy names in its place, stands. Nothing is inherited by a
// next policy that names another machine in a place, or another signing
// key for the machine there, or pins another measurement for it; nor of a
// re-dealing under the next policy itself, or of a set that is not the
// next policy's custodians; nor of one that stands on fewer acceptances
// than every member's, or on the records of fewer members than the next
// policy's threshold, or on acceptances of generations in place of those
// of its openings. The next policy reads the step long after it was made:
// one to which no report verifies any more inherits it all the same, each
// statement held to its maker's signature and to the measurement its
// report claims, which is one the next policy pins (statement.Check.Later;
// finding A4-5).
func TestLineage_WhatTheNextPolicyInherits(t *testing.T) {
	defer noPanic(t)
	x := newRig(t)
	p := x.parties()
	x.replaced(p)
	step, err := p[1].member().Standing()
	require.NoError(t, err)
	certificate, err := p[1].member().Certificate(x.kids[0])
	require.NoError(t, err)

	// The operator's next policy: a later serial, another digest, and as
	// its custodians the set the re-dealing left. What it holds a machine's
	// statements to is under it, as every policy's is.
	next := func(edit func(*Named)) Named {
		n := x.named(nil)
		n.PolicySerial, n.PolicySHA256 = serial+1, strings.Repeat("e", 64)
		n.Custodians = slices.Clone(x.r.To)
		rig := n.Machine
		n.Machine = func(id string, place uint32) (statement.Check, bool) {
			c, ok := rig(id, place)
			c.PolicySerial, c.PolicySHA256 = serial+1, strings.Repeat("e", 64)
			return c, ok
		}
		if edit != nil {
			edit(&n)
		}
		return n
	}
	require.NoError(t, next(nil).Inherited(step), "the next policy names the set the re-dealing left")
	// Every machine's verifier refuses every report: the certificates of the
	// moment the statements were made are gone.
	deafened := func(n *Named) {
		inner := n.Machine
		n.Machine = func(id string, place uint32) (statement.Check, bool) {
			c, ok := inner(id, place)
			c.Verifier = gone{c.Verifier}
			return c, ok
		}
	}
	require.NoError(t, next(deafened).Inherited(step), "the next policy reads the step when no report verifies any more")

	// The machine in place one, as the next policy holds it.
	one := x.r.To[0].ID
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	machine := func(edit func(*statement.Check)) func(*Named) {
		return func(n *Named) {
			inner := n.Machine
			n.Machine = func(id string, place uint32) (statement.Check, bool) {
				c, ok := inner(id, place)
				if ok && id == one {
					edit(&c)
				}
				return c, ok
			}
		}
	}
	withStep := func(edit func(*Step)) Step {
		s := step
		s.Acceptances, s.Stands = slices.Clone(step.Acceptances), slices.Clone(step.Stands)
		edit(&s)
		return s
	}
	for name, c := range map[string]struct {
		policy Named
		step   Step
		want   string
	}{
		"the policy the re-dealing was made under": {next(func(n *Named) { n.PolicySerial = serial }), step, "a policy inherits what a re-dealing made under a policy before it"},
		"a policy before the re-dealing's":         {next(func(n *Named) { n.PolicySerial = serial - 1 }), step, "a policy inherits what a re-dealing made under a policy before it"},
		"another machine in place one": {next(func(n *Named) { n.Custodians[0].ID = "reserve-2" }), step,
			"is not this policy's custodians, each in its place"},
		"the set before the re-dealing": {next(func(n *Named) { n.Custodians = slices.Clone(x.r.From) }), step,
			"is not this policy's custodians, each in its place"},
		"another signing key for the machine in place one": {next(machine(func(c *statement.Check) { c.Key = other.Public() })), step,
			"the acceptance of the member in place 1"},
		"another measurement pinned for the machine in place one": {next(machine(func(c *statement.Check) {
			c.Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))}
		})), step, "which the policy does not pin for it"},
		"another measurement pinned, when no report verifies any more": {next(func(n *Named) {
			deafened(n)
			machine(func(c *statement.Check) {
				c.Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))}
			})(n)
		}), step, "which the policy does not pin for it"},
		"another chip for the machine in place one": {next(machine(func(c *statement.Check) {
			chip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{0x77}, 32))
			require.NoError(t, err)
			c.Verifier = tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement())
		})), step, "the acceptance of the member in place 1"},
		"a threshold of three": {next(func(n *Named) { n.Threshold = 3 }), withStep(func(s *Step) { s.Stands = s.Stands[:2] }),
			"fewer than the policy's threshold of 3"},
		"two of the three acceptances": {next(nil), withStep(func(s *Step) { s.Acceptances = s.Acceptances[:2] }),
			"a certificate is the acceptances of all 3 members"},
		"the record of one member alone": {next(nil), withStep(func(s *Step) { s.Stands = s.Stands[:1] }),
			"fewer than the policy's threshold of 2"},
		"the acceptances of a generation": {next(nil), withStep(func(s *Step) { s.Acceptances = certificate }),
			"the acceptances are of generations"},
		"a policy of no threshold":       {next(func(n *Named) { n.Threshold = 0 }), step, "none of at least 2 was given"},
		"a policy that names no machine": {next(func(n *Named) { n.Machine = nil }), step, "held to the machines the policy names, and none were given"},
	} {
		require.ErrorContains(t, c.policy.Inherited(c.step), c.want, name)
	}
	// Records of two members are as many as the threshold of two.
	require.NoError(t, next(nil).Inherited(withStep(func(s *Step) { s.Stands = s.Stands[1:] })))
}
