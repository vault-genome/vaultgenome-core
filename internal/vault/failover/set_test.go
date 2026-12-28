// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// withReserve has the operator's policy name a reserve of n machines
// (provideReserve), and the standby hear the set in force
// (followingStandby).
func (q *quorum) withReserve(n int) {
	q.t.Helper()
	q.provideReserve(n)
	q.followingStandby()
}

// provideReserve has the operator's policy name a reserve of n machines,
// each provisioned as a custodian is: a signing key, an escrow key and a
// chip of its own, an empty log, a copy of the outbox, and a place of its
// own. Under a fleet no standby follows the set: the fleet servers do.
func (q *quorum) provideReserve(n int) {
	q.t.Helper()
	var named []Custodian
	for i := 1; i <= n; i++ {
		c := &custodian{kid: ids.KeyID(fmt.Sprintf("reserve-%d", i)), signer: keys.NewInMemoryStore(shared_time.NewSystemClock()),
			audit: &memAudit{}, outbox: q.outbox, stop: revocation.List{Serial: 1}, transport: q.custodians[0].transport}
		var err error
		c.escrow, err = escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		must(q.t, err)
		c.chip, err = tee.NewSimulated([]byte("custodian-image-v1"), bytes.Repeat([]byte{byte(0xa0 + i)}, 32))
		must(q.t, err)
		c.vk, err = c.signer.GenerateSigning(c.kid, keys.PurposeSigningAuthority)
		must(q.t, err)
		pemBytes, err := escrow.PublicPEM(c.escrow.PublicKey())
		must(q.t, err)
		named = append(named, Custodian{SigningKeyID: string(c.kid), SigningPublicKey: c.vk.PublicKey, EscrowPublicKeyPEM: string(pemBytes),
			Kind: string(tee.ProviderSimulated), Measurements: []string{hex.EncodeToString(c.chip.Measurement())}, AttestorPublicKey: c.chip.PublicKey(),
			Endpoint: fmt.Sprintf("https://reserve-%d.example:8443", i), Place: fmt.Sprintf("site-%d", len(q.custodians)+i)})
		q.reserve = append(q.reserve, c)
	}
	q.resign(func(p *Policy) {
		custody := *p.Custody
		custody.Reserve = named
		p.Custody = &custody
	})
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(q.t, err)
}

// followingStandby has the standby hear the set of custodians in force, as
// acp-bootstrap has it under a policy that names a reserve: by the lineage
// its copy of the outbox keeps, or a custodian carries in its handshake and
// it keeps there, held to the policy with every machine's TEE verified, and
// every machine's signing key known to it.
func (q *quorum) followingStandby() {
	q.t.Helper()
	pol := q.pol
	resolver, indices := q.signers()
	q.serve(resolver, &crosscloud.Custody{Threshold: pol.Custody.Threshold, Custodians: indices,
		Lineage:     func() ([]byte, error) { return q.rest.Lineage(pol.Serial) },
		KeepLineage: func(raw []byte) error { return q.rest.KeepLineage(pol.Serial, raw) },
		SetOf:       heardSet(pol, q.machineVerifiers())})
}

// signers resolves the signing key of every machine the policy in force
// names — its custodians and the machines of its reserve — and gives each of
// its custodians its place, as a destination of a move knows them.
func (q *quorum) signers() (custodianKeys, map[ids.KeyID]uint32) {
	resolver, indices := custodianKeys{}, map[ids.KeyID]uint32{}
	for _, c := range slices.Concat(q.custodians, q.reserve) {
		named, ok := q.pol.machine(string(c.kid))
		if !ok {
			continue
		}
		resolver[c.kid] = c.vk
		if named.Index != 0 {
			indices[c.kid] = named.Index
		}
	}
	return resolver, indices
}

// heardSet is how a destination hears the set of custodians in force under
// a policy that names a reserve, as acp-bootstrap has it: a lineage held
// to the policy with every machine's TEE verified, and the set it shows —
// the machine in each place, and the lineage's re-dealings
// (crosscloud.Custody.SetOf).
func heardSet(pol Policy, machines MachineVerifiers) func(raw []byte) (crosscloud.InForce, error) {
	return func(raw []byte) (crosscloud.InForce, error) {
		members, redealings, err := pol.HoldLineage(machines, raw)
		if err != nil {
			return crosscloud.InForce{}, err
		}
		in := crosscloud.InForce{Custodians: map[ids.KeyID]uint32{}, Redealings: redealings}
		for _, m := range members {
			in.Custodians[ids.KeyID(m.SigningKeyID)] = m.Index
		}
		return in, nil
	}
}

// The policy's side of a set in force: the set it names, the machines a
// lineage is held to — its custodians and its reserve, each to its own
// signing key and its own chip, in whatever place a set gives it — and the
// re-dealing it lets a set make: the machine the reserve has at a rank into
// one place.
func TestPolicy_NamesTheMachinesASetInForceIsHeldTo(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.withReserve(2)
	p := q.pol
	set := p.Set()
	if len(set) != 3 || set[0] != (statement.Seat{Place: 1, ID: "custodian-1"}) || set[2] != (statement.Seat{Place: 3, ID: "custodian-3"}) {
		t.Fatalf("the set the policy names: %+v", set)
	}
	verifiers, err := p.MachineVerifiers(simulatedAnchor)
	must(t, err)
	if len(verifiers) != 5 || verifiers["custodian-2"] == nil || verifiers["reserve-2"] == nil {
		t.Fatalf("verifiers of %d machines; the policy names five", len(verifiers))
	}

	n := p.Named(verifiers)
	if n.PolicySerial != p.Serial || n.PolicySHA256 != hex.EncodeToString(p.Digest()) || n.Threshold != 2 || len(n.Custodians) != 3 || n.Custodians[1] != set[1] ||
		len(n.Reserve) != 2 || n.Reserve[0] != "reserve-1" || n.Reserve[1] != "reserve-2" {
		t.Fatalf("the policy as a lineage is held to it: %+v", n)
	}
	// A machine is held to its own key and its own chip in the place a set
	// gives it: a custodian in its place, a machine of the reserve in the
	// place it takes.
	for id, m := range map[string]*custodian{"custodian-2": q.custodians[1], "reserve-1": q.reserve[0]} {
		check, ok := n.Machine(id, 2)
		if !ok || check.From != id || check.Place != 2 || check.PolicySerial != p.Serial || check.PolicySHA256 != n.PolicySHA256 ||
			!bytes.Equal(check.Key.Bytes, m.vk.PublicKey) || check.Verifier == nil || len(check.Measurements) != 1 || check.Measurements[0] != hex.EncodeToString(m.chip.Measurement()) {
			t.Fatalf("%s in place 2 is held to %+v (%v)", id, check, ok)
		}
	}
	if _, ok := n.Machine("another-machine", 2); ok {
		t.Fatal("a machine the policy does not name is held to something")
	}
	// Not with a verifier given under its name either: what names a machine
	// is the policy.
	verifiers["another-machine"] = verifiers["custodian-1"]
	if _, ok := p.Named(verifiers).Machine("another-machine", 2); ok {
		t.Fatal("a machine the policy does not name is held to something, for a verifier given under its name")
	}
	delete(verifiers, "another-machine")
	delete(verifiers, "reserve-2")
	if _, ok := p.Named(verifiers).Machine("reserve-2", 3); ok {
		t.Fatal("a machine with no verifier of its chip is held to something")
	}

	// The re-dealings of a set.
	r, err := p.Replacement(set, 2, 1)
	must(t, err)
	if r.Rank != 1 || r.PolicySerial != p.Serial || r.PolicySHA256 != n.PolicySHA256 || len(r.From) != 3 || r.From[1] != set[1] ||
		r.To[0] != set[0] || r.To[1] != (statement.Seat{Place: 2, ID: "reserve-1"}) || r.To[2] != set[2] || set[1].ID != "custodian-2" {
		t.Fatalf("the replacement of custodian two by the first machine of the reserve: %+v; the set given: %+v", r, set)
	}
	again, err := p.Replacement(r.To, 2, 2)
	must(t, err)
	if again.To[1].ID != "reserve-2" || again.From[1].ID != "reserve-1" || again.Rank != 2 {
		t.Fatalf("the replacement of that machine by the second: %+v", again)
	}
	for name, c := range map[string]struct {
		lost, rank uint32
		want       string
	}{
		"no machine at that rank":    {2, 3, "has 2 machines, and none at rank 3"},
		"no rank":                    {2, 0, "none at rank 0"},
		"no place of that number":    {4, 1, "the set has 3 places, and none numbered 4"},
		"no place":                   {0, 1, "none numbered 0"},
		"a machine of the set":       {1, 1, ""},
		"the same machine once more": {2, 1, ""},
	} {
		from := set
		if name == "the same machine once more" {
			from = r.To // the first machine of the reserve is in place 2 already
		}
		err := steady(t, name, func() error {
			_, err := p.Replacement(from, c.lost, c.rank)
			return err
		})
		switch {
		case name == "a machine of the set" && err != nil:
			t.Errorf("%s: %v", name, err)
		case name == "the same machine once more" && (err == nil || !strings.Contains(err.Error(), "a renewal deals to the set that holds the shares") && !strings.Contains(err.Error(), "changes one seat")):
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// The custodians of a set, as the policy names each machine.
	in, err := p.InForce(r.To)
	must(t, err)
	if len(in) != 3 || in[0].SigningKeyID != "custodian-1" || in[0].Index != 1 || in[1].SigningKeyID != "reserve-1" || in[1].Index != 2 ||
		in[1].Endpoint != "https://reserve-1.example:8443" || in[2].Index != 3 || p.Custody.Reserve[0].Index != 0 {
		t.Fatalf("the custodians in force: %+v", in)
	}
	if _, err := p.InForce([]statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "another-machine"}}); err == nil || !strings.Contains(err.Error(), "names no machine another-machine") {
		t.Fatalf("a set with a machine the policy does not name: %v", err)
	}

	// A machine of a kind nothing here verifies is said before anything runs.
	if _, err := p.MachineVerifiers(func(tee.Provider) *tee.VerifierSpec { return nil }); err == nil {
		t.Fatal("verifiers were built with nothing to verify a chip by")
	}
}
