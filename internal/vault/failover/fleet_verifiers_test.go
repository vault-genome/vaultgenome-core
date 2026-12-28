// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A fleet server is verified by its entry in the policy (ADR 0044, decision
// 1): its measurements, and the one machine the entry pins. An image is not
// a machine. Here every server of the fleet runs one image, and its
// sentinel one image: what a server's verifier accepts is the report of
// that server's chip, and of no other server's; and of the image the entry
// names for it — the server's own TEE by its own, its sentinel by the
// sentinel's.
func TestFleetVerifiers_AnImageIsNotAMachine(t *testing.T) {
	r := newRingOf(t, func(uint32) string { return "one image for the whole fleet" })
	nonce := tee.Nonce("a custodian's number, thirty-two bytes")
	for server := uint32(1); server <= 3; server++ {
		machine, itsSentinel, err := r.pol.FleetVerifiers(server, simulatedAnchor)
		must(t, err)
		for on := uint32(1); on <= 3; on++ {
			for image, chip := range map[string]*tee.Simulated{"its own TEE": r.servers[on-1].chip, "its sentinel": r.servers[on-1].watch} {
				ev, err := chip.Quote(nonce)
				must(t, err)
				for what, v := range map[string]tee.Verifier{"its own TEE": machine, "its sentinel": itsSentinel} {
					m, err := v.Verify(ev, nonce)
					switch own := on == server && image == what; {
					case own && (err != nil || !m.Equal(chip.Measurement())):
						t.Errorf("fleet server %d, %s: its own report: %v", server, what, err)
					case !own && err == nil:
						t.Errorf("fleet server %d, %s: the report of fleet server %d's chip under the image of %s verified", server, what, on, image)
					}
				}
			}
		}
	}
	// The measurements are the entry's: the same chip under another image is
	// not the server either.
	other, err := tee.NewSimulated([]byte("another image"), bytesOf(0x12, 32))
	must(t, err)
	ev, err := other.Quote(nonce)
	must(t, err)
	machine, _, err := r.pol.FleetVerifiers(2, simulatedAnchor)
	must(t, err)
	if _, err := machine.Verify(ev, nonce); err == nil {
		t.Error("fleet server 2's chip under another image verified as the server")
	}
	for what, c := range map[string]struct {
		server uint32
		anchor func(tee.Provider) *tee.VerifierSpec
		want   string
	}{
		"a server the fleet has not": {9, simulatedAnchor, "names no fleet server of index 9"},
		"nothing to verify with":     {2, nil, "fleet server 2: nothing was given to verify a report with"},
		"no anchors for its kind":    {2, func(tee.Provider) *tee.VerifierSpec { return nil }, "nothing was given to verify a simulated report with"},
	} {
		if _, _, err := r.pol.FleetVerifiers(c.server, c.anchor); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	q := newQuorum(t)
	if _, _, err := q.pol.FleetVerifiers(1, simulatedAnchor); err == nil || !strings.Contains(err.Error(), "names no fleet server of index 1") {
		t.Errorf("the verifiers of a fleet server under one standby: %v", err)
	}
}

// The pin of a fleet entry reaches the verifier of a chip family: on the
// boot captured on Compute Engine, a server pinned to the captured chip is
// verified, the same image pinned to another chip is not, and neither is
// the captured chip under a firmware floor above its own. What each family
// accepts and refuses is proven on its recorded reports in package tee.
func TestFleetVerifiers_ThePinReachesTheChipFamilies(t *testing.T) {
	read := func(parts ...string) []byte {
		b, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "shared", "tee", "testdata"}, parts...)...))
		must(t, err)
		return b
	}
	milan := read("amd", "kds-Milan-cert_chain.pem")
	vlek := read("aws-sev-snp", "20261029T155800Z", "host-a", "kds", "vlek-Milan-cert_chain.pem")
	evidence := read("gce-vtpm", "boot-b", "evidence.json")
	nonce, err := hex.DecodeString(strings.TrimSpace(string(read("gce-vtpm", "boot-b", "nonce.hex"))))
	must(t, err)
	boot, err := hex.DecodeString("0f9d00f40688ca1485c732168b7cccd3b8d852f8e2a33ab3a2e7b93701317864")
	must(t, err)
	// The boot is of 24 October 2026, before the fixes of these bulletins.
	without := tee.SEVSNPPolicy{AcceptWithout: []string{"AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3054", "AMD-SB-3059", "AMD-SB-3061"}}
	gce := &tee.VerifierSpec{Provider: tee.ProviderGCPSEVSNPVTPM, GCPSEVVTPM: tee.GCPSEVVTPMVerifierConfig{
		SEV: tee.GCPSEVVerifierConfig{AMDRootPEM: milan, VCEKCacheDir: filepath.Join("..", "..", "shared", "tee", "testdata", "gce-vtpm", "boot-b", "vcek"),
			AMDKDSURL: "http://127.0.0.1:1", SEVSNP: without},
		AcceptablePCRDigests: [][]byte{boot},
		Now:                  func() time.Time { return time.Date(2026, 10, 24, 17, 0, 0, 0, time.UTC) },
	}}
	anchors := func(kind tee.Provider) *tee.VerifierSpec {
		switch kind {
		case tee.ProviderGCPSEVSNPVTPM:
			return gce
		case tee.ProviderAWSSEVSNP:
			return &tee.VerifierSpec{Provider: kind, AWSSEVSNP: tee.AWSSEVSNPVerifierConfig{SEV: tee.GCPSEVVerifierConfig{AMDRootPEM: vlek}}}
		}
		return nil
	}
	// What the captured report says of itself: its measurement and its chip.
	dummy := make(tee.Measurement, 48)
	unpinned, err := gce.Pinned([]tee.Measurement{dummy})
	must(t, err)
	reader, err := tee.BuildVerifier(unpinned)
	must(t, err)
	measurement, err := reader.(tee.Claimer).Claimed(evidence, nonce)
	must(t, err)
	unpinned, err = gce.Pinned([]tee.Measurement{measurement})
	must(t, err)
	reader, err = tee.BuildVerifier(unpinned)
	must(t, err)
	_, detail, err := reader.(interface {
		VerifyDetailed(tee.Evidence, tee.Nonce) (tee.Measurement, *tee.AttestationDetail, error)
	}).VerifyDetailed(evidence, nonce)
	must(t, err)
	chip, reported := detail.ChipIDHex, detail.SEVSNP.TCB.Reported

	fleet := func(edit func(*FleetServer)) Policy {
		p := v5Policy(t)
		s := &p.Fleet.Servers[0]
		serverOnHardware(s, tee.ProviderGCPSEVSNPVTPM, chip)
		s.Measurements, s.Sentinel.Measurements = []string{hex.EncodeToString(measurement)}, []string{hex.EncodeToString(measurement)}
		serverOnHardware(&p.Fleet.Servers[1], tee.ProviderAWSSEVSNP, "")
		if edit != nil {
			edit(s)
		}
		_, op := operatorKey(t)
		signed, err := Sign(p, op)
		must(t, err)
		return signed
	}
	verify := func(p Policy) error {
		machine, itsSentinel, err := p.FleetVerifiers(1, anchors)
		must(t, err)
		if _, err := itsSentinel.Verify(evidence, nonce); err != nil {
			return err
		}
		_, err = machine.Verify(evidence, nonce)
		return err
	}
	must(t, verify(fleet(nil)))
	another := strings.Repeat("0", len(chip)-2) + "01"
	if err := verify(fleet(func(s *FleetServer) { s.Pin.ChipID = another })); err == nil || !strings.Contains(err.Error(), "is not one the policy names") {
		t.Errorf("the captured report under an entry pinned to another chip: %v", err)
	}
	if err := verify(fleet(func(s *FleetServer) {
		s.Measurements[0], s.Sentinel.Measurements[0] = strings.Repeat("ab", 48), strings.Repeat("ab", 48)
	})); err == nil {
		t.Error("the captured report under an entry pinned to another measurement verified")
	}
	at := &tee.SEVTCBFloor{BootLoader: reported.BootLoader, SNP: reported.SNP, Microcode: reported.Microcode}
	must(t, verify(fleet(func(s *FleetServer) { s.Pin.TCBFloor = at })))
	above := *at
	above.SNP++
	if err := verify(fleet(func(s *FleetServer) { s.Pin.TCBFloor = &above })); err == nil || !strings.Contains(err.Error(), "TCB floor pinned for this machine") {
		t.Errorf("the captured report under an entry pinned to firmware above its own: %v", err)
	}
	// The server's own TEE is held to the entry's measurements, and its
	// sentinel to the sentinel's: each to its own.
	split := fleet(func(s *FleetServer) { s.Sentinel.Measurements = []string{strings.Repeat("cd", 48)} })
	machine, itsSentinel, err := split.FleetVerifiers(1, anchors)
	must(t, err)
	if _, err := machine.Verify(evidence, nonce); err != nil {
		t.Errorf("the server's own TEE at the entry's measurement: %v", err)
	}
	if _, err := itsSentinel.Verify(evidence, nonce); err == nil {
		t.Error("the report verified as the sentinel's at a measurement the sentinel's entry does not name")
	}
	split = fleet(func(s *FleetServer) { s.Measurements = []string{strings.Repeat("cd", 48)} })
	machine, itsSentinel, err = split.FleetVerifiers(1, anchors)
	must(t, err)
	if _, err := itsSentinel.Verify(evidence, nonce); err != nil {
		t.Errorf("the sentinel at its entry's measurement: %v", err)
	}
	if _, err := machine.Verify(evidence, nonce); err == nil {
		t.Error("the report verified as the server's own TEE at a measurement its entry does not name")
	}
	// A server on EC2 is pinned to its provider, and the pin reaches its
	// verifier; with no anchors for a family, a server of it is not verified.
	p := fleet(nil)
	if _, _, err := p.FleetVerifiers(2, anchors); err != nil {
		t.Errorf("a fleet server on EC2: %v", err)
	}
	if _, _, err := p.FleetVerifiers(2, func(tee.Provider) *tee.VerifierSpec { return nil }); err == nil || !strings.Contains(err.Error(), "nothing was given to verify a aws-sev-snp report with") {
		t.Errorf("a fleet server on EC2 with nothing to verify it by: %v", err)
	}
	// The family of a server's verifier is its entry's, not the anchors':
	// anchors of another kind verify no server of this one.
	if _, _, err := p.FleetVerifiers(2, func(tee.Provider) *tee.VerifierSpec { return gce }); err == nil || !strings.Contains(err.Error(), "nothing was given to verify a aws-sev-snp report with") {
		t.Errorf("a fleet server on EC2 with the anchors of Compute Engine: %v", err)
	}
	// What a policy that did not pass its own checks may carry is not
	// built into a verifier either.
	for what, c := range map[string]struct {
		edit func(*FleetServer)
		want string
	}{
		"a chip that is no hex":                   {func(s *FleetServer) { s.Pin.ChipID = "zz" }, "fleet server 1: its chip_id is not 64 bytes of hex"},
		"a chip of another length":                {func(s *FleetServer) { s.Pin.ChipID = "abcd" }, "fleet server 1: its chip_id is not 64 bytes of hex"},
		"a chip with what is no hex after it":     {func(s *FleetServer) { s.Pin.ChipID = chip + "zz" }, "fleet server 1: its chip_id is not 64 bytes of hex"},
		"a measurement that is no hex":            {func(s *FleetServer) { s.Measurements = []string{"zz"} }, "fleet server 1 measurement"},
		"a sentinel's measurement that is no hex": {func(s *FleetServer) { s.Sentinel.Measurements = []string{"zz"} }, "fleet server 1's sentinel measurement"},
	} {
		unchecked := fleet(nil)
		c.edit(&unchecked.Fleet.Servers[0])
		if _, _, err := unchecked.FleetVerifiers(1, anchors); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// A family whose verifier is held to no list of launch measurements has
	// no fleet server: the policy says so when it is signed.
	gpu := v5Policy(t)
	serverOnHardware(&gpu.Fleet.Servers[0], tee.ProviderAzureCGPU, chip)
	_, op := operatorKey(t)
	if _, err := Sign(gpu, op); err == nil || !strings.Contains(err.Error(), "does not say what pins a azure-cgpu server") {
		t.Errorf("a fleet server on the confidential GPU family: %v", err)
	}
}

// Under a fleet the report of the server a move goes to is held to that
// server's verifier, and to nothing in its place: an executor that holds
// none releases nothing and takes no receipt — the coordinator's registry,
// which verifies a family of chips, is not asked. Under one standby there
// is no such verifier, and the registry and the gate hold the standby.
func TestRingExecutor_HoldsAMoveToTheVerifierOfItsServer(t *testing.T) {
	r := newRing(t)
	ctx := context.Background()
	ex, err := New(r.executorConfig(1))
	must(t, err)
	// No server chosen yet: nothing to hold a report to.
	if v, err := ex.heldTo(); err == nil || v != nil {
		t.Fatalf("an executor whose move goes nowhere yet holds a report to %v: %v", v, err)
	}
	must(t, ex.goesTo(2))
	nonce := tee.Nonce("a custodian's number, thirty-two bytes")
	own, err := r.servers[1].chip.Quote(nonce)
	must(t, err)
	watch, err := r.servers[1].watch.Quote(nonce)
	must(t, err)
	v, err := ex.heldTo()
	must(t, err)
	if _, err := v.Verify(own, nonce); err != nil {
		t.Fatalf("the report of the server the move goes to: %v", err)
	}
	if _, err := v.Verify(watch, nonce); err == nil {
		t.Fatal("a release is held to the verifier of the server's sentinel")
	}
	if _, err := ex.cfg.StandbySentinel.Verify(watch, nonce); err != nil {
		t.Fatalf("the report of the sentinel of the server the move goes to: %v", err)
	}
	if _, err := ex.cfg.StandbySentinel.Verify(own, nonce); err == nil {
		t.Fatal("the records of the server's sentinel are held to the verifier of the server's own TEE")
	}
	if _, err := ex.cfg.Primary.Verify(own, nonce); err == nil {
		t.Fatal("the records of the primary's sentinel are verified by the report of another server")
	}

	// The verifier gone: nothing is asked of the coordinator.
	ex.toMachine = nil
	const none = "holds no verifier of the fleet server the move of turn 0 goes to"
	before := len(r.custodians[0].audit.Events())
	if _, _, err := ex.releaseShare(ctx, OpenDecision{DecisionID: "decision-1"}, Trigger{}, map[ids.KeyID]vouched{}, bring{}); err == nil || !strings.Contains(err.Error(), none) || !shared_errors.Is(err, shared_errors.CategoryIntegrity) {
		t.Fatalf("a release with no verifier of the server: %v", err)
	}
	if _, _, err := ex.confirmReleased(ctx, OpenDecision{DecisionID: "decision-1"}, nil, revocation.List{}); err == nil || !strings.Contains(err.Error(), none) {
		t.Fatalf("a receipt taken with no verifier of the server: %v", err)
	}
	if after := len(r.custodians[0].audit.Events()); after != before {
		t.Fatalf("%d events were recorded with no verifier of the server", after-before)
	}

	q := newQuorum(t)
	one, err := New(q.config(1, nil))
	must(t, err)
	if v, err := one.heldTo(); err != nil || v != nil {
		t.Fatalf("under one standby a release is held to %v: %v", v, err)
	}
}

// A share is released to the server its decision names, as the policy pins
// it — and to no other machine, though it run the same image. The fleet
// runs one image; the move goes to fleet server 2, and at its endpoint
// answers the chip of server 3. Its report verifies under AMD's or the
// drill's root as any chip's does, and attests the measurement the policy
// names for server 2: it is not server 2's chip, and no custodian releases
// a share to it. What answers there nobody can hold to server 2: a custodian
// asks again for as long as a server's own word stands, and closes its
// decision as one the server took no share under.
func TestRing_AnotherMachineOfTheSameImageIsNoServerOfTheFleet(t *testing.T) {
	r := newRingOf(t, func(uint32) string { return "one image for the whole fleet" })
	r.resign(func(p *Policy) { p.Fleet.Rule.FreshSeconds, p.Fleet.Rule.AnswerSeconds = 1, 1 })
	ctx := context.Background()
	words := &keeperWords{keepers: map[string]*Keeper{}}
	ks := map[int]*Keeper{}
	for i := 1; i <= 3; i++ {
		ks[i] = r.turnKeeper(i, 0, 1)
		words.answer(r.pol.Custody.Custodians[i-1].Endpoint, ks[i])
	}
	tend(t, ks[1], ks[2], ks[3])
	canary, results := r.primary(1, 0, r.state, "", words)
	r.heard(1, 0, ks)
	r.sealed(1, 0, 0)
	tend(t, ks[1], ks[2], ks[3])
	must(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("the sentinel of turn 0 ended %+v", res)
	}

	r.receivesAs(2, 3, 0, 1)
	r.goes.Store(2)
	for _, i := range []int{1, 3} {
		ex, err := New(r.executorConfig(i))
		must(t, err)
		rep, err := ex.Run(ctx)
		must(t, err)
		c := r.custodians[i-1]
		released, err := kms.AuthorizedReleases(c.audit.Events())
		must(t, err)
		servers, closings := decisionsOf(t, c)
		if rep.Status != StatusNotCompleted || len(released) != 0 || !reflect.DeepEqual(servers, []uint32{2}) || len(closings) != 1 ||
			closings[0].ServerFault != FaultNotTaken || closings[0].GaveUp != nil || !strings.Contains(closings[0].Reason, "does not verify for the presented recipient key") {
			t.Fatalf("custodian %d, another chip at fleet server 2's endpoint: %+v; %d releases, decisions to %v, closed %+v", i, rep, len(released), servers, closings)
		}
	}
	// The same custodians, the server's own chip at its endpoint: the move
	// is carried out.
	r.receives(2, 0, 1)
	_, released, genome := r.moved(ctx, 1, 3)
	if len(released) != 2 || genome == nil || genome.Generation != 0 {
		t.Fatalf("the move to fleet server 2's own chip: %+v, %+v", released, genome)
	}
}
