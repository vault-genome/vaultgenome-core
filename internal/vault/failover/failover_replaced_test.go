// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// keeperOf is another keeper of a machine of the rig, on its log, its keys
// and what it keeps of re-dealings: one whose last read of them is now.
func (x *replacingRig) keeperOf(m *replacer) *Keeper {
	x.t.Helper()
	cfg := x.keeperConfigOf(m.c, x.clock)
	cfg.Machines, cfg.Redealt, cfg.Shown, cfg.Shows = x.machines, KeptShares(m.store), m.store.Lineage, m.rs.Shows
	if m.named.Index == 0 {
		cfg.Place = m.keeper.Index()
	}
	k, err := NewKeeper(cfg)
	must(x.t, err)
	return k
}

// failOver has the machines named fail over, each by its own watch and its
// own decision, at once, each wired as its host wires it: with what its
// keeper holds, the lineage it gives, and a machine of the reserve in the
// place it took. It returns their reports and errors in order. A failover
// that has not come to an end in a minute ends with its context's error:
// what holds it back is the test's to say, not the test's deadline.
func (x *replacingRig) failOver(ms ...*replacer) ([]Report, []error) {
	x.t.Helper()
	reports, errs := make([]Report, len(ms)), make([]error, len(ms))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	for n, m := range ms {
		ex, err := New(x.configOf(m.c, func(cfg *Config) {
			cfg.Held, cfg.Lineage = m.keeper, m.rs.Lineage
			if m.named.Index == 0 {
				cfg.Place = m.keeper.Index()
			}
		}))
		must(x.t, err)
		wg.Add(1)
		go func() {
			defer wg.Done()
			reports[n], errs[n] = ex.Run(ctx)
		}()
	}
	wg.Wait()
	return reports, errs
}

// compromise has an intruder touch the canary: the sentinel's last word
// names the generation sealed last, and the state is the intruder's. It
// returns when the sentinel saw the intruder: the time of its last word.
func (x *replacingRig) compromise(results <-chan sentinel.Result, last sentinel.SealRecord) time.Time {
	x.t.Helper()
	must(x.t, os.WriteFile(x.canary, []byte("read by an intruder"), 0o600))
	res := <-results
	if res.Outcome != sentinel.OutcomeCompromised || res.Last == nil || res.Last.Generation != last.Generation || res.Compromise == nil {
		x.t.Fatalf("sentinel %+v", res)
	}
	writeModel(x.t, x.state, "weights planted by the intruder", 9, 9)
	return res.Compromise.DetectedAt
}

// restoredBy holds each report to a restore of rec by the machines named,
// in their places — the key assembled from shares of the sharing named —,
// and their logs to a failover with no fault on them.
func (x *replacingRig) restoredBy(reports []Report, errs []error, rec sentinel.SealRecord, sharing string, ms ...*replacer) {
	x.t.Helper()
	for n, rep := range reports {
		m := ms[n]
		must(x.t, errs[n])
		if rep.Status != StatusRestored || rep.Genome == nil || rep.Genome.Generation != rec.Generation || rep.Genome.KeyID != rec.KeyID {
			x.t.Fatalf("%s's report %+v", m.c.kid, rep)
		}
		c := rep.Custody
		if c == nil || c.Index != m.keeper.Index() || c.ShareUsed == nil || !*c.ShareUsed || c.Sharing != sharing {
			x.t.Fatalf("%s's custody %+v; the sharing was to be %.12s", m.c.kid, c, sharing)
		}
		if len(c.Releases) != len(ms) {
			x.t.Fatalf("%s: the receipt names the releases %+v", m.c.kid, c.Releases)
		}
		for _, o := range ms {
			if !slices.ContainsFunc(c.Releases, func(r receipt.Release) bool {
				return r.Index == o.keeper.Index() && r.Custodian == string(o.c.kid)
			}) {
				x.t.Fatalf("%s: the receipt names no release of %s in place %d: %+v", m.c.kid, o.c.kid, o.keeper.Index(), c.Releases)
			}
		}
		if len(c.Released) != 1 || string(c.Released[0]) != rec.KeyID || len(c.Refused) != 0 {
			x.t.Fatalf("%s released %v, refused %v", m.c.kid, c.Released, c.Refused)
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != receipt.GateExact {
			x.t.Fatalf("%s: restore %+v", m.c.kid, rep.Restore)
		}
		kinds := kindsOf(m.c)
		if kinds[audit_event.KindCustodyFault] != 0 || kinds[audit_event.KindCrossCloudRestoreCompleted] != 1 {
			x.t.Fatalf("%s's log: %v", m.c.kid, kinds)
		}
	}
}

// The plan's step 11 to its end: a failover after a replacement. Custodian
// three is lost, and the first machine of the reserve takes its place by
// the machines' own rounds; the sentinel seals the state anew for the set
// they left and deals the next generation to it. Then the primary is lost
// to an intruder, and custodian one with it. Custodian two and the machine
// that came in each decide by themselves and release their shares — the
// machine that came in, in the place it took —; the standby, which hears
// the set the lineage in its copy of the outbox shows, assembles the key
// from the two, restores the generation and gates it; each confirms its
// own release. Nothing is a fault, and no machine of the set held the key.
func TestCustodians_FailOverAfterAReplacement(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	x.lineages = lineagesAt(x.carrier)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)

	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	tend(t, one.keeper, two.keeper, in1.keeper)
	x.inForceAt(r1)
	set := []*replacer{one, two, in1}
	x.dealtTo(x.sealedAnewFor(r1), set)
	gen2 := x.next([]*Keeper{one.keeper, two.keeper, in1.keeper}, 3, "weights v2")
	x.dealtTo(gen2, set)
	if gen2.Custody.InForce != r1.ID() {
		t.Fatalf("generation %d's record names the set by %q", gen2.Generation, gen2.Custody.InForce)
	}
	// Of a generation the sentinel dealt to the set, no re-dealing made the
	// machine that came in anything.
	if made, err := in1.keeper.Redealt(gen2.KeyID); err != nil || len(made.Shares) != 0 || made.Unopened != nil {
		t.Fatalf("what re-dealings made the machine that came in of generation %d: %+v, %v", gen2.Generation, made, err)
	}

	x.compromise(results, gen2)

	// Under a policy that names no reserve — the same serial under another
	// digest —, a custodian knows no set but the policy's own: the record of
	// a set a replacement left it holds in its own place (finding N7), and
	// the word beside its share there is of the other policy: it refuses.
	plain := x.pol
	plain.Schema, plain.Signature = "", nil
	custody := *plain.Custody
	custody.Reserve = nil
	plain.Custody = &custody
	plain, err = Sign(plain, x.operator)
	must(t, err)
	lone, err := New(x.configOf(two.c, func(cfg *Config) { cfg.Policy, cfg.Standby = plain, &fakeStandby{files: map[string][]byte{}} }))
	must(t, err)
	tr := NewWatcher(plain, x.outbox, time.Now, nil).Observe()
	if tr == nil {
		t.Fatal("no trigger under the policy that names no reserve")
	}
	if _, err := lone.vouchKey(context.Background(), *tr, ids.KeyID(gen2.KeyID)); !finding(err) || !strings.Contains(err.Error(), "which this machine does not know: share 2 is encapsulated to the key") || !strings.Contains(err.Error(), "the word beside it is not custodian 2's") {
		t.Fatalf("the record of a set a replacement left, under a policy that names no reserve: %v", err)
	}

	reports, errs := x.failOver(two, in1)
	x.restoredBy(reports, errs, gen2, gen2.Custody.Commitments.ID(), two, in1)
	if got := x.restored(gen2.KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
}

// A failover after a replacement, with the standby's copy of the outbox
// short of the lineage: after the primary is lost the copying stops, and
// the record of the generation dealt to the set the replacement left
// reached the copy while the lineage did not. The standby hears the
// policy's own set, and the machine that came in would be no custodian
// there. Each custodian carries its lineage in its handshake (ADR 0042,
// decision 9): the standby holds it to the policy, keeps it in its copy,
// and hears the set it shows — the machine that came in, in that same
// handshake. The key is assembled from its share and custodian two's.
func TestCustodians_FailOverAfterAReplacementTheStandbysCopyDoesNotShow(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	x.lineages = lineagesAt(x.carrier)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	tend(t, one.keeper, two.keeper, in1.keeper)
	x.inForceAt(r1)
	x.dealtTo(x.sealedAnewFor(r1), []*replacer{one, two, in1})
	gen2 := x.next([]*Keeper{one.keeper, two.keeper, in1.keeper}, 3, "weights v2")
	x.dealtTo(gen2, []*replacer{one, two, in1})
	x.compromise(results, gen2)

	// The copy the standby reads holds the record of generation 2, and not
	// the lineage of the set it was dealt to.
	must(t, os.Remove(filepath.Join(x.outbox, sentinel.LineageFile(x.pol.Serial))))
	if view, _ := x.receiver.CustodyView(); view.InForce != "" || len(view.Custodians) != 3 || view.Custodians[2].SigningKeyID != string(three.c.kid) {
		t.Fatalf("before any handshake the standby hears %+v", view.Custodians)
	}

	reports, errs := x.failOver(two, in1)
	x.restoredBy(reports, errs, gen2, gen2.Custody.Commitments.ID(), two, in1)
	if got := x.restored(gen2.KeyID); got != "weights v2" {
		t.Fatalf("the standby restored %q", got)
	}
	view, _ := x.receiver.CustodyView()
	if view.InForce != r1.ID() || view.LineageRefused != "" || len(view.Custodians) != 3 || view.Custodians[2].SigningKeyID != string(in1.c.kid) {
		t.Fatalf("the standby's view of its custodians after the failover: %+v", view)
	}
	kept, err := sentinel.ReadLineage(x.outbox, x.pol.Serial)
	must(t, err)
	members, redealings, err := x.pol.HoldLineage(x.machines, kept)
	if err != nil || !slices.Equal(redealings, []string{r1.ID()}) || len(members) != 3 ||
		!slices.ContainsFunc(members, func(m Custodian) bool { return m.Index == 3 && m.SigningKeyID == string(in1.c.kid) }) {
		t.Fatalf("what the standby's copy keeps of the lineage after the failover: %+v, %v, %v", members, redealings, err)
	}
	// A fleet server holds a primary's words to the set the same lineage
	// shows, with the verifiers of its machines by their places
	// (HeardSet); with no lineage, to the policy's own set; with one that
	// does not hold, to the policy's own set, and says why.
	same := func(a, b Custodian) bool { return a.Index == b.Index && a.SigningKeyID == b.SigningKeyID }
	heard, verifiers, err := x.pol.HeardSet(x.machines, kept)
	if err != nil || len(heard) != 3 || verifiers[3] == nil ||
		!slices.ContainsFunc(heard, func(m Custodian) bool { return m.Index == 3 && m.SigningKeyID == string(in1.c.kid) }) {
		t.Fatalf("the set a fleet server hears by the lineage: %+v, %v", heard, err)
	}
	if own, _, err := x.pol.HeardSet(x.machines, nil); err != nil || !slices.EqualFunc(own, x.pol.Custody.Custodians, same) {
		t.Fatalf("the set a fleet server hears with no lineage: %+v, %v", own, err)
	}
	if own, _, err := x.pol.HeardSet(x.machines, []byte("junk")); err == nil || !slices.EqualFunc(own, x.pol.Custody.Custodians, same) {
		t.Fatalf("the set a fleet server hears by a lineage that does not hold: %+v, %v", own, err)
	}
}

// A generation dealt to the policy's set before a replacement is held after
// it by the re-dealing. The primary is lost right after custodian three was
// replaced, and custodian one with it, before the sentinel learned the set
// the replacement left — once it deals to that set it seals the state anew
// for it (ADR 0042, decision 8) —: the last generation is one the sentinel
// dealt to the set as it was. The machine that came in has no share of that
// record — the share of its place went to the machine it replaced — and
// holds the generation by the re-dealing; custodian two holds it by the new
// sharing too. Each releases its share of the new sharing, and the standby
// assembles the key from those: the share of the custodian that was lost,
// which the old sharing would want, is not needed.
//
// Custodian two's keeper last read its log before the replacement: what the
// failover holds the generation to is what the log says when it asks.
func TestCustodians_FailOverToAGenerationAReplacementDealtAnew(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	before := x.keeperOf(two)

	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	tend(t, one.keeper, two.keeper, in1.keeper)
	_, anew, err := two.keeper.Share(gen0.KeyID)
	must(t, err)
	if anew.ID() == gen0.Custody.Commitments.ID() {
		t.Fatal("the replacement put no new sharing of generation 0 in force")
	}

	if _, _, known := before.SetIn(r1.ID()); known {
		t.Fatal("a keeper that last read the log before the replacement knows the set it left")
	}
	// A log shorter than what the keeper read is none it reads on.
	if err := before.ReadOn(nil); err == nil || !strings.Contains(err.Error(), "and its keeper has read") {
		t.Fatalf("a log shorter than what was read: %v", err)
	}
	// What the keeper gives a failover of what the re-dealing made: its share
	// of the new sharing — and a share it could not open, said, not dropped.
	made, err := two.keeper.Redealt(gen0.KeyID)
	must(t, err)
	if len(made.Shares) != 1 || made.Of[0].ID() != anew.ID() || made.Unopened != nil {
		t.Fatalf("what the re-dealing made custodian two: %+v", made)
	}
	kept := two.keeper.cfg.Redealt
	two.keeper.cfg.Redealt = shutShares{kept}
	if made, err := two.keeper.Redealt(gen0.KeyID); err != nil || len(made.Shares) != 0 || made.Unopened == nil || !strings.Contains(made.Unopened.Error(), "the seal would not open") {
		t.Fatalf("a share that does not open: %+v, %v", made, err)
	}
	two.keeper.cfg.Redealt = kept
	two.keeper = before

	x.compromise(results, gen0)
	reports, errs := x.failOver(two, in1)
	x.restoredBy(reports, errs, gen0, anew.ID(), two, in1)
	if got := x.restored(gen0.KeyID); got != "weights v1" {
		t.Fatalf("the standby restored %q", got)
	}
	if _, _, known := before.SetIn(r1.ID()); !known {
		t.Fatal("after the failover read on, custodian two's keeper does not know the set the replacement left")
	}
}

// shutShares is a store of re-dealings whose shares do not open.
type shutShares struct{ RedealtShares }

func (shutShares) Share(string, string) (keyshare.Share, keyshare.Commitments, error) {
	return keyshare.Share{}, nil, errors.New("the seal would not open")
}
