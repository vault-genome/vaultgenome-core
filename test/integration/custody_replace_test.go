//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// The replacement of a lost custodian on the release binaries (ADR 0042,
// decision 8): `sagvd failover` on each custodian and on each machine of
// the policy's reserve carries it out by itself, over HTTP at the
// endpoints the policy gives, and every party that holds a set of
// custodians to the policy follows the set it left — the machines
// themselves, the primary's sentinel, and the standby. What is checked here
// is what the programs say: each machine's word and lineage at its
// listener, its audit log, the sentinel's heartbeat and records, and the
// standby's view.

// machineWord is what is read here of a machine's word: the policy it is
// given under, whose it is, the place it stands in, the re-dealing by which
// the set in force for it came to be, and the sharing by which it holds
// each generation.
type machineWord struct {
	PolicySerial uint64 `json:"policy_serial"`
	Custodian    string `json:"custodian"`
	Index        uint32 `json:"index"`
	InForce      string `json:"in_force"`
	Held         []struct {
		Generation uint64 `json:"generation"`
		Sharing    string `json:"sharing"`
	} `json:"held"`
}

// wordOf is the word the machine answers with at its listener; false while
// it gives none.
func wordOf(c *custodianHost) (machineWord, bool) {
	resp, err := http.Get("http://" + c.listen + "/v1/custody/word")
	if err != nil {
		return machineWord{}, false
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	var w machineWord
	if err != nil || resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &w) != nil {
		return machineWord{}, false
	}
	return w, true
}

// heldBy is the sharing by which the word holds generation g: "" for none.
func (w machineWord) heldBy(g uint64) string {
	for _, h := range w.Held {
		if h.Generation == g {
			return h.Sharing
		}
	}
	return ""
}

// seat is a place of a set and the machine in it, as a re-dealing names it.
type seat struct {
	Place uint32 `json:"place"`
	ID    string `json:"id"`
}

// bySeat is a set's seats in the order of their places.
func bySeat(s []seat) []seat {
	s = slices.Clone(s)
	slices.SortFunc(s, func(a, b seat) int { return int(a.Place) - int(b.Place) })
	return s
}

// lineageStep is a step of the lineage a machine gives: the re-dealing,
// from the set whose shares it dealt anew to the set they were dealt to.
type lineageStep struct {
	Redealing struct {
		PolicySerial uint64 `json:"policy_serial"`
		From         []seat `json:"from"`
		To           []seat `json:"to"`
	} `json:"redealing"`
}

// lineageOf is how the machine says its set came to be, oldest step first.
func lineageOf(t *testing.T, c *custodianHost) []lineageStep {
	t.Helper()
	resp, err := http.Get("http://" + c.listen + "/v1/custody/lineage")
	if err != nil {
		t.Fatalf("%s: lineage: %v", c.kid, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: lineage: %d %v\n%s", c.kid, resp.StatusCode, err, raw)
	}
	var l struct {
		Steps []lineageStep `json:"steps"`
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatalf("%s: lineage: %v\n%s", c.kid, err, raw)
	}
	return l.Steps
}

// setChanged is what is read here of a machine's record that a re-dealing
// stands for it (CUSTODY_SET_CHANGED, no generation named) or that it put
// the new shares of generations in force in it.
type setChanged struct {
	Index       uint32 `json:"index"`
	Redealing   string `json:"redealing"`
	From        []seat `json:"from"`
	To          []seat `json:"to"`
	Generations []struct {
		Generation uint64 `json:"generation"`
		KeyID      string `json:"key_id"`
		Sentinel   string `json:"sentinel"`
		Sharing    string `json:"sharing"`
		NewSharing string `json:"new_sharing"`
	} `json:"generations"`
}

// chainsOfShares is what a custodian's log says of the sentinel that dealt
// it each share (KEY_SHARE_HELD), by the generation's genome key: which
// chain the generation is of.
func chainsOfShares(t *testing.T, c *custodianHost) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, e := range c.auditEvents(t) {
		if e.Kind != "KEY_SHARE_HELD" {
			continue
		}
		var p struct {
			KeyID    string `json:"key_id"`
			Sentinel string `json:"sentinel"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil || p.KeyID == "" || p.Sentinel == "" {
			t.Fatalf("%s: KEY_SHARE_HELD: %v\n%s", c.kid, err, e.Payload)
		}
		out[p.KeyID] = p.Sentinel
	}
	return out
}

// setChangesOf is every such record of the machine's, in the order of its
// log.
func setChangesOf(t *testing.T, c *custodianHost) []setChanged {
	t.Helper()
	var out []setChanged
	for _, e := range c.auditEvents(t) {
		if e.Kind != "CUSTODY_SET_CHANGED" {
			continue
		}
		var p setChanged
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("%s: CUSTODY_SET_CHANGED: %v\n%s", c.kid, err, e.Payload)
		}
		out = append(out, p)
	}
	return out
}

// keysOfShares is what a custodian's log says of the shares a sentinel dealt
// it (KEY_SHARE_HELD): the key each generation's share was dealt to, of
// whichever sentinel's chain. A generation named twice with two keys is a
// log this test does not read.
func keysOfShares(t *testing.T, c *custodianHost) map[uint64]string {
	t.Helper()
	out := map[uint64]string{}
	for _, e := range c.auditEvents(t) {
		if e.Kind != "KEY_SHARE_HELD" {
			continue
		}
		var p struct {
			Generation uint64 `json:"generation"`
			EscrowKey  string `json:"escrow_key"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil || p.EscrowKey == "" {
			t.Fatalf("%s: KEY_SHARE_HELD: %v\n%s", c.kid, err, e.Payload)
		}
		if was, ok := out[p.Generation]; ok && was != p.EscrowKey {
			t.Fatalf("%s's log has the share of generation %d dealt to %s and to %s", c.kid, p.Generation, was, p.EscrowKey)
		}
		out[p.Generation] = p.EscrowKey
	}
	return out
}

// replacedKeys is every key a custodian's log says it destroyed because
// every share it opened was of a sharing a re-dealing replaced
// (KEY_SHARE_DESTROYED with the replaced ground), with the generations of
// those shares.
func replacedKeys(t *testing.T, c *custodianHost) map[string][]uint64 {
	t.Helper()
	out := map[string][]uint64{}
	for _, e := range c.auditEvents(t) {
		if e.Kind != "KEY_SHARE_DESTROYED" {
			continue
		}
		var p struct {
			EscrowKey string `json:"escrow_key"`
			Replaced  []struct {
				Generation uint64 `json:"generation"`
				Redealing  string `json:"redealing"`
			} `json:"replaced"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("%s: KEY_SHARE_DESTROYED: %v\n%s", c.kid, err, e.Payload)
		}
		for _, g := range p.Replaced {
			out[p.EscrowKey] = append(out[p.EscrowKey], g.Generation)
		}
	}
	return out
}

// counted is what a custodian's log says it destroyed by the policy's count
// under one policy, each on the standby's word that it holds a generation
// whole: of each key, the generations it was known to open; of each share
// it kept of a re-dealing, its generation. Each with the generation the
// standby held whole.
type counted struct {
	keys   map[string]countedKey
	shares map[uint64]uint64
}

// countedKey is a key destroyed by the count: what it was known to open,
// and the generation the standby held whole.
type countedKey struct {
	generations []uint64
	standby     uint64
}

// countedOut reads what the custodian destroyed by the count under the
// policy with that serial. A destruction on no word of the standby's is not
// by the count — it rests on a re-dealing that replaced what it opened — and
// is not read here.
func countedOut(t *testing.T, c *custodianHost, serial int) counted {
	t.Helper()
	out := counted{keys: map[string]countedKey{}, shares: map[uint64]uint64{}}
	for _, e := range c.auditEvents(t) {
		if e.Kind != "KEY_SHARE_DESTROYED" {
			continue
		}
		var p struct {
			PolicySerial uint64   `json:"policy_serial"`
			EscrowKey    string   `json:"escrow_key"`
			Generations  []uint64 `json:"generations"`
			Redealing    string   `json:"redealing"`
			Generation   uint64   `json:"generation"`
			Standby      *struct {
				Generation uint64 `json:"generation"`
			} `json:"standby"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("%s: KEY_SHARE_DESTROYED: %v\n%s", c.kid, err, e.Payload)
		}
		if p.PolicySerial != uint64(serial) || p.Standby == nil {
			continue
		}
		switch {
		case p.Redealing != "" && p.EscrowKey == "":
			out.shares[p.Generation] = p.Standby.Generation
		case p.EscrowKey != "" && p.Redealing == "" && p.Generations != nil:
			out.keys[p.EscrowKey] = countedKey{generations: p.Generations, standby: p.Standby.Generation}
		default:
			t.Fatalf("%s: a destruction by the count of neither a key nor a share kept of a re-dealing\n%s", c.kid, e.Payload)
		}
	}
	return out
}

// recordInForce is the set a generation's seal record says it was dealt
// to: the re-dealing by which it came to be, "" for the policy's own.
func recordInForce(t *testing.T, outbox string, generation uint64) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outbox, fmt.Sprintf("gen-%06d.seal.json", generation)))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Custody *struct {
			InForce string `json:"in_force"`
		} `json:"custody"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Custody == nil {
		t.Fatalf("generation %d's record: %v\n%s", generation, err, raw)
	}
	return rec.Custody.InForce
}

// sealedAnewIn waits for a sentinel that came to deal to the set a
// re-dealing left to seal the state anew for it, as it does with the state
// unchanged (ADR 0042, decision 8): the newest record in its outbox is
// dealt to that set, of the state of the one before. It returns that
// generation.
func sealedAnewIn(t *testing.T, outbox, inForce string) uint64 {
	t.Helper()
	var g uint64
	waitFor(t, 30*time.Second, "the state sealed anew for the set the re-dealing left", func() bool {
		var ok bool
		g, ok = newestIn(t, outbox)
		return ok && g > 0 && recordInForce(t, outbox, g) == inForce
	})
	if now, was := payloadOf(t, outbox, g), payloadOf(t, outbox, g-1); now != was {
		t.Fatalf("generation %d, the first dealt to the set the re-dealing left, is not the state of generation %d sealed anew", g, g-1)
	}
	return g
}

// startMachine starts `sagvd failover` on a machine of the policy — a
// custodian or a machine of its reserve — as failover does on a
// custodian: with the standby's own outbox when the standby goes on by
// itself.
func (r *custodyRig) startMachine(t *testing.T, c *custodianHost, report string) *proc {
	t.Helper()
	args := []string{"failover", "-config", c.cfg, "-policy", r.policy,
		"-outbox", c.outbox, "-poll", "200ms", "-ask-standby-every", askStandbyEvery.String(), "-report", report}
	if r.goesOn != nil {
		args = append(args, "-standby-outbox", r.goesOn.outbox)
	}
	return startProc(t, "sagvd failover ("+c.kid+")", bins.sagvd, args...)
}

// A custodian is lost while the primary lives, and the two that stay
// replace it by themselves, on the release binaries (ADR 0042, decision 8):
// four `sagvd failover` hosts — three custodians and the machine of the
// policy's reserve — and the primary's sentinel, under a policy that holds
// a custodian lost after 20 s without an answer. The sentinel deals
// generation 0 to the three custodians. Custodian 1 is killed. Custodians 2
// and 3 each hold it lost on its silence, and the replacement they open
// brings the machine of the reserve into place 1: it stands for the three,
// generation 0 is held by each in one new sharing, the same for all three,
// and the keys the sentinel dealt custodians 2 and 3 their shares of it to
// are destroyed. Each of the three logs the replacement from the policy's
// set to the set it left, and gives that lineage. The sentinel deals to
// that set, keeps the lineage beside its records, and seals the state anew
// for it: generation 1, the state of generation 0, goes to it — the machine
// that came in holds its share as the two that stayed do, by the
// sentinel's sharing, and goes on holding it so. With generation 2, of a
// state changed, the machines of that set ask the standby which generation
// it holds whole, as a custodian does before it destroys a key; the
// standby, which follows the lineage its copy of the outbox keeps whenever
// a custodian comes to it, hears that set. On the logs, which all verify:
// the two that stayed held custodian 1 lost on its silence and ended that
// as replaced; the machine that came in held nobody lost.
func TestLiveCustody_ALostCustodianIsReplacedByTheOthers(t *testing.T) {
	r := newCustodyRigWith(t, "300s", custodyRigOptions{reserve: 1, lostAfter: "20s"})
	dir := t.TempDir()
	var procs []*proc
	for i := 1; i <= 3; i++ {
		procs = append(procs, r.failover(t, i, filepath.Join(dir, fmt.Sprintf("report-%d.json", i)), ""))
	}
	spare := r.reserve[0]
	spareRun := r.startMachine(t, spare, filepath.Join(dir, "report-reserve-1.json"))
	procs = append(procs, spareRun)
	waitFor(t, 30*time.Second, "the machine of the reserve armed as one", func() bool {
		log := spareRun.log.String()
		return strings.Contains(log, `"msg":"failover armed"`) && strings.Contains(log, "reserve-1 of the reserve")
	})
	r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)
	w2, ok := wordOf(r.custodians[1])
	if !ok || w2.heldBy(0) == "" || w2.InForce != "" {
		t.Fatalf("custodian 2's word before the loss: %+v", w2)
	}
	dealt0 := w2.heldBy(0) // the sentinel's sharing of generation 0
	tags := map[int]string{2: r.dealtTo(t, 0, 2).tag, 3: r.dealtTo(t, 0, 3).tag}

	// Custodian 1 is lost.
	procs[0].kill()
	for _, i := range []int{2, 3} {
		c := r.custodians[i-1]
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to hold custodian 1 lost", i), func() bool {
			return slices.Contains(c.heldLostOn(t), "lost 1 silence")
		})
	}

	// The replacement stands for the machine of the reserve, in place 1, and
	// the two that stayed: each says so, under one re-dealing, and holds
	// generation 0 in one new sharing.
	set := []*custodianHost{spare, r.custodians[1], r.custodians[2]}
	var inForce, anew string
	waitFor(t, 90*time.Second, "the replacement to stand for the machine of the reserve and the two that stayed", func() bool {
		inForce, anew = "", ""
		for k, c := range set {
			w, ok := wordOf(c)
			if !ok || w.Custodian != c.kid || w.Index != uint32(k+1) || w.InForce == "" || (inForce != "" && w.InForce != inForce) {
				return false
			}
			held := w.heldBy(0)
			if held == "" || held == dealt0 || (anew != "" && held != anew) {
				return false
			}
			inForce, anew = w.InForce, held
		}
		return true
	})
	spare.index = 1 // the place the replacement gave it

	// On each machine's log: the re-dealing stood for it, and it put the new
	// shares of generation 0 in force in it — from the policy's set to the
	// set with the machine of the reserve in place 1. The keys the sentinel
	// dealt the two that stayed their shares of generation 0 to are
	// destroyed.
	policySet := []seat{{1, "custodian-1"}, {2, "custodian-2"}, {3, "custodian-3"}}
	newSet := []seat{{1, "reserve-1"}, {2, "custodian-2"}, {3, "custodian-3"}}
	for k, c := range set {
		waitFor(t, 30*time.Second, c.kid+"'s record of generation 0 in force in the re-dealing", func() bool {
			stood, inForce0 := false, false
			for _, s := range setChangesOf(t, c) {
				if s.Redealing != inForce || s.Index != uint32(k+1) || !slices.Equal(bySeat(s.From), policySet) || !slices.Equal(bySeat(s.To), newSet) {
					t.Fatalf("%s's record of a re-dealing: %+v; in force: %s", c.kid, s, inForce)
				}
				switch {
				case len(s.Generations) == 0:
					stood = true
				case len(s.Generations) == 1 && s.Generations[0].Generation == 0 && s.Generations[0].Sharing == dealt0 && s.Generations[0].NewSharing == anew:
					inForce0 = true
				default:
					t.Fatalf("%s's record of generations in force: %+v", c.kid, s.Generations)
				}
			}
			return stood && inForce0
		})
	}
	for i, tag := range tags {
		c := r.custodians[i-1]
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian %d to destroy the key of its share of generation 0 by the sentinel's sharing", i), func() bool {
			return slices.Contains(c.keys(t)[tag], "destroyed")
		})
	}

	// How the set came to be, as each of the three gives it: one
	// replacement, from the policy's set.
	for _, c := range set {
		steps := lineageOf(t, c)
		if len(steps) != 1 || steps[0].Redealing.PolicySerial != 1 || !slices.Equal(bySeat(steps[0].Redealing.From), policySet) || !slices.Equal(bySeat(steps[0].Redealing.To), newSet) {
			t.Fatalf("the lineage %s gives: %+v", c.kid, steps)
		}
	}

	// The sentinel deals to the set the replacement left, and keeps its
	// lineage beside the records.
	waitFor(t, 30*time.Second, "the sentinel to deal to the set the replacement left", func() bool {
		h, ok := r.heartbeat(t)
		return ok && h.Custody != nil && h.Custody.InForce == inForce
	})
	if _, err := os.Stat(filepath.Join(r.outbox, "custody-lineage-1.json")); err != nil {
		t.Fatalf("the lineage beside the sentinel's records: %v", err)
	}

	// The state is sealed anew for that set: generation 1 goes to it, by the
	// sentinel's sharing, and is held so by each of the three while their
	// rounds go on.
	if g := sealedAnewIn(t, r.outbox, inForce); g != 1 {
		t.Fatalf("the state was sealed anew for the set the replacement left as generation %d, want 1", g)
	}
	var dealt1 string
	held1 := func() bool {
		dealt1 = ""
		for _, c := range set {
			w, ok := wordOf(c)
			s := w.heldBy(1)
			if !ok || s == "" || s == anew || (dealt1 != "" && s != dealt1) {
				return false
			}
			dealt1 = s
		}
		return true
	}
	waitFor(t, 30*time.Second, "the three to hold generation 1 by the sentinel's sharing", held1)
	// And so they go on holding it while their rounds go on: every word read
	// over four seconds names that sharing (a word that could not be read
	// says nothing of it, and enough of them are read).
	reads := 0
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
		for _, c := range set {
			if w, ok := wordOf(c); ok {
				if s := w.heldBy(1); s != dealt1 {
					t.Fatalf("%s holds generation 1 by %q while the rounds go on; the sentinel dealt it by %s", c.kid, s, dealt1)
				}
				reads++
			}
		}
	}
	if reads < 30 {
		t.Fatalf("%d words were read in four seconds of the three's rounds, too few to say how they hold generation 1", reads)
	}

	// Generation 2, of a state changed: the machines of the set ask the
	// standby which generation it holds whole, and the standby, following the
	// lineage its copy of the outbox keeps, hears the set the replacement
	// left.
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 2", func() bool { return r.records(t) >= 3 })
	if got := recordInForce(t, r.outbox, 2); got != inForce {
		t.Fatalf("generation 2's record names the set of %q, want %q", got, inForce)
	}
	var view custodyView
	heard := func() []seat {
		var out []seat
		for _, c := range view.Custodians {
			out = append(out, seat{c.Index, c.SigningKeyID})
		}
		return bySeat(out)
	}
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		view = custodyView{}
		if code := r.standbyGet(t, "/v1/crosscloud/custody", &view); code == http.StatusOK && view.InForce == inForce && slices.Equal(heard(), newSet) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the standby does not hear the set the replacement left: in force %q (want %q), it hears %v, lineage refused %q", view.InForce, inForce, heard(), view.LineageRefused)
		}
	}
	if view.LineageRefused != "" {
		t.Fatalf("the standby refused a lineage: %s", view.LineageRefused)
	}

	// The hosts stop, and their logs say what each held of the others.
	for _, p := range procs[1:] {
		if _, killed := p.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", p.name)
		}
		if code := exitCode(p); code != 0 {
			t.Fatalf("%s exited %d on SIGTERM, want 0\n%s", p.name, code, p.log.String())
		}
	}
	want := map[*custodianHost][]string{r.custodians[1]: {"lost 1 silence", "heard 1 replaced"}, r.custodians[2]: {"lost 1 silence", "heard 1 replaced"}, spare: nil}
	for c, said := range want {
		if got := c.heldLostOn(t); !slices.Equal(got, said) {
			t.Fatalf("%s's log says %v, want %v", c.kid, got, said)
		}
	}
	for _, c := range append([]*custodianHost{r.custodians[0]}, set...) {
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("%s's audit log does not verify", c.kid)
		}
	}
}

// newestIn is the newest generation whose seal record the outbox holds, and
// false when it holds none.
func newestIn(t *testing.T, outbox string) (uint64, bool) {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(outbox, "gen-*.seal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var newest uint64
	for _, p := range m {
		var g uint64
		if _, err := fmt.Sscanf(filepath.Base(p), "gen-%06d.seal.json", &g); err == nil && g >= newest {
			newest = g
		}
	}
	return newest, len(m) > 0
}

// The plan's acceptance, and the set made whole after it, on the release
// binaries (stage 1, §5, acts 1–4; step 13's page, acts 1–5): the primary
// and custodian 1 are lost at once. Custodians 2 and 3 each decide on the
// primary's silence and release their shares; the standby restores the
// last generation sealed, EXACT, and goes on by itself, its own sentinel
// dealing what training produces there. With no person: the two that stay
// hold custodian 1 lost on its silence, and the replacement they open
// brings the machine of the reserve into place 1: it follows the chain the
// standby continues (its report says so), and the generation the standby's
// sentinel dealt before the replacement is put in force in one new sharing
// by all three, with the primary's generations the two that stayed keep.
// Each of the two destroys the keys of its old shares of all three
// generations: the lost machine's share of them opens nothing with another.
// The standby's sentinel deals to the set the replacement left, seals the
// state anew for it, and its next generation goes there too: each is held
// by all three, the machine that came in among them. Every log verifies;
// the two that stayed held custodian 1 lost and ended that as replaced;
// each host stops on SIGTERM.
func TestLiveCustody_AfterTheFailoverTheSetIsMadeWholeAgain(t *testing.T) {
	madeWholeAfterTheFailover(t, false)
}

// A custodian that is started again after the failover is the custodian it
// was (ADR 0042, decisions 8 and 11). Once the standby has gone on,
// custodian 2 is stopped and started: by its log its failover is carried
// out, and it goes on from there. Everything the set does after the
// failover it does with that custodian as with the other: the two hold
// custodian 1 lost, and the replacement they open stands for the three;
// custodian 2 deals in it what it holds of both chains — the primary's,
// which it keeps closed beside the standby's —, puts all three generations
// in force, and destroys the keys of its old shares of all three; it holds
// what the standby's sentinel deals to the set the replacement left. A
// custodian that came up after its failover with the standby's chain alone
// would deal nothing of the primary's generations and answer nobody of the
// replacement: with two that stay, the set would never be made whole.
func TestLiveCustody_ACustodianStartedAgainAfterTheFailoverTakesItsPartInTheReplacement(t *testing.T) {
	madeWholeAfterTheFailover(t, true)
}

// madeWholeAfterTheFailover is the failover and the replacement after it;
// again has custodian 2 stopped and started again between the two, once the
// standby's sentinel has dealt its first generation.
func madeWholeAfterTheFailover(t *testing.T, again bool) {
	// Started again, a custodian counts the silence of another anew: the
	// time it holds one lost after is long enough for the failover to be
	// over, and custodian 2 started again, before the two decide.
	lostAfter := "20s"
	if again {
		lostAfter = "45s"
	}
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: lostAfter})
	own := r.goesOn
	dir := t.TempDir()
	reports := []string{filepath.Join(dir, "report-1.json"), filepath.Join(dir, "report-2.json"), filepath.Join(dir, "report-3.json")}
	var procs []*proc
	for i := 1; i <= 3; i++ {
		procs = append(procs, r.failover(t, i, reports[i-1], ""))
	}
	spare := r.reserve[0]
	spareRun := r.startMachine(t, spare, filepath.Join(dir, "report-reserve-1.json"))
	waitFor(t, 30*time.Second, "the machine of the reserve armed as one", func() bool {
		log := spareRun.log.String()
		return strings.Contains(log, `"msg":"failover armed"`) && strings.Contains(log, "reserve-1 of the reserve")
	})
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 1", func() bool { return r.records(t) >= 2 })
	r.waitHeld(t, 1, 1, 2, 3)

	// The primary and custodian 1 are lost at once.
	primary.kill()
	procs[0].kill()

	// Custodians 2 and 3 each decide on the primary's silence and release;
	// the standby restores generation 1, EXACT, and goes on.
	var first [2]failoverReport
	for n, i := range []int{2, 3} {
		p := procs[i-1]
		waitFor(t, 2*jobTimeout, fmt.Sprintf("custodian %d's report of the chain the standby continues", i), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited before the standby went on\n%s", p.name, p.log.String())
			default:
			}
			var ok bool
			first[n], ok = peekReport(reports[i-1])
			return ok && first[n].Continued != nil
		})
		rep := first[n]
		if rep.Status != "restored" || rep.Genome == nil || rep.Genome.Generation != 1 || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" ||
			rep.Continued.Generation != 2 || rep.Continued.ParentGeneration != 1 {
			t.Fatalf("%s: report %+v", p.name, rep)
		}
	}
	// The standby's sentinel deals its first generation, 2, by the words of
	// the two that answer it: each holds it in the sentinel's sharing.
	var dealt2 string
	waitFor(t, 30*time.Second, "custodians 2 and 3 to hold generation 2 by the standby's sentinel's sharing", func() bool {
		dealt2 = ""
		for _, c := range r.custodians[1:] {
			w, ok := wordOf(c)
			s := w.heldBy(2)
			if !ok || s == "" || (dealt2 != "" && s != dealt2) {
				return false
			}
			dealt2 = s
		}
		return true
	})

	if again {
		// Custodian 2 is stopped, and started again on what it keeps.
		if _, killed := procs[1].stop(); killed {
			t.Fatalf("%s ignored SIGTERM", procs[1].name)
		}
		if code := exitCode(procs[1]); code != 0 {
			t.Fatalf("%s exited %d on SIGTERM, want 0\n%s", procs[1].name, code, procs[1].log.String())
		}
		if got := replacedKeys(t, r.custodians[1]); len(got) != 0 {
			t.Fatalf("custodian 2 destroyed keys as replaced before it was stopped: %v — the replacement was not to begin before it is started again", got)
		}
		procs[1] = r.failover(t, 2, reports[1], "")
		// It hears the custodian that stayed with it, as it did.
		waitFor(t, 30*time.Second, "custodian 2, started again, to take its failover up from its log, answer for its word and hear custodian 3", func() bool {
			log := procs[1].log.String()
			return strings.Contains(log, `"msg":"failover taken up from the audit log"`) && strings.Contains(log, `"msg":"the custodian answers for its word"`) &&
				strings.Contains(log, `"msg":"this custodian hears a custodian"`)
		})
	}

	// With no person: custodian 1 is held lost, and the machine of the
	// reserve comes into place 1; the replacement stands for the three.
	set := []*custodianHost{spare, r.custodians[1], r.custodians[2]}
	var inForce string
	waitFor(t, 180*time.Second, "the replacement to stand for the machine of the reserve and the two that stayed", func() bool {
		inForce = ""
		for k, c := range set {
			w, ok := wordOf(c)
			if !ok || w.Custodian != c.kid || w.Index != uint32(k+1) || w.InForce == "" || (inForce != "" && w.InForce != inForce) {
				return false
			}
			inForce = w.InForce
		}
		return true
	})
	spare.index = 1
	// The machine that came in follows the chain the standby continues, by
	// the words of the two that stayed.
	waitFor(t, 60*time.Second, "the machine of the reserve to follow the chain the standby continues", func() bool {
		rep, ok := peekReport(filepath.Join(dir, "report-reserve-1.json"))
		return ok && rep.Status == "followed" && rep.Continued != nil && rep.Continued.Generation == 2 && rep.Continued.ParentGeneration == 1
	})
	// Each word beside the shares of the standby's first generation names
	// generation 1, on its bundle, as the one the chain goes on from.
	if n := wordsNameTheRestore(t, r.goesOn.outbox, 2, 1, bundleOfRecord(t, r.outbox, 1)); n < 2 {
		t.Fatalf("the words of %d machines beside the shares of the standby's first generation", n)
	}
	// Generation 2, dealt by the standby's sentinel before the replacement, is
	// put in force by all three in one new sharing.
	waitFor(t, 60*time.Second, "generation 2 in force in one new sharing for the three", func() bool {
		anew := ""
		for _, c := range set {
			w, ok := wordOf(c)
			s := w.heldBy(2)
			if !ok || s == "" || s == dealt2 || (anew != "" && s != anew) {
				return false
			}
			anew = s
		}
		return true
	})

	// The replacement dealt every generation the two that stayed hold: the
	// primary's two, which they keep by the policy's count, and the
	// standby's first. Each of the two destroys what opened its old shares
	// of them — the keys of the primary's chain on the closing of that
	// chain, the key of the standby's first generation once its sentinel
	// deals elsewhere —, so that the lost machine's share of none of them
	// opens anything with another (ADR 0042, decision 8).
	for _, c := range set {
		var gens []uint64
		for _, sc := range setChangesOf(t, c) {
			for _, g := range sc.Generations {
				gens = append(gens, g.Generation)
			}
		}
		slices.Sort(gens)
		if !slices.Equal(gens, []uint64{0, 1, 2}) {
			t.Fatalf("%s's log has the replacement put generations %v in force, want 0, 1 and 2", c.kid, gens)
		}
	}
	// Each machine's records of the replacement name the chain of each
	// generation, by its sentinel: the primary's of generations 0 and 1, the
	// standby's own of generation 2 — as the records of the shares the two
	// that stayed took name the sentinel that dealt them. The machine that
	// came in took none, and has each from what both name in their dealings.
	// A custodian's count of what it keeps goes by it (ADR 0042, decision
	// 11): a generation of the standby's chain is no generation of the
	// closed one, whatever its number.
	chains := map[string]string{}
	for _, c := range r.custodians[1:] {
		for keyID, sid := range chainsOfShares(t, c) {
			if was, ok := chains[keyID]; ok && was != sid {
				t.Fatalf("the two that stayed have the share of %s from %s and from %s", keyID, was, sid)
			}
			chains[keyID] = sid
		}
	}
	of := map[uint64]string{}
	for _, c := range set {
		for _, sc := range setChangesOf(t, c) {
			for _, g := range sc.Generations {
				if want := chains[g.KeyID]; want == "" || g.Sentinel != want {
					t.Fatalf("%s's record of the replacement names the chain %q for generation %d (%s); the sentinel that dealt it is %q", c.kid, g.Sentinel, g.Generation, g.KeyID, want)
				}
				of[g.Generation] = g.Sentinel
			}
		}
	}
	if of[0] != of[1] || of[2] == of[1] {
		t.Fatalf("the generations dealt anew are of the chains %v, want the primary's for 0 and 1 and the standby's own for 2", of)
	}
	for _, c := range r.custodians[1:] {
		keys := keysOfShares(t, c)
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy the keys of its old shares of generations 0, 1 and 2", c.kid), func() bool {
			gone := replacedKeys(t, c)
			for _, g := range []uint64{0, 1, 2} {
				if !slices.Contains(gone[keys[g]], g) {
					return false
				}
			}
			return true
		})
		held := c.keys(t)
		for _, g := range []uint64{0, 1, 2} {
			if st := held[keys[g]]; !slices.Equal(st, []string{"destroyed"}) {
				t.Fatalf("%s: the key of its old share of generation %d is %v on its disk", c.kid, g, st)
			}
		}
	}

	if again {
		// The machine that came in is stopped and started too. By its log it
		// follows the chain the standby continues: it is a custodian in the
		// place the replacement gave it, which it reads from what it keeps.
		if _, killed := spareRun.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", spareRun.name)
		}
		if code := exitCode(spareRun); code != 0 {
			t.Fatalf("%s exited %d on SIGTERM, want 0\n%s", spareRun.name, code, spareRun.log.String())
		}
		spareRun = r.startMachine(t, spare, filepath.Join(dir, "report-reserve-1.json"))
		// It hears the two of its set, and is heard by them, as a custodian is.
		waitFor(t, 30*time.Second, "the machine of the reserve, started again, to take up from its log, answer for its word and hear the two of its set", func() bool {
			log := spareRun.log.String()
			return strings.Contains(log, `"msg":"failover taken up from the audit log"`) && strings.Contains(log, `"msg":"the custodian answers for its word"`) &&
				strings.Count(log, `"msg":"this custodian hears a custodian"`) == 2
		})
	}

	// The standby's sentinel deals to the set the replacement left and seals
	// the state anew for it, and its next generation goes there too.
	dealtToTheSetAfterTheReplacement(t, own.outbox, filepath.Join(r.restored, first[0].Genome.KeyID, "adapter", "adapter_model.safetensors"), inForce, set)

	// The hosts stop on SIGTERM, and their logs say what each held of the
	// others; every log verifies.
	for _, p := range []*proc{procs[1], procs[2], spareRun} {
		if _, killed := p.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", p.name)
		}
		if code := exitCode(p); code != 0 {
			t.Fatalf("%s exited %d on SIGTERM, want 0\n%s", p.name, code, p.log.String())
		}
	}
	want := map[*custodianHost][]string{r.custodians[1]: {"lost 1 silence", "heard 1 replaced"}, r.custodians[2]: {"lost 1 silence", "heard 1 replaced"}, spare: nil}
	for c, said := range want {
		got := c.heldLostOn(t)
		if again && c == r.custodians[1] && len(got) > len(said) {
			// What the run before it was stopped held, it ended when it was
			// started again, and counted anew: the last it says is the same.
			got = got[len(got)-len(said):]
		}
		if !slices.Equal(got, said) {
			t.Fatalf("%s's log says %v, want %v", c.kid, c.heldLostOn(t), said)
		}
	}
	for _, c := range append([]*custodianHost{r.custodians[0]}, set...) {
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("%s's audit log does not verify", c.kid)
		}
	}
}

// dealtToTheSetAfterTheReplacement holds the standby's sentinel, once a
// replacement stood, to the set it left: the sentinel comes to deal to
// that set and seals the state anew for it (ADR 0042, decision 8), and its
// next generation, of what training writes to tree, goes there too — each
// held by every machine of the set, the machine that came in among them,
// by the standby's sentinel's sharing.
func dealtToTheSetAfterTheReplacement(t *testing.T, outbox, tree, inForce string, set []*custodianHost) {
	t.Helper()
	waitFor(t, 60*time.Second, "the standby's sentinel to deal to the set the replacement left", func() bool {
		h, ok := heartbeatIn(t, outbox)
		return ok && h.Custody != nil && h.Custody.InForce == inForce
	})
	held := func(g uint64) {
		t.Helper()
		waitFor(t, 60*time.Second, fmt.Sprintf("the three to hold generation %d by the standby's sentinel's sharing", g), func() bool {
			dealt := ""
			for _, c := range set {
				w, ok := wordOf(c)
				s := w.heldBy(g)
				if !ok || s == "" || (dealt != "" && s != dealt) {
					return false
				}
				dealt = s
			}
			return true
		})
	}
	anew := sealedAnewIn(t, outbox, inForce)
	held(anew)
	if err := os.WriteFile(tree, []byte("lora weights, epoch 4, trained on the standby"), 0o644); err != nil {
		t.Fatal(err)
	}
	var g uint64
	waitFor(t, 30*time.Second, "the standby's sentinel to seal what training wrote after the replacement", func() bool {
		var ok bool
		g, ok = newestIn(t, outbox)
		return ok && g > anew
	})
	if got := recordInForce(t, outbox, g); got != inForce {
		t.Fatalf("generation %d's record names the set of %q, want %q", g, got, inForce)
	}
	if payloadOf(t, outbox, g) == payloadOf(t, outbox, anew) {
		t.Fatalf("generation %d is the state of generation %d, not what training wrote", g, anew)
	}
	held(g)
}

// followedBy is whom a machine's log says it followed the others by: the
// places and machines of the words beside the shares of the record it
// follows (CHAIN_CONTINUED with followed_by), none when it records no
// following.
func followedBy(t *testing.T, c *custodianHost) []seat {
	t.Helper()
	var out []seat
	for _, e := range c.auditEvents(t) {
		if e.Kind != "CHAIN_CONTINUED" {
			continue
		}
		var p struct {
			FollowedBy []struct {
				Index     uint32 `json:"index"`
				Custodian string `json:"custodian"`
			} `json:"followed_by"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("%s: CHAIN_CONTINUED: %v\n%s", c.kid, err, e.Payload)
		}
		for _, w := range p.FollowedBy {
			out = append(out, seat{Place: w.Index, ID: w.Custodian})
		}
	}
	return out
}

// A second loss after a replacement, under the same policy (stage 1, step
// 12: the replacement, and a second loss after it). Custodian 1 is lost
// while the primary lives, and the first machine of the reserve comes into
// place 1; the sentinel seals the state anew for the set that left, as
// generation 1 (ADR 0042, decision 8). Then the primary and custodian 2 are
// lost at once. The machine that came in and custodian 3 each decide on the
// primary's silence and release their shares of generation 1; the standby
// restores it, EXACT, and goes on by itself, its own sentinel dealing to
// the set in force; and each of the two records the chain the standby
// continues, held to that set and not to the policy's.
// With no person the two hold custodian 2 lost, and the second machine of
// the reserve comes into place 2: it follows the chain by the words beside
// the first record's shares — the machine in place 1 of the set that record
// was dealt to, and custodian 3 —, the generations the two hold are dealt
// to it, and each of the two destroys the keys of its old shares of them.
func TestLiveCustody_AfterAReplacementTheMachineThatCameInReleasesAndTheSetIsMadeWholeAgain(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 2, lostAfter: "20s"})
	dir := t.TempDir()
	reports := map[string]string{}
	var procs []*proc
	for i := 1; i <= 3; i++ {
		reports[r.custodians[i-1].kid] = filepath.Join(dir, fmt.Sprintf("report-%d.json", i))
		procs = append(procs, r.failover(t, i, reports[r.custodians[i-1].kid], ""))
	}
	var runs []*proc
	for j, spare := range r.reserve {
		reports[spare.kid] = filepath.Join(dir, fmt.Sprintf("report-reserve-%d.json", j+1))
		run := r.startMachine(t, spare, reports[spare.kid])
		runs = append(runs, run)
		waitFor(t, 30*time.Second, spare.kid+" armed as a machine of the reserve", func() bool {
			log := run.log.String()
			return strings.Contains(log, `"msg":"failover armed"`) && strings.Contains(log, spare.kid+" of the reserve")
		})
	}
	first, second := r.reserve[0], r.reserve[1]
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)

	// Custodian 1 is lost while the primary lives; the replacement stands.
	procs[0].kill()
	set := []*custodianHost{first, r.custodians[1], r.custodians[2]}
	standing := func(set []*custodianHost, not string) string {
		in := ""
		for k, c := range set {
			w, ok := wordOf(c)
			if !ok || w.Custodian != c.kid || w.Index != uint32(k+1) || w.InForce == "" || w.InForce == not || (in != "" && w.InForce != in) {
				return ""
			}
			in = w.InForce
		}
		return in
	}
	var inForce string
	waitFor(t, 120*time.Second, "the first replacement to stand", func() bool {
		inForce = standing(set, "")
		return inForce != ""
	})
	first.index = 1
	waitFor(t, 30*time.Second, "the sentinel to deal to the set the replacement left", func() bool {
		h, ok := r.heartbeat(t)
		return ok && h.Custody != nil && h.Custody.InForce == inForce
	})

	// The state is sealed anew for that set as generation 1, and the three
	// hold it.
	if g := sealedAnewIn(t, r.outbox, inForce); g != 1 {
		t.Fatalf("the state was sealed anew for the set the replacement left as generation %d, want 1", g)
	}
	waitFor(t, 30*time.Second, "the three to hold generation 1", func() bool {
		dealt := ""
		for _, c := range set {
			w, ok := wordOf(c)
			s := w.heldBy(1)
			if !ok || s == "" || (dealt != "" && s != dealt) {
				return false
			}
			dealt = s
		}
		return true
	})

	// The primary and custodian 2 are lost at once. The machine that came in
	// and custodian 3 release, and the standby restores generation 1, EXACT,
	// and goes on: its first generation is dealt to the set in force, and
	// each of the two records the chain it continues.
	primary.kill()
	procs[1].kill()
	for _, c := range []*custodianHost{first, r.custodians[2]} {
		var rep failoverReport
		waitFor(t, 2*jobTimeout, c.kid+"'s report of the chain the standby continues", func() bool {
			var ok bool
			rep, ok = peekReport(reports[c.kid])
			return ok && rep.Continued != nil
		})
		if rep.Status != "restored" || rep.Genome == nil || rep.Genome.Generation != 1 || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" ||
			rep.Continued.Generation != 2 || rep.Continued.ParentGeneration != 1 {
			t.Fatalf("%s: report %+v", c.kid, rep)
		}
	}
	if got := recordInForce(t, r.goesOn.outbox, 2); got != inForce {
		t.Fatalf("the standby's first generation names the set of %q, want %q", got, inForce)
	}

	// With no person the two hold custodian 2 lost, and the second machine of
	// the reserve comes into place 2.
	set2 := []*custodianHost{first, second, r.custodians[2]}
	var inForce2 string
	waitFor(t, 150*time.Second, "the second replacement to stand for the machine that came in first, the second, and custodian 3", func() bool {
		inForce2 = standing(set2, inForce)
		return inForce2 != ""
	})
	second.index = 2
	// It follows the chain by the words of the set the standby's first
	// record was dealt to: the machine in place 1 of it, and custodian 3.
	waitFor(t, 60*time.Second, "the second machine of the reserve to follow the chain the standby continues", func() bool {
		rep, ok := peekReport(reports[second.kid])
		return ok && rep.Status == "followed" && rep.Continued != nil && rep.Continued.Generation == 2 && rep.Continued.ParentGeneration == 1
	})
	if got := bySeat(followedBy(t, second)); !slices.Equal(got, []seat{{1, first.kid}, {3, r.custodians[2].kid}}) {
		t.Fatalf("%s followed by the words of %v", second.kid, got)
	}
	// The generations the two hold are dealt to it — the primary's two and
	// the standby's first —, and each of the two destroys the keys of its old
	// shares of those the sentinels dealt it.
	waitFor(t, 60*time.Second, "the second replacement's generations in force for the machine that came in second", func() bool {
		var gens []uint64
		for _, sc := range setChangesOf(t, second) {
			for _, g := range sc.Generations {
				gens = append(gens, g.Generation)
			}
		}
		slices.Sort(gens)
		return slices.Equal(gens, []uint64{0, 1, 2})
	})
	for _, c := range []*custodianHost{first, r.custodians[2]} {
		keys := keysOfShares(t, c)
		waitFor(t, 60*time.Second, fmt.Sprintf("%s to destroy the keys of its old shares of generations 1 and 2", c.kid), func() bool {
			gone := replacedKeys(t, c)
			for _, g := range []uint64{1, 2} {
				if !slices.Contains(gone[keys[g]], g) {
					return false
				}
			}
			return true
		})
	}

	// The hosts stop on SIGTERM, and every log verifies.
	for _, p := range append([]*proc{procs[2]}, runs...) {
		if _, killed := p.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", p.name)
		}
		if code := exitCode(p); code != 0 {
			t.Fatalf("%s exited %d on SIGTERM, want 0\n%s", p.name, code, p.log.String())
		}
	}
	for _, c := range append(append([]*custodianHost{}, r.custodians...), r.reserve...) {
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("%s's audit log does not verify", c.kid)
		}
	}
}

// wordsNameTheRestore holds every word beside the shares of generation g in
// the standby's outbox to naming the generation its chain goes on from —
// restored, on that bundle (sentinel.Word.Restored) —, and returns how many
// words stand there.
func wordsNameTheRestore(t *testing.T, outbox string, g, restored uint64, bundleSHA256 string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outbox, sentinel.SharesName(g)))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Shares []struct {
			Index uint32          `json:"index"`
			Word  json.RawMessage `json:"word"`
		} `json:"shares"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range doc.Shares {
		if len(s.Word) == 0 || string(s.Word) == "null" {
			continue
		}
		var w sentinel.Word
		if err := json.Unmarshal(s.Word, &w); err != nil {
			t.Fatal(err)
		}
		if w.Restored == nil || w.Restored.Generation != restored || w.Restored.BundleSHA256 != bundleSHA256 {
			t.Fatalf("the word beside share %d of generation %d names %+v as the generation restored; the chain goes on from generation %d, bundle %s", s.Index, g, w.Restored, restored, bundleSHA256)
		}
		n++
	}
	return n
}

// bundleOfRecord is the SHA-256 of the bundle the record of generation g in
// outbox names.
func bundleOfRecord(t *testing.T, outbox string, g uint64) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outbox, sentinel.RecordName(g)))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		BundleSHA256 string `json:"bundle_sha256"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil || rec.BundleSHA256 == "" {
		t.Fatalf("the record of generation %d: %v", g, err)
	}
	return rec.BundleSHA256
}
