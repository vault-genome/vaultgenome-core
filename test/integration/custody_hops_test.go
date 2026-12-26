//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The chain moves from policy to policy on the release binaries (stage 1,
// step 12). At each hop the primary and a custodian are lost at once; the
// two that stay give the key to the standby, which restores it, EXACT, and
// goes on by itself; with no person the two hold the lost one lost, and the
// next machine of the reserve comes into its place; and the operator signs
// the next policy — the machine that took over as the primary, a new
// standby that goes on by itself in its turn, the set in force as the
// custodians, each in its place, and a new machine of the reserve. What a
// re-dealing made under one policy the next inherits by itself: the set it
// left is the next policy's custodians.

// hop is the rig under one policy of the chain's.
type hop struct {
	serial int
	policy string
	// The primary: its sentinel's run, the outbox it seals into, the tree it
	// watches.
	primary        *proc
	primaryOutbox  string
	primaryContent string
	// The standby the policy names, its own sentinel, and where it
	// restores.
	standby  *standbyOwn
	restored string
	// The custodians in force, by place, and the machines of the reserve, in
	// the policy's order.
	set     []*custodianHost
	reserve []*custodianHost
	// Each machine's run under the policy, and its report.
	runs    map[string]*proc
	reports map[string]string
	// restoredKey is the genome key of the generation the standby restored
	// at this hop's loss, once it was lost.
	restoredKey string
}

// peekCustodian reads a custodian's report as it stands, while it runs.
func peekCustodian(path string) (custodianReport, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return custodianReport{}, false
	}
	var rep custodianReport
	if json.Unmarshal(raw, &rep) != nil {
		return custodianReport{}, false
	}
	return rep, true
}

// takings is how many times a custodian's log says it took its share of
// that generation (KEY_SHARE_HELD), of whichever sentinel's chain.
func takings(t *testing.T, c *custodianHost, generation uint64) int {
	t.Helper()
	n := 0
	for _, e := range c.auditEvents(t) {
		if e.Kind != "KEY_SHARE_HELD" {
			continue
		}
		var p struct {
			Generation *uint64 `json:"generation"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil || p.Generation == nil {
			t.Fatalf("%s: KEY_SHARE_HELD: %v\n%s", c.kid, err, e.Payload)
		}
		if *p.Generation == generation {
			n++
		}
	}
	return n
}

// firstHop runs the rig's own policy: every custodian and every machine of
// its reserve under it, then the primary's sentinel, which seals generation
// 0; the three hold it.
func (r *custodyRig) firstHop(t *testing.T) *hop {
	t.Helper()
	dir := t.TempDir()
	h := &hop{serial: 1, policy: r.policy, primaryOutbox: r.outbox, primaryContent: r.state, standby: r.goesOn, restored: r.restored,
		set: slices.Clone(r.custodians), reserve: slices.Clone(r.reserve), runs: map[string]*proc{}, reports: map[string]string{}}
	for i, c := range r.custodians {
		h.reports[c.kid] = filepath.Join(dir, c.kid+".json")
		h.runs[c.kid] = r.failover(t, i+1, h.reports[c.kid], "")
	}
	for _, c := range r.reserve {
		h.reports[c.kid] = filepath.Join(dir, c.kid+".json")
		h.runs[c.kid] = r.startMachine(t, c, h.reports[c.kid])
	}
	h.armed(t)
	h.primary = r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)
	return h
}

// armed waits until every machine under the hop's policy says it is armed.
func (h *hop) armed(t *testing.T) {
	t.Helper()
	for kid, p := range h.runs {
		waitFor(t, 30*time.Second, fmt.Sprintf("%s armed under policy %d", kid, h.serial), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited\n%s", p.name, p.log.String())
			default:
			}
			return strings.Contains(p.log.String(), `"msg":"failover armed"`)
		})
	}
}

// sealed has training write content where the primary's sentinel watches,
// waits for the generation it seals, and for the custodians in force to
// hold that state in one sharing; it returns the generation they hold it
// as. That is the generation the sentinel sealed first or, sealed anew, a
// later one of the same state: a sentinel that holds no word of a
// custodian yet under its policy deals that custodian's share to the key
// the policy names, which the custodian may have destroyed on the count
// since; the custodian then says that it cannot take its share, and the
// sentinel seals the same state anew for its word (sentinel.maybeReseal).
// Which of the two a run takes turns on whether the word came before the
// seal.
func (h *hop) sealed(t *testing.T, content string) uint64 {
	t.Helper()
	before, _ := newestIn(t, h.primaryOutbox)
	if err := os.WriteFile(filepath.Join(h.primaryContent, "adapter", "adapter_model.safetensors"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var first uint64
	waitFor(t, 30*time.Second, fmt.Sprintf("a generation sealed under policy %d", h.serial), func() bool {
		var ok bool
		first, ok = newestIn(t, h.primaryOutbox)
		return ok && first > before
	})
	if first > 0 && payloadOf(t, h.primaryOutbox, first) == payloadOf(t, h.primaryOutbox, first-1) {
		t.Fatalf("generation %d under policy %d is the state of generation %d, not what training wrote", first, h.serial, first-1)
	}
	state := payloadOf(t, h.primaryOutbox, first)
	var held uint64
	waitFor(t, 60*time.Second, fmt.Sprintf("the custodians in force to hold the state of generation %d in one sharing", first), func() bool {
		newest, ok := newestIn(t, h.primaryOutbox)
		if !ok {
			return false
		}
		for g := newest; g >= first; g-- {
			if payloadOf(t, h.primaryOutbox, g) == state && h.holdInOneSharing(g) {
				held = g
				return true
			}
		}
		return false
	})
	// The sentinel says when it sealed a state anew, and only then is the
	// state held as a later generation than the first. Where the hop runs
	// the sentinel itself its word is read; a standby that went on by
	// itself runs its own, and the records say it: the same state, twice.
	if h.primary != nil && held != first && !strings.Contains(h.primary.log.String(), "a custodian could not take its share: the state is sealed anew") {
		t.Fatalf("the custodians in force hold the state as generation %d, the first sealed being %d, and the sentinel did not say that it sealed it anew", held, first)
	}
	return held
}

// holdInOneSharing says whether every custodian in force holds generation g
// by one and the same sharing.
func (h *hop) holdInOneSharing(g uint64) bool {
	dealt := ""
	for _, c := range h.set {
		w, ok := wordOf(c)
		s := w.heldBy(g)
		if !ok || s == "" || (dealt != "" && s != dealt) {
			return false
		}
		dealt = s
	}
	return true
}

// heldBySet waits for the custodians in force to hold generation g in one
// sharing.
func (h *hop) heldBySet(t *testing.T, g uint64) {
	t.Helper()
	waitFor(t, 60*time.Second, fmt.Sprintf("the custodians in force to hold generation %d", g), func() bool { return h.holdInOneSharing(g) })
}

// lose loses the primary and the custodian in place at once. The two that
// stay decide on the primary's silence and release; the standby restores the
// generation they released, EXACT, and goes on by itself: each of the two
// reports the chain it continues. It returns the generation restored.
func (h *hop) lose(t *testing.T, place int) uint64 {
	t.Helper()
	return h.failsOver(t, h.set[place-1])
}

// losePrimary loses the primary alone: every custodian stays, as many of
// them as the policy's threshold at least decide on its silence and
// release, and the standby restores the generation released, EXACT, and
// goes on by itself — each custodian reports the chain it continues, one
// that released nothing as one that followed the others. It returns the
// generation restored.
func (h *hop) losePrimary(t *testing.T) uint64 {
	t.Helper()
	return h.failsOver(t, nil)
}

// failsOver kills the primary, and the custodian lost with it when there
// is one, and waits for every custodian that stays to report the chain the
// standby continues: each that released, of the generation restored,
// EXACT, and as many of them as the policy's threshold at least.
func (h *hop) failsOver(t *testing.T, lost *custodianHost) uint64 {
	t.Helper()
	h.primary.kill()
	if lost != nil {
		h.runs[lost.kid].kill()
	}
	var restored uint64
	released := 0
	for _, c := range h.set {
		if c == lost {
			continue
		}
		var rep failoverReport
		waitFor(t, 2*jobTimeout, fmt.Sprintf("%s's report of the chain the standby continues under policy %d", c.kid, h.serial), func() bool {
			select {
			case <-h.runs[c.kid].exited:
				t.Fatalf("%s exited before the standby went on\n%s", c.kid, h.runs[c.kid].log.String())
			default:
			}
			var ok bool
			rep, ok = peekReport(h.reports[c.kid])
			return ok && rep.Continued != nil
		})
		if rep.Status == "followed" && lost == nil {
			continue // it released nothing, and goes on with the others
		}
		if rep.Status != "restored" || rep.Genome == nil || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" ||
			rep.Continued.ParentGeneration != rep.Genome.Generation || (released > 0 && rep.Genome.Generation != restored) {
			t.Fatalf("%s under policy %d: report %+v", c.kid, h.serial, rep)
		}
		restored, h.restoredKey = rep.Genome.Generation, rep.Genome.KeyID
		released++
	}
	if released < 2 {
		t.Fatalf("under policy %d %d custodians released the generation restored; the policy's threshold is 2", h.serial, released)
	}
	return restored
}

// madeWhole waits, with no person, for the two that stayed to hold the lost
// one lost and for the next machine of the reserve to come into its place:
// the replacement stands for the three, the machine that came in follows the
// chain the standby continues, and the standby's sentinel deals to the set
// the replacement left and seals the state anew for it (ADR 0042, decision
// 8), which the three hold. It returns that set's re-dealing.
func (h *hop) madeWhole(t *testing.T, place int) string {
	t.Helper()
	was := ""
	if w, ok := wordOf(h.set[(place % 3)]); ok {
		was = w.InForce
	}
	in := h.reserve[0]
	set := slices.Clone(h.set)
	set[place-1] = in
	var inForce string
	waitFor(t, 150*time.Second, fmt.Sprintf("the replacement of place %d by %s under policy %d", place, in.kid, h.serial), func() bool {
		inForce = ""
		for k, c := range set {
			w, ok := wordOf(c)
			if !ok || w.Custodian != c.kid || w.Index != uint32(k+1) || w.InForce == "" || w.InForce == was || (inForce != "" && w.InForce != inForce) {
				return false
			}
			inForce = w.InForce
		}
		return true
	})
	in.index = place
	h.set, h.reserve = set, h.reserve[1:]
	waitFor(t, 60*time.Second, in.kid+" to follow the chain the standby continues", func() bool {
		rep, ok := peekReport(h.reports[in.kid])
		return ok && rep.Status == "followed" && rep.Continued != nil
	})
	waitFor(t, 60*time.Second, "the standby's sentinel to deal to the set the replacement left", func() bool {
		hb, ok := heartbeatIn(t, h.standby.outbox)
		return ok && hb.Custody != nil && hb.Custody.InForce == inForce
	})
	h.heldBySet(t, sealedAnewIn(t, h.standby.outbox, inForce))
	return inForce
}

// next is the operator's next hop. Every machine under this policy is
// stopped (SIGTERM, 0); a new standby is provisioned, with its own sentinel
// under the next policy, its chip from seedByte, and a new machine of the
// reserve pinned to it; the next policy is signed — the machine that took
// over as the primary, its sentinel and its chip; the new standby and its
// sentinel; the set in force as the custodians, each at its own site; the
// new machine of the reserve —; the new standby is started, every machine
// of the set and of the reserve is started under the next policy, pinned to
// the new standby, and the sentinel of the machine that took over is started
// again as the primary's under it.
func (h *hop) next(t *testing.T, r *custodyRig, seedByte byte) *hop {
	t.Helper()
	return h.nextWith(t, r, seedByte, nil)
}

// nextWith is next, with whileDown run between the stop of the sentinel of
// the machine that took over and its start under the next policy: what
// changes then, the sentinel finds when it starts.
func (h *hop) nextWith(t *testing.T, r *custodyRig, seedByte byte, whileDown func(n *hop)) *hop {
	t.Helper()
	for kid, p := range h.runs {
		select {
		case <-p.exited:
			continue // lost
		default:
		}
		if _, killed := p.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", p.name)
		}
		if code := exitCode(p); code != 0 {
			t.Fatalf("%s exited %d on SIGTERM, want 0\n%s", kid, code, p.log.String())
		}
	}
	x, serial := r.x, h.serial+1
	n := &hop{serial: serial, policy: filepath.Join(x.dir, fmt.Sprintf("failover-%d.json", serial)), primaryOutbox: h.standby.outbox,
		primaryContent: filepath.Join(h.restored, h.restoredKey), restored: t.TempDir(), set: h.set, reserve: h.reserve,
		runs: map[string]*proc{}, reports: map[string]string{}}
	genomeCfg := map[string]any{"bundle_dir": h.standby.outbox, "restore_dir": n.restored, "rescan_seconds": 1,
		"gate": map[string]any{"command": []string{r.door, "{genome}"}, "atol": 1e-3, "rtol": 1e-3, "required": true}}
	own, standbySentinel := r.standbyOwnUnder(t, genomeCfg, n.policy, seedByte, fmt.Sprintf("lora weights, trained on the standby of policy %d", serial))
	n.standby = own
	destCfg := x.destinationConfig(t, fmt.Sprintf("standby-%d", serial), map[string]any{
		"source_authority": map[string]any{},
		"custody":          map[string]any{"policy_path": n.policy, "operator_kid": "operator-1", "operator_public_key_path": x.operatorPEM, "insecure_simulated_custodians": true},
		"genome":           genomeCfg,
	})
	id := identityOf(t, bins.bootstrap, destCfg)
	var dest struct {
		HTTP struct {
			ListenAddress string `json:"listen_address"`
		} `json:"http"`
	}
	raw, err := os.ReadFile(destCfg)
	if err == nil {
		err = json.Unmarshal(raw, &dest)
	}
	if err != nil {
		t.Fatal(err)
	}
	k := len(r.reserve) + 1
	spare := r.newMachine(t, 0, fmt.Sprintf("reserve-%d", k), id)
	spare.site = fmt.Sprintf("site-%d", 3+k)
	r.reserve = append(r.reserve, spare)
	n.reserve = append(slices.Clone(n.reserve), spare)

	was := h.standby
	issue := []string{"failover", "issue", "--key", x.operatorSeed, "--kid", "operator-1", "--serial", strconv.Itoa(serial),
		"--sentinel-pub", was.pub, "--primary-kind", "simulated", "--primary-measurement", was.measurement, "--primary-attestor-pub", was.attestorPub,
		"--standby-kind", "simulated", "--standby-endpoint", "https://" + dest.HTTP.ListenAddress, "--standby-measurement", id["measurement_hex"],
		"--heartbeat-timeout", "5s", "--lost-after", "20s", "--require-gate", "EQUIVALENT", "--reason", fmt.Sprintf("hop %d", serial), "--threshold", "2", "--out", n.policy}
	for _, c := range n.set {
		issue = append(issue, "--custodian", fmt.Sprintf("identity=%s,endpoint=%s,place=%s", c.identity, c.endpoint(c.listen), c.site))
	}
	for _, c := range n.reserve {
		issue = append(issue, "--reserve", fmt.Sprintf("identity=%s,endpoint=%s,place=%s", c.identity, c.endpoint(c.listen), c.site))
	}
	acpctl(t, append(issue, standbySentinel...)...)
	x.startDestination(t, destCfg)

	dir := t.TempDir()
	for _, c := range append(slices.Clone(n.set), n.reserve...) {
		cfg := c.cfg
		if c != spare {
			cfg = c.configFor(fmt.Sprintf("sagvd-%s-%d.json", c.kid, serial), id)
		}
		n.reports[c.kid] = filepath.Join(dir, c.kid+".json")
		n.runs[c.kid] = startProc(t, fmt.Sprintf("sagvd failover (%s, policy %d)", c.kid, serial), bins.sagvd, "failover", "-config", cfg, "-policy", n.policy,
			"-outbox", n.primaryOutbox, "-standby-outbox", n.standby.outbox, "-poll", "200ms", "-ask-standby-every", askStandbyEvery.String(), "-report", n.reports[c.kid])
	}
	n.armed(t)
	was.kill()
	if whileDown != nil {
		whileDown(n)
	}
	n.primary = startProc(t, fmt.Sprintf("sentinel (the primary under policy %d)", serial), bins.acpctl, "sentinel", "watch", "--content-dir", n.primaryContent,
		"--outbox", n.primaryOutbox, "--policy", n.policy, "--operator-pub", x.operatorPEM, "--operator-kid", "operator-1", "--insecure-simulated-custodians",
		"--key", was.seed, "--tee", "simulated", "--tee-seed", was.teeSeed, "--workload-descriptor", standbyDescriptor,
		"--tripwire", was.canary, "--interval", "200ms", "--settle", "300ms", "--ask-every", "200ms")
	waitFor(t, 20*time.Second, fmt.Sprintf("the primary's sentinel under policy %d", serial), func() bool {
		return strings.Contains(n.primary.log.String(), "sentinel started")
	})
	return n
}

// The second loss, under the operator's next policy (stage 1, step 12; step
// 13's page, acts 5 and 6). The primary A and custodian 1 are lost at once;
// custodians 2 and 3 give the key to the standby B, which restores it,
// EXACT, and goes on by itself; with no person the first machine of the
// reserve comes into place 1. The operator signs the next policy: B as the
// primary, a new standby C, the set in force — the machine that came in,
// custodians 2 and 3 — and a new machine of the reserve. B seals under it,
// dealing to the three. Then B and custodian 2 are lost at once: the machine
// that came in and custodian 3 give the key of B's generation to C, each
// share counted as the other's is, and C restores it, EXACT.
func TestLiveCustody_UnderTheNextPolicyTheMachineThatCameInReleasesOnPar(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s"})
	h := r.firstHop(t)
	h.sealed(t, "lora weights, epoch 2")
	if g := h.lose(t, 1); g != 1 {
		t.Fatalf("the standby restored generation %d at the first loss, want 1", g)
	}
	h.madeWhole(t, 1)
	came := h.set[0]

	h2 := h.next(t, r, 't')
	g := h2.sealed(t, "lora weights, trained by B under the next policy")
	if got := h2.lose(t, 2); got != g {
		t.Fatalf("the standby restored generation %d at the second loss, want %d, sealed under the next policy", got, g)
	}
	for _, c := range []*custodianHost{came, h2.set[2]} {
		rep, ok := peekCustodian(h2.reports[c.kid])
		if !ok || rep.Custody == nil || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed || rep.Custody.Index != uint32(c.index) {
			t.Fatalf("%s's release under the next policy: %+v", c.kid, rep.Custody)
		}
		var in []uint32
		for _, rel := range rep.Custody.Releases {
			in = append(in, rel.Index)
		}
		slices.Sort(in)
		if !slices.Equal(in, []uint32{1, 3}) {
			t.Fatalf("%s's report names the releases of places %v, want 1 and 3", c.kid, in)
		}
	}
	// What C restored is that generation's bundle as B sealed it: the
	// custodians' reports name its digest, and C goes on from it.
	raw, err := os.ReadFile(filepath.Join(h2.primaryOutbox, fmt.Sprintf("gen-%06d.seal.json", g)))
	if err != nil {
		t.Fatal(err)
	}
	var sealed struct {
		BundleSHA256 string `json:"bundle_sha256"`
	}
	if err := json.Unmarshal(raw, &sealed); err != nil || sealed.BundleSHA256 == "" {
		t.Fatalf("generation %d's record: %v\n%s", g, err, raw)
	}
	for _, c := range []*custodianHost{came, h2.set[2]} {
		if rep, _ := peekReport(h2.reports[c.kid]); rep.Genome == nil || rep.Genome.BundleSHA256 != sealed.BundleSHA256 || rep.Continued == nil ||
			rep.Continued.ParentBundleSHA256 != sealed.BundleSHA256 {
			t.Fatalf("%s: restored %+v and went on from %+v; B sealed bundle %s", c.kid, rep.Genome, rep.Continued, sealed.BundleSHA256)
		}
	}
}

// The same second loss, with nothing sealed under the next policy: B seals
// after the replacement, under the first policy, dealing to the set the
// replacement left; the operator signs the next policy; and B and custodian
// 2 are lost before B seals under it. The machine that came in and
// custodian 3 give the key of that generation to C, which restores it,
// EXACT: what the first policy's re-dealing left, the next policy inherits
// by itself — the set it left is the next policy's custodians.
func TestLiveCustody_UnderTheNextPolicyWhatThePolicyBeforeDealtIsReleased(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{goesOn: true, reserve: 1, lostAfter: "20s"})
	h := r.firstHop(t)
	h.sealed(t, "lora weights, epoch 2")
	if g := h.lose(t, 1); g != 1 {
		t.Fatalf("the standby restored generation %d at the first loss, want 1", g)
	}
	inForce := h.madeWhole(t, 1)
	// B, under the first policy, seals after the replacement: dealt to the set
	// it left, and held by the three.
	b := &hop{serial: h.serial, primaryOutbox: h.standby.outbox, primaryContent: filepath.Join(h.restored, h.restoredKey), set: h.set}
	g := b.sealed(t, "lora weights, trained by B under the first policy")
	if got := recordInForce(t, h.standby.outbox, g); got != inForce {
		t.Fatalf("generation %d's record names the set of %q, want %q", g, got, inForce)
	}
	w, ok := wordOf(h.set[0])
	sharing := w.heldBy(g)
	if !ok || sharing == "" {
		t.Fatalf("%s's word names no sharing of generation %d under the first policy: %+v", h.set[0].kid, g, w)
	}

	h2 := h.next(t, r, 't')
	// Under the next policy each of the three holds the share of g it took
	// under the policy before, as it took it: its word under the next policy
	// names g by the same sharing, and its log has that share taken once —
	// nothing of it is taken again.
	for _, c := range h2.set {
		var w machineWord
		waitFor(t, 30*time.Second, fmt.Sprintf("%s's word under policy %d naming generation %d", c.kid, h2.serial, g), func() bool {
			var ok bool
			w, ok = wordOf(c)
			return ok && w.PolicySerial == uint64(h2.serial) && w.heldBy(g) != ""
		})
		if s := w.heldBy(g); s != sharing {
			t.Fatalf("%s under policy %d holds generation %d by sharing %s, want %s: the one it took under the policy before", c.kid, h2.serial, g, s, sharing)
		}
		if n := takings(t, c, g); n != 1 {
			t.Fatalf("%s's log has its share of generation %d taken %d times, want once: under the policy before", c.kid, g, n)
		}
	}
	if got := h2.lose(t, 2); got != g {
		t.Fatalf("the standby restored generation %d at the second loss, want %d, sealed under the first policy", got, g)
	}
	for _, c := range []*custodianHost{h2.set[0], h2.set[2]} {
		rep, ok := peekCustodian(h2.reports[c.kid])
		if !ok || rep.Custody == nil || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed {
			t.Fatalf("%s's release under the next policy: %+v", c.kid, rep.Custody)
		}
	}
}
