//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A custodian started again goes on from the sentinel's last word that it
// counted (ADR 0012, as step 9g of ADR 0042 amends the watch): the word is
// on its own record, beside its audit log, and not in its memory alone.
// The two tests here are on the release binaries. In each the custodians
// are killed, as a host dies, at the moment their copy of the outbox holds
// something else than the sentinel's last word, and started again.

// keptWordReport is what is read here of the report `sagvd failover`
// writes on a custodian: the trigger and the word it stands on.
type keptWordReport struct {
	Status  string `json:"status"`
	Error   string `json:"error"`
	Trigger *struct {
		Kind           string `json:"kind"`
		EvidenceSHA256 string `json:"evidence_sha256"`
		Kept           bool   `json:"kept"`
		ReportedLast   *struct {
			Generation uint64 `json:"generation"`
		} `json:"reported_last"`
	} `json:"trigger"`
	Genome *struct {
		Generation uint64 `json:"generation"`
		KeyID      string `json:"key_id"`
	} `json:"genome"`
	Ignored []string `json:"ignored"`
}

// keptWordReports waits until each of those custodians has reported a
// restore and left, and returns what each reported.
func keptWordReports(t *testing.T, within time.Duration, procs []*proc, paths []string) []keptWordReport {
	t.Helper()
	reps := make([]keptWordReport, len(procs))
	for i, p := range procs {
		select {
		case <-p.exited:
		case <-time.After(within):
			t.Fatalf("%s, started again, carried out no failover in %s\n%s", p.name, within, p.log.String())
		}
		raw, err := os.ReadFile(paths[i])
		if err != nil {
			t.Fatalf("%s: no report: %v\n%s", p.name, err, p.log.String())
		}
		if err := json.Unmarshal(raw, &reps[i]); err != nil {
			t.Fatalf("%s: report: %v\n%s", p.name, err, raw)
		}
		if code := exitCode(p); code != 0 || reps[i].Status != "restored" || reps[i].Trigger == nil || reps[i].Genome == nil {
			t.Fatalf("%s exited %d: %s\n%s", p.name, code, raw, p.log.String())
		}
	}
	return reps
}

// lastWord reads the heartbeat that stands in the outbox, and its digest.
func lastWord(t *testing.T, outbox string) (raw []byte, digest string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outbox, "heartbeat.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

// The sentinel is stopped, its tripwire is touched and armed again with
// its key — no policy names the new arming — and it is started again: it
// speaks on, on an arming the custodians do not count (ADR 0043). At that
// moment both custodians are killed and started again. What stands in
// their copy of the outbox is a word that does not count; the sentinel's
// last word that did — that it was stopped — is the one each kept. Each
// gives it the whole of the policy's grace again, from its own start, and
// then they fail over on the word they kept.
func TestLiveCustody_CustodiansStartedAgainFailOverOnTheWordTheyKept(t *testing.T) {
	const grace = 8 * time.Second
	r := newCustodyRigWith(t, "30s", custodyRigOptions{grace: grace.String()})
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	procs := []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2)

	// Stopped, as its operator stops it: its last word says so, on the
	// arming the policy names, and each custodian has read it there before
	// the next thing happens. (Armed again it is only from there: a
	// sentinel that died without a word is not.)
	if _, killed := primary.stop(); killed || exitCode(primary) != 0 {
		t.Fatalf("the sentinel did not leave on SIGTERM\n%s", primary.log.String())
	}
	_, last := lastWord(t, r.outbox)
	if h, ok := r.heartbeat(t); !ok || h.Arming != r.arming {
		t.Fatalf("the sentinel's last word stands on %q; the policy names the arming %s", h.Arming, r.arming)
	}
	time.Sleep(time.Second)

	writeSecret(t, r.canary, []byte("read by an intruder"))
	var rearmed struct {
		Arming string `json:"arming"`
	}
	if out, err := runJSON(t, &rearmed, bins.acpctl, "sentinel", "rearm", "--outbox", r.outbox, "--key", r.seed, "--tripwire", r.canary); err != nil || rearmed.Arming == "" || rearmed.Arming == r.arming {
		t.Fatalf("sentinel rearm: %v\n%s", err, out)
	}
	again := r.sentinel(t)
	defer again.kill()
	waitFor(t, 10*time.Second, "the sentinel to speak on the new arming", func() bool {
		h, ok := r.heartbeat(t)
		return ok && h.Arming == rearmed.Arming
	})

	for _, p := range procs {
		p.kill()
		if log := p.log.String(); strings.Contains(log, `"msg":"failover triggered"`) {
			t.Fatalf("%s saw a trigger before it was killed: the run did not keep its timing, and shows nothing\n%s", p.name, log)
		}
	}
	started := time.Now()
	procs = []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}

	for i, rep := range keptWordReports(t, 45*time.Second, procs, reports) {
		p := procs[i]
		if rep.Trigger.Kind != "stopped-overdue" || rep.Trigger.EvidenceSHA256 != last || !rep.Trigger.Kept {
			t.Fatalf("%s: the trigger is %+v; the sentinel's last word on the arming the policy names is %s, and this custodian kept it", p.name, *rep.Trigger, last)
		}
		if rep.Genome.Generation != 0 {
			t.Fatalf("%s: generation %d was restored; the sentinel's last word names generation 0", p.name, rep.Genome.Generation)
		}
		log := p.log.String()
		if !strings.Contains(log, "the sentinel's last word is taken up from this authority's record") {
			t.Fatalf("%s did not say that it took the sentinel's last word up from its record:\n%s", p.name, log)
		}
		if strings.Contains(log, "waiting for the primary's first heartbeat") {
			t.Fatalf("%s, which kept the sentinel's last word, waited for a first heartbeat:\n%s", p.name, log)
		}
		noted := false
		for _, note := range rep.Ignored {
			noted = noted || strings.Contains(note, "it stands on the arming "+rearmed.Arming)
		}
		if !noted {
			t.Fatalf("%s: the report does not name the word on the other arming among what did not count: %q", p.name, rep.Ignored)
		}
	}
	// The whole of the policy's grace ran again from the start: the
	// sentinel is given it to say something new.
	if took := time.Since(started); took < grace {
		t.Fatalf("the custodians failed over %s after they were started again; the policy's grace is %s from there", took.Round(time.Millisecond), grace)
	}
	for i := range procs {
		if ok, _ := r.custodians[i].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
}

// The sentinel seals two generations and is lost. Both custodians are
// killed at that moment, and whoever can write to their copy of the
// outbox puts an older heartbeat back there — the sentinel's own, genuine,
// naming the generation before. Started again, each holds the outbox to
// the last word it kept: the older heartbeat is put back, and is not the
// sentinel's last word. The generation the last word names comes back.
func TestLiveCustody_CustodiansStartedAgainTakeNoOlderWordForTheLast(t *testing.T) {
	r := newCustodyRig(t, "6s")
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	procs := []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2)
	older, _ := lastWord(t, r.outbox)
	if h, ok := r.heartbeat(t); !ok || h.Last == nil || h.Last.Generation != 0 {
		t.Fatalf("the heartbeat kept aside names %+v, want generation 0", h.Last)
	}
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 1", func() bool { return r.records(t) >= 2 })
	r.waitHeld(t, 1, 1, 2)

	// Lost: no report, no word. Its last word names generation 1, and each
	// custodian has read it before it is killed.
	primary.kill()
	_, last := lastWord(t, r.outbox)
	if h, ok := r.heartbeat(t); !ok || h.Last == nil || h.Last.Generation != 1 {
		t.Fatalf("the sentinel's last word names %+v, want generation 1", h.Last)
	}
	time.Sleep(time.Second)
	for _, p := range procs {
		p.kill()
		if log := p.log.String(); strings.Contains(log, `"msg":"failover triggered"`) {
			t.Fatalf("%s saw a trigger before it was killed: the run did not keep its timing, and shows nothing\n%s", p.name, log)
		}
	}
	if err := os.WriteFile(filepath.Join(r.outbox, "heartbeat.json"), older, 0o644); err != nil {
		t.Fatal(err)
	}
	procs = []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}

	for i, rep := range keptWordReports(t, 45*time.Second, procs, reports) {
		p := procs[i]
		if rep.Trigger.ReportedLast == nil || rep.Trigger.ReportedLast.Generation != 1 || rep.Trigger.EvidenceSHA256 != last {
			t.Fatalf("%s: an older heartbeat put back was taken for the sentinel's last word: the trigger is %+v (names %+v); the last word is %s and names generation 1",
				p.name, *rep.Trigger, rep.Trigger.ReportedLast, last)
		}
		if rep.Genome.Generation != 1 {
			t.Fatalf("%s: generation %d came back; the sentinel's last word names generation 1", p.name, rep.Genome.Generation)
		}
		noted := false
		for _, note := range rep.Ignored {
			noted = noted || strings.Contains(note, "an older heartbeat was put back")
		}
		if !noted || !rep.Trigger.Kept {
			t.Fatalf("%s: kept=%v, and what did not count: %q; the heartbeat put back is older than the word this custodian kept", p.name, rep.Trigger.Kept, rep.Ignored)
		}
	}
	restored, err := os.ReadFile(filepath.Join(r.restored, keptWordKey(t, reports[0]), "adapter", "adapter_model.safetensors"))
	if err != nil || string(restored) != "lora weights, epoch 2" {
		t.Fatalf("the standby restored %q (%v), want the state of generation 1", restored, err)
	}
}

// keptWordKey is the key of the genome a custodian's report names.
func keptWordKey(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rep keptWordReport
	if err := json.Unmarshal(raw, &rep); err != nil || rep.Genome == nil {
		t.Fatalf("report: %v\n%s", err, raw)
	}
	return rep.Genome.KeyID
}

// After the failover the standby goes on by itself, and each custodian
// watches the standby's sentinel as it watched the primary's (ADR 0041
// under ADR 0042, decision 11). That sentinel is lost; the custodians are
// killed at that moment, and what stands in their copy of the standby's
// outbox is spoiled. Started again, each takes the failover up from its
// own log, and the standby sentinel's last word from where it kept it:
// the silence there is a trigger, declined on the record — one serial
// performs one failover — and not a wait without a term.
func TestLiveCustody_CustodiansStartedAgainHoldTheStandbysLastWordToo(t *testing.T) {
	r := newCustodyRigWith(t, "6s", custodyRigOptions{goesOn: true})
	own := r.goesOn
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	procs := []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}
	r.attacked(t, 1, 2)
	for n, p := range procs {
		waitFor(t, jobTimeout, "the chain the standby continues, on the report of "+p.name, func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited before the standby went on\n%s", p.name, p.log.String())
			default:
			}
			rep, ok := peekReport(reports[n])
			return ok && rep.Continued != nil
		})
	}
	r.waitHeldIn(t, own.outbox, 2, 1, 2)
	for _, p := range procs {
		waitFor(t, 20*time.Second, p.name+" to watch the standby", func() bool {
			return strings.Contains(p.log.String(), `"msg":"failover watch","state":"watching","watching":"the standby"`)
		})
	}

	// The standby's sentinel is lost, without a word. Its last word stands
	// in its outbox, and each custodian has read it there.
	own.kill()
	_, last := lastWord(t, own.outbox)
	time.Sleep(time.Second)
	for _, p := range procs {
		p.kill()
		if log := p.log.String(); strings.Contains(log, "a trigger on the standby") {
			t.Fatalf("%s saw a trigger on the standby before it was killed: the run did not keep its timing, and shows nothing\n%s", p.name, log)
		}
	}
	if err := os.WriteFile(filepath.Join(own.outbox, "heartbeat.json"), []byte("spoiled by whoever can write here"), 0o644); err != nil {
		t.Fatal(err)
	}
	procs = []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}

	for n, p := range procs {
		select {
		case <-p.exited:
		case <-time.After(45 * time.Second):
			t.Fatalf("%s, started again, saw no trigger on the standby in 45s\n%s", p.name, p.log.String())
		}
		raw, err := os.ReadFile(reports[n])
		if err != nil {
			t.Fatal(err)
		}
		var rep struct {
			Status         string `json:"status"`
			Resumed        bool   `json:"resumed"`
			StandbyTrigger *struct {
				Trigger struct {
					Kind           string `json:"kind"`
					EvidenceSHA256 string `json:"evidence_sha256"`
					Kept           bool   `json:"kept"`
				} `json:"trigger"`
				Decision struct {
					Decision string `json:"decision"`
				} `json:"decision"`
				Ignored []string `json:"ignored"`
			} `json:"standby_trigger"`
		}
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("%s: report: %v\n%s", p.name, err, raw)
		}
		// Declined, on the record: exit 3.
		if code := exitCode(p); code != 3 || !rep.Resumed || rep.StandbyTrigger == nil || rep.StandbyTrigger.Decision.Decision != "declined" {
			t.Fatalf("%s exited %d: %s\n%s", p.name, code, raw, p.log.String())
		}
		tr := rep.StandbyTrigger.Trigger
		if tr.Kind != "heartbeat-timeout" || tr.EvidenceSHA256 != last || !tr.Kept {
			t.Fatalf("%s: the trigger on the standby is %+v; the last word of the standby's sentinel is %s, and this custodian kept it", p.name, tr, last)
		}
		log := p.log.String()
		if !strings.Contains(log, "the sentinel's last word is taken up from this authority's record") || strings.Contains(log, "waiting for the standby's first heartbeat") {
			t.Fatalf("%s did not go on from the standby's word that it kept:\n%s", p.name, log)
		}
		if ok, _ := r.custodians[n].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", n+1)
		}
	}
}
