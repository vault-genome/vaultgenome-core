//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a replacement refuses, on the release binaries (stage 1, step 12,
// checks 3 to 5; ADR 0042, decisions 5 and 8): one custodian alone brings
// no machine in; a machine no policy names is not heard; and a machine the
// policy names on a chip that is not the one the policy pins is not either.

// nothingOfARedealing fails the test when the machine has anything of a
// re-dealing: a record on its log that one stood for it or put new shares
// in force, or a re-dealing where it keeps them — and so no share of one.
func nothingOfARedealing(t *testing.T, c *custodianHost) {
	t.Helper()
	if s := setChangesOf(t, c); len(s) != 0 {
		t.Fatalf("%s's log has a re-dealing stand for it or put shares in force: %+v", c.kid, s)
	}
	entries, err := os.ReadDir(c.redealings)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			t.Fatalf("%s keeps the re-dealing %s", c.kid, e.Name())
		}
	}
}

// One custodian alone brings no machine in and gives no key (check 3).
// The primary and custodians 1 and 3 are lost at once. Custodian 2 decides
// on the primary's silence and releases its share: one share is no key,
// and the standby restores nothing. Its decision runs out the life the
// policy gives it (four seconds here), and it decides again while the
// primary is silent; between its decisions it holds 1 and 3 lost on their
// silence, and asks whether another custodian holds them so. None answers:
// neither is decided lost, and no replacement is opened. The machine of
// the reserve has nothing of a re-dealing: no record that one stood for it
// or put shares in force, and no share. A custodian's audit log is not
// read while it runs: a decision holds it (what is seen then is what its
// program says); it is read once each has stopped.
func TestLiveCustody_OneCustodianAloneBringsNoMachineIn(t *testing.T) {
	r := newCustodyRigWith(t, "5s", custodyRigOptions{reserve: 1, lostAfter: "20s", life: "4s"})
	dir := t.TempDir()
	report := filepath.Join(dir, "report-2.json")
	var procs []*proc
	for i := 1; i <= 3; i++ {
		path := filepath.Join(dir, fmt.Sprintf("report-%d.json", i))
		procs = append(procs, r.failover(t, i, path, ""))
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

	// The primary and custodians 1 and 3 are lost at once — gone as servers
	// go: their addresses take a question and answer nothing, and each
	// question to them costs its whole wait. A process that dies on a
	// workstation leaves a refusal there instead, which answers at once:
	// as first written this test lost them so, and showed nothing of a
	// custodian whose decisions follow one another while a round of its
	// waits for answers that do not come (on servers, step 13 of ADR 0042).
	primary.kill()
	procs[0].kill()
	procs[2].kill()
	goneAt(t, r.custodians[0].listen)
	goneAt(t, r.custodians[2].listen)
	two := procs[1]

	waitFor(t, 30*time.Second, "custodian 2's share at the standby, and no other", func() bool {
		_, held := r.holders(t)
		return slices.Equal(held, []uint32{2})
	})
	says := func(parts ...string) bool {
		for _, line := range strings.Split(two.log.String(), "\n") {
			all := true
			for _, part := range parts {
				all = all && strings.Contains(line, part)
			}
			if all {
				return true
			}
		}
		return false
	}
	for _, place := range []int{1, 3} {
		waitFor(t, 90*time.Second, fmt.Sprintf("custodian 2 to hold custodian %d lost", place), func() bool {
			return says(`"msg":"this custodian holds a custodian lost"`, fmt.Sprintf(`"of":%d`, place))
		})
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian 2 to find custodian %d not decided lost", place), func() bool {
			return says("a custodian held lost is not decided lost yet",
				fmt.Sprintf("the custodian in place %d is held lost by this custodian and 0 of the others, and the threshold is 2", place))
		})
	}
	// Rounds go on after that one; whatever one would open, it has.
	time.Sleep(3 * time.Second)
	if says("opens its replacement") {
		t.Fatalf("custodian 2 opened a replacement alone:\n%s", two.log.String())
	}
	if entries, err := os.ReadDir(r.restored); err != nil || len(entries) != 0 {
		t.Fatalf("the standby restored %v (%v)", entries, err)
	}
	view, _ := r.holders(t)
	for _, k := range view.Keys {
		if k.State != "collecting" {
			t.Fatalf("the standby's view: %+v", view)
		}
	}
	if rep, ok := peekReport(report); ok && rep.Status == "restored" {
		t.Fatalf("custodian 2 reports a restore: %+v", rep)
	}

	for _, p := range []*proc{two, spareRun} {
		if _, killed := p.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", p.name)
		}
	}
	if lost := r.custodians[1].heldLostOn(t); !slices.Contains(lost, "lost 1 silence") || !slices.Contains(lost, "lost 3 silence") {
		t.Fatalf("custodian 2's log of whom it holds lost: %v", lost)
	}
	for _, c := range []*custodianHost{r.custodians[1], spare} {
		nothingOfARedealing(t, c)
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("%s's audit log does not verify", c.kid)
		}
	}
}

// refusedBy runs the replacement of custodian 1, lost while the primary
// lives, and holds that it does not stand: custodians 2 and 3 hold it lost
// and open the replacement to the machine of the reserve; each asks that
// machine for a key, and refuses what it answers, saying why — each with
// a line of its program that names the machine and every one of the
// reasons. A round after that, nothing is dealt anew: no machine has a
// re-dealing stand for it, the set in force is the policy's for the two
// that stayed and for the sentinel, and generation 0 is held by the
// sentinel's sharing.
func refusedBy(t *testing.T, r *custodyRig, reasons ...string) {
	t.Helper()
	dir := t.TempDir()
	var procs []*proc
	for i := 1; i <= 3; i++ {
		procs = append(procs, r.failover(t, i, filepath.Join(dir, fmt.Sprintf("report-%d.json", i)), ""))
	}
	spare := r.reserve[0]
	spareRun := r.startMachine(t, spare, filepath.Join(dir, "report-reserve-1.json"))
	waitFor(t, 30*time.Second, "the machine of the reserve armed as one", func() bool {
		log := spareRun.log.String()
		return strings.Contains(log, `"msg":"failover armed"`) && strings.Contains(log, "reserve-1 of the reserve")
	})
	r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)
	w, ok := wordOf(r.custodians[1])
	dealt0 := w.heldBy(0)
	if !ok || dealt0 == "" {
		t.Fatalf("custodian 2's word before the loss: %+v", w)
	}

	procs[0].kill()
	for _, i := range []int{2, 3} {
		c, p := r.custodians[i-1], procs[i-1]
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to hold custodian 1 lost", i), func() bool {
			return slices.Contains(c.heldLostOn(t), "lost 1 silence")
		})
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to refuse what the machine of the reserve answers", i), func() bool {
			for _, line := range strings.Split(p.log.String(), "\n") {
				all := strings.Contains(line, "reserve-1")
				for _, reason := range reasons {
					all = all && strings.Contains(line, reason)
				}
				if all {
					return true
				}
			}
			return false
		})
	}
	// Rounds go on after those; whatever one would put in force, it has.
	time.Sleep(3 * time.Second)

	for _, c := range []*custodianHost{r.custodians[1], r.custodians[2], spare} {
		if s := setChangesOf(t, c); len(s) != 0 {
			t.Fatalf("%s's log has a re-dealing stand for it or put shares in force: %+v", c.kid, s)
		}
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("%s's audit log does not verify", c.kid)
		}
	}
	for _, c := range r.custodians[1:] {
		if w, ok := wordOf(c); !ok || w.InForce != "" || w.heldBy(0) != dealt0 {
			t.Fatalf("%s's word after the refusals: %+v; generation 0 was dealt by sharing %s", c.kid, w, dealt0)
		}
	}
	if hb, ok := heartbeatIn(t, r.outbox); !ok || hb.Custody == nil || hb.Custody.InForce != "" {
		t.Fatalf("the sentinel's heartbeat after the refusals: %+v", hb.Custody)
	}
}

// A machine the policy names on a chip that is not the one it pins is not
// heard (check 5, a foreign chip): the machine of the reserve runs the
// image the policy pins for it, with its own keys, on a chip of another
// key (its simulated chip from another seed). The two that stay ask it for
// a key; what it answers comes with a report of that chip, which does not
// verify under the key the policy pins, and each refuses it. No
// replacement stands.
func TestLiveCustody_AMachineOnAForeignChipIsNotHeard(t *testing.T) {
	r := newCustodyRigWith(t, "300s", custodyRigOptions{reserve: 1, lostAfter: "20s"})
	writeSecret(t, r.reserve[0].teeSeed, []byte(strings.Repeat("f", 32)))
	refusedBy(t, r, "the offer of reserve-1: statement: the simulated report of reserve-1 does not verify", "ed25519 signature verification failed")
}

// A machine the policy names on another image than the one it pins is not
// heard (check 5, another measurement): the machine of the reserve is
// provisioned and runs on an image of its own, and the policy pins for it
// the custodians' — the machine the operator expects there is not the one
// that stands there. What it answers is attested at its own measurement,
// and each of the two that stay refuses it. No replacement stands.
func TestLiveCustody_AMachineOnAnotherImageIsNotHeard(t *testing.T) {
	r := newCustodyRigWith(t, "300s", custodyRigOptions{reserve: 1, lostAfter: "20s", reserveOn: "another-image-v1"})
	refusedBy(t, r, "the offer of reserve-1: statement: the simulated report of reserve-1 does not verify", "measurement differs from expected")
}

// machineX is a machine no policy names, with a signing key and a
// (simulated) chip of its own, on the custodians' image. It stands at the
// address the policy gives the machine of the reserve, while that machine
// is not there: whoever asks there for a key it answers with an offer of
// its own, under its own signature and its own chip's report; and it asks
// each custodian for its parcel of that re-dealing, as the machine that
// comes in does. No program of the product does that: a host whose key no
// policy names takes part in none of its re-dealings
// (failover.NewReplacements). This one is the test's.
type machineX struct {
	srv *http.Server
	mu  sync.Mutex
	// asked are the re-dealings it was asked a key in, and parcels what
	// each custodian answered when it asked for its parcel of one.
	asked   []string
	parcels []string
}

// startMachineX starts machine X at that address, offering keys of that
// KEM suite; it asks for parcels at those endpoints.
func startMachineX(t *testing.T, at string, suite kms.Suite, custodians []string) *machineX {
	t.Helper()
	key, err := crypto.SigningKeyFromSeed(crypto.SuiteEd25519, bytes.Repeat([]byte{'x'}, 32))
	if err != nil {
		t.Fatal(err)
	}
	chip, err := tee.NewSimulated([]byte(vaultDescriptor), bytes.Repeat([]byte{'X'}, 32))
	if err != nil {
		t.Fatal(err)
	}
	offered, err := escrow.GenerateKey(suite)
	if err != nil {
		t.Fatal(err)
	}
	maker := statement.Maker{Place: 1, Key: key.Public(), Sign: key.Sign, Producer: chip, Kind: tee.ProviderSimulated}
	x := &machineX{}
	client := &http.Client{Timeout: 5 * time.Second}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+failover.OfferPath, func(w http.ResponseWriter, req *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(req.Body, statement.MaxBytes))
		var q statement.Question
		if err == nil {
			q, err = statement.PeekQuestion(raw)
		}
		if err == nil && q.Redealing == nil {
			err = errors.New("the question names no re-dealing")
		}
		var answer []byte
		if err == nil {
			answer, err = maker.AnswerOffer(q, offered.PublicKey(), time.Now())
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		id := q.Redealing.ID()
		var got []string
		for _, endpoint := range custodians {
			resp, err := client.Get(strings.TrimRight(endpoint, "/") + failover.ContentsPath + "?" + url.Values{"redealing": {id}}.Encode())
			if err != nil {
				got = append(got, err.Error())
				continue
			}
			said, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			got = append(got, fmt.Sprintf("%d %s", resp.StatusCode, bytes.TrimSpace(said)))
		}
		x.mu.Lock()
		x.asked = append(x.asked, id)
		x.parcels = append(x.parcels, got...)
		x.mu.Unlock()
		_, _ = w.Write(answer)
	})
	ln, err := net.Listen("tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	x.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = x.srv.Serve(ln) }()
	t.Cleanup(x.stop)
	return x
}

// goneAt holds the address of a machine that is gone, as a server's is
// once it is deleted: what is sent there waits, and nothing answers — not
// even the refusal a process that died leaves on a workstation, which
// answers at once. Until the test ends.
func goneAt(t *testing.T, at string) {
	t.Helper()
	var ln net.Listener
	var err error
	for range 50 { // the port of the process that died may take a moment to be free
		if ln, err = net.Listen("tcp", at); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
}

// stop takes machine X away from the address: nothing answers there.
func (x *machineX) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = x.srv.Shutdown(ctx)
}

// A machine no policy names is not heard (check 4). Custodian 1 is lost
// while the primary lives; custodians 2 and 3 hold it lost and open the
// replacement to the machine of the reserve. That machine is not at its
// address: machine X is, with keys and a chip of its own. Asked for a key,
// it offers one under its own signature, and asks each custodian for its
// parcel as the machine that comes in would. Each of the two refuses the
// offer, saying why — it names a signing key, and the policy's machine of
// the reserve signs under another —, and deals nothing: a parcel asked for
// is none before the custodian's first round, and names no statement after
// it — nothing of the re-dealing is given to machine X either way. Then
// machine X is gone, the machine of the reserve is started at its address,
// and the replacement brings it in, as it would have: it stands for the
// three, generation 0 is held by each in one new sharing, and each puts
// that in force on its log.
func TestLiveCustody_AMachineNoPolicyNamesIsNotHeard(t *testing.T) {
	r := newCustodyRigWith(t, "300s", custodyRigOptions{reserve: 1, lostAfter: "20s"})
	spare := r.reserve[0]
	var id struct {
		Suite string `json:"key_escrow_suite"`
	}
	if raw, err := os.ReadFile(spare.identity); err != nil || json.Unmarshal(raw, &id) != nil || id.Suite == "" {
		t.Fatalf("the reserve's identity: %v %+v", err, id)
	}
	dir := t.TempDir()
	var procs []*proc
	for i := 1; i <= 3; i++ {
		procs = append(procs, r.failover(t, i, filepath.Join(dir, fmt.Sprintf("report-%d.json", i)), ""))
	}
	x := startMachineX(t, spare.listen, kms.Suite(id.Suite), []string{"http://" + r.custodians[1].listen, "http://" + r.custodians[2].listen})
	r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)
	w, ok := wordOf(r.custodians[1])
	dealt0 := w.heldBy(0)
	if !ok || dealt0 == "" {
		t.Fatalf("custodian 2's word before the loss: %+v", w)
	}

	procs[0].kill()
	for _, i := range []int{2, 3} {
		c, p := r.custodians[i-1], procs[i-1]
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to hold custodian 1 lost", i), func() bool {
			return slices.Contains(c.heldLostOn(t), "lost 1 silence")
		})
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to refuse machine X's offer", i), func() bool {
			for _, line := range strings.Split(p.log.String(), "\n") {
				if strings.Contains(line, "the offer of reserve-1: statement: the statement names the signing key") &&
					strings.Contains(line, "the policy's reserve-1 signs under") {
					return true
				}
			}
			return false
		})
	}
	x.mu.Lock()
	asked, parcels := len(x.asked), slices.Clone(x.parcels)
	x.mu.Unlock()
	if asked == 0 {
		t.Fatal("machine X was asked for no key")
	}
	for _, got := range parcels {
		status, body, _ := strings.Cut(got, " ")
		var parcel struct {
			Items []json.RawMessage `json:"items"`
		}
		switch {
		case status == "404":
		case status == "200" && json.Unmarshal([]byte(body), &parcel) == nil && parcel.Items != nil && len(parcel.Items) == 0:
		default:
			t.Fatalf("a custodian gave machine X something of the re-dealing: %s", got)
		}
	}
	for _, c := range []*custodianHost{r.custodians[1], r.custodians[2]} {
		if s := setChangesOf(t, c); len(s) != 0 {
			t.Fatalf("%s's log has a re-dealing stand while machine X answered: %+v", c.kid, s)
		}
	}
	// Generation 0 is held by the shares the replacement replaces for as long
	// as machine X answers in the place of the reserve: once the policy's
	// time has passed since its first round in the replacement, each of the
	// two says so, naming the machine whose acceptance of the openings has
	// not come.
	for _, i := range []int{2, 3} {
		p := procs[i-1]
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to say the replacement waits on reserve-1", i), func() bool {
			for _, line := range strings.Split(p.log.String(), "\n") {
				if strings.Contains(line, `"level":"WARN"`) && strings.Contains(line, "have not come in force for it by a re-dealing it takes part in") &&
					strings.Contains(line, `"no_agreement_from":["reserve-1 in place 1"`) {
					return true
				}
			}
			return false
		})
	}

	// Machine X goes; the machine of the reserve comes to its address.
	x.stop()
	r.startMachine(t, spare, filepath.Join(dir, "report-reserve-1.json"))
	set := []*custodianHost{spare, r.custodians[1], r.custodians[2]}
	var inForce, anew string
	waitFor(t, 120*time.Second, "the replacement to stand for the machine of the reserve and the two that stayed", func() bool {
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
	spare.index = 1
	for k, c := range set {
		waitFor(t, 30*time.Second, c.kid+"'s record of generation 0 in force in the re-dealing", func() bool {
			for _, s := range setChangesOf(t, c) {
				if s.Redealing == inForce && s.Index == uint32(k+1) && len(s.Generations) == 1 && s.Generations[0].Generation == 0 &&
					s.Generations[0].Sharing == dealt0 && s.Generations[0].NewSharing == anew {
					return true
				}
			}
			return false
		})
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("%s's audit log does not verify", c.kid)
		}
	}
}
