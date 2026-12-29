//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// ringRig is a ring of built programs (ADR 0044, ADR 0045): the servers of
// a fleet — acp-bootstrap in fleet mode, each on a (simulated) chip of its
// own and with a sentinel key of its own, the ring starting on the first —
// and three custodians — sagvd failover under the operator's policy that
// names the fleet —, under the operator's stop list. The custodians are
// provisioned as a custody rig provisions them (newMachineOn).
type ringRig struct {
	x        *xcc
	machines *custodyRig
	// policy is where every machine reads the operator's policy, serial that
	// of the policy there, and began that of the policy its ring began under:
	// a chain of the ring is named by it for as long as the ring goes round.
	// issue is what the operator signs the fleet's policies with (signs).
	policy        string
	serial, began uint64
	issue         []string
	door          string
	// still says that the model only answers (ringOptions.still).
	still      bool
	servers    []*fleetServer
	custodians []*custodianHost
	// running are the custodians' runs of sagvd failover, by number, and
	// reports where each writes its report.
	running map[int]*proc
	reports map[int]string
	// relays are the rig's relays in front of the machines the policy
	// names through them, by name ("custodian-i", "fleet-i"); none unless
	// the rig was asked for them.
	relays map[string]*relay
	// spares are the machines of the policy's reserve, each running as
	// sagvd failover runs it, and spareRuns and spareReports their runs and
	// where each writes its report, in the reserve's order.
	spares       []*custodianHost
	spareRuns    []*proc
	spareReports []string
}

// ringOptions shape a ring: how many servers its fleet has, which of them
// the rig provisions and does not start, and whether the policy names the
// custodians and fleet server 1 at relays of the rig's, which a test cuts.
type ringOptions struct {
	servers int
	idle    []uint32
	relays  bool
	// reserve is how many machines the policy names in its reserve, and
	// lostAfter how long a custodian goes without an answer of another
	// before it holds it lost (`acpctl failover issue --lost-after`): every
	// machine keeps the re-dealings of its set then.
	reserve   int
	lostAfter string
	// lag is how long before the newest generation a custodian holds a
	// record of the newest a server holds whole may have been sealed
	// (`acpctl failover issue --fleet-lag`): the rule's default when empty.
	lag string
	// still has the model only answer: it writes nothing into its directory.
	still bool
	// consoles has every custodian answer the operator's console, which is
	// then the only way of a stop list to it (custodyRig.consoles).
	consoles bool
}

// relay is a TCP relay of a test's in front of an address: the policy
// names a machine there while the machine listens elsewhere. Cut, it ends
// what it carries and takes no connection, until it is joined again.
type relay struct {
	ln    net.Listener
	to    string
	mu    sync.Mutex
	cut   bool
	conns map[net.Conn]bool
}

// newRelay starts a relay in front of to, on a loopback port of its own.
func newRelay(t *testing.T, to string) *relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := &relay{ln: ln, to: to, conns: map[net.Conn]bool{}}
	go rl.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		rl.cutOff()
	})
	return rl
}

func (rl *relay) addr() string { return rl.ln.Addr().String() }

func (rl *relay) serve() {
	for {
		in, err := rl.ln.Accept()
		if err != nil {
			return
		}
		go rl.carry(in)
	}
}

// carry carries one connection to the address the relay stands in front
// of, both ways, unless the relay is cut.
func (rl *relay) carry(in net.Conn) {
	out, err := net.Dial("tcp", rl.to)
	rl.mu.Lock()
	if err != nil || rl.cut {
		rl.mu.Unlock()
		_ = in.Close()
		if out != nil {
			_ = out.Close()
		}
		return
	}
	rl.conns[in], rl.conns[out] = true, true
	rl.mu.Unlock()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(out, in); done <- struct{}{} }()
	go func() { _, _ = io.Copy(in, out); done <- struct{}{} }()
	<-done
	_ = in.Close()
	_ = out.Close()
	rl.mu.Lock()
	delete(rl.conns, in)
	delete(rl.conns, out)
	rl.mu.Unlock()
}

// cutOff ends what the relay carries, and has it take nothing more.
func (rl *relay) cutOff() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.cut = true
	for c := range rl.conns {
		_ = c.Close()
	}
	clear(rl.conns)
}

// join has the relay carry again.
func (rl *relay) join() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.cut = false
}

// fleetServer is a server of a ring's fleet as the rig provisions it.
type fleetServer struct {
	index uint32
	cfg   string
	// made is the number it was provisioned with. Its place and its label
	// are named by it, and stay when a later policy gives it another index
	// (takenOut).
	made uint32
	// endpoint is where it listens, and health where it says it is ready;
	// listed is where the policy names it — its endpoint, or a relay of the
	// rig's in front of it.
	endpoint, health, listed string
	// seed is its sentinel's key; identity what it printed of itself
	// (`acp-bootstrap identity -fleet`), as the policy reads it; arming the
	// digest of the record its sentinel was armed with, as the policy names
	// it.
	seed, identity, arming string
	// sentinel is its sentinel's key ID, as every record it seals names it.
	sentinel string
	// model is the model's directory its hand runs on; canary the tripwire
	// of its sentinel; chains where it keeps its own chain and its copies of
	// the others'.
	model, canary, chains string
	// runs is where a model that only answers notes that it was started and
	// that it was stopped (ringOptions.still).
	runs string
	// gone says that the rig destroyed it (destroyed), or killed its daemon
	// and left it so.
	gone bool
	p    *proc
}

// ringIdentity is what a server prints of itself (`acp-bootstrap identity
// -fleet`).
type ringIdentity struct {
	TEE                  string `json:"tee"`
	MeasurementHex       string `json:"measurement_hex"`
	AttestorPublicKeyPEM string `json:"attestor_public_key_pem"`
	Sentinel             string `json:"sentinel"`
}

// ringReport is what a custodian of the ring reports at -report: the
// status of what it did last, and the ring as its log has it after.
type ringReport struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Ring   *struct {
		Turn    uint64     `json:"turn"`
		Primary uint32     `json:"primary"`
		Moves   []ringMove `json:"moves"`
	} `json:"ring"`
}

// ringMove is a move of the ring in a report.
type ringMove struct {
	Turn uint64 `json:"turn"`
	From uint32 `json:"from"`
	To   uint32 `json:"to"`
}

// entry is the server as the operator names it in a policy (`acpctl failover
// issue --fleet-server`).
func (s *fleetServer) entry() string {
	return fmt.Sprintf("identity=%s,endpoint=%s,place=cloud-%d,label=server %d,arming=%s", s.identity, s.listed, s.made, s.made, s.arming)
}

// newRingRig provisions a ring as o shapes it and starts it: the fleet's
// servers, each ready — but the idle ones, which the policy names and the
// rig does not start —, and the custodians, each watching turn 0 on fleet
// server 1. The policy's times are the least a ring holds to: a lease of
// four seconds, a heartbeat silent for eight, a board's statement fresh
// for six.
func newRingRig(t *testing.T, o ringOptions) *ringRig {
	t.Helper()
	x := newXCC(t)
	r := &ringRig{x: x, still: o.still, machines: &custodyRig{x: x, redealings: o.reserve > 0, consoles: o.consoles, wordCAs: filepath.Join(x.dir, "word-cas.pem")}, policy: filepath.Join(x.dir, "ring.json"),
		running: map[int]*proc{}, reports: map[int]string{}, relays: map[string]*relay{}}
	state, rightResp := modelGenomeDir(t, "AADAPwAAAMA=", "AACAPgAAQEA=") // [1.5, -2], [0.25, 3]
	right := filepath.Join(x.dir, "right.json")
	if err := os.WriteFile(right, rightResp, 0o644); err != nil {
		t.Fatal(err)
	}
	r.door = filepath.Join(x.dir, "door.sh")
	if err := os.WriteFile(r.door, []byte("#!/bin/sh\ncat >/dev/null\ncat "+right+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	issue := []string{"failover", "issue", "--key", x.operatorSeed, "--kid", "operator-1",
		"--heartbeat-timeout", "8s", "--require-gate", "EQUIVALENT", "--reason", "ring drill", "--threshold", "2",
		"--decision-life", "30s", "--fleet-lease", "4s", "--fleet-fresh", "6s", "--fleet-answer", "3s"}
	for i := uint32(1); int(i) <= o.servers; i++ {
		model := ""
		if i == 1 {
			model = state
		}
		s := r.newServer(t, i, model)
		s.listed = s.endpoint
		if o.relays && i == 1 {
			rl := newRelay(t, strings.TrimPrefix(s.endpoint, "https://"))
			r.relays["fleet-1"], s.listed = rl, "https://"+rl.addr()
		}
		r.servers = append(r.servers, s)
		issue = append(issue, "--fleet-server", s.entry())
	}
	// The custodians' registry anchors the fleet's (simulated) chips, and
	// their allow list names the image every server runs: each server is
	// then verified by what its entry in the policy builds.
	first := r.servers[0].readIdentity(t)
	anchor := map[string]string{"tee_provider": first.TEE, "measurement_hex": first.MeasurementHex, "attestor_public_key_pem": first.AttestorPublicKeyPEM}
	for i := 1; i <= 3; i++ {
		c := r.machines.newMachineOn(t, i, fmt.Sprintf("custodian-%d", i), anchor, vaultDescriptor)
		c.site = fmt.Sprintf("site-%d", i)
		r.custodians = append(r.custodians, c)
		listed := c.listen
		if o.relays {
			rl := newRelay(t, c.listen)
			r.relays[c.kid], listed = rl, rl.addr()
		}
		issue = append(issue, "--custodian", fmt.Sprintf("identity=%s,endpoint=%s,place=%s", c.identity, c.endpoint(listed), c.site))
	}
	for j := 1; j <= o.reserve; j++ {
		c := r.machines.newMachineOn(t, 0, fmt.Sprintf("reserve-%d", j), anchor, vaultDescriptor)
		c.site = fmt.Sprintf("site-%d", 3+j)
		r.spares = append(r.spares, c)
		issue = append(issue, "--reserve", fmt.Sprintf("identity=%s,endpoint=%s,place=%s", c.identity, c.endpoint(c.listen), c.site))
	}
	// Every machine answers its word over TLS under its own deployment's
	// CA; the custodians, the machines of the reserve and every server's
	// sentinel hold each of them to the bundle of those CAs.
	var cas []byte
	for _, c := range append(slices.Clone(r.custodians), r.spares...) {
		raw, err := os.ReadFile(c.ca)
		if err != nil {
			t.Fatal(err)
		}
		cas = append(cas, raw...)
	}
	if err := os.WriteFile(r.machines.wordCAs, cas, 0o644); err != nil {
		t.Fatal(err)
	}
	if o.lostAfter != "" {
		issue = append(issue, "--lost-after", o.lostAfter)
	}
	if o.lag != "" {
		issue = append(issue, "--fleet-lag", o.lag)
	}
	r.issue, r.began = issue, 1
	r.signs(t, r.began, 1)
	for _, s := range r.servers {
		if !slices.Contains(o.idle, s.index) {
			s.start(t)
		}
	}
	for i := 1; i <= 3; i++ {
		r.startCustodian(t, i)
	}
	for _, c := range r.spares {
		report := filepath.Join(t.TempDir(), "report.json")
		r.spareRuns = append(r.spareRuns, startProc(t, c.kid, bins.sagvd, "failover", "-config", c.cfg, "-policy", r.policy, "-poll", "200ms", "-report", report))
		r.spareReports = append(r.spareReports, report)
	}
	return r
}

// signs has the operator sign the policy of that serial, whose ring is on
// fleet server primary, and puts it where every machine reads it. goesOn says
// which ring, when it is not one that begins with this policy (signsNext).
func (r *ringRig) signs(t *testing.T, serial uint64, primary uint32, goesOn ...string) {
	t.Helper()
	signed := r.policy + ".next"
	acpctl(t, append(append(slices.Clone(r.issue), "--serial", fmt.Sprint(serial), "--fleet-primary", fmt.Sprint(primary), "--out", signed), goesOn...)...)
	if out := acpctl(t, "failover", "verify", "--in", signed, "--pubkey", r.x.operatorPEM, "--kid", "operator-1"); !strings.Contains(out, "stands") {
		t.Fatalf("failover verify: %s", out)
	}
	if err := os.Rename(signed, r.policy); err != nil {
		t.Fatal(err)
	}
	r.serial = serial
}

// signsNext has the operator sign the policy after the one in force for the
// ring as it is: in turn, on fleet server on. No machine has it before it is
// started again.
func (r *ringRig) signsNext(t *testing.T, turn uint64, on uint32) {
	t.Helper()
	r.signs(t, r.serial+1, on, "--after", r.policy, "--after-turn", fmt.Sprint(turn))
}

// standsIn has machine spare of the reserve stand in place in the rig's
// reading: the custodian there is lost, and what the rig reads of place —
// its run, its report, its words — is now that machine's, which a
// re-dealing brings in.
func (r *ringRig) standsIn(place, spare int) {
	r.custodians[place-1] = r.spares[spare-1]
	r.running[place], r.reports[place] = r.spareRuns[spare-1], r.spareReports[spare-1]
}

// newServer provisions fleet server i: a (simulated) chip of its own, the
// key of its sentinel, the identity the policy pins it by, and its
// acp-bootstrap configuration in fleet mode — its hand runs a model that
// trains for as long as it is let, in the directory model (an empty one of
// its own when none is given: a restore puts the model there), its
// sentinel ticks at a second and has a tripwire, and a restore on it is
// gated by the rig's door.
func (r *ringRig) newServer(t *testing.T, i uint32, model string) *fleetServer {
	t.Helper()
	x := r.x
	name := fmt.Sprintf("fleet-%d", i)
	dir := t.TempDir()
	s := &fleetServer{index: i, made: i, model: model, canary: filepath.Join(dir, "canary")}
	if model == "" {
		s.model = filepath.Join(dir, "model")
		if err := os.MkdirAll(s.model, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeSecret(t, s.canary, []byte("no process reads this"))
	s.seed = filepath.Join(dir, "sentinel.seed")
	acpctl(t, "sentinel", "keygen", "--out", s.seed, "--pub", filepath.Join(dir, "sentinel.pem"))
	// Its sentinel's tripwire is armed before the policy is signed, and the
	// policy names the record (ADR 0043): every turn's sentinel of this
	// server stands on it.
	armed := filepath.Join(dir, "armed")
	var a struct {
		Arming string `json:"arming"`
	}
	if out, err := runJSON(t, &a, bins.acpctl, "sentinel", "arm", "--outbox", armed, "--key", s.seed, "--tripwire", s.canary); err != nil || len(a.Arming) != 64 {
		t.Fatalf("%s: sentinel arm: %v\n%s", name, err, out)
	}
	s.arming = a.Arming
	sec := func(p ...string) string { return filepath.Join(append([]string{x.secrets}, p...)...) }
	// The model trains while it is let: its weights change every three
	// seconds, written whole and put in place, and the sentinel seals each
	// state once it settles; beside that, what was restored as the first
	// generation of a turn, which does the move. A model that is still only
	// answers, and its server notes, beside it, each time it was started and
	// each time it was stopped.
	weights := filepath.Join(s.model, "adapter", "adapter_model.safetensors")
	train := "trap 'exit 0' TERM; i=0; while :; do i=$((i+1)); echo \"lora weights, epoch $i\" > " + weights + ".next && mv " + weights + ".next " +
		weights + "; sleep 3; done"
	s.runs = filepath.Join(dir, "runs")
	work, command := "train", train
	if r.still {
		work, command = "answer", "trap 'echo stopped >> "+s.runs+"; exit 0' TERM; echo started >> "+s.runs+"; while :; do sleep 1; done"
	}
	s.chains = filepath.Join(dir, "chains")
	s.cfg = x.destinationConfig(t, name, map[string]any{
		"source_authority": map[string]any{},
		"custody": map[string]any{"policy_path": r.policy, "operator_kid": "operator-1", "operator_public_key_path": x.operatorPEM,
			"insecure_simulated_custodians": true},
		"genome": map[string]any{
			"restore_dir": filepath.Join(dir, "restored"), "rescan_seconds": 1,
			"gate": map[string]any{"command": []string{r.door, "{genome}"}, "atol": 1e-3, "rtol": 1e-3, "required": true},
			"ring": map[string]any{
				"server": i, "sentinel_key": s.seed, "chains_dir": s.chains, "model_dir": s.model, "every_seconds": 1,
				work: map[string]any{"command": []string{"sh", "-c", command}},
				// The servers ask one another as the custodians ask them: under
				// the deployment's CA, with a client certificate of it.
				"transport": map[string]any{"tls": map[string]any{"enabled": true, "client_cert": sec("acp-compute", "tls", "client.crt"),
					"client_key": sec("acp-compute", "tls", "client.key"), "ca_bundle": sec("shared", "tls", "ca.crt")}},
				"sentinel": map[string]any{"interval_seconds": 1, "settle_seconds": 1, "ask_every_seconds": 1, "tripwires": []string{s.canary},
					"arming": filepath.Join(armed, "arming.json"), "custodian_ca": r.machines.wordCAs},
			},
		},
	})
	out, err := exec.Command(bins.bootstrap, "identity", "-config", s.cfg, "-fleet").Output()
	if err != nil {
		t.Fatalf("%s: acp-bootstrap identity -fleet: %v", name, err)
	}
	s.identity = filepath.Join(dir, "identity.json")
	if err := os.WriteFile(s.identity, out, 0o644); err != nil {
		t.Fatal(err)
	}
	s.sentinel = s.readIdentity(t).Sentinel
	raw, err := os.ReadFile(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		HTTP struct {
			ListenAddress string `json:"listen_address"`
		} `json:"http"`
		Health struct {
			ListenAddress string `json:"listen_address"`
		} `json:"health"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	s.endpoint, s.health = "https://"+c.HTTP.ListenAddress, "http://"+c.Health.ListenAddress
	return s
}

// readIdentity reads what the server printed of itself
// (`acp-bootstrap identity -fleet`).
func (s *fleetServer) readIdentity(t *testing.T) ringIdentity {
	t.Helper()
	raw, err := os.ReadFile(s.identity)
	if err != nil {
		t.Fatal(err)
	}
	var id ringIdentity
	if err := json.Unmarshal(raw, &id); err != nil || id.Sentinel == "" || id.MeasurementHex == "" {
		t.Fatalf("server %d's identity %s: %v", s.index, raw, err)
	}
	return id
}

// start runs the fleet server and waits until it says it is ready.
func (s *fleetServer) start(t *testing.T) {
	t.Helper()
	s.p = startProc(t, fmt.Sprintf("fleet-%d", s.index), bins.bootstrap, "-config", s.cfg)
	waitReady(t, s.p, s.health+"/readyz")
}

// startCustodian runs custodian i as a custodian of the ring, its report
// where the rig reads it.
func (r *ringRig) startCustodian(t *testing.T, i int) {
	t.Helper()
	c := r.custodians[i-1]
	r.reports[i] = filepath.Join(t.TempDir(), "report.json")
	r.running[i] = startProc(t, c.kid, bins.sagvd, "failover", "-config", c.cfg, "-policy", r.policy, "-poll", "200ms", "-report", r.reports[i])
}

// server is fleet server i.
func (r *ringRig) server(i uint32) *fleetServer { return r.servers[i-1] }

// report reads what custodian i last reported; nil before it reported.
func (r *ringRig) report(t *testing.T, i int) *ringReport {
	t.Helper()
	raw, err := os.ReadFile(r.reports[i])
	if err != nil {
		return nil
	}
	var rep ringReport
	if json.Unmarshal(raw, &rep) != nil {
		return nil
	}
	return &rep
}

// chain is the name of the chain fleet server s's sentinel seals in turn,
// wherever a copy of it is kept.
func (r *ringRig) chain(s uint32, turn uint64) string {
	return fmt.Sprintf("%s-p%d-t%d", r.server(s).sentinel, r.began, turn)
}

// outbox is fleet server s's own outbox of turn: where its sentinel seals
// when it is the primary of that turn.
func (r *ringRig) outbox(s uint32, turn uint64) string {
	return filepath.Join(r.server(s).chains, r.chain(s, turn))
}

// waitHeld waits until every custodian holds its share of a generation the
// primary of turn sealed in it, as that sentinel's heartbeat says — the
// public record of what each custodian's word said it holds; a custodian's
// log is the custodian's while it runs.
func (r *ringRig) waitHeld(t *testing.T, turn uint64, primary uint32) {
	t.Helper()
	waitFor(t, 60*time.Second, fmt.Sprintf("every custodian to hold its share of turn %d on fleet server %d", turn, primary), func() bool {
		r.alive(t)
		h, ok := heartbeatIn(t, r.outbox(primary, turn))
		if !ok || h.Custody == nil || h.Custody.PolicySerial != r.serial || len(h.Custody.Holders) != len(r.custodians) {
			return false
		}
		for _, holder := range h.Custody.Holders {
			if holder.Held == nil {
				return false
			}
		}
		return true
	})
}

// said reports whether custodian i's daemon said msg, as its JSON log on
// stderr has it, in a line every one of with accepts.
func (r *ringRig) said(i int, msg string, with ...func(line map[string]any) bool) bool {
	return len(r.saidAt(i, msg, with...)) > 0
}

// says is said of a line that has to be there: it is waited for (lineTime).
func (r *ringRig) says(i int, msg string, with ...func(line map[string]any) bool) bool {
	return comesTrue(lineTime, func() bool { return r.said(i, msg, with...) })
}

// saidAt is when custodian i's daemon said msg, each time it did, in the
// lines every one of with accepts (said).
func (r *ringRig) saidAt(i int, msg string, with ...func(line map[string]any) bool) []time.Time {
	var at []time.Time
	for _, raw := range strings.Split(r.running[i].log.String(), "\n") {
		var line map[string]any
		if !strings.HasPrefix(raw, "{\"time\"") || json.Unmarshal([]byte(raw), &line) != nil || line["msg"] != msg {
			continue
		}
		if slices.ContainsFunc(with, func(w func(map[string]any) bool) bool { return !w(line) }) {
			continue
		}
		if when, err := time.Parse(time.RFC3339Nano, fmt.Sprint(line["time"])); err == nil {
			at = append(at, when)
		}
	}
	return at
}

// field accepts a line whose field of that name is the number n.
func field(name string, n uint64) func(line map[string]any) bool {
	return func(line map[string]any) bool {
		got, ok := line[name].(float64)
		return ok && uint64(got) == n
	}
}

// because accepts a line whose reason says why.
func because(why string) func(line map[string]any) bool {
	return func(line map[string]any) bool { return strings.Contains(fmt.Sprint(line["reason"]), why) }
}

// alive fails the test when a custodian or a server of the rig has exited.
func (r *ringRig) alive(t *testing.T) {
	t.Helper()
	for i, p := range r.running {
		select {
		case <-p.exited:
			t.Fatalf("custodian %d exited\n%s", i, p.log.String())
		default:
		}
	}
	for _, s := range r.servers {
		if s.p == nil || s.gone {
			continue
		}
		select {
		case <-s.p.exited:
			t.Fatalf("fleet server %d exited\n%s", s.index, s.p.log.String())
		default:
		}
	}
}

// moved waits until every custodian's report has the move of turn done
// from fleet server from, each to the same server, and returns that server:
// the primary of the turn after.
func (r *ringRig) moved(t *testing.T, turn uint64, from uint32, within time.Duration) uint32 {
	t.Helper()
	to := map[int]uint32{}
	waitFor(t, within, fmt.Sprintf("every custodian to record the move of turn %d", turn), func() bool {
		r.alive(t)
		for i := 1; i <= len(r.custodians); i++ {
			rep := r.report(t, i)
			if rep == nil || rep.Ring == nil || rep.Ring.Turn <= turn {
				return false
			}
			at := slices.IndexFunc(rep.Ring.Moves, func(m ringMove) bool { return m.Turn == turn })
			if at < 0 {
				return false
			}
			m := rep.Ring.Moves[at]
			if m.From != from {
				t.Fatalf("custodian %d has the move of turn %d from fleet server %d; it was the primary of fleet server %d", i, turn, m.From, from)
			}
			to[i] = m.To
		}
		return true
	})
	for i := 2; i <= len(r.custodians); i++ {
		if to[i] != to[1] {
			t.Fatalf("the custodians recorded the move of turn %d to different servers: %v", turn, to)
		}
	}
	return to[1]
}

// followed are the moments custodian i found the move of turn made by the
// others, having released nothing itself, and went on with them (ADR 0044,
// decision 5).
func (r *ringRig) followed(i int, turn uint64) []time.Time {
	return r.saidAt(i, "this custodian released nothing of the generation restored, and follows the others: the standby continues the chain", field("turn", turn))
}

// destroyed has fleet server s gone as a machine that is destroyed is: its
// daemon stands where it is (SIGSTOP), and says nothing more — its sentinel
// falls silent, and its statement grows old on every board. Stopped with
// SIGTERM it would say that it stopped, and the custodians would stand by
// as the policy has them do for a sentinel that says so. The test lets it go
// at its end. Its model, which has to have started, does not run on: the guards
// that do not hear the hand kill it before a custodian decides anything (ADR
// 0045, decision 1).
func (r *ringRig) destroyed(t *testing.T, s uint32) {
	t.Helper()
	model := 0
	waitFor(t, 60*time.Second, fmt.Sprintf("the model of fleet server %d to start", s), func() bool {
		r.alive(t)
		model = r.model(s)
		return model != 0
	})
	r.server(s).p.hold(t)
	held := time.Now()
	r.server(s).gone = true
	r.modelEnds(t, s, model)
	for i := 1; i <= len(r.custodians); i++ {
		for _, at := range r.saidAt(i, "failover decided") {
			if at.After(held) {
				t.Errorf("custodian %d decided a move %s after fleet server %d fell silent, and its model still ran", i, at.Sub(held), s)
			}
		}
	}
}

// model is the process of the model fleet server s's daemon started last, by
// its log; 0 when it started none.
func (r *ringRig) model(s uint32) int {
	pid := 0
	for _, raw := range strings.Split(r.server(s).p.log.String(), "\n") {
		var line struct {
			Msg string `json:"msg"`
			PID int    `json:"pid"`
		}
		if strings.HasPrefix(raw, "{\"time\"") && json.Unmarshal([]byte(raw), &line) == nil && line.Msg == "a process of the model starts" {
			pid = line.PID
		}
	}
	return pid
}

// modelEnds waits until nothing is left of the model's process pid of fleet
// server s, nor of what it started.
func (r *ringRig) modelEnds(t *testing.T, s uint32, pid int) {
	t.Helper()
	waitFor(t, 10*time.Second, fmt.Sprintf("the model of fleet server %d, process %d, to be gone with its daemon", s, pid), func() bool {
		return pid == 0 || errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH)
	})
}

// holdGate has the door of every server of the rig wait: a restore stands
// at its gate until the function returned is called.
func (r *ringRig) holdGate(t *testing.T) (letGo func()) {
	t.Helper()
	hold := filepath.Join(r.x.dir, "gate.hold")
	if err := os.WriteFile(hold, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	door := "#!/bin/sh\ncat >/dev/null\nwhile [ -e " + hold + " ]; do sleep 0.1; done\ncat " + filepath.Join(r.x.dir, "right.json") + "\n"
	if err := os.WriteFile(r.door, []byte(door), 0o755); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(hold); err != nil {
			t.Fatal(err)
		}
	}
}

// breakFirstGate has the gate of one server of the rig unable to run: the
// one whose restore comes to its gate first, and from then on. It returns
// what says which server that is, 0 while none has come to it.
func (r *ringRig) breakFirstGate(t *testing.T) (broken func() uint32) {
	t.Helper()
	first := filepath.Join(r.x.dir, "gate.first")
	// The first to name itself is the one: a name is put in place whole, and
	// where there is one already, none is.
	door := "#!/bin/sh\ncat >/dev/null\nserver=${1%%/restored/*}\n" +
		"echo \"$server\" > " + first + ".$$ && ln " + first + ".$$ " + first + " 2>/dev/null\nrm -f " + first + ".$$\n" +
		"[ \"$(cat " + first + ")\" = \"$server\" ] && exit 7\ncat " + filepath.Join(r.x.dir, "right.json") + "\n"
	if err := os.WriteFile(r.door, []byte(door), 0o755); err != nil {
		t.Fatal(err)
	}
	return func() uint32 {
		raw, err := os.ReadFile(first)
		if err != nil {
			return 0
		}
		for _, s := range r.servers {
			if strings.HasSuffix(strings.TrimSpace(string(raw)), filepath.Dir(s.chains)) {
				return s.index
			}
		}
		t.Fatalf("the gate that cannot run is of no server of the rig: %s", raw)
		return 0
	}
}

// decidedIn waits until every custodian has decided to move the genome in
// turn.
func (r *ringRig) decidedIn(t *testing.T, turn uint64) {
	t.Helper()
	for i := 1; i <= len(r.custodians); i++ {
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to decide the move of turn %d", i, turn), func() bool {
			r.alive(t)
			return r.said(i, "failover decided", field("turn", turn))
		})
	}
}

// releasedIn waits until every custodian has released its share under its
// decision of turn.
func (r *ringRig) releasedIn(t *testing.T, turn uint64) {
	t.Helper()
	for i := 1; i <= len(r.custodians); i++ {
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to release its share of turn %d", i, turn), func() bool {
			r.alive(t)
			return r.said(i, "this custodian's share released to the standby", field("turn", turn))
		})
	}
}

// decidedAnew holds every custodian to when it decided the move of turn
// again, after the operator's stop closed the decision it had released its
// share under, and was lifted at that time (ADR 0044, decision 5; ADR 0045,
// decision 7): not before the life of the decision closed had run out,
// which bound it — the policy's thirty seconds —, and within a few looks of
// the end of it; the alarm, which stood all the while, declined once under
// the stop and once after the lift at the most.
func (r *ringRig) decidedAnew(t *testing.T, turn uint64, lifted time.Time) {
	t.Helper()
	const life = 30 * time.Second
	for i := 1; i <= len(r.custodians); i++ {
		at := r.saidAt(i, "failover decided", field("turn", turn))
		if len(at) != 2 {
			t.Errorf("custodian %d decided the move of turn %d %d times, at %v; the stop closed one decision", i, turn, len(at), at)
			continue
		}
		may := at[0].Add(life)
		if lifted.After(may) {
			may = lifted
		}
		if late := at[1].Sub(may); at[1].Sub(at[0]) < life-time.Second || late > 5*time.Second {
			t.Errorf("custodian %d decided the move of turn %d again %s after its first decision, and %s after it might", i, turn, at[1].Sub(at[0]), late)
		}
		stop := len(r.saidAt(i, "failover declined", field("turn", turn), because("the operator's stop list serial 2 is in force")))
		bound := len(r.saidAt(i, "failover declined", field("turn", turn), because("may be held by fleet server")))
		all := len(r.saidAt(i, "failover declined", field("turn", turn)))
		if stop != 1 || bound > 1 || all != stop+bound {
			t.Errorf("custodian %d declined the alarm of turn %d %d times: %d under the stop, %d while the decision closed bound it", i, turn, all, stop, bound)
		}
		t.Logf("custodian %d decided the move of turn %d again %s after its first decision, whose life is %s", i, turn, at[1].Sub(at[0]).Round(time.Millisecond), life)
	}
}

// closedUnder waits until every custodian has closed its decision of turn,
// the operator's stop list of that serial coming in the middle of the move.
func (r *ringRig) closedUnder(t *testing.T, turn, serial uint64) {
	t.Helper()
	for i := 1; i <= len(r.custodians); i++ {
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to close its decision of turn %d under the stop of serial %d", i, turn, serial), func() bool {
			r.alive(t)
			return r.said(i, "the operator's stop came in the middle of the move: the decision is closed as not completed, and the turn is still to be moved",
				field("turn", turn), field("stop_serial", serial))
		})
	}
}

// standsFor holds that the ring stands in turn for as long as d: no
// custodian records its move, nor reports the ring in a later turn. What
// else a test looks at meanwhile, it does in looks.
func (r *ringRig) standsFor(t *testing.T, turn uint64, d time.Duration, looks ...func()) {
	t.Helper()
	for until := time.Now().Add(d); time.Now().Before(until); time.Sleep(500 * time.Millisecond) {
		r.alive(t)
		for _, look := range looks {
			look()
		}
		for i := 1; i <= len(r.custodians); i++ {
			if r.said(i, "the move of the turn is done: the server went on, and the ring is in the turn after", field("turn", turn)) {
				t.Fatalf("custodian %d recorded the move of turn %d, and the ring was to stand in it", i, turn)
			}
			if rep := r.report(t, i); rep != nil && rep.Ring != nil && rep.Ring.Turn > turn {
				t.Fatalf("custodian %d reports the ring in turn %d, and it was to stand in turn %d", i, rep.Ring.Turn, turn)
			}
		}
	}
}

// waitWhole waits until every server of the fleet the rig has not
// destroyed, but the primary of turn, holds a generation the primary sealed
// in it whole — the bundle in its copy of the chain, which a copy keeps
// under its name only once all of it came and is the record's: a move of
// the turn has somewhere to go, as the board of a custodian counts it.
func (r *ringRig) waitWhole(t *testing.T, turn uint64, primary uint32) {
	t.Helper()
	chain := r.chain(primary, turn)
	for _, s := range r.servers {
		if s.index == primary || s.gone || s.p == nil {
			continue
		}
		waitFor(t, 60*time.Second, fmt.Sprintf("fleet server %d to hold a generation of turn %d whole", s.index, turn), func() bool {
			r.alive(t)
			bundles, err := filepath.Glob(filepath.Join(s.chains, chain, "gen-*.genome"))
			return err == nil && len(bundles) > 0
		})
	}
}

// Three moves in a row, on built programs, with no one between them, and
// the operator's stop in the middle of the third (stage 4 of the plan, §6
// and §7: the kit's ring): the turn's primary is destroyed, its sentinel
// falls silent, the custodians decide, each chooses a server by its board,
// releases its share there and confirms the restore; the server's sentinel
// goes on under their words of the turn after, and the custodians record
// the move. Three times, each on the primary the move before made: on four
// servers, so that a server stands to go to each time. In the third, while
// the restore stands at its gate, the operator stops everything: every
// custodian closes its decision under the stop, and nothing moves — the
// restore let through meanwhile included —; after the lift the trigger,
// which stands, is decided anew as the life of the decision closed runs out,
// and the move is done.
func TestLiveRing_ThreeMovesInARowAndTheStopInTheThird(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4})
	r.waitHeld(t, 0, 1)
	from := uint32(1)
	for turn := uint64(0); turn < 3; turn++ {
		r.waitWhole(t, turn, from)
		third := turn == 2
		var letGo func()
		if third {
			letGo = r.holdGate(t)
		}
		began := time.Now()
		var lifted time.Time
		r.destroyed(t, from)
		if third {
			r.decidedIn(t, turn)
			r.releasedIn(t, turn)
			r.x.issueStop(t, "2", "-all", "-reason", "the ring drill's stop in the middle of the third move")
			r.closedUnder(t, turn, 2)
			letGo()
			r.standsFor(t, turn, 15*time.Second)
			t.Logf("turn %d stood under the operator's stop: every custodian closed its decision under serial 2, and none recorded the move", turn)
			r.x.issueStop(t, "3", "-reason", "the ring drill's lift")
			lifted = time.Now()
		}
		to := r.moved(t, turn, from, 3*time.Minute)
		if to == from {
			t.Fatalf("the move of turn %d went to fleet server %d, its own primary", turn, to)
		}
		if third {
			r.decidedAnew(t, turn, lifted)
		}
		t.Logf("the move of turn %d: fleet server %d destroyed; every custodian recorded the move to fleet server %d %s later", turn, from, to, time.Since(began).Round(time.Second))
		r.waitHeld(t, turn+1, to)
		from = to
	}
	for i := 1; i <= len(r.custodians); i++ {
		if rep := r.report(t, i); rep == nil || rep.Ring == nil || len(rep.Ring.Moves) != 3 || rep.Ring.Turn != 3 {
			t.Errorf("custodian %d's report has the ring %+v; three moves were made", i, rep)
		}
	}
}

// reconfigured writes fleet server s's configuration again under name, as
// edit has it: what a stranger is started with.
func (r *ringRig) reconfigured(t *testing.T, s *fleetServer, name string, edit func(cfg map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	edit(cfg)
	return writeJSON(t, name+".json", cfg)
}

// A machine the policy does not pin for a server of the fleet is that
// server nowhere (ADR 0044, decision 3). An acp-bootstrap on another chip,
// given fleet server 2's configuration, refuses to start as it; and the
// machine of fleet server 3 answering at server 2's address — a stranger
// at an address of the list — is given no place on any board: no
// custodian takes what it says there for server 2's, and the move of the
// turn goes to a server that is where the policy has it.
func TestLiveRing_AStrangerAtAnAddressOfTheList(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4, idle: []uint32{2}})
	two := r.server(2)
	foreign := r.reconfigured(t, two, "fleet-2-another-chip", func(cfg map[string]any) {
		seed := filepath.Join(t.TempDir(), "another_tee_seed")
		writeSecret(t, seed, randomBytes(t, 32))
		cfg["tee"].(map[string]any)["seed_path"] = seed
	})
	p := startProc(t, "fleet-2-another-chip", bins.bootstrap, "-config", foreign)
	select {
	case <-p.exited:
	case <-time.After(30 * time.Second):
		t.Fatalf("an acp-bootstrap on another chip serves as fleet server 2\n%s", p.log.String())
	}
	if !strings.Contains(p.log.String(), "this machine is not fleet server 2 as policy serial 1 pins it") {
		t.Fatalf("an acp-bootstrap on another chip, given fleet server 2's configuration:\n%s", p.log.String())
	}

	dir := t.TempDir()
	model := filepath.Join(dir, "model")
	if err := os.MkdirAll(model, 0o755); err != nil {
		t.Fatal(err)
	}
	health := loopback(t)
	stranger := r.reconfigured(t, r.server(3), "fleet-3-at-2", func(cfg map[string]any) {
		cfg["http"].(map[string]any)["listen_address"] = strings.TrimPrefix(two.endpoint, "https://")
		cfg["health"] = map[string]any{"listen_address": health}
		genome := cfg["genome"].(map[string]any)
		genome["restore_dir"] = filepath.Join(dir, "restored")
		ring := genome["ring"].(map[string]any)
		ring["chains_dir"], ring["model_dir"] = filepath.Join(dir, "chains"), model
	})
	at := startProc(t, "fleet-3-at-2", bins.bootstrap, "-config", stranger)
	waitReady(t, at, "http://"+health+"/readyz")

	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	r.destroyed(t, 1)
	to := r.moved(t, 0, 1, 3*time.Minute)
	if to == 2 {
		t.Fatal("the move of turn 0 went to fleet server 2's address, where fleet server 3's machine answers")
	}
	for i := 1; i <= len(r.custodians); i++ {
		if !r.says(i, "a fleet server gave this custodian no statement it takes", field("server", 2)) {
			t.Errorf("custodian %d did not say that it took no statement of fleet server 2", i)
		}
	}
	t.Logf("the move of turn 0 went to fleet server %d; fleet server 2's address answered with fleet server 3's machine, and no custodian took it", to)
}

// ringHeartbeat is what a test reads of a sentinel's heartbeat beside the
// holders: when it was said, the operator's stop list the sentinel stands
// under, and whether it halted, and why.
type ringHeartbeat struct {
	At         time.Time `json:"at"`
	StopSerial uint64    `json:"stop_serial"`
	Halt       *struct {
		Reason string `json:"reason"`
	} `json:"halt"`
}

// ringHeartbeatIn is the heartbeat the sentinel of the outbox last said;
// false before it said one.
func ringHeartbeatIn(t *testing.T, outbox string) (ringHeartbeat, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outbox, "heartbeat.json"))
	if err != nil {
		return ringHeartbeat{}, false
	}
	var h ringHeartbeat
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatalf("heartbeat: %v\n%s", err, raw)
	}
	return h, true
}

// A primary cut off from its custodians stops by itself before they give
// anything out (stage 4 of the plan, §6; ADR 0045, decision 5). The policy
// names the custodians and fleet server 1 at relays of the rig's, which the
// test cuts: server 1 hears no custodian, and no custodian hears it. Its
// sentinel, whose lease no word renews, halts; the custodians, who hear it
// no more, count its silence and decide, each after it halted; and the move
// goes to a server their boards choose, whose sentinel is given their words
// once their relays carry again.
func TestLiveRing_APrimaryCutOffFromItsCustodians(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4, relays: true})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	r.relays["fleet-1"].cutOff()
	for i := 1; i <= len(r.custodians); i++ {
		r.relays[r.custodians[i-1].kid].cutOff()
	}
	var haltedAt time.Time
	waitFor(t, 30*time.Second, "fleet server 1's sentinel to halt, its custodians not heard", func() bool {
		h, ok := ringHeartbeatIn(t, r.outbox(1, 0))
		if !ok || h.Halt == nil {
			return false
		}
		if h.Halt.Reason != "not_heard" {
			t.Fatalf("fleet server 1's sentinel halted for %q; its custodians were cut off from it", h.Halt.Reason)
		}
		haltedAt = h.At
		return true
	})
	r.decidedIn(t, 0)
	for i := 1; i <= len(r.custodians); i++ {
		r.relays[r.custodians[i-1].kid].join()
		for _, raw := range strings.Split(r.running[i].log.String(), "\n") {
			var line struct {
				Time time.Time `json:"time"`
				Msg  string    `json:"msg"`
			}
			if json.Unmarshal([]byte(raw), &line) == nil && line.Msg == "failover decided" && !line.Time.After(haltedAt) {
				t.Fatalf("custodian %d decided at %s, and fleet server 1's sentinel was still at work then (it halted by %s)", i, line.Time, haltedAt)
			}
		}
	}
	to := r.moved(t, 0, 1, 3*time.Minute)
	if to == 1 {
		t.Fatal("the move of turn 0 went to fleet server 1, its own primary")
	}
	t.Logf("fleet server 1, cut off, halted by %s; every custodian decided after it, and the move went to fleet server %d", haltedAt.Format(time.RFC3339), to)
}

// A custodian of the ring lost in the middle of the ring is replaced by a
// machine of the reserve, and the next move takes its key from the new
// set's shares (stage 4 of the plan, §6; ADR 0044, decision 9; ADR 0042,
// decision 8). Custodian 3 is killed in turn 0; custodians 1 and 2 hold it
// lost on its silence, and the replacement they open brings the machine of
// the reserve into place 3: the three say so in their words, under one
// re-dealing, and the sentinel of the turn deals to that set. Then the
// turn's primary is destroyed: the three decide — the machine of the
// reserve among them, in place 3 —, each releases its share of the new
// set, and the server their boards chose assembles the key from those
// shares and goes on.
func TestLiveRing_ACustodianReplacedByTheReserveMidRing(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4, reserve: 1, lostAfter: "10s"})
	r.waitHeld(t, 0, 1)
	r.running[3].kill()
	r.standsIn(3, 1)
	spare := r.custodians[2]
	r.replacedInto3(t)
	waitFor(t, 60*time.Second, "the sentinel of turn 0 to deal to the set the replacement left, each of it holding its share", func() bool {
		r.alive(t)
		h, ok := heartbeatIn(t, r.outbox(1, 0))
		if !ok || h.Custody == nil || h.Custody.InForce == "" || len(h.Custody.Holders) != 3 || h.Custody.Holders[2].Custodian != spare.kid {
			return false
		}
		for _, holder := range h.Custody.Holders {
			if holder.Held == nil {
				return false
			}
		}
		return true
	})
	r.waitWhole(t, 0, 1)
	r.destroyed(t, 1)
	to := r.moved(t, 0, 1, 3*time.Minute)
	if to == 1 {
		t.Fatal("the move of turn 0 went to fleet server 1, its own primary")
	}
	if !r.says(3, "this custodian's share released to the standby", field("turn", 0)) {
		t.Fatalf("the machine of the reserve, in place 3, released no share of the move of turn 0\n%s", r.running[3].log.String())
	}
	t.Logf("custodian 3 lost, the machine of the reserve came into place 3, and the move of turn 0 went to fleet server %d with its share", to)
}

// A round of a re-dealing that waits long for a member holds no word back
// (stage 4 of the plan, §14: the run of `replace` on servers). The policy
// holds a custodian lost after a minute, so the machines of a re-dealing
// wait ten seconds for each other's answers — more than twice the ring's
// lease of four. The machine of the reserve is held still, and custodian 3
// is killed: custodians 1 and 2 hold it lost, decide, and open its
// replacement into place 3, and each of their rounds waits its ten seconds
// for the machine of the reserve, which does not answer. All the while
// their words answer the heartbeats of turn 0's sentinel: it does not halt,
// and neither custodian's watch triggers. Then the machine of the reserve
// is let go, and the replacement stands for the three. As first built, a
// round held back the passes of the custodian's keeper, and its word with
// them: on servers, while a member of a re-dealing answered slowly, turn
// 0's sentinel halted, not heard, and the ring moved.
func TestLiveRing_ARoundThatWaitsHoldsNoWordBack(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4, reserve: 1, lostAfter: "60s"})
	r.waitHeld(t, 0, 1)
	goOn := r.spareRuns[0].hold(t)
	r.running[3].kill()
	r.standsIn(3, 1)
	for i := 1; i <= 2; i++ {
		waitFor(t, 3*time.Minute, fmt.Sprintf("custodian %d to open the replacement of custodian 3", i), func() bool {
			r.alive(t)
			return r.said(i, "the custodians decided a custodian lost: this custodian opens its replacement")
		})
	}
	// Three of the rounds' waits, and the ring's lease many times over.
	for end := time.Now().Add(35 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		r.alive(t)
		if h, ok := ringHeartbeatIn(t, r.outbox(1, 0)); ok && h.Halt != nil {
			t.Fatalf("fleet server 1's sentinel halted (%s) while the rounds of the replacement waited for the machine of the reserve", h.Halt.Reason)
		}
		for i := 1; i <= 2; i++ {
			if r.said(i, "failover triggered") {
				t.Fatalf("custodian %d's watch triggered while the rounds of the replacement waited for the machine of the reserve\n%s", i, r.running[i].log.String())
			}
		}
	}
	goOn()
	r.replacedInto3(t)
	t.Logf("the rounds of the replacement waited for the machine of the reserve, held still, and fleet server 1's sentinel heard its custodians all the while; let go, the machine came into place 3")
}

// A custodian that hangs holds up nothing on the primary (ADR 0045,
// decision 5): its machine takes connections and answers none. Server 1's
// sentinel waits ten seconds for its word each time it asks for it, under a
// lease of four, and asks the two others beside it: their words come all the
// while, and it does not halt. The operator's stop and its lift, which those
// two bring, reach the model meanwhile. As first built, the sentinel asked
// its custodians one after another, and halted, not heard, with two of the
// three there.
func TestLiveRing_ACustodianThatHangsHoldsUpNothing(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 3})
	r.waitHeld(t, 0, 1)
	goOn := r.running[3].hold(t)
	for end := time.Now().Add(25 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		r.alive(t)
		if h, ok := ringHeartbeatIn(t, r.outbox(1, 0)); ok && h.Halt != nil {
			t.Fatalf("fleet server 1's sentinel halted (%s) with two of its three custodians there", h.Halt.Reason)
		}
	}
	reaches := func(what, msg string) time.Duration {
		t.Helper()
		pressed := time.Now()
		waitFor(t, 8*time.Second, what, func() bool { r.alive(t); return r.serverSaid(1, msg) })
		return time.Since(pressed).Round(100 * time.Millisecond)
	}
	r.x.issueStop(t, "2", "-all", "-reason", "the ring drill's stop, a custodian hanging")
	stop := reaches("the stop to reach the model", "the model stops: each process is asked, and killed after the grace")
	r.x.issueStop(t, "3", "-reason", "the ring drill's lift, a custodian hanging")
	lift := reaches("the lift to reach the model", "the model starts again: the sentinel goes on, and holds the custodians' words")
	goOn()
	t.Logf("custodian 3 held still for 25 s and on, and fleet server 1's sentinel heard the two others all the while; the stop reached the model %s after it was issued, the lift after %s", stop, lift)
}

// replacedInto3 waits for a replacement to stand for the machine of the
// reserve the rig reads in place 3 and for the two custodians that stayed:
// each names, in its word, its place and one re-dealing, the same for the
// three.
func (r *ringRig) replacedInto3(t *testing.T) {
	t.Helper()
	waitFor(t, 3*time.Minute, "the replacement to stand for the machine of the reserve in place 3 and the two that stayed", func() bool {
		r.alive(t)
		inForce := ""
		for k, c := range r.custodians {
			w, ok := wordOf(c)
			if !ok || w.Custodian != c.kid || w.Index != uint32(k+1) || w.InForce == "" || (inForce != "" && w.InForce != inForce) {
				return false
			}
			inForce = w.InForce
		}
		return true
	})
}

// serverSaid reports whether fleet server s said msg, as its JSON log has
// it.
func (r *ringRig) serverSaid(s uint32, msg string) bool {
	return strings.Contains(r.server(s).p.log.String(), `"msg":"`+msg+`"`)
}

// The shares of a move split between two servers and come together on one
// (stage 4 of the plan, §6; ADR 0044, decision 5: a share released twice),
// on the built programs, where two shares give the key. With custodians 2
// and 3 held still, and fleet servers 2 and 4 too, the primary is
// destroyed: custodian 1 decides alone and releases its share to fleet
// server 3, the one server that answers it now. Then fleet server 3 is held
// still in its turn, and custodian 2 and fleet server 2 let go: custodian 2
// decides and releases its share to fleet server 2, the one that answers
// it now. One share is on each of two servers, and neither can assemble
// the key. Fleet servers 3 and 4 are let go: custodian 1 sees the turn
// coming together on fleet server 2, lower in index, which holds custodian
// 2's share; it asks fleet server 3 to give its share up and, on fleet
// server 3's statement that it did, closes its decision and takes it anew
// to fleet server 2. The key comes together there from the two shares —
// custodian 3 still held still —, and fleet server 2 goes on; fleet server
// 3 restored nothing. Custodian 3, let go after, follows the move.
func TestLiveRing_SharesSplitAndComeTogether(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	goOn2, goOn3 := r.running[2].hold(t), r.running[3].hold(t)
	server2, server4 := r.server(2).p.hold(t), r.server(4).p.hold(t)
	r.destroyed(t, 1)
	released := func(i int) {
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to release its share of turn 0", i), func() bool {
			r.alive(t)
			return r.said(i, "this custodian's share released to the standby", field("turn", 0))
		})
	}
	released(1)
	server3 := r.server(3).p.hold(t)
	server2()
	goOn2()
	released(2)
	server3()
	server4()
	waitFor(t, 60*time.Second, "custodian 1 to take its decision anew to fleet server 2, fleet server 3 having given its share up", func() bool {
		r.alive(t)
		return r.said(1, "the failover is decided anew within its turn: the turn comes together on another server", field("from_server", 3), field("to_server", 2))
	})
	for _, i := range []int{1, 2} {
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to see the move of turn 0 under way on fleet server 2", i), func() bool {
			r.alive(t)
			return r.said(i, "the move of the turn is under way: this custodian gives the server it went to its word for the turn after, and waits for it to go on",
				field("turn", 0), field("server", 2))
		})
	}
	goOn3()
	if to := r.moved(t, 0, 1, 3*time.Minute); to != 2 {
		t.Fatalf("the move of turn 0 went to fleet server %d; the shares came together on fleet server 2", to)
	}
	if on2, on3 := r.server(2).p.says(`"msg":"genome restored"`), r.serverSaid(3, "genome restored"); !on2 || on3 {
		t.Fatalf("the genome restored on fleet server 2: %t, on fleet server 3: %t; the shares came together on fleet server 2 only", on2, on3)
	}
	t.Logf("custodian 1's share went to fleet server 3 and custodian 2's to fleet server 2; fleet server 3 gave its share up, and the move of turn 0 came together on fleet server 2")
}

// newestSealed is the newest generation dir holds whole — an outbox of a
// turn, or a server's copy of one — and when it was sealed, as the record
// beside its bundle says.
func newestSealed(t *testing.T, dir string) (time.Time, bool) {
	t.Helper()
	bundles, err := filepath.Glob(filepath.Join(dir, "gen-*.genome"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(bundles)
	for i := len(bundles) - 1; i >= 0; i-- {
		raw, err := os.ReadFile(strings.TrimSuffix(bundles[i], ".genome") + ".seal.json")
		var rec struct {
			SealedAt time.Time `json:"sealed_at"`
		}
		if err == nil && json.Unmarshal(raw, &rec) == nil && !rec.SealedAt.IsZero() {
			return rec.SealedAt, true
		}
	}
	return time.Time{}, false
}

// sealedAt is when the generation of the outbox was sealed, as its record
// says; false while there is no record of it.
func sealedAt(t *testing.T, outbox string, generation uint64) (time.Time, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outbox, fmt.Sprintf("gen-%06d.seal.json", generation)))
	var rec struct {
		SealedAt time.Time `json:"sealed_at"`
	}
	if err != nil || json.Unmarshal(raw, &rec) != nil || rec.SealedAt.IsZero() {
		return time.Time{}, false
	}
	return rec.SealedAt, true
}

// ringChoice is what a custodian's decision says it chose by (the choice's
// record in FAILOVER_DECIDED): the server, and each server of its order.
type ringChoice struct {
	Turn   uint64 `json:"turn"`
	Chosen struct {
		Server  uint32             `json:"server"`
		Servers []ringChoiceServer `json:"servers"`
	} `json:"chosen"`
}

// ringChoiceServer is a server of a custodian's order as its decision names
// it: the filter that left it out, and why.
type ringChoiceServer struct {
	Server uint32 `json:"server"`
	Failed string `json:"failed"`
	Why    string `json:"why"`
}

// ringClosing is what a custodian's log says of a decision that came to
// nothing (FAILOVER_NOT_COMPLETED): what the move came to on the server it
// went to, and that server's statement that it gave the share up.
type ringClosing struct {
	Reason      string `json:"reason"`
	ServerFault string `json:"server_fault"`
	GaveUp      *struct {
		Server uint32 `json:"server"`
	} `json:"gave_up"`
}

// choicesIn are custodian i's decisions of turn, as its log has them: read
// once the custodians are stopped, when the log is where they left it.
func (r *ringRig) choicesIn(t *testing.T, i int, turn uint64) []ringChoice {
	t.Helper()
	var choices []ringChoice
	for _, e := range r.custodians[i-1].auditEvents(t) {
		var c ringChoice
		if e.Kind != "FAILOVER_DECIDED" {
			continue
		}
		if err := json.Unmarshal(e.Payload, &c); err != nil {
			t.Fatalf("custodian %d: FAILOVER_DECIDED %s: %v", i, e.Payload, err)
		}
		if c.Turn == turn {
			choices = append(choices, c)
		}
	}
	return choices
}

// A server whose copy is behind is not chosen, and every custodian's
// decision says why (stage 4 of the plan, §7: the best by the board, and
// `stale`; ADR 0044, decision 4). Under a rule whose copy may be ten
// seconds behind, fleet server 2 — the first of the list after the primary
// — keeps nothing more of the primary's chain: its copy of it can be
// written no more, as a disk that takes nothing. Once every custodian holds
// its share of a generation sealed more than that after the newest fleet
// server 2 holds whole, the primary is destroyed: every custodian's board holds fleet
// server 2 to the rule and leaves it out, and the move goes to another
// server. Each custodian's decision of the move, on its log, names fleet
// server 2 left out by its copy.
func TestLiveRing_AServerWhoseCopyIsBehindIsNotChosen(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4, lag: "10s"})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	copyOf := filepath.Join(r.server(2).chains, filepath.Base(r.outbox(1, 0)))
	if err := os.Chmod(copyOf, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(copyOf, 0o700) })
	held, ok := newestSealed(t, copyOf)
	if !ok {
		t.Fatal("fleet server 2 holds no generation of turn 0 whole")
	}
	// A custodian holds fleet server 2 to the rule by the newest record it
	// holds itself: once each holds its share of a generation sealed more
	// than the lag after the newest server 2 holds whole, as server 1's
	// heartbeat says, every board leaves server 2 out.
	waitFor(t, 90*time.Second, "every custodian to hold its share of a generation sealed more than the lag after the newest fleet server 2 holds whole", func() bool {
		r.alive(t)
		h, ok := heartbeatIn(t, r.outbox(1, 0))
		if !ok || h.Custody == nil || h.Custody.PolicySerial != r.serial || len(h.Custody.Holders) != len(r.custodians) {
			return false
		}
		for _, holder := range h.Custody.Holders {
			if holder.Held == nil {
				return false
			}
			sealed, ok := sealedAt(t, r.outbox(1, 0), *holder.Held)
			if !ok || sealed.Sub(held) <= 12*time.Second {
				return false
			}
		}
		return true
	})
	r.destroyed(t, 1)
	to := r.moved(t, 0, 1, 3*time.Minute)
	if to == 2 {
		t.Fatal("the move of turn 0 went to fleet server 2, whose copy is behind")
	}
	for i := 1; i <= len(r.custodians); i++ {
		r.running[i].stop()
	}
	decided := 0
	for i := 1; i <= len(r.custodians); i++ {
		choices := r.choicesIn(t, i, 0)
		switch {
		case len(choices) > 0:
			decided++
		case len(r.followed(i, 0)) == 0:
			t.Fatalf("custodian %d decided nothing in turn 0, and follows nobody", i)
		}
		for _, c := range choices {
			at := slices.IndexFunc(c.Chosen.Servers, func(s ringChoiceServer) bool { return s.Server == 2 })
			if at < 0 || c.Chosen.Servers[at].Failed != "copy" || c.Chosen.Server == 2 {
				t.Fatalf("custodian %d's decision of turn 0 chose by %+v; fleet server 2's copy is behind", i, c.Chosen)
			}
		}
	}
	if decided < 2 {
		t.Fatalf("%d custodians decided the move of turn 0; it takes two", decided)
	}
	t.Logf("fleet server 2's copy fell behind; each of the %d custodians that decided left it out by its copy, and the move of turn 0 went to fleet server %d", decided, to)
}

// An alarm with no server for the move to go to waits for one (ADR 0044,
// decision 5). The two servers beside the primary answer nothing more, and
// the primary is lost: every custodian declines the alarm on its record,
// with the filter each server did not pass, and says no more of it while
// nothing changes. Once one of the two answers again and passes the
// filters, the alarm, which stands, is decided and the move goes there,
// with no one between. That server may bring a custodian a later heartbeat
// of the lost primary's than the one it holds: the custodian counts the
// silence anew from then (decision 7), and follows the others where they
// have made the move meanwhile.
func TestLiveRing_AnAlarmWithNoServerToGoToWaitsForOne(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 3})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	r.server(2).p.hold(t)
	letGo := r.server(3).p.hold(t)
	r.destroyed(t, 1)
	const declined, nowhere = "failover declined", "no server of the fleet for the move of turn 0 to go to"
	for i := 1; i <= len(r.custodians); i++ {
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to decline the alarm of turn 0", i), func() bool {
			r.alive(t)
			return r.said(i, declined, field("turn", 0), because(nowhere))
		})
	}
	// As long as several heartbeat timeouts, and a round of every board
	// every two seconds.
	r.standsFor(t, 0, 25*time.Second)
	for i := 1; i <= len(r.custodians); i++ {
		if at := r.saidAt(i, declined); len(at) != 1 || r.said(i, "failover decided") {
			t.Fatalf("custodian %d, with no server for the move to go to, declined the alarm %d times, at %v\n%s", i, len(at), at, r.running[i].log.String())
		}
	}
	letGo()
	back := time.Now()
	if to := r.moved(t, 0, 1, 3*time.Minute); to != 3 {
		t.Fatalf("the move of turn 0 went to fleet server %d; fleet server 3 alone answers", to)
	}
	decided := map[int]bool{}
	for i := 1; i <= len(r.custodians); i++ {
		at, follows := r.saidAt(i, "failover decided", field("turn", 0)), r.followed(i, 0)
		anew := r.saidAt(i, "failover watch", func(line map[string]any) bool { return line["state"] == "watching" })
		switch {
		case len(at) > 0 && at[0].Sub(back) <= 15*time.Second:
			decided[i] = true
			t.Logf("custodian %d decided %s after fleet server 3 answered again", i, at[0].Sub(back).Round(time.Millisecond))
		case len(at) == 0 && len(follows) == 1 && slices.ContainsFunc(anew, func(when time.Time) bool { return when.After(back) && when.Before(follows[0]) }):
			t.Logf("custodian %d counted the silence anew once fleet server 3 answered again, and follows the others", i)
		default:
			t.Errorf("fleet server 3 answered again at %s; custodian %d decided at %v, watches the primary again from %v, and follows the others from %v", back, i, at, anew, follows)
		}
		r.running[i].stop()
	}
	if len(decided) < 2 {
		t.Fatalf("%d custodians decided the move of turn 0; it takes two", len(decided))
	}
	for i := 1; i <= len(r.custodians); i++ {
		choices := r.choicesIn(t, i, 0)
		if len(choices) == 0 || decided[i] != (len(choices) > 1) {
			t.Fatalf("custodian %d has %d decisions of turn 0 on its log: %+v", i, len(choices), choices)
		}
		for _, s := range choices[0].Chosen.Servers {
			if want := map[uint32]string{1: "primary", 2: "statement", 3: "statement"}[s.Server]; choices[0].Chosen.Server != 0 || s.Failed != want {
				t.Errorf("custodian %d declined the alarm by %+v", i, choices[0].Chosen)
			}
		}
		if last := choices[len(choices)-1].Chosen.Server; decided[i] && last != 3 {
			t.Errorf("custodian %d's last decision of turn 0 went to fleet server %d", i, last)
		}
	}
}

// A move that comes to nothing on its server goes to another at once (ADR
// 0044, decision 5). The gate of the server the turn goes to first cannot
// run: the restore there fails, and its TEE signs that it did. The third
// custodian is gone all the while, as a machine is that answers nobody. The
// two others close their decisions on what the server signed, each once the
// server has given its share up, and decide anew at once: they wait neither
// for a decision's life to run out nor for an answer of the custodian that
// is gone. The move goes to another server, whose gate runs, the first left
// out by what the move came to there; and the third custodian, once it is
// back, follows the two.
func TestLiveRing_AMoveThatComesToNothingGoesToAnotherServer(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	broken := r.breakFirstGate(t)
	letGo := r.running[3].hold(t)
	r.destroyed(t, 1)
	const left = "the move came to nothing on the server it went to: the decision is closed, and the turn is decided anew"
	for i := 1; i <= 2; i++ {
		waitFor(t, 90*time.Second, fmt.Sprintf("custodian %d to decide the move of turn 0 anew", i), func() bool {
			r.alive(t)
			return len(r.saidAt(i, "failover decided", field("turn", 0))) == 2
		})
		decided, closed := r.saidAt(i, "failover decided", field("turn", 0)), r.saidAt(i, left, field("turn", 0), field("server", uint64(broken())))
		if len(closed) != 1 {
			t.Fatalf("custodian %d left fleet server %d %d times\n%s", i, broken(), len(closed), r.running[i].log.String())
		}
		if anew := decided[1].Sub(closed[0]); anew < 0 || anew > 5*time.Second || decided[1].Sub(decided[0]) > 20*time.Second {
			t.Errorf("custodian %d decided at %s, closed that decision at %s, and decided anew at %s", i, decided[0], closed[0], decided[1])
		} else {
			t.Logf("custodian %d left the server %s after its decision, and decided anew %s after that", i, closed[0].Sub(decided[0]).Round(time.Millisecond), anew.Round(time.Millisecond))
		}
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to record the move of turn 0", i), func() bool {
			r.alive(t)
			rep := r.report(t, i)
			return rep != nil && rep.Ring != nil && rep.Ring.Turn == 1
		})
	}
	letGo()
	to := r.moved(t, 0, 1, 3*time.Minute)
	if to == 1 || to == broken() {
		t.Fatalf("the move of turn 0 went to fleet server %d; the gate of fleet server %d cannot run", to, broken())
	}
	for i := 1; i <= len(r.custodians); i++ {
		r.running[i].stop()
	}
	for i := 1; i <= 2; i++ {
		var closings []ringClosing
		for _, e := range r.custodians[i-1].auditEvents(t) {
			if e.Kind != "FAILOVER_NOT_COMPLETED" {
				continue
			}
			var c ringClosing
			if err := json.Unmarshal(e.Payload, &c); err != nil {
				t.Fatalf("custodian %d: FAILOVER_NOT_COMPLETED %s: %v", i, e.Payload, err)
			}
			closings = append(closings, c)
		}
		if len(closings) != 1 || closings[0].ServerFault != "restore_failed" || closings[0].GaveUp == nil || closings[0].GaveUp.Server != broken() {
			t.Fatalf("custodian %d closed its decisions of turn 0 so: %+v", i, closings)
		}
		choices := r.choicesIn(t, i, 0)
		if len(choices) != 2 || choices[0].Chosen.Server != broken() || choices[1].Chosen.Server != to {
			t.Fatalf("custodian %d's decisions of turn 0: %+v", i, choices)
		}
		if at := slices.IndexFunc(choices[1].Chosen.Servers, func(s ringChoiceServer) bool { return s.Server == broken() }); at < 0 || choices[1].Chosen.Servers[at].Failed != "move" {
			t.Fatalf("custodian %d's second decision of turn 0 chose by %+v", i, choices[1].Chosen)
		}
	}
	t.Logf("the restore on fleet server %d failed at its gate, and with one custodian of three gone the move of turn 0 went to fleet server %d", broken(), to)
}

// sealedIn is the chain fleet server s's sentinel sealed as the primary of
// turn, each record held to that sentinel's key.
func (r *ringRig) sealedIn(t *testing.T, s uint32, turn uint64) []sentinel.SealRecord {
	t.Helper()
	seed, err := os.ReadFile(r.server(s).seed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.SigningKeyFromSeed(crypto.SuiteEd25519, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zeroize()
	chain, _, err := sentinel.ReadChain(r.outbox(s, turn), key.Public())
	if err != nil {
		t.Fatalf("the chain fleet server %d sealed in turn %d: %v", s, turn, err)
	}
	return chain
}

// A model that only answers goes round the ring as one that trains does
// (ADR 0044, decision 2). It writes nothing, ever: the first generation of
// each turn is what was restored there, sealed as soon as the custodians
// hear the server's sentinel, and the move is done by it. Past the life of
// the decisions it was made by, the model still runs where it went, started
// once and never stopped, and no custodian decided anything more; and when
// that server is destroyed the turn after moves as the first did.
func TestLiveRing_AModelThatWritesNothingGoesRound(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4, still: true})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	before := r.sealedIn(t, 1, 0)
	if len(before) != 1 {
		t.Fatalf("the model writes nothing, and fleet server 1 sealed %d generations of it", len(before))
	}
	first, on := before[0], uint32(1)
	for turn := range uint64(2) {
		gone := time.Now()
		r.destroyed(t, on)
		on = r.moved(t, turn, on, 2*time.Minute)
		done := time.Since(gone)
		if turn == 0 {
			r.standsFor(t, 1, 35*time.Second) // a decision lives 30 s
		}
		r.waitHeld(t, turn+1, on)
		r.waitWhole(t, turn+1, on)
		chain := r.sealedIn(t, on, turn+1)
		if len(chain) != 1 || chain[0].Generation != turn+1 || chain[0].ParentBundleSHA256 != before[0].BundleSHA256 || chain[0].PayloadSHA256 != first.PayloadSHA256 || chain[0].KeyID == before[0].KeyID {
			t.Fatalf("fleet server %d went on in turn %d from %+v with %+v", on, turn+1, before[0], chain)
		}
		var runs []byte
		waitFor(t, 30*time.Second, fmt.Sprintf("the model to note on fleet server %d that it was started", on), func() bool {
			r.alive(t)
			runs, _ = os.ReadFile(r.server(on).runs)
			return len(runs) > 0
		})
		if string(runs) != "started\n" {
			t.Fatalf("the model on fleet server %d: %q; it was to run on from its start", on, runs)
		}
		before = chain
		t.Logf("turn %d: the model, which writes nothing, went to fleet server %d, and every custodian had the move %s after its server was destroyed", turn, on, done.Round(100*time.Millisecond))
	}
	for i := 1; i <= len(r.custodians); i++ {
		r.running[i].stop()
	}
	for i := 1; i <= len(r.custodians); i++ {
		for turn := range uint64(2) {
			if n := len(r.choicesIn(t, i, turn)); n > 1 {
				t.Errorf("custodian %d decided the move of turn %d %d times", i, turn, n)
			}
		}
		for _, e := range r.custodians[i-1].auditEvents(t) {
			if e.Kind == "FAILOVER_NOT_COMPLETED" {
				t.Errorf("custodian %d closed a decision: %s", i, e.Payload)
			}
		}
	}
}

// A daemon that is killed (kill -9) says nothing and stops nothing, and its
// model is gone with it at once (ADR 0045, decision 1). Started again before
// the heartbeat timeout, as a service manager starts it, it goes on in the
// turn: the model runs again, once, and no custodian decides anything. Killed
// again and left so, the ring moves on from it.
func TestLiveRing_AKilledDaemonsModelGoesWithIt(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 3, still: true})
	r.waitHeld(t, 0, 1)
	r.waitWhole(t, 0, 1)
	killed := func(runs string) {
		t.Helper()
		waitFor(t, 30*time.Second, "the model to note that it was started, and the daemon of fleet server 1 to say which process it is", func() bool {
			r.alive(t)
			noted, err := os.ReadFile(r.server(1).runs)
			return err == nil && string(noted) == runs && r.model(1) != 0
		})
		model := r.model(1)
		r.server(1).p.kill()
		at := time.Now()
		r.modelEnds(t, 1, model)
		if took := time.Since(at); took > time.Second {
			t.Errorf("the model ran on for %s after its daemon was killed", took)
		}
		if got, err := os.ReadFile(r.server(1).runs); err != nil || string(got) != runs {
			t.Errorf("the model on fleet server 1 noted %q, %v; want %q: it was asked nothing", got, err, runs)
		}
	}
	killed("started\n")
	r.server(1).start(t)
	waitFor(t, 30*time.Second, "the daemon of fleet server 1, started again, to start the model", func() bool {
		r.alive(t)
		return r.model(1) != 0
	})
	r.standsFor(t, 0, 10*time.Second)
	for i := 1; i <= len(r.custodians); i++ {
		if r.said(i, "failover decided") {
			t.Fatalf("custodian %d decided a move, and the daemon was back before the heartbeat timeout\n%s", i, r.running[i].log.String())
		}
	}
	killed("started\nstarted\n")
	r.server(1).gone = true
	to := r.moved(t, 0, 1, 2*time.Minute)
	if to == 1 {
		t.Fatal("the move of turn 0 went to fleet server 1, its own primary")
	}
	r.waitHeld(t, 1, to)
}

// The operator's stop before an alarm, and its lift (stage 4 of the plan,
// §7: `stop` and `lift`; ADR 0045, decisions 3 and 4), at the operator's
// console, as a person presses them there (ADR 0046): the program signs each
// list on their computer and brings it to every custodian, whose file of the
// list nobody else writes. Under the stop of everything the primary's
// sentinel halts, its heartbeat saying it is the operator's, and the hand
// stops the model; at the lift the sentinel goes on, on the same server in
// the same turn, the hand starts the model again, and no custodian has
// decided anything. Under a stop again the primary is destroyed: no
// custodian decides while the stop stands; at its lift the alarm, which
// stands, is decided and the move is done. The screen says what the ring
// does all the way, and nothing else — but that the primary is not heard,
// while it is at work, where this machine is too busy for the custodians to
// have heard it within three quarters of the rig's short lease.
func TestLiveRing_TheStopBeforeAnAlarmAndItsLift(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 4, consoles: true})
	r.waitHeld(t, 0, 1)
	screen := r.openConsole(t)
	if s := screen.passes(t, 30*time.Second, "running", "asking", "waiting", "silent"); s.Primary != 1 || s.Last != nil || !s.CanStop {
		t.Fatalf("the operator's screen before anything happened: %+v", s)
	}
	halted := func(serial uint64) {
		t.Helper()
		waitFor(t, 30*time.Second, fmt.Sprintf("fleet server 1's sentinel to halt under the operator's stop of serial %d", serial), func() bool {
			r.alive(t)
			h, ok := ringHeartbeatIn(t, r.outbox(1, 0))
			return ok && h.Halt != nil && h.Halt.Reason == "operator" && h.StopSerial == serial
		})
	}
	screen.press(t, true)
	halted(2)
	waitFor(t, 30*time.Second, "fleet server 1's hand to stop the model", func() bool {
		return r.serverSaid(1, "the model stops: each process is asked, and killed after the grace")
	})
	if s := screen.passes(t, 15*time.Second, "stopped", "running", "stopping"); s.Under != 2 || !s.StopAll {
		t.Errorf("the screen under the stop of serial 2: %+v", s)
	}
	screen.press(t, false)
	waitFor(t, 30*time.Second, "fleet server 1's sentinel to go on in turn 0, and its hand to start the model again", func() bool {
		r.alive(t)
		h, ok := ringHeartbeatIn(t, r.outbox(1, 0))
		return ok && h.Halt == nil && r.serverSaid(1, "the model starts again: the sentinel goes on, and holds the custodians' words")
	})
	if s := screen.passes(t, 15*time.Second, "running", "stopped", "resuming", "silent"); s.Primary != 1 || s.StopAll || s.Last != nil {
		t.Errorf("the screen after the lift: %+v", s)
	}
	for i := 1; i <= len(r.custodians); i++ {
		if r.said(i, "failover decided") {
			t.Fatalf("custodian %d decided a move under no alarm\n%s", i, r.running[i].log.String())
		}
	}
	screen.press(t, true)
	halted(4)
	screen.passes(t, 15*time.Second, "stopped", "running", "stopping")
	r.destroyed(t, 1)
	r.standsFor(t, 0, 20*time.Second, func() {
		if s := screen.look(t); s.State != "stopped" {
			t.Fatalf("under the stop, its primary lost, the screen says %q; it went through: %s", s.State, strings.Join(screen.said, ", "))
		}
	})
	for i := 1; i <= len(r.custodians); i++ {
		if r.said(i, "failover decided") {
			t.Fatalf("custodian %d decided a move while the operator's stop stood\n%s", i, r.running[i].log.String())
		}
	}
	screen.press(t, false)
	to := r.moved(t, 0, 1, 3*time.Minute)
	if to == 1 {
		t.Fatal("the move of turn 0 went to fleet server 1, its own primary")
	}
	if s := screen.passes(t, 30*time.Second, "running", "resuming", "silent", "moving"); s.Primary != to || s.Last == nil || s.Last.From != 1 || s.Last.To != to || s.Last.Running == 0 {
		t.Errorf("the screen once the move to fleet server %d is done: %+v, its last move %+v", to, s, s.Last)
	}
	// Each custodian has the operator's lists on its log as a person brought
	// them, in their order.
	want := []string{"stop_set 2 operator-1", "stop_lifted 3 operator-1", "stop_set 4 operator-1", "stop_lifted 5 operator-1"}
	for i, c := range r.custodians {
		if got := c.pressed(t); !slices.Equal(got, want) {
			t.Errorf("custodian %d has on its log %q; at the console the operator pressed %q", i+1, got, want)
		}
	}
	t.Logf("the stop halted fleet server 1 and its model, the lift let them go on in turn 0 with nothing moved; under the stop again the primary was lost and nothing moved, and at the lift the move went to fleet server %d; the screen said: %s", to, strings.Join(screen.said, ", "))
}
