//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ringRig is a ring of built programs (ADR 0044, ADR 0045): the servers of
// a fleet — acp-bootstrap in fleet mode, each on a (simulated) chip of its
// own and with a sentinel key of its own, the ring starting on the first —
// and three custodians — sagvd failover under the operator's policy that
// names the fleet —, under the operator's stop list. The custodians are
// provisioned as a custody rig provisions them (newMachineOn).
type ringRig struct {
	x          *xcc
	machines   *custodyRig
	policy     string
	door       string
	servers    []*fleetServer
	custodians []*custodianHost
	// running are the custodians' runs of sagvd failover, by number, and
	// reports where each writes its report.
	running map[int]*proc
	reports map[int]string
}

// fleetServer is a server of a ring's fleet as the rig provisions it.
type fleetServer struct {
	index uint32
	cfg   string
	// endpoint is where the policy names it, and health where it says it
	// is ready.
	endpoint, health string
	// seed is its sentinel's key; identity what `acpctl sentinel identity`
	// printed of it, as the policy reads it.
	seed, identity string
	// sentinel is its sentinel's key ID, as every record it seals names it.
	sentinel string
	// model is the model's directory its hand runs on; canary the tripwire
	// of its sentinel; chains where it keeps its own chain and its copies of
	// the others'.
	model, canary, chains string
	// gone says that the rig destroyed it (destroyed).
	gone bool
	p    *proc
}

// ringIdentity is what `acpctl sentinel identity --key` prints.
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
		Turn    uint64
		Primary uint32
		Moves   []struct {
			Turn     uint64
			From, To uint32
		}
	} `json:"ring"`
}

// newRingRig provisions a ring of servers servers and starts it: the
// fleet's servers, each ready, and the custodians, each watching turn 0 on
// fleet server 1. The policy's times are the least a ring holds to: a lease
// of four seconds, a heartbeat silent for eight, a board's statement fresh
// for six.
func newRingRig(t *testing.T, servers int) *ringRig {
	t.Helper()
	x := newXCC(t)
	r := &ringRig{x: x, machines: &custodyRig{x: x}, policy: filepath.Join(x.dir, "ring.json"), running: map[int]*proc{}, reports: map[int]string{}}
	state, rightResp := modelGenomeDir(t, "AADAPwAAAMA=", "AACAPgAAQEA=") // [1.5, -2], [0.25, 3]
	right := filepath.Join(x.dir, "right.json")
	if err := os.WriteFile(right, rightResp, 0o644); err != nil {
		t.Fatal(err)
	}
	r.door = filepath.Join(x.dir, "door.sh")
	if err := os.WriteFile(r.door, []byte("#!/bin/sh\ncat >/dev/null\ncat "+right+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	issue := []string{"failover", "issue", "--key", x.operatorSeed, "--kid", "operator-1", "--serial", "1",
		"--heartbeat-timeout", "8s", "--require-gate", "EQUIVALENT", "--reason", "ring drill", "--threshold", "2",
		"--decision-life", "30s", "--fleet-lease", "4s", "--fleet-fresh", "6s", "--fleet-answer", "3s", "--out", r.policy}
	for i := uint32(1); int(i) <= servers; i++ {
		model := ""
		if i == 1 {
			model = state
		}
		s := r.newServer(t, i, model)
		r.servers = append(r.servers, s)
		issue = append(issue, "--fleet-server", fmt.Sprintf("identity=%s,endpoint=%s,place=cloud-%d,label=server %d", s.identity, s.endpoint, i, i))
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
		issue = append(issue, "--custodian", fmt.Sprintf("identity=%s,endpoint=http://%s,place=%s", c.identity, c.listen, c.site))
	}
	acpctl(t, issue...)
	if out := acpctl(t, "failover", "verify", "--in", r.policy, "--pubkey", x.operatorPEM, "--kid", "operator-1"); !strings.Contains(out, "stands") {
		t.Fatalf("failover verify: %s", out)
	}
	for _, s := range r.servers {
		s.start(t)
	}
	for i := 1; i <= 3; i++ {
		r.startCustodian(t, i)
	}
	return r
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
	s := &fleetServer{index: i, model: model, canary: filepath.Join(dir, "canary")}
	if model == "" {
		s.model = filepath.Join(dir, "model")
		if err := os.MkdirAll(s.model, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeSecret(t, s.canary, []byte("no process reads this"))
	s.seed = filepath.Join(dir, "sentinel.seed")
	acpctl(t, "sentinel", "keygen", "--out", s.seed, "--pub", filepath.Join(dir, "sentinel.pem"))
	sec := func(p ...string) string { return filepath.Join(append([]string{x.secrets}, p...)...) }
	// The model trains while it is let: its weights change every three
	// seconds, written whole and put in place, and the sentinel seals each
	// state once it settles — the first generation of a turn too, which does
	// the move (a state that does not change seals nothing new).
	weights := filepath.Join(s.model, "adapter", "adapter_model.safetensors")
	train := "trap 'exit 0' TERM; i=0; while :; do i=$((i+1)); echo \"lora weights, epoch $i\" > " + weights + ".next && mv " + weights + ".next " +
		weights + "; sleep 3; done"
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
				"train": map[string]any{"command": []string{"sh", "-c", train}},
				// The servers ask one another as the custodians ask them: under
				// the deployment's CA, with a client certificate of it.
				"transport": map[string]any{"tls": map[string]any{"enabled": true, "client_cert": sec("acp-compute", "tls", "client.crt"),
					"client_key": sec("acp-compute", "tls", "client.key"), "ca_bundle": sec("shared", "tls", "ca.crt")}},
				"sentinel": map[string]any{"interval_seconds": 1, "settle_seconds": 1, "ask_every_seconds": 1, "tripwires": []string{s.canary}},
			},
		},
	})
	out, err := exec.Command(bins.acpctl, "sentinel", "identity", "--tee", "simulated", "--tee-seed", filepath.Join(x.dir, name+"_tee_seed"),
		"--workload-descriptor", destinationDescriptor, "--key", s.seed).Output()
	if err != nil {
		t.Fatalf("%s: sentinel identity: %v", name, err)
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

// readIdentity reads what `acpctl sentinel identity` printed of the server.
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

// held reports whether custodian i's log has it hold its share of a
// generation of turn, sealed by the sentinel of fleet server primary. A
// custodian makes its log at the first thing it records: before, it holds
// nothing.
func (r *ringRig) held(t *testing.T, i int, turn uint64, primary uint32) bool {
	t.Helper()
	c := r.custodians[i-1]
	if info, err := os.Stat(c.auditLog); err != nil || info.Size() == 0 {
		return false
	}
	for _, e := range c.auditEvents(t) {
		if e.Kind != "KEY_SHARE_HELD" {
			continue
		}
		var p struct {
			Sentinel string  `json:"sentinel"`
			Turn     *uint64 `json:"turn"`
		}
		if json.Unmarshal(e.Payload, &p) == nil && p.Turn != nil && *p.Turn == turn && p.Sentinel == r.server(primary).sentinel {
			return true
		}
	}
	return false
}

// waitHeld waits until every custodian holds its share of a generation the
// primary of turn sealed in it.
func (r *ringRig) waitHeld(t *testing.T, turn uint64, primary uint32) {
	t.Helper()
	for i := 1; i <= len(r.custodians); i++ {
		waitFor(t, 60*time.Second, fmt.Sprintf("custodian %d to hold its share of turn %d on fleet server %d", i, turn, primary), func() bool {
			r.alive(t)
			return r.held(t, i, turn, primary)
		})
	}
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
		if s.p == nil {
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
			if rep == nil || rep.Ring == nil || rep.Ring.Turn <= turn || uint64(len(rep.Ring.Moves)) <= turn {
				return false
			}
			m := rep.Ring.Moves[turn]
			if m.Turn != turn || m.From != from {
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

// destroyed has fleet server s gone as a machine that is destroyed is:
// it stands where it is (SIGSTOP), and says nothing more — its sentinel
// falls silent, and its statement grows old on every board. Stopped with
// SIGTERM it would say that it stopped, and the custodians would stand by
// as the policy has them do for a sentinel that says so; killed, its
// model's process group would outlive it. The test lets it go at its end.
func (r *ringRig) destroyed(t *testing.T, s uint32) {
	t.Helper()
	r.server(s).p.hold(t)
	r.server(s).gone = true
}

// waitWhole waits until every server of the fleet the rig has not
// destroyed, but the primary of turn, holds a generation the primary sealed
// in it whole — the bundle in its copy of the chain, which a copy keeps
// under its name only once all of it came and is the record's: a move of
// the turn has somewhere to go, as the board of a custodian counts it.
func (r *ringRig) waitWhole(t *testing.T, turn uint64, primary uint32) {
	t.Helper()
	chain := fmt.Sprintf("%s-p1-t%d", r.server(primary).sentinel, turn)
	for _, s := range r.servers {
		if s.index == primary || s.gone {
			continue
		}
		waitFor(t, 60*time.Second, fmt.Sprintf("fleet server %d to hold a generation of turn %d whole", s.index, turn), func() bool {
			r.alive(t)
			bundles, err := filepath.Glob(filepath.Join(s.chains, chain, "gen-*.genome"))
			return err == nil && len(bundles) > 0
		})
	}
}

// Three moves in a row, on built programs, with no one between them (stage
// 4 of the plan, §6 and §7): the turn's primary is destroyed, its sentinel
// falls silent, the custodians decide, each chooses a server by its board,
// releases its share there and confirms the restore; the server's sentinel
// goes on under their words of the turn after, and the custodians record
// the move. Three times, each on the primary the move before made: on four
// servers, so that a server stands to go to each time.
func TestLiveRing_ThreeMovesInARow(t *testing.T) {
	r := newRingRig(t, 4)
	r.waitHeld(t, 0, 1)
	from := uint32(1)
	for turn := uint64(0); turn < 3; turn++ {
		r.waitWhole(t, turn, from)
		began := time.Now()
		r.destroyed(t, from)
		to := r.moved(t, turn, from, 3*time.Minute)
		if to == from {
			t.Fatalf("the move of turn %d went to fleet server %d, its own primary", turn, to)
		}
		t.Logf("the move of turn %d: fleet server %d destroyed; every custodian recorded the move to fleet server %d %s later", turn, from, to, time.Since(began).Round(time.Second))
		r.waitHeld(t, turn+1, to)
		from = to
	}
	for i := 1; i <= len(r.custodians); i++ {
		continued := 0
		for _, e := range r.custodians[i-1].auditEvents(t) {
			if e.Kind == "CHAIN_CONTINUED" {
				continued++
			}
		}
		if continued != 3 {
			t.Errorf("custodian %d recorded %d moves; three were made", i, continued)
		}
	}
}
