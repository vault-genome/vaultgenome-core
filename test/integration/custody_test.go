//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The Continuity Drill under custody, live and local (ADR 0042, steps 6
// and 8): no one machine holds a genome's key. The primary's sentinel
// (`acpctl sentinel watch --policy …`, under the operator's policy) deals
// the key of every generation to three custodians in shares, each share
// to a key its custodian named in a signed word. Each custodian is a
// release authority of its own (`sagvd failover`, its own keys, its own
// audit log): between failovers it takes its shares, answers the sentinel
// that asks what it holds, and destroys the keys the policy no longer has
// it keep. The standby (`acp-bootstrap` with a `custody` section) takes
// the key only in their shares. When the primary is lost, and a custodian
// with it, the two that remain each decide by themselves and each release
// their own share, and the standby assembles the key inside its TEE.

// custodianReport is what `sagvd failover` prints on a custodian.
type custodianReport struct {
	Status   string `json:"status"`
	Error    string `json:"error"`
	Decision struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	} `json:"decision"`
	Genome *struct {
		Generation uint64 `json:"generation"`
		KeyID      string `json:"key_id"`
	} `json:"genome"`
	Restore *struct {
		Gate *struct {
			Level string `json:"level"`
		} `json:"gate"`
	} `json:"restore"`
	Custody *struct {
		Index      uint32   `json:"index"`
		Threshold  int      `json:"threshold"`
		Custodians int      `json:"custodians"`
		Released   []string `json:"released"`
		ShareUsed  *bool    `json:"share_used"`
		Sharing    string   `json:"sharing"`
		Releases   []struct {
			Index     uint32 `json:"index"`
			Custodian string `json:"custodian"`
			TokenID   string `json:"token_id"`
		} `json:"releases"`
	} `json:"custody"`
	AuditChainLength int `json:"audit_chain_length"`
}

// custodianHost is one custodian: a release host of its own.
type custodianHost struct {
	index     int
	kid       string
	cfg       string // its sagvd config
	escrowPEM string // its escrow public key, as the sentinel is given it
	identity  string // what `sagvd identity` printed there, as the operator's policy reads it
	auditLog  string
	auditPEM  string
	outbox    string // its copy of the primary's outbox
	// Its keys as a custodian: the escrow key the policy names it by, the
	// directory of the keys its shares are dealt to, and where it answers
	// the sentinel that asks for its word.
	escrowFile string
	escrowTag  string
	keysDir    string
	listen     string
}

type custodyRig struct {
	x      *xcc
	state  string
	outbox string
	// replica is the standby's copy of the outbox: the outbox itself, read
	// in place, unless a test keeps a copy of its own to hold back.
	replica    string
	restored   string
	canary     string
	seed       string
	policy     string
	custodians []*custodianHost
}

// newCustodyRig provisions the five machines: the primary's state, key and
// canary; the standby, under the operator's policy, gating with a door
// that answers as the right model; and three custodians, each with a
// signing key, an audit key and an escrow key made and sealed on it.
func newCustodyRig(t *testing.T, timeout string) *custodyRig {
	t.Helper()
	return newCustodyRigWithReplica(t, timeout, "")
}

// newCustodyRigWithReplica is newCustodyRig with a standby that reads a
// copy of the outbox of its own, at replica, which the test fills.
func newCustodyRigWithReplica(t *testing.T, timeout, replica string) *custodyRig {
	t.Helper()
	x := newXCC(t)
	r := &custodyRig{x: x, outbox: filepath.Join(t.TempDir(), "outbox"), restored: t.TempDir()}
	if err := os.MkdirAll(r.outbox, 0o755); err != nil {
		t.Fatal(err)
	}
	if r.replica = replica; replica == "" {
		r.replica = r.outbox
	}
	var rightResp []byte
	r.state, rightResp = modelGenomeDir(t, "AADAPwAAAMA=", "AACAPgAAQEA=") // [1.5, -2], [0.25, 3]
	right := filepath.Join(x.dir, "right.json")
	if err := os.WriteFile(right, rightResp, 0o644); err != nil {
		t.Fatal(err)
	}
	door := filepath.Join(x.dir, "door.sh")
	if err := os.WriteFile(door, []byte("#!/bin/sh\ncat >/dev/null\ncat "+right+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.canary = filepath.Join(t.TempDir(), "canary")
	writeSecret(t, r.canary, []byte("no process reads this"))

	// The standby: given the policy in place of one authority's key. Its
	// bundle directory is a copy of the whole outbox; here it reads it in
	// place.
	r.policy = filepath.Join(x.dir, "failover.json")
	destCfg := x.destinationConfig(t, "standby", map[string]any{
		"source_authority": map[string]any{},
		"custody":          map[string]any{"policy_path": r.policy, "operator_kid": "operator-1", "operator_public_key_path": x.operatorPEM},
		"genome": map[string]any{"bundle_dir": r.replica, "restore_dir": r.restored, "rescan_seconds": 1,
			"gate": map[string]any{"command": []string{door, "{genome}"}, "atol": 1e-3, "rtol": 1e-3, "required": true}},
	})
	id := identityOf(t, bins.bootstrap, destCfg)
	var dest struct {
		HTTP struct {
			ListenAddress string `json:"listen_address"`
		} `json:"http"`
	}
	raw, err := os.ReadFile(destCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &dest); err != nil {
		t.Fatal(err)
	}
	endpoint := "https://" + dest.HTTP.ListenAddress

	// The custodians: each on its own key tree, each trusting the standby.
	issue := []string{"failover", "issue", "--key", x.operatorSeed, "--kid", "operator-1", "--serial", "1",
		"--standby-kind", "simulated", "--standby-endpoint", endpoint, "--standby-measurement", id["measurement_hex"],
		"--heartbeat-timeout", timeout, "--require-gate", "EQUIVALENT", "--reason", "custody drill", "--threshold", "2", "--out", r.policy}
	for i := 1; i <= 3; i++ {
		c := r.newCustodian(t, i, id)
		r.custodians = append(r.custodians, c)
		issue = append(issue, "--custodian", fmt.Sprintf("identity=%s,endpoint=http://%s,place=site-%d", c.identity, c.listen, i))
	}
	r.seed = filepath.Join(t.TempDir(), "sentinel.seed")
	pub := filepath.Join(t.TempDir(), "sentinel.pem")
	acpctl(t, "sentinel", "keygen", "--out", r.seed, "--pub", pub)
	acpctl(t, append(issue, "--sentinel-pub", pub)...)
	if out := acpctl(t, "failover", "verify", "--in", r.policy, "--pubkey", x.operatorPEM, "--kid", "operator-1"); !strings.Contains(out, "stands") || !strings.Contains(out, "custodian-3") {
		t.Fatalf("failover verify: %s", out)
	}
	x.startDestination(t, destCfg)
	return r
}

// newCustodian provisions custodian i as §5 of the operator's guide says:
// a release host with its own signing and audit keys, an escrow key made
// in its own process and sealed to its TEE, a directory for the keys its
// shares are dealt to, an address it answers the sentinel at, and the
// standby pinned.
func (r *custodyRig) newCustodian(t *testing.T, i int, standby map[string]string) *custodianHost {
	t.Helper()
	x := r.x
	c := &custodianHost{index: i, kid: fmt.Sprintf("custodian-%d", i), outbox: r.outbox}
	tree := keygenSuite(t, "")
	dir := t.TempDir()
	attPath := filepath.Join(dir, "standby_attestor.pem")
	writeSecret(t, attPath, []byte(standby["attestor_public_key_pem"]))
	registry := writeJSON(t, "verifiers.json", map[string]any{"verifiers": []map[string]any{{
		"provider": standby["tee_provider"], "attestor_pubkey_path": attPath, "expected_measurement_hex": standby["measurement_hex"]}}})
	allow := writeJSON(t, "allow.json", map[string]any{"version": "drill-policy-v1", "allowed": map[string]any{standby["tee_provider"]: []string{standby["measurement_hex"]}}})
	c.auditLog = filepath.Join(dir, "xcc-audit.db")
	c.keysDir, c.listen = filepath.Join(dir, "share-keys"), loopback(t)
	sec := func(p ...string) string { return filepath.Join(append([]string{x.secrets}, p...)...) }
	build := func(escrowPath string) map[string]any {
		cfg := vaultConfig(tree, loopback(t), loopback(t), loopback(t))
		keys := cfg["keys"].(map[string]any)
		keys["authority_signing"].(map[string]any)["kid"] = c.kid
		keys["audit_signing"].(map[string]any)["kid"] = c.kid + "-audit"
		xc := map[string]any{
			"enabled": true, "audit_log_path": c.auditLog,
			"operator_stop":                   map[string]any{"kid": "operator-1", "public_key_path": x.operatorPEM, "list_path": x.stopList},
			"policy_version":                  "drill-policy-v1",
			"insecure_simulated_destinations": true,
			"policy_allow_list_path":          allow,
			"verifier_registry_path":          registry,
			"transport_bearer_token":          x.token,
			"request_timeout_seconds":         10,
			// The standby trusts the deployment's CA: the custodians reach
			// it with a client certificate of that CA.
			"transport_tls": map[string]any{"enabled": true, "client_cert": sec("acp-compute", "tls", "client.crt"),
				"client_key": sec("acp-compute", "tls", "client.key"), "ca_bundle": sec("shared", "tls", "ca.crt")},
		}
		if escrowPath != "" {
			xc["key_escrow_path"] = escrowPath
			// What makes the host a custodian's: a key for each share, and
			// an answer for the sentinel that asks what it holds.
			xc["custody"] = map[string]any{"keys_dir": c.keysDir, "listen_address": c.listen}
		}
		cfg["crosscloud"] = xc
		return cfg
	}
	escrowSealed := filepath.Join(dir, "escrow.sealed")
	var provisioned struct {
		EscrowKey string `json:"escrow_key"`
	}
	if out, err := runJSON(t, &provisioned, bins.sagvd, "escrow-provision", "-config", writeJSON(t, "sagvd-provision.json", build("")),
		"-out", escrowSealed, "-pub", filepath.Join(dir, "escrow-local.pem")); err != nil {
		t.Fatalf("custodian %d: escrow-provision: %v\n%s", i, err, out)
	}
	c.cfg = writeJSON(t, fmt.Sprintf("sagvd-custodian-%d.json", i), build(escrowSealed))
	printed, err := exec.Command(bins.sagvd, "identity", "-config", c.cfg).Output()
	if err != nil {
		t.Fatalf("custodian %d: sagvd identity: %v", i, err)
	}
	c.identity = filepath.Join(dir, "identity.json")
	if err := os.WriteFile(c.identity, printed, 0o644); err != nil {
		t.Fatal(err)
	}
	id := identityOf(t, bins.sagvd, c.cfg)
	if id["authority_kid"] != c.kid || id["key_escrow_tag"] != provisioned.EscrowKey || id["key_escrow_public_key_pem"] == "" {
		t.Fatalf("custodian %d: identity %+v", i, id)
	}
	c.escrowFile, c.escrowTag = escrowSealed, id["key_escrow_tag"]
	c.escrowPEM = filepath.Join(dir, "escrow.pem")
	writeSecret(t, c.escrowPEM, []byte(id["key_escrow_public_key_pem"]))
	c.auditPEM = filepath.Join(dir, "audit.pem")
	writeSecret(t, c.auditPEM, []byte(id["audit_public_key_pem"]))
	return c
}

// sentinel starts the primary's sentinel, dealing every generation's key
// to the three custodians, in the order of the policy, and asking them
// for their words at the endpoints the policy gives.
func (r *custodyRig) sentinel(t *testing.T) *proc {
	t.Helper()
	args := []string{"sentinel", "watch", "--content-dir", r.state, "--outbox", r.outbox,
		"--policy", r.policy, "--operator-pub", r.x.operatorPEM, "--operator-kid", "operator-1", "--insecure-simulated-custodians",
		"--key", r.seed, "--tripwire", r.canary, "--interval", "200ms", "--settle", "300ms"}
	return startProc(t, "sentinel", bins.acpctl, args...)
}

// failover starts `sagvd failover` on custodian i (from 1), with cfg in
// place of its own config when one is given.
func (r *custodyRig) failover(t *testing.T, i int, report, confirmWait, cfg string) *proc {
	t.Helper()
	c := r.custodians[i-1]
	if cfg == "" {
		cfg = c.cfg
	}
	// It asks the standby what it holds whole no more often than the
	// standby answers one custodian.
	return startProc(t, fmt.Sprintf("sagvd failover (custodian %d)", i), bins.sagvd, "failover", "-config", cfg, "-policy", r.policy,
		"-outbox", c.outbox, "-poll", "200ms", "-confirm-wait", confirmWait, "-ask-standby-every", "1500ms", "-report", report)
}

func (r *custodyRig) records(t *testing.T) int {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(r.outbox, "gen-*.seal.json"))
	if err != nil {
		t.Fatal(err)
	}
	return len(m)
}

// attacked runs the primary to two generations and then has an intruder
// touch the canary: the sentinel reports the compromise and stops. The
// intruder comes once the custodians named in holding (from 1) — those
// that are running — have said they hold their share of both.
func (r *custodyRig) attacked(t *testing.T, holding ...int) {
	t.Helper()
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, holding...)
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 1", func() bool { return r.records(t) >= 2 })
	r.waitHeld(t, 1, holding...)
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readCustodianReport(t *testing.T, p *proc, path string) custodianReport {
	t.Helper()
	select {
	case <-p.exited:
	case <-time.After(jobTimeout):
		t.Fatalf("%s did not finish\n%s", p.name, p.log.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: no report: %v\n%s", p.name, err, p.log.String())
	}
	var rep custodianReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("%s: report: %v\n%s", p.name, err, raw)
	}
	return rep
}

// standbyGet reads from the standby's API as a custodian's transport
// does: with a client certificate of the deployment's CA and the token.
func (r *custodyRig) standbyGet(t *testing.T, path string, v any) int {
	t.Helper()
	sec := func(p ...string) string { return filepath.Join(append([]string{r.x.secrets}, p...)...) }
	cert, err := tls.LoadX509KeyPair(sec("acp-compute", "tls", "client.crt"), sec("acp-compute", "tls", "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(sec("shared", "tls", "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cert}}}}
	req, err := http.NewRequest(http.MethodGet, r.x.endpoint+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.x.token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if v != nil && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, v); err != nil {
			t.Fatalf("GET %s: %v\n%s", path, err, body)
		}
	}
	return resp.StatusCode
}

// custodyView is what the standby shows of the keys it takes in shares.
type custodyView struct {
	Threshold  int    `json:"threshold"`
	Assembling string `json:"assembling"`
	Keys       []struct {
		KeyID string `json:"key_id"`
		State string `json:"state"`
		Held  []struct {
			Index uint32 `json:"index"`
		} `json:"held"`
		Refused []struct {
			Index     uint32 `json:"index"`
			Custodian string `json:"custodian"`
			Reason    string `json:"reason"`
		} `json:"refused"`
	} `json:"keys"`
}

// heartbeatView is what is read here of the sentinel's heartbeat: the
// newest generation, and what the custodians have said they hold.
type heartbeatView struct {
	Schema string `json:"schema"`
	Last   *struct {
		Generation uint64 `json:"generation"`
	} `json:"last"`
	Custody *struct {
		PolicySerial uint64 `json:"policy_serial"`
		Holders      []struct {
			Index     uint32  `json:"index"`
			Custodian string  `json:"custodian"`
			Word      uint64  `json:"word"`
			Held      *uint64 `json:"held"`
			Fault     *struct {
				Generation uint64 `json:"generation"`
				Reason     string `json:"reason"`
			} `json:"fault"`
		} `json:"holders"`
	} `json:"custody"`
}

// heartbeat reads the sentinel's heartbeat from the outbox; false before
// the first.
func (r *custodyRig) heartbeat(t *testing.T) (heartbeatView, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.outbox, "heartbeat.json"))
	if err != nil {
		return heartbeatView{}, false
	}
	var h heartbeatView
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatalf("heartbeat: %v\n%s", err, raw)
	}
	return h, true
}

// waitHeld waits until the sentinel's heartbeat says that each of those
// custodians (from 1) holds its share of that generation.
func (r *custodyRig) waitHeld(t *testing.T, generation uint64, custodians ...int) {
	t.Helper()
	if len(custodians) == 0 {
		return
	}
	waitFor(t, 30*time.Second, fmt.Sprintf("the heartbeat saying that custodians %v hold generation %d", custodians, generation), func() bool {
		h, ok := r.heartbeat(t)
		if !ok || h.Custody == nil || len(h.Custody.Holders) != len(r.custodians) {
			return false
		}
		for _, i := range custodians {
			if held := h.Custody.Holders[i-1].Held; held == nil || *held != generation {
				return false
			}
		}
		return true
	})
}

// dealt is where the sentinel dealt one custodian's share of a generation.
type dealt struct {
	tag  string // the key its envelope is encapsulated to
	word bool   // the custodian's word that offered that key is beside it
}

// dealtTo reads from the outbox where the share of that generation went
// for the custodian with that index (from 1).
func (r *custodyRig) dealtTo(t *testing.T, generation uint64, index int) dealt {
	t.Helper()
	name := fmt.Sprintf("gen-%06d.genome.shares", generation)
	raw, err := os.ReadFile(filepath.Join(r.outbox, name))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Shares []struct {
			Index     uint32          `json:"index"`
			Custodian string          `json:"custodian"`
			Word      json.RawMessage `json:"word"`
		} `json:"shares"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(doc.Shares) != len(r.custodians) || int(doc.Shares[index-1].Index) != index || doc.Shares[index-1].Custodian == "" {
		t.Fatalf("%s: shares %+v", name, doc.Shares)
	}
	return dealt{tag: doc.Shares[index-1].Custodian, word: len(doc.Shares[index-1].Word) > 0}
}

// keys reads what the custodian's disk holds of its keys, by tag: for the
// escrow key of the policy and for each key of its shares, "sealed" — the
// private key, sealed to its TEE — or "destroyed" — the record a destroyed
// key leaves, its public half. A file that is neither, as one caught
// while it is being replaced, is "unreadable".
func (c *custodianHost) keys(t *testing.T) map[string][]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(c.keysDir, "key-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, f := range append(files, c.escrowFile) {
		var k struct {
			Schema      string     `json:"schema"`
			EscrowKey   string     `json:"escrow_key"`
			Sealed      []byte     `json:"sealed"`
			DestroyedAt *time.Time `json:"destroyed_at"`
		}
		raw, err := os.ReadFile(f)
		if err == nil {
			err = json.Unmarshal(raw, &k)
		}
		switch {
		case err != nil || k.EscrowKey == "":
			out[filepath.Base(f)] = append(out[filepath.Base(f)], "unreadable")
		case k.Schema == "vault-genome/destroyed-share-key/v1" && k.DestroyedAt != nil && len(k.Sealed) == 0:
			out[k.EscrowKey] = append(out[k.EscrowKey], "destroyed")
		case len(k.Sealed) > 0:
			out[k.EscrowKey] = append(out[k.EscrowKey], "sealed")
		default:
			out[k.EscrowKey] = append(out[k.EscrowKey], "unreadable")
		}
	}
	return out
}

// auditEvents lists the custodian's audit log.
func (c *custodianHost) auditEvents(t *testing.T) []auditEvent {
	t.Helper()
	var events []auditEvent
	for _, line := range strings.Split(strings.TrimSpace(acpctl(t, "audit", "query", "--audit", c.auditLog, "--limit", "0", "--json")), "\n") {
		if line == "" {
			continue
		}
		var e auditEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("custodian %d: audit query line %q: %v", c.index, line, err)
		}
		events = append(events, e)
	}
	return events
}

// shareDestroyed is what is read here of a custodian's record that it
// destroyed a key: the generations dealt to it, and the standby's word the
// destruction rests on.
type shareDestroyed struct {
	PolicySerial uint64   `json:"policy_serial"`
	Index        uint32   `json:"index"`
	EscrowKey    string   `json:"escrow_key"`
	Generations  []uint64 `json:"generations"`
	Standby      *struct {
		Generation     uint64 `json:"generation"`
		BundleSHA256   string `json:"bundle_sha256"`
		EvidenceSHA256 string `json:"evidence_sha256"`
	} `json:"standby"`
}

// destroyedOn reports whether the custodian's record says it destroyed
// the key with that tag on the standby's word that it holds that
// generation whole.
func (c *custodianHost) destroyedOn(t *testing.T, tag string, standbyHolds uint64) bool {
	t.Helper()
	for _, e := range c.auditEvents(t) {
		var p shareDestroyed
		if e.Kind == "KEY_SHARE_DESTROYED" && json.Unmarshal(e.Payload, &p) == nil && p.EscrowKey == tag &&
			p.Standby != nil && p.Standby.Generation == standbyHolds && len(p.Standby.EvidenceSHA256) == 64 {
			return true
		}
	}
	return false
}

// failoverKinds is what a failover that released this custodian's share
// and saw the restore leaves on its record: the decision, the release
// (three events), the confirmation.
var failoverKinds = []string{"FAILOVER_DECIDED", "CROSS_CLOUD_HANDSHAKE_INITIATED", "CROSS_CLOUD_ATTESTATION_VERIFIED", "KEY_RELEASE_AUTHORIZED", "CROSS_CLOUD_RESTORE_COMPLETED"}

// record reads the custodian's audit log, verified end to end: how many
// shares it recorded as held and how many keys as destroyed while it kept
// them, the kinds of what came after — what a failover left — and how
// many events there are in all.
func (c *custodianHost) record(t *testing.T) (held, destroyed int, after []string, total int) {
	t.Helper()
	ok, count := c.auditVerify(t)
	events := c.auditEvents(t)
	if !ok || len(events) != count {
		t.Fatalf("custodian %d: audit log ok=%v, verify counted %d events, query listed %d", c.index, ok, count, len(events))
	}
	kept := 0
	for kept < len(events) && (events[kept].Kind == "KEY_SHARE_HELD" || events[kept].Kind == "KEY_SHARE_DESTROYED") {
		if events[kept].Kind == "KEY_SHARE_HELD" {
			held++
		} else {
			destroyed++
		}
		kept++
	}
	for _, e := range events[kept:] {
		after = append(after, e.Kind)
	}
	return held, destroyed, after, len(events)
}

func (c *custodianHost) auditVerify(t *testing.T) (bool, int) {
	t.Helper()
	out, err := exec.Command(bins.acpctl, "audit", "verify", "--audit", c.auditLog, "--audit-pubkey", c.auditPEM, "--audit-kid", c.kid+"-audit", "--json").Output()
	var res struct {
		OK         bool `json:"ok"`
		EventCount int  `json:"event_count"`
	}
	if jerr := json.Unmarshal(out, &res); jerr != nil {
		t.Fatalf("custodian %d: acpctl audit verify: %v / %v\n%s", c.index, err, jerr, out)
	}
	return res.OK && err == nil, res.EventCount
}

// The plan's acceptance on the release binaries: the primary is lost and a
// custodian with it; the two custodians that remain give the key, each by
// its own decision and its own release, and the standby restores the last
// generation sealed before the intrusion and gates it EXACT.
func TestLiveCustody_PrimaryAndACustodianLost(t *testing.T) {
	r := newCustodyRig(t, "30s")
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	one := r.failover(t, 1, reports[0], "60s", "")
	two := r.failover(t, 2, reports[1], "60s", "")
	// Custodian three is never started: it is lost with the primary.
	r.attacked(t, 1, 2)

	var keyID string
	for n, p := range []*proc{one, two} {
		rep := readCustodianReport(t, p, reports[n])
		if code := exitCode(p); code != 0 || rep.Status != "restored" {
			t.Fatalf("%s exited %d: %+v\n%s", p.name, code, rep, p.log.String())
		}
		if rep.Genome == nil || rep.Genome.Generation != 1 {
			t.Fatalf("%s: genome %+v, want generation 1", p.name, rep.Genome)
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: restore %+v", p.name, rep.Restore)
		}
		c := rep.Custody
		if c == nil || int(c.Index) != n+1 || c.Threshold != 2 || c.Custodians != 3 || c.ShareUsed == nil || !*c.ShareUsed {
			t.Fatalf("%s: custody %+v", p.name, c)
		}
		if len(c.Releases) != 2 || c.Releases[0].Index != 1 || c.Releases[0].Custodian != "custodian-1" || c.Releases[1].Index != 2 || c.Releases[1].Custodian != "custodian-2" {
			t.Fatalf("%s: the receipt's releases %+v", p.name, c.Releases)
		}
		if len(c.Released) != 1 || c.Released[0] != rep.Genome.KeyID {
			t.Fatalf("%s: released %v", p.name, c.Released)
		}
		keyID = rep.Genome.KeyID
		// On each custodian's own record: its shares of the two generations,
		// taken while the primary lived, and then the decision, the release
		// (three events) and the confirmation.
		held, _, after, total := r.custodians[n].record(t)
		if held != 2 || !slices.Equal(after, failoverKinds) || rep.AuditChainLength != total {
			t.Fatalf("%s: its record: %d shares held, then %v; %d events, the report says %d", p.name, held, after, total, rep.AuditChainLength)
		}
		// The share it released was dealt to a key it named in a word.
		if d := r.dealtTo(t, 1, n+1); d.tag == r.custodians[n].escrowTag || !d.word {
			t.Fatalf("%s: its share of generation 1 was dealt to %+v; its escrow key of the policy is %s", p.name, d, r.custodians[n].escrowTag)
		}
	}
	// The custodian that never answered was dealt its shares to its escrow
	// key of the policy, and the heartbeat says it holds no word of it.
	if d := r.dealtTo(t, 1, 3); d.tag != r.custodians[2].escrowTag || d.word {
		t.Fatalf("custodian 3's share of generation 1 was dealt to %+v; its escrow key of the policy is %s", d, r.custodians[2].escrowTag)
	}
	if h, ok := r.heartbeat(t); !ok || h.Custody == nil || h.Custody.Holders[2].Word != 0 || h.Custody.Holders[2].Held != nil {
		t.Fatalf("the heartbeat's word of custodian 3: %+v", h.Custody)
	}
	restored, err := os.ReadFile(filepath.Join(r.restored, keyID, "adapter", "adapter_model.safetensors"))
	if err != nil || string(restored) != "lora weights, epoch 2" {
		t.Fatalf("the standby restored %q (%v)", restored, err)
	}

	// The standby's own word: the key was assembled from the two releases,
	// and its receipt, signed by its TEE, names them.
	var view custodyView
	if code := r.standbyGet(t, "/v1/crosscloud/custody", &view); code != http.StatusOK {
		t.Fatalf("custody view: %d", code)
	}
	if view.Threshold != 2 || view.Assembling != keyID || len(view.Keys) != 1 || view.Keys[0].State != "assembled" || len(view.Keys[0].Held) != 0 {
		t.Fatalf("the standby's view %+v", view)
	}
	var signed struct {
		Receipt []byte `json:"receipt"`
	}
	if code := r.standbyGet(t, "/v1/genome/receipt?key_id="+keyID, &signed); code != http.StatusOK {
		t.Fatalf("receipt: %d", code)
	}
	var rc struct {
		Schema     string `json:"schema"`
		DecisionID string `json:"decision_id"`
		Custody    struct {
			Threshold int `json:"threshold"`
			Releases  []struct {
				Index uint32 `json:"index"`
			} `json:"releases"`
		} `json:"custody"`
	}
	if err := json.Unmarshal(signed.Receipt, &rc); err != nil {
		t.Fatal(err)
	}
	if rc.Schema != "vault-genome/restore-receipt/v2" || rc.DecisionID != "" || rc.Custody.Threshold != 2 || len(rc.Custody.Releases) != 2 {
		t.Fatalf("the standby's receipt %s", signed.Receipt)
	}

	// The policy is spent on each custodian: moving again takes a new one.
	var again custodianReport
	out, err := runJSON(t, &again, bins.sagvd, "failover", "-config", r.custodians[0].cfg, "-policy", r.policy, "-outbox", r.outbox)
	if err == nil || !strings.Contains(out, "already carried out") {
		t.Fatalf("a spent policy ran again: %v\n%s", err, out)
	}
	// And a custodian that comes after the key was assembled — the one
	// that was thought lost — finds the restore done and its share not
	// needed.
	late := filepath.Join(t.TempDir(), "report-3.json")
	three := r.failover(t, 3, late, "60s", "")
	rep := readCustodianReport(t, three, late)
	if code := exitCode(three); code != 0 || rep.Status != "restored" || rep.Custody == nil || rep.Custody.ShareUsed == nil || *rep.Custody.ShareUsed {
		t.Fatalf("the custodian that came late: exit %d, %+v, custody %+v\n%s", code, rep, rep.Custody, three.log.String())
	}
}

// One custodian alone gives no key, and a second share from the same
// custodian is refused: a custodian has one. Nothing is restored, and
// the standby says whose share it refused.
func TestLiveCustody_OneCustodianGivesNothingHoweverOftenItReleases(t *testing.T) {
	r := newCustodyRig(t, "30s")
	r.attacked(t)
	report := filepath.Join(t.TempDir(), "report.json")
	alone := r.failover(t, 1, report, "4s", "")
	rep := readCustodianReport(t, alone, report)
	if code := exitCode(alone); code != 1 || rep.Status != "failed" || !strings.Contains(rep.Error, "custodian 1: no confirmed restore within 4s") {
		t.Fatalf("one custodian alone: exit %d, %+v\n%s", code, rep, alone.log.String())
	}
	if rep.Custody == nil || len(rep.Custody.Released) != 1 {
		t.Fatalf("custody %+v", rep.Custody)
	}

	// The same custodian with another audit log — as one brought back from
	// a copy that does not know it has released — releases again.
	raw, err := os.ReadFile(r.custodians[0].cfg)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["crosscloud"].(map[string]any)["audit_log_path"] = filepath.Join(t.TempDir(), "another-audit.db")
	again := r.failover(t, 1, report, "4s", writeJSON(t, "sagvd-custodian-1-again.json", cfg))
	rep = readCustodianReport(t, again, report)
	if code := exitCode(again); code != 1 || rep.Status != "failed" {
		t.Fatalf("the same custodian again: exit %d, %+v\n%s", code, rep, again.log.String())
	}

	var view custodyView
	if code := r.standbyGet(t, "/v1/crosscloud/custody", &view); code != http.StatusOK {
		t.Fatalf("custody view: %d", code)
	}
	if len(view.Keys) != 1 || view.Keys[0].State != "collecting" || len(view.Keys[0].Held) != 1 || view.Keys[0].Held[0].Index != 1 {
		t.Fatalf("the standby's view %+v", view)
	}
	if len(view.Keys[0].Refused) == 0 || view.Keys[0].Refused[0].Custodian != "custodian-1" || !strings.Contains(view.Keys[0].Refused[0].Reason, "custodian 1's share of this key was taken already") {
		t.Fatalf("the share the standby refused %+v", view.Keys[0].Refused)
	}
	if entries, err := os.ReadDir(r.restored); err != nil || len(entries) != 0 {
		t.Fatalf("the standby restored %v (%v)", entries, err)
	}
	if code := r.standbyGet(t, "/v1/genome/receipt?key_id="+view.Keys[0].KeyID, nil); code != http.StatusNotFound {
		t.Fatalf("a receipt for a key that was never assembled: %d", code)
	}
}

// A custodian whose own share is spoiled names the fault on its record
// and releases nothing; the other two give the key.
func TestLiveCustody_ASpoiledShareIsNamedAndTheOthersRestore(t *testing.T) {
	r := newCustodyRig(t, "30s")
	r.attacked(t)

	// Custodian two's copy of the outbox: the records and the shares, no
	// bundle, and in the newest shares its own envelope replaced.
	spoiled := t.TempDir()
	entries, err := os.ReadDir(r.outbox)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".genome") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(r.outbox, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == "gen-000001.genome.shares" {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			shares := doc["shares"].([]any)
			shares[1].(map[string]any)["ciphertext"] = shares[0].(map[string]any)["ciphertext"]
			if raw, err = json.Marshal(doc); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(spoiled, e.Name()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r.custodians[1].outbox = spoiled

	reports := make([]string, 3)
	procs := make([]*proc, 3)
	for i := range procs {
		reports[i] = filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i+1))
		wait := "60s"
		if i == 1 {
			wait = "6s" // it releases nothing, and so has no restore of its own to confirm
		}
		procs[i] = r.failover(t, i+1, reports[i], wait, "")
	}
	for _, i := range []int{0, 2} {
		rep := readCustodianReport(t, procs[i], reports[i])
		if code := exitCode(procs[i]); code != 0 || rep.Status != "restored" || rep.Custody == nil || !*rep.Custody.ShareUsed {
			t.Fatalf("%s: exit %d, %+v\n%s", procs[i].name, code, rep, procs[i].log.String())
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: restore %+v", procs[i].name, rep.Restore)
		}
	}
	rep := readCustodianReport(t, procs[1], reports[1])
	if code := exitCode(procs[1]); code != 1 || rep.Status != "failed" || !strings.Contains(rep.Error, "does not vouch for key") || rep.Custody == nil || len(rep.Custody.Released) != 0 {
		t.Fatalf("the custodian with the spoiled share: exit %d, %+v\n%s", code, rep, procs[1].log.String())
	}
	// Its record: the decision, the handshake and the attestation, the
	// fault, the refusal.
	if ok, events := r.custodians[1].auditVerify(t); !ok || events != 5 {
		t.Fatalf("its audit log: ok=%v events=%d, want 5", ok, events)
	}
	if log := procs[1].log.String(); !strings.Contains(log, "this custodian's share does not check") {
		t.Fatalf("the fault is not in its log:\n%s", log)
	}
}

// The rest of step 6 on the release binaries. The sentinel deals three
// generations; each custodian takes its shares, says so in its word and
// names in it the key of its next share, and the heartbeat says who holds
// what. The policy has a custodian keep its shares of two generations:
// once the third is dealt, the key the envelope of its share of the first
// was dealt to is destroyed — on the custodian's record, and on its disk,
// where the record of a destroyed key stands in the key's place and
// nothing is left that opens that envelope. A failover after that goes as
// it did: the primary is lost and a custodian with it, and the two that
// remain give the key of the newest generation, each from an envelope
// dealt to a key of its own.
func TestLiveCustody_AKeyForEachShareAndTheOldKeysDestroyed(t *testing.T) {
	r := newCustodyRig(t, "30s")
	reports := make([]string, 3)
	procs := make([]*proc, 3)
	for i := range procs {
		reports[i] = filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i+1))
		procs[i] = r.failover(t, i+1, reports[i], "60s", "")
	}
	primary := r.sentinel(t)
	for g, weights := range []string{"", "lora weights, epoch 2", "lora weights, epoch 3"} {
		if weights != "" {
			if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte(weights), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		waitFor(t, 20*time.Second, fmt.Sprintf("generation %d", g), func() bool { return r.records(t) >= g+1 })
		r.waitHeld(t, uint64(g), 1, 2, 3)
	}
	if n := r.records(t); n != 3 {
		t.Fatalf("the sentinel sealed %d generations, want 3: no custodian had a fault to seal anew for\n%s", n, primary.log.String())
	}

	// The heartbeat: under which policy, and who holds what.
	h, _ := r.heartbeat(t)
	if h.Schema != "vault-genome/heartbeat/v2" || h.Last == nil || h.Last.Generation != 2 || h.Custody == nil || h.Custody.PolicySerial != 1 {
		t.Fatalf("the heartbeat %+v", h)
	}
	for i, holder := range h.Custody.Holders {
		if int(holder.Index) != i+1 || holder.Custodian != r.custodians[i].kid || holder.Word == 0 || holder.Held == nil || *holder.Held != 2 || holder.Fault != nil {
			t.Fatalf("the heartbeat's word of custodian %d: %+v", i+1, holder)
		}
	}

	for i, c := range r.custodians {
		// Its shares of the second and the third generation went to keys it
		// named in its words: a key for each, and neither its escrow key of
		// the policy.
		first, second, third := r.dealtTo(t, 0, i+1), r.dealtTo(t, 1, i+1), r.dealtTo(t, 2, i+1)
		if !second.word || !third.word || slices.Contains([]string{first.tag, third.tag, c.escrowTag}, second.tag) || slices.Contains([]string{first.tag, c.escrowTag}, third.tag) {
			t.Fatalf("custodian %d: its shares were dealt to %+v, %+v, %+v; its escrow key of the policy is %s", i+1, first, second, third, c.escrowTag)
		}
		// The key its share of the first generation was dealt to is
		// destroyed. On its record:
		waitFor(t, 20*time.Second, fmt.Sprintf("custodian %d recording the destruction of the key of its share of generation 0", i+1), func() bool {
			for _, e := range c.auditEvents(t) {
				var p shareDestroyed
				if e.Kind != "KEY_SHARE_DESTROYED" || json.Unmarshal(e.Payload, &p) != nil {
					continue
				}
				// On the standby's word that it holds the third generation
				// whole, under its chip's report.
				if p.PolicySerial == 1 && int(p.Index) == i+1 && p.EscrowKey == first.tag && slices.Equal(p.Generations, []uint64{0}) &&
					p.Standby != nil && p.Standby.Generation == 2 && len(p.Standby.EvidenceSHA256) == 64 {
					return true
				}
			}
			return false
		})
		// And on its disk: the record of a destroyed key in the place of
		// that key and of its escrow key of the policy, and the keys of the
		// two generations it keeps still sealed to it.
		var keys map[string][]string
		kept := func() bool {
			keys = c.keys(t)
			return slices.Equal(keys[first.tag], []string{"destroyed"}) && slices.Equal(keys[c.escrowTag], []string{"destroyed"}) &&
				slices.Equal(keys[second.tag], []string{"sealed"}) && slices.Equal(keys[third.tag], []string{"sealed"})
		}
		for deadline := time.Now().Add(20 * time.Second); !kept(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("custodian %d: its keys on disk %v; generation 0 was dealt to %s, 1 to %s, 2 to %s, and its escrow key of the policy is %s", i+1, keys, first.tag, second.tag, third.tag, c.escrowTag)
			}
		}
	}

	// The primary is lost, and custodian three with it: stopped by a
	// signal, it says so and exits 0.
	if _, killed := procs[2].stop(); killed {
		t.Fatalf("custodian 3 ignored SIGTERM\n%s", procs[2].log.String())
	}
	if rep := readCustodianReport(t, procs[2], reports[2]); exitCode(procs[2]) != 0 || rep.Status != "stopped" {
		t.Fatalf("custodian 3 stopped: exit %d, %+v\n%s", exitCode(procs[2]), rep, procs[2].log.String())
	}
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}

	var keyID string
	for n, p := range procs[:2] {
		rep := readCustodianReport(t, p, reports[n])
		if code := exitCode(p); code != 0 || rep.Status != "restored" {
			t.Fatalf("%s exited %d: %+v\n%s", p.name, code, rep, p.log.String())
		}
		if rep.Genome == nil || rep.Genome.Generation != 2 {
			t.Fatalf("%s: genome %+v, want generation 2", p.name, rep.Genome)
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: restore %+v", p.name, rep.Restore)
		}
		c := rep.Custody
		if c == nil || int(c.Index) != n+1 || c.ShareUsed == nil || !*c.ShareUsed || len(c.Releases) != 2 || c.Releases[0].Index != 1 || c.Releases[1].Index != 2 {
			t.Fatalf("%s: custody %+v", p.name, c)
		}
		keyID = rep.Genome.KeyID
		// Its record: the three shares it took and the keys it destroyed,
		// and then the failover.
		held, destroyed, after, total := r.custodians[n].record(t)
		if held != 3 || destroyed == 0 || !slices.Equal(after, failoverKinds) || rep.AuditChainLength != total {
			t.Fatalf("%s: its record: %d shares held, %d keys destroyed, then %v; %d events, the report says %d", p.name, held, destroyed, after, total, rep.AuditChainLength)
		}
	}
	restored, err := os.ReadFile(filepath.Join(r.restored, keyID, "adapter", "adapter_model.safetensors"))
	if err != nil || string(restored) != "lora weights, epoch 3" {
		t.Fatalf("the standby restored %q (%v)", restored, err)
	}
	var view custodyView
	if code := r.standbyGet(t, "/v1/crosscloud/custody", &view); code != http.StatusOK {
		t.Fatalf("custody view: %d", code)
	}
	if view.Threshold != 2 || view.Assembling != keyID || len(view.Keys) != 1 || view.Keys[0].State != "assembled" {
		t.Fatalf("the standby's view %+v", view)
	}
}

// replicate copies to the standby's own copy of the outbox what reached it
// of a generation: its seal record and its shares, and, when whole is
// set, its bundle.
func (r *custodyRig) replicate(t *testing.T, generation int, whole bool) {
	t.Helper()
	names := []string{fmt.Sprintf("gen-%06d.genome.shares", generation), fmt.Sprintf("gen-%06d.seal.json", generation)}
	if whole {
		names = append([]string{fmt.Sprintf("gen-%06d.genome", generation)}, names...)
	}
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(r.outbox, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.replica, name+".part"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(r.replica, name+".part"), filepath.Join(r.replica, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// behind brings the rig to a standby whose copy of the outbox is behind:
// the three custodians run and hold their shares of three generations;
// the records and the shares of all three reached the standby, and the
// bundle of the first alone — bundles are large and travel slowly. By
// the sentinel's records the first generation is past the two a
// custodian keeps. Each custodian has asked the standby and was told
// that it holds the first generation whole, and has said why it keeps
// the key. It returns the custodians, their reports, the sentinel and
// the adapter of the first generation.
func (r *custodyRig) behind(t *testing.T) (procs []*proc, reports []string, primary *proc, first []byte) {
	t.Helper()
	adapter := filepath.Join(r.state, "adapter", "adapter_model.safetensors")
	first, err := os.ReadFile(adapter)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		reports = append(reports, filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i)))
		procs = append(procs, r.failover(t, i, reports[i-1], "60s", ""))
	}
	primary = r.sentinel(t)
	for g, weights := range []string{"", "lora weights, epoch 2", "lora weights, epoch 3"} {
		if weights != "" {
			if err := os.WriteFile(adapter, []byte(weights), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		waitFor(t, 20*time.Second, fmt.Sprintf("generation %d", g), func() bool { return r.records(t) >= g+1 })
		r.waitHeld(t, uint64(g), 1, 2, 3)
		r.replicate(t, g, g == 0)
	}
	for i, p := range procs {
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian %d saying that it keeps the key of generation 0 for the standby", i+1), func() bool {
			return strings.Contains(p.log.String(), "the standby holds generation 0 whole: what opens it and the 1 before it is kept")
		})
		c := r.custodians[i]
		if d := r.dealtTo(t, 0, i+1); !slices.Equal(c.keys(t)[d.tag], []string{"sealed"}) {
			t.Fatalf("custodian %d: the key its share of generation 0 was dealt to, %s, is %v on its disk; the standby holds no later generation whole", i+1, d.tag, c.keys(t)[d.tag])
		}
	}
	return procs, reports, primary, first
}

// A standby whose copy of the outbox is behind loses nothing. The
// custodians saw three generations and the standby holds the first alone
// whole; when the primary is lost, that generation is the one the standby
// can restore, and the custodians still hold what opens their shares of
// it: no key of a generation is destroyed before the standby holds a
// later one whole.
func TestLiveCustody_AStandbyThatIsBehindLosesNothing(t *testing.T) {
	r := newCustodyRigWithReplica(t, "30s", t.TempDir())
	procs, reports, primary, first := r.behind(t)

	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}
	var keyID string
	used := 0
	for n, p := range procs {
		rep := readCustodianReport(t, p, reports[n])
		if code := exitCode(p); code != 0 || rep.Status != "restored" || rep.Genome == nil || rep.Genome.Generation != 0 {
			t.Fatalf("%s exited %d: %+v, genome %+v\n%s", p.name, code, rep, rep.Genome, p.log.String())
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: restore %+v", p.name, rep.Restore)
		}
		if rep.Custody != nil && rep.Custody.ShareUsed != nil && *rep.Custody.ShareUsed {
			used++
		}
		keyID = rep.Genome.KeyID
	}
	if used != 2 {
		t.Fatalf("%d custodians' shares gave the key, want 2", used)
	}
	restored, err := os.ReadFile(filepath.Join(r.restored, keyID, "adapter", "adapter_model.safetensors"))
	if err != nil || !bytes.Equal(restored, first) {
		t.Fatalf("the standby restored %q (%v), want the first generation's adapter", restored, err)
	}
}

// A standby that catches up lets the keys go. While it holds the first
// generation alone, the custodians keep what opens their shares of it;
// once the bundles of the next two have reached it, each custodian asks
// again, is told under the standby's chip's report that it holds the
// third generation whole, and destroys the key of the first: the record
// names that word. The failover after it restores the third generation.
func TestLiveCustody_AStandbyThatCatchesUpLetsTheKeysGo(t *testing.T) {
	r := newCustodyRigWithReplica(t, "30s", t.TempDir())
	procs, reports, primary, _ := r.behind(t)

	r.replicate(t, 1, true)
	r.replicate(t, 2, true)
	for i, c := range r.custodians {
		d := r.dealtTo(t, 0, i+1)
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian %d destroying the key of generation 0 on the standby's word", i+1), func() bool {
			return c.destroyedOn(t, d.tag, 2) && slices.Equal(c.keys(t)[d.tag], []string{"destroyed"})
		})
	}

	if _, killed := procs[2].stop(); killed {
		t.Fatalf("custodian 3 ignored SIGTERM\n%s", procs[2].log.String())
	}
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}
	var keyID string
	for n, p := range procs[:2] {
		rep := readCustodianReport(t, p, reports[n])
		if code := exitCode(p); code != 0 || rep.Status != "restored" || rep.Genome == nil || rep.Genome.Generation != 2 {
			t.Fatalf("%s exited %d: %+v, genome %+v\n%s", p.name, code, rep, rep.Genome, p.log.String())
		}
		keyID = rep.Genome.KeyID
	}
	restored, err := os.ReadFile(filepath.Join(r.restored, keyID, "adapter", "adapter_model.safetensors"))
	if err != nil || string(restored) != "lora weights, epoch 3" {
		t.Fatalf("the standby restored %q (%v)", restored, err)
	}
}
