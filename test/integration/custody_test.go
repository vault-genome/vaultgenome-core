//go:build integration

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Continuity Drill under custody, live and local (ADR 0042, step 8):
// no one machine holds a genome's key. The primary's sentinel (`acpctl
// sentinel watch --policy …`, under the operator's policy) deals the key
// of every generation to three custodians in shares; each custodian is a release
// authority of its own (`sagvd failover`, its own keys, its own audit
// log); the standby (`acp-bootstrap` with a `custody` section) takes the
// key only in their shares. When the primary is lost, and a custodian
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
}

type custodyRig struct {
	x          *xcc
	state      string
	outbox     string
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
	x := newXCC(t)
	r := &custodyRig{x: x, outbox: filepath.Join(t.TempDir(), "outbox"), restored: t.TempDir()}
	if err := os.MkdirAll(r.outbox, 0o755); err != nil {
		t.Fatal(err)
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
		"genome": map[string]any{"bundle_dir": r.outbox, "restore_dir": r.restored, "rescan_seconds": 1,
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
		issue = append(issue, "--custodian", fmt.Sprintf("identity=%s,endpoint=https://custodian-%d.example:8443,place=site-%d", c.identity, i, i))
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
// in its own process and sealed to its TEE, and the standby pinned.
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
	c.escrowPEM = filepath.Join(dir, "escrow.pem")
	writeSecret(t, c.escrowPEM, []byte(id["key_escrow_public_key_pem"]))
	c.auditPEM = filepath.Join(dir, "audit.pem")
	writeSecret(t, c.auditPEM, []byte(id["audit_public_key_pem"]))
	return c
}

// sentinel starts the primary's sentinel, dealing every generation's key
// to the three custodians, in the order of the policy.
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
	return startProc(t, fmt.Sprintf("sagvd failover (custodian %d)", i), bins.sagvd, "failover", "-config", cfg, "-policy", r.policy,
		"-outbox", c.outbox, "-poll", "200ms", "-confirm-wait", confirmWait, "-report", report)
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
// touch the canary: the sentinel reports the compromise and stops.
func (r *custodyRig) attacked(t *testing.T) {
	t.Helper()
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 1", func() bool { return r.records(t) >= 2 })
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
	r.attacked(t)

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
		// On each custodian's own record: the decision, the release (three
		// events), the confirmation.
		if ok, events := r.custodians[n].auditVerify(t); !ok || events != 5 || rep.AuditChainLength != 5 {
			t.Fatalf("%s: audit log ok=%v events=%d report=%d, want 5", p.name, ok, events, rep.AuditChainLength)
		}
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
