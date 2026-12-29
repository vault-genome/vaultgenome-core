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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// The Continuity Drill under custody, live and local (ADR 0042): no one
// machine holds a genome's key. The primary's sentinel (`acpctl sentinel
// watch --policy …`, under the operator's policy) deals the key of every
// generation to three custodians in shares, each share to a key its
// custodian named in a signed word. Each custodian is a release authority
// of its own (`sagvd failover`, its own keys, its own audit log): between
// failovers it takes its shares, answers the sentinel that asks what it
// holds, and destroys the keys the policy no longer has it keep. The
// standby (`acp-bootstrap` with a `custody` section) takes the key only
// in their shares. When the primary is lost, and a custodian with it, the
// two that remain each decide by themselves and each release their own
// share, and the standby assembles the key inside its TEE.

// custodianReport is what `sagvd failover` prints on a custodian.
type custodianReport struct {
	Status  string `json:"status"`
	Error   string `json:"error"`
	Trigger struct {
		Kind    string `json:"kind"`
		Tripped []struct {
			Target string `json:"target"`
		} `json:"tripped"`
	} `json:"trigger"`
	Decision struct {
		Decision   string `json:"decision"`
		Reason     string `json:"reason"`
		DecisionID string `json:"decision_id"`
	} `json:"decision"`
	Release *struct {
		TokenID string `json:"token_id"`
	} `json:"release"`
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
		TakenUp    bool     `json:"taken_up"`
		Released   []string `json:"released"`
		ShareUsed  *bool    `json:"share_used"`
		Sharing    string   `json:"sharing"`
		Releases   []struct {
			Index     uint32 `json:"index"`
			Custodian string `json:"custodian"`
			TokenID   string `json:"token_id"`
		} `json:"releases"`
		SteppedBack []struct {
			KeyID      string `json:"key_id"`
			Generation uint64 `json:"generation"`
			Refusals   []struct {
				Index     uint32 `json:"index"`
				Custodian string `json:"custodian"`
				RefusalID string `json:"refusal_id"`
				Reason    string `json:"reason"`
			} `json:"refusals"`
		} `json:"stepped_back"`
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
	// site is the place a policy names it at (place=…), its own wherever
	// the machine stands.
	site string
	// ca is its deployment's CA, which its word's certificate is of; and
	// wordCAs, when it answers its word over TLS, the bundle a client holds
	// it to (custodyRig.wordCAs).
	ca, wordCAs string
	// teeSeed is the file the key of its (simulated) chip comes from
	// (tee.seed_path): what signs its chip's reports, and nothing else —
	// the chip's measurement is of the image it runs.
	teeSeed string
	// redealings is where it keeps what it says and is dealt in the
	// re-dealings of its set (crosscloud.custody.redealings_dir), under a
	// policy with a reserve.
	redealings string
	// configFor writes this custodian's config again with another machine
	// pinned as the standby it releases to: what an operator changes on a
	// custodian's host when the next policy names the next standby.
	configFor func(name string, standby map[string]string) string
	// stopList is the file it reads the operator's stop list in: the rig's,
	// which every machine reads, or one of its own; and console is then
	// where it answers people's consoles (custodyRig.consoles).
	stopList, console string
}

type custodyRig struct {
	x      *xcc
	state  string
	outbox string
	// replica is the standby's copy of the outbox: the outbox itself, read
	// in place, unless a test keeps a copy of its own to hold back.
	replica  string
	restored string
	canary   string
	seed     string
	policy   string
	// arming is the digest of the record of what the sentinel's tripwires
	// were armed with, as the policy names it.
	arming     string
	custodians []*custodianHost
	// reserve are the machines of the policy's reserve, in its order; and
	// redealings says that every machine keeps the re-dealings of its set.
	reserve    []*custodianHost
	redealings bool
	// wordCAs, when the rig names it, is the bundle of every machine's CA:
	// each machine answers its word over TLS under a certificate of its own
	// deployment's CA and holds the others to the bundle (peer_ca), as
	// machines that do not share one loopback do.
	wordCAs string
	// consoles says that every machine answers people's consoles (ADR 0046)
	// and has the operator's stop list in a file of its own, which its
	// console writes: a list the operator issues reaches it from there alone.
	consoles bool
	door     string // the gate command of a standby of this rig
	destCfg  string // the standby's configuration: what it is started with, and started again
	// What the standby goes on with after a restore (ADR 0041 under ADR
	// 0042, decision 11), when the rig has it do so: its own sentinel's
	// key and (simulated) TEE, as the policy names them, its outbox, its
	// canary, and where the process ID of its sentinel is written.
	goesOn *standbyOwn
}

// standbyOwn is the standby's own sentinel as a rig provisions it.
type standbyOwn struct {
	seed, pub                string
	teeSeed                  string
	measurement, attestorPub string
	outbox, canary, pidFile  string
	log                      string
}

// standbyDescriptor is the workload descriptor of the standby's sentinel.
const standbyDescriptor = "standby-drill-v1"

// custodyRigOptions shape a custody rig: a standby that reads a copy of
// the outbox of its own, which the test fills; a standby that goes on by
// itself after a restore, its sentinel named in the policy.
type custodyRigOptions struct {
	replica string
	goesOn  bool
	// life is how long a custodian's decision is open under the rig's
	// policy (`acpctl failover issue --decision-life`); fifteen minutes,
	// the policy's own default, when empty.
	life string
	// quarantine is how long before the trigger the rig's policy
	// distrusts what was sealed (`acpctl failover issue --quarantine`);
	// none when empty.
	quarantine string
	// grace is how long a sentinel that said `stopped` stands the
	// custodians down under the rig's policy (`acpctl failover issue
	// --stopped-grace`); without end when empty.
	grace string
	// lostAfter is how long a custodian goes without an answer of another
	// before it holds it lost under the rig's policy (`acpctl failover
	// issue --lost-after`); five minutes, the policy's own default, when
	// empty.
	lostAfter string
	// reserve is how many machines the rig's policy names in its reserve
	// (`acpctl failover issue --reserve`), each provisioned as a custodian
	// is: under such a policy every machine keeps the re-dealings of its set
	// (crosscloud.custody.redealings_dir), and the standby follows the set
	// in force by the lineage, holding every machine's (simulated) TEE to
	// the policy (custody.insecure_simulated_custodians).
	reserve int
	// reserveOn is the image — the workload descriptor of the (simulated)
	// chip — the machines of the reserve are provisioned and run on, when
	// it is not the custodians': the policy pins the custodians' image for
	// them all the same, the one the operator expects there.
	reserveOn string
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
	return newCustodyRigWith(t, timeout, custodyRigOptions{replica: replica})
}

// newCustodyRigWith is newCustodyRig as the options shape it.
func newCustodyRigWith(t *testing.T, timeout string, o custodyRigOptions) *custodyRig {
	t.Helper()
	replica := o.replica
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
	r.door = door
	r.canary = filepath.Join(t.TempDir(), "canary")
	writeSecret(t, r.canary, []byte("no process reads this"))

	// The standby: given the policy in place of one authority's key. Its
	// bundle directory is a copy of the whole outbox; here it reads it in
	// place.
	r.policy = filepath.Join(x.dir, "failover.json")
	genomeCfg := map[string]any{"bundle_dir": r.replica, "restore_dir": r.restored, "rescan_seconds": 1,
		"gate": map[string]any{"command": []string{door, "{genome}"}, "atol": 1e-3, "rtol": 1e-3, "required": true}}
	var standbySentinel []string
	if o.goesOn {
		standbySentinel = r.standbyGoesOn(t, genomeCfg)
	}
	standbyCustody := map[string]any{"policy_path": r.policy, "operator_kid": "operator-1", "operator_public_key_path": x.operatorPEM}
	if r.redealings = o.reserve > 0; r.redealings {
		standbyCustody["insecure_simulated_custodians"] = true
	}
	destCfg := x.destinationConfig(t, "standby", map[string]any{
		"source_authority": map[string]any{},
		"custody":          standbyCustody,
		"genome":           genomeCfg,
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
	if o.life != "" {
		issue = append(issue, "--decision-life", o.life)
	}
	if o.quarantine != "" {
		issue = append(issue, "--quarantine", o.quarantine)
	}
	if o.grace != "" {
		issue = append(issue, "--stopped-grace", o.grace)
	}
	if o.lostAfter != "" {
		issue = append(issue, "--lost-after", o.lostAfter)
	}
	for i := 1; i <= 3; i++ {
		c := r.newCustodian(t, i, id)
		c.site = fmt.Sprintf("site-%d", i)
		r.custodians = append(r.custodians, c)
		issue = append(issue, "--custodian", fmt.Sprintf("identity=%s,endpoint=%s,place=%s", c.identity, c.endpoint(c.listen), c.site))
	}
	image := vaultDescriptor
	if o.reserveOn != "" {
		image = o.reserveOn
	}
	for j := 1; j <= o.reserve; j++ {
		c := r.newMachineOn(t, 0, fmt.Sprintf("reserve-%d", j), id, image)
		c.site = fmt.Sprintf("site-%d", 3+j)
		r.reserve = append(r.reserve, c)
		pinned := c.identity
		if image != vaultDescriptor {
			pinned = pinnedTo(t, c, r.custodians[0])
		}
		issue = append(issue, "--reserve", fmt.Sprintf("identity=%s,endpoint=%s,place=%s", pinned, c.endpoint(c.listen), c.site))
	}
	r.seed = filepath.Join(t.TempDir(), "sentinel.seed")
	pub := filepath.Join(t.TempDir(), "sentinel.pem")
	acpctl(t, "sentinel", "keygen", "--out", r.seed, "--pub", pub)
	// The tripwires are armed before the policy is signed, and the policy
	// names what they were armed with (ADR 0043): the watch then stands on
	// that record, and the custodians count nothing said on another.
	var armed struct {
		Arming string `json:"arming"`
	}
	if out, err := runJSON(t, &armed, bins.acpctl, "sentinel", "arm", "--outbox", r.outbox, "--key", r.seed, "--tripwire", r.canary); err != nil || len(armed.Arming) != 64 {
		t.Fatalf("sentinel arm: %v\n%s", err, out)
	}
	r.arming = armed.Arming
	acpctl(t, append(append(issue, "--sentinel-pub", pub, "--sentinel-arming", r.arming), standbySentinel...)...)
	if out := acpctl(t, "failover", "verify", "--in", r.policy, "--pubkey", x.operatorPEM, "--kid", "operator-1"); !strings.Contains(out, "stands") || !strings.Contains(out, "custodian-3") {
		t.Fatalf("failover verify: %s", out)
	}
	r.destCfg = destCfg
	x.startDestination(t, destCfg)
	return r
}

// holdGate has the standby's gate wait: its door answers nothing until the
// function returned is called. A restore then stands between the key and
// the receipt for as long as the test needs.
func (r *custodyRig) holdGate(t *testing.T) (letGo func()) {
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

// restartStandby kills the standby and starts it again as it was started:
// what it held in memory — handshakes, shares, keys, the name of what it
// was assembling — is gone.
func (r *custodyRig) restartStandby(t *testing.T) {
	t.Helper()
	r.x.dest.kill()
	r.x.startDestination(t, r.destCfg)
}

// newCustodian provisions custodian i as docs/operator/07_failover.md,
// §5, says: a release host with its own signing and audit keys, an escrow
// key made in its own process and sealed to its TEE, a directory for the
// keys its shares are dealt to, an address it answers the sentinel at,
// and the standby pinned.
func (r *custodyRig) newCustodian(t *testing.T, i int, standby map[string]string) *custodianHost {
	t.Helper()
	return r.newMachine(t, i, fmt.Sprintf("custodian-%d", i), standby)
}

// newMachine provisions a machine of the policy as a custodian is
// provisioned, signing as kid: custodian i (from 1), or a machine of the
// reserve (index 0 until a re-dealing brings it into a place). Under a
// policy with a reserve it keeps the re-dealings of its set where its
// config says.
func (r *custodyRig) newMachine(t *testing.T, i int, kid string, standby map[string]string) *custodianHost {
	t.Helper()
	return r.newMachineOn(t, i, kid, standby, vaultDescriptor)
}

// newMachineOn is newMachine on a (simulated) chip running the image
// whose workload descriptor that is: the chip's measurement is of it, and
// what the machine seals it seals to that measurement.
func (r *custodyRig) newMachineOn(t *testing.T, i int, kid string, standby map[string]string, image string) *custodianHost {
	t.Helper()
	x := r.x
	c := &custodianHost{index: i, kid: kid, outbox: r.outbox, wordCAs: r.wordCAs}
	tree := keygenSuite(t, "")
	c.ca = filepath.Join(tree, "shared", "tls", "ca.crt")
	c.teeSeed = filepath.Join(tree, "sagvd", "tee_seed")
	dir := t.TempDir()
	if r.redealings {
		c.redealings = filepath.Join(dir, "re-dealings")
	}
	attPath := filepath.Join(dir, "standby_attestor.pem")
	writeSecret(t, attPath, []byte(standby["attestor_public_key_pem"]))
	registry := writeJSON(t, "verifiers.json", map[string]any{"verifiers": []map[string]any{{
		"provider": standby["tee_provider"], "attestor_pubkey_path": attPath, "expected_measurement_hex": standby["measurement_hex"]}}})
	allow := writeJSON(t, "allow.json", map[string]any{"version": "drill-policy-v1", "allowed": map[string]any{standby["tee_provider"]: []string{standby["measurement_hex"]}}})
	c.auditLog = filepath.Join(dir, "xcc-audit.db")
	c.keysDir, c.listen = filepath.Join(dir, "share-keys"), loopback(t)
	c.stopList = x.stopList
	if r.consoles {
		first, err := os.ReadFile(x.stopList)
		if err != nil {
			t.Fatal(err)
		}
		c.console, c.stopList = loopback(t), filepath.Join(dir, "operator", "stop.json")
		if err := os.Mkdir(filepath.Dir(c.stopList), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.stopList, first, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Every machine of a rig is held, when its test ends, to the rule of
	// every key it destroyed (unnamedShares): the processes of the test are
	// stopped by then, and the log is where it was.
	t.Cleanup(func() {
		if info, err := os.Stat(c.auditLog); err != nil || info.Size() == 0 || t.Failed() {
			return
		}
		for _, lost := range unnamedShares(c.auditEvents(t)) {
			t.Errorf("%s: %s", c.kid, lost)
		}
	})
	sec := func(p ...string) string { return filepath.Join(append([]string{x.secrets}, p...)...) }
	build := func(escrowPath, registry, allow string) map[string]any {
		cfg := vaultConfig(tree, loopback(t), loopback(t), loopback(t))
		cfg["tee"].(map[string]any)["workload_descriptor"] = image
		keys := cfg["keys"].(map[string]any)
		keys["authority_signing"].(map[string]any)["kid"] = c.kid
		keys["audit_signing"].(map[string]any)["kid"] = c.kid + "-audit"
		xc := map[string]any{
			"enabled": true, "audit_log_path": c.auditLog,
			"operator_stop":                   map[string]any{"kid": "operator-1", "public_key_path": x.operatorPEM, "list_path": c.stopList},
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
			custody := map[string]any{"keys_dir": c.keysDir, "listen_address": c.listen}
			if c.redealings != "" {
				custody["redealings_dir"] = c.redealings
			}
			if c.console != "" {
				custody["console"] = map[string]any{"listen_address": c.console, "dir": filepath.Join(dir, "console")}
			}
			if c.wordCAs != "" {
				custody["tls"] = map[string]any{"enabled": true, "server_cert": filepath.Join(tree, "sagvd", "tls", "server.crt"),
					"server_key": filepath.Join(tree, "sagvd", "tls", "server.key")}
				custody["peer_ca"] = c.wordCAs
			}
			xc["custody"] = custody
		}
		cfg["crosscloud"] = xc
		return cfg
	}
	escrowSealed := filepath.Join(dir, "escrow.sealed")
	var provisioned struct {
		EscrowKey string `json:"escrow_key"`
	}
	if out, err := runJSON(t, &provisioned, bins.sagvd, "escrow-provision", "-config", writeJSON(t, "sagvd-provision.json", build("", registry, allow)),
		"-out", escrowSealed, "-pub", filepath.Join(dir, "escrow-local.pem")); err != nil {
		t.Fatalf("%s: escrow-provision: %v\n%s", c.kid, err, out)
	}
	c.cfg = writeJSON(t, fmt.Sprintf("sagvd-%s.json", c.kid), build(escrowSealed, registry, allow))
	c.configFor = func(name string, next map[string]string) string {
		nextAtt := filepath.Join(t.TempDir(), "standby_attestor.pem")
		writeSecret(t, nextAtt, []byte(next["attestor_public_key_pem"]))
		nextRegistry := writeJSON(t, "verifiers.json", map[string]any{"verifiers": []map[string]any{{
			"provider": next["tee_provider"], "attestor_pubkey_path": nextAtt, "expected_measurement_hex": next["measurement_hex"]}}})
		nextAllow := writeJSON(t, "allow.json", map[string]any{"version": "drill-policy-v1", "allowed": map[string]any{next["tee_provider"]: []string{next["measurement_hex"]}}})
		return writeJSON(t, name, build(escrowSealed, nextRegistry, nextAllow))
	}
	printed, err := exec.Command(bins.sagvd, "identity", "-config", c.cfg).Output()
	if err != nil {
		t.Fatalf("%s: sagvd identity: %v", c.kid, err)
	}
	c.identity = filepath.Join(dir, "identity.json")
	if err := os.WriteFile(c.identity, printed, 0o644); err != nil {
		t.Fatal(err)
	}
	id := identityOf(t, bins.sagvd, c.cfg)
	if id["authority_kid"] != c.kid || id["key_escrow_tag"] != provisioned.EscrowKey || id["key_escrow_public_key_pem"] == "" {
		t.Fatalf("%s: identity %+v", c.kid, id)
	}
	c.escrowFile, c.escrowTag = escrowSealed, id["key_escrow_tag"]
	c.escrowPEM = filepath.Join(dir, "escrow.pem")
	writeSecret(t, c.escrowPEM, []byte(id["key_escrow_public_key_pem"]))
	c.auditPEM = filepath.Join(dir, "audit.pem")
	writeSecret(t, c.auditPEM, []byte(id["audit_public_key_pem"]))
	return c
}

// endpoint is where the machine answers its word as a policy names it: at
// addr, its listener or a relay in front of it; over TLS when it answers
// so.
func (c *custodianHost) endpoint(addr string) string {
	if c.wordCAs != "" {
		return "https://" + addr
	}
	return "http://" + addr
}

// get asks the machine at its listener what another machine asks it: over
// TLS, holding it to the rig's bundle of CAs, when it answers so.
func (c *custodianHost) get(path string) (*http.Response, error) {
	if c.wordCAs == "" {
		return http.Get(c.endpoint(c.listen) + path)
	}
	raw, err := os.ReadFile(c.wordCAs)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%s holds no certificate", c.wordCAs)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	return client.Get(c.endpoint(c.listen) + path)
}

// pinnedTo is the identity the operator's policy pins c by when the
// operator expects there the image another machine runs: c's own, with the
// measurement of like's chip in place of c's.
func pinnedTo(t *testing.T, c, like *custodianHost) string {
	t.Helper()
	read := func(path string) map[string]any {
		raw, err := os.ReadFile(path)
		var id map[string]any
		if err == nil {
			err = json.Unmarshal(raw, &id)
		}
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return id
	}
	id, expected := read(c.identity), read(like.identity)
	m, ok := expected["tee_measurement_hex"].(string)
	if !ok || m == "" || m == id["tee_measurement_hex"] {
		t.Fatalf("%s's chip measures %v and %s's %v: want two measurements", c.kid, id["tee_measurement_hex"], like.kid, expected["tee_measurement_hex"])
	}
	id["tee_measurement_hex"] = m
	return writeJSON(t, c.kid+"-identity-pinned.json", id)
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
// place of its own config when one is given. How long it waits for the
// standby's receipt is the policy's to say: the life of its decision.
// askStandbyEvery is how often a custodian at a failover asks the standby
// what it holds.
const askStandbyEvery = 1500 * time.Millisecond

func (r *custodyRig) failover(t *testing.T, i int, report, cfg string) *proc {
	t.Helper()
	c := r.custodians[i-1]
	if cfg == "" {
		cfg = c.cfg
	}
	// It asks the standby what it holds whole no more often than the
	// standby answers one custodian.
	args := []string{"failover", "-config", cfg, "-policy", r.policy,
		"-outbox", c.outbox, "-poll", "200ms", "-ask-standby-every", askStandbyEvery.String(), "-report", report}
	if r.goesOn != nil {
		args = append(args, "-standby-outbox", r.goesOn.outbox)
	}
	return startProc(t, fmt.Sprintf("sagvd failover (custodian %d)", i), bins.sagvd, args...)
}

// standbyGoesOn provisions what the standby goes on with after a restore
// under custodians (ADR 0042, decision 11): its own sentinel's key and
// (simulated) TEE, an outbox of its own, and the one command
// acp-bootstrap runs once its gate has passed. The command starts that
// sentinel under the operator's policy — the policy that names it — on the
// restored tree, the bundle it was restored from as its parent; then
// training goes on: a new adapter, a moment later. It returns the flags
// that name the sentinel in the policy.
func (r *custodyRig) standbyGoesOn(t *testing.T, genomeCfg map[string]any) []string {
	t.Helper()
	own, flags := r.standbyOwnUnder(t, genomeCfg, r.policy, 's', "lora weights, epoch 3, trained on the standby")
	r.goesOn = own
	return flags
}

// standbyOwnUnder is standbyGoesOn for a standby the policy at policy names:
// its sentinel's chip from a seed of its own (seedByte, thirty-two times),
// and trained what training writes there once it goes on. It returns that
// sentinel, and the flags that name it in the policy.
func (r *custodyRig) standbyOwnUnder(t *testing.T, genomeCfg map[string]any, policy string, seedByte byte, trained string) (*standbyOwn, []string) {
	t.Helper()
	dir := t.TempDir()
	own := &standbyOwn{seed: filepath.Join(dir, "standby-sentinel.seed"), pub: filepath.Join(dir, "standby-sentinel.pem"),
		teeSeed: filepath.Join(dir, "standby-tee.seed"), attestorPub: filepath.Join(dir, "standby-attestor.pem"),
		outbox: filepath.Join(dir, "outbox"), canary: filepath.Join(dir, "canary"), pidFile: filepath.Join(dir, "sentinel.pid"),
		log: filepath.Join(dir, "sentinel.log")}
	acpctl(t, "sentinel", "keygen", "--out", own.seed, "--pub", own.pub)
	writeSecret(t, own.teeSeed, []byte(strings.Repeat(string(seedByte), 32)))
	var identity struct {
		MeasurementHex string `json:"measurement_hex"`
		AttestorPEM    string `json:"attestor_public_key_pem"`
	}
	if out, err := runJSON(t, &identity, bins.acpctl, "sentinel", "identity", "--tee", "simulated", "--tee-seed", own.teeSeed, "--workload-descriptor", standbyDescriptor); err != nil {
		t.Fatalf("sentinel identity: %v\n%s", err, out)
	}
	own.measurement = identity.MeasurementHex
	writeSecret(t, own.attestorPub, []byte(identity.AttestorPEM))
	if err := os.MkdirAll(own.outbox, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSecret(t, own.canary, []byte("no process reads this"))
	// q quotes a word for sh: in single quotes, each single quote of it
	// closed, escaped and opened again.
	q := func(word string) string { return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'" }
	script := filepath.Join(dir, "go-on.sh")
	body := "#!/bin/sh\n" +
		"# What the standby runs after a restore its gate passed: $1 the restored tree, $2 the bundle it came from.\n" +
		"# A later restore on a machine that already goes on starts nothing again.\n" +
		"[ -e " + q(filepath.Join(dir, "going-on")) + " ] && exit 0\n" +
		": > " + q(filepath.Join(dir, "going-on")) + "\n" +
		q(bins.acpctl) + " sentinel watch --content-dir \"$1\" --outbox " + q(own.outbox) +
		" --policy " + q(policy) + " --operator-pub " + q(r.x.operatorPEM) + " --operator-kid operator-1 --insecure-simulated-custodians" +
		" --key " + q(own.seed) + " --parent \"$2\" --tee simulated --tee-seed " + q(own.teeSeed) + " --workload-descriptor " + standbyDescriptor +
		" --tripwire " + q(own.canary) + " --interval 200ms --settle 300ms --ask-every 200ms >" + q(own.log) + " 2>&1 &\n" +
		"echo $! > " + q(own.pidFile) + "\n" +
		"( sleep 1; printf '%s' " + q(trained) + " > \"$1/adapter/adapter_model.safetensors\" ) >/dev/null 2>&1 &\n" +
		"exit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	genomeCfg["after_restore"] = map[string]any{"command": []string{script, "{genome}", "{bundle}"}, "timeout_seconds": 30}
	t.Cleanup(func() {
		own.kill()
		if t.Failed() {
			if raw, err := os.ReadFile(own.log); err == nil {
				t.Logf("---- the standby's sentinel (%s) ----\n%s", policy, raw)
			}
		}
	})
	return own, []string{"--standby-sentinel-pub", own.pub, "--standby-sentinel-measurement", own.measurement, "--standby-sentinel-attestor-pub", own.attestorPub}
}

// kill kills the sentinel the standby started, without a word.
func (o *standbyOwn) kill() {
	raw, err := os.ReadFile(o.pidFile)
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	}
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
	r.attackedAfter(t, 0, holding...)
}

// attackedAfter is attacked with that much time between the sealing of
// generation 0 and the training that generation 1 seals: what a policy's
// quarantine tells apart.
func (r *custodyRig) attackedAfter(t *testing.T, between time.Duration, holding ...int) {
	t.Helper()
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, holding...)
	time.Sleep(between)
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

// reportSays waits until the report a running custodian writes at path
// has that status — a custodian whose decision ran out writes its report
// and does not exit — and returns it.
func reportSays(t *testing.T, p *proc, path, status string, within time.Duration) custodianReport {
	t.Helper()
	var rep custodianReport
	waitFor(t, within, fmt.Sprintf("%s to report %q", p.name, status), func() bool {
		select {
		case <-p.exited:
			t.Fatalf("%s exited before it reported %q\n%s", p.name, status, p.log.String())
		default:
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		var got custodianReport
		if json.Unmarshal(raw, &got) != nil || got.Status != status {
			return false
		}
		rep = got
		return true
	})
	return rep
}

// holders are the custodians whose share of the key it is assembling the
// standby holds, as it says so.
func (r *custodyRig) holders(t *testing.T) (view custodyView, held []uint32) {
	t.Helper()
	if code := r.standbyGet(t, "/v1/crosscloud/custody", &view); code != http.StatusOK {
		t.Fatalf("custody view: %d", code)
	}
	for _, k := range view.Keys {
		for _, h := range k.Held {
			held = append(held, h.Index)
		}
	}
	return view, held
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
	Threshold int `json:"threshold"`
	// Custodians is the set it hears, and InForce the re-dealing by which
	// that set came to be (none for the policy's own); LineageRefused why
	// a lineage it read was not taken.
	Custodians []struct {
		Index        uint32 `json:"index"`
		SigningKeyID string `json:"signing_key_id"`
	} `json:"custodians"`
	InForce        string `json:"in_force"`
	LineageRefused string `json:"lineage_refused"`
	Assembling     string `json:"assembling"`
	Keys           []struct {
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
	Arming string `json:"arming"`
	Last   *struct {
		Generation uint64 `json:"generation"`
	} `json:"last"`
	Custody *struct {
		PolicySerial uint64 `json:"policy_serial"`
		// InForce is the re-dealing by which the set the sentinel deals to
		// came to be: none for the policy's own.
		InForce string `json:"in_force"`
		Holders []struct {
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
	return heartbeatIn(t, r.outbox)
}

// heartbeatIn reads a sentinel's heartbeat from its outbox.
func heartbeatIn(t *testing.T, outbox string) (heartbeatView, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outbox, "heartbeat.json"))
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
	r.waitHeldIn(t, r.outbox, generation, custodians...)
}

// waitHeldIn is waitHeld for the sentinel whose outbox that is.
func (r *custodyRig) waitHeldIn(t *testing.T, outbox string, generation uint64, custodians ...int) {
	t.Helper()
	if len(custodians) == 0 {
		return
	}
	waitFor(t, 30*time.Second, fmt.Sprintf("the heartbeat saying that custodians %v hold generation %d", custodians, generation), func() bool {
		h, ok := heartbeatIn(t, outbox)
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
	return r.dealtIn(t, r.outbox, generation, index)
}

// dealtIn is dealtTo in the outbox of the sentinel that sealed it.
func (r *custodyRig) dealtIn(t *testing.T, outbox string, generation uint64, index int) dealt {
	t.Helper()
	name := fmt.Sprintf("gen-%06d.genome.shares", generation)
	raw, err := os.ReadFile(filepath.Join(outbox, name))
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
			t.Fatalf("%s: audit query line %q: %v", c.kid, line, err)
		}
		events = append(events, e)
	}
	return events
}

// unnamedShares holds a custodian's log to a rule of every destruction of
// a key (KEY_SHARE_DESTROYED with the key's tag): the record names every
// share the log has the custodian take with that key (KEY_SHARE_HELD), of
// whichever sentinel's dealing. A key may open shares of more than one
// chain — the custodian's escrow key of the policy does, once the standby's
// sentinel dealt to it after a failover —, and a destruction that names
// fewer than the log has under the key took with it a share that nothing
// answers for: no standby's word of that chain, no re-dealing (ADR 0042,
// decision 11). It returns what breaks the rule, one line for each share;
// the destruction of a share kept of a re-dealing names no key of the
// custodian's, and is no part of it.
func unnamedShares(events []auditEvent) []string {
	var out []string
	under := map[string][]string{}
	for i, e := range events {
		if e.Kind != "KEY_SHARE_HELD" && e.Kind != "KEY_SHARE_DESTROYED" {
			continue
		}
		var p struct {
			EscrowKey string   `json:"escrow_key"`
			KeyID     string   `json:"key_id"`
			KeyIDs    []string `json:"key_ids"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			out = append(out, fmt.Sprintf("event %d, %s: %v", i+1, e.Kind, err))
			continue
		}
		switch {
		case p.EscrowKey == "":
		case e.Kind == "KEY_SHARE_HELD":
			under[p.EscrowKey] = append(under[p.EscrowKey], p.KeyID)
		default:
			for _, id := range under[p.EscrowKey] {
				if !slices.Contains(p.KeyIDs, id) {
					out = append(out, fmt.Sprintf("event %d: the key %s is destroyed, and the record names %v: the log has this custodian take with that key its share of %s, which the record does not name", i+1, p.EscrowKey, p.KeyIDs, id))
				}
			}
			delete(under, p.EscrowKey)
		}
	}
	return out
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
// them — its start under the policy, recorded once, among them —, the
// kinds of what came after — what a failover left — and how many events
// there are in all.
func (c *custodianHost) record(t *testing.T) (held, destroyed int, after []string, total int) {
	t.Helper()
	ok, count := c.auditVerify(t)
	events := c.auditEvents(t)
	if !ok || len(events) != count {
		t.Fatalf("%s: audit log ok=%v, verify counted %d events, query listed %d", c.kid, ok, count, len(events))
	}
	kept, started := 0, 0
	for kept < len(events) && (events[kept].Kind == "KEY_SHARE_HELD" || events[kept].Kind == "KEY_SHARE_DESTROYED" || events[kept].Kind == "POLICY_IN_FORCE") {
		switch events[kept].Kind {
		case "KEY_SHARE_HELD":
			held++
		case "KEY_SHARE_DESTROYED":
			destroyed++
		default:
			started++
		}
		kept++
	}
	if started != 1 {
		t.Fatalf("%s: its record holds its start under the policy %d times before its failover; it was started under one policy", c.kid, started)
	}
	for _, e := range events[kept:] {
		after = append(after, e.Kind)
	}
	return held, destroyed, after, len(events)
}

func (c *custodianHost) auditVerify(t *testing.T) (bool, int) {
	t.Helper()
	out, said, err := runAcpctl(t, "audit", "verify", "--audit", c.auditLog, "--audit-pubkey", c.auditPEM, "--audit-kid", c.kid+"-audit", "--json")
	var res struct {
		OK         bool `json:"ok"`
		EventCount int  `json:"event_count"`
	}
	if jerr := json.Unmarshal([]byte(out), &res); jerr != nil {
		t.Fatalf("%s: acpctl audit verify: %v / %v\n%s%s", c.kid, err, jerr, out, said)
	}
	return res.OK && err == nil, res.EventCount
}

// On the release binaries the primary is lost, and a custodian with it.
// The two custodians that remain give the key, each by its own decision
// and its own release, and the standby restores the last generation sealed
// before the intrusion and gates it EXACT.
func TestLiveCustody_PrimaryAndACustodianLost(t *testing.T) {
	r := newCustodyRig(t, "30s")
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	one := r.failover(t, 1, reports[0], "")
	two := r.failover(t, 2, reports[1], "")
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
	three := r.failover(t, 3, late, "")
	rep := readCustodianReport(t, three, late)
	if code := exitCode(three); code != 0 || rep.Status != "restored" || rep.Custody == nil || rep.Custody.ShareUsed == nil || *rep.Custody.ShareUsed {
		t.Fatalf("the custodian that came late: exit %d, %+v, custody %+v\n%s", code, rep, rep.Custody, three.log.String())
	}
}

// One custodian alone gives no key. Its decision runs out the life the
// policy gives it and is closed on its record; the standby is done with
// its share then, and has restored nothing. The custodian is one still:
// the command does not end, and with the sentinel's report still standing
// it decides again. When a second custodian decides too, the two give the
// key (ADR 0042, decision 5).
func TestLiveCustody_OneCustodianGivesNothingAndIsACustodianStill(t *testing.T) {
	r := newCustodyRigWith(t, "30s", custodyRigOptions{life: "4s"})
	r.attacked(t)
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	alone := r.failover(t, 1, reports[0], "")
	waitFor(t, 20*time.Second, "custodian one's share at the standby", func() bool {
		_, held := r.holders(t)
		return len(held) == 1 && held[0] == 1
	})
	rep := reportSays(t, alone, reports[0], "not_completed", 20*time.Second)
	if !strings.Contains(rep.Error, "custodian 1: no confirmed restore within 4s of the decision") || rep.Custody == nil || len(rep.Custody.Released) != 1 {
		t.Fatalf("one custodian alone: %+v\n%s", rep, alone.log.String())
	}
	first := rep.Decision.DecisionID
	if entries, err := os.ReadDir(r.restored); err != nil || len(entries) != 0 {
		t.Fatalf("the standby restored %v (%v)", entries, err)
	}
	view, _ := r.holders(t)
	if len(view.Keys) != 1 || view.Keys[0].State != "collecting" || len(view.Keys[0].Refused) != 0 {
		t.Fatalf("the standby's view %+v", view)
	}
	if code := r.standbyGet(t, "/v1/genome/receipt?key_id="+view.Keys[0].KeyID, nil); code != http.StatusNotFound {
		t.Fatalf("a receipt for a key that was never assembled: %d", code)
	}
	if !alone.says("this custodian tends its shares and watches again") {
		t.Fatalf("the custodian did not go back to its post:\n%s", alone.log.String())
	}

	// Custodian two decides too. Custodian one, which decides anew every
	// time its decision runs out, is with it in one of them.
	two := r.failover(t, 2, reports[1], "")
	for i, p := range []*proc{alone, two} {
		rep := readCustodianReport(t, p, reports[i])
		if code := exitCode(p); code != 0 || rep.Status != "restored" || rep.Custody == nil || !*rep.Custody.ShareUsed {
			t.Fatalf("%s: exit %d, %+v\n%s", p.name, code, rep, p.log.String())
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: restore %+v", p.name, rep.Restore)
		}
		if i == 0 && rep.Decision.DecisionID == first {
			t.Fatalf("custodian one restored under the decision that ran out: %+v", rep.Decision)
		}
	}
	if ok, _ := r.custodians[0].auditVerify(t); !ok {
		t.Fatal("custodian one's audit log does not verify")
	}
	if log := alone.log.String(); strings.Count(log, `"msg":"failover decided"`) < 2 || !strings.Contains(log, "the failover was not completed: the decision is closed") {
		t.Fatalf("custodian one's log: it decided, closed that decision and decided again\n%s", log)
	}
}

// A custodian is killed between its decision and the standby's receipt:
// its share has gone out, and nothing has come back. The other custodian
// decides, the standby assembles the key from the two and restores.
// Started again, the first finds its decision open on its own audit log
// and goes on with it — the same decision, and no second: it confirms the
// restore by the release that log records, and the policy is spent for it
// as for the other (ADR 0042, decision 5).
func TestLiveCustody_ACustodianKilledInTheMiddleGoesOnWhenItIsStartedAgain(t *testing.T) {
	r := newCustodyRig(t, "30s")
	r.attacked(t)
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	one := r.failover(t, 1, reports[0], "")
	waitFor(t, 20*time.Second, "custodian one's share at the standby", func() bool {
		_, held := r.holders(t)
		return len(held) == 1 && held[0] == 1
	})
	one.kill()
	var before struct {
		TokenID string `json:"token_id"`
	}
	if err := json.Unmarshal(lastOfKind(t, r.custodians[0].auditEvents(t), "KEY_RELEASE_AUTHORIZED").Payload, &before); err != nil || before.TokenID == "" {
		t.Fatalf("the release on custodian one's audit log when it was killed: %+v, %v", before, err)
	}

	two := r.failover(t, 2, reports[1], "")
	rep2 := readCustodianReport(t, two, reports[1])
	if code := exitCode(two); code != 0 || rep2.Status != "restored" || !*rep2.Custody.ShareUsed {
		t.Fatalf("custodian two, with custodian one's share at the standby: exit %d, %+v\n%s", code, rep2, two.log.String())
	}

	again := r.failover(t, 1, reports[0], "")
	rep := readCustodianReport(t, again, reports[0])
	if code := exitCode(again); code != 0 || rep.Status != "restored" || rep.Custody == nil || !rep.Custody.TakenUp || !*rep.Custody.ShareUsed {
		t.Fatalf("custodian one, started again: exit %d, %+v\n%s", code, rep, again.log.String())
	}
	if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" || rep.Genome == nil || rep.Genome.Generation != 1 {
		t.Fatalf("custodian one's report of the restore: %+v, genome %+v", rep.Restore, rep.Genome)
	}
	log := again.log.String()
	if !strings.Contains(log, "a decision is open on this custodian's log") || strings.Contains(log, `"msg":"failover decided"`) {
		t.Fatalf("custodian one decided again in place of going on with its decision:\n%s", log)
	}
	// The receipt names the release custodian one made before it was
	// killed: the token the share came by, among the two the key was
	// assembled from.
	named := false
	for _, rel := range rep.Custody.Releases {
		if rel.Index == 1 && rel.Custodian == "custodian-1" && rel.TokenID == before.TokenID {
			named = true
		}
	}
	if !named || len(rep.Custody.Releases) != 2 {
		t.Fatalf("the releases the receipt names: %+v; custodian one released under token %s", rep.Custody.Releases, before.TokenID)
	}
	if ok, _ := r.custodians[0].auditVerify(t); !ok {
		t.Fatal("custodian one's audit log does not verify")
	}
	// Started once more, it has nothing left to do under this policy.
	last := r.failover(t, 1, reports[0], "")
	if code := exitCode(last); code != 1 || !strings.Contains(last.log.String(), "already carried out a failover") {
		t.Fatalf("custodian one with the policy spent: exit %d\n%s", code, last.log.String())
	}
}

// The standby is killed in the middle of a restore: it had the key,
// assembled from the two custodians' shares, and had not signed for the
// restore. Started again, it has neither the key nor a share, and names
// nothing until a custodian comes. Both custodians have released, and
// their decisions are open: each sees that the standby names nothing,
// comes again and answers anew, under the same decision. The standby
// assembles the key a second time and restores (ADR 0042, decision 5).
func TestLiveCustody_AStandbyKilledInTheMiddleOfARestoreIsComeToAgain(t *testing.T) {
	r := newCustodyRig(t, "30s")
	r.attacked(t)
	letGo := r.holdGate(t)
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	one, two := r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")
	waitFor(t, 30*time.Second, "the key assembled at the standby", func() bool {
		view, _ := r.holders(t)
		return len(view.Keys) == 1 && view.Keys[0].State == "assembled"
	})
	// A share taken is not yet a share answered for: killed in between, the
	// standby would leave a custodian that does not know it was taken.
	waitFor(t, 30*time.Second, "each custodian to hear that its share was taken", func() bool {
		const taken = "this custodian's share released to the standby"
		return strings.Contains(one.log.String(), taken) && strings.Contains(two.log.String(), taken)
	})
	// The gate holds the restore: no receipt yet, and none will come from
	// this process. The custodians stand still while the standby is
	// started again and looked at: each asks it what it holds, and gives
	// its share again when it holds none. The look comes when both would
	// have come to it — what the standby holds then it holds of itself.
	goOn := []func(){one.hold(t), two.hold(t)}
	r.restartStandby(t)
	time.Sleep(2 * askStandbyEvery)
	if view, held := r.holders(t); view.Assembling != "" || len(view.Keys) != 0 || len(held) != 0 {
		t.Fatalf("the standby, started again, says %+v", view)
	}
	for _, f := range goOn {
		f()
	}
	letGo()

	for i, p := range []*proc{one, two} {
		// Well within the life of a decision: fifteen minutes under this
		// policy.
		select {
		case <-p.exited:
		case <-time.After(60 * time.Second):
			t.Fatalf("%s did not finish within a minute of the standby's start\n%s", p.name, p.log.String())
		}
		rep := readCustodianReport(t, p, reports[i])
		if code := exitCode(p); code != 0 || rep.Status != "restored" || rep.Custody == nil || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed {
			t.Fatalf("%s: exit %d, %+v\n%s", p.name, code, rep, p.log.String())
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: restore %+v", p.name, rep.Restore)
		}
		// One decision, carried out: the share released twice under it, and
		// the restore confirmed by the second release.
		log := p.log.String()
		if n := strings.Count(log, `"msg":"failover decided"`); n != 1 || strings.Contains(log, "the failover was not completed") {
			t.Fatalf("%s decided %d times\n%s", p.name, n, log)
		}
		if n := strings.Count(log, "this custodian's share released to the standby"); n != 2 {
			t.Fatalf("%s released its share %d times, want 2: once before the standby was killed and once after\n%s", p.name, n, log)
		}
		if ok, _ := r.custodians[i].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
}

// Under a policy with a quarantine the newest generation the standby
// holds whole was sealed within it, too late for the custodians to vouch
// for. The standby names the newest generation it holds whole that was
// sealed before the quarantine at the sentinel's last word in its copy of
// the outbox — as a failover under one authority chooses —, and the
// custodians give that key: nothing is refused, nothing stepped back from,
// however many generations were sealed within the quarantine (ADR 0042,
// decision 6). Were the standby to name the newest, the custodians would
// refuse it, and the standby would step back one generation at a time:
// with more within the quarantine than a receipt names, it would restore
// nothing.
func TestLiveCustody_UnderAQuarantineTheStandbyNamesTheGenerationBeforeIt(t *testing.T) {
	r := newCustodyRigWith(t, "30s", custodyRigOptions{quarantine: "10s"})
	// Generation 0 is sealed well before the quarantine; generation 1
	// within it.
	r.attackedAfter(t, 11*time.Second)
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	one, two := r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")
	var restored string
	for i, p := range []*proc{one, two} {
		rep := readCustodianReport(t, p, reports[i])
		if code := exitCode(p); code != 0 || rep.Status != "restored" || rep.Custody == nil || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed {
			t.Fatalf("%s: exit %d, %+v\n%s", p.name, code, rep, p.log.String())
		}
		if rep.Genome == nil || rep.Genome.Generation != 0 || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: genome %+v, restore %+v", p.name, rep.Genome, rep.Restore)
		}
		restored = rep.Genome.KeyID
		if len(rep.Custody.SteppedBack) != 0 || len(rep.Custody.Released) != 1 || rep.Custody.Released[0] != rep.Genome.KeyID {
			t.Fatalf("%s: stepped back from %+v, released %v", p.name, rep.Custody.SteppedBack, rep.Custody.Released)
		}
		if log := p.log.String(); strings.Contains(log, "this custodian refused the generation") || strings.Contains(log, "the standby stepped back") {
			t.Fatalf("%s refused, or saw the standby step back:\n%s", p.name, log)
		}
		kinds := r.custodians[i].kindsOn(t)
		if kinds["KEY_RELEASE_DENIED"] != 0 || kinds["KEY_RELEASE_AUTHORIZED"] != 1 || kinds["CROSS_CLOUD_RESTORE_COMPLETED"] != 1 || kinds["FAILOVER_DECIDED"] != 1 {
			t.Fatalf("custodian %d's record: %v", i+1, kinds)
		}
		if ok, _ := r.custodians[i].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
	if got, err := os.ReadFile(filepath.Join(r.restored, restored, "adapter", "adapter_model.safetensors")); err != nil || strings.Contains(string(got), "epoch 2") {
		t.Fatalf("the standby restored %q (%v); generation 0 holds the weights of the first epoch", got, err)
	}
	if log := r.x.dest.log.String(); strings.Contains(log, "this destination steps back from the generation") {
		t.Fatalf("the standby stepped back:\n%s", log)
	}
}

// The newest generation the standby holds whole was dealt wrong to two
// custodians: in the copy of each the sentinel's record names a shares
// file whose envelope of that custodian's share opens to nothing. Each
// tells the standby so, under its signature; on the refusals of two the
// standby steps back and names the generation before, and the two give
// that key. The standby's receipt, each custodian's report and each
// custodian's audit log say what was stepped back from, who refused it
// and why (ADR 0042, decision 6).
func TestLiveCustody_OnTheRefusalsOfTwoTheStandbyStepsBack(t *testing.T) {
	r := newCustodyRigWith(t, "30s", custodyRigOptions{})
	r.attacked(t)
	// The copies of custodians one and two: generation 1 dealt wrong to
	// each, as a sentinel that dealt it so would have left the record.
	r.custodians[0].outbox = r.copyWithAnotherEnvelope(t, 1, 1, true)
	r.custodians[1].outbox = r.copyWithAnotherEnvelope(t, 2, 1, true)
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	one, two := r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")
	var restored string
	for i, p := range []*proc{one, two} {
		rep := readCustodianReport(t, p, reports[i])
		if code := exitCode(p); code != 0 || rep.Status != "restored" || rep.Custody == nil || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed {
			t.Fatalf("%s: exit %d, %+v\n%s", p.name, code, rep, p.log.String())
		}
		if rep.Genome == nil || rep.Genome.Generation != 0 || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: genome %+v, restore %+v", p.name, rep.Genome, rep.Restore)
		}
		restored = rep.Genome.KeyID
		back := rep.Custody.SteppedBack
		if len(back) != 1 || back[0].Generation != 1 || len(back[0].Refusals) != 2 {
			t.Fatalf("%s: what the standby stepped back from: %+v", p.name, back)
		}
		for n, f := range back[0].Refusals {
			if int(f.Index) != n+1 || f.Custodian != fmt.Sprintf("custodian-%d", n+1) || f.RefusalID == "" || !strings.Contains(f.Reason, fmt.Sprintf("open share %d of", n+1)) {
				t.Fatalf("%s: refusal %d: %+v", p.name, n, f)
			}
		}
		if len(rep.Custody.Released) != 1 || rep.Custody.Released[0] != rep.Genome.KeyID {
			t.Fatalf("%s released %v", p.name, rep.Custody.Released)
		}
		log := p.log.String()
		if !strings.Contains(log, "this custodian refused the generation, and told the standby") || !strings.Contains(log, "the standby stepped back: the generation restored is not the newest it held whole") {
			t.Fatalf("%s does not say what happened:\n%s", p.name, log)
		}
		// On its own record: the refusal, with its ID, before the release.
		kinds := r.custodians[i].kindsOn(t)
		if kinds["KEY_RELEASE_DENIED"] != 1 || kinds["KEY_RELEASE_AUTHORIZED"] != 1 || kinds["CROSS_CLOUD_RESTORE_COMPLETED"] != 1 || kinds["FAILOVER_DECIDED"] != 1 {
			t.Fatalf("custodian %d's record: %v", i+1, kinds)
		}
		if ok, _ := r.custodians[i].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
	// The standby: the older generation restored, the newer never.
	if got, err := os.ReadFile(filepath.Join(r.restored, restored, "adapter", "adapter_model.safetensors")); err != nil || strings.Contains(string(got), "epoch 2") || strings.Contains(string(got), "planted") {
		t.Fatalf("the standby restored %q (%v); generation 0 holds the weights of the first epoch", got, err)
	}
	entries, err := os.ReadDir(r.restored)
	if err != nil {
		t.Fatal(err)
	}
	trees := 0
	for _, e := range entries {
		if e.IsDir() {
			trees++
		}
	}
	if trees != 1 {
		t.Fatalf("the standby restored %d trees: %v", trees, entries)
	}
	if !r.x.dest.says("this destination steps back from the generation, and names the one before at its next handshake") {
		t.Fatalf("the standby does not say it stepped back:\n%s", r.x.dest.log.String())
	}
}

// copyWithAnotherEnvelope makes a copy of the primary's outbox — the records
// and the shares, no bundle — in which the envelope of custodian i's share
// of a generation is another custodian's: a share that does not open under
// its key. Whoever carries a custodian's copy can leave it so, and the file
// is then another than the one the sentinel's record names: no dealing of
// the sentinel's. With asDealt, the record of the generation in the copy is
// signed again with the sentinel's key and names the file as it stands:
// what a sentinel that dealt the share wrong would have left.
func (r *custodyRig) copyWithAnotherEnvelope(t *testing.T, i int, generation uint64, asDealt bool) string {
	t.Helper()
	dir := t.TempDir()
	entries, err := os.ReadDir(r.outbox)
	if err != nil {
		t.Fatal(err)
	}
	var spoiled []byte
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".genome") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(r.outbox, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == sentinel.SharesName(generation) {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			shares := doc["shares"].([]any)
			shares[i-1].(map[string]any)["ciphertext"] = shares[i%len(shares)].(map[string]any)["ciphertext"]
			if raw, err = json.Marshal(doc); err != nil {
				t.Fatal(err)
			}
			spoiled = raw
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if spoiled == nil {
		t.Fatalf("the primary's outbox holds no shares of generation %d", generation)
	}
	if !asDealt {
		return dir
	}
	seed, err := os.ReadFile(r.seed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.SigningKeyFromSeed(crypto.SuiteEd25519, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zeroize()
	rec, _, err := sentinel.ReadRecord(r.outbox, generation, key.Public())
	if err != nil || rec.Custody == nil || rec.Attestation != nil {
		t.Fatalf("the record of generation %d: %v; the rig signs again one that is held in shares, under no chip's report", generation, err)
	}
	custody := *rec.Custody
	custody.SharesSHA256 = sentinel.SharesDigest(spoiled)
	rec.Custody = &custody
	signed, err := sentinel.SignRecord(rec, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, sentinel.RecordName(generation)), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A custodian whose own share is spoiled names the fault on its record
// and releases nothing; the other two give the key.
func TestLiveCustody_ASpoiledShareIsNamedAndTheOthersRestore(t *testing.T) {
	r := newCustodyRigWith(t, "30s", custodyRigOptions{life: "8s"})
	r.attacked(t)

	// Custodian two's copy of the outbox: the records and the shares, no
	// bundle, and in the newest shares its own envelope replaced — as the
	// sentinel dealt it: the record names the file so.
	r.custodians[1].outbox = r.copyWithAnotherEnvelope(t, 2, 1, true)

	reports := make([]string, 3)
	procs := make([]*proc, 3)
	for i := range procs {
		reports[i] = filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i+1))
		procs[i] = r.failover(t, i+1, reports[i], "")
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
	// It releases nothing, and so has no restore of its own to confirm:
	// its decision runs out and is closed, and it is a custodian still.
	rep := reportSays(t, procs[1], reports[1], "not_completed", 30*time.Second)
	if !strings.Contains(rep.Error, "does not vouch for key") || rep.Custody == nil || len(rep.Custody.Released) != 0 {
		t.Fatalf("the custodian with the spoiled share: %+v\n%s", rep, procs[1].log.String())
	}
	if took, killed := procs[1].stop(); killed {
		t.Fatalf("the custodian with the spoiled share ignored SIGTERM for %s", took)
	}
	// Its record: the decision, the handshake and the attestation, the
	// fault, the refusal, and the decision closed — and whatever it began
	// of a next decision before it was stopped.
	if ok, events := r.custodians[1].auditVerify(t); !ok || events < 6 {
		t.Fatalf("its audit log: ok=%v events=%d, want at least 6", ok, events)
	}
	if log := procs[1].log.String(); !strings.Contains(log, "this custodian's share does not check") {
		t.Fatalf("the fault is not in its log:\n%s", log)
	}
}

// A custodian whose copy of the outbox holds another shares file than the
// one the sentinel's record names — its own envelope put out by another's,
// as whoever carries the copy can leave it — finds nothing against the
// sentinel by it (ADR 0042, decision 1): the record names its shares file
// by its digest, and what is not that file is no dealing of the sentinel's.
// At the failover the custodian takes the file the record names from the
// standby and gives its share with the other two. No fault is on its
// record, it refuses nothing, and its copy holds the file as it was dealt.
func TestLiveCustody_ACopyWithAnotherSharesFileIsMendedFromTheStandby(t *testing.T) {
	r := newCustodyRigWith(t, "30s", custodyRigOptions{life: "8s"})
	r.attacked(t)
	mended := r.copyWithAnotherEnvelope(t, 2, 1, false)
	r.custodians[1].outbox = mended
	name := sentinel.SharesName(1)
	dealt, err := os.ReadFile(filepath.Join(r.outbox, name))
	if err != nil {
		t.Fatal(err)
	}
	if had, err := os.ReadFile(filepath.Join(mended, name)); err != nil || bytes.Equal(had, dealt) {
		t.Fatalf("custodian 2's copy holds the shares as they were dealt (%v): the rig put another envelope in", err)
	}

	reports := make([]string, 3)
	procs := make([]*proc, 3)
	for i := range procs {
		reports[i] = filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i+1))
		procs[i] = r.failover(t, i+1, reports[i], "")
	}
	for i := range procs {
		rep := readCustodianReport(t, procs[i], reports[i])
		if code := exitCode(procs[i]); code != 0 || rep.Status != "restored" || rep.Custody == nil || len(rep.Custody.Released) == 0 {
			t.Fatalf("%s: exit %d, %+v\n%s", procs[i].name, code, rep, procs[i].log.String())
		}
		if rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: restore %+v", procs[i].name, rep.Restore)
		}
	}
	log := procs[1].log.String()
	if !strings.Contains(log, "this custodian's copy of the outbox held another shares file than the one its record names; the one it names came from the standby") {
		t.Fatalf("custodian 2 does not say that its copy held another shares file, and that it took the one its record names from the standby:\n%s", log)
	}
	if strings.Contains(log, "this custodian's share does not check") || strings.Contains(log, "this custodian could not take its share") {
		t.Fatalf("custodian 2 found its share wanting by a file its record does not name:\n%s", log)
	}
	if kinds := r.custodians[1].kindsOn(t); kinds["CUSTODY_FAULT"] != 0 || kinds["KEY_RELEASE_DENIED"] != 0 || kinds["KEY_RELEASE_AUTHORIZED"] != 1 {
		t.Fatalf("custodian 2's log: %v\n%s", kinds, log)
	}
	if has, err := os.ReadFile(filepath.Join(mended, name)); err != nil || !bytes.Equal(has, dealt) {
		t.Fatalf("custodian 2's copy does not hold the shares as they were dealt (%v)", err)
	}
}

// The sentinel is killed, and while it is down its tripwire is changed and
// the model with it. Started again, as a service is, it holds the tripwire
// to what it was armed with and not to what it finds (ADR 0043): it
// reports, seals nothing, and the custodians fail over on its report to
// the generation sealed before. The policy names the arming, and the
// report stands on it.
func TestLiveCustody_ATripwireChangedWhileTheSentinelWasDown(t *testing.T) {
	r := newCustodyRig(t, "30s")
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	procs := []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2)
	if h, ok := r.heartbeat(t); !ok || h.Arming != r.arming {
		t.Fatalf("the sentinel's heartbeat stands on %q; the policy names the arming %s", h.Arming, r.arming)
	}

	// Killed: no heartbeat says that it was stopped.
	if err := primary.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-primary.exited
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}

	again := r.sentinel(t)
	if code := exitCode(again); code != 3 {
		t.Fatalf("the sentinel started again exited %d, want 3 (compromised)\n%s", code, again.log.String())
	}
	if n := r.records(t); n != 1 {
		t.Fatalf("what was planted while the sentinel was down was sealed: %d generations", n)
	}
	var report struct {
		Arming  string `json:"arming"`
		Tripped []struct {
			Wire, Target, Want, Got string
		} `json:"tripped"`
	}
	raw, err := os.ReadFile(filepath.Join(r.outbox, "compromise.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Arming != r.arming || len(report.Tripped) != 1 || report.Tripped[0].Target != r.canary || report.Tripped[0].Want == report.Tripped[0].Got {
		t.Fatalf("the compromise report %s; the policy names the arming %s", raw, r.arming)
	}

	var keyID string
	for n, p := range procs {
		rep := readCustodianReport(t, p, reports[n])
		if code := exitCode(p); code != 0 || rep.Status != "restored" || rep.Trigger.Kind != "compromise-report" {
			t.Fatalf("%s exited %d: %+v\n%s", p.name, code, rep, p.log.String())
		}
		if len(rep.Trigger.Tripped) != 1 || rep.Trigger.Tripped[0].Target != r.canary {
			t.Fatalf("%s: the trigger names %+v, want the canary", p.name, rep.Trigger.Tripped)
		}
		if rep.Genome == nil || rep.Genome.Generation != 0 || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: genome %+v, restore %+v", p.name, rep.Genome, rep.Restore)
		}
		keyID = rep.Genome.KeyID
	}
	restored, err := os.ReadFile(filepath.Join(r.restored, keyID, "adapter", "adapter_model.safetensors"))
	if err != nil || strings.Contains(string(restored), "planted") {
		t.Fatalf("the standby restored %q (%v)", restored, err)
	}
}

// A key for each share, on the release binaries (ADR 0042, decisions 4
// and 9). The sentinel deals three generations; each custodian takes its
// shares, says so in its word and names in it the key of its next share,
// and the heartbeat says who holds what. The policy has a custodian keep
// its shares of two generations: once the third is dealt, the key the
// envelope of its share of the first was dealt to is destroyed — on the
// custodian's record, and on its disk, where the record of a destroyed
// key stands in the key's place and nothing is left that opens that
// envelope. A failover after that gives the key all the same: the primary
// is lost and a custodian with it, and the two that remain give the key
// of the newest generation, each from an envelope dealt to a key of its
// own.
func TestLiveCustody_AKeyForEachShareAndTheOldKeysDestroyed(t *testing.T) {
	r := newCustodyRig(t, "30s")
	reports := make([]string, 3)
	procs := make([]*proc, 3)
	for i := range procs {
		reports[i] = filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i+1))
		procs[i] = r.failover(t, i+1, reports[i], "")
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
	if h.Schema != "vault-genome/heartbeat/v3" || len(h.Arming) != 64 || h.Last == nil || h.Last.Generation != 2 || h.Custody == nil || h.Custody.PolicySerial != 1 {
		t.Fatalf("the heartbeat %+v", h)
	}
	if _, err := os.Stat(filepath.Join(r.outbox, "arming.json")); err != nil {
		t.Fatalf("the outbox holds no record of what the sentinel's tripwires were armed with: %v", err)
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
		procs = append(procs, r.failover(t, i, reports[i-1], ""))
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

// kindsOn counts the events of each kind on the custodian's audit log,
// verified end to end.
func (c *custodianHost) kindsOn(t *testing.T) map[string]int {
	t.Helper()
	ok, count := c.auditVerify(t)
	events := c.auditEvents(t)
	if !ok || len(events) != count {
		t.Fatalf("%s: audit log ok=%v, verify counted %d events, query listed %d", c.kid, ok, count, len(events))
	}
	out := map[string]int{}
	for _, e := range events {
		out[e.Kind]++
	}
	return out
}

// The standby goes on by itself under custodians, live (ADR 0042, decision
// 11; ADR 0041), and the chain moves a second time under the operator's
// next policy. The primary is lost and a custodian with it; the two that
// remain give the key and the standby restores. Its command starts its own
// sentinel under the policy that named it, and that sentinel deals what
// training produces there to the same custodians, once two of them have
// answered it. Each custodian records the chain by itself, holds its share
// of every generation since, destroys nothing, and is no worse for being
// started again. Then the operator signs the next policy: the machine that
// took over as the primary, a second standby, the same custodians. Nothing
// is sealed under it before that primary is lost in its turn — and the two
// custodians release the generation that was sealed after the first
// failover, under the policy before.
func TestLiveCustody_TheStandbyGoesOnAndTheChainMovesAgain(t *testing.T) {
	r := newCustodyRigWith(t, "30s", custodyRigOptions{goesOn: true})
	own := r.goesOn
	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	procs := []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}
	// Custodian three is never started: it is lost with the primary.
	r.attacked(t, 1, 2)

	// The failover — and then, with nobody doing anything, the chain: on
	// each custodian's own report.
	var first [2]failoverReport
	for n, p := range procs {
		waitFor(t, jobTimeout, fmt.Sprintf("the chain the standby continues, on custodian %d's report", n+1), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited before the standby went on\n%s", p.name, p.log.String())
			default:
			}
			var ok bool
			first[n], ok = peekReport(reports[n])
			return ok && first[n].Continued != nil
		})
		rep := first[n]
		if rep.Status != "restored" || rep.Resumed || rep.Genome == nil || rep.Genome.Generation != 1 || rep.Restore == nil || rep.Restore.Gate == nil ||
			rep.Restore.Gate.Level != "EXACT" || rep.StandbyTrigger != nil {
			t.Fatalf("%s: report %+v\n%s", p.name, rep, p.log.String())
		}
		c := rep.Continued
		if c.Generation != 2 || c.ParentGeneration != 1 || c.ParentBundleSHA256 != rep.Genome.BundleSHA256 || !strings.HasPrefix(c.Sentinel, "sentinel-") {
			t.Fatalf("%s: continued %+v", p.name, c)
		}
	}
	if first[0].Continued.BundleSHA256 != first[1].Continued.BundleSHA256 || first[0].Continued.KeyID != first[1].Continued.KeyID {
		t.Fatalf("the two custodians name different generations as the chain's next: %+v and %+v", first[0].Continued, first[1].Continued)
	}
	keyID := first[0].Genome.KeyID
	tree := filepath.Join(r.restored, keyID, "adapter", "adapter_model.safetensors")
	if trained, err := os.ReadFile(tree); err != nil || string(trained) != "lora weights, epoch 3, trained on the standby" {
		t.Fatalf("the standby's state is %q (%v)", trained, err)
	}
	// The standby's sentinel knew itself for the policy's, and dealt by the
	// words of the two custodians that answered it: their shares to the
	// keys of those words, the share of the one that is lost to its escrow
	// key of the policy. (That it seals nothing before it holds two words,
	// and takes no word given to the primary's sentinel, are the packages'
	// tests: here the words may come before training has anything to seal.)
	if raw, err := os.ReadFile(own.log); err != nil || !strings.Contains(string(raw), "this sentinel is the standby's own under the policy") {
		t.Fatalf("the standby's sentinel did not say what it is (%v):\n%s", err, raw)
	}
	for i := 1; i <= 2; i++ {
		if d := r.dealtIn(t, own.outbox, 2, i); d.tag == r.custodians[i-1].escrowTag || !d.word {
			t.Fatalf("generation 2, share %d was dealt to %+v; custodian %d's escrow key of the policy is %s", i, d, i, r.custodians[i-1].escrowTag)
		}
	}
	if d := r.dealtIn(t, own.outbox, 2, 3); d.tag != r.custodians[2].escrowTag || d.word {
		t.Fatalf("generation 2, share 3 was dealt to %+v; custodian 3's escrow key of the policy is %s", d, r.custodians[2].escrowTag)
	}
	r.waitHeldIn(t, own.outbox, 2, 1, 2)

	// Custodian one is started again: stopped, it leaves with 0; started,
	// it takes the failover up from its own log and goes on.
	if _, killed := procs[0].stop(); killed {
		t.Fatal("sagvd failover (custodian 1) ignored SIGTERM")
	}
	if code := exitCode(procs[0]); code != 0 {
		t.Fatalf("custodian 1 exited %d on SIGTERM, want 0\n%s", code, procs[0].log.String())
	}
	before := r.custodians[0].kindsOn(t)
	procs[0] = r.failover(t, 1, reports[0], "")
	waitFor(t, 30*time.Second, "custodian 1, started again, watching the standby", func() bool {
		rep, ok := peekReport(reports[0])
		return ok && rep.Resumed && rep.Continued != nil && strings.Contains(procs[0].log.String(), `"state":"watching"`)
	})
	if rep, _ := peekReport(reports[0]); rep.Status != "restored" || rep.Continued.BundleSHA256 != first[0].Continued.BundleSHA256 ||
		rep.Decision.DecisionID != first[0].Decision.DecisionID || rep.Timing == nil {
		t.Fatalf("custodian 1 took the failover up as %+v", rep)
	}

	// Training goes on: one generation more, which the custodian that was
	// started again takes too.
	if err := os.WriteFile(tree, []byte("lora weights, epoch 4, trained on the standby"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.waitHeldIn(t, own.outbox, 3, 1, 2)
	for i, c := range r.custodians[:2] {
		kinds := c.kindsOn(t)
		// Two generations of the primary's, two of the standby's, and one
		// record of the chain.
		if kinds["KEY_SHARE_HELD"] != 4 || kinds["CHAIN_CONTINUED"] != 1 || kinds["CUSTODY_FAULT"] != 0 || kinds["FAILOVER_DECIDED"] != 1 {
			t.Fatalf("custodian %d's log: %v", i+1, kinds)
		}
		// After the failover no key is destroyed: what it destroyed before
		// — the escrow key of the policy, which no share went to — it
		// destroyed on the standby's word, while there was a standby.
		decided := false
		for _, e := range c.auditEvents(t) {
			switch {
			case e.Kind == "FAILOVER_DECIDED":
				decided = true
			case e.Kind == "KEY_SHARE_DESTROYED" && decided:
				t.Fatalf("custodian %d destroyed a key after the failover: %s", i+1, e.Payload)
			}
		}
	}
	if after := r.custodians[0].kindsOn(t); after["FAILOVER_DECIDED"] != before["FAILOVER_DECIDED"] || after["CHAIN_CONTINUED"] != before["CHAIN_CONTINUED"] ||
		after["KEY_RELEASE_AUTHORIZED"] != before["KEY_RELEASE_AUTHORIZED"] || after["CROSS_CLOUD_RESTORE_COMPLETED"] != before["CROSS_CLOUD_RESTORE_COMPLETED"] {
		t.Fatalf("custodian 1, started again, recorded a part of the failover twice: %v after %v", after, before)
	}

	// The next hop is the operator's: a second standby, and a policy with a
	// higher serial that names the machine that took over as the primary —
	// its sentinel, its TEE — and the same custodians.
	for i, p := range procs {
		if _, killed := p.stop(); killed {
			t.Fatalf("sagvd failover (custodian %d) ignored SIGTERM", i+1)
		}
		if code := exitCode(p); code != 0 {
			t.Fatalf("custodian %d exited %d on SIGTERM, want 0\n%s", i+1, code, p.log.String())
		}
	}
	x := r.x
	policy2 := filepath.Join(x.dir, "failover-2.json")
	restored2 := t.TempDir()
	destCfg := x.destinationConfig(t, "standby-2", map[string]any{
		"source_authority": map[string]any{},
		"custody":          map[string]any{"policy_path": policy2, "operator_kid": "operator-1", "operator_public_key_path": x.operatorPEM},
		"genome": map[string]any{"bundle_dir": own.outbox, "restore_dir": restored2, "rescan_seconds": 1,
			"gate": map[string]any{"command": []string{r.door, "{genome}"}, "atol": 1e-3, "rtol": 1e-3, "required": true}},
	})
	id2 := identityOf(t, bins.bootstrap, destCfg)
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
	issue := []string{"failover", "issue", "--key", x.operatorSeed, "--kid", "operator-1", "--serial", "2",
		"--sentinel-pub", own.pub, "--primary-kind", "simulated", "--primary-measurement", own.measurement, "--primary-attestor-pub", own.attestorPub,
		"--standby-kind", "simulated", "--standby-endpoint", "https://" + dest.HTTP.ListenAddress, "--standby-measurement", id2["measurement_hex"],
		"--heartbeat-timeout", "30s", "--require-gate", "EQUIVALENT", "--reason", "the next hop", "--threshold", "2", "--out", policy2}
	for i, c := range r.custodians {
		issue = append(issue, "--custodian", fmt.Sprintf("identity=%s,endpoint=%s,place=site-%d", c.identity, c.endpoint(c.listen), i+1))
	}
	acpctl(t, issue...)
	x.startDestination(t, destCfg)

	// The custodians under the next policy first, then the sentinel of the
	// machine that is the primary now. Nothing is sealed under that policy.
	reports2 := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	var procs2 []*proc
	for i, c := range r.custodians[:2] {
		cfg := c.configFor(fmt.Sprintf("sagvd-custodian-%d-next.json", i+1), id2)
		procs2 = append(procs2, startProc(t, fmt.Sprintf("sagvd failover (custodian %d, the next policy)", i+1), bins.sagvd, "failover", "-config", cfg, "-policy", policy2,
			"-outbox", own.outbox, "-poll", "200ms", "-ask-standby-every", "1500ms", "-report", reports2[i]))
	}
	for i, p := range procs2 {
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian %d armed under the next policy", i+1), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited\n%s", p.name, p.log.String())
			default:
			}
			return strings.Contains(p.log.String(), "failover armed")
		})
	}
	own.kill()
	primary2 := startProc(t, "sentinel (the machine that took over, under the next policy)", bins.acpctl, "sentinel", "watch", "--content-dir", filepath.Join(r.restored, keyID),
		"--outbox", own.outbox, "--policy", policy2, "--operator-pub", x.operatorPEM, "--operator-kid", "operator-1", "--insecure-simulated-custodians",
		"--key", own.seed, "--tee", "simulated", "--tee-seed", own.teeSeed, "--workload-descriptor", standbyDescriptor,
		"--tripwire", own.canary, "--interval", "200ms", "--settle", "300ms", "--ask-every", "200ms")
	waitFor(t, 20*time.Second, "the sentinel under the next policy", func() bool {
		return strings.Contains(primary2.log.String(), "sentinel started")
	})
	sealed, err := filepath.Glob(filepath.Join(own.outbox, "gen-*.seal.json"))
	if err != nil || len(sealed) != 2 {
		t.Fatalf("the standby's outbox holds %d generations before the second failover (%v), want 2", len(sealed), err)
	}
	writeSecret(t, own.canary, []byte("read by an intruder"))
	if code := exitCode(primary2); code != 3 {
		t.Fatalf("the sentinel under the next policy exited %d, want 3 (compromised)\n%s", code, primary2.log.String())
	}
	for n, p := range procs2 {
		rep := readCustodianReport(t, p, reports2[n])
		if code := exitCode(p); code != 0 || rep.Status != "restored" {
			t.Fatalf("%s exited %d: %+v\n%s", p.name, code, rep, p.log.String())
		}
		if rep.Genome == nil || rep.Genome.Generation != 3 || rep.Restore == nil || rep.Restore.Gate == nil || rep.Restore.Gate.Level != "EXACT" {
			t.Fatalf("%s: genome %+v, restore %+v; want generation 3, sealed after the first failover", p.name, rep.Genome, rep.Restore)
		}
		if c := rep.Custody; c == nil || len(c.Releases) != 2 || c.ShareUsed == nil || !*c.ShareUsed {
			t.Fatalf("%s: custody %+v", p.name, rep.Custody)
		}
		moved, err := os.ReadFile(filepath.Join(restored2, rep.Genome.KeyID, "adapter", "adapter_model.safetensors"))
		if err != nil || string(moved) != "lora weights, epoch 4, trained on the standby" {
			t.Fatalf("the second standby restored %q (%v)", moved, err)
		}
	}
}

// The copies of two custodians are behind the sentinel's last word, and
// the standby's is not (ADR 0042, decision 6). Each custodian's own copy
// says the sentinel fell silent when it had named generation 0; the
// standby holds generation 1 whole, and names — in its answer to a
// handshake, under its chip's quote — the words of the sentinel's that its
// copy holds. Each custodian takes the word named, by its digest, holds
// it as it holds its own, and releases its share of generation 1: the
// newest generation is restored, with no refusal and no step back.
func TestLiveCustody_ACopyBehindTheLastWordTakesItAsTheStandbyNamesIt(t *testing.T) {
	r := newCustodyRig(t, "3s")
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	waitFor(t, 20*time.Second, "a heartbeat that names generation 0", func() bool {
		h, ok := r.heartbeat(t)
		return ok && h.Last != nil && h.Last.Generation == 0
	})
	// The copies of custodians 1 and 2 are taken now: the record and the
	// shares of generation 0, and the sentinel's word of this moment.
	for _, i := range []int{1, 2} {
		behind := t.TempDir()
		for _, name := range []string{"gen-000000.seal.json", "gen-000000.genome.shares", "heartbeat.json"} {
			raw, err := os.ReadFile(filepath.Join(r.outbox, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(behind, name), raw, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r.custodians[i-1].outbox = behind
	}
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 1", func() bool { return r.records(t) >= 2 })
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}

	reports := []string{filepath.Join(t.TempDir(), "report-1.json"), filepath.Join(t.TempDir(), "report-2.json")}
	one, two := r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")
	var restored string
	for i, p := range []*proc{one, two} {
		rep := readCustodianReport(t, p, reports[i])
		if code := exitCode(p); code != 0 || rep.Status != "restored" || rep.Custody == nil || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed {
			t.Fatalf("%s: exit %d, %+v\n%s", p.name, code, rep, p.log.String())
		}
		if rep.Genome == nil || rep.Genome.Generation != 1 || len(rep.Custody.SteppedBack) != 0 {
			t.Fatalf("%s: genome %+v, stepped back from %+v\n%s", p.name, rep.Genome, rep.Custody.SteppedBack, p.log.String())
		}
		restored = rep.Genome.KeyID
		// Its copy was behind: the trigger is the silence after the word it had.
		if rep.Trigger.Kind != "heartbeat-timeout" {
			t.Fatalf("%s: trigger %+v", p.name, rep.Trigger)
		}
		// On its own record: one release, and no refusal of anything.
		kinds := r.custodians[i].kindsOn(t)
		if kinds["KEY_RELEASE_DENIED"] != 0 || kinds["KEY_RELEASE_AUTHORIZED"] != 1 || kinds["CROSS_CLOUD_RESTORE_COMPLETED"] != 1 || kinds["FAILOVER_DECIDED"] != 1 {
			t.Fatalf("custodian %d's record: %v\n%s", i+1, kinds, p.log.String())
		}
		// The records it lacked came from the standby; the word did too.
		for _, name := range []string{"gen-000001.seal.json", "gen-000001.genome.shares"} {
			if _, err := os.Stat(filepath.Join(r.custodians[i].outbox, name)); err != nil {
				t.Fatalf("custodian %d's copy did not take in %s: %v", i+1, name, err)
			}
		}
		if ok, _ := r.custodians[i].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
	if got, err := os.ReadFile(filepath.Join(r.restored, restored, "adapter", "adapter_model.safetensors")); err != nil || string(got) != "lora weights, epoch 2" {
		t.Fatalf("the standby restored %q (%v); generation 1 holds the weights of the second epoch", got, err)
	}
	if log := r.x.dest.log.String(); strings.Contains(log, "steps back") {
		t.Fatalf("the standby stepped back:\n%s", log)
	}
}

// A stop the operator issues while the custodians' decisions are open stops
// their next release (ADR 0042, decision 10: every custodian applies the
// operator's stop list before every release). The standby is down when the
// primary is lost: each custodian decides, cannot reach the standby, and
// comes again, its decision open and nothing released. The operator stops
// everything, and the standby comes back. Each custodian's next handshake
// is refused by the list as it stands then — not the list it read when it
// decided —: it records the refusal under that list's serial, releases
// nothing, and its run ends as failed. The standby is given no share and
// restores nothing. A stop reaches a release in progress.
func TestLiveCustody_AStopIssuedWhileADecisionIsOpenStopsTheNextRelease(t *testing.T) {
	r := newCustodyRig(t, "3s")
	dir := t.TempDir()
	var (
		procs   []*proc
		reports []string
	)
	for i := 1; i <= 3; i++ {
		reports = append(reports, filepath.Join(dir, fmt.Sprintf("report-%d.json", i)))
		procs = append(procs, r.failover(t, i, reports[i-1], ""))
	}
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	r.waitHeld(t, 0, 1, 2, 3)

	// The standby goes down, and then the primary is lost to an intruder.
	r.x.dest.kill()
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}
	for i, p := range procs {
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian %d to have decided, and to come again for a standby that does not answer", i+1), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited with its decision open\n%s", p.name, p.log.String())
			default:
			}
			log := p.log.String()
			return strings.Contains(log, `"msg":"failover decided"`) && strings.Contains(log, `"msg":"no share released, and no word on the generation: this custodian comes again"`)
		})
		// Its audit log is its own while the decision is open (the file is
		// locked): what is on it is read once its run has ended, below.
	}

	// The operator stops everything; then the standby is back.
	r.x.issueStop(t, "2", "-all", "-reason", "an intrusion is being looked into")
	r.x.startDestination(t, r.destCfg)

	for i, p := range procs {
		if code := exitCode(p); code == 0 {
			t.Fatalf("%s exited 0 under the operator's stop\n%s", p.name, p.log.String())
		}
		log := p.log.String()
		if !strings.Contains(log, "operator stop in force (revocation serial 2): an intrusion is being looked into") {
			t.Fatalf("%s did not say that the operator's stop refused its release:\n%s", p.name, log)
		}
		c := r.custodians[i]
		kinds := c.kindsOn(t)
		if kinds["FAILOVER_DECIDED"] != 1 || kinds["KEY_RELEASE_AUTHORIZED"] != 0 || kinds["KEY_RELEASE_DENIED"] != 1 || kinds["CROSS_CLOUD_RESTORE_COMPLETED"] != 0 {
			t.Fatalf("custodian %d's log under the stop: %v\n%s", i+1, kinds, log)
		}
		// The refusal is on its record under the list that refused: serial 2.
		refused := false
		for _, e := range c.auditEvents(t) {
			var p struct {
				PolicyVersion string `json:"policy_version"`
			}
			if e.Kind == "KEY_RELEASE_DENIED" && json.Unmarshal(e.Payload, &p) == nil {
				refused = strings.HasSuffix(p.PolicyVersion, ";revocation=2")
			}
		}
		if !refused {
			t.Fatalf("custodian %d's record of the refusal does not name the stop list of serial 2", i+1)
		}
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
	if n := len(r.x.destLog("crosscloud token accepted")); n != 0 {
		t.Fatalf("the standby accepted %d tokens under the operator's stop", n)
	}
}

// A custodian whose copy was behind at the failover holds, after it, the
// generation restored (ADR 0042, decisions 6 and 11). The copies of
// custodians 1 and 2 end at generation 0, with the sentinel's word of that
// moment; the primary seals generation 1 and is lost. Each of the two takes
// the record and the shares of generation 1 from the standby, releases its
// share, and the standby restores generation 1 and goes on by itself. No
// keeper of the two had taken that share. The chain the failover closed
// ends at the generation the standby went on from, as each custodian's own
// record of the continuation names it: once that record is on its log, its
// keeper of the primary's chain, closed, takes the share — by a copy whose
// last heartbeat is older than the generation — and the custodian holds
// both of the primary's generations beside the standby's first. A set that
// is dealt anew after such a failover deals the generation restored with
// the others.
func TestLiveCustody_AfterAFailoverFromACopyBehindTheGenerationRestoredIsHeld(t *testing.T) {
	r := newCustodyRigWith(t, "3s", custodyRigOptions{goesOn: true})
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	waitFor(t, 20*time.Second, "a heartbeat that names generation 0", func() bool {
		h, ok := r.heartbeat(t)
		return ok && h.Last != nil && h.Last.Generation == 0
	})
	for _, i := range []int{1, 2} {
		behind := t.TempDir()
		for _, name := range []string{"gen-000000.seal.json", "gen-000000.genome.shares", "heartbeat.json"} {
			raw, err := os.ReadFile(filepath.Join(r.outbox, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(behind, name), raw, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r.custodians[i-1].outbox = behind
	}
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 1", func() bool { return r.records(t) >= 2 })
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}

	dir := t.TempDir()
	reports := []string{filepath.Join(dir, "report-1.json"), filepath.Join(dir, "report-2.json")}
	procs := []*proc{r.failover(t, 1, reports[0], ""), r.failover(t, 2, reports[1], "")}
	for i, p := range procs {
		var rep failoverReport
		waitFor(t, 2*jobTimeout, fmt.Sprintf("custodian %d's report of the chain the standby continues", i+1), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited before the standby went on\n%s", p.name, p.log.String())
			default:
			}
			var ok bool
			rep, ok = peekReport(reports[i])
			return ok && rep.Continued != nil
		})
		if rep.Status != "restored" || rep.Genome == nil || rep.Genome.Generation != 1 || rep.Continued.Generation != 2 || rep.Continued.ParentGeneration != 1 {
			t.Fatalf("%s: report %+v", p.name, rep)
		}
	}

	// taken is what a custodian's log has it take: the sentinel that dealt
	// each generation, and where on the log the record of each is; and where
	// its record of the continuation is.
	type taken struct {
		by        map[uint64]string
		at        map[uint64]int
		continued int
	}
	takenOn := func(c *custodianHost) taken {
		out := taken{by: map[uint64]string{}, at: map[uint64]int{}, continued: -1}
		for n, e := range c.auditEvents(t) {
			switch e.Kind {
			case "CHAIN_CONTINUED":
				out.continued = n
			case "KEY_SHARE_HELD":
				var p struct {
					Generation uint64 `json:"generation"`
					Sentinel   string `json:"sentinel"`
				}
				if err := json.Unmarshal(e.Payload, &p); err != nil || p.Sentinel == "" {
					t.Fatalf("%s: KEY_SHARE_HELD: %v\n%s", c.kid, err, e.Payload)
				}
				if _, twice := out.by[p.Generation]; twice {
					t.Fatalf("%s's log has it take its share of generation %d twice", c.kid, p.Generation)
				}
				out.by[p.Generation], out.at[p.Generation] = p.Sentinel, n
			}
		}
		return out
	}
	for i, c := range r.custodians[:2] {
		var got taken
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian %d to hold the primary's two generations and the standby's first", i+1), func() bool {
			got = takenOn(c)
			return len(got.by) == 3
		})
		if got.by[0] == "" || got.by[1] != got.by[0] || got.by[2] == "" || got.by[2] == got.by[0] {
			t.Fatalf("custodian %d's log has its shares of generations 0, 1 and 2 from %q, %q and %q; the primary's sentinel dealt the first two, the standby's own the third", i+1, got.by[0], got.by[1], got.by[2])
		}
		if got.continued < 0 || got.at[0] > got.continued || got.at[1] < got.continued {
			t.Fatalf("custodian %d's log: generation 0 taken at %d, the continuation recorded at %d, generation 1 taken at %d — the share of the generation restored is taken once the chain's end is on the log", i+1, got.at[0], got.continued, got.at[1])
		}
		if kinds := c.kindsOn(t); kinds["CUSTODY_FAULT"] != 0 || kinds["KEY_SHARE_DESTROYED"] != 0 || kinds["CHAIN_CONTINUED"] != 1 {
			t.Fatalf("custodian %d's log: %v", i+1, kinds)
		}
	}
	for i, p := range procs {
		if _, killed := p.stop(); killed {
			t.Fatalf("%s ignored SIGTERM", p.name)
		}
		if code := exitCode(p); code != 0 {
			t.Fatalf("%s exited %d on SIGTERM, want 0\n%s", p.name, code, p.log.String())
		}
		if ok, _ := r.custodians[i].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
}

// All three custodians live, and the share of one of them does not open.
// The two others give the key, the standby restores and goes on by itself:
// its own sentinel deals what training makes there by the words of those
// two. The third released nothing, and so confirmed no restore — and it
// follows the two (ADR 0042, decision 11): on the record that continues
// the chain and the words of the two beside its shares it records, once,
// that the standby's chain goes on, answers the standby's sentinel for
// its word, and holds its share of the next generation sealed there. It
// decides nothing more under that policy, and what it found of its own
// share stays on its record.
func TestLiveCustody_ACustodianThatReleasedNothingFollowsTheOthers(t *testing.T) {
	r := newCustodyRigWith(t, "30s", custodyRigOptions{goesOn: true, life: "8s"})
	own := r.goesOn
	r.attacked(t)

	// Custodian two's copy of the primary's outbox: the records and the
	// shares, and in the newest shares its own envelope replaced — as the
	// sentinel dealt it: the record names the file so.
	r.custodians[1].outbox = r.copyWithAnotherEnvelope(t, 2, 1, true)

	reports := make([]string, 3)
	procs := make([]*proc, 3)
	for i := range procs {
		reports[i] = filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i+1))
		procs[i] = r.failover(t, i+1, reports[i], "")
	}
	// The two whose shares check restore, and each records the chain the
	// standby continues.
	var first failoverReport
	for _, i := range []int{0, 2} {
		p := procs[i]
		waitFor(t, jobTimeout, fmt.Sprintf("the chain the standby continues, on custodian %d's report", i+1), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited before the standby went on\n%s", p.name, p.log.String())
			default:
			}
			rep, ok := peekReport(reports[i])
			if ok && rep.Continued != nil {
				first = rep
			}
			return ok && rep.Continued != nil
		})
		if first.Status != "restored" || first.Genome == nil || first.Genome.Generation != 1 || first.Continued.Generation != 2 {
			t.Fatalf("%s: report %+v\n%s", p.name, first, p.log.String())
		}
	}
	// The third found its share wanting, and said so.
	waitFor(t, 30*time.Second, "custodian 2 to find that its share does not check", func() bool {
		return strings.Contains(procs[1].log.String(), "this custodian's share does not check")
	})

	// Generation 2 was dealt before it followed: by the words of the two.
	for _, i := range []int{1, 3} {
		if d := r.dealtIn(t, own.outbox, 2, i); d.tag == r.custodians[i-1].escrowTag || !d.word {
			t.Fatalf("generation 2, share %d was dealt to %+v; custodian %d's escrow key of the policy is %s", i, d, i, r.custodians[i-1].escrowTag)
		}
	}
	if d := r.dealtIn(t, own.outbox, 2, 2); d.word {
		t.Fatalf("generation 2, share 2 was dealt by a word of custodian 2, which had confirmed nothing: %+v", d)
	}

	// Training goes on, and the generation sealed now is dealt by three
	// words: the third custodian's is among them.
	waitFor(t, jobTimeout, "custodian 2 to answer the standby's sentinel for its word", func() bool {
		select {
		case <-procs[1].exited:
			t.Fatalf("%s exited: a custodian that follows goes on\n%s", procs[1].name, procs[1].log.String())
		default:
		}
		h, ok := heartbeatIn(t, own.outbox)
		return ok && h.Custody != nil && len(h.Custody.Holders) == 3 && h.Custody.Holders[1].Word > 0
	})
	tree := filepath.Join(r.restored, first.Genome.KeyID, "adapter", "adapter_model.safetensors")
	if err := os.WriteFile(tree, []byte("lora weights, epoch 4, trained on the standby"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.waitHeldIn(t, own.outbox, 3, 1, 2, 3)
	if d := r.dealtIn(t, own.outbox, 3, 2); d.tag == r.custodians[1].escrowTag || !d.word {
		t.Fatalf("generation 3, share 2 was dealt to %+v, not to a key a word of custodian 2 offers", d)
	}

	// On the third custodian's own record: its fault, one record of the
	// chain it follows, and no decision taken after that.
	kinds := r.custodians[1].kindsOn(t)
	if kinds["CHAIN_CONTINUED"] != 1 || kinds["CUSTODY_FAULT"] < 1 || kinds["KEY_RELEASE_AUTHORIZED"] != 0 {
		t.Fatalf("custodian 2's log: %v\n%s", kinds, procs[1].log.String())
	}
	decided := kinds["FAILOVER_DECIDED"]
	time.Sleep(10 * time.Second) // longer than a decision of this policy lives
	if again := r.custodians[1].kindsOn(t); again["FAILOVER_DECIDED"] != decided || again["CHAIN_CONTINUED"] != 1 {
		t.Fatalf("custodian 2 decided again after it followed: %v, then %v", kinds, again)
	}
	// Started again, it reads from its own log that it follows the others,
	// and goes on from there: nothing is decided, nothing recorded twice.
	if _, killed := procs[1].stop(); killed {
		t.Fatal("sagvd failover (custodian 2) ignored SIGTERM")
	}
	if code := exitCode(procs[1]); code != 0 {
		t.Fatalf("custodian 2 exited %d on SIGTERM, want 0\n%s", code, procs[1].log.String())
	}
	procs[1] = r.failover(t, 2, reports[1], "")
	waitFor(t, 30*time.Second, "custodian 2, started again, watching the standby", func() bool {
		rep, ok := peekReport(reports[1])
		return ok && rep.Resumed && rep.Status == "followed" && rep.Continued != nil && strings.Contains(procs[1].log.String(), `"state":"watching"`)
	})
	if again := r.custodians[1].kindsOn(t); again["FAILOVER_DECIDED"] != decided || again["CHAIN_CONTINUED"] != 1 {
		t.Fatalf("custodian 2, started again, recorded something of the failover anew: %v", again)
	}
	for i, p := range procs {
		if took, killed := p.stop(); killed {
			t.Fatalf("sagvd failover (custodian %d) ignored SIGTERM for %s", i+1, took)
		}
		if ok, _ := r.custodians[i].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
}

// A custodian that sees no trigger follows all the same (ADR 0042,
// decision 11). Custodian two's copy of the primary's outbox stopped
// before the sentinel's report: by what it holds the sentinel is watching,
// and its silence is not yet a minute old. The two others fail over on
// the report, and the standby goes on. Custodian two has decided nothing,
// and beside its watch it finds the chain it can follow: the record, and
// the words of the two. It follows them with no decision on its record.
func TestLiveCustody_ACustodianThatSeesNoTriggerFollowsTheOthers(t *testing.T) {
	r := newCustodyRigWith(t, "60s", custodyRigOptions{goesOn: true})
	own := r.goesOn
	primary := r.sentinel(t)
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte("lora weights, epoch 2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "generation 1", func() bool { return r.records(t) >= 2 })
	waitFor(t, 20*time.Second, "a heartbeat that names generation 1", func() bool {
		h, ok := r.heartbeat(t)
		return ok && h.Last != nil && h.Last.Generation == 1
	})
	// Custodian two's copy is taken now, while the sentinel watches: the
	// records, the shares and the heartbeat. Nothing later reaches it.
	stale := t.TempDir()
	entries, err := os.ReadDir(r.outbox)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".genome") || strings.HasPrefix(e.Name(), ".") || e.Name() == "compromise.json" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(r.outbox, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stale, e.Name()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r.custodians[1].outbox = stale
	writeSecret(t, r.canary, []byte("read by an intruder"))
	if code := exitCode(primary); code != 3 {
		t.Fatalf("sentinel exited %d, want 3 (compromised)\n%s", code, primary.log.String())
	}

	reports := make([]string, 3)
	procs := make([]*proc, 3)
	for i := range procs {
		reports[i] = filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i+1))
		procs[i] = r.failover(t, i+1, reports[i], "")
	}
	for _, i := range []int{0, 2} {
		p := procs[i]
		waitFor(t, jobTimeout, fmt.Sprintf("the chain the standby continues, on custodian %d's report", i+1), func() bool {
			select {
			case <-p.exited:
				t.Fatalf("%s exited before the standby went on\n%s", p.name, p.log.String())
			default:
			}
			rep, ok := peekReport(reports[i])
			return ok && rep.Status == "restored" && rep.Continued != nil
		})
	}
	// Custodian two follows them: its report says so, and whose words it
	// went by are on its log.
	waitFor(t, 30*time.Second, "custodian 2 to follow the others", func() bool {
		select {
		case <-procs[1].exited:
			t.Fatalf("%s exited: a custodian that follows goes on\n%s", procs[1].name, procs[1].log.String())
		default:
		}
		rep, ok := peekReport(reports[1])
		return ok && rep.Status == "followed" && rep.Continued != nil
	})
	if follows, log := procs[1].says("follows the others"), procs[1].log.String(); !follows || strings.Contains(log, "failover triggered") || strings.Contains(log, "failover decided") {
		t.Fatalf("custodian 2 followed on a trigger, or did not say that it follows:\n%s", log)
	}
	waitFor(t, 30*time.Second, "custodian 2 to answer the standby's sentinel for its word", func() bool {
		h, ok := heartbeatIn(t, own.outbox)
		return ok && h.Custody != nil && len(h.Custody.Holders) == 3 && h.Custody.Holders[1].Word > 0
	})
	for i, p := range procs {
		if took, killed := p.stop(); killed {
			t.Fatalf("sagvd failover (custodian %d) ignored SIGTERM for %s", i+1, took)
		}
		if code := exitCode(p); code != 0 {
			t.Fatalf("custodian %d exited %d on SIGTERM, want 0\n%s", i+1, code, p.log.String())
		}
	}
	// No decision of its own, no release, and one record of the chain.
	kinds := r.custodians[1].kindsOn(t)
	if kinds["FAILOVER_DECIDED"] != 0 || kinds["KEY_RELEASE_AUTHORIZED"] != 0 || kinds["KEY_RELEASE_DENIED"] != 0 || kinds["CHAIN_CONTINUED"] != 1 {
		t.Fatalf("custodian 2's log: %v\n%s", kinds, procs[1].log.String())
	}
}

// heldLostOn is what a custodian's audit log says of whom it held lost and
// whom no longer, in order: "lost 1 silence", "heard 1 answered".
func (c *custodianHost) heldLostOn(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, e := range c.auditEvents(t) {
		var p struct {
			Index      uint32 `json:"index"`
			Subject    uint32 `json:"subject"`
			SubjectKey string `json:"subject_key"`
			Ground     string `json:"ground"`
		}
		what := map[string]string{"CUSTODIAN_LOST": "lost", "CUSTODIAN_HEARD": "heard"}[e.Kind]
		if what == "" {
			continue
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("%s: %s: %v", c.kid, e.Kind, err)
		}
		if int(p.Index) != c.index || p.SubjectKey == "" {
			t.Fatalf("%s: %s by the machine in place %d of %q", c.kid, e.Kind, p.Index, p.SubjectKey)
		}
		out = append(out, fmt.Sprintf("%s %d %s", what, p.Subject, p.Ground))
	}
	return out
}

// The custodians hear each other, live (ADR 0042, decision 8): three
// `sagvd failover` commands, each a custodian of the operator's policy,
// which has them hold a custodian lost after three seconds without an
// answer. For longer than that none holds another lost: each asks the
// others at the endpoints the policy gives, and takes their answers under
// their keys and their (simulated) chips. Custodian 1 is killed. The other
// two record that they hold it lost — each by itself, on its own log —
// and go on hearing each other. It is started again: both record that
// they hear it, and it holds nobody lost itself. Every log verifies.
func TestLiveCustody_ACustodianThatGoesSilentIsHeldLostByTheOthers(t *testing.T) {
	r := newCustodyRigWith(t, "60s", custodyRigOptions{lostAfter: "3s"})
	primary := r.sentinel(t)
	defer primary.kill()
	waitFor(t, 20*time.Second, "generation 0", func() bool { return r.records(t) >= 1 })
	dir := t.TempDir()
	procs := make([]*proc, 3)
	for i := 1; i <= 3; i++ {
		procs[i-1] = r.failover(t, i, filepath.Join(dir, fmt.Sprintf("report-%d.json", i)), "")
	}
	r.waitHeld(t, 0, 1, 2, 3)

	// Twice the policy's three seconds: nobody holds anybody lost. (A
	// custodian that was started before another says that the other did
	// not answer, and then that it answers.)
	time.Sleep(6 * time.Second)
	for i, c := range r.custodians {
		if said := c.heldLostOn(t); len(said) != 0 {
			t.Fatalf("custodian %d holds a custodian lost though all three answer: %v\n%s", i+1, said, procs[i].log.String())
		}
		if log := procs[i].log.String(); strings.Count(log, `"msg":"this custodian hears a custodian"`) != 2 ||
			strings.Contains(log, "this custodian holds a custodian lost") || strings.Contains(log, "could not record what it hears") {
			t.Fatalf("custodian %d did not hear the two others:\n%s", i+1, log)
		}
	}

	// Custodian 1 is killed.
	procs[0].kill()
	for _, i := range []int{2, 3} {
		c := r.custodians[i-1]
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian %d to hold custodian 1 lost", i), func() bool { return len(c.heldLostOn(t)) == 1 })
		if said := c.heldLostOn(t); said[0] != "lost 1 silence" {
			t.Fatalf("custodian %d: %v", i, said)
		}
	}
	// It is started again, over the log and the keys it has.
	procs[0] = r.failover(t, 1, filepath.Join(dir, "report-1-again.json"), "")
	for _, i := range []int{2, 3} {
		c := r.custodians[i-1]
		waitFor(t, 30*time.Second, fmt.Sprintf("custodian %d to hear custodian 1 again", i), func() bool { return len(c.heldLostOn(t)) == 2 })
		if said := c.heldLostOn(t); said[1] != "heard 1 answered" {
			t.Fatalf("custodian %d: %v", i, said)
		}
	}
	// Twice the three seconds once more: the two that stayed heard each
	// other all along, and custodian 1 hears both.
	time.Sleep(6 * time.Second)
	if log := procs[0].log.String(); strings.Count(log, `"msg":"this custodian hears a custodian"`) != 2 {
		t.Fatalf("custodian 1, started again, did not hear the two others:\n%s", log)
	}
	want := [][]string{nil, {"lost 1 silence", "heard 1 answered"}, {"lost 1 silence", "heard 1 answered"}}
	for i, c := range r.custodians {
		if said := c.heldLostOn(t); !slices.Equal(said, want[i]) {
			t.Fatalf("custodian %d's log says %v, want %v\n%s", i+1, said, want[i], procs[i].log.String())
		}
		if ok, _ := c.auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
	for _, i := range []int{2, 3} {
		log := procs[i-1].log.String()
		for _, line := range []string{`"msg":"this custodian holds a custodian lost"`, `"msg":"this custodian holds a custodian lost no longer"`} {
			if strings.Count(log, line) != 1 {
				t.Fatalf("custodian %d says %q %d times:\n%s", i, line, strings.Count(log, line), log)
			}
		}
	}
}

// A custodian whose disk loses the file of the key its share of the newest
// generation was dealt to can give that share no more — and nothing of
// that is seen while it runs: it read its keys when it started. Started
// again, it finds it by itself and says so: a fault on its log, once, and
// in its word. The primary's sentinel seals the state anew on that word,
// and the custodian holds its share of it under a key it has. The newest
// generation stands on three custodians again, and nobody was asked. Did
// the custodian's word say no more than that it holds nothing of the
// generation, the sentinel would seal nothing, and the generation would
// stand on two custodians with nothing on any log.
func TestLiveCustody_AKeyGoneFromACustodiansKeysIsSealedAnewFor(t *testing.T) {
	r := newCustodyRig(t, "30s")
	reports := make([]string, 3)
	procs := make([]*proc, 3)
	for i := range procs {
		reports[i] = filepath.Join(t.TempDir(), fmt.Sprintf("report-%d.json", i+1))
		procs[i] = r.failover(t, i+1, reports[i], "")
	}
	primary := r.sentinel(t)
	for g, weights := range []string{"", "lora weights, epoch 2"} {
		if weights != "" {
			if err := os.WriteFile(filepath.Join(r.state, "adapter", "adapter_model.safetensors"), []byte(weights), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		waitFor(t, 20*time.Second, fmt.Sprintf("generation %d", g), func() bool { return r.records(t) >= g+1 })
		r.waitHeld(t, uint64(g), 1, 2, 3)
	}
	c := r.custodians[1]
	dealt := r.dealtTo(t, 1, 2)
	if !dealt.word || dealt.tag == c.escrowTag {
		t.Fatalf("custodian 2's share of generation 1 was dealt to %+v; its escrow key of the policy is %s", dealt, c.escrowTag)
	}

	// Custodian two is stopped, the file of that key goes from its keys —
	// no record of the key destroyed takes its place —, and it is started
	// again.
	if _, killed := procs[1].stop(); killed {
		t.Fatal("sagvd failover (custodian 2) ignored SIGTERM")
	}
	if code := exitCode(procs[1]); code != 0 {
		t.Fatalf("custodian 2 exited %d on SIGTERM, want 0\n%s", code, procs[1].log.String())
	}
	files, err := filepath.Glob(filepath.Join(c.keysDir, "key-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	gone := 0
	for _, f := range files {
		var k struct {
			EscrowKey string `json:"escrow_key"`
			Sealed    []byte `json:"sealed"`
		}
		raw, err := os.ReadFile(f)
		if err != nil || json.Unmarshal(raw, &k) != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if k.EscrowKey == dealt.tag && len(k.Sealed) > 0 {
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
			gone++
		}
	}
	if gone != 1 {
		t.Fatalf("%d files of custodian 2's keys hold the key %s sealed, want 1: %v", gone, dealt.tag, c.keys(t))
	}
	procs[1] = r.failover(t, 2, reports[1], "")

	// The same state, sealed anew as generation 2, and held by all three.
	waitFor(t, 30*time.Second, "the state sealed anew for custodian 2", func() bool { return r.records(t) >= 3 })
	r.waitHeld(t, 2, 1, 2, 3)
	if n := r.records(t); n != 3 {
		t.Fatalf("the sentinel sealed %d generations, want 3: one fault, sealed anew for once\n%s", n, primary.log.String())
	}
	record := func(g int) (rec struct {
		KeyID         string `json:"key_id"`
		PayloadSHA256 string `json:"payload_sha256"`
	}) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(r.outbox, fmt.Sprintf("gen-%06d.seal.json", g)))
		if err != nil || json.Unmarshal(raw, &rec) != nil {
			t.Fatalf("the record of generation %d: %v", g, err)
		}
		return rec
	}
	if was, anew := record(1), record(2); anew.PayloadSHA256 != was.PayloadSHA256 || anew.KeyID == was.KeyID {
		t.Fatalf("generation 2 is not the state of generation 1 under a new key: %+v, then %+v", was, anew)
	}
	if to := r.dealtTo(t, 2, 2); !to.word || to.tag == dealt.tag || to.tag == c.escrowTag {
		t.Fatalf("custodian 2's share of generation 2 was dealt to %+v; the key that is gone is %s", to, dealt.tag)
	}
	if !primary.says("a custodian could not take its share: the state is sealed anew") {
		t.Fatalf("the sentinel does not say why it sealed anew\n%s", primary.log.String())
	}
	h, _ := r.heartbeat(t)
	if h.Custody == nil || len(h.Custody.Holders) != 3 {
		t.Fatalf("the heartbeat %+v", h)
	}
	for i, holder := range h.Custody.Holders {
		if holder.Held == nil || *holder.Held != 2 {
			t.Fatalf("the heartbeat's word of custodian %d: %+v", i+1, holder)
		}
	}

	// On custodian two's own record: the fault of generation 1, once, for
	// the key that is gone; and its share of generation 2 held.
	var faults []struct {
		Generation uint64 `json:"generation"`
		Reason     string `json:"reason"`
	}
	held := 0
	for _, e := range c.auditEvents(t) {
		switch e.Kind {
		case "CUSTODY_FAULT":
			var p struct {
				Generation uint64 `json:"generation"`
				Reason     string `json:"reason"`
			}
			if err := json.Unmarshal(e.Payload, &p); err != nil {
				t.Fatal(err)
			}
			faults = append(faults, p)
		case "KEY_SHARE_HELD":
			held++
		}
	}
	if len(faults) != 1 || faults[0].Generation != 1 || !strings.Contains(faults[0].Reason, "is dealt to the key "+dealt.tag+", which this custodian has no record of") {
		t.Fatalf("the faults on custodian 2's log: %+v", faults)
	}
	if held != 3 {
		t.Fatalf("custodian 2's log has it take %d shares, want 3: of generations 0 and 1, and of the state sealed anew", held)
	}
	if !procs[1].says("this custodian can give a share it held no more") {
		t.Fatalf("custodian 2 does not say that it can give a share it held no more\n%s", procs[1].log.String())
	}
	// The two others found nothing, and nothing more is sealed.
	for _, i := range []int{0, 2} {
		if kinds := r.custodians[i].kindsOn(t); kinds["CUSTODY_FAULT"] != 0 {
			t.Fatalf("custodian %d's log: %v", i+1, kinds)
		}
	}
	time.Sleep(3 * time.Second)
	if n := r.records(t); n != 3 {
		t.Fatalf("the sentinel sealed %d generations after the fault was answered, want 3", n)
	}
	for i, p := range procs {
		if took, killed := p.stop(); killed {
			t.Fatalf("sagvd failover (custodian %d) ignored SIGTERM for %s", i+1, took)
		}
		if ok, _ := r.custodians[i].auditVerify(t); !ok {
			t.Fatalf("custodian %d's audit log does not verify", i+1)
		}
	}
}
