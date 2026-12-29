// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// sentinelCmd dispatches `acpctl sentinel <keygen|arm|watch|...>` (ADR
// 0012): the process beside a running model that keeps its state sealed
// and says when the machine can no longer be trusted.
func sentinelCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printSentinelUsage(stderr)
		return 2
	}
	switch args[0] {
	case "keygen":
		return sentinelKeygenCmd(args[1:], stdout, stderr)
	case "identity":
		return sentinelIdentityCmd(args[1:], stdout, stderr)
	case "seal-key":
		return sentinelSealKeyCmd(args[1:], stdout, stderr)
	case "arm":
		return sentinelArmCmd(args[1:], stdout, stderr, false)
	case "rearm":
		return sentinelArmCmd(args[1:], stdout, stderr, true)
	case "watch":
		return sentinelWatchCmd(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printSentinelUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "acpctl sentinel: unknown subcommand %q\n", args[0])
		printSentinelUsage(stderr)
		return 2
	}
}

func printSentinelUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: acpctl sentinel <keygen|identity|seal-key|arm|rearm|watch> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  keygen    create the sentinel's signing key (seed file + PEM public key)")
	fmt.Fprintln(w, "  identity  print the primary TEE's identity (--tee ...) for the operator to pin")
	fmt.Fprintln(w, "  seal-key  seal the seed file in place to the primary's TEE: no seed elsewhere")
	fmt.Fprintln(w, "  arm       arm the tripwires and put what they were armed with on record; print its digest")
	fmt.Fprintln(w, "  rearm     replace that record after a change you made, with the sentinel stopped")
	fmt.Fprintln(w, "  watch     seal the state as it changes, watch tripwires, report compromise")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The operator pins the sentinel's public key in the failover policy")
	fmt.Fprintln(w, "(acpctl failover issue --sentinel-pub); the release authority accepts")
	fmt.Fprintln(w, "nothing from the outbox that this key did not sign. With --tee, every")
	fmt.Fprintln(w, "record also carries the primary TEE's report over its content, and a")
	fmt.Fprintln(w, "policy that pins the primary (--primary-kind, --primary-measurement)")
	fmt.Fprintln(w, "accepts nothing without one (ADR 0017). A standby's own sentinel is")
	fmt.Fprintln(w, "named in the policy the same way, before the failure, with")
	fmt.Fprintln(w, "--standby-sentinel-pub and --standby-sentinel-measurement (ADR 0041).")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The tripwires are armed once, and what they were armed with is kept in the")
	fmt.Fprintln(w, "outbox (arming.json). A sentinel that is started again holds them to that")
	fmt.Fprintln(w, "record, not to what it finds: what changed while it was down fires at once.")
	fmt.Fprintln(w, "A policy that names the record's digest (acpctl failover issue")
	fmt.Fprintln(w, "--sentinel-arming) counts nothing the sentinel says on another (ADR 0043).")
}

// wiresFromFlags builds the sentinel's tripwires as its commands name them.
func wiresFromFlags(tripwires, probes []string, probeTimeout time.Duration) ([]sentinel.Wire, error) {
	var wires []sentinel.Wire
	for _, p := range tripwires {
		wires = append(wires, &sentinel.PathWire{Path: p})
	}
	for _, p := range probes {
		argv := strings.Fields(p)
		if len(argv) == 0 {
			return nil, errors.New("empty --probe")
		}
		wires = append(wires, &sentinel.ProbeWire{Argv: argv, Timeout: probeTimeout})
	}
	return wires, nil
}

// sentinelArmCmd is `acpctl sentinel arm` and, with again, `acpctl sentinel
// rearm`: the tripwires are armed on what they are now and that is put on
// record in the outbox, the first time or in place of the record there.
func sentinelArmCmd(args []string, stdout, stderr io.Writer, again bool) int {
	name := "sentinel arm"
	if again {
		name = "sentinel rearm"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var tripwires, probes repeatedFlag
	var (
		outbox       = fs.String("outbox", "", "The sentinel's outbox: the arming record is kept in it (required)")
		keyPath      = fs.String("key", "", "The sentinel's key file, mode 0600 (acpctl sentinel keygen; sealed by seal-key opens with --tee) (required)")
		suiteFlag    = addSuiteFlag(fs)
		probeTimeout = fs.Duration("probe-timeout", 10*time.Second, "How long a probe may run")
	)
	tf := addTEEFlags(fs)
	fs.Var(&tripwires, "tripwire", "A file or directory that must not change (repeatable)")
	fs.Var(&probes, "probe", "A command that must keep exiting 0, split on spaces (repeatable)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: acpctl %s --outbox DIR --key SEED [--tripwire PATH]... [--probe CMD]...\n", name)
		fmt.Fprintln(stderr, "                          [--tee gcp-sev-snp|simulated [--tee-seed SEED] [--tsm-report-dir DIR] [--sev-guest-device DEV]]")
		fmt.Fprintln(stderr)
		if again {
			fmt.Fprintln(stderr, "Replace what the sentinel's tripwires were armed with by what they are now: after a")
			fmt.Fprintln(stderr, "change you made yourself — the sentinel's binary was updated, a credential rotated, a")
			fmt.Fprintln(stderr, "tripwire added or taken out. The sentinel must be stopped: its newest heartbeat says")
			fmt.Fprintln(stderr, "`stopped`. The record replaced is kept beside the new one, which names it. Then sign a")
			fmt.Fprintln(stderr, "policy that names the new digest (acpctl failover issue --sentinel-arming): under one")
			fmt.Fprintln(stderr, "that names the old, nothing the sentinel says on the new arming counts, and the")
			fmt.Fprintln(stderr, "authority fails over as from a primary gone silent. No start of the sentinel does this,")
			fmt.Fprintln(stderr, "and `acpctl sentinel watch` has no flag for it.")
			fmt.Fprintln(stderr)
			fmt.Fprintln(stderr, "It is also what arms an outbox the sentinel has run in and that holds no arming record:")
			fmt.Fprintln(stderr, "one of a release that kept none, or one whose record is gone — look first at what")
			fmt.Fprintln(stderr, "changed there. The new arming then names none before it.")
		} else {
			fmt.Fprintln(stderr, "Arm the tripwires on what they are now and put that on record in the outbox, under the")
			fmt.Fprintln(stderr, "sentinel's key and, with --tee, its chip's report: once, in an outbox the sentinel has not")
			fmt.Fprintln(stderr, "run in. Prints the record's digest, which the operator's policy names (acpctl failover")
			fmt.Fprintln(stderr, "issue --sentinel-arming). `acpctl sentinel watch` with the same tripwires then stands on")
			fmt.Fprintln(stderr, "this record, and on every later start holds them to it. A watch started in an outbox")
			fmt.Fprintln(stderr, "that was never armed arms it the same way.")
		}
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *outbox == "" || *keyPath == "" {
		fmt.Fprintf(stderr, "acpctl %s: --outbox and --key are required\n", name)
		return 2
	}
	attestorKind, attestor, err := tf.producer()
	if err != nil {
		fmt.Fprintf(stderr, "acpctl %s: %v\n", name, err)
		return 2
	}
	suite, err := parseSuiteFlag(*suiteFlag)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl %s: %v\n", name, err)
		return 2
	}
	wires, err := wiresFromFlags(tripwires, probes, *probeTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl %s: %v\n", name, err)
		return 2
	}
	key, err := readSentinelSeed(*keyPath, suite, tf, attestorKind, attestor)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl %s: --key: %v\n", name, err)
		return 2
	}
	defer key.Zeroize()
	cfg := sentinel.Config{Outbox: *outbox, Key: key, Attestor: attestor, AttestorKind: attestorKind, Wires: wires}
	arm := sentinel.Arm
	if again {
		arm = sentinel.Rearm
	}
	a, err := arm(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl %s: %v\n", name, err)
		return 1
	}
	out := map[string]any{"sentinel": a.Sentinel, "arming": a.Digest(), "armed_at": a.ArmedAt, "wires": a.Wires}
	if a.Replaces != "" {
		out["replaces"] = a.Replaces
	}
	if attestor != nil {
		out["tee"] = string(attestorKind)
		out["measurement_hex"] = hex.EncodeToString(attestor.Measurement())
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	return 0
}

func sentinelKeygenCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sentinel keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seedPath := fs.String("out", "", "Where to write the key file (created 0600, never overwritten): the 32-byte seed of an ed25519 or ml-dsa-87 key, the PKCS#8 PEM of an ecdsa-p384-sha384 key")
	pubPath := fs.String("pub", "", "Where to write the PEM public key the operator pins in the failover policy")
	suiteFlag := addSuiteFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *seedPath == "" || *pubPath == "" {
		fmt.Fprintln(stderr, "acpctl sentinel keygen: --out and --pub are required")
		return 2
	}
	suite, err := parseSuiteFlag(*suiteFlag)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl sentinel keygen: %v\n", err)
		return 2
	}
	key, err := generateSigningKeyFiles(suite, *seedPath, *pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl sentinel keygen: %v\n", err)
		return 1
	}
	defer key.Zeroize()
	fmt.Fprintf(stdout, "sentinel key %s (%s): key file %s (stays on the primary), public key %s (pin it in the failover policy)\n", sentinel.KeyID(key.Public()), suite, *seedPath, *pubPath)
	return 0
}

// readSeedBytes reads an Ed25519 seed file, refusing one other users can read.
func readSeedBytes(path string) ([]byte, error) {
	seed, err := readPrivateFile(path)
	if err != nil {
		return nil, err
	}
	if len(seed) != crypto.Ed25519SeedSize {
		return nil, fmt.Errorf("%s holds %d bytes, not a %d-byte seed", path, len(seed), crypto.Ed25519SeedSize)
	}
	return seed, nil
}

// teeFlags are the flags that name the primary's TEE, shared by
// `sentinel identity` and `sentinel watch`.
type teeFlags struct {
	kind, seed, descriptor, tsmDir, sevDevice *string
}

func addTEEFlags(fs *flag.FlagSet) teeFlags {
	return teeFlags{
		kind:       fs.String("tee", "", "The primary's TEE: gcp-sev-snp (reports through configfs-tsm) or simulated (a seed signs; tests only)"),
		seed:       fs.String("tee-seed", "", "simulated only: the 32-byte seed file (mode 0600) that signs its reports"),
		descriptor: fs.String("workload-descriptor", "sentinel", "simulated only: the descriptor hashed into its measurement"),
		tsmDir:     fs.String("tsm-report-dir", "", "gcp-sev-snp only: the configfs-tsm report directory (default /sys/kernel/config/tsm/report)"),
		sevDevice:  fs.String("sev-guest-device", "/dev/sev-guest", "gcp-sev-snp only: the sev-guest device a sealed --key is opened through (acpctl sentinel seal-key)"),
	}
}

// producer builds the primary's TEE producer, or nil when --tee is unset.
func (f teeFlags) producer() (tee.Provider, tee.Producer, error) {
	if *f.kind == "" {
		return "", nil, nil
	}
	provider, err := tee.ParseProvider(*f.kind)
	if err != nil {
		return "", nil, fmt.Errorf("--tee: %w", err)
	}
	switch provider {
	case tee.ProviderGCPSEVSNP:
		p, err := tee.NewGCPSEVProducer(tee.GCPSEVProducerConfig{TSMReportDir: *f.tsmDir})
		if err != nil {
			return "", nil, fmt.Errorf("--tee gcp-sev-snp: %w", err)
		}
		return provider, p, nil
	case tee.ProviderSimulated:
		if *f.seed == "" {
			return "", nil, errors.New("--tee simulated needs --tee-seed")
		}
		seed, err := readSeedBytes(*f.seed)
		if err != nil {
			return "", nil, fmt.Errorf("--tee-seed: %w", err)
		}
		p, err := tee.NewSimulated([]byte(*f.descriptor), seed)
		if err != nil {
			return "", nil, err
		}
		return provider, p, nil
	default:
		return "", nil, fmt.Errorf("--tee %s: no producer this build can run (supported: gcp-sev-snp, simulated)", provider)
	}
}

// readSeedBytes reads a 32-byte seed file, refusing one other users can read.

// sentinelIdentity is what `acpctl sentinel identity` prints: what the
// operator pins with --primary-kind and --primary-measurement. A server of
// a fleet prints the same form with `acp-bootstrap identity -fleet`, and
// --fleet-server reads it. ChipIDHex is the CHIP_ID the machine's reports
// name, where its family's name one; CSPID, on EC2, the provider whose
// VLEK signs them: what a fleet entry pins the machine by beside its
// measurement (chip=, csp=).
type sentinelIdentity struct {
	TEE                    string `json:"tee"`
	MeasurementHex         string `json:"measurement_hex"`
	AttestorPublicKeyPEM   string `json:"attestor_public_key_pem,omitempty"`
	SentinelKeyID          string `json:"sentinel,omitempty"`
	SentinelPublicKeyPEM   string `json:"sentinel_public_key_pem,omitempty"`
	SentinelSignatureSuite string `json:"sentinel_signature_suite,omitempty"`
	ChipIDHex              string `json:"chip_id_hex,omitempty"`
	CSPID                  string `json:"csp_id,omitempty"`
}

func sentinelIdentityCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sentinel identity", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tf := addTEEFlags(fs)
	keyPath := fs.String("key", "", "Also print the sentinel key's ID and public half (key file, mode 0600, bare or sealed by seal-key)")
	suiteFlag := addSuiteFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tf.kind == "" {
		fmt.Fprintln(stderr, "acpctl sentinel identity: --tee is required")
		return 2
	}
	provider, producer, err := tf.producer()
	if err != nil {
		fmt.Fprintf(stderr, "acpctl sentinel identity: %v\n", err)
		return 1
	}
	id := sentinelIdentity{TEE: string(provider), MeasurementHex: hex.EncodeToString(producer.Measurement())}
	if chip, ok := tee.ChipOf(producer); ok {
		id.ChipIDHex = chip
	}
	if sim, ok := producer.(*tee.Simulated); ok {
		pemBytes, err := crypto.PublicKeyPEM(sim.PublicKey())
		if err != nil {
			fmt.Fprintf(stderr, "acpctl sentinel identity: %v\n", err)
			return 1
		}
		id.AttestorPublicKeyPEM = string(pemBytes)
	}
	if *keyPath != "" {
		suite, err := parseSuiteFlag(*suiteFlag)
		if err != nil {
			fmt.Fprintf(stderr, "acpctl sentinel identity: %v\n", err)
			return 2
		}
		key, err := readSentinelSeed(*keyPath, suite, tf, provider, producer)
		if err != nil {
			fmt.Fprintf(stderr, "acpctl sentinel identity: --key: %v\n", err)
			return 2
		}
		pub := key.Public()
		key.Zeroize()
		pemBytes, err := pub.PEM()
		if err != nil {
			fmt.Fprintf(stderr, "acpctl sentinel identity: %v\n", err)
			return 1
		}
		id.SentinelKeyID, id.SentinelPublicKeyPEM, id.SentinelSignatureSuite = sentinel.KeyID(pub), string(pemBytes), string(pub.Suite)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(id)
	return 0
}

// sentinelSource adapts a payload source to the sentinel.
type sentinelSource struct{ payloadSource }

func (s sentinelSource) Kind() string                 { return string(s.kind) }
func (s sentinelSource) Ref() string                  { return s.ref }
func (s sentinelSource) Fingerprint() (string, error) { return s.fingerprint() }
func (s sentinelSource) Capture() bundle.Capture      { return s.capture }

func sentinelWatchCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sentinel watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var tripwires, probes repeatedFlag
	var (
		contentDir   = fs.String("content-dir", "", "Directory whose state is kept sealed (mutually exclusive with --model)")
		modelRef     = fs.String("model", "", "Ollama model kept sealed (mutually exclusive with --content-dir)")
		ollamaHome   = fs.String("ollama-home", defaultOllamaHome(), "Path to OLLAMA root")
		outbox       = fs.String("outbox", "", "Directory the sentinel writes genomes, escrow envelopes or shares, and records to (required)")
		escrowTo     = fs.String("escrow-to", "", "The release authority's escrow public key (PEM): every genome key is sealed to it (this, or --policy for custodians, is required)")
		keyPath      = fs.String("key", "", "The sentinel's key file, mode 0600 (acpctl sentinel keygen; sealed by seal-key opens with --tee) (required)")
		suiteFlag    = addSuiteFlag(fs)
		parentPath   = fs.String("parent", "", "For an empty outbox: the genome this state was restored from; the chain continues it")
		interval     = fs.Duration("interval", 5*time.Second, "Time between ticks: tripwires, seal, heartbeat")
		settle       = fs.Duration("settle", 3*time.Second, "How long the state must stay unchanged before it is sealed")
		probeTimeout = fs.Duration("probe-timeout", 10*time.Second, "How long a probe may run")
	)
	tf := addTEEFlags(fs)
	custody := addSentinelCustodyFlags(fs)
	fs.Var(&tripwires, "tripwire", "A file or directory that must not change (repeatable)")
	fs.Var(&probes, "probe", "A command that must keep exiting 0, split on spaces (repeatable)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: acpctl sentinel watch {--content-dir DIR | --model REF} --outbox DIR --key SEED")
		fmt.Fprintln(stderr, "                             {--escrow-to AUTHORITY.pem | --policy POLICY.json --operator-pub OPERATOR.pem --operator-kid KID}")
		fmt.Fprintln(stderr, "                             [--tripwire PATH]... [--probe CMD]... [--interval 5s] [--settle 3s] [--parent BUNDLE]")
		fmt.Fprintln(stderr, "                             [--tee gcp-sev-snp|simulated [--tee-seed SEED] [--tsm-report-dir DIR] [--sev-guest-device DEV]]")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Every tick: check the tripwires; if the state settled into something new, seal it as")
		fmt.Fprintln(stderr, "the next generation — its key sealed only to the release authority, or, under a policy")
		fmt.Fprintln(stderr, "that names custodians (--policy, ADR 0042), split into shares with one sealed to each")
		fmt.Fprintln(stderr, "custodian, of which any threshold of the policy give it back; write a signed heartbeat.")
		fmt.Fprintln(stderr, "Under such a policy the sentinel also asks each custodian, at the endpoint the policy")
		fmt.Fprintln(stderr, "gives, for its word: which shares it holds, and the key its next share goes to. A word")
		fmt.Fprintln(stderr, "counts under the custodian's signature and its chip's report, and the heartbeat says")
		fmt.Fprintln(stderr, "what each custodian holds. When a tripwire fires: seal nothing more, write a signed")
		fmt.Fprintln(stderr, "compromise report naming the last genome sealed before it, and exit 3.")
		fmt.Fprintln(stderr, "SIGINT/SIGTERM: a heartbeat that says the sentinel was stopped (no failover), exit 0.")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "The tripwires are armed once: by `acpctl sentinel arm`, or by the first watch in an")
		fmt.Fprintln(stderr, "outbox. Every later start holds them to that record (arming.json) and not to what it")
		fmt.Fprintln(stderr, "finds, so run the watch as a service that restarts: what was changed while it was down")
		fmt.Fprintln(stderr, "fires at its first tick. It does not start with other tripwires than those of the")
		fmt.Fprintln(stderr, "record, or in an outbox it has run in whose record is gone; `acpctl sentinel rearm`")
		fmt.Fprintln(stderr, "changes them, and no flag here does (ADR 0043).")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch {
	case (*contentDir == "") == (*modelRef == ""):
		fmt.Fprintln(stderr, "acpctl sentinel watch: pass exactly one of --content-dir or --model")
		return 2
	case *outbox == "" || *keyPath == "":
		fmt.Fprintln(stderr, "acpctl sentinel watch: --outbox and --key are required")
		return 2
	case (*escrowTo == "") == !custody.set():
		fmt.Fprintln(stderr, "acpctl sentinel watch: pass the release authority's escrow key (--escrow-to) or the operator's policy that names the custodians (--policy, --operator-pub, --operator-kid), and not both")
		return 2
	}

	attestorKind, attestor, err := tf.producer()
	if err != nil {
		fmt.Fprintf(stderr, "acpctl sentinel watch: %v\n", err)
		return 2
	}
	suite, err := parseSuiteFlag(*suiteFlag)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl sentinel watch: %v\n", err)
		return 2
	}
	key, err := readSentinelSeed(*keyPath, suite, tf, attestorKind, attestor)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl sentinel watch: --key: %v\n", err)
		return 2
	}
	defer key.Zeroize()
	var (
		escrowPub   escrow.PublicKey
		dealTo      *sentinel.CustodyConfig
		asStandby   bool
		underSerial uint64
		// armedFor is the arming the policy names for this sentinel, when
		// it names one and this is the primary's.
		armedFor string
	)
	if custody.set() {
		var pol failover.Policy
		if dealTo, pol, asStandby, err = custody.custody(key, attestorKind, attestor); err != nil {
			fmt.Fprintf(stderr, "acpctl sentinel watch: %v\n", err)
			return 2
		}
		if err := pol.ActiveAt(time.Now()); err != nil {
			// The state is sealed and dealt all the same: a policy that
			// has run out stops a failover, not the keeping of the state.
			fmt.Fprintf(stderr, "acpctl sentinel watch: warning: %v; the custodians cannot carry it out until the operator issues another\n", err)
		}
		underSerial = pol.Serial
		if !asStandby {
			armedFor = pol.SentinelArming
		}
	} else {
		raw, err := os.ReadFile(*escrowTo)
		if err == nil {
			escrowPub, err = escrow.ParsePublicPEM(raw)
		}
		if err != nil {
			fmt.Fprintf(stderr, "acpctl sentinel watch: --escrow-to: %v\n", err)
			return 2
		}
	}
	src := dirSource(*contentDir)
	if *modelRef != "" {
		src = ollamaSource(*modelRef, *ollamaHome)
	}
	wires, err := wiresFromFlags(tripwires, probes, *probeTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl sentinel watch: %v\n", err)
		return 2
	}
	cfg := sentinel.Config{
		Source:       sentinelSource{src},
		Outbox:       *outbox,
		Escrow:       escrowPub,
		Custody:      dealTo,
		Key:          key,
		Attestor:     attestor,
		AttestorKind: attestorKind,
		Wires:        wires,
		Interval:     *interval,
		Settle:       *settle,
		Log:          slog.New(slog.NewJSONHandler(stderr, nil)),
	}
	if *parentPath != "" {
		id, err := bundle.Identify(*parentPath)
		if err != nil {
			fmt.Fprintf(stderr, "acpctl sentinel watch: --parent: %v\n", err)
			return 2
		}
		cfg.Parent = &id
	}
	if asStandby && cfg.Parent == nil {
		// The standby's own sentinel continues the chain from the generation
		// restored on its machine. An outbox that holds its chain already
		// names that generation; an empty one must be told.
		if chain, _, err := sentinel.ReadChain(*outbox, key.Public()); err != nil || len(chain) == 0 {
			fmt.Fprintf(stderr, "acpctl sentinel watch: policy serial %d names this sentinel the standby's own: it continues the chain from the generation restored on this machine; on an outbox that holds none of its generations pass --parent, the bundle that generation was restored from\n", underSerial)
			return 2
		}
	}
	s, err := sentinel.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl sentinel watch: %v\n", err)
		return 1
	}
	if attestor != nil {
		cfg.Log.Info("sentinel attests every record with the primary's TEE", slog.String("tee", string(attestorKind)), slog.String("measurement_hex", hex.EncodeToString(attestor.Measurement())))
	}
	if armedFor != "" && armedFor != s.Arming() {
		// It watches and seals all the same: what it seals is kept. But to
		// the custodians it is silent until the policy names its arming.
		fmt.Fprintf(stderr, "acpctl sentinel watch: warning: policy serial %d names the arming %s, and this sentinel stands on %s: the custodians count nothing it says, and fail over as from a primary gone silent, until the operator's policy names this arming\n", underSerial, armedFor, s.Arming())
	}
	if dealTo != nil {
		names := make([]string, len(dealTo.Custodians))
		for i, m := range dealTo.Custodians {
			names[i] = m.Custodian
		}
		cfg.Log.Info("sentinel deals every genome key to custodians in shares", slog.Uint64("policy_serial", dealTo.PolicySerial),
			slog.Int("threshold", dealTo.Threshold), slog.Any("custodians", names))
		if asStandby {
			cfg.Log.Info("this sentinel is the standby's own under the policy: it continues the chain after a failover, and seals its first generation once it holds the custodians' words",
				slog.Uint64("policy_serial", dealTo.PolicySerial), slog.Int("words_needed", dealTo.WordsBeforeFirstSeal))
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	res, err := s.Run(ctx)
	out := map[string]any{"sentinel": s.ID(), "arming": s.Arming(), "outcome": res.Outcome, "generations_sealed": res.Generations, "last": res.Last}
	if attestor != nil {
		out["tee"] = string(attestorKind)
		out["measurement_hex"] = hex.EncodeToString(attestor.Measurement())
	}
	if res.Compromise != nil {
		out["compromise"] = res.Compromise
	}
	if err != nil {
		out["error"] = err.Error()
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	switch {
	case err != nil:
		return 1
	case res.Outcome == sentinel.OutcomeCompromised:
		return 3
	}
	return 0
}
