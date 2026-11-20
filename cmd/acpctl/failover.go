// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// failoverCmd dispatches `acpctl failover <issue|verify>` (ADR 0012). The
// operator signs the failover policy with the operator key that signs
// stop lists; it never lives on the release host.
func failoverCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: acpctl failover <issue|verify> [flags]")
		return 2
	}
	switch args[0] {
	case "issue":
		return failoverIssueCmd(args[1:], stdout, stderr)
	case "verify":
		return failoverVerifyCmd(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "failover subcommands:")
		fmt.Fprintln(stdout, "  issue   sign a failover policy: the primary's sentinel, the standby, the triggers")
		fmt.Fprintln(stdout, "  verify  check a policy against the operator public key and print it")
		return 0
	default:
		fmt.Fprintf(stderr, "acpctl failover: unknown subcommand %q\n", args[0])
		return 2
	}
}

func failoverIssueCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("failover issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var measurements, primaryMeasurements, standbySentinelMeasurements, custodians, reserve repeatedFlag
	var (
		seedPath    = fs.String("key", "", "Operator key file (acpctl stop keygen) (required)")
		suiteFlag   = addSuiteFlag(fs)
		kid         = fs.String("kid", "", "Operator key ID the release host trusts (required)")
		serial      = fs.Uint64("serial", 0, "Policy serial; higher than any failover policy issued before (required)")
		sentinelPub = fs.String("sentinel-pub", "", "The primary's sentinel public key: PEM (its algorithm names the suite) or 32 raw bytes (Ed25519) (required)")
		kind        = fs.String("standby-kind", "", "The standby's TEE kind, e.g. gcp-sev-snp (required)")
		endpoint    = fs.String("standby-endpoint", "", "The standby's acp-bootstrap URL, https (required)")
		timeout     = fs.Duration("heartbeat-timeout", 0, "Fail over when no heartbeat rises for this long (0: not a trigger)")
		noReport    = fs.Bool("no-compromise-trigger", false, "Do not fail over on a compromise report")
		quarantine  = fs.Duration("quarantine", 0, "Distrust genomes sealed this long before the trigger")
		maxRPO      = fs.Duration("max-rpo", 0, "Decline when the newest trustworthy genome is older than this at the trigger (0: no bound)")
		gate        = fs.String("require-gate", "EQUIVALENT", "Gate verdict the standby's receipt must carry: EQUIVALENT, EXACT or none")
		validFor    = fs.Duration("valid-for", 30*24*time.Hour, "How long the policy stands")
		reason      = fs.String("reason", "", "Why; recorded with the policy")
		out         = fs.String("out", "", "Where to write the signed policy (required)")
		stopGrace   = fs.Duration("stopped-grace", 0, "Fail over when a sentinel that said `stopped` is not back within this long (0: honour `stopped` indefinitely)")
		primaryKind = fs.String("primary-kind", "", "Pin the primary's TEE kind (acpctl sentinel identity): every record must carry its report")
		primaryPub  = fs.String("primary-attestor-pub", "", "A simulated primary's attestation key (PEM or 32 raw bytes); hardware kinds need none")
		arming      = fs.String("sentinel-arming", "", "Pin what the sentinel's tripwires were armed with (ADR 0043): the digest `acpctl sentinel arm` printed on the primary. A heartbeat or a compromise report then counts only on that arming, so tripwires armed anew without a new policy are, to the authority, a sentinel gone silent. The policy is then schema v4")

		standbySentinelPub      = fs.String("standby-sentinel-pub", "", "Name the standby's own sentinel (ADR 0041): its public key, PEM or 32 raw bytes (Ed25519). The policy is then schema v2")
		standbySentinelAttestor = fs.String("standby-sentinel-attestor-pub", "", "A simulated standby's attestation key for its sentinel's reports (PEM or 32 raw bytes); hardware kinds need none")

		threshold = fs.Int("threshold", 0, "With --custodian: how many custodians' shares give a genome key back, and so how many must each decide (at least 2, and more than half the custodians: 2 of 3, 3 of 5)")
		retain    = fs.Int("retain-generations", 0, "With --custodian: how many of the newest generations a custodian keeps what opens its shares of (default 2); it keeps more while the quarantine could have a failover choose an older one")
		life      = fs.Duration("decision-life", 0, "With --custodian: how long a custodian's decision is open, and so the longest a share it released waits at the standby for the others' (default 15m). A custodian whose decision ran out with no restore confirmed records that and watches again. Longer than the standby takes to restore and gate")
		lost      = fs.Duration("lost-after", 0, "With --custodian: how long a custodian goes without an answer of another before it holds it lost, and the others can replace it from the reserve (default 5m). Shorter, and a break in the network between two custodians is taken for a loss; longer, and the set stands a custodian short for that much longer")
	)
	fs.Var(&custodians, "custodian", "A custodian, in place of the one release authority (ADR 0042): identity=FILE,endpoint=URL,place=NAME — the file `sagvd identity` printed on its host, where it is reached, and the place it stands in (repeatable; in the order of their shares' indices from 1). The policy is then schema v3")
	fs.Var(&reserve, "reserve", "A machine that takes the place of a lost custodian, written as --custodian is (repeatable; in the order they are taken)")
	fs.Var(&measurements, "standby-measurement", "A measurement (hex) the standby must attest (repeatable; at least one)")
	fs.Var(&primaryMeasurements, "primary-measurement", "A measurement (hex) the primary's TEE must attest (repeatable; with --primary-kind)")
	fs.Var(&standbySentinelMeasurements, "standby-sentinel-measurement", "A measurement (hex) the standby's TEE must attest on its sentinel's records (acpctl sentinel identity, on the standby; repeatable; with --standby-sentinel-pub)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *seedPath == "" || *kid == "" || *serial == 0 || *sentinelPub == "" || *kind == "" || *endpoint == "" || len(measurements) == 0 || *out == "" {
		fmt.Fprintln(stderr, "acpctl failover issue: --key, --kid, --serial, --sentinel-pub, --standby-kind, --standby-endpoint, --standby-measurement and --out are required")
		return 2
	}
	if (*primaryKind == "") != (len(primaryMeasurements) == 0) {
		fmt.Fprintln(stderr, "acpctl failover issue: --primary-kind and --primary-measurement go together")
		return 2
	}
	if (*standbySentinelPub == "") != (len(standbySentinelMeasurements) == 0) {
		fmt.Fprintln(stderr, "acpctl failover issue: --standby-sentinel-pub and --standby-sentinel-measurement go together")
		return 2
	}
	if *standbySentinelPub == "" && *standbySentinelAttestor != "" {
		fmt.Fprintln(stderr, "acpctl failover issue: --standby-sentinel-attestor-pub goes with --standby-sentinel-pub")
		return 2
	}
	var primary *failover.Primary
	if *primaryKind != "" {
		for i, m := range primaryMeasurements {
			primaryMeasurements[i] = strings.ToLower(m)
		}
		primary = &failover.Primary{Kind: *primaryKind, Measurements: primaryMeasurements}
		if *primaryPub != "" {
			pub, err := readEd25519PublicKey(*primaryPub)
			if err != nil {
				fmt.Fprintf(stderr, "acpctl failover issue: --primary-attestor-pub: %v\n", err)
				return 1
			}
			primary.AttestorPublicKey = pub
		}
	}
	custody, err := custodyFromFlags(custodians, reserve, *threshold, *retain, *life, *lost)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover issue: %v\n", err)
		return 2
	}
	if *gate == "none" {
		*gate = ""
	}
	suite, err := parseSuiteFlag(*suiteFlag)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover issue: %v\n", err)
		return 2
	}
	key, err := readSigningKeyFile(*seedPath, suite)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover issue: --key: %v\n", err)
		return 1
	}
	defer key.Zeroize()
	spub, err := readSigningPublicKey(*sentinelPub)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover issue: --sentinel-pub: %v\n", err)
		return 1
	}
	var standbySentinel *failover.StandbySentinel
	if *standbySentinelPub != "" {
		pub, err := readSigningPublicKey(*standbySentinelPub)
		if err != nil {
			fmt.Fprintf(stderr, "acpctl failover issue: --standby-sentinel-pub: %v\n", err)
			return 1
		}
		for i, m := range standbySentinelMeasurements {
			standbySentinelMeasurements[i] = strings.ToLower(m)
		}
		standbySentinel = &failover.StandbySentinel{PublicKey: pub.Bytes, Alg: crypto.RecordAlg(pub.Suite), Measurements: standbySentinelMeasurements}
		if *standbySentinelAttestor != "" {
			attestor, err := readEd25519PublicKey(*standbySentinelAttestor)
			if err != nil {
				fmt.Fprintf(stderr, "acpctl failover issue: --standby-sentinel-attestor-pub: %v\n", err)
				return 1
			}
			standbySentinel.AttestorPublicKey = attestor
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	for i, m := range measurements {
		measurements[i] = strings.ToLower(m)
	}
	p, err := failover.Sign(failover.Policy{
		Serial:            *serial,
		IssuedAt:          now,
		NotAfter:          now.Add(*validFor),
		SentinelPublicKey: spub.Bytes,
		SentinelAlg:       crypto.RecordAlg(spub.Suite),
		SentinelArming:    strings.ToLower(*arming),
		Primary:           primary,
		Standby:           failover.Standby{Kind: *kind, Endpoint: *endpoint, Measurements: measurements, Sentinel: standbySentinel},
		Custody:           custody,
		Triggers:          failover.Triggers{CompromiseReport: !*noReport, HeartbeatTimeoutSeconds: int64(timeout.Seconds()), StoppedGraceSeconds: int64(stopGrace.Seconds())},
		QuarantineSeconds: int64(quarantine.Seconds()),
		MaxRPOSeconds:     int64(maxRPO.Seconds()),
		RequireGate:       *gate,
		Reason:            *reason,
		SigningKeyID:      *kid,
	}, key)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover issue: %v\n", err)
		return 1
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err == nil {
		err = os.WriteFile(*out, append(raw, '\n'), 0o644)
	}
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover issue: write: %v\n", err)
		return 1
	}
	standbyOwn := ""
	if pub, id, ok := p.StandbySentinel(); ok {
		standbyOwn = fmt.Sprintf(" (its own sentinel: %s, %s)", id, pub.Suite)
	}
	held := ""
	if c := p.Custody; c != nil {
		held = fmt.Sprintf(", its keys with %d custodians of whom any %d release one (a reserve of %d)", len(c.Custodians), c.Threshold, len(c.Reserve))
	}
	armed := ""
	if p.PinsArming() {
		armed = ", armed as " + p.SentinelArming[:16]
	}
	fmt.Fprintf(stdout, "failover policy serial %d written to %s: sentinel %s (%s%s) -> %s %s%s%s, until %s\n",
		p.Serial, *out, sentinel.KeyID(spub), spub.Suite, armed, p.Standby.Kind, p.Standby.Endpoint, standbyOwn, held, p.NotAfter.Format(time.RFC3339))
	return 0
}

func failoverVerifyCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("failover verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "Signed failover policy (required)")
	pubPath := fs.String("pubkey", "", "Operator public key: PEM (its algorithm names the suite) or 32 raw bytes (Ed25519) (required)")
	kid := fs.String("kid", "", "Operator key ID (required)")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *in == "" || *pubPath == "" || *kid == "" {
		fmt.Fprintln(stderr, "acpctl failover verify: --in, --pubkey and --kid are required")
		return 2
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover verify: %v\n", err)
		return 1
	}
	pub, err := readSigningPublicKey(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover verify: %v\n", err)
		return 1
	}
	p, err := failover.Parse(raw, pub, *kid)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover verify: %v\n", err)
		return 4
	}
	_, sid := p.Sentinel()
	standing := "stands"
	if err := p.ActiveAt(time.Now()); err != nil {
		standing = err.Error()
	}
	standbySentinelPub, standbySentinelID, namesStandbySentinel := p.StandbySentinel()
	if *jsonOut {
		out := map[string]any{"policy": p, "sentinel": sid, "standing": standing}
		if namesStandbySentinel {
			out["standby_sentinel"] = standbySentinelID
		}
		_ = json.NewEncoder(stdout).Encode(out)
		return 0
	}
	fmt.Fprintf(stdout, "valid failover policy, serial %d, issued %s, until %s: %s\n", p.Serial, p.IssuedAt.Format(time.RFC3339), p.NotAfter.Format(time.RFC3339), standing)
	fmt.Fprintf(stdout, "  primary sentinel: %s\n", sid)
	if p.PinsArming() {
		fmt.Fprintf(stdout, "  sentinel arming:  %s (a heartbeat or a compromise report counts only on it)\n", p.SentinelArming)
	} else {
		fmt.Fprintln(stdout, "  sentinel arming:  not pinned (tripwires armed anew in an emptied outbox are not told from those you armed)")
	}
	if p.Primary != nil {
		fmt.Fprintf(stdout, "  primary TEE:      %s, measurements %s (every record must carry its report)\n", p.Primary.Kind, strings.Join(p.Primary.Measurements, ", "))
	} else {
		fmt.Fprintln(stdout, "  primary TEE:      not pinned (the sentinel's key alone is trusted)")
	}
	fmt.Fprintf(stdout, "  standby:          %s %s, measurements %s\n", p.Standby.Kind, p.Standby.Endpoint, strings.Join(p.Standby.Measurements, ", "))
	if namesStandbySentinel {
		fmt.Fprintf(stdout, "  standby sentinel: %s (%s), measurements %s (every record must carry its report)\n",
			standbySentinelID, standbySentinelPub.Suite, strings.Join(p.Standby.Sentinel.Measurements, ", "))
	} else {
		fmt.Fprintln(stdout, "  standby sentinel: not named")
	}
	if c := p.Custody; c != nil {
		fmt.Fprintf(stdout, "  custody:          any %d of %d custodians release a genome key; a reserve of %d; each keeps its shares of the %d newest generations; a decision is open for %s; a custodian not heard for %s is held lost (ADR 0042)\n", c.Threshold, len(c.Custodians), len(c.Reserve), c.Retain(), c.DecisionLife(), c.LostAfter())
		for _, m := range c.Custodians {
			fmt.Fprintf(stdout, "    custodian %d:    %s\n", m.Index, describeCustodian(m))
		}
		for i, m := range c.Reserve {
			fmt.Fprintf(stdout, "    reserve %d:      %s\n", i+1, describeCustodian(m))
		}
	} else {
		fmt.Fprintln(stdout, "  custody:          one release authority (no custodians named)")
	}
	var triggers []string
	if p.Triggers.CompromiseReport {
		triggers = append(triggers, "compromise report")
	}
	if p.Triggers.HeartbeatTimeoutSeconds > 0 {
		triggers = append(triggers, fmt.Sprintf("no heartbeat for %ds", p.Triggers.HeartbeatTimeoutSeconds))
	}
	if p.Triggers.StoppedGraceSeconds > 0 {
		triggers = append(triggers, fmt.Sprintf("stopped and not back within %ds", p.Triggers.StoppedGraceSeconds))
	}
	fmt.Fprintf(stdout, "  triggers:         %s\n", strings.Join(triggers, ", "))
	gate := p.RequireGate
	if gate == "" {
		gate = "none"
	}
	fmt.Fprintf(stdout, "  required gate:    %s; quarantine %ds; max RPO %ds (0: no bound)\n", gate, p.QuarantineSeconds, p.MaxRPOSeconds)
	if p.Reason != "" {
		fmt.Fprintf(stdout, "  reason:           %s\n", p.Reason)
	}
	return 0
}
