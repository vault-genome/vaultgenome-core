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
		fmt.Fprintln(stdout, "  issue   sign a failover policy: the primary's sentinel and the standby, or a fleet, and the triggers")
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
	var measurements, primaryMeasurements, standbySentinelMeasurements, custodians, reserve, fleetServers repeatedFlag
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
		stopGrace   = fs.Duration("stopped-grace", 0, "Fail over when a sentinel that said it stopped is not back within this long (0: never)")
		primaryKind = fs.String("primary-kind", "", "Pin the primary's TEE kind (acpctl sentinel identity): every record must carry its report")
		primaryPub  = fs.String("primary-attestor-pub", "", "A simulated primary's attestation key (PEM or 32 raw bytes); hardware kinds need none")
		arming      = fs.String("sentinel-arming", "", "Pin what the sentinel's tripwires were armed with (ADR 0043): the `digest` acpctl sentinel arm printed on the primary. A heartbeat or a compromise report then counts only on that arming, so tripwires armed anew without a new policy are, to the authority, a sentinel gone silent. The policy is then schema v4")

		standbySentinelPub      = fs.String("standby-sentinel-pub", "", "Name the standby's own sentinel (ADR 0041): its public key, PEM or 32 raw bytes (Ed25519). The policy is then schema v2")
		standbySentinelAttestor = fs.String("standby-sentinel-attestor-pub", "", "A simulated standby's attestation key for its sentinel's reports (PEM or 32 raw bytes); hardware kinds need none")

		threshold = fs.Int("threshold", 0, "With --custodian: how many custodians' shares give a genome key back, and so how many must each decide (at least 2, and more than half the custodians: 2 of 3, 3 of 5)")
		retain    = fs.Int("retain-generations", 0, "With --custodian: how many of the newest generations a custodian keeps what opens its shares of (default 2); it keeps more while the quarantine could have a failover choose an older one")
		life      = fs.Duration("decision-life", 0, "With --custodian: how long a custodian's decision is open, and so the longest a share it released waits at the standby for the others' (default 15m). A custodian whose decision ran out with no restore confirmed records that and watches again. Longer than the standby takes to restore and gate")
		lost      = fs.Duration("lost-after", 0, "With --custodian: how long a custodian goes without an answer of another before it holds it lost, and the others can replace it from the reserve (default 5m). Shorter, and a break in the network between two custodians is taken for a loss; longer, and the set stands a custodian short for that much longer")
	)
	var rule fleetRule
	fleetPrimary := fs.Uint("fleet-primary", 0, "With --fleet-server: the index of the server the ring starts on (default 1), or, with --after, of the one it is on")
	after := fs.String("after", "", "With --fleet-server: the policy before this one, a `file`, for a ring that goes on under this one: the machines keep what they hold, and the turns are counted on. Say with it where the ring is, as vgconsole check prints it (turn, primary) and a custodian's report has it (ring): --after-turn and --fleet-primary. Without it a ring begins in turn 0, and a custodian whose log has one refuses the policy")
	afterTurn := fs.Uint64("after-turn", 0, "With --after: the turn the ring is in")
	fs.DurationVar(&rule.fresh, "fleet-fresh", 0, "With --fleet-server: how old a server's statement may be when a custodian chooses by it (default 1m)")
	fs.DurationVar(&rule.lag, "fleet-lag", 0, "With --fleet-server: how far behind the newest generation a server's copy may be (default 2m)")
	fs.DurationVar(&rule.answer, "fleet-answer", 0, "With --fleet-server: how long a custodian waits for a server's statement when it asks at a trigger; a server that has not answered by then is not chosen on that trigger (default 5s)")
	fs.DurationVar(&rule.lease, "fleet-lease", 0, "With --fleet-server: how long a custodian's word keeps a primary at work, counted from the heartbeat the word names (default 20s). Shorter than --heartbeat-timeout by a third of it, so that a primary the custodians do not hear has halted before they move")
	fs.StringVar(&rule.weights, "fleet-weights", "", "With --fleet-server: what the parts of a server's score count for, of a hundred: copy,answer,headroom,processor (default 40,20,20,20)")
	fs.Int64Var(&rule.minProcessors, "fleet-min-processors", 0, "With --fleet-server: the processors a server must have for the model")
	fs.Int64Var(&rule.minMemory, "fleet-min-memory-bytes", 0, "With --fleet-server: the memory a server must have for the model, in bytes")
	fs.Int64Var(&rule.minRoom, "fleet-min-bundle-room-bytes", 0, "With --fleet-server: the room a server must have where bundles are kept, in bytes")
	fs.Int64Var(&rule.minAccelerators, "fleet-min-accelerators", 0, "With --fleet-server: the accelerators a server must have for the model")
	fs.Var(&fleetServers, "fleet-server", "A server of a fleet, in place of the one standby (ADR 0044): `identity=FILE,endpoint=URL,place=NAME,label=TEXT` — the file acp-bootstrap identity -fleet printed on the server, where it is reached, the place it stands in and what a person calls it — and what the server's family pins beside the measurement: chip=HEX, the CHIP_ID of a server whose report names its chip, or csp=ID, the provider, on EC2 (repeatable). Optional: floor-fmc=, floor-bootloader=, floor-tee=, floor-snp=, floor-microcode= (the firmware the server must be at or above), measurement=HEX (another measurement the server may attest; repeatable), arming=DIGEST (what its sentinel's tripwires were armed with). Repeatable: three servers or more, in the operator's order from 1. The policy is then schema v5: it names custodians, and neither a standby nor a sentinel beside the fleet's")
	fs.Var(&custodians, "custodian", "A custodian, in place of the one release authority (ADR 0042): `identity=FILE,endpoint=URL,place=NAME` — the file sagvd identity printed on its host, where it is reached, and the place it stands in (repeatable; in the order of their shares' indices from 1). The policy is then schema v3")
	fs.Var(&reserve, "reserve", "A machine that takes the place of a lost custodian: `identity=FILE,endpoint=URL,place=NAME`, as --custodian has it (repeatable; in the order they are taken)")
	fs.Var(&measurements, "standby-measurement", "A measurement (hex) the standby must attest (repeatable; at least one)")
	fs.Var(&primaryMeasurements, "primary-measurement", "A measurement (hex) the primary's TEE must attest (repeatable; with --primary-kind)")
	fs.Var(&standbySentinelMeasurements, "standby-sentinel-measurement", "A measurement (hex) the standby's TEE must attest on its sentinel's records (acpctl sentinel identity, on the standby; repeatable; with --standby-sentinel-pub)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fleet, err := fleetFromFlags(fleetServers, *fleetPrimary, rule)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl failover issue: %v\n", err)
		return 2
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case (given["after"] || given["after-turn"]) && fleet == nil:
		fmt.Fprintln(stderr, "acpctl failover issue: --after and --after-turn go with the fleet: pass --fleet-server for each server")
		return 2
	case given["after"] != given["after-turn"] || given["after"] && !given["fleet-primary"]:
		fmt.Fprintln(stderr, "acpctl failover issue: --after, --after-turn and --fleet-primary go together: the policy before this one, the turn the ring is in and the server it is on (turn and primary, as vgconsole check prints them)")
		return 2
	case fleet != nil && (*sentinelPub != "" || *arming != "" || *kind != "" || *endpoint != "" || len(measurements) != 0 || *standbySentinelPub != "" ||
		len(standbySentinelMeasurements) != 0 || *standbySentinelAttestor != "" || *primaryKind != "" || len(primaryMeasurements) != 0 || *primaryPub != ""):
		fmt.Fprintln(stderr, "acpctl failover issue: a policy with a fleet names no sentinel, no standby and no primary of its own (--sentinel-pub, --sentinel-arming, --standby-…, --primary-…): each server's sentinel, measurement and pin are in its --fleet-server")
		return 2
	case fleet != nil && (*seedPath == "" || *kid == "" || *serial == 0 || *out == ""):
		fmt.Fprintln(stderr, "acpctl failover issue: with --fleet-server, --key, --kid, --serial and --out are required")
		return 2
	case fleet == nil && (*seedPath == "" || *kid == "" || *serial == 0 || *sentinelPub == "" || *kind == "" || *endpoint == "" || len(measurements) == 0 || *out == ""):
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
	var spub crypto.SuitePublicKey
	if fleet == nil {
		spub, err = readSigningPublicKey(*sentinelPub)
		if err != nil {
			fmt.Fprintf(stderr, "acpctl failover issue: --sentinel-pub: %v\n", err)
			return 1
		}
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
	policy := failover.Policy{
		Serial:            *serial,
		IssuedAt:          now,
		NotAfter:          now.Add(*validFor),
		Custody:           custody,
		Triggers:          failover.Triggers{CompromiseReport: !*noReport, HeartbeatTimeoutSeconds: int64(timeout.Seconds()), StoppedGraceSeconds: int64(stopGrace.Seconds())},
		QuarantineSeconds: int64(quarantine.Seconds()),
		MaxRPOSeconds:     int64(maxRPO.Seconds()),
		RequireGate:       *gate,
		Reason:            *reason,
		SigningKeyID:      *kid,
	}
	if fleet != nil {
		policy.Fleet = fleet
		if given["after"] {
			raw, err := os.ReadFile(*after)
			if err == nil {
				var before failover.Policy
				if before, err = failover.Parse(raw, key.Public(), *kid); err == nil {
					err = policy.GoOn(before, *afterTurn)
				}
			}
			if err != nil {
				fmt.Fprintf(stderr, "acpctl failover issue: --after: %v\n", err)
				return 1
			}
		}
	} else {
		policy.SentinelPublicKey, policy.SentinelAlg, policy.SentinelArming = spub.Bytes, crypto.RecordAlg(spub.Suite), strings.ToLower(*arming)
		policy.Primary = primary
		policy.Standby = failover.Standby{Kind: *kind, Endpoint: *endpoint, Measurements: measurements, Sentinel: standbySentinel}
	}
	p, err := failover.Sign(policy, key)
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
	if start, ok := p.FleetServer(fleetStart(p)); ok {
		ring := "starting"
		if p.Fleet.GoesOn != nil {
			ring = fmt.Sprintf("going on in turn %d", p.RingFrom())
		}
		fmt.Fprintf(stdout, "failover policy serial %d written to %s: a fleet of %d servers, the ring %s on server %d (%s)%s, until %s\n",
			p.Serial, *out, len(p.Fleet.Servers), ring, start.Index, start.Label, held, p.NotAfter.Format(time.RFC3339))
		return 0
	}
	armed := ""
	if p.PinsArming() {
		armed = ", armed as " + p.SentinelArming[:16]
	}
	fmt.Fprintf(stdout, "failover policy serial %d written to %s: sentinel %s (%s%s) -> %s %s%s%s, until %s\n",
		p.Serial, *out, sentinel.KeyID(spub), spub.Suite, armed, p.Standby.Kind, p.Standby.Endpoint, standbyOwn, held, p.NotAfter.Format(time.RFC3339))
	return 0
}

// fleetStart is the index of the server a policy's ring starts on, or is on
// when it goes on; 0 for a policy with no fleet.
func fleetStart(p failover.Policy) uint32 {
	if p.Fleet == nil {
		return 0
	}
	return p.Fleet.Primary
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
		out := map[string]any{"policy": p, "standing": standing}
		if f := p.Fleet; f != nil {
			// Each server's sentinel by its key's ID, in the fleet's order.
			sentinels := make([]string, 0, len(f.Servers))
			for _, s := range f.Servers {
				_, id := s.SentinelKey()
				sentinels = append(sentinels, id)
			}
			out["fleet_sentinels"] = sentinels
		} else {
			out["sentinel"] = sid
		}
		if namesStandbySentinel {
			out["standby_sentinel"] = standbySentinelID
		}
		_ = json.NewEncoder(stdout).Encode(out)
		return 0
	}
	fmt.Fprintf(stdout, "valid failover policy, serial %d, issued %s, until %s: %s\n", p.Serial, p.IssuedAt.Format(time.RFC3339), p.NotAfter.Format(time.RFC3339), standing)
	if f := p.Fleet; f != nil {
		places := map[string]bool{}
		for _, s := range f.Servers {
			places[s.Place] = true
		}
		start, _ := p.FleetServer(f.Primary)
		ring := fmt.Sprintf("the ring starts on server %d (%s)", start.Index, start.Label)
		if began := p.RingBegan(); f.GoesOn != nil {
			ring = fmt.Sprintf("the ring that began under policy serial %d (%.12s) goes on in turn %d, on server %d (%s)", began.Serial, began.SHA256, p.RingFrom(), start.Index, start.Label)
		}
		fmt.Fprintf(stdout, "  fleet:            %d servers in %d places; %s; the custodians choose each move, and one server goes on a turn (ADR 0044)\n", len(f.Servers), len(places), ring)
		for _, s := range f.Servers {
			fmt.Fprintf(stdout, "    server %d:       %s\n", s.Index, describeFleetServer(s))
		}
		fmt.Fprintf(stdout, "  rule:             %s\n", describeRule(f.Rule))
		return failoverVerifyRest(p, stdout)
	}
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
	return failoverVerifyRest(p, stdout)
}

// failoverVerifyRest prints what a policy says whether it names one standby
// or a fleet: who holds the keys, the triggers, the gate.
func failoverVerifyRest(p failover.Policy, stdout io.Writer) int {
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
