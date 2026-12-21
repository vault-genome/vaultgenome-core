// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// fleetServerUsage is how one value of --fleet-server is written.
const fleetServerUsage = "identity=FILE,endpoint=URL,place=NAME,label=TEXT, and chip=HEX or csp=ID as the server's family pins it"

// fleetRule is the rule of a fleet as `failover issue` takes it.
type fleetRule struct {
	fresh, lag, lease, answer                          time.Duration
	weights                                            string
	minProcessors, minMemory, minRoom, minAccelerators int64
}

func (r fleetRule) said() bool {
	return r.fresh != 0 || r.lag != 0 || r.lease != 0 || r.answer != 0 || r.weights != "" || r.minProcessors != 0 || r.minMemory != 0 || r.minRoom != 0 || r.minAccelerators != 0
}

// fleetServerFromFlag reads one value of `failover issue --fleet-server`.
// The identity is the file the server printed of itself — `acp-bootstrap
// identity -fleet`, which a server of a fleet runs, or `acpctl sentinel
// identity --key` —: its TEE, what that TEE attests, its sentinel's key,
// and the chip or the provider its reports name, so that no key is copied
// by hand. Where the server is reached, the place it stands in and what a
// person calls it are the operator's to say, and so is what the server's
// family pins beside the measurement: the chip, or on EC2 the provider,
// and a floor under the firmware. The chip and the provider are held to
// what the identity names, where it names them: a server is pinned to the
// machine that printed it.
func fleetServerFromFlag(value string) (failover.FleetServer, error) {
	var none failover.FleetServer
	one := map[string]string{}
	var csps, measurements []string
	floor := map[string]uint8{}
	for _, kv := range strings.Split(value, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			return none, fmt.Errorf("%q: want %s", value, fleetServerUsage)
		}
		switch k {
		case "identity", "endpoint", "place", "label", "chip", "arming":
			if one[k] != "" {
				return none, fmt.Errorf("%q: %s is given twice", value, k)
			}
			one[k] = v
		case "csp":
			csps = append(csps, v)
		case "measurement":
			measurements = append(measurements, strings.ToLower(v))
		case "floor-fmc", "floor-bootloader", "floor-tee", "floor-snp", "floor-microcode":
			n, err := strconv.ParseUint(v, 0, 8)
			if err != nil {
				return none, fmt.Errorf("%q: %s: a component of the firmware's version is 0 to 255", value, k)
			}
			if _, twice := floor[k]; twice {
				return none, fmt.Errorf("%q: %s is given twice", value, k)
			}
			floor[k] = uint8(n)
		default:
			return none, fmt.Errorf("%q: %q is not one of identity, endpoint, place, label, chip, csp, measurement, arming, floor-fmc, floor-bootloader, floor-tee, floor-snp, floor-microcode", value, k)
		}
	}
	for _, k := range []string{"identity", "endpoint", "place", "label"} {
		if one[k] == "" {
			return none, fmt.Errorf("%q: no %s: want %s", value, k, fleetServerUsage)
		}
	}
	raw, err := os.ReadFile(one["identity"])
	if err != nil {
		return none, err
	}
	var id sentinelIdentity
	if err := json.Unmarshal(raw, &id); err != nil {
		return none, fmt.Errorf("%s: not a server's identity as `acp-bootstrap identity -fleet` or `acpctl sentinel identity` prints it: %w", one["identity"], err)
	}
	switch {
	case id.TEE == "" || id.MeasurementHex == "":
		return none, fmt.Errorf("%s: no TEE and measurement (tee, measurement_hex): not a server's identity as `acp-bootstrap identity -fleet` or `acpctl sentinel identity` prints it", one["identity"])
	case id.SentinelPublicKeyPEM == "":
		return none, fmt.Errorf("%s: no sentinel key (sentinel_public_key_pem): print the server's identity with its sentinel's key (`acp-bootstrap identity -fleet`, or `acpctl sentinel identity --key`)", one["identity"])
	case id.ChipIDHex != "" && one["chip"] == "":
		return none, fmt.Errorf("%q: %s names the chip %s; pin the server to it: chip=%s", value, one["identity"], id.ChipIDHex, id.ChipIDHex)
	case id.ChipIDHex != "" && !strings.EqualFold(one["chip"], id.ChipIDHex):
		return none, fmt.Errorf("%q: chip=%s is not the chip %s names, %s: a server is pinned to the machine that printed its identity", value, one["chip"], one["identity"], id.ChipIDHex)
	case id.CSPID != "" && len(csps) == 0:
		return none, fmt.Errorf("%q: %s names the provider %q, whose VLEK signs its reports; pin the server to it: csp=%s", value, one["identity"], id.CSPID, id.CSPID)
	case id.CSPID != "" && !slices.Contains(csps, id.CSPID):
		return none, fmt.Errorf("%q: csp= does not name %q, the provider whose VLEK signs the reports of the server %s names", value, id.CSPID, one["identity"])
	}
	key, err := crypto.ParsePublicKeyFile([]byte(id.SentinelPublicKeyPEM))
	if err != nil {
		return none, fmt.Errorf("%s: sentinel_public_key_pem: %w", one["identity"], err)
	}
	measurements = append([]string{strings.ToLower(id.MeasurementHex)}, measurements...)
	s := failover.FleetServer{
		Label:        one["label"],
		Place:        one["place"],
		Kind:         id.TEE,
		Endpoint:     one["endpoint"],
		Measurements: measurements,
		Pin:          failover.FleetPin{ChipID: strings.ToLower(one["chip"]), CSPIDs: csps},
		Sentinel: failover.FleetSentinel{
			PublicKey:    key.Bytes,
			Alg:          crypto.RecordAlg(key.Suite),
			Measurements: measurements,
			Arming:       strings.ToLower(one["arming"]),
		},
	}
	if len(floor) > 0 {
		s.Pin.TCBFloor = &tee.SEVTCBFloor{FMC: floor["floor-fmc"], BootLoader: floor["floor-bootloader"], TEE: floor["floor-tee"], SNP: floor["floor-snp"], Microcode: floor["floor-microcode"]}
	}
	if id.TEE == string(tee.ProviderSimulated) {
		attestor, err := crypto.ParsePublicKeyFile([]byte(id.AttestorPublicKeyPEM))
		if err != nil || attestor.Suite != crypto.SuiteEd25519 {
			return none, fmt.Errorf("%s: a simulated TEE is pinned by its attestation key (attestor_public_key_pem, Ed25519)", one["identity"])
		}
		s.Sentinel.AttestorPublicKey = attestor.Bytes
	}
	return s, nil
}

// fleetFromFlags builds a policy's fleet from --fleet-server, --fleet-primary
// and the rule's flags; nil when none was given. What the fleet must be —
// how many servers, their places, their pins, the lease against the
// heartbeat's timeout — is the policy's to hold it to when it is signed.
func fleetFromFlags(servers []string, primary uint, rule fleetRule) (*failover.Fleet, error) {
	switch {
	case len(servers) == 0 && primary == 0 && !rule.said():
		return nil, nil
	case len(servers) == 0:
		return nil, errors.New("--fleet-primary and the rule's flags (--fleet-fresh, --fleet-lag, --fleet-lease, --fleet-answer, --fleet-weights, --fleet-min-…) go with the fleet: pass --fleet-server for each server")
	}
	for _, d := range []struct {
		name string
		d    time.Duration
	}{{"--fleet-fresh", rule.fresh}, {"--fleet-lag", rule.lag}, {"--fleet-lease", rule.lease}, {"--fleet-answer", rule.answer}} {
		if d.d < 0 || d.d%time.Second != 0 {
			return nil, fmt.Errorf("%s %s: a whole number of seconds, and not negative", d.name, d.d)
		}
	}
	if primary == 0 {
		primary = 1
	}
	// The policy holds the primary to the fleet it names; it reads the
	// number as a uint32, so a number past every fleet is refused here, as
	// given, before it is narrowed.
	if primary > failover.MaxFleetServers {
		return nil, fmt.Errorf("--fleet-primary %d: the ring starts on one of the fleet's servers, and a fleet is at most %d", primary, failover.MaxFleetServers)
	}
	f := &failover.Fleet{
		Primary: uint32(primary),
		Rule: failover.Rule{FreshSeconds: int64(rule.fresh / time.Second), LagSeconds: int64(rule.lag / time.Second),
			LeaseSeconds: int64(rule.lease / time.Second), AnswerSeconds: int64(rule.answer / time.Second)},
	}
	if rule.weights != "" {
		parts := strings.Split(rule.weights, ",")
		if len(parts) != 4 {
			return nil, fmt.Errorf("--fleet-weights %q: four numbers that add to 100: copy,answer,headroom,processor", rule.weights)
		}
		var w [4]int
		for i, part := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil {
				return nil, fmt.Errorf("--fleet-weights %q: %q is not a number", rule.weights, part)
			}
			w[i] = n
		}
		f.Rule.Weights = &failover.Weights{Copy: w[0], Answer: w[1], Headroom: w[2], Processor: w[3]}
	}
	if rule.minProcessors != 0 || rule.minMemory != 0 || rule.minRoom != 0 || rule.minAccelerators != 0 {
		f.Rule.Resources = &failover.Resources{MinProcessors: rule.minProcessors, MinMemoryBytes: rule.minMemory, MinBundleRoomBytes: rule.minRoom, MinAccelerators: rule.minAccelerators}
	}
	// Each server's index is its place among the --fleet-server flags,
	// from 1; the policy holds the fleet to its size.
	var index uint32
	for i, v := range servers {
		s, err := fleetServerFromFlag(v)
		if err != nil {
			return nil, fmt.Errorf("--fleet-server %d: %w", i+1, err)
		}
		index++
		s.Index = index
		f.Servers = append(f.Servers, s)
	}
	return f, nil
}

// describeFleetServer is one line of `failover verify` for a server of the
// fleet: where it is, what it must attest, what pins it and whose records
// count as its sentinel's.
func describeFleetServer(s failover.FleetServer) string {
	pinned := "pinned by its sentinel's attestation key"
	switch {
	case s.Pin.ChipID != "":
		pinned = "pinned to the chip " + s.Pin.ChipID[:16] + "…"
	case len(s.Pin.CSPIDs) > 0:
		pinned = "pinned to the provider " + strings.Join(s.Pin.CSPIDs, " or ") + " and to no machine (its report names no chip)"
	}
	if f := s.Pin.TCBFloor; f != nil {
		pinned += fmt.Sprintf(", firmware at or above fmc %d, bootloader %d, tee %d, snp %d, microcode %d", f.FMC, f.BootLoader, f.TEE, f.SNP, f.Microcode)
	}
	key, id := s.SentinelKey()
	armed := "arming not pinned"
	if s.Sentinel.Arming != "" {
		armed = "armed as " + s.Sentinel.Arming[:16]
	}
	return fmt.Sprintf("%s — %s %s, place %s, measurements %s, %s; sentinel %s (%s), %s",
		s.Label, s.Kind, s.Endpoint, s.Place, strings.Join(s.Measurements, ", "), pinned, id, key.Suite, armed)
}

// describeRule is the line of `failover verify` for the fleet's rule.
func describeRule(r failover.Rule) string {
	w := r.Weight()
	line := fmt.Sprintf("a server's statement no older than %s, and at a trigger within %s; its copy no more than %s behind; a lease of %s; a score of copy %d, answer %d, headroom %d, processor %d",
		r.Fresh(), r.Answer(), r.Lag(), r.Lease(), w.Copy, w.Answer, w.Headroom, w.Processor)
	if res := r.Resources; res != nil {
		line += fmt.Sprintf("; a server has at least %d processors, %d bytes of memory, %d bytes of room for bundles, %d accelerators", res.MinProcessors, res.MinMemoryBytes, res.MinBundleRoomBytes, res.MinAccelerators)
	}
	return line
}
