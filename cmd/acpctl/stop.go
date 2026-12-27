// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// stopCmd dispatches `acpctl stop <subcommand>` — the operator stop of
// ADR 0010. The operator key these commands use belongs on the
// operator's machine, never on the release host; the release host holds
// only its public half.
//
//	keygen  — create an operator key (seed file + PEM public key)
//	issue   — sign a list: stop everything, revoke measurements, or remove
//	          custodians of a failover policy (ADR 0042)
//	verify  — check a list against the operator public key and show it
func stopCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: acpctl stop <keygen|issue|verify> [flags]")
		return 2
	}
	switch args[0] {
	case "keygen":
		return stopKeygenCmd(args[1:], stdout, stderr)
	case "issue":
		return stopIssueCmd(args[1:], stdout, stderr)
	case "verify":
		return stopVerifyCmd(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, "stop subcommands:")
		fmt.Fprintln(stdout, "  keygen  — create an operator key (seed file + PEM public key)")
		fmt.Fprintln(stdout, "  issue   — sign a list that stops every release, revokes measurements, or removes custodians")
		fmt.Fprintln(stdout, "  verify  — check a list against the operator public key and print it")
		return 0
	default:
		fmt.Fprintf(stderr, "acpctl stop: unknown subcommand %q\n", args[0])
		return 2
	}
}

func stopKeygenCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stop keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seedPath := fs.String("out", "", "Where to write the operator key file (required; created 0600, never overwritten): the 32-byte seed of an ed25519 or ml-dsa-87 key, the PKCS#8 PEM of an ecdsa-p384-sha384 key")
	pubPath := fs.String("pub", "", "Where to write the PEM public key the release host pins (required)")
	suiteFlag := addSuiteFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *seedPath == "" || *pubPath == "" {
		fmt.Fprintln(stderr, "acpctl stop keygen: --out and --pub are required")
		return 2
	}
	suite, err := parseSuiteFlag(*suiteFlag)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop keygen: %v\n", err)
		return 2
	}
	key, err := generateSigningKeyFiles(suite, *seedPath, *pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop keygen: %v\n", err)
		return 1
	}
	key.Zeroize()
	fmt.Fprintf(stdout, "operator key written (%s): key file %s (keep it off the release host), public key %s\n", suite, *seedPath, *pubPath)
	return 0
}

// repeatedFlag collects every occurrence of a repeatable flag.
type repeatedFlag []string

func (r *repeatedFlag) String() string     { return strings.Join(*r, ",") }
func (r *repeatedFlag) Set(v string) error { *r = append(*r, v); return nil }

func stopIssueCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stop issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var revoke repeatedFlag
	seedPath := fs.String("key", "", "Operator key file (required)")
	suiteFlag := addSuiteFlag(fs)
	kid := fs.String("kid", "", "Operator key ID the release host trusts (required)")
	serial := fs.Uint64("serial", 0, "List serial; must be higher than any list issued before (required)")
	all := fs.Bool("all", false, "Stop everything that goes by this list: key releases, gate jobs, moves of a model, a fleet")
	reason := fs.String("reason", "", "Why; recorded with every refusal the list causes")
	out := fs.String("out", "", "Where to write the signed list (required)")
	fs.Var(&revoke, "revoke", "Revoke a destination measurement, as provider:hex (repeatable)")
	var remove repeatedFlag
	policyPath := fs.String("policy", "", "The signed failover policy whose custodians --remove-custodian removes (required with it)")
	policyPub := fs.String("policy-pubkey", "", "The operator public key the policy verifies under: PEM or 32 raw bytes (Ed25519) (required with --policy)")
	policyKid := fs.String("policy-kid", "", "The operator key ID that signed the policy (required with --policy)")
	fs.Var(&remove, "remove-custodian", "Remove the custodian in a place of the policy's set, as place:signing_key_id: a custodian the policy names in that place, or a machine of its reserve that came into it. The custodians hold it lost however it answers, and replace it (repeatable; ADR 0042)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *seedPath == "" || *kid == "" || *serial == 0 || *out == "" {
		fmt.Fprintln(stderr, "acpctl stop issue: --key, --kid, --serial (>= 1) and --out are required")
		return 2
	}
	if (len(remove) > 0) != (*policyPath != "") || (*policyPath != "") != (*policyPub != "" && *policyKid != "") {
		fmt.Fprintln(stderr, "acpctl stop issue: --remove-custodian, --policy, --policy-pubkey and --policy-kid go together")
		return 2
	}
	suite, err := parseSuiteFlag(*suiteFlag)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop issue: %v\n", err)
		return 2
	}
	key, err := readSigningKeyFile(*seedPath, suite)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop issue: --key: %v\n", err)
		return 1
	}
	defer key.Zeroize()
	l := revocation.List{
		Serial:       *serial,
		IssuedAt:     time.Now().UTC().Truncate(time.Second),
		StopAll:      *all,
		Reason:       *reason,
		SigningKeyID: *kid,
	}
	for _, r := range revoke {
		provider, measurement, ok := strings.Cut(r, ":")
		if !ok {
			fmt.Fprintf(stderr, "acpctl stop issue: --revoke %q must be provider:hex\n", r)
			return 2
		}
		if l.RevokedMeasurements == nil {
			l.RevokedMeasurements = map[string][]string{}
		}
		l.RevokedMeasurements[provider] = append(l.RevokedMeasurements[provider], strings.ToLower(measurement))
	}
	if len(remove) > 0 {
		removals, usage, err := custodianRemovals(*policyPath, *policyPub, *policyKid, remove)
		if err != nil {
			fmt.Fprintf(stderr, "acpctl stop issue: %v\n", err)
			if usage {
				return 2
			}
			return 1
		}
		l.RemovedCustodians = removals
	}
	signed, err := revocation.Sign(l, key)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop issue: %v\n", err)
		return 1
	}
	raw, err := json.MarshalIndent(signed, "", "  ")
	if err == nil {
		err = os.WriteFile(*out, append(raw, '\n'), 0o644)
	}
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop issue: write: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "signed list serial %d written to %s\n", signed.Serial, *out)
	return 0
}

func stopVerifyCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stop verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "Signed list (required)")
	pubPath := fs.String("pubkey", "", "Operator public key: PEM (its algorithm names the suite) or 32 raw bytes (Ed25519) (required)")
	kid := fs.String("kid", "", "Operator key ID (required)")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *in == "" || *pubPath == "" || *kid == "" {
		fmt.Fprintln(stderr, "acpctl stop verify: --in, --pubkey and --kid are required")
		return 2
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop verify: %v\n", err)
		return 1
	}
	pub, err := readSigningPublicKey(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop verify: %v\n", err)
		return 1
	}
	l, err := revocation.Parse(raw, pub, *kid)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl stop verify: %v\n", err)
		return 4
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(l)
		return 0
	}
	state := "releases allowed (except revoked measurements)"
	if l.StopAll {
		state = "ALL RELEASES STOPPED"
	}
	fmt.Fprintf(stdout, "valid list, serial %d, issued %s: %s\n", l.Serial, l.IssuedAt.Format(time.RFC3339), state)
	fmt.Fprintf(stdout, "  digest: %s (a custodian's record names the list by it)\n", hex.EncodeToString(l.Digest()))
	for provider, list := range l.RevokedMeasurements {
		for _, m := range list {
			fmt.Fprintf(stdout, "  revoked %s %s\n", provider, m)
		}
	}
	for _, r := range l.RemovedCustodians {
		fmt.Fprintf(stdout, "  removed custodian %s in place %d of policy serial %d (%.12s): the custodians hold it lost, and replace it\n",
			r.SigningKeyID, r.Place, r.PolicySerial, r.PolicySHA256)
	}
	if l.Reason != "" {
		fmt.Fprintf(stdout, "  reason: %s\n", l.Reason)
	}
	return 0
}

// custodianRemovals makes a removal of each custodian named place:signing_key_id
// from the set of the failover policy at path, verified under the operator key
// at pubPath by kid: each removal names the policy by its serial and digest.
// A machine the policy names as a custodian is removed from its own place; a
// machine of its reserve, from whichever place of the set a replacement
// brought it into. usage says that a name was not written as one.
func custodianRemovals(path, pubPath, kid string, specs []string) (_ []revocation.Removal, usage bool, _ error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("--policy: %w", err)
	}
	pub, err := readSigningPublicKey(pubPath)
	if err != nil {
		return nil, false, fmt.Errorf("--policy-pubkey: %w", err)
	}
	p, err := failover.Parse(raw, pub, kid)
	if err != nil {
		return nil, false, fmt.Errorf("--policy: %w", err)
	}
	if p.Custody == nil || len(p.Custody.Custodians) == 0 {
		return nil, false, fmt.Errorf("--policy: policy serial %d names no custodians", p.Serial)
	}
	digest := hex.EncodeToString(p.Digest())
	var out []revocation.Removal
	for _, spec := range specs {
		text, id, ok := strings.Cut(spec, ":")
		place, err := strconv.ParseUint(text, 10, 32)
		if !ok || err != nil || id == "" {
			return nil, true, fmt.Errorf("--remove-custodian %q must be place:signing_key_id", spec)
		}
		if place < 1 || place > uint64(len(p.Custody.Custodians)) {
			return nil, false, fmt.Errorf("--remove-custodian %q: the set of policy serial %d has places 1 to %d", spec, p.Serial, len(p.Custody.Custodians))
		}
		if err := machineIn(p.Custody, uint32(place), id); err != nil {
			return nil, false, fmt.Errorf("--remove-custodian %q: policy serial %d %w", spec, p.Serial, err)
		}
		out = append(out, revocation.Removal{PolicySerial: p.Serial, PolicySHA256: digest, Place: uint32(place), SigningKeyID: id})
	}
	return out, false, nil
}

// machineIn says whether the policy names the machine with that signing key
// ID as the custodian in that place, or as a machine of its reserve, which a
// replacement may have brought into any place.
func machineIn(c *failover.Custody, place uint32, id string) error {
	for _, m := range c.Custodians {
		if m.SigningKeyID == id {
			if m.Index != place {
				return fmt.Errorf("names %s as the custodian in place %d", id, m.Index)
			}
			return nil
		}
	}
	for _, m := range c.Reserve {
		if m.SigningKeyID == id {
			return nil
		}
	}
	return fmt.Errorf("names no custodian and no machine of its reserve %q", id)
}
