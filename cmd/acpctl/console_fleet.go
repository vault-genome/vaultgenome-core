// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// consoleFleetPassCmd writes the pass of a fleet, which its operator opens to
// watch the fleet and to stop it (ADR 0046). It carries no code: the machines
// that keep the fleet's keys know the operator by the key the policy is
// signed under. The passes of other people the operator's console makes of
// this one (vgconsole invite).
func consoleFleetPassCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("console fleet-pass", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "The signed policy that names the fleet and who keeps its keys (required)")
	pubPath := fs.String("pubkey", "", "The operator's public key: PEM or 32 raw bytes, Ed25519 (required)")
	kid := fs.String("kid", "", "The operator's key ID (required)")
	port := fs.Uint("port", 0, "The port their listeners for consoles are at, on the hosts of the policy's endpoints")
	at := map[string]string{}
	fs.Func("at", "Where one machine's listener is, SIGNING_KEY_ID=HOST:PORT, in place of --port (repeatable)", func(s string) error {
		id, address, ok := strings.Cut(s, "=")
		if _, twice := at[id]; !ok || twice {
			return errors.New("SIGNING_KEY_ID=HOST:PORT, once for a machine")
		}
		at[id] = address
		return nil
	})
	out := fs.String("out", "", "Where to write the pass (required; created 0600, never overwritten)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: acpctl console fleet-pass --policy FILE --pubkey FILE --kid ID [--port N] [--at SIGNING_KEY_ID=HOST:PORT]... --out FILE")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Make the pass of a fleet: its operator opens it in vgconsole, on the computer")
		fmt.Fprintln(stderr, "that holds the operator's key, to watch the fleet and to stop it.")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *policyPath == "" || *pubPath == "" || *kid == "" || *out == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "acpctl console fleet-pass: --policy, --pubkey, --kid and --out are required, and nothing beside flags")
		return 2
	}
	pass, err := fleetPass(*policyPath, *pubPath, *kid, *port, at)
	if err == nil {
		var raw []byte
		if raw, err = json.MarshalIndent(pass, "", "  "); err == nil {
			err = writeKeyFile(*out, append(raw, '\n'), false)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "acpctl console fleet-pass: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "pass written: %s, the fleet of policy serial %d and the %d machines that keep its keys\n", *out, pass.Policy().Serial, len(pass.Machines))
	return 0
}

// fleetPass is the pass of the fleet that policy names: each machine at the
// address at has for it, or else at that port of its endpoint's host.
func fleetPass(policyPath, pubPath, kid string, port uint, at map[string]string) (console.FleetPass, error) {
	signed, err := os.ReadFile(policyPath)
	if err != nil {
		return console.FleetPass{}, fmt.Errorf("--policy: %w", err)
	}
	operator, err := readSigningPublicKey(pubPath)
	if err != nil {
		return console.FleetPass{}, fmt.Errorf("--pubkey: %w", err)
	}
	policy, err := failover.Parse(signed, operator, kid)
	if err != nil {
		return console.FleetPass{}, err
	}
	named := map[string]string{}
	if policy.Custody != nil {
		for _, m := range slices.Concat(policy.Custody.Custodians, policy.Custody.Reserve) {
			address, given := at[m.SigningKeyID]
			if !given {
				if address, err = consoleAt(m, port); err != nil {
					return console.FleetPass{}, err
				}
			}
			named[m.SigningKeyID] = address
		}
	}
	for id := range at {
		if _, known := named[id]; !known {
			return console.FleetPass{}, fmt.Errorf("--at %s: policy serial %d names no such machine among those that keep the fleet's keys", id, policy.Serial)
		}
	}
	return console.NewFleetPass(signed, operator, kid, named)
}

// consoleAt is that port of the host the policy has a machine at.
func consoleAt(m failover.Custodian, port uint) (string, error) {
	if port == 0 || port > 65535 {
		return "", fmt.Errorf("say where the listener of %s for consoles is: --port, or --at %s=HOST:PORT", m.SigningKeyID, m.SigningKeyID)
	}
	u, err := url.Parse(m.Endpoint)
	if err != nil {
		return "", fmt.Errorf("the endpoint of %s: %w", m.SigningKeyID, err)
	}
	return net.JoinHostPort(u.Hostname(), strconv.FormatUint(uint64(port), 10)), nil
}
