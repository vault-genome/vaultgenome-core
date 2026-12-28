// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// teeCmd dispatches `acpctl tee <subcommand>`: what an operator needs from
// the hardware vendors before the daemons verify a peer.
//
//	fetch-amd-chain  — the ASK+ARK (or, --signer vlek, ASVK+ARK) chain of an AMD product line, or of
//	                   several in one file, from AMD KDS, verified against the
//	                   roots this build pins (ADR 0024), written for
//	                   amd_cert_chain_path
//	prefetch         — fill the peer verifier's caches (VCEK from AMD KDS,
//	                   TCB info and QE identity from Intel PCS) with what
//	                   this host's own evidence needs, while the vendors
//	                   are reachable; for a host that will be air-gapped
//	cache-status     — what the caches hold and until when
func teeCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: acpctl tee <fetch-amd-chain|prefetch|cache-status> [flags]")
		return 2
	}
	switch args[0] {
	case "fetch-amd-chain":
		return teeFetchAMDChainCmd(args[1:], stdout, stderr)
	case "prefetch":
		return teePrefetchCmd(args[1:], stdout, stderr)
	case "cache-status":
		return teeCacheStatusCmd(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, "tee subcommands:")
		fmt.Fprintln(stdout, "  fetch-amd-chain  — fetch an AMD product line's ASK+ARK chain (or, with --signer vlek, its ASVK+ARK chain), or those of several, from AMD KDS, verify each against the pinned roots, write them for amd_cert_chain_path")
		fmt.Fprintln(stdout, "  prefetch         — fill the peer verifier's caches (the VCEK of this chip from AMD KDS; the TCB info and QE identity of this platform from Intel PCS) while the vendors are reachable: --config <daemon config>")
		fmt.Fprintln(stdout, "  cache-status     — what the caches a configuration names hold, and until when: --config <daemon config>; exit 1 when they are empty, or anything in them is expired or unusable")
		return 0
	default:
		fmt.Fprintf(stderr, "acpctl tee: unknown subcommand %q\n", args[0])
		return 2
	}
}

func teeFetchAMDChainCmd(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tee fetch-amd-chain", flag.ContinueOnError)
	flags.SetOutput(stderr)
	products := flags.String("product", "", "the chip's AMD product line: milan, genoa or turin; or several, as milan,genoa, whose chains one file holds, where the cloud chooses the chip a machine gets (required)")
	signer := flags.String("signer", tee.AMDSignerVCEK, "the key the reports are signed by: vcek (a chip's own key; the ASK+ARK chain) or vlek (the key AMD issues to a cloud provider — EC2; the ASVK+ARK chain, ADR 0038)")
	out := flags.String("out", "", "where to write the chain or chains, PEM (required)")
	kdsURL := flags.String("kds-url", "", "AMD KDS base URL (default https://kdsintf.amd.com; a mirror for a site that cannot reach it)")
	force := flags.Bool("force", false, "overwrite --out if it exists")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *products == "" || *out == "" {
		fmt.Fprintln(stderr, "acpctl tee fetch-amd-chain: --product and --out are required")
		flags.Usage()
		return 2
	}
	if _, err := os.Lstat(*out); err == nil && !*force { // a link that leads nowhere too
		fmt.Fprintf(stderr, "acpctl tee fetch-amd-chain: %s exists; pass --force to overwrite it\n", *out)
		return 2
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(stderr, "acpctl tee fetch-amd-chain: stat %s: %v\n", *out, err)
		return 1
	}
	file, chains, err := tee.FetchAMDCertChains(*kdsURL, *products, strings.ToLower(strings.TrimSpace(*signer)))
	if err != nil {
		fmt.Fprintf(stderr, "acpctl tee fetch-amd-chain: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*out, file, 0o644); err != nil {
		fmt.Fprintf(stderr, "acpctl tee fetch-amd-chain: write %s: %v\n", *out, err)
		return 1
	}
	fmt.Fprintf(stdout, "wrote %s, %d bytes\n", *out, len(file))
	for _, c := range chains {
		intermediate := "ASK"
		if c.Signer == tee.AMDSignerVLEK {
			intermediate = "ASVK"
		}
		fmt.Fprintf(stdout, "the %s %s chain\n", c.Product, strings.ToUpper(c.Signer))
		fmt.Fprintf(stdout, "  %s: CN=%s\n", intermediate, c.ASKSubjectCN)
		fmt.Fprintf(stdout, "  ARK: CN=%s, sha256 %s — a root this build pins (ADR 0024)\n", c.ARKSubjectCN, c.ARKFingerprintSHA256)
	}
	return 0
}
