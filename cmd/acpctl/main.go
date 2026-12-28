// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/buildinfo"
	shared_crypto "github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"os"
)

var (
	version = "0.0.0-dev"
	commit  = "none"
)

func main() {
	version, commit = buildinfo.Resolve(version, commit)
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fips := shared_crypto.FIPSStatus()
			fmt.Printf("acpctl %s (commit %s) fips140=%s module=%s enforced=%t\n", version, commit, fipsMode(fips), fips.Version, fips.Enforced)
			return
		case "help", "--help", "-h":
			printUsage()
			return
		case "recover":
			os.Exit(recoverCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "status":
			os.Exit(statusCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "audit":
			os.Exit(auditCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "lineage":
			os.Exit(lineageCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "genome":
			os.Exit(genomeCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "stop":
			os.Exit(stopCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "escrow":
			os.Exit(escrowCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "sentinel":
			os.Exit(sentinelCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "failover":
			os.Exit(failoverCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "console":
			os.Exit(consoleCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "tee":
			os.Exit(teeCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "provision":
			os.Exit(provisionCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "attest":
			os.Exit(attestCmd(os.Args[2:], os.Stdout, os.Stderr))
		}
	}

	printUsage()
	os.Exit(2)
}

func printUsage() {
	fmt.Println("acpctl — AI Continuity Platform administrative CLI")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  acpctl <command> [flags]")
	fmt.Println()
	fmt.Println("Commands:")
	fmt.Println("  version       Print the build version and exit")
	fmt.Println("  help          Print this message")
	fmt.Println("  provision     Stand up a deployment: key material, both daemons' configurations, identities and pins, the key files sealed to the host")
	fmt.Println("  recover       Restore a sealed vault inside a fresh TEE")
	fmt.Println("  status        Print a read-only summary of the audit log")
	fmt.Println("  audit query   List events filtered by kind / session / time")
	fmt.Println("  audit verify  Replay the audit chain and verify hashes + signatures")
	fmt.Println("  lineage       Trace events tied to a session or manifest ID")
	fmt.Println("  genome seal   Seal a model or directory into a bundle; its key goes to --key-out")
	fmt.Println("  genome open   Restore a bundle with its --key-file, all or nothing (alias: rewind)")
	fmt.Println("  genome verify Check a bundle (and, with --restored, a restored tree) against its seal")
	fmt.Println("  genome inspect Print a bundle's header without its key")
	fmt.Println("  genome chain  Validate the lineage of a directory of bundles")
	fmt.Println("  genome lineage  Walk from a bundle back to the first of its chain")
	fmt.Println("  genome gate   Run a restored model's sealed fixtures here, and gate its answers: EXACT, EQUIVALENT or FAIL")
	fmt.Println("  stop keygen   Create the operator key that signs stop lists")
	fmt.Println("  stop issue    Sign a list that stops all key releases or revokes destinations")
	fmt.Println("  stop verify   Check a stop list against the operator public key")
	fmt.Println("  escrow keygen Create a plaintext escrow key pair (simulated TEE only; hardware: sagvd escrow-provision)")
	fmt.Println("  escrow recovery-keygen  Create the operator's recovery key the sealed escrow key is wrapped to")
	fmt.Println("  escrow recover          Open a recovery envelope; pipe the key into sagvd escrow-provision -stdin")
	fmt.Println("  sentinel keygen  Create the sentinel's signing key")
	fmt.Println("  sentinel identity  Print the primary TEE's identity for the operator to pin")
	fmt.Println("  sentinel seal-key  Seal the sentinel's seed file in place to the primary's TEE")
	fmt.Println("  sentinel arm     Arm the tripwires, and put on record what they were armed with; the policy names its digest")
	fmt.Println("  sentinel rearm   Replace that record after a change you made, with the sentinel stopped")
	fmt.Println("  sentinel watch   Keep a running model's state sealed; report when a tripwire fires")
	fmt.Println("  failover issue   Sign the operator's failover policy: which standby, or which fleet of servers, on which signs of failure")
	fmt.Println("  failover verify  Check a failover policy against the operator public key")
	fmt.Println("  console invite   Make a pass: the single-use file a person opens in their console (ADR 0039)")
	fmt.Println("  console fleet-pass  Make the pass of a fleet: its operator opens it to watch the fleet and to stop it (ADR 0046)")
	fmt.Println("  tee fetch-amd-chain  Fetch an AMD product line's ASK+ARK chain (or, with --signer vlek, its ASVK+ARK chain), or those of several, from AMD KDS, verified against the pinned roots, for amd_cert_chain_path")
	fmt.Println("  tee prefetch         Fill a daemon's peer-verifier caches (VCEK, Intel PCS documents) while the vendors are reachable — for a host that will be air-gapped")
	fmt.Println("  tee cache-status     What those caches hold and until when; exit 1 when they are empty, or anything in them is expired or unusable")
	fmt.Println("  attest nitro         Audit a captured AWS Nitro attestation document offline with the daemons' verifier")
	fmt.Println()
	fmt.Println("Run `acpctl <command> --help` for per-subcommand flags.")
}

// fipsMode is the word the version line prints for the cryptographic
// module's state (ADR 0030).
func fipsMode(st shared_crypto.FIPS140) string {
	if st.Enforced {
		return "only"
	}
	if st.Enabled {
		return "on"
	}
	return "off"
}
