// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command thief is the thief of the stolen-seed leg of the gcp-failover
// kit (standby.sh). It holds the sentinel's seed, taken off the primary,
// and runs on a chip of its own. In a copy of the primary's outbox, whose
// arming record the thief has put in the place of the primary's (acpctl
// sentinel arm, with that seed, on this chip), it signs one heartbeat: the
// next number after the primary's last, the sentinel watching, on that
// arming, under this chip's report. The sentinel's own program starts on
// no outbox its last heartbeat closed, nor on one whose heartbeat is gone
// (watch.go); this is what a thief who holds the seed writes in its
// place, so that the program goes on with the stolen chain there. What it
// cannot write is a report of the primary's chip.
//
//	thief --outbox DIR --key SEED --tee gcp-sev-snp
//	thief --outbox DIR --key SEED --tee simulated --tee-seed FILE --workload-descriptor D
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("thief", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outbox := fs.String("outbox", "", "the copy of the primary's outbox, holding the thief's arming record (required)")
	keyPath := fs.String("key", "", "the sentinel's seed, taken off the primary (required)")
	kind := fs.String("tee", "", "this chip: gcp-sev-snp, or simulated (required)")
	teeSeed := fs.String("tee-seed", "", "simulated only: the 32-byte seed file that signs its reports")
	descriptor := fs.String("workload-descriptor", "thief", "simulated only: the descriptor hashed into its measurement")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *outbox == "" || *keyPath == "" || *kind == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "thief: --outbox, --key and --tee are required, and nothing else")
		return 2
	}
	said, err := forge(*outbox, *keyPath, *kind, *teeSeed, *descriptor)
	if err != nil {
		fmt.Fprintln(stderr, "thief:", err)
		return 1
	}
	fmt.Fprintln(stdout, said)
	return 0
}

// producer is this chip.
func producer(kind, seedPath, descriptor string) (tee.Provider, tee.Producer, error) {
	provider, err := tee.ParseProvider(kind)
	if err != nil {
		return "", nil, fmt.Errorf("--tee: %w", err)
	}
	switch provider {
	case tee.ProviderGCPSEVSNP:
		p, err := tee.NewGCPSEVProducer(tee.GCPSEVProducerConfig{})
		return provider, p, err
	case tee.ProviderSimulated:
		if seedPath == "" {
			return "", nil, errors.New("--tee simulated needs --tee-seed")
		}
		seed, err := os.ReadFile(seedPath)
		if err != nil {
			return "", nil, err
		}
		p, err := tee.NewSimulated([]byte(descriptor), seed)
		return provider, p, err
	}
	return "", nil, fmt.Errorf("--tee %s: gcp-sev-snp or simulated", kind)
}

// forge writes the thief's heartbeat in the outbox, and says what it
// wrote over what.
func forge(outbox, keyPath, kind, teeSeed, descriptor string) (string, error) {
	seed, err := os.ReadFile(keyPath)
	if err != nil {
		return "", err
	}
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, seed)
	clear(seed)
	if err != nil {
		return "", fmt.Errorf("%s: %w", keyPath, err)
	}
	last, _, err := sentinel.ReadHeartbeat(outbox, key.Public())
	if err != nil {
		return "", fmt.Errorf("the primary's last heartbeat: %w", err)
	}
	arming, _, err := sentinel.ReadArming(outbox, key.Public())
	if err != nil {
		return "", fmt.Errorf("the thief's arming record: %w", err)
	}
	provider, p, err := producer(kind, teeSeed, descriptor)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	h := last
	h.Seq, h.At, h.StartedAt, h.Status = last.Seq+1, now, now, sentinel.StatusWatching
	h.Arming, h.Wires = arming.Digest(), len(arming.Wires)
	h.Attestation, h.Alg, h.Signature = nil, "", nil
	if h, err = sentinel.AttestHeartbeat(h, p, provider); err != nil {
		return "", err
	}
	if h, err = sentinel.SignHeartbeat(h, key); err != nil {
		return "", err
	}
	raw, err := encode(h)
	if err != nil {
		return "", err
	}
	if err := sentinel.KeepHeartbeat(outbox, raw); err != nil {
		return "", err
	}
	return fmt.Sprintf("heartbeat %d: %s, on the arming %s, under this chip (%s), over the primary's heartbeat %d: %s, on the arming %s",
		h.Seq, h.Status, h.Arming, provider, last.Seq, last.Status, last.Arming), nil
}

// encode is a heartbeat as the sentinel writes one.
func encode(h sentinel.Heartbeat) ([]byte, error) {
	raw, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
