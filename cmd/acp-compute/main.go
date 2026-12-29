// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/vault-genome/vaultgenome-core/internal/shared/buildinfo"
	shared_crypto "github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/compute/worker"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// Build-time variables. -ldflags "-X main.version=... -X main.commit=..."
// at release time; the defaults here are what a local `go run` sees.
var (
	version = "0.0.0-dev"
	commit  = "none"
)

func main() {
	version, commit = buildinfo.Resolve(version, commit)
	// The subcommands. None of them starts the daemon.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fips := shared_crypto.FIPSStatus()
			fmt.Printf("acp-compute %s (commit %s) fips140=%s module=%s enforced=%t\n", version, commit, fipsMode(fips), fips.Version, fips.Enforced)
			return
		case "help", "--help", "-h":
			printUsage()
			return
		case "seal-keys":
			if failed("acp-compute seal-keys", runSealKeysCmd(os.Args[2:], os.Stdout, os.Stderr)) {
				os.Exit(1)
			}
			return
		case "identity":
			if failed("acp-compute identity", runIdentityCmd(os.Args[2:], os.Stdout)) {
				os.Exit(1)
			}
			return
		}
	}

	if failed("acp-compute", runDaemon(os.Args[1:])) {
		os.Exit(1)
	}
}

// failed says on the log why a command ended with an error. One that was
// asked for its help has printed it, and has not failed.
func failed(command string, err error) bool {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return false
	}
	slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error(command+": terminated with error", "err", err.Error())
	return true
}

// runDaemon runs the daemon from its flags to its end. It neither exits
// the process nor keeps global state, so tests call it.
func runDaemon(args []string) error {
	fs := flag.NewFlagSet("acp-compute", flag.ContinueOnError)
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to JSON config file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if configPath == "" {
		return errors.New("acp-compute: -config is required (see acp-compute help)")
	}

	cfg, err := LoadConfigFile(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("acp-compute: config validation: %w", err)
	}

	logger := buildLogger(cfg.Log)
	clock := shared_time.NewSystemClock()

	logger.Info("acp-compute starting",
		"version", version,
		"commit", commit,
		"config_path", configPath,
		"vault_address", cfg.Vault.Address,
		"workload_descriptor", cfg.TEE.WorkloadDescriptor,
	)

	mat, err := LoadMaterials(cfg, clock)
	if err != nil {
		return err
	}

	// Log the worker's signing public key once. The operator copies it
	// into sagvd's worker registry, by which the vault verifies every
	// CandidateOutputFrame this worker makes.
	logger.Info("worker signing identity",
		"kid", string(mat.SigningKeyID),
		"pubkey_hex", hex.EncodeToString(mat.SigningPublicKey),
	)
	if cfg.TEE.AutoResolvedFrom != "" {
		logger.Info("acp-compute tee.provider auto: the family is the host's to say",
			"resolved_from", cfg.TEE.AutoResolvedFrom, "tee_provider", cfg.TEE.Provider)
	}
	logger.Info("worker TEE identity",
		"tee_provider", string(mat.Provider),
		"measurement_hex", hex.EncodeToString(mat.Producer.Measurement()),
		"peer_provider", string(mat.PeerProvider),
		"peer_verifier", tee.DescribeVerifier(mat.Verifier),
	)
	if mat.Provider == tee.ProviderSimulated {
		logger.Warn("SIMULATED TEE: no hardware isolation — this worker's Return Path Evidence is signed by a key read from a file; development and tests only")
	}

	// The worker restores a genome's model through the door its config
	// names, and returns the model's answers for the authority to gate.
	// The daemon loop and the Return Path client know the door only as a
	// worker.Reconstructor.
	recon, err := worker.NewGenomeReconstructor(worker.GenomeConfig{
		Command: cfg.Genome.Door.Command,
		Env:     cfg.Genome.Door.Env,
		Timeout: cfg.Genome.Door.Timeout(),
	}, clock)
	if err != nil {
		return err
	}
	logger.Info("genome door",
		"command", cfg.Genome.Door.Command,
		"timeout_seconds", cfg.Genome.Door.TimeoutSeconds,
	)

	registry := NewRegistry()
	daemon, err := NewDaemon(cfg, mat, clock, logger, recon, registry)
	if err != nil {
		return err
	}

	// The HTTP surface. An empty health.listen_address disables it.
	hs := NewHealthServer(cfg.Health.ListenAddress, daemon.Health(), registry, logger)
	if err := hs.Start(); err != nil {
		return fmt.Errorf("acp-compute: health server: %w", err)
	}

	// SIGINT and SIGTERM cancel the context of daemon.Run, and the cleanup
	// below runs when it has returned.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runErr := daemon.Run(ctx)

	// Mark the daemon down first, so that a probe sees 503 before anything
	// is taken down; then close the HTTP server; then zeroize the keys.
	daemon.Shutdown()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	if err := hs.Close(shutCtx); err != nil {
		logger.Warn("health server shutdown error", "err", err)
	}
	daemon.Zeroize()

	logger.Info("acp-compute stopped")
	return runErr
}

// buildLogger constructs a *slog.Logger per the LogConfig. Invalid
// combinations are filtered out in Validate(); buildLogger treats any
// survivor as one of the four accepted values.
func buildLogger(cfg LogConfig) *slog.Logger {
	var lvl slog.Level
	switch cfg.Level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if cfg.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

func printUsage() {
	fmt.Println("acp-compute — external compute worker (delegated, non-authority)")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  acp-compute -config PATH")
	fmt.Println("  acp-compute identity -config PATH")
	fmt.Println("  acp-compute seal-keys -config PATH")
	fmt.Println("  acp-compute version")
	fmt.Println("  acp-compute help")
	fmt.Println()
	fmt.Println("Description:")
	fmt.Println("  Long-lived worker daemon. Dials sagvd over the Return Path,")
	fmt.Println("  serves one gate job per session, then reconnects.")
	fmt.Println()
	fmt.Println("  identity prints what sagvd pins for this worker — its signing key,")
	fmt.Println("  its TEE provider and launch measurement — as JSON.")
	fmt.Println()
	fmt.Println("Flags:")
	fmt.Println("  -config PATH   JSON config file; see cmd/acp-compute/doc.go for schema.")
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
