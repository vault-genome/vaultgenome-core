// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/compute/worker"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// saysMore is a verifier that says a SEV-SNP chip's word beside the
// measurement, as the ones of the hardware families do.
type saysMore struct{ tee.Verifier }

func (v saysMore) VerifyDetailed(ev tee.Evidence, nonce tee.Nonce) (tee.Measurement, *tee.AttestationDetail, error) {
	m, err := v.Verify(ev, nonce)
	return m, &tee.AttestationDetail{Provider: tee.ProviderAzureSEVSNP, Product: "Genoa", SEVSNP: &tee.SEVSNPReportDetail{
		FloorSource: "the floor's source",
		Bulletins:   &tee.SEVSNPBulletinsDetail{NotShown: []string{"AMD-SB-3016", "AMD-SB-3059"}, AcceptedWithout: []string{"AMD-SB-3059"}},
	}}, err
}

// lines hands on each line a logger writes, whole.
type lines chan string

func (l lines) Write(p []byte) (int, error) {
	l <- string(p)
	return len(p), nil
}

// The line of an opened session says what the vault's chip showed, beside
// the measurement: a worker keeps no audit log, and this is its record.
func TestDaemon_TheSessionLineSaysWhatTheVaultsChipShowed(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	f.cfg.Vault.Address = lis.Addr().String()
	served := f.stubServer(lis, f.buildJobRequest([][]byte{[]byte("alpha-bytes")}))

	mat, err := LoadMaterials(f.cfg, f.clock)
	require.NoError(t, err)
	mat.Verifier = saysMore{mat.Verifier}
	recon, err := worker.NewDeterministicReconstructor(f.clock)
	require.NoError(t, err)
	said := make(lines, 1<<10)
	daemon, err := NewDaemon(f.cfg, mat, f.clock, slog.New(slog.NewTextHandler(said, nil)), recon, NewRegistry())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- daemon.Run(ctx) }()
	require.NoError(t, (<-served).err)
	cancel()
	require.NoError(t, <-ended)
	daemon.Shutdown()

	close(said)
	var opened []string
	for line := range said {
		if strings.Contains(line, `msg="return-path session opened"`) {
			opened = append(opened, line)
		}
	}
	require.Len(t, opened, 1)
	require.Regexp(t, ` peer_provider=azure-sev-snp peer_product=Genoa .*peer_fixes_not_shown="AMD-SB-3016 AMD-SB-3059" peer_accepted_without=AMD-SB-3059`, opened[0])
}
