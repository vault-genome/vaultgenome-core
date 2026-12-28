// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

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

// The line of an opened session says what the worker's chip showed, beside
// the measurement.
func TestDaemon_TheSessionLineSaysWhatThePeersChipShowed(t *testing.T) {
	f := newDaemonFixtureWith(t, nil, func(v tee.Verifier) tee.Verifier { return saysMore{v} })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id := f.submit(PolicyProfileGate)
	require.NoError(t, f.worker(ctx, func(string) []byte { return f.sealed.rightOutput(t, nil) }))
	f.waitJob(id, "succeeded")
	require.Regexp(t, `msg="sagvd session opened".* peer_provider=azure-sev-snp peer_product=Genoa .*peer_fixes_not_shown="AMD-SB-3016 AMD-SB-3059" peer_accepted_without=AMD-SB-3059`, f.logs.String())
}
