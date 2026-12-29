// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/test/heldtest"
)

// What tee.peer of a worker says of its peer is held by the verifier the daemon
// builds, or the daemon does not start: for every setting, and every kind.
func TestPeer_EverySettingIsHeldOrRefused(t *testing.T) {
	heldtest.Reader{
		Section: PeerTEEConfig{},
		Kinds:   slices.DeleteFunc(slices.Clone(supportedProviders), func(p tee.Provider) bool { return p == tee.ProviderAuto }), // a peer is named
		Apart:   []string{"verifier"},                                                                                            // who appraises the peer: a Verifier outside, under a policy of its own (peer_verifier_test.go)
		Without: []string{"nitro"},
		Build: func(_ *testing.T, section []byte) (tee.Verifier, error) {
			var peer PeerTEEConfig
			if err := safejson.Strict(section, &peer); err != nil {
				return nil, err
			}
			if errs := validateTEE(TEEConfig{Provider: "gcp-sev-snp", Peer: peer}); len(errs) != 0 {
				return nil, errors.Join(errs...)
			}
			_, v, err := buildPeerVerifier(TEEConfig{Peer: peer})
			return v, err
		},
	}.Hold(t)
}

// What the configuration's file says is in force, or the daemon does not
// start: a name it does not have, one given twice, though in another case, and
// anything after the document are refused, whatever the section.
func TestDecodeConfig_WhatTheFileSaysIsInForceOrRefused(t *testing.T) {
	for file, want := range map[string]string{
		`{"tee":{"peer":{"min_reported_tcb":9,"min_reported_tcb":1}}}`:                                           `the name "min_reported_tcb" is given twice in one object`,
		`{"tee":{"peer":{"sev_snp":{"tcb_floor":{"snp":32}},"sev_snp":{}}}}`:                                     `the name "sev_snp" is given twice in one object`,
		`{"tee":{"peer":{"sev_snp":{"require_smt_disallowed":true,"Require_Smt_Disallowed":false}}}}`:            `the name "Require_Smt_Disallowed" is given twice in one object`,
		`{"tee":{"peer":{"provider":"gcp-tdx"}},"log":{"level":"info"},"tee":{"peer":{"provider":"simulated"}}}`: `the name "tee" is given twice in one object`,
		`{"tee":{"peer":{"sev_snp":{"acept_without":["AMD-SB-3059"]}}}}`:                                         `unknown field "acept_without"`,
		`{"tee":{"peer":{"verifier":{"mode":"rats","acept":["warning"]}}}}`:                                      `unknown field "acept"`,
		`{"log":{"level":"info"}} {"log":{"level":"debug"}}`:                                                     "there is more after the end of the document",
	} {
		_, err := DecodeConfig(strings.NewReader(file))
		require.ErrorContains(t, err, "acp-compute: decode config: ", file)
		require.ErrorContains(t, err, want, file)
	}
	c, err := DecodeConfig(strings.NewReader(`{"tee":{"peer":{"provider":"gcp-sev-snp","min_reported_tcb":9}}}`))
	require.NoError(t, err)
	require.Equal(t, uint64(9), c.TEE.Peer.MinReportedTCB)
	_, err = DecodeConfig(iotest.ErrReader(errors.New("the disk is gone")))
	require.ErrorContains(t, err, "acp-compute: read config: the disk is gone")
}
