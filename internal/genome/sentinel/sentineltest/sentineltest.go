// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sentineltest gives the tests of other packages a sentinel's
// custodians without the machines behind them.
package sentineltest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Silent is a custodian that answers nothing when asked for its word.
type Silent struct{}

// Word answers for no custodian.
func (Silent) Word(context.Context, string) ([]byte, error) {
	return nil, errors.New("sentineltest: the custodian does not answer")
}

// SilentCustody is a sentinel's custody of custodians whose escrow keys
// in the policy are standing, of whom none answers when asked for its
// word: every share goes to the escrow key of the policy, as it does for
// a custodian the sentinel has not heard from yet.
func SilentCustody(t testing.TB, threshold int, standing []escrow.PublicKey) *sentinel.CustodyConfig {
	t.Helper()
	c := &sentinel.CustodyConfig{Threshold: threshold, PolicySerial: 1, PolicySHA256: strings.Repeat("5e", 32), Ask: Silent{}}
	for i, pub := range standing {
		key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		if err != nil {
			t.Fatal(err)
		}
		chip, err := tee.NewSimulated([]byte("sentineltest-custodian"), bytes.Repeat([]byte{byte(i + 1)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		c.Custodians = append(c.Custodians, sentinel.CustodianConfig{
			Custodian: fmt.Sprintf("custodian-%d", i+1), Key: key.Public(), Standing: pub,
			Endpoint:     fmt.Sprintf("https://custodian-%d.test", i+1),
			Verifier:     tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement()),
			Measurements: []string{fmt.Sprintf("%x", []byte(chip.Measurement()))},
		})
	}
	return c
}
