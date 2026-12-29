// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	shared_crypto "github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"testing"

	"github.com/stretchr/testify/require"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// The profiles of ADR 0029: what each writes and accepts.
func TestProfiles_WriteAndAccept(t *testing.T) {
	t.Parallel()
	accepts := func(p Profile) []Suite {
		pol, err := NewSuitePolicy(p, nil)
		require.NoError(t, err)
		require.Equal(t, p.Writes(), pol.Writes(), p)
		return pol.Suites()
	}
	require.Equal(t, SuiteHPKEX25519, ProfileGeneral.Writes())
	require.Equal(t, CurrentSuites(), accepts(ProfileGeneral), "general accepts every suite this build writes; the v1 suites are read-only and never offered")
	require.Equal(t, SuiteHPKEP384, ProfileFIPS.Writes())
	require.Equal(t, []Suite{SuiteHPKEP384, SuiteHPKEMLKEM768, SuiteHPKEMLKEM1024P384}, accepts(ProfileFIPS))
	require.Equal(t, SuiteHPKEMLKEM1024P384, ProfileCNSA.Writes())
	require.Equal(t, []Suite{SuiteHPKEMLKEM1024P384}, accepts(ProfileCNSA))
	for _, p := range AllProfiles() {
		require.True(t, p.Writes().Known(), p)
		require.Contains(t, accepts(p), p.Writes(), "%s writes a suite it accepts", p)
	}
	// Nothing X25519 is accepted under fips or cnsa.
	for _, p := range []Profile{ProfileFIPS, ProfileCNSA} {
		for _, s := range accepts(p) {
			require.NotEqual(t, SuiteHPKEX25519, s, p)
			require.NotEqual(t, SuiteHPKEXWing, s, p)
		}
	}
	require.Equal(t, Suite(""), Profile("nope").Writes())
}

func TestParseProfile(t *testing.T) {
	t.Parallel()
	p, err := ParseProfile("")
	require.NoError(t, err)
	wantDefault := ProfileGeneral
	if shared_crypto.FIPSOnly() {
		wantDefault = ProfileFIPS // the default the module can keep (ADR 0030)
	}
	require.Equal(t, wantDefault, p)
	for _, name := range []string{"general", "fips", "cnsa"} {
		p, err := ParseProfile(name)
		require.NoError(t, err)
		require.Equal(t, Profile(name), p)
	}
	_, err = ParseProfile("FIPS")
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
	require.ErrorContains(t, err, "unknown crypto profile")
}

// A policy is a profile, possibly narrowed and reordered — never widened.
func TestSuitePolicy(t *testing.T) {
	t.Parallel()
	require.True(t, SuitePolicy{}.IsZero())
	require.False(t, SuitePolicy{}.Allows(SuiteHPKEX25519), "a zero policy allows nothing")
	require.Equal(t, Suite(""), SuitePolicy{}.Writes())

	def := DefaultSuitePolicy()
	require.False(t, def.IsZero())
	wantDefault := ProfileGeneral
	if shared_crypto.FIPSOnly() {
		wantDefault = ProfileFIPS
	}
	require.Equal(t, wantDefault, def.Profile())
	want, err := NewSuitePolicy(wantDefault, nil)
	require.NoError(t, err)
	require.Equal(t, want.Suites(), def.Suites())
	require.Equal(t, wantDefault.Writes(), def.Writes())
	if !shared_crypto.FIPSOnly() {
		require.Equal(t, []string{"hpke-x25519-v2", "hpke-p384-v2", "hpke-mlkem768-v2", "hpke-mlkem1024-p384-v2", "hpke-xwing-v2"}, def.SuiteIDs())
	}

	// Narrowing: a subset in the operator's order; the first is written.
	p, err := NewSuitePolicy(ProfileGeneral, []Suite{SuiteHPKEMLKEM768, SuiteHPKEX25519})
	require.NoError(t, err)
	require.Equal(t, SuiteHPKEMLKEM768, p.Writes())
	require.True(t, p.Allows(SuiteHPKEX25519))
	require.False(t, p.Allows(SuiteHPKEP384))

	// Widening is refused: fips cannot be made to accept X25519.
	_, err = NewSuitePolicy(ProfileFIPS, []Suite{SuiteHPKEX25519})
	require.Error(t, err)
	require.ErrorContains(t, err, "does not accept")
	_, err = NewSuitePolicy(ProfileFIPS, []Suite{Suite("hpke-p256-v1")})
	require.ErrorContains(t, err, "unknown suite")
	_, err = NewSuitePolicy(ProfileFIPS, []Suite{SuiteHPKEP384, SuiteHPKEP384})
	require.ErrorContains(t, err, "twice")
	_, err = NewSuitePolicy(Profile("nope"), nil)
	require.ErrorContains(t, err, "unknown crypto profile")

	fips, err := NewSuitePolicy(ProfileFIPS, nil)
	require.NoError(t, err)
	require.Equal(t, SuiteHPKEP384, fips.Writes())
	require.False(t, fips.Allows(SuiteLegacyX25519))
}

// Choose takes the first suite the source offers that the destination's
// policy allows; the source's order decides, nothing below either list is chosen.
func TestSuitePolicy_Choose(t *testing.T) {
	t.Parallel()
	fips, err := NewSuitePolicy(ProfileFIPS, nil)
	require.NoError(t, err)
	general := DefaultSuitePolicy()
	cnsa, err := NewSuitePolicy(ProfileCNSA, nil)
	require.NoError(t, err)

	s, ok := fips.Choose(general.SuiteIDs())
	require.True(t, ok)
	require.Equal(t, SuiteHPKEP384, s, "a general source meets a fips destination on the first suite fips allows")

	s, ok = general.Choose(fips.SuiteIDs())
	require.True(t, ok)
	require.Equal(t, SuiteHPKEP384, s, "a fips source's first preference")

	s, ok = cnsa.Choose(fips.SuiteIDs())
	require.True(t, ok)
	require.Equal(t, SuiteHPKEMLKEM1024P384, s)

	_, ok = cnsa.Choose([]string{"hpke-x25519-v1", "hpke-p384-v1"})
	require.False(t, ok, "nothing the cnsa destination allows")
	_, ok = fips.Choose(nil)
	require.False(t, ok)
	_, ok = fips.Choose([]string{"x25519-kem-v1"})
	require.False(t, ok, "the legacy ECIES is never a choice")
}
