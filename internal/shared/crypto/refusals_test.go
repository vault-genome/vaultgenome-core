// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crypto

import (
	"bytes"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

func errOf[A any](_ A, err error) error          { return err }
func errOf2[A, B any](_ A, _ B, err error) error { return err }

// TestRefusals_SayWhatIsWrong has the words of each refusal. Most of what is
// refused here a later step would refuse too, in words about something else,
// and the one who gave the key would look for the fault in the wrong place.
func TestRefusals_SayWhatIsWrong(t *testing.T) {
	t.Parallel()
	msg := []byte("a record")
	made := func(suite SignatureSuite) *SigningKey {
		k, err := GenerateSigningKey(suite, nil)
		require.NoError(t, err)
		return k
	}
	ed, ec := made(SuiteEd25519), made(SuiteECDSAP384SHA384)
	sig, err := ed.Sign(msg)
	require.NoError(t, err)
	edPKCS8, err := ed.PKCS8()
	require.NoError(t, err)
	ecPKCS8, err := ec.PKCS8()
	require.NoError(t, err)
	edPKIX, err := PublicKeyPKIX(SuiteEd25519, ed.PublicKeyBytes())
	require.NoError(t, err)
	wiped := func(suite SignatureSuite) *SigningKey {
		k := made(suite)
		k.Zeroize()
		return k
	}
	block := func(kind string, content []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: content})
	}
	noPoint := make([]byte, SuiteECDSAP384SHA384.PublicKeySize())
	noPoint[0] = 4
	var none *SigningKey

	for name, c := range map[string]struct {
		refused error
		says    string
	}{
		"a random source that fails":             {errOf(GenerateSigningKey(SuiteEd25519, iotest.ErrReader(errors.New("nothing to read")))), "ed25519 key generation failed"},
		"a seed for ECDSA":                       {errOf(SigningKeyFromSeed(SuiteECDSAP384SHA384, make([]byte, 32))), "ecdsa-p384-sha384 has no seed form"},
		"an ML-DSA seed of another length":       {errOf(SigningKeyFromSeed(SuiteMLDSA87, make([]byte, 31))), "ml-dsa-87 seed must be 32 bytes"},
		"no PKCS#8":                              {errOf(ParseSigningKeyPKCS8(msg)), "parse PKCS#8 private key"},
		"the PKCS#8 of no key":                   {errOf(none.PKCS8()), "nil signing key"},
		"the PKCS#8 of a wiped key":              {errOf(wiped(SuiteEd25519).PKCS8()), "empty signing key"},
		"no key to sign with":                    {errOf(none.Sign(msg)), "nil signing key"},
		"a wiped key to sign with":               {errOf(wiped(SuiteECDSAP384SHA384).Sign(msg)), "empty signing key"},
		"the file of no key":                     {errOf(none.KeyFileBytes()), "nil signing key"},
		"the file of a wiped key":                {errOf(wiped(SuiteEd25519).KeyFileBytes()), "signing key holds no seed"},
		"the file of a wiped ECDSA key":          {errOf(wiped(SuiteECDSAP384SHA384).KeyFileBytes()), "empty signing key"},
		"a signature under no known suite":       {VerifySuite("rsa-pss", nil, msg, sig), "unknown signature suite"},
		"a signature of another length":          {VerifySuite(SuiteEd25519, ed.PublicKeyBytes(), msg, sig[:63]), "ed25519 signature length wrong"},
		"an Ed25519 signature of another length": {Verify(ed.PublicKeyBytes(), msg, sig[:63]), "ed25519 signature length wrong"},
		"a tag of another length":                {HMACSHA256Verify(make([]byte, 32), msg, make([]byte, 31)), "HMAC-SHA-256 tag length wrong"},
		"a signature under no point":             {VerifySuite(SuiteECDSAP384SHA384, noPoint, msg, make([]byte, 96)), "ecdsa P-384 public key invalid"},
		"a public key of another length":         {errOf(PublicKeyPKIX(SuiteEd25519, make([]byte, 31))), "ed25519 public key length wrong"},
		"a public key of no suite":               {errOf(PublicKeyPKIX("", nil)), " public key length wrong"},
		"a public key that is no point":          {errOf(PublicKeyPKIX(SuiteECDSAP384SHA384, noPoint)), "ecdsa P-384 public key invalid"},
		"the PEM of a key of another length":     {errOf(PublicKeyPEMSuite(SuiteEd25519, make([]byte, 31))), "ed25519 public key length wrong"},
		"no PKIX":                                {errOf2(ParsePublicKeyPKIX(msg)), "parse PKIX public key"},
		"a PEM block of another kind":            {errOf2(ParsePublicKeyPEM(block("CERTIFICATE", edPKIX))), `expected a PEM "PUBLIC KEY" block`},
		"a key that names no suite":              {SuitePublicKey{Bytes: ed.PublicKeyBytes()}.Verify(msg, sig), "public key names no signature suite"},
		"a record of no known alg":               {VerifyRecord(SuiteEd25519, ed.PublicKeyBytes(), "rsa-pss", msg, sig), "unknown signature suite"},
		"a record, and a key without a suite":    {VerifyRecord("", ed.PublicKeyBytes(), "", msg, sig), "verifying key names no signature suite"},
		"a key file of another length":           {errOf(LoadSigningKey(SuiteEd25519, make([]byte, 33))), "ed25519 key file must be the 32-byte seed, got 33 bytes"},
		"a key file of another kind":             {errOf(LoadSigningKey(SuiteECDSAP384SHA384, block("EC PRIVATE KEY", ecPKCS8))), `must be a PKCS#8 "PRIVATE KEY" block, got "EC PRIVATE KEY"`},
		"a key file with no key in it":           {errOf(LoadSigningKey(SuiteECDSAP384SHA384, msg)), "parse PKCS#8 private key"},
		"a key file of another suite":            {errOf(LoadSigningKey(SuiteECDSAP384SHA384, edPKCS8)), "key file holds a ed25519 key, the configuration names ecdsa-p384-sha384"},
		"a public key file of another kind":      {errOf(ParsePublicKeyFile(block("PRIVATE KEY", edPKIX))), `expected a PEM "PUBLIC KEY" block, got "PRIVATE KEY"`},
		"a public key file with no key in it":    {errOf(ParsePublicKeyFile(block("PUBLIC KEY", msg))), "parse PKIX public key"},
		"a certificate under a key too short":    {errOf(CertificateSigner(SuitePublicKey{Suite: SuiteEd25519, Bytes: []byte{1}}, ed.Sign)), "ed25519 public key length wrong"},
		"a number that is less than any number":  {canonicalEncode(new(bytes.Buffer), json.Number("-Inf")), "NaN/Inf disallowed"},
	} {
		require.ErrorContains(t, c.refused, "crypto: ", name)
		require.ErrorContains(t, c.refused, c.says, name)
		require.NotEmpty(t, shared_errors.CodeOf(c.refused), name)
	}
}

// ML-DSA has three sets of parameters, and one of them is a suite.
func TestRefusals_AnotherMLDSA(t *testing.T) {
	t.Parallel()
	if !mldsaOnThisBuild(t) {
		t.Skip("this build has no ML-DSA")
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	private, err := x509.MarshalPKCS8PrivateKey(other)
	require.NoError(t, err)
	require.ErrorContains(t, errOf(ParseSigningKeyPKCS8(private)), "ML-DSA private key must be ML-DSA-87, got ML-DSA-65")
	public, err := x509.MarshalPKIXPublicKey(other.PublicKey())
	require.NoError(t, err)
	require.ErrorContains(t, errOf2(ParsePublicKeyPKIX(public)), "ML-DSA public key must be ML-DSA-87, got ML-DSA-65")
}

// Where the certified module has no ML-DSA, whoever brings a signature or a
// key of it hears that, and not that theirs is wrong.
func TestRefusals_NoMLDSAOnThisBuild(t *testing.T) {
	t.Parallel()
	if mldsaOnThisBuild(t) {
		t.Skip("this build has ML-DSA")
	}
	pub, sig := make([]byte, SuiteMLDSA87.PublicKeySize()), make([]byte, SuiteMLDSA87.SignatureSize())
	for _, refused := range []error{
		VerifySuite(SuiteMLDSA87, pub, []byte("a record"), sig),
		errOf(PublicKeyPKIX(SuiteMLDSA87, pub)),
	} {
		require.ErrorContains(t, refused, "signature suite ml-dsa-87 is unavailable on this build")
	}
}

func TestSigningKey_NoKeyHasNothing(t *testing.T) {
	t.Parallel()
	var none *SigningKey
	require.Nil(t, none.Seed())
	require.Nil(t, none.PublicKeyBytes())
	require.True(t, none.Public().IsZero())
	require.NotPanics(t, none.Zeroize)
	require.False(t, SuitePublicKey{Suite: SuiteEd25519}.IsZero())
	require.False(t, SuitePublicKey{Bytes: []byte{1}}.IsZero())
	require.Zero(t, SuiteECDSAP384SHA384.SeedSize())
	require.Zero(t, SignatureSuite("rsa-pss").SeedSize())
	require.Zero(t, SignatureSuite("rsa-pss").PublicKeySize())
}

// An ECDSA signature is two numbers from 1 to the 384 bits of the curve's
// order, and nothing after them.
func TestECDSAFixedFromASN1(t *testing.T) {
	t.Parallel()
	der := func(r, s *big.Int) []byte {
		raw, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		require.NoError(t, err)
		return raw
	}
	zero, one := new(big.Int), big.NewInt(1)
	tooLong := new(big.Int).Lsh(one, 8*ecdsaP384ScalarSize)
	longest := new(big.Int).Sub(tooLong, one)
	for name, raw := range map[string][]byte{
		"nothing": nil, "more than a signature": append(der(one, one), 0),
		"no r": der(zero, one), "no s": der(one, zero),
		"an r below nothing": der(big.NewInt(-1), one), "an s below nothing": der(one, big.NewInt(-1)),
		"an r too long": der(tooLong, one), "an s too long": der(one, tooLong),
	} {
		require.ErrorContains(t, errOf(ecdsaFixedFromASN1(raw)), "ecdsa signature encoding invalid", name)
	}
	for _, c := range [][2]*big.Int{{one, longest}, {longest, one}} {
		fixed, err := ecdsaFixedFromASN1(der(c[0], c[1]))
		require.NoError(t, err)
		require.Equal(t, append(c[0].FillBytes(make([]byte, 48)), c[1].FillBytes(make([]byte, 48))...), fixed)
	}
}

// The state of the module is the module's own word, and a build made with a
// frozen one names it.
func TestFIPSStatus(t *testing.T) {
	t.Parallel()
	st := FIPSStatus()
	require.Equal(t, FIPS140{Enabled: fips140.Enabled(), Enforced: fips140.Enforced(), Version: fips140.Version(), Build: st.Build}, st)
	require.Equal(t, st.Enforced, FIPSOnly())
	if st.Version != "latest" {
		require.Contains(t, st.Build, st.Version)
	}
}

// The certified module derives nothing from fewer than 112 bits, and what it
// refuses is an error here and no key.
func TestHKDF_WhatTheModuleRefusesIsAnError(t *testing.T) {
	t.Parallel()
	okm, err := HKDFSHA256(nil, make([]byte, 13), nil, 32)
	if !fips140.Enforced() {
		require.NoError(t, err)
		require.Len(t, okm, 32)
		return
	}
	require.ErrorContains(t, err, "HKDF failed")
	require.Empty(t, okm)
}

func TestIsInteger(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"0", "-0", "7", "10", "-12", "100", "18446744073709551615"} {
		require.True(t, isInteger(s), s)
	}
	for _, s := range []string{"", "-", "00", "01", "-01", "007", "1.0", "1e3", "x1", "1x", "+1", "--1", " 1"} {
		require.False(t, isInteger(s), "%q", s)
	}
}

// A name that somebody else chose is quoted whole up to 64 bytes.
func TestQuote_HasAnEnd(t *testing.T) {
	t.Parallel()
	whole := strings.Repeat("a", 64)
	require.Equal(t, `"`+whole+`"`, quote(whole))
	require.Equal(t, `"`+whole+`…"`, quote(whole+"a"))
}

// The least and the most that is sealed, derived and hashed.
func TestBounds(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{7}, AES256KeySize)
	nonce, sealed, err := Seal(key, nil, []byte("only this is held"))
	require.NoError(t, err)
	require.Len(t, sealed, GCMTagSize)
	opened, err := Open(key, nonce, sealed, []byte("only this is held"))
	require.NoError(t, err)
	require.Empty(t, opened)

	for _, length := range []int{1, 255 * HashSize} {
		derived, err := HKDFSHA256(nil, key, []byte("info"), length)
		require.NoError(t, err)
		require.Len(t, derived, length)
	}
	digest := SHA256([]byte("some bytes"))
	require.Equal(t, digest[:], SHA256Slice([]byte("some bytes")))
}
