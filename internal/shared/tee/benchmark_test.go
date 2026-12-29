// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

// Benchmarks of the simulated TEE: Quote, Verify, Seal and Unseal. On a pull
// request the bench workflow (.github/workflows/bench.yml) runs them on the
// change and on main and compares the two.
//
// A TEE in hardware is not measured here, because a hosted runner has none. Its
// device and its firmware add their own time to what these benchmarks show.

import (
	"bytes"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

func benchmarkSimulator(b *testing.B) (*Simulated, *SimulatedVerifier, []byte) {
	b.Helper()
	seed := bytes.Repeat([]byte{0x42}, crypto.Ed25519SeedSize)
	sim, err := NewSimulated([]byte("benchmark-workload"), seed)
	if err != nil {
		b.Fatalf("NewSimulated: %v", err)
	}
	verifier := NewSimulatedVerifier(sim.PublicKey(), sim.Measurement())
	nonce := bytes.Repeat([]byte{0xA1}, NonceMinBytes)
	return sim, verifier, nonce
}

// BenchmarkSimulated_Quote measures Quote: an Ed25519 signature and the
// evidence around it.
func BenchmarkSimulated_Quote(b *testing.B) {
	sim, _, nonce := benchmarkSimulator(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := sim.Quote(nonce)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSimulated_Verify measures Verify: the evidence parsed and its
// Ed25519 signature checked.
func BenchmarkSimulated_Verify(b *testing.B) {
	sim, verifier, nonce := benchmarkSimulator(b)
	ev, err := sim.Quote(nonce)
	if err != nil {
		b.Fatalf("Quote: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := verifier.Verify(ev, nonce)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSimulated_Seal_1KB measures Seal of 1 KB, under AES-256-GCM.
func BenchmarkSimulated_Seal_1KB(b *testing.B) {
	sim, _, _ := benchmarkSimulator(b)
	pt := bytes.Repeat([]byte{0x77}, 1024)
	aad := []byte("session=alpha;manifest=M;component=C")
	b.ResetTimer()
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		_, err := sim.Seal(pt, aad)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSimulated_Unseal_1KB measures Unseal of 1 KB.
func BenchmarkSimulated_Unseal_1KB(b *testing.B) {
	sim, _, _ := benchmarkSimulator(b)
	pt := bytes.Repeat([]byte{0x77}, 1024)
	aad := []byte("session=alpha;manifest=M;component=C")
	sealed, err := sim.Seal(pt, aad)
	if err != nil {
		b.Fatalf("Seal: %v", err)
	}
	b.ResetTimer()
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		_, err := sim.Unseal(sealed, aad)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSimulated_Seal_64KB measures Seal of 64 KB.
func BenchmarkSimulated_Seal_64KB(b *testing.B) {
	sim, _, _ := benchmarkSimulator(b)
	pt := bytes.Repeat([]byte{0x55}, 64*1024)
	aad := []byte("session=beta;manifest=M;component=C")
	b.ResetTimer()
	b.SetBytes(int64(len(pt)))
	for i := 0; i < b.N; i++ {
		_, err := sim.Seal(pt, aad)
		if err != nil {
			b.Fatal(err)
		}
	}
}
