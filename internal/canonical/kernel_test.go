// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package canonical

import (
	"encoding/binary"
	"math"
	"math/rand"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/validation/equivalence"
)

// ---- basic kernel correctness ---------------------------------------------

func TestMatMul_ExactSmallCase(t *testing.T) {
	a := []float64{1, 2, 3, 4} // 2×2
	b := []float64{5, 6, 7, 8} // 2×2
	got := MatMul(a, 2, 2, b, 2)
	want := []float64{19, 22, 43, 50}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("MatMul[%d]=%v want %v", i, got[i], want[i])
		}
	}
}

func TestTranspose(t *testing.T) {
	x := []float64{1, 2, 3, 4, 5, 6} // 2×3
	got := Transpose(x, 2, 3)        // 3×2
	want := []float64{1, 4, 2, 5, 3, 6}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Transpose[%d]=%v want %v", i, got[i], want[i])
		}
	}
}

func TestSoftmaxRows_StableAndNormalized(t *testing.T) {
	// Large equal logits must not overflow and must give a uniform distribution.
	z := []float64{1000, 1000, 1000, 0, 1, 2}
	SoftmaxRows(z, 2, 3)
	if math.Abs(z[0]-1.0/3) > 1e-12 || math.Abs(z[1]-1.0/3) > 1e-12 {
		t.Fatalf("row0 not uniform: %v", z[:3])
	}
	var sum float64
	for _, v := range z[3:] {
		sum += v
	}
	if math.Abs(sum-1) > 1e-12 {
		t.Fatalf("row1 not normalized: sum=%v", sum)
	}
	if !(z[3] < z[4] && z[4] < z[5]) {
		t.Fatalf("softmax must be monotonic: %v", z[3:])
	}
}

func TestLayerNormRows_ZeroMean(t *testing.T) {
	t2 := []float64{1, 2, 3, 4}
	g := []float64{1, 1, 1, 1}
	b := []float64{0, 0, 0, 0}
	LayerNormRows(t2, 1, 4, g, b, 0)
	var mean float64
	for _, v := range t2 {
		mean += v
	}
	if math.Abs(mean/4) > 1e-12 {
		t.Fatalf("layernorm output mean should be ~0, got %v", mean/4)
	}
}

// ---- determinism: the availability guarantee (rung 2) ---------------------

func randParams(seed int64, d int) (Params, []float64, int) {
	r := rand.New(rand.NewSource(seed))
	rv := func(n int) []float64 {
		out := make([]float64, n)
		for i := range out {
			out[i] = r.NormFloat64()
		}
		return out
	}
	L := 8
	p := Params{
		D: d, Wq: rv(d * d), Wk: rv(d * d), Wv: rv(d * d), Wo: rv(d * d),
		W1: rv(d * 4 * d), W2: rv(4 * d * d),
		G: rv(d), B: rv(d), Eps: 1e-5,
	}
	return p, rv(L * d), L
}

func TestTransformerBlock_Deterministic(t *testing.T) {
	p, x, L := randParams(42, 16)
	o1 := p.TransformerBlock(x, L)
	o2 := p.TransformerBlock(x, L)
	if len(o1) != L*p.D {
		t.Fatalf("wrong output size %d", len(o1))
	}
	for i := range o1 {
		if math.Float64bits(o1[i]) != math.Float64bits(o2[i]) {
			t.Fatalf("nondeterministic at %d: %x vs %x",
				i, math.Float64bits(o1[i]), math.Float64bits(o2[i]))
		}
	}
}

// TestTransformerBlock_GateEXACT: the same deterministic kernel run twice on
// the same sealed genome produces byte-identical output, so the equivalence
// gate returns EXACT. No BLAS stands between the two runs to make them differ
// (docs/testing/cross-hardware-determinism.md).
func TestTransformerBlock_GateEXACT(t *testing.T) {
	p, x, L := randParams(7, 16)
	sealed := p.TransformerBlock(x, L) // "original" node
	restored := p.TransformerBlock(x, L)

	fx := []equivalence.Fixture{{ID: "block-0", Expected: f64Tensor([]int{L, p.D}, sealed), Critical: true}}
	act := map[string]equivalence.Tensor{"block-0": f64Tensor([]int{L, p.D}, restored)}
	v, err := equivalence.Evaluate("genome-canon", fx, act, equivalence.Tolerance{}, equivalence.StrictPolicy())
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	if v.Level != equivalence.LevelExact {
		t.Fatalf("canonical kernel must be gate-EXACT, got %s (maxAbs=%g)", v.Level, v.MaxAbsErr)
	}
}

// f64Tensor encodes a float64 slice as a little-endian equivalence.Tensor.
func f64Tensor(shape []int, vals []float64) equivalence.Tensor {
	raw := make([]byte, len(vals)*8)
	for i, v := range vals {
		binary.LittleEndian.PutUint64(raw[i*8:], math.Float64bits(v))
	}
	return equivalence.Tensor{DType: equivalence.F64, Shape: shape, Raw: raw}
}
