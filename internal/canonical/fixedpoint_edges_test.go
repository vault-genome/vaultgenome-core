// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package canonical

import (
	"math"
	"testing"
)

// TestSatInt32_ClampsBothEnds pins the saturation the whole integer block
// relies on: a wide accumulator beyond int32 lands on the nearest bound
// rather than wrapping.
func TestSatInt32_ClampsBothEnds(t *testing.T) {
	cases := map[int64]int32{
		0:                     0,
		math.MaxInt32:         math.MaxInt32,
		math.MaxInt32 + 1:     math.MaxInt32,
		math.MaxInt64:         math.MaxInt32,
		math.MinInt32:         math.MinInt32,
		math.MinInt32 - 1:     math.MinInt32,
		math.MinInt64:         math.MinInt32,
		-7:                    -7,
		int64(1) << 40:        math.MaxInt32,
		-(int64(1) << 40) - 5: math.MinInt32,
	}
	for in, want := range cases {
		if got := satInt32(in); got != want {
			t.Errorf("satInt32(%d)=%d want %d", in, got, want)
		}
	}
}

// TestQShiftRound_Table pins the rescaling rule: round to nearest, half
// away from zero, symmetric in sign, saturating; a zero shift is a plain
// saturating narrow.
func TestQShiftRound_Table(t *testing.T) {
	cases := []struct {
		acc   int64
		shift uint
		want  int32
	}{
		{5, 0, 5},
		{math.MaxInt64, 0, math.MaxInt32},
		{math.MinInt64, 0, math.MinInt32},
		{4, 1, 2},
		{5, 1, 3},   // 2.5 rounds away from zero
		{-5, 1, -3}, // -2.5 rounds away from zero
		{7, 2, 2},   // 1.75 rounds to 2
		{-7, 2, -2}, // symmetric
		{6, 2, 2},   // 1.5 rounds away from zero
		{-6, 2, -2},
		{1 << 40, 4, math.MaxInt32},
		{-(1 << 40), 4, math.MinInt32},
	}
	for _, tc := range cases {
		if got := qShiftRound(tc.acc, tc.shift); got != tc.want {
			t.Errorf("qShiftRound(%d, %d)=%d want %d", tc.acc, tc.shift, got, tc.want)
		}
	}
}

// TestQDivRound_Table pins the mean's integer division: nearest, half away
// from zero, correct for every sign combination, and zero for a zero
// divisor rather than a fault.
func TestQDivRound_Table(t *testing.T) {
	cases := []struct {
		num, den, want int64
	}{
		{7, 2, 4},
		{-7, 2, -4},
		{7, -2, -4},
		{-7, -2, 4},
		{9, 3, 3},
		{10, 4, 3},   // 2.5 → 3
		{-10, 4, -3}, // -2.5 → -3
		{1, 4, 0},
		{3, 4, 1},
		{5, 0, 0},
		{0, 0, 0},
	}
	for _, tc := range cases {
		if got := qDivRound(tc.num, tc.den); got != tc.want {
			t.Errorf("qDivRound(%d, %d)=%d want %d", tc.num, tc.den, got, tc.want)
		}
	}
}

// TestLayerNormRowsQ_ConstantRowWithoutEpsilon proves the normalization
// has no division by zero: a row of equal values with a zero epsilon has
// zero variance, and the output is exactly the bias.
func TestLayerNormRowsQ_ConstantRowWithoutEpsilon(t *testing.T) {
	const d = 4
	row := []int32{int32(3 * fpOne), int32(3 * fpOne), int32(3 * fpOne), int32(3 * fpOne)}
	gamma := []int32{int32(fpOne), int32(2 * fpOne), int32(fpOne), int32(fpOne)}
	beta := []int32{1, 2, 3, 4}
	LayerNormRowsQ(row, 1, d, gamma, beta, 0)
	for j := range row {
		if row[j] != beta[j] {
			t.Fatalf("row[%d]=%d want beta %d (zero variance normalizes to the bias)", j, row[j], beta[j])
		}
	}

	// The same row with a positive epsilon also normalizes to the bias:
	// the deviation is zero whatever the standard deviation.
	row = []int32{int32(3 * fpOne), int32(3 * fpOne), int32(3 * fpOne), int32(3 * fpOne)}
	LayerNormRowsQ(row, 1, d, gamma, beta, fpOne)
	for j := range row {
		if row[j] != beta[j] {
			t.Fatalf("with epsilon: row[%d]=%d want beta %d", j, row[j], beta[j])
		}
	}
}
