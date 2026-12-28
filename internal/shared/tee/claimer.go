// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

// Claimer reads what a report says of its machine — the measurement it
// names — and that it is over the nonce given, holding it to nothing that
// turns on the moment it is read: not to its chip maker's certificates as
// they are then, a TCB floor or attack record of then, or an answer of the
// maker's service. It is for a reader of a statement long after the
// statement was made, whose maker's signature covers the report (ADR 0042,
// "What a later reader cannot check"): what it gives is the maker's word
// of its own TEE, and holds as far as that signature does. Nothing it
// gives verifies a report.
type Claimer interface {
	Claimed(evidence Evidence, nonce Nonce) (Measurement, error)
}

// ClaimerOf returns the Claimer v is, or the one under the wrappers around
// it (VerifierUnwrapper); nil when there is none.
func ClaimerOf(v Verifier) Claimer {
	for v != nil {
		if c, ok := v.(Claimer); ok {
			return c
		}
		w, ok := v.(VerifierUnwrapper)
		if !ok {
			return nil
		}
		v = w.Unwrap()
	}
	return nil
}
