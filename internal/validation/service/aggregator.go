// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"github.com/vault-genome/vaultgenome-core/internal/contracts/validation_result"
)

// Aggregate computes the overall verdict from the three per-dimension
// verdicts: O the operational, S the semantic, B the behavioral.
//
//	IF O == fail
//	    → OverallVerdict = fail          (operational veto; short-circuits)
//	ELSE IF S == fail OR B == fail
//	    → OverallVerdict = fail
//	ELSE IF B == conditional_fail
//	    → OverallVerdict = conditional_fail
//	ELSE  (S == pass AND B == pass AND O == pass)
//	    → OverallVerdict = pass
//
// Whatever that rule does not name is a fail:
//
//   - No operational verdict. Operational is always present (it is the
//     veto dimension), so its absence is a defect of the caller.
//   - An operational verdict of conditional_fail. The dimension is
//     binary.
//   - A semantic verdict of conditional_fail. The dimension has no
//     conditional band.
//   - No semantic or no behavioral verdict where operational passes.
//   - An unknown verdict on any dimension.
//
// This function is pure: no logging, no audit writes, no timestamps. Its
// caller, ValidationService.Validate, puts the events on the audit log.
func Aggregate(dims map[validation_result.Dimension]validation_result.DimensionVerdict) validation_result.Verdict {
	op, hasOp := dims[validation_result.DimensionOperational]
	if !hasOp {
		return validation_result.VerdictFail
	}
	// Operational veto — including the defensive conditional_fail
	// mapping.
	switch op.Verdict {
	case validation_result.VerdictFail, validation_result.VerdictConditionalFail:
		return validation_result.VerdictFail
	case validation_result.VerdictPass:
		// operational passed — continue
	default:
		return validation_result.VerdictFail
	}

	sem, hasSem := dims[validation_result.DimensionSemantic]
	beh, hasBeh := dims[validation_result.DimensionBehavioral]

	// After operational-pass, semantic and behavioral MUST both have been
	// evaluated. Absence means the caller skipped a dimension.
	if !hasSem || !hasBeh {
		return validation_result.VerdictFail
	}

	// Fail bias: any semantic or behavioral fail — including the
	// defensive mapping of an unexpected conditional_fail on the
	// semantic dimension — forces overall fail.
	if sem.Verdict == validation_result.VerdictFail ||
		beh.Verdict == validation_result.VerdictFail {
		return validation_result.VerdictFail
	}
	// Semantic has no conditional band; fail closed.
	if sem.Verdict == validation_result.VerdictConditionalFail {
		return validation_result.VerdictFail
	}
	// Defensive: unknown semantic verdict → fail.
	if sem.Verdict != validation_result.VerdictPass {
		return validation_result.VerdictFail
	}

	// Operational pass + semantic pass. Now behavioral drives the
	// final three-band decision.
	switch beh.Verdict {
	case validation_result.VerdictPass:
		return validation_result.VerdictPass
	case validation_result.VerdictConditionalFail:
		return validation_result.VerdictConditionalFail
	default:
		// Unknown behavioral verdict → fail.
		return validation_result.VerdictFail
	}
}
