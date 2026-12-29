// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package disclosure

// IsFinalized reports whether Finalize has been called: what the tests ask
// of the issuer and no program does.
func (s *StagedIssuer) IsFinalized() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finalized
}
