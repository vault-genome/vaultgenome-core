// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package doctrine holds the architecture's invariants as tests. Each of the
// eleven of ADR 0004 has a test of its own, TestInvariant_01 to
// TestInvariant_11. The others hold the tree to what its documents and
// scripts say of it. A test that fails blocks a merge: the gate runs them as
// sub-check 15.
//
// These are not unit tests of a package. They are assertions over the whole
// module: rules of the import graph, files that must be there, and structure
// that must hold whatever the implementation is. A test here asserts the
// property itself. One that passes by a coincidence of words proves nothing.
package doctrine
