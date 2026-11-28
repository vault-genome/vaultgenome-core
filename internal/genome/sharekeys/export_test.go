// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sharekeys

// SetWipeStep is wipeStep for the tests of the stores that destroy their
// files through WipeIn: it is called after each step of every destruction
// until the test ends.
func SetWipeStep(t interface{ Cleanup(func()) }, step func(path, step string) error) {
	wipeStep = step
	t.Cleanup(func() { wipeStep = nil })
}
