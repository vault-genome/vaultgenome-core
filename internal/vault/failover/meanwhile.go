// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

// Meanwhile is what a machine does while it waits for the others: for what
// a round of a re-dealing asked of them (Replacements.Round), for the
// lineage of its set (Replacements.Learn), for the copies of the chains
// its dealers keep (ChainCopy.TakeFrom). It runs in the goroutine that
// called what waits, and is given what is closed once the wait is over; it
// returns then, and what waited goes on only once the wait is over,
// whenever Meanwhile returns. What waits reads nothing of the machine's
// keepers and writes nothing they read, and their passes take nothing it
// holds: the caller may take those passes meanwhile, and a round that
// waits long for a member holds back nothing of theirs — the shares they
// take, and the custodian's word, which is renewed between two passes for
// no longer than the policy holds a silent custodian there (Keeper.Renew).
// A nil Meanwhile does nothing.
type Meanwhile func(over <-chan struct{})

// Wait runs wait, and m beside it in this goroutine until wait is over;
// it returns once both have.
func (m Meanwhile) Wait(wait func()) {
	if m == nil {
		wait()
		return
	}
	over := make(chan struct{})
	go func() {
		defer close(over)
		wait()
	}()
	m(over)
	<-over
}
