// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

// DestinationError is an error of a release or of a confirmation that
// stands on what the destination answered, or on its silence: evidence that
// does not verify, a machine the policy does not release to, a receipt that
// is not the restore of what was released, its word that the restore
// failed. An error that is no DestinationError is this authority's own — of
// its log, its keys, its configuration —, and no other destination mends it;
// or says that the destination holds a restore this authority waits out.
//
// It changes nothing of the error it carries: the category and the code are
// that error's. Under a policy that names one standby a destination that
// does not prove itself ends the failover either way. A custodian of a
// fleet goes on without the server that answered so (ADR 0044, decision 5),
// and tells the two apart by this.
type DestinationError struct {
	Err error
	// Attested says that the destination's TEE signed what the error stands
	// on: evidence that verified, of a machine the policy does not release
	// to; a receipt that verified, and is not one of what was released; its
	// word, verified, that the restore failed. Where it does not, whoever is
	// on the way may have answered: asked again, the destination may say
	// another thing.
	Attested bool
}

func (e *DestinationError) Error() string { return e.Err.Error() }
func (e *DestinationError) Unwrap() error { return e.Err }

// onItsAnswer marks err as one that stands on what came in the
// destination's name, or did not come, and onItsTEE as one that stands on
// what its TEE signed (DestinationError).
func onItsAnswer(err error) error { return &DestinationError{Err: err} }
func onItsTEE(err error) error    { return &DestinationError{Err: err, Attested: true} }
