// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"fmt"
	"sort"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// Registry holds a Verifier for each family of TEE whose Evidence its owner
// accepts. A release authority checks the destinations of a restore with one;
// a custodian checks the standby, the primary and the other custodians. Both
// build it from the operator's registry file (LoadRegistrySpecs).
//
// A Registry does not change once it is built, so any number of goroutines may
// use it.
type Registry struct {
	verifiers map[Provider]Verifier
}

// RegistrySpec is one entry of a Registry: a family, and what its Verifier is
// built from.
type RegistrySpec struct {
	Provider Provider
	Spec     VerifierSpec
}

// NewRegistry builds the Verifier of each entry with BuildVerifier. It refuses
// with a Structural error an entry without a family, an entry whose two
// Providers differ, a Verifier that cannot be built, and a family given twice:
// one verifier must not silently take another's place.
func NewRegistry(specs []RegistrySpec) (*Registry, error) {
	verifiers := make(map[Provider]Verifier, len(specs))
	for _, rs := range specs {
		if rs.Provider == "" {
			return nil, shared_errors.Structural(
				shared_errors.CodeRequiredFieldMissing,
				"tee.NewRegistry: RegistrySpec.Provider is empty",
				nil,
			)
		}
		if _, dup := verifiers[rs.Provider]; dup {
			return nil, shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("tee.NewRegistry: duplicate provider %q in registry spec", rs.Provider),
				nil,
			)
		}
		// The verifier is looked up by rs.Provider and built for
		// rs.Spec.Provider. If the two differed, one family's evidence
		// would go to another family's verifier.
		if rs.Spec.Provider != rs.Provider {
			return nil, shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf(
					"tee.NewRegistry: RegistrySpec.Provider %q does not match VerifierSpec.Provider %q",
					rs.Provider, rs.Spec.Provider,
				),
				nil,
			)
		}
		v, err := BuildVerifier(rs.Spec)
		if err != nil {
			return nil, shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("tee.NewRegistry: BuildVerifier failed for provider %q", rs.Provider),
				err,
			)
		}
		verifiers[rs.Provider] = v
	}
	return &Registry{verifiers: verifiers}, nil
}

// Resolve returns the Verifier of family p. A family that is not registered is
// refused with a Structural error that names the ones that are.
func (r *Registry) Resolve(p Provider) (Verifier, error) {
	if r == nil || r.verifiers == nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"tee.Registry.Resolve: registry is nil",
			nil,
		)
	}
	v, ok := r.verifiers[p]
	if !ok {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("tee.Registry.Resolve: provider %q not registered (available: %v)", p, r.providersUnsorted()),
			nil,
		)
	}
	return v, nil
}

// Providers returns the registered families in alphabetical order.
func (r *Registry) Providers() []Provider {
	if r == nil || r.verifiers == nil {
		return nil
	}
	out := r.providersUnsorted()
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Has reports whether the given Provider is registered.
func (r *Registry) Has(p Provider) bool {
	if r == nil || r.verifiers == nil {
		return false
	}
	_, ok := r.verifiers[p]
	return ok
}

// Len reports the number of providers registered.
func (r *Registry) Len() int {
	if r == nil || r.verifiers == nil {
		return 0
	}
	return len(r.verifiers)
}

func (r *Registry) providersUnsorted() []Provider {
	out := make([]Provider, 0, len(r.verifiers))
	for p := range r.verifiers {
		out = append(out, p)
	}
	return out
}
