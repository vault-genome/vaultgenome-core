// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
)

// Hearing is how this policy has the custodian me hear the others of the
// set in force for it (ADR 0042, decision 8): the policy itself, its
// threshold, how long a custodian goes unanswered before it is held lost,
// and the set — the policy's custodians, or the set a re-dealing left
// (Policy.InForce): every machine in its place, with the signing key the
// policy names for it, the endpoint it is asked at and what verifies the
// report of its TEE at the measurements the policy pins. The caller adds
// what is the custodian's own: its signing key, its TEE, its way to the
// others, its clock and its audit log, and the hearing before this one in
// its run, when there is one.
func (p Policy) Hearing(set []Custodian, me Custodian, verifiers CustodianVerifiers) (hearing.Config, error) {
	if p.Custody == nil {
		return hearing.Config{}, fmt.Errorf("failover: policy serial %d names no custodians", p.Serial)
	}
	cfg := hearing.Config{
		PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()),
		Threshold: p.Custody.Threshold, LostAfter: p.Custody.LostAfter(), Me: me.Index, Key: me.SigningKey(),
	}
	for _, m := range set {
		v, ok := verifiers[m.Index]
		if !ok {
			return hearing.Config{}, fmt.Errorf("failover: no verifier for the TEE of custodian %d", m.Index)
		}
		cfg.Members = append(cfg.Members, hearing.Member{
			Place: m.Index, ID: m.SigningKeyID, Key: m.SigningKey(), Endpoint: m.Endpoint, Verifier: v, Measurements: m.Measurements,
		})
	}
	return cfg, nil
}
