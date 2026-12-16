// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// StopList reads the operator's stop list as it stands now (ADR 0010):
// verified under the operator's key, and refused when it is older than a
// list already read. A custodian reads it anew each time it asks, so a
// stop the operator issues while the custodian runs counts. The zero list,
// which stops nothing, stands for one the operator has not given.
type StopList func() (revocation.List, error)

// Denies reads the list as it stands and says whether it stops everything,
// or refuses a server of that kind at that measurement, and why; with the
// list it read. A list that cannot be read is an error, and never "no
// stop".
func (read StopList) Denies(kind tee.Provider, measurement []byte) (bool, string, revocation.List, error) {
	list, err := read()
	if err != nil {
		return false, "", revocation.List{}, err
	}
	stopped, why := list.Denies(kind, measurement)
	return stopped, why, list, nil
}
