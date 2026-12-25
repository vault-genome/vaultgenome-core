// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"fmt"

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

// ringStop is what the operator's stop list a custodian of a ring holds
// says of the ring (Executor.stopFor).
type ringStop struct {
	stops bool            // it stops everything, or revokes the turn's primary
	why   string          // how, as a person reads it
	list  revocation.List // the list, as the custodian holds it
}

// stopFor reads the operator's stop list (Config.Stop) and says whether it
// is in force for the ring (ringStopIn): while it holds the custodian
// decides no move, releases nothing and confirms no restore (ADR 0045,
// decision 7). A list that cannot be read is an error: nothing is done on
// what is not known.
func (e *Executor) stopFor(measurement []byte) (ringStop, error) {
	list, err := e.cfg.Stop()
	if err != nil {
		return ringStop{}, fmt.Errorf("failover: custodian %d: the operator's stop list: %w", e.me.Index, err)
	}
	return ringStopIn(e.cfg.Policy, list, e.ring.Primary, e.ring.Turn, measurement)
}

// ringStopIn says whether list, the operator's stop list as a custodian
// read it, is in force for a ring whose turn's primary is fleet server
// primary (ADR 0045, decision 3): whether it stops everything, or revokes
// measurement — what the record of that primary attests — on that
// server's kind of TEE. That is what stops the primary's sentinel. The
// executor and the keeper hold the ring to this one rule.
func ringStopIn(p Policy, list revocation.List, primary uint32, turn uint64, measurement []byte) (ringStop, error) {
	s, ok := p.FleetServer(primary)
	if !ok {
		return ringStop{}, fmt.Errorf("failover: policy serial %d names no fleet server of index %d, the primary of turn %d", p.Serial, primary, turn)
	}
	if stops, _ := list.Denies(tee.Provider(s.Kind), measurement); !stops {
		return ringStop{list: list}, nil
	}
	why := "it stops everything"
	if !list.StopAll {
		why = fmt.Sprintf("it revokes the measurement fleet server %d attests, the primary of turn %d", primary, turn)
	}
	return ringStop{stops: true, why: why + reasonOf(list), list: list}, nil
}

// withdrawn says why the operator's stop list lets the move of a turn not go
// on at the fleet server it goes to: the list revokes what that server's TEE
// attested, when a share was released to it or when it restored. Such a list
// is not in force for the ring — its primary is another server —, and the
// turn is still to be moved: to a server the list does not revoke. Empty
// where it does not.
func withdrawn(list revocation.List, server uint32, turn uint64, in RestoredIn) string {
	if denied, _ := list.Denies(in.Kind, in.Measurement); !denied {
		return ""
	}
	return fmt.Sprintf("it revokes the measurement fleet server %d attests, which the move of turn %d goes to", server, turn) + reasonOf(list)
}

// reasonOf is the reason the operator gave for a list, as it follows what
// the list does; empty where none was given.
func reasonOf(list revocation.List) string {
	if list.Reason == "" {
		return ""
	}
	return ": " + list.Reason
}
