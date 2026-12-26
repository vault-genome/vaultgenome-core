// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// FleetHeld is what the fleet holds whole by a custodian's own count (ADR
// 0044, decision 8): of the chain of the turn its log has the ring in, the
// newest generation that servers in two places or more hold whole — each
// place that generation or a newer one —, the servers counted, and why
// every other server is not. A custodian keeps its shares of that
// generation, of the policy's retain_generations − 1 before it and of
// every later one; and while fewer than two places hold one, all of them.
type FleetHeld struct {
	// Turn is the turn the custodian's log has the ring in, and Primary its
	// primary; At is the custodian's clock when it counted.
	Turn    uint64
	Primary uint32
	At      time.Time
	// Whole is that generation, as the custodian's own record of the
	// primary's chain has it; nil while fewer than two places hold one.
	Whole *sentinel.SealRecord
	// Holders are the servers counted, and Not every other server with why
	// it is not; each in the order of the fleet.
	Holders []FleetHolder
	Not     []FleetNotHolder
}

// FleetHolder is a server counted: where it stands, the newest generation
// it holds whole, as the custodian's own record names it, and the
// statement that says so, as the custodian verified it — asked at its own
// clock, attested at a measurement, its report named by its digest. A
// destruction's record keeps it so.
type FleetHolder struct {
	Server         uint32    `json:"server"`
	Place          string    `json:"place"`
	Generation     uint64    `json:"generation"`
	KeyID          string    `json:"key_id"`
	BundleSHA256   string    `json:"bundle_sha256"`
	AskedAt        time.Time `json:"asked_at"`
	MeasurementHex string    `json:"measurement_hex"`
	EvidenceSHA256 string    `json:"evidence_sha256"`
}

// FleetNotHolder is a server not counted: the filter it did not pass, as a
// board names it, and why.
type FleetNotHolder struct {
	Server uint32
	Filter string
	Why    string
}

// HeldWholeBy counts what the fleet holds whole (FleetHeld) from the last
// statement of each server the custodian verified — none for a server it
// has none of — and what it holds itself, with the checks a line of its
// board holds a statement to (wholeBy, stopOf): not the turn's primary;
// its sentinel reported no compromise under this policy; a statement asked
// no longer than fresh_seconds ago by the custodian's clock, and not after
// it; the newest generation it holds whole one the custodian's own record
// of the primary's chain names, by its key and bundle; and the stop list
// does not revoke it. What a line asks beside that — how far behind the
// copy is, what the machine has, a place other than the primary's — is the
// choice's, and is not asked here: a server that stands where the primary
// stands counts, for the two places are counted among the servers that
// count. The board that counts names the turn (Board.HeldWhole).
func (p Policy) HeldWholeBy(statements map[uint32]*AskedStatement, own BoardOwn) (FleetHeld, error) {
	if !p.NamesFleet() {
		return FleetHeld{}, fmt.Errorf("failover: policy serial %d names no fleet: there is nothing a fleet holds whole to count", p.Serial)
	}
	switch _, ok := p.FleetServer(own.Primary); {
	case !ok:
		return FleetHeld{}, fmt.Errorf("failover: policy serial %d names no fleet server of index %d: it is the primary of no turn", p.Serial, own.Primary)
	case own.Now.IsZero() || own.Record == nil || own.Stop == nil || own.Compromised == nil:
		return FleetHeld{}, errors.New("failover: what the fleet holds whole is counted by the custodian's clock, its own records of the generations, its stop list and its log")
	}
	digest := hex.EncodeToString(p.Digest())
	for server, asked := range statements {
		if _, ok := p.FleetServer(server); !ok {
			return FleetHeld{}, fmt.Errorf("failover: a statement is given for fleet server %d, which policy serial %d does not name", server, p.Serial)
		}
		if asked != nil && (asked.Statement.Server != server || asked.Statement.PolicySerial != p.Serial || asked.Statement.PolicySHA256 != digest) {
			return FleetHeld{}, fmt.Errorf("failover: the statement given for fleet server %d under policy serial %d is of server %d under serial %d", server, p.Serial, asked.Statement.Server, asked.Statement.PolicySerial)
		}
	}
	held := FleetHeld{Primary: own.Primary, At: own.Now}
	reach := map[string]uint64{} // the newest generation held whole in each place
	for _, s := range p.Fleet.Servers {
		asked := statements[s.Index]
		rec, filter, why := p.wholeBy(s.Index, asked, own)
		if filter == "" {
			filter, why = stopOf(s, asked, own)
		}
		if filter != "" {
			held.Not = append(held.Not, FleetNotHolder{Server: s.Index, Filter: filter, Why: why})
			continue
		}
		held.Holders = append(held.Holders, FleetHolder{Server: s.Index, Place: s.Place, Generation: rec.Generation, KeyID: rec.KeyID,
			BundleSHA256: rec.BundleSHA256, AskedAt: asked.AskedAt, MeasurementHex: hex.EncodeToString(asked.Measurement),
			EvidenceSHA256: asked.Statement.EvidenceSHA256()})
		if g, ok := reach[s.Place]; !ok || rec.Generation > g {
			reach[s.Place] = rec.Generation
		}
	}
	if len(reach) < 2 {
		return held, nil
	}
	// The second place from the top: the newest generation that two places
	// hold whole, or newer — a place lost leaves one that does.
	newest := slices.Sorted(maps.Values(reach))
	rec, _ := own.Record(newest[len(newest)-2])
	held.Whole = &rec
	return held, nil
}

// HeldWhole counts what the fleet holds whole by this custodian's own
// checks (Policy.HeldWholeBy): the last statement of each server it
// verified, held to what it holds itself as View holds them (counted).
func (b *Board) HeldWhole() (FleetHeld, error) {
	events, err := b.events()
	if err != nil {
		return FleetHeld{}, err
	}
	own, turn, kept, err := b.counted(events)
	if err != nil {
		return FleetHeld{}, err
	}
	statements := make(map[uint32]*AskedStatement, len(kept))
	for server, k := range kept {
		statements[server] = k.last
	}
	held, err := b.p.HeldWholeBy(statements, own)
	if err != nil {
		return FleetHeld{}, err
	}
	held.Turn = turn
	return held, nil
}
