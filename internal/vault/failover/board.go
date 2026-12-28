// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Each custodian keeps a board (ADR 0044, decision 4): for every server of
// the fleet the last statement of the server it verified, when it asked and
// how long the answer took. From them it counts, for each server, the
// filters — a server that fails one has the score 0, and the board names
// the filter — and the score of a server that passes, 1 to 100. A server's
// statement is the server's; what it is held to here is the custodian's
// own: its clock, its own records of the generations, its copy of the
// operator's stop list, its own log.

// The filters, as a board names the one a server did not pass.
const (
	// FilterPrimary: the server is the primary of the turn, which a move
	// leaves. FilterCompromised: the server's sentinel reported a
	// compromise in the ring, under this policy or one before it, or the
	// custodian holds a report of it that it cannot read, or cannot hold to
	// its chip yet.
	FilterPrimary     = "primary"
	FilterCompromised = "compromised"
	// FilterStatement: the custodian holds no statement of the server it
	// verified, or none fresh enough.
	FilterStatement = "statement"
	// FilterCopy: the newest generation the server holds whole is not one
	// the custodian's own records show, or was sealed too long before the
	// newest the custodian holds.
	FilterCopy = "copy"
	// FilterResources: the server's machine has less than the rule asks.
	FilterResources = "resources"
	// FilterPlace: the server stands where the primary of the turn does.
	FilterPlace = "place"
	// FilterStop: the operator's stop list stops everything or revokes
	// the server, or the custodian could not read it.
	FilterStop = "stop"
	// FilterMove: a move of the ring went to the server and came to nothing
	// there by its doing, less than a decision's life ago.
	FilterMove = "move"
)

// BoardOwn is what a custodian knows by itself when it counts a line of
// its board: nothing in it is a fleet server's word.
type BoardOwn struct {
	// Now is the custodian's clock.
	Now time.Time
	// Primary is the primary of the turn the custodian's log has the ring
	// in, by its index.
	Primary uint32
	// Newest is the newest generation in the custodian's own copy of that
	// primary's outbox, as its record there has it; nil when the custodian
	// holds none. Record gives the custodian's own record of a generation
	// of that chain; false for one it holds no record of.
	Newest *sentinel.SealRecord
	Record func(generation uint64) (sentinel.SealRecord, bool)
	// Stop reads the operator's stop list as this custodian reads it.
	Stop StopList
	// Compromised says why a server is held for one whose sentinel reported a
	// compromise: it did, by the custodian's own log or its copy of a chain of
	// the ring; or a report is in that copy of which the custodian cannot tell
	// yet. Empty for every other.
	Compromised func(server uint32) string
	// CameToNothing says, by the custodian's own log, what a move that went
	// to the server less than a decision's life ago came to there, where it
	// came to nothing by the server's doing (cameToNothing); empty for a
	// server none did on.
	CameToNothing func(server uint32) string
	// SealedOn is the processor model of the machine the newest generation
	// was sealed on, as the statement of the turn's primary names it;
	// empty when the custodian does not know it.
	SealedOn string
}

// ScoreParts are what the four parts of a score came to, in thousandths of
// a point: how fresh the server's copy is, how long its answer took, what
// its machine has above what is asked, and whether its processor is the
// one the newest generation was sealed on.
type ScoreParts struct {
	Copy      int
	Answer    int
	Headroom  int
	Processor int
}

// BoardLine is one fleet server on a custodian's board.
type BoardLine struct {
	Server uint32
	// Score is 0 for a server that did not pass a filter, and 1 to 100
	// for one that passed them all.
	Score int
	// Failed names the first filter the server did not pass, and Why says
	// the fact it stood on; both empty for a server that passed.
	Failed string
	Why    string
	// Parts are the parts of the score of a server that passed.
	Parts ScoreParts
	// What the line stands on, for the record of a decision made by it:
	// when the custodian asked for the statement and how long the answer
	// took, the report the statement came under, and the generation the
	// server holds whole with how long before the custodian's newest it
	// was sealed, by the custodian's own records. Zero where the line did
	// not come to them.
	AskedAt        time.Time
	Took           time.Duration
	EvidenceSHA256 string
	Whole          *uint64
	Lag            time.Duration
}

// BoardLine counts the line of one fleet server on a custodian's board:
// from the last statement of the server the custodian verified — nil when
// it has none — and from what the custodian knows by itself.
//
// Who the server is comes first: the primary of the turn is not where its
// own move goes, and a server whose sentinel reported a compromise under
// this policy takes no move, whatever either says of itself. Then the
// statement and what it says, in the decision's order: that there is one
// and it is fresh; that the copy is not far behind; that the machine has
// what the rule asks; that the place is another than the primary's; that
// the stop list does not revoke it; and that no move came to nothing on it
// a short while ago — last, so that a line names what is wrong with the
// server now, where that is known, before what it failed at.
func (p Policy) BoardLine(server uint32, asked *AskedStatement, own BoardOwn) (BoardLine, error) {
	if !p.NamesFleet() {
		return BoardLine{}, fmt.Errorf("failover: policy serial %d names no fleet: there is no board to keep", p.Serial)
	}
	entry, ok := p.FleetServer(server)
	if !ok {
		return BoardLine{}, fmt.Errorf("failover: policy serial %d names no fleet server of index %d", p.Serial, server)
	}
	primary, ok := p.FleetServer(own.Primary)
	switch {
	case !ok:
		return BoardLine{}, fmt.Errorf("failover: policy serial %d names no fleet server of index %d: it is the primary of no turn", p.Serial, own.Primary)
	case own.Now.IsZero() || own.Record == nil || own.Stop == nil || own.Compromised == nil || own.CameToNothing == nil:
		return BoardLine{}, errors.New("failover: a line of a board is counted by the custodian's clock, its own records of the generations, its stop list and its log")
	case asked != nil && (asked.Statement.Server != server || asked.Statement.PolicySerial != p.Serial || asked.Statement.PolicySHA256 != hex.EncodeToString(p.Digest())):
		return BoardLine{}, fmt.Errorf("failover: the statement given for fleet server %d under policy serial %d is of server %d under serial %d", server, p.Serial, asked.Statement.Server, asked.Statement.PolicySerial)
	}
	rule := p.Fleet.Rule
	line := BoardLine{Server: server}
	failed := func(filter, why string) (BoardLine, error) {
		line.Failed, line.Why = filter, why
		return line, nil
	}
	rec, filter, why := p.wholeBy(server, asked, own)
	if asked != nil && filter != FilterPrimary && filter != FilterCompromised {
		// Its statement was looked at: the line says when it was asked, how
		// long the answer took and which report it is — and, once it is
		// fresh, the generation it names whole.
		s := asked.Statement
		line.AskedAt, line.Took, line.EvidenceSHA256 = asked.AskedAt, asked.Took, s.EvidenceSHA256()
		if s.Whole != nil && filter != FilterStatement {
			whole := s.Whole.Generation
			line.Whole = &whole
		}
	}
	if filter != "" {
		return failed(filter, why)
	}
	s := asked.Statement
	// A sentinel whose clock went back between two seals dated the newer
	// generation before the older: the older is not ahead of the newest.
	line.Lag = max(own.Newest.SealedAt.Sub(rec.SealedAt), 0)
	if line.Lag > rule.Lag() {
		return failed(FilterCopy, fmt.Sprintf("generation %d, the newest it holds whole, was sealed %s before the newest this custodian holds, generation %d; at most %s",
			rec.Generation, line.Lag.Round(time.Millisecond), own.Newest.Generation, rule.Lag()))
	}

	// What the machine has now, against what the rule asks.
	asks := rule.asked()
	has := [4]uint64{}
	if len(asks) > 0 {
		m := s.Machine
		if m == nil {
			return failed(FilterResources, "its statement says nothing of its machine, and the rule asks what a server must have")
		}
		has = [4]uint64{
			resourceProcessors: uint64(m.Processors), resourceMemory: m.MemoryFreeBytes,
			resourceRoom: m.RoomFreeBytes, resourceAccelerators: uint64(len(m.Accelerators)),
		}
		for _, a := range asks {
			if has[a.what] < a.least {
				return failed(FilterResources, fmt.Sprintf("%s: it has %d, and the rule asks %d", resourceNames[a.what], has[a.what], a.least))
			}
		}
	}
	if entry.Place == primary.Place {
		return failed(FilterPlace, fmt.Sprintf("it stands in %q, where the primary of the turn stands", entry.Place))
	}
	if filter, why := stopOf(entry, asked, own); filter != "" {
		return failed(filter, why)
	}
	if why := own.CameToNothing(server); why != "" {
		return failed(FilterMove, why)
	}

	// The score, in thousandths of a point. The weights add to 100 and no
	// part comes to more than its weight, so the sum is at most 100.
	w := rule.Weight()
	line.Parts.Copy = share(w.Copy, uint64(rule.Lag()-line.Lag), uint64(rule.Lag()))
	// An answer the custodian's clock could not time — it went back while
	// the answer came — counts for nothing, as one that took the whole
	// bound does.
	if took := asked.Took; took >= 0 && took < rule.Fresh() {
		line.Parts.Answer = share(w.Answer, uint64(rule.Fresh()-took), uint64(rule.Fresh()))
	}
	line.Parts.Headroom = w.Headroom * thousandths
	if len(asks) > 0 {
		sum := 0
		for _, a := range asks {
			// Above what is asked: nothing at just that, the whole at
			// twice that and more.
			sum += share(w.Headroom, min(has[a.what]-a.least, a.least), a.least)
		}
		line.Parts.Headroom = sum / len(asks)
	}
	if m := s.Machine; own.SealedOn != "" && m != nil && m.ProcessorModel == own.SealedOn {
		line.Parts.Processor = w.Processor * thousandths
	}
	total := line.Parts.Copy + line.Parts.Answer + line.Parts.Headroom + line.Parts.Processor
	line.Score = max((total+thousandths/2)/thousandths, 1)
	return line, nil
}

// wholeBy holds the last statement a custodian verified of a fleet server —
// nil when it has none — to who the server is and to what the custodian
// holds itself, as a line of its board and its count of what the fleet
// holds whole both do: not the turn's primary, and its sentinel reported
// no compromise in the ring; a statement asked no longer than
// fresh_seconds ago by the custodian's clock, and not after it; the newest
// generation it holds whole one the custodian's own record of the
// primary's chain names, by its key and bundle. It returns that record —
// the time of sealing is the record's, not the server's —, or the filter
// the server did not pass and why.
func (p Policy) wholeBy(server uint32, asked *AskedStatement, own BoardOwn) (sentinel.SealRecord, string, string) {
	fresh, compromised := p.Fleet.Rule.Fresh(), own.Compromised(server)
	switch {
	case server == own.Primary:
		return sentinel.SealRecord{}, FilterPrimary, "it is the primary of the turn"
	case compromised != "":
		return sentinel.SealRecord{}, FilterCompromised, compromised
	case asked == nil:
		return sentinel.SealRecord{}, FilterStatement, "no statement of it was verified"
	}
	switch age := own.Now.Sub(asked.AskedAt); {
	case age < 0:
		return sentinel.SealRecord{}, FilterStatement, fmt.Sprintf("its statement was asked for %s after this custodian's clock", -age)
	case age > fresh:
		return sentinel.SealRecord{}, FilterStatement, fmt.Sprintf("its statement was asked for %s ago; at most %s", age.Round(time.Millisecond), fresh)
	}
	// The copy, held to the custodian's own record of the generation the
	// server names: the time of sealing is that record's, not the server's.
	w := asked.Statement.Whole
	switch {
	case w == nil:
		return sentinel.SealRecord{}, FilterCopy, "it holds no generation whole"
	case own.Newest == nil:
		return sentinel.SealRecord{}, FilterCopy, "this custodian holds no record of a generation to hold its copy to"
	}
	rec, ok := own.Record(w.Generation)
	switch {
	case !ok:
		return sentinel.SealRecord{}, FilterCopy, fmt.Sprintf("it names generation %d whole, of which this custodian holds no record", w.Generation)
	case rec.Generation != w.Generation || rec.KeyID != w.KeyID || rec.BundleSHA256 != w.BundleSHA256:
		return sentinel.SealRecord{}, FilterCopy, fmt.Sprintf("it names generation %d whole by a key or a bundle this custodian's record of that generation does not name", w.Generation)
	}
	return rec, "", ""
}

// stopOf holds a fleet server to the operator's stop list as a custodian
// reads it now: a list it cannot read passes no server, and one that stops
// everything, or revokes the server's kind at the measurement its
// statement was attested at, revokes it. It returns the filter and why;
// nothing for a server the list leaves.
func stopOf(entry FleetServer, asked *AskedStatement, own BoardOwn) (string, string) {
	stopped, why, _, err := own.Stop.Denies(tee.Provider(entry.Kind), asked.Measurement)
	switch {
	case err != nil:
		return FilterStop, brief("this custodian could not read the operator's stop list: " + shared_errors.ForPeer(err))
	case stopped:
		return FilterStop, brief("the operator's stop list: " + why)
	}
	return "", ""
}

// thousandths is how many parts a point of a score is counted in.
const thousandths = 1000

// share is weight points of a score, in thousandths, by the part of whole
// that part is: weight × 1000 × part / whole, rounded down, and counted in
// 128 bits so that no number of bytes overflows it. part is no more than
// whole, and whole is not zero.
func share(weight int, part, whole uint64) int {
	hi, lo := bits.Mul64(part, uint64(weight)*thousandths)
	q, _ := bits.Div64(hi, lo, whole)
	return int(q)
}

// The resources a rule may ask of a server's machine, in the order a line
// says them.
const (
	resourceProcessors = iota
	resourceMemory
	resourceRoom
	resourceAccelerators
)

var resourceNames = [4]string{
	resourceProcessors:   "processors",
	resourceMemory:       "bytes of memory a program could have now",
	resourceRoom:         "bytes of room free for bundles",
	resourceAccelerators: "accelerators",
}

// leastOf is one thing a rule asks of a server's machine, and how much of
// it at the least.
type leastOf struct {
	what  int
	least uint64
}

// asked is what the rule asks of a server's machine: each resource it
// names a least amount of. None, for a rule that asks nothing.
func (r Rule) asked() []leastOf {
	res := r.Resources
	if res == nil {
		return nil
	}
	var out []leastOf
	for what, least := range [4]int64{
		resourceProcessors: res.MinProcessors, resourceMemory: res.MinMemoryBytes,
		resourceRoom: res.MinBundleRoomBytes, resourceAccelerators: res.MinAccelerators,
	} {
		if least > 0 {
			out = append(out, leastOf{what: what, least: uint64(least)})
		}
	}
	return out
}
