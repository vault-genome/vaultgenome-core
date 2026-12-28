// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	hostmachine "github.com/vault-genome/vaultgenome-core/internal/shared/machine"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// boardRig is a custodian that counts its board: a fleet of four servers —
// the primary in cloud-1, two in places of their own, and a fourth in the
// primary's place —, the custodian's own records of six generations, its
// stop list and its log, and the statement of a server as it verified it.
type boardRig struct {
	t      *testing.T
	pol    Policy
	now    time.Time
	chain  []sentinel.SealRecord
	stop   revocation.List
	fallen map[uint32]bool
	undone map[uint32]string // what a move came to on a server
}

const sealedOn = "AMD EPYC 7B13"

// newBoardRig is the rig under a rule, or under the rule a policy has when
// it names none.
func newBoardRig(t *testing.T, rule func(*Rule)) *boardRig {
	t.Helper()
	p := v5Policy(t)
	p.Fleet.Servers = append(p.Fleet.Servers, fleetServer(t, 4, "d", "cloud-1"))
	if rule != nil {
		rule(&p.Fleet.Rule)
	}
	_, op := operatorKey(t)
	signed, err := Sign(p, op)
	must(t, err)
	r := &boardRig{t: t, pol: signed, now: t0.Add(time.Hour), fallen: map[uint32]bool{}, undone: map[uint32]string{}}
	// Six generations, the newest ten seconds old: sealed 300, 200, 130,
	// 30, 11.5 and 10 seconds ago.
	for g, ago := range []time.Duration{300 * time.Second, 200 * time.Second, 130 * time.Second, 30 * time.Second, 11500 * time.Millisecond, 10 * time.Second} {
		r.chain = append(r.chain, sentinel.SealRecord{Generation: uint64(g), KeyID: genomeKey(uint64(g)), BundleSHA256: strings.Repeat(string(rune('a'+g)), 64), SealedAt: r.now.Add(-ago)})
	}
	return r
}

func genomeKey(g uint64) string {
	return "genome-aaaaaaaaaaaa-g" + string(rune('0'+g)) + "-bbbbbbbbbbbb"
}

// reportedBy is what a custodian says of the sentinel of one server that
// reported a compromise, and of no other.
func reportedBy(server uint32) func(uint32) string {
	return func(of uint32) string {
		if of != server {
			return ""
		}
		return fmt.Sprintf("server %d: its sentinel reported", of)
	}
}

// own is what the custodian knows by itself.
func (r *boardRig) own() BoardOwn {
	newest := r.chain[len(r.chain)-1]
	return BoardOwn{Now: r.now, Primary: 1, Newest: &newest, SealedOn: sealedOn,
		Record: func(g uint64) (sentinel.SealRecord, bool) {
			if g >= uint64(len(r.chain)) {
				return sentinel.SealRecord{}, false
			}
			return r.chain[g], true
		},
		Stop: func() (revocation.List, error) { return r.stop, nil },
		Compromised: func(server uint32) string {
			if r.fallen[server] {
				return "its sentinel reported a compromise"
			}
			return ""
		},
		CameToNothing: func(server uint32) string { return r.undone[server] }}
}

// says is the statement of a server as the custodian verified it five
// seconds ago, the answer in hand at once: it holds generation g whole,
// and its machine has eight processors of the model the newest generation
// was sealed on, 24 GiB a program could have, 400 GiB of room and one
// accelerator.
func (r *boardRig) says(server uint32, g uint64) *AskedStatement {
	rec := r.chain[g]
	return &AskedStatement{
		Statement: sentinel.Statement{
			PolicySerial: r.pol.Serial, PolicySHA256: hex.EncodeToString(r.pol.Digest()), Server: server,
			// The server's own word on when it was sealed is not what counts.
			Whole: &sentinel.HeldWhole{Generation: g, KeyID: rec.KeyID, BundleSHA256: rec.BundleSHA256, SealedAt: r.now},
			Machine: &hostmachine.Resources{Processors: 8, ProcessorModel: sealedOn, MemoryBytes: 32 << 30, MemoryFreeBytes: 24 << 30, RoomBytes: 500 << 30, RoomFreeBytes: 400 << 30,
				Accelerators: []hostmachine.Accelerator{{Address: "0000:00:05.0", Class: "030200", Vendor: "bbbb", Device: "0003"}}},
			Attestation: &sentinel.Attestation{Kind: string(tee.ProviderSimulated), Evidence: []byte("the server's report")},
		},
		Measurement: tee.Measurement("the measurement the report attested"),
		AskedAt:     r.now.Add(-5 * time.Second),
	}
}

func (r *boardRig) line(server uint32, asked *AskedStatement, edit ...func(*BoardOwn)) BoardLine {
	r.t.Helper()
	own := r.own()
	for _, e := range edit {
		e(&own)
	}
	line, err := r.pol.BoardLine(server, asked, own)
	must(r.t, err)
	return line
}

// A server that passes every filter is scored, 1 to 100, in four parts by
// the rule's weights: how fresh its copy is by the custodian's own records,
// how long its answer took, what its machine has above what the rule asks,
// and whether its processor is the one the newest generation was sealed on.
func TestBoardLine_TheScoreOfAServerThatPasses(t *testing.T) {
	r := newBoardRig(t, nil)
	full := r.line(2, r.says(2, 5))
	sum := sha256.Sum256([]byte("the server's report"))
	if full.Score != 100 || full.Failed != "" || full.Why != "" || full.Parts != (ScoreParts{40000, 20000, 20000, 20000}) ||
		full.Server != 2 || !full.AskedAt.Equal(r.now.Add(-5*time.Second)) || full.Took != 0 || full.EvidenceSHA256 != hex.EncodeToString(sum[:]) ||
		full.Whole == nil || *full.Whole != 5 || full.Lag != 0 {
		t.Fatalf("a server with the newest copy, an answer at once and the same processor: %+v", full)
	}
	asked := Resources{MinProcessors: 4, MinMemoryBytes: 8 << 30, MinBundleRoomBytes: 100 << 30, MinAccelerators: 1}
	asking := newBoardRig(t, func(rule *Rule) { rule.Resources = &asked })
	onlyTheProcessor := newBoardRig(t, func(rule *Rule) { rule.Weights = &Weights{Processor: 100} })
	huge := newBoardRig(t, func(rule *Rule) { rule.Resources = &Resources{MinMemoryBytes: 1 << 62} })
	for name, tc := range map[string]struct {
		rig   *boardRig
		g     uint64
		edit  func(*AskedStatement)
		own   func(*BoardOwn)
		parts ScoreParts
		score int
		lag   time.Duration
	}{
		"a copy 1.5 s behind: half a point up":  {r, 4, nil, nil, ScoreParts{39500, 20000, 20000, 20000}, 100, 1500 * time.Millisecond},
		"a copy 20 s behind":                    {r, 3, nil, nil, ScoreParts{33333, 20000, 20000, 20000}, 93, 20 * time.Second},
		"a copy as far behind as the rule lets": {r, 2, nil, nil, ScoreParts{0, 20000, 20000, 20000}, 60, 120 * time.Second},
		"an answer that took half the bound":    {r, 5, func(a *AskedStatement) { a.Took = 30 * time.Second }, nil, ScoreParts{40000, 10000, 20000, 20000}, 90, 0},
		"an answer that took 100 ms":            {r, 5, func(a *AskedStatement) { a.Took = 100 * time.Millisecond }, nil, ScoreParts{40000, 19966, 20000, 20000}, 100, 0},
		"an answer that took the whole bound": {r, 5, func(a *AskedStatement) { a.AskedAt, a.Took = r.now.Add(-60*time.Second), 60*time.Second }, nil,
			ScoreParts{40000, 0, 20000, 20000}, 80, 0},
		"an answer that took longer than the bound": {r, 5, func(a *AskedStatement) { a.Took = 61 * time.Second }, nil, ScoreParts{40000, 0, 20000, 20000}, 80, 0},
		// The custodian's clock went back while the answer came.
		"an answer the clock could not time":        {r, 5, func(a *AskedStatement) { a.Took = -time.Millisecond }, nil, ScoreParts{40000, 0, 20000, 20000}, 80, 0},
		"another processor":                         {r, 5, func(a *AskedStatement) { a.Statement.Machine.ProcessorModel = "Intel(R) Xeon(R) Platinum 8481C" }, nil, ScoreParts{40000, 20000, 20000, 0}, 80, 0},
		"a processor that names no model":           {r, 5, func(a *AskedStatement) { a.Statement.Machine.ProcessorModel = "" }, func(o *BoardOwn) { o.SealedOn = "" }, ScoreParts{40000, 20000, 20000, 0}, 80, 0},
		"the processor it was sealed on not known":  {r, 5, nil, func(o *BoardOwn) { o.SealedOn = "" }, ScoreParts{40000, 20000, 20000, 0}, 80, 0},
		"no word of the machine, and nothing asked": {r, 5, func(a *AskedStatement) { a.Statement.Machine = nil }, nil, ScoreParts{40000, 20000, 20000, 0}, 80, 0},
		// Asked: 4 processors, 8 GiB, 100 GiB, one accelerator. It has 8, 24,
		// 400 and one: twice and more of three, and just the one accelerator.
		"three of four twice what is asked": {asking, 5, nil, nil, ScoreParts{40000, 20000, 15000, 20000}, 95, 0},
		"just what is asked": {asking, 5, func(a *AskedStatement) {
			m := a.Statement.Machine
			m.Processors, m.MemoryFreeBytes, m.RoomFreeBytes = 4, 8<<30, 100<<30
		}, nil, ScoreParts{40000, 20000, 0, 20000}, 80, 0},
		"half as much again of one": {asking, 5, func(a *AskedStatement) {
			m := a.Statement.Machine
			m.Processors, m.MemoryFreeBytes, m.RoomFreeBytes = 6, 8<<30, 100<<30
		}, nil, ScoreParts{40000, 20000, 2500, 20000}, 83, 0},
		"twice of everything": {asking, 5, func(a *AskedStatement) {
			a.Statement.Machine.Accelerators = append(a.Statement.Machine.Accelerators, hostmachine.Accelerator{Address: "0000:00:06.0", Class: "030200", Vendor: "bbbb", Device: "0003"})
		}, nil, ScoreParts{40000, 20000, 20000, 20000}, 100, 0},
		"all the weight on a processor it has not": {onlyTheProcessor, 5, func(a *AskedStatement) { a.Statement.Machine.ProcessorModel = "another" }, nil, ScoreParts{}, 1, 0},
		"all the weight on the processor it has":   {onlyTheProcessor, 5, nil, nil, ScoreParts{Processor: 100000}, 100, 0},
		"more bytes than a product of 64 bits holds": {huge, 5, func(a *AskedStatement) {
			a.Statement.Machine.MemoryBytes, a.Statement.Machine.MemoryFreeBytes = 1<<63+1<<62, 1<<63+1<<61
		}, nil,
			ScoreParts{40000, 20000, 20000, 20000}, 100, 0},
	} {
		asked := tc.rig.says(2, tc.g)
		if tc.edit != nil {
			tc.edit(asked)
		}
		edits := []func(*BoardOwn){}
		if tc.own != nil {
			edits = append(edits, tc.own)
		}
		got := tc.rig.line(2, asked, edits...)
		if got.Failed != "" || got.Parts != tc.parts || got.Score != tc.score || got.Lag != tc.lag {
			t.Errorf("%s: %+v; want the parts %+v, the score %d, the lag %s", name, got, tc.parts, tc.score, tc.lag)
		}
		// The line says when the statement was asked for and how long the
		// answer took, as the asker had them.
		if !got.AskedAt.Equal(asked.AskedAt) || got.Took != asked.Took {
			t.Errorf("%s: the line says it was asked at %s and took %s; the asker, at %s and %s", name, got.AskedAt, got.Took, asked.AskedAt, asked.Took)
		}
	}
	// A sentinel whose clock went back between two seals dated the newest
	// generation before the one before it: the older is not ahead.
	back := newBoardRig(t, nil)
	back.chain[5].SealedAt = back.chain[4].SealedAt.Add(-time.Minute)
	if got := back.line(2, back.says(2, 4)); got.Failed != "" || got.Lag != 0 || got.Parts.Copy != 40000 {
		t.Errorf("a generation dated after the newest: %+v", got)
	}
}

// A server that fails a filter has the score 0, and the line names the
// filter and the fact: who it is first — the primary of the turn, or a
// server whose sentinel reported a compromise —, then its statement, its
// copy, its machine, its place and the operator's stop list, in that
// order.
func TestBoardLine_TheFilterAServerDidNotPass(t *testing.T) {
	r := newBoardRig(t, nil)
	asked := Resources{MinProcessors: 4, MinMemoryBytes: 8 << 30, MinBundleRoomBytes: 100 << 30, MinAccelerators: 1}
	asking := newBoardRig(t, func(rule *Rule) { rule.Resources = &asked })
	attested := hex.EncodeToString([]byte("the measurement the report attested"))
	for name, tc := range map[string]struct {
		rig    *boardRig
		server uint32
		asked  func(*boardRig) *AskedStatement
		own    func(*boardRig, *BoardOwn)
		filter string
		why    string
	}{
		"the primary of the turn":              {r, 1, func(r *boardRig) *AskedStatement { return r.says(1, 5) }, nil, FilterPrimary, "it is the primary of the turn"},
		"the primary, with no statement":       {r, 1, func(*boardRig) *AskedStatement { return nil }, nil, FilterPrimary, "it is the primary of the turn"},
		"a server whose sentinel reported":     {r, 3, func(r *boardRig) *AskedStatement { return r.says(3, 5) }, func(_ *boardRig, o *BoardOwn) { o.Compromised = reportedBy(3) }, FilterCompromised, "server 3: its sentinel reported"},
		"the primary, whose sentinel reported": {r, 1, func(r *boardRig) *AskedStatement { return r.says(1, 5) }, func(_ *boardRig, o *BoardOwn) { o.Compromised = reportedBy(1) }, FilterPrimary, "it is the primary of the turn"},
		"no statement":                         {r, 2, func(*boardRig) *AskedStatement { return nil }, nil, FilterStatement, "no statement of it was verified"},
		"a statement a second too old": {r, 2, func(r *boardRig) *AskedStatement {
			a := r.says(2, 5)
			a.AskedAt = r.now.Add(-61 * time.Second)
			return a
		}, nil, FilterStatement, "was asked for 1m1s ago; at most 1m0s"},
		"a statement asked for after now":    {r, 2, func(r *boardRig) *AskedStatement { a := r.says(2, 5); a.AskedAt = r.now.Add(time.Second); return a }, nil, FilterStatement, "1s after this custodian's clock"},
		"no generation held whole":           {r, 2, func(r *boardRig) *AskedStatement { a := r.says(2, 5); a.Statement.Whole = nil; return a }, nil, FilterCopy, "it holds no generation whole"},
		"a custodian with no record at all":  {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(_ *boardRig, o *BoardOwn) { o.Newest = nil }, FilterCopy, "this custodian holds no record of a generation"},
		"a generation the custodian has not": {r, 2, func(r *boardRig) *AskedStatement { a := r.says(2, 5); a.Statement.Whole.Generation = 9; return a }, nil, FilterCopy, "names generation 9 whole, of which this custodian holds no record"},
		"another key of the generation":      {r, 2, func(r *boardRig) *AskedStatement { a := r.says(2, 5); a.Statement.Whole.KeyID = genomeKey(4); return a }, nil, FilterCopy, "by a key or a bundle this custodian's record of that generation does not name"},
		"another bundle of the generation": {r, 2, func(r *boardRig) *AskedStatement {
			a := r.says(2, 5)
			a.Statement.Whole.BundleSHA256 = strings.Repeat("0", 64)
			return a
		}, nil, FilterCopy, "by a key or a bundle this custodian's record of that generation does not name"},
		"a record of another generation given for it": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(r *boardRig, o *BoardOwn) {
			o.Record = func(uint64) (sentinel.SealRecord, bool) { rec := r.chain[5]; rec.Generation = 4; return rec, true }
		}, FilterCopy, "does not name"},
		"a copy too far behind": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 1) }, nil, FilterCopy,
			"generation 1, the newest it holds whole, was sealed 3m10s before the newest this custodian holds, generation 5; at most 2m0s"},
		"no word of the machine, and the rule asks": {asking, 2, func(r *boardRig) *AskedStatement { a := r.says(2, 5); a.Statement.Machine = nil; return a }, nil, FilterResources, "says nothing of its machine"},
		"too few processors":                        {asking, 2, func(r *boardRig) *AskedStatement { a := r.says(2, 5); a.Statement.Machine.Processors = 3; return a }, nil, FilterResources, "processors: it has 3, and the rule asks 4"},
		"too little memory now": {asking, 2, func(r *boardRig) *AskedStatement {
			a := r.says(2, 5)
			a.Statement.Machine.MemoryFreeBytes = 8<<30 - 1
			return a
		}, nil, FilterResources,
			"bytes of memory a program could have now: it has 8589934591, and the rule asks 8589934592"},
		"too little room free": {asking, 2, func(r *boardRig) *AskedStatement {
			a := r.says(2, 5)
			a.Statement.Machine.RoomFreeBytes = 100<<30 - 1
			return a
		}, nil, FilterResources,
			"bytes of room free for bundles: it has 107374182399, and the rule asks 107374182400"},
		"no accelerator":      {asking, 2, func(r *boardRig) *AskedStatement { a := r.says(2, 5); a.Statement.Machine.Accelerators = nil; return a }, nil, FilterResources, "accelerators: it has 0, and the rule asks 1"},
		"the primary's place": {r, 4, func(r *boardRig) *AskedStatement { return r.says(4, 5) }, nil, FilterPlace, `it stands in "cloud-1", where the primary of the turn stands`},
		"revoked by the stop list": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(_ *boardRig, o *BoardOwn) {
			o.Stop = revoking(string(tee.ProviderSimulated), attested)
		}, FilterStop, "the operator's stop list: destination measurement revoked by the operator (revocation serial 9): the image was rebuilt"},
		"stopped by the stop list": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(_ *boardRig, o *BoardOwn) {
			o.Stop = func() (revocation.List, error) { return revocation.List{Serial: 9, StopAll: true}, nil }
		}, FilterStop, "the operator's stop list: operator stop in force (revocation serial 9): no reason given"},
		"a stop list that could not be read": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(_ *boardRig, o *BoardOwn) {
			o.Stop = func() (revocation.List, error) {
				return revocation.List{}, fmt.Errorf("crosscloud.operator_stop.list_path: %w", &fs.PathError{Op: "open", Path: "/etc/vaultgenome/stop.json", Err: syscall.EACCES})
			}
		}, FilterStop, "this custodian could not read the operator's stop list: crosscloud.operator_stop.list_path: open stop.json: permission denied"},
		"stopped, for a long reason": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(_ *boardRig, o *BoardOwn) {
			o.Stop = func() (revocation.List, error) {
				return revocation.List{Serial: 9, StopAll: true, Reason: strings.Repeat("a drill ", 40) + "until noon"}, nil
			}
		}, FilterStop, "drill until noon"},
		"a stop list that could not be read, for a long reason": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(_ *boardRig, o *BoardOwn) {
			o.Stop = func() (revocation.List, error) {
				return revocation.List{}, errors.New(strings.Repeat("looked again; ", 30) + "no memory left")
			}
		}, FilterStop, "again; no memory left"},
		// In the decision's order, the first that fails is the one named.
		"too old, and its copy behind": {r, 2, func(r *boardRig) *AskedStatement {
			a := r.says(2, 1)
			a.AskedAt = r.now.Add(-2 * time.Minute)
			return a
		}, nil, FilterStatement, "was asked for"},
		"its copy behind, and too few processors":    {asking, 2, func(r *boardRig) *AskedStatement { a := r.says(2, 1); a.Statement.Machine.Processors = 1; return a }, nil, FilterCopy, "was sealed"},
		"too few processors, in the primary's place": {asking, 4, func(r *boardRig) *AskedStatement { a := r.says(4, 5); a.Statement.Machine.Processors = 1; return a }, nil, FilterResources, "processors: it has 1, and the rule asks 4"},
		"in the primary's place, and revoked": {r, 4, func(r *boardRig) *AskedStatement { return r.says(4, 5) }, func(_ *boardRig, o *BoardOwn) {
			o.Stop = func() (revocation.List, error) { return revocation.List{Serial: 9, StopAll: true}, nil }
		}, FilterPlace, "where the primary of the turn stands"},
		// A move came to nothing on it: last, after what is wrong with it now.
		"a move came to nothing on it": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(_ *boardRig, o *BoardOwn) {
			o.CameToNothing = func(server uint32) string { return map[uint32]string{2: "its restore failed"}[server] }
		}, FilterMove, "its restore failed"},
		"revoked, and a move came to nothing on it": {r, 2, func(r *boardRig) *AskedStatement { return r.says(2, 5) }, func(_ *boardRig, o *BoardOwn) {
			o.Stop = func() (revocation.List, error) { return revocation.List{Serial: 9, StopAll: true}, nil }
			o.CameToNothing = func(uint32) string { return "its restore failed" }
		}, FilterStop, "operator stop in force"},
	} {
		own := tc.rig.own()
		if tc.own != nil {
			tc.own(tc.rig, &own)
		}
		got, err := tc.rig.pol.BoardLine(tc.server, tc.asked(tc.rig), own)
		must(t, err)
		if got.Score != 0 || got.Failed != tc.filter || !strings.Contains(got.Why, tc.why) || got.Parts != (ScoreParts{}) || got.Server != tc.server {
			t.Errorf("%s: %+v; want the filter %q and %q", name, got, tc.filter, tc.why)
		}
	}
	// The stop list is asked of the server's kind, at the measurement its
	// statement was attested at: a list that revokes that measurement under
	// another kind, or another measurement under that kind, passes it.
	for _, other := range []StopList{revoking(string(tee.ProviderGCPSEVSNP), attested), revoking(string(tee.ProviderSimulated), strings.Repeat("ab", 48))} {
		if got := r.line(2, r.says(2, 5), func(o *BoardOwn) { o.Stop = other }); got.Failed != "" {
			t.Errorf("a list that revokes another server: %+v", got)
		}
	}
	// The kind asked of the list is the server's own, as the policy pins
	// it: a server of another kind of chip than the rest is stopped by a
	// list that revokes its measurement under its kind, and passed by one
	// that revokes it under another.
	gcp := newBoardRig(t, nil)
	p := gcp.pol
	fleet := *p.Fleet
	fleet.Servers = slices.Clone(fleet.Servers)
	serverOnHardware(&fleet.Servers[1], tee.ProviderGCPSEVSNP, chipA)
	p.Fleet, p.Signature = &fleet, nil
	_, op := operatorKey(t)
	var err error
	gcp.pol, err = Sign(p, op)
	must(t, err)
	for _, kind := range []tee.Provider{tee.ProviderGCPSEVSNP, tee.ProviderSimulated} {
		own := gcp.own()
		own.Stop = revoking(string(kind), attested)
		got, err := gcp.pol.BoardLine(2, gcp.says(2, 5), own)
		must(t, err)
		if stopped := got.Failed == FilterStop; stopped != (kind == tee.ProviderGCPSEVSNP) {
			t.Errorf("a server of %s, under a list that revokes its measurement under %s: %+v", tee.ProviderGCPSEVSNP, kind, got)
		}
	}
	// A statement just as old as the rule lets is fresh; and a line that
	// came to the statement and the copy says what it stood on, also when
	// a later filter fails.
	edge := r.says(2, 5)
	edge.AskedAt = r.now.Add(-60 * time.Second)
	if got := r.line(2, edge); got.Failed != "" {
		t.Errorf("a statement asked for a minute ago, under a rule of a minute: %+v", got)
	}
	behind := r.line(2, r.says(2, 1))
	if behind.Failed != FilterCopy || behind.AskedAt.IsZero() || behind.EvidenceSHA256 == "" || behind.Whole == nil || *behind.Whole != 1 || behind.Lag != 190*time.Second {
		t.Errorf("a line that failed on the copy says of what it stood on: %+v", behind)
	}
	if none := r.line(2, nil); !none.AskedAt.IsZero() || none.EvidenceSHA256 != "" || none.Whole != nil {
		t.Errorf("a line with no statement says of one: %+v", none)
	}
	// A long word of the stop list is said within bounds.
	long := r.line(2, r.says(2, 5), func(o *BoardOwn) {
		o.Stop = func() (revocation.List, error) {
			return revocation.List{Serial: 9, StopAll: true, Reason: strings.Repeat("w", 4096)}, nil
		}
	})
	if long.Failed != FilterStop || len(long.Why) > 300 {
		t.Errorf("a stop list's long word: %d bytes", len(long.Why))
	}
}

// revoking is a stop list of serial 9 that revokes one measurement (hex)
// of one kind of TEE.
func revoking(kind, measurement string) StopList {
	return func() (revocation.List, error) {
		return revocation.List{Serial: 9, RevokedMeasurements: map[string][]string{kind: {measurement}}, Reason: "the image was rebuilt"}, nil
	}
}

// What is no line of a board: a policy with no fleet, a server or a primary
// the fleet has not, a custodian that brings nothing of its own to count
// by, and a statement of another server or under another policy.
func TestBoardLine_Refusals(t *testing.T) {
	r := newBoardRig(t, nil)
	q := newQuorum(t)
	other := newBoardRig(t, func(rule *Rule) { rule.FreshSeconds = 61 })
	for name, tc := range map[string]struct {
		pol    Policy
		server uint32
		asked  *AskedStatement
		own    func(*BoardOwn)
		want   string
	}{
		"a policy with no fleet":                      {q.pol, 2, nil, nil, "names no fleet: there is no board to keep"},
		"a server the fleet has not":                  {r.pol, 9, nil, nil, "names no fleet server of index 9"},
		"a primary the fleet has not":                 {r.pol, 2, nil, func(o *BoardOwn) { o.Primary = 9 }, "names no fleet server of index 9: it is the primary of no turn"},
		"no clock":                                    {r.pol, 2, nil, func(o *BoardOwn) { o.Now = time.Time{} }, "is counted by the custodian's clock"},
		"no records of its own":                       {r.pol, 2, nil, func(o *BoardOwn) { o.Record = nil }, "is counted by the custodian's clock"},
		"no stop list":                                {r.pol, 2, nil, func(o *BoardOwn) { o.Stop = nil }, "is counted by the custodian's clock"},
		"no log":                                      {r.pol, 2, nil, func(o *BoardOwn) { o.Compromised = nil }, "is counted by the custodian's clock"},
		"no moves of the ring":                        {r.pol, 2, nil, func(o *BoardOwn) { o.CameToNothing = nil }, "is counted by the custodian's clock"},
		"another server's statement":                  {r.pol, 2, r.says(3, 5), nil, "the statement given for fleet server 2 under policy serial 7 is of server 3 under serial 7"},
		"a statement of another serial":               {r.pol, 2, func() *AskedStatement { a := r.says(2, 5); a.Statement.PolicySerial = 8; return a }(), nil, "is of server 2 under serial 8"},
		"a statement of another policy of the serial": {r.pol, 2, other.says(2, 5), nil, "the statement given for fleet server 2 under policy serial 7"},
	} {
		own := r.own()
		if tc.own != nil {
			tc.own(&own)
		}
		if got, err := tc.pol.BoardLine(tc.server, tc.asked, own); err == nil || !strings.Contains(err.Error(), tc.want) || got != (BoardLine{}) {
			t.Errorf("%s: %+v, %v; want %q", name, got, err, tc.want)
		}
	}
}
