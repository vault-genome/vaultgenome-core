// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// ringServer is a server of the tests' fleet: its sentinel's key, and its
// chip under the two images the server runs — its own, which takes a
// genome key and restores (chip), and its sentinel's (watch). One chip, one
// attestation key; two measurements, and the policy names each for what
// attests it.
type ringServer struct {
	key   *crypto.SigningKey
	chip  *tee.Simulated
	watch *tee.Simulated
}

// newRingServer is a server that runs image, on the chip of seed.
func newRingServer(t *testing.T, image string, seed byte) ringServer {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	chip, err := tee.NewSimulated([]byte(image), bytes.Repeat([]byte{seed}, 32))
	must(t, err)
	watch, err := tee.NewSimulated([]byte(image+", its sentinel"), bytes.Repeat([]byte{seed}, 32))
	must(t, err)
	if !bytes.Equal(chip.PublicKey(), watch.PublicKey()) || chip.Measurement().Equal(watch.Measurement()) {
		t.Fatal("a server's two images are not one chip under two measurements")
	}
	return ringServer{key: key, chip: chip, watch: watch}
}

// entry writes the server into its entry of a fleet.
func (s ringServer) entry(e *FleetServer) {
	e.Measurements = []string{hex.EncodeToString(s.chip.Measurement())}
	e.Sentinel = FleetSentinel{PublicKey: s.key.Public().Bytes, Measurements: []string{hex.EncodeToString(s.watch.Measurement())}, AttestorPublicKey: s.chip.PublicKey()}
}

func (s ringServer) id() string { return sentinel.KeyID(s.key.Public()) }

// verifier verifies the reports of the server's own TEE, and
// sentinelVerifier those of its sentinel.
func (s ringServer) verifier() tee.Verifier {
	return tee.NewSimulatedVerifier(s.chip.PublicKey(), s.chip.Measurement())
}

func (s ringServer) sentinelVerifier() tee.Verifier {
	return tee.NewSimulatedVerifier(s.watch.PublicKey(), s.watch.Measurement())
}

// ringPolicy is v5Policy signed, its three servers ones the test holds the
// sentinel key and the chip of.
func ringPolicy(t *testing.T) (Policy, []ringServer) {
	t.Helper()
	p := v5Policy(t)
	servers := make([]ringServer, len(p.Fleet.Servers))
	for i := range p.Fleet.Servers {
		servers[i] = newRingServer(t, "fleet-server-v1", byte(0x10+i))
		servers[i].entry(&p.Fleet.Servers[i])
	}
	_, op := operatorKey(t)
	signed, err := Sign(p, op)
	must(t, err)
	return signed, servers
}

func turnOf(n uint64) *uint64 { return &n }

// The two ends of a move under a policy that names a fleet are two of its
// servers: the sentinel of one, under its chip and on the arming the
// policy names for it, and the other as where the genome goes.
func TestPolicy_TheEndsOfAMoveAreFleetServers(t *testing.T) {
	p, servers := ringPolicy(t)
	arming := strings.Repeat("a7", 32)
	p.Fleet.Servers[1].Sentinel.Arming = arming
	for i, srv := range servers {
		index := uint32(i + 1)
		pin, err := p.sentinelOf(index)
		must(t, err)
		if pin.ID != srv.id() || !bytes.Equal(pin.Key.Bytes, srv.key.Public().Bytes) || !pin.Pinned || pin.Kind != string(tee.ProviderSimulated) ||
			!pin.Allows(srv.watch.Measurement()) || pin.Allows(srv.chip.Measurement()) || pin.Allows(bytes.Repeat([]byte{9}, 32)) || !bytes.Equal(pin.AttestorPublicKey, srv.chip.PublicKey()) {
			t.Fatalf("the sentinel of fleet server %d is read as %+v", index, pin)
		}
		if want := map[uint32]string{2: arming}[index]; pin.Arming != want {
			t.Fatalf("the arming of fleet server %d's sentinel is %q, want %q", index, pin.Arming, want)
		}
		to, err := p.destinationOf(index)
		must(t, err)
		if to.Server != index || to.Kind != p.Fleet.Servers[i].Kind || to.Endpoint != p.Fleet.Servers[i].Endpoint || to.Sentinel == nil || to.Sentinel.ID != srv.id() ||
			!to.Allows(tee.ProviderSimulated, srv.chip.Measurement()) || to.Allows(tee.ProviderSimulated, srv.watch.Measurement()) || to.Allows(tee.ProviderSimulated, bytes.Repeat([]byte{9}, 32)) {
			t.Fatalf("fleet server %d as a destination is %+v", index, to)
		}
	}
	for _, index := range []uint32{0, 4} {
		if _, err := p.sentinelOf(index); err == nil || !strings.Contains(err.Error(), "names no fleet server of index") {
			t.Fatalf("the sentinel of fleet server %d: %v", index, err)
		}
		if _, err := p.destinationOf(index); err == nil || !strings.Contains(err.Error(), "names no fleet server of index") {
			t.Fatalf("fleet server %d as a destination: %v", index, err)
		}
	}
	// The one standby of a policy that names no fleet is no fleet server.
	if to := testPolicy(servers[0].key.Public()).standby(); to.Server != 0 {
		t.Fatalf("a standby is read as fleet server %d", to.Server)
	}
}

// restoredOn is the record a custodian makes of a restore it confirmed, as
// the progress of a failover reads it.
type restoredOn struct {
	DecisionID   string    `json:"decision_id"`
	Generation   uint64    `json:"generation"`
	BundleSHA256 string    `json:"bundle_sha256"`
	RestoredAt   time.Time `json:"restored_at"`
	// The TEE it was restored in, where the drill names it.
	Kind        tee.Provider `json:"destination_kind,omitempty"`
	Measurement []byte       `json:"destination_measurement,omitempty"`
}

// A custodian reads the state of the ring from its own log (ADR 0044,
// decision 2): the turn it is in — one more than the moves that are done —,
// the server that is the primary of that turn, and what is left of the
// turn: a decision that is open, and whether its restore is confirmed. A
// decision that came to nothing leaves the turn to be moved, also when its
// restore was confirmed and the server did not go on; a move is done with
// its continuation, by a restore the custodian confirmed or by the words
// of the custodians it follows; and the ring may come back to a server it
// was on.
func TestReadProgress_ReadsTheRingTurnAfterTurn(t *testing.T) {
	p, servers := ringPolicy(t)
	digest := p.Digest()
	bundle := func(g uint64) string { return strings.Repeat(string(rune('a'+g)), 64) }
	n := 0
	ev := func(kind audit_event.Kind, payload any) audit_event.AuditEvent {
		n++
		return eventOf(t, n, kind, payload)
	}
	decided := func(id string, turn uint64, server uint32) audit_event.AuditEvent {
		return ev(audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: 7, PolicySHA256: digest, DecisionID: ids.DecisionID(id),
			DecidedAt: t0.Add(time.Duration(turn) * time.Hour), TriggerAt: t0, Turn: turnOf(turn), Server: server})
	}
	restored := func(id string, g uint64) audit_event.AuditEvent {
		return ev(audit_event.KindCrossCloudRestoreCompleted, restoredOn{DecisionID: id, Generation: g, BundleSHA256: bundle(g), RestoredAt: t0})
	}
	closed := func(id string, turn uint64) audit_event.AuditEvent {
		return ev(audit_event.KindFailoverNotCompleted, notCompletedPayload{DecisionID: ids.DecisionID(id), PolicySerial: 7, PolicySHA256: digest, Turn: turnOf(turn)})
	}
	continued := func(id string, turn uint64, server uint32, parent uint64, followed ...FollowedWord) audit_event.AuditEvent {
		return ev(audit_event.KindChainContinued, continuedPayload{PolicySerial: 7, PolicySHA256: digest, DecisionID: ids.DecisionID(id), Sentinel: servers[server-1].id(),
			Generation: parent + 1, BundleSHA256: bundle(parent + 1), ParentGeneration: parent, ParentBundleSHA256: bundle(parent), SealedAt: t0.Add(time.Minute),
			Turn: turnOf(turn), Server: server, FollowedBy: followed})
	}
	by := []FollowedWord{{Index: 1, Custodian: "custodian-1", WordSHA256: bytes.Repeat([]byte{1}, 32)}, {Index: 3, Custodian: "custodian-3", WordSHA256: bytes.Repeat([]byte{3}, 32)}}
	log := []audit_event.AuditEvent{
		ev(audit_event.KindPolicyInForce, policyInForcePayload{PolicySerial: 7, PolicySHA256: digest}),
		decided("d-0", 0, 2), // 2: turn 0, to server 2
		restored("d-0", 4),   // 3
		continued("d-0", 0, 2, 4),
		decided("d-1a", 1, 3), // 5: turn 1, a decision that comes to nothing
		closed("d-1a", 1),
		decided("d-1b", 1, 3), // 7: turn 1 again, restored and not gone on with
		restored("d-1b", 7),
		closed("d-1b", 1),
		decided("d-1c", 1, 3), // 10: turn 1, to server 3
		restored("d-1c", 7),
		continued("d-1c", 1, 3, 7),
		decided("d-2", 2, 2), // 13: turn 2, left open when the others moved to server 1
		closed("d-2", 2),
		continued("", 2, 1, 9, by...), // 15: the custodian follows: the ring is back on server 1
	}
	type state struct {
		turn     uint64
		primary  uint32
		moves    int
		open     string
		server   uint32
		released bool
	}
	for upTo, want := range map[int]state{
		0:  {turn: 0, primary: 1},
		1:  {turn: 0, primary: 1},
		2:  {turn: 0, primary: 1, open: "d-0", server: 2},
		3:  {turn: 0, primary: 1, open: "d-0", server: 2, released: true},
		4:  {turn: 1, primary: 2, moves: 1},
		5:  {turn: 1, primary: 2, moves: 1, open: "d-1a", server: 3},
		6:  {turn: 1, primary: 2, moves: 1},
		7:  {turn: 1, primary: 2, moves: 1, open: "d-1b", server: 3},
		8:  {turn: 1, primary: 2, moves: 1, open: "d-1b", server: 3, released: true},
		9:  {turn: 1, primary: 2, moves: 1},
		11: {turn: 1, primary: 2, moves: 1, open: "d-1c", server: 3, released: true},
		12: {turn: 2, primary: 3, moves: 2},
		13: {turn: 2, primary: 3, moves: 2, open: "d-2", server: 2},
		14: {turn: 2, primary: 3, moves: 2},
		15: {turn: 3, primary: 1, moves: 3},
	} {
		got, err := ReadProgress(p, log[:upTo])
		if err != nil {
			t.Fatalf("up to event %d: %v", upTo, err)
		}
		r := got.Ring
		if r == nil || r.Turn != want.turn || r.Primary != want.primary || len(r.Moves) != want.moves {
			t.Fatalf("up to event %d the ring is %+v, want turn %d on server %d after %d moves", upTo, r, want.turn, want.primary, want.moves)
		}
		if (got.Open == nil) != (want.open == "") || (got.Open != nil && (string(got.Open.DecisionID) != want.open || got.Open.Server != want.server)) {
			t.Fatalf("up to event %d the open decision is %+v, want %q to server %d", upTo, got.Open, want.open, want.server)
		}
		if got.Spent() != want.released || (got.Released != nil) != want.released || (want.released && string(got.DecisionID) != want.open) {
			t.Fatalf("up to event %d: spent %v, released %+v, decision %q; want a confirmed restore: %v", upTo, got.Spent(), got.Released, got.DecisionID, want.released)
		}
		if got.Continued != nil || got.Followed != nil {
			t.Fatalf("up to event %d a continuation stands in the turn it ended: %+v %+v", upTo, got.Continued, got.Followed)
		}
		// One turn performs one move: a turn whose restore is confirmed takes
		// no other decision, and a turn that is to be moved takes one.
		err = CheckNotSpent(p, log[:upTo])
		if want.released != (err != nil) || (err != nil && !strings.Contains(err.Error(), "already carried out its move")) {
			t.Fatalf("up to event %d: not spent: %v", upTo, err)
		}
	}
	whole, err := ReadProgress(p, log)
	must(t, err)
	moves := whole.Ring.Moves
	for i, want := range []Move{{Turn: 0, From: 1, To: 2, DecisionID: "d-0"}, {Turn: 1, From: 2, To: 3, DecisionID: "d-1c"}, {Turn: 2, From: 3, To: 1}} {
		got := moves[i]
		if got.Turn != want.Turn || got.From != want.From || got.To != want.To || got.DecisionID != want.DecisionID || got.Continued.Sentinel != servers[want.To-1].id() {
			t.Fatalf("move %d is %+v, want %+v", i, got, want)
		}
	}
	if c := moves[0].Continued; c.Generation != 5 || c.ParentGeneration != 4 || c.SealedAfterRestoreSeconds == nil || *c.SealedAfterRestoreSeconds != 60 || c.AuditID != "evt-4" {
		t.Fatalf("the continuation of turn 0 is %+v", c)
	}
	if c := moves[2].Continued; len(c.FollowedBy) != 2 || c.SealedAfterRestoreSeconds != nil {
		t.Fatalf("the continuation this custodian followed is %+v", c)
	}
	if err := CheckNotSpent(p, log[:3]); err == nil || !strings.Contains(err.Error(), "turn 0 of policy serial 7 already carried out its move (decision d-0): its restore is confirmed, and what is left of the turn is the chain fleet server 2 goes on with") {
		t.Fatalf("a turn whose restore is confirmed: %v", err)
	}

	// A log that does not hold together is refused.
	one := func(e audit_event.AuditEvent, edit func(m map[string]any)) audit_event.AuditEvent {
		var m map[string]any
		must(t, json.Unmarshal(e.Payload, &m))
		edit(m)
		raw, err := json.Marshal(m)
		must(t, err)
		e.Payload = raw
		return e
	}
	undecodable := func(kind audit_event.Kind) audit_event.AuditEvent {
		return audit_event.AuditEvent{EventID: "evt-x", Kind: kind, Payload: []byte("{")}
	}
	other := base64Of(bytes.Repeat([]byte{1}, 32))
	for name, tc := range map[string]struct {
		events []audit_event.AuditEvent
		want   string
	}{
		"a decision that names no turn":                    {[]audit_event.AuditEvent{one(log[1], func(m map[string]any) { delete(m, "turn") })}, "records a move under a policy that names a fleet, and no turn"},
		"a decision to a server the fleet has not":         {[]audit_event.AuditEvent{one(log[1], func(m map[string]any) { m["server"] = 4 })}, "records a move to fleet server 4, which policy serial 7 does not name"},
		"a decision to no server":                          {[]audit_event.AuditEvent{one(log[1], func(m map[string]any) { delete(m, "server") })}, "records a move to fleet server 0"},
		"a decision without its ID":                        {[]audit_event.AuditEvent{one(log[1], func(m map[string]any) { delete(m, "decision_id") })}, "without its decision ID"},
		"a decision under another policy of the serial":    {[]audit_event.AuditEvent{one(log[1], func(m map[string]any) { m["policy_sha256"] = other })}, "as another policy than this one; a ring is carried out under one policy"},
		"one decision twice":                               {[]audit_event.AuditEvent{log[1], log[1]}, "holds decision d-0 twice"},
		"a decision of a turn the log has not reached":     {[]audit_event.AuditEvent{decided("d-9", 1, 3)}, "holds a decision of turn 1 (d-9, audit event"},
		"two open decisions in one turn":                   {[]audit_event.AuditEvent{log[1], decided("d-9", 0, 3)}, "holds two open decisions in turn 0 of policy serial 7 (d-0 and d-9)"},
		"a decision of a turn before left open":            {[]audit_event.AuditEvent{decided("d-9", 0, 3), log[1], log[2], log[3]}, "holds decision d-9 of turn 0"},
		"a continuation that names no turn":                {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { delete(m, "turn") })}, "records a chain continued under a policy that names a fleet, and no turn"},
		"a continuation out of its turn":                   {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["turn"] = 1 })}, "records the move of turn 1 as done; by the moves on this log before it, it is turn 0 that is to be moved"},
		"the move of one turn done twice":                  {[]audit_event.AuditEvent{log[1], log[2], log[3], log[3]}, "records the move of turn 0 as done; by the moves on this log before it, it is turn 1 that is to be moved"},
		"a continuation on a server the fleet has not":     {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["server"] = 9 })}, "records a chain continued on fleet server 9, which policy serial 7 does not name"},
		"a continuation on the primary of the turn":        {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["server"] = 1 })}, "records the move of turn 0 as one to fleet server 1, the primary of that turn"},
		"a continuation by another server's sentinel":      {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["sentinel"] = servers[2].id() })}, "as the sentinel that goes on at fleet server 2, whose sentinel is " + servers[1].id()},
		"a continuation under nothing":                     {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["decision_id"] = "" })}, "under a decision of this custodian's or by the words of the custodians it followed: one of the two"},
		"a continuation under a decision and by following": {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["followed_by"] = by })}, "under a decision of this custodian's or by the words of the custodians it followed: one of the two"},
		"a continuation under a decision of no such turn":  {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["decision_id"] = "d-other" })}, "records the move of turn 0 under decision d-other, which is no decision of that turn on this log"},
		"a continuation under a decision of a turn before": {[]audit_event.AuditEvent{log[1], log[2], log[3], log[9], log[10], log[11], continued("d-0", 2, 2, 4)}, "records the move of turn 2 under decision d-0, which is no decision of that turn on this log"},
		"a continuation on another server than decided":    {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["server"] = 3; m["sentinel"] = servers[2].id() })}, "records a chain continued on fleet server 3; decision d-0 was to move to server 2"},
		"a continuation from no restore":                   {[]audit_event.AuditEvent{log[1], log[3]}, "a restore that is not on record"},
		"a continuation from the restore of another":       {[]audit_event.AuditEvent{log[1], log[2], one(log[3], func(m map[string]any) { m["parent_bundle_sha256"] = bundle(9) })}, "a restore that is not on record"},
		"a restore recorded as two generations":            {[]audit_event.AuditEvent{log[1], log[2], restored("d-0", 5)}, "confirms the restore of generation 5"},
		"a policy of a higher serial already applied":      {[]audit_event.AuditEvent{ev(audit_event.KindPolicyInForce, policyInForcePayload{PolicySerial: 9})}, "rollback refused"},
		"a decision that does not decode":                  {[]audit_event.AuditEvent{undecodable(audit_event.KindFailoverDecided)}, "does not decode"},
		"a closing that does not decode":                   {[]audit_event.AuditEvent{undecodable(audit_event.KindFailoverNotCompleted)}, "does not decode"},
		"a restore that does not decode":                   {[]audit_event.AuditEvent{undecodable(audit_event.KindCrossCloudRestoreCompleted)}, "does not decode"},
		"a continuation that does not decode":              {[]audit_event.AuditEvent{undecodable(audit_event.KindChainContinued)}, "does not decode"},
	} {
		if _, err := ReadProgress(p, tc.events); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}

	// What another policy's custodian wrote — of another serial, or of this
	// serial and another digest in a continuation — is none of this ring's.
	before := ev(audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionFailover, PolicySerial: 6, PolicySHA256: digest, DecisionID: "d-before"})
	declined := ev(audit_event.KindFailoverDecided, decidedPayload{Decision: DecisionDeclined, PolicySerial: 7, PolicySHA256: digest})
	elsewhere := one(log[3], func(m map[string]any) { m["policy_sha256"] = other })
	got, err := ReadProgress(p, []audit_event.AuditEvent{before, declined, elsewhere})
	must(t, err)
	if got.Ring.Turn != 0 || got.Open != nil || got.Spent() {
		t.Fatalf("records that are none of this ring's moved it: %+v", got)
	}
}

func base64Of(b []byte) string {
	raw, _ := json.Marshal(b)
	return strings.Trim(string(raw), `"`)
}

// The records of a failover under a policy that names one standby name no
// turn and no fleet server, and are written as they were.
func TestRecordsOfOneStandby_NameNoTurn(t *testing.T) {
	for name, payload := range map[string]any{
		"a decision":             decidedPayload{Decision: DecisionFailover, PolicySerial: 7, DecisionID: "d"},
		"a decision closed":      notCompletedPayload{DecisionID: "d", PolicySerial: 7},
		"a chain continued":      continuedPayload{PolicySerial: 7, DecisionID: "d"},
		"a chain continued by":   continuedPayload{PolicySerial: 7, FollowedBy: []FollowedWord{{Index: 1}}},
		"a decision of turn 0":   decidedPayload{Decision: DecisionFailover, PolicySerial: 7, DecisionID: "d", Turn: turnOf(0), Server: 2},
		"a closing of turn 0":    notCompletedPayload{DecisionID: "d", PolicySerial: 7, Turn: turnOf(0)},
		"a continuation, turn 0": continuedPayload{PolicySerial: 7, DecisionID: "d", Turn: turnOf(0), Server: 2},
	} {
		raw, err := json.Marshal(payload)
		must(t, err)
		ofATurn := strings.Contains(name, "turn 0")
		if strings.Contains(string(raw), `"turn"`) != ofATurn || (strings.Contains(string(raw), `"server"`) && !ofATurn) {
			t.Errorf("%s is written as %s", name, raw)
		}
		if ofATurn && !strings.Contains(string(raw), `"turn":0`) {
			t.Errorf("%s does not name turn 0: %s", name, raw)
		}
	}
}

// holders are the custodians a test heartbeat names.
func holders() []sentinel.Holder {
	return []sentinel.Holder{{Index: 1, Custodian: "custodian-1"}, {Index: 2, Custodian: "custodian-2"}, {Index: 3, Custodian: "custodian-3"}}
}

// heartbeat writes into outbox a heartbeat of the server's sentinel, under
// its chip, that names itself under what under says.
func (s ringServer) heartbeat(t *testing.T, outbox string, seq uint64, at time.Time, status string, under said) {
	t.Helper()
	s.beat(t, outbox, seq, at, status, under, sentinel.Link{Generation: 4, BundleSHA256: strings.Repeat("1", 64), SealedAt: at.Add(-time.Second)})
}

// beat is heartbeat for a heartbeat that names last as the sentinel's last
// link.
func (s ringServer) beat(t *testing.T, outbox string, seq uint64, at time.Time, status string, under said, last sentinel.Link) {
	t.Helper()
	h := sentinel.Heartbeat{Sentinel: s.id(), Seq: seq, At: at, StartedAt: at.Add(-time.Minute), Status: status, Wires: 1, Last: &last}
	if under.named {
		h.Custody = &sentinel.HeartbeatCustody{PolicySerial: under.serial, PolicySHA256: under.digest, Turn: under.turn, Holders: holders()}
	}
	if under.named && under.turn != nil {
		// A heartbeat of a turn carries a number of its own (ADR 0045,
		// decision 5): here one the sequence number gives.
		h.Nonce = bytes.Repeat([]byte{byte(seq)}, sentinel.HeartbeatNonceBytes)
	}
	h, err := sentinel.AttestHeartbeat(h, s.watch, tee.ProviderSimulated)
	must(t, err)
	h, err = sentinel.SignHeartbeat(h, s.key)
	must(t, err)
	raw, err := json.Marshal(h)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(outbox, sentinel.HeartbeatFile), raw, 0o644))
}

// compromise writes into outbox the sentinel's report of a compromise,
// under its chip, in the turn under names — or in none.
func (s ringServer) compromise(t *testing.T, outbox string, at time.Time, under said) {
	t.Helper()
	c := sentinel.Compromise{Sentinel: s.id(), DetectedAt: at, Tripped: []sentinel.Trip{{Wire: "path", Target: "/canary", Got: "missing"}},
		Last: &sentinel.Link{Generation: 4, BundleSHA256: strings.Repeat("1", 64), SealedAt: at.Add(-time.Second)}}
	if under.named && under.turn != nil {
		c.Ring = &sentinel.RingTurn{PolicySerial: under.serial, PolicySHA256: under.digest, Turn: *under.turn}
	}
	c, err := sentinel.AttestCompromise(c, s.watch, tee.ProviderSimulated)
	must(t, err)
	c, err = sentinel.SignCompromise(c, s.key)
	must(t, err)
	raw, err := json.Marshal(c)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(outbox, sentinel.CompromiseFile), raw, 0o644))
}

// Under a policy that names a fleet the watch is of one turn of the ring,
// on the primary of that turn, and counts what its sentinel says in that
// turn and nothing it said in another (ADR 0044, decision 2). The same
// server may be the primary of two turns, under one sentinel key, its
// heartbeats numbered from the start in each: a heartbeat of the turn
// before — with a higher number, saying that the sentinel is at work, or
// that its operator stopped it — moves nothing, and neither does a report
// of a compromise of that turn. The silence is counted from the last word
// of this turn.
func TestRingWatcher_CountsTheWordsOfItsTurn(t *testing.T) {
	p, servers := ringPolicy(t)
	digest := hex.EncodeToString(p.Digest())
	under := func(turn uint64) said { return said{named: true, serial: 7, digest: digest, turn: turnOf(turn)} }
	second := servers[1]
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	outbox := t.TempDir()
	w, err := NewRingWatcher(p, Ring{Turn: 1, Primary: 2}, outbox, clock, simulatedAnchor)
	must(t, err)
	if tr := w.Observe(); tr != nil || w.State != "waiting for the primary's first heartbeat" {
		t.Fatalf("before any heartbeat: %+v, %q", tr, w.State)
	}
	second.heartbeat(t, outbox, 5, now, sentinel.StatusWatching, under(1))
	if tr := w.Observe(); tr != nil || w.State != "watching" || w.hb == nil || w.hb.Seq != 5 {
		t.Fatalf("a heartbeat of the turn: %+v, %q", tr, w.State)
	}

	other := under(1)
	other.digest = strings.Repeat("cd", 32)
	later := under(1)
	later.serial = 8
	for name, tc := range map[string]struct {
		under  said
		status string
		want   string
	}{
		"of the turn before":                 {under(0), sentinel.StatusWatching, "it is of turn 0 under policy serial 7"},
		"of the turn before, stopped":        {under(0), sentinel.StatusStopped, "it is of turn 0 under policy serial 7"},
		"of the turn before, compromised":    {under(0), sentinel.StatusCompromised, "it is of turn 0 under policy serial 7"},
		"of a turn after":                    {under(2), sentinel.StatusWatching, "it is of turn 2 under policy serial 7"},
		"of this turn under another digest":  {other, sentinel.StatusWatching, "it is of turn 1 under policy serial 7 (cdcdcdcdcdcd…); this watch is of turn 1 under policy serial 7"},
		"of this turn under a later serial":  {later, sentinel.StatusWatching, "it is of turn 1 under policy serial 8"},
		"of no turn, under this policy":      {said{named: true, serial: 7, digest: digest}, sentinel.StatusStopped, "it is of no turn under policy serial 7"},
		"of no turn and no policy":           {said{}, sentinel.StatusStopped, "it is of no turn, under no policy it names; this watch is of turn 1 under policy serial 7"},
		"of the turn before, another's word": {under(0), sentinel.StatusWatching, ""},
	} {
		now = now.Add(time.Second)
		from := second
		if tc.want == "" {
			from = servers[0] // another server's sentinel: no word of this one at all
		}
		from.heartbeat(t, outbox, 900, now, tc.status, tc.under)
		if tr := w.Observe(); tr != nil || w.hb.Seq != 5 || w.State != "watching" {
			t.Fatalf("a heartbeat %s moved the watch: %+v, seq %d, %q", name, tr, w.hb.Seq, w.State)
		}
		if tc.want != "" && !strings.Contains(strings.Join(w.Ignored, "\n"), tc.want) {
			t.Fatalf("a heartbeat %s is noted as %q, want %q", name, w.Ignored, tc.want)
		}
	}
	// A report of a compromise of the turn before is no report of this one;
	// one of no turn neither.
	for name, c := range map[string]said{"of the turn before": under(0), "of no turn": {}, "under another policy": other} {
		second.compromise(t, outbox, now, c)
		if tr := w.Observe(); tr != nil {
			t.Fatalf("a compromise report %s fired: %+v", name, tr)
		}
	}
	must(t, os.Remove(filepath.Join(outbox, sentinel.CompromiseFile)))

	// Words of this turn under the sentinel's own key, and the report of a
	// machine that is not the sentinel's: the chip of another server of the
	// fleet, which runs the same image, and this server's own chip under
	// the image of its own TEE. An image is not a machine, and a server's
	// own TEE is not its sentinel: neither is counted, and neither fires.
	for name, on := range map[string]*tee.Simulated{
		"the chip of another server of the same image": servers[0].watch,
		"its own chip under the image of its own TEE":  second.chip,
	} {
		if name != "its own chip under the image of its own TEE" && !on.Measurement().Equal(second.watch.Measurement()) {
			t.Fatal("the servers of this fleet run one image")
		}
		stranger := ringServer{key: second.key, chip: on, watch: on}
		now = now.Add(time.Second)
		stranger.heartbeat(t, outbox, 901, now, sentinel.StatusStopped, under(1))
		if tr := w.Observe(); tr != nil || w.hb.Seq != 5 || w.State != "watching" {
			t.Fatalf("a heartbeat under %s moved the watch: %+v, seq %d, %q", name, tr, w.hb.Seq, w.State)
		}
		stranger.compromise(t, outbox, now, under(1))
		if tr := w.Observe(); tr != nil {
			t.Fatalf("a compromise report under %s fired: %+v", name, tr)
		}
		must(t, os.Remove(filepath.Join(outbox, sentinel.CompromiseFile)))
	}

	// The sentinel of this turn speaks on, with a number below those of the
	// turn before: it counts.
	now = now.Add(time.Second)
	second.heartbeat(t, outbox, 6, now, sentinel.StatusWatching, under(1))
	if tr := w.Observe(); tr != nil || w.hb.Seq != 6 {
		t.Fatalf("the next heartbeat of the turn: %+v, seq %d", tr, w.hb.Seq)
	}
	// It goes silent, and a heartbeat of the turn before stands in its
	// outbox: the silence runs from the last word of this turn, and that
	// word is the trigger's.
	quiet := now
	second.heartbeat(t, outbox, 901, now.Add(20*time.Second), sentinel.StatusWatching, under(0))
	now = quiet.Add(29 * time.Second)
	if tr := w.Observe(); tr != nil {
		t.Fatalf("fired within the timeout: %+v", tr)
	}
	now = quiet.Add(30 * time.Second)
	tr := w.Observe()
	if tr == nil || tr.Kind != TriggerHeartbeatTimeout || tr.Heartbeat.Seq != 6 || !tr.At.Equal(quiet) {
		t.Fatalf("the silence of the turn's sentinel: %+v", tr)
	}

	// Its report of a compromise in this turn fires at once.
	fresh := t.TempDir()
	w, err = NewRingWatcher(p, Ring{Turn: 1, Primary: 2}, fresh, clock, simulatedAnchor)
	must(t, err)
	second.compromise(t, fresh, now, under(1))
	if tr := w.Observe(); tr == nil || tr.Kind != TriggerCompromise || tr.Compromise.Turn() == nil || tr.Compromise.Turn().Turn != 1 {
		t.Fatalf("a compromise report of the turn: %+v", tr)
	}

	// A watch is of a fleet's ring, on a server of the fleet.
	if _, err := NewRingWatcher(testPolicy(second.key.Public()), Ring{}, outbox, clock, nil); err == nil || !strings.Contains(err.Error(), "names no fleet: its primary is watched by NewWatcher") {
		t.Fatalf("a ring watch under a policy with one standby: %v", err)
	}
	if _, err := NewRingWatcher(p, Ring{Turn: 1, Primary: 4}, outbox, clock, nil); err == nil || !strings.Contains(err.Error(), "names no fleet server of index 4") {
		t.Fatalf("a ring watch on a server the fleet has not: %v", err)
	}
}

// The last heartbeat a watch counted is kept beside the custodian's log,
// by the sentinel's key, and taken up when the custodian is started again
// (Watcher.Keep). When the ring comes back to a server, what was kept of
// that server's sentinel is of a turn before: it is not taken, and the
// watch waits for a first heartbeat of its own turn — which counts, though
// its number is below the one kept.
func TestRingWatcher_KeepsTheLastWordOfItsTurn(t *testing.T) {
	p, servers := ringPolicy(t)
	digest := hex.EncodeToString(p.Digest())
	under := func(turn uint64) said { return said{named: true, serial: 7, digest: digest, turn: turnOf(turn)} }
	first := servers[0]
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }
	kept := t.TempDir()

	old := t.TempDir()
	w, err := NewRingWatcher(p, Ring{Turn: 0, Primary: 1}, old, clock, simulatedAnchor)
	must(t, err)
	must(t, w.Keep(kept, nil))
	first.heartbeat(t, old, 50, now, sentinel.StatusStopped, under(0))
	if tr := w.Observe(); tr != nil || w.hb.Seq != 50 {
		t.Fatalf("turn 0: %+v", tr)
	}

	// Started again in the same turn, the custodian goes on from the word
	// it kept.
	again, err := NewRingWatcher(p, Ring{Turn: 0, Primary: 1}, t.TempDir(), clock, simulatedAnchor)
	must(t, err)
	must(t, again.Keep(kept, nil))
	if again.hb == nil || again.hb.Seq != 50 || !again.recalled {
		t.Fatalf("the word kept in turn 0 is not taken up in turn 0: %+v", again.hb)
	}

	// Two moves later the ring is back on the first server, in turn 2.
	outbox := t.TempDir()
	back, err := NewRingWatcher(p, Ring{Turn: 2, Primary: 1}, outbox, clock, simulatedAnchor)
	must(t, err)
	must(t, back.Keep(kept, nil))
	if back.hb != nil || !strings.Contains(strings.Join(back.Ignored, "\n"), "it is of turn 0 under policy serial 7") {
		t.Fatalf("the word kept in turn 0 is taken up in turn 2: %+v, %q", back.hb, back.Ignored)
	}
	if tr := back.Observe(); tr != nil || back.State != "waiting for the primary's first heartbeat" {
		t.Fatalf("turn 2 before its first heartbeat: %+v, %q", tr, back.State)
	}
	now = now.Add(time.Second)
	first.heartbeat(t, outbox, 1, now, sentinel.StatusWatching, under(2))
	if tr := back.Observe(); tr != nil || back.hb == nil || back.hb.Seq != 1 || back.State != "watching" {
		t.Fatalf("the first heartbeat of turn 2: %+v, %+v, %q", tr, back.hb, back.State)
	}
	// And that is the word kept now.
	next, err := NewRingWatcher(p, Ring{Turn: 2, Primary: 1}, t.TempDir(), clock, simulatedAnchor)
	must(t, err)
	must(t, next.Keep(kept, nil))
	if next.hb == nil || next.hb.Seq != 1 {
		t.Fatalf("the word kept in turn 2 is %+v", next.hb)
	}
}

// Under the operator's next policy the ring begins again at turn 0 where
// the sentinel is, and the sentinel speaks under the policy before until
// it is started under the new one. A custodian that is given the new policy
// first counts what the sentinel says in the turn it was in under the
// policy before — as its own log has that turn —, and no other word of an
// earlier policy.
func TestRingWatcher_CountsTheSentinelsLastTurnUnderThePolicyBefore(t *testing.T) {
	p, servers := ringPolicy(t)
	p.Schema, p.Signature, p.Serial = "", nil, 8
	_, op := operatorKey(t)
	p, err := Sign(p, op)
	must(t, err)
	digest := hex.EncodeToString(p.Digest())
	before := bytes.Repeat([]byte{0xbe}, 32)
	was := func(turn *uint64) said {
		return said{named: true, serial: 7, digest: hex.EncodeToString(before), turn: turn}
	}
	first := servers[0]
	now := t0.Add(time.Hour)
	clock := func() time.Time { return now }

	// The policy before named a fleet, and the ring was in its turn 3.
	outbox := t.TempDir()
	w, err := NewRingWatcher(p, Ring{Turn: 0, Primary: 1}, outbox, clock, simulatedAnchor)
	must(t, err)
	first.heartbeat(t, outbox, 40, now, sentinel.StatusWatching, was(turnOf(3)))
	if tr := w.Observe(); tr != nil || w.hb != nil {
		t.Fatalf("a word under the policy before counted with nothing said of that policy: %+v", w.hb)
	}
	must(t, w.CountsBefore(7, before, turnOf(3)))
	if tr := w.Observe(); tr != nil || w.hb == nil || w.hb.Seq != 40 {
		t.Fatalf("the sentinel's word in its last turn under the policy before: %+v", w.hb)
	}
	for name, s := range map[string]said{"of an earlier turn of that policy": was(turnOf(2)), "of no turn of that policy": was(nil), "of that turn under another digest": {named: true, serial: 7, digest: strings.Repeat("cd", 32), turn: turnOf(3)}} {
		now = now.Add(time.Second)
		first.heartbeat(t, outbox, 900, now, sentinel.StatusStopped, s)
		if tr := w.Observe(); tr != nil || w.hb.Seq != 40 {
			t.Fatalf("a word %s moved the watch: %+v", name, w.hb)
		}
	}
	// Started under the new policy, the sentinel goes on in the outbox it
	// has, its numbers rising: turn 0 of this policy.
	now = now.Add(time.Second)
	first.heartbeat(t, outbox, 41, now, sentinel.StatusWatching, said{named: true, serial: 8, digest: digest, turn: turnOf(0)})
	if tr := w.Observe(); tr != nil || w.hb.Seq != 41 {
		t.Fatalf("the sentinel's first word under this policy: %+v", w.hb)
	}

	// The policy before named one standby: its sentinel names no turn, and
	// its report of a compromise no policy.
	plain := t.TempDir()
	w, err = NewRingWatcher(p, Ring{Turn: 0, Primary: 1}, plain, clock, simulatedAnchor)
	must(t, err)
	must(t, w.CountsBefore(7, before, nil))
	first.heartbeat(t, plain, 7, now, sentinel.StatusWatching, was(nil))
	if tr := w.Observe(); tr != nil || w.hb == nil || w.hb.Seq != 7 {
		t.Fatalf("a word of the sentinel under a policy with one standby: %+v", w.hb)
	}
	now = now.Add(time.Second)
	first.heartbeat(t, plain, 8, now, sentinel.StatusWatching, said{})
	if tr := w.Observe(); tr != nil || w.hb.Seq != 8 {
		t.Fatalf("a word of the sentinel that names no custodians: %+v", w.hb)
	}
	now = now.Add(time.Second)
	first.heartbeat(t, plain, 9, now, sentinel.StatusWatching, was(turnOf(0)))
	if tr := w.Observe(); tr != nil || w.hb.Seq != 8 {
		t.Fatalf("a word of a turn under a policy that named no fleet counted: %+v", w.hb)
	}
	for name, s := range map[string]said{"another serial": {named: true, serial: 6, digest: hex.EncodeToString(before)}, "another digest": {named: true, serial: 7, digest: strings.Repeat("cd", 32)}} {
		now = now.Add(time.Second)
		first.heartbeat(t, plain, 10, now, sentinel.StatusWatching, s)
		if tr := w.Observe(); tr != nil || w.hb.Seq != 8 {
			t.Fatalf("a word of no turn under %s than the policy before counted: %+v", name, w.hb)
		}
	}
	first.compromise(t, plain, now, said{})
	if tr := w.Observe(); tr == nil || tr.Kind != TriggerCompromise {
		t.Fatalf("a compromise report under a policy with one standby: %+v", tr)
	}

	// What CountsBefore is given is the policy before, and turn 0's alone.
	one, err := NewRingWatcher(p, Ring{Turn: 1, Primary: 2}, t.TempDir(), clock, simulatedAnchor)
	must(t, err)
	if err := one.CountsBefore(7, before, nil); err == nil || !strings.Contains(err.Error(), "this watch is of turn 1") {
		t.Fatalf("the policy before, in turn 1: %v", err)
	}
	zero, err := NewRingWatcher(p, Ring{Turn: 0, Primary: 1}, t.TempDir(), clock, simulatedAnchor)
	must(t, err)
	for name, tc := range map[string]struct {
		serial uint64
		digest []byte
	}{"this serial": {8, before}, "a later serial": {9, before}, "no serial": {0, before}, "no digest": {7, nil}, "a digest too short": {7, before[:31]}} {
		if err := zero.CountsBefore(tc.serial, tc.digest, nil); err == nil || !strings.Contains(err.Error(), "is named by a lower serial and its digest") {
			t.Errorf("the policy before named by %s: %v", name, err)
		}
	}
	if err := NewWatcher(testPolicy(first.key.Public()), t.TempDir(), clock, nil).CountsBefore(6, before, nil); err == nil || !strings.Contains(err.Error(), "counts a sentinel's word whatever policy it names") {
		t.Fatalf("the policy before, for a watch with one standby: %v", err)
	}
}
