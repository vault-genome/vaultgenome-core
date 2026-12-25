// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleettest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// OperatorKeyID names the operator's key of a Ring.
const OperatorKeyID = "operator"

// Ring is a fleet whose every key the test holds: what its machines sign,
// the test signs as they do. Three custodians keep its keys, two of whom
// give one back, and a machine of their reserve stands by.
type Ring struct {
	Policy failover.Policy
	// Raw is the policy as its file has it.
	Raw []byte
	// Operator is the key the policy and the stop lists are signed under.
	Operator *crypto.SigningKey
	// Custody are the machines that keep the fleet's keys: the custodians by
	// their places, and the machine of the reserve after them.
	Custody []Machine

	t       testing.TB
	servers []server
}

// Machine is a machine of the custody as the policy names it, and its key.
type Machine struct {
	failover.Custodian
	Key *crypto.SigningKey
}

// Sign signs as the machine does.
func (m Machine) Sign(msg []byte) ([]byte, error) { return m.Key.Sign(msg) }

type server struct {
	key  *crypto.SigningKey
	chip *tee.Simulated
}

// NewRing is a ring of that many servers that starts on the first. edit
// changes the policy before it is signed.
func NewRing(t testing.TB, servers int, edit ...func(p *failover.Policy)) *Ring {
	t.Helper()
	r := &Ring{t: t, Operator: signingKey(t)}
	measurement := hex.EncodeToString(bytes.Repeat([]byte{0x66}, 32))
	fleet := &failover.Fleet{Primary: 1}
	for i := 1; i <= servers; i++ {
		s := server{key: signingKey(t)}
		var err error
		s.chip, err = tee.NewSimulated(fmt.Appendf(nil, "fleet server %d", i), random(t, 32))
		must(t, err)
		r.servers = append(r.servers, s)
		fleet.Servers = append(fleet.Servers, failover.FleetServer{
			Index: uint32(i), Label: fmt.Sprintf("server %d", i), Place: fmt.Sprintf("cloud-%d", i), Kind: string(tee.ProviderSimulated),
			Endpoint: fmt.Sprintf("https://fleet-%d.example:8443", i), Measurements: []string{measurement},
			Sentinel: failover.FleetSentinel{PublicKey: s.key.Public().Bytes, Measurements: []string{hex.EncodeToString(s.chip.Measurement())}, AttestorPublicKey: s.chip.PublicKey()},
		})
	}
	custody := &failover.Custody{Threshold: 2}
	for i, name := range []string{"custodian-1", "custodian-2", "custodian-3", "reserve-1"} {
		k, err := escrow.GenerateKey(kms.DefaultSuitePolicy().Writes())
		must(t, err)
		pem, err := escrow.PublicPEM(k.PublicKey())
		must(t, err)
		m := Machine{Key: signingKey(t)}
		m.Custodian = failover.Custodian{SigningKeyID: name, SigningPublicKey: m.Key.Public().Bytes, EscrowPublicKeyPEM: string(pem), Kind: string(tee.ProviderSimulated),
			Measurements: []string{measurement}, AttestorPublicKey: signingKey(t).Public().Bytes, Endpoint: fmt.Sprintf("https://custody-%d.example:8444", i+1), Place: fmt.Sprintf("site-%d", i+1)}
		if i < 3 {
			m.Index = uint32(i + 1)
			custody.Custodians = append(custody.Custodians, m.Custodian)
		} else {
			custody.Reserve = append(custody.Reserve, m.Custodian)
		}
		r.Custody = append(r.Custody, m)
	}
	now := time.Now().UTC().Truncate(time.Second)
	p := failover.Policy{Serial: 7, IssuedAt: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), SigningKeyID: OperatorKeyID, RequireGate: "EQUIVALENT",
		Triggers: failover.Triggers{CompromiseReport: true, HeartbeatTimeoutSeconds: 30}, Fleet: fleet, Custody: custody}
	for _, e := range edit {
		e(&p)
	}
	var err error
	r.Policy, err = failover.Sign(p, r.Operator)
	must(t, err)
	r.Raw, err = json.Marshal(r.Policy)
	must(t, err)
	return r
}

// Heartbeat is a heartbeat of that server's sentinel, the primary of that
// turn, at work: all three custodians hold what it deals. edit changes what
// it says before it is signed.
func (r *Ring) Heartbeat(server uint32, turn, seq uint64, at time.Time, edit ...func(h *sentinel.Heartbeat)) []byte {
	r.t.Helper()
	s := r.servers[server-1]
	h := sentinel.Heartbeat{Sentinel: sentinel.KeyID(s.key.Public()), Seq: seq, At: at.UTC(), StartedAt: at.Add(-time.Hour).UTC(), Status: sentinel.StatusWatching, Wires: 1,
		Last: &sentinel.Link{Generation: 1, BundleSHA256: hex.EncodeToString(bytes.Repeat([]byte{1}, 32)), SealedAt: at.Add(-time.Second).UTC()},
		Custody: &sentinel.HeartbeatCustody{PolicySerial: r.Policy.Serial, PolicySHA256: hex.EncodeToString(r.Policy.Digest()), Turn: &turn,
			Holders: []sentinel.Holder{{Index: 1, Custodian: "custodian-1"}, {Index: 2, Custodian: "custodian-2"}, {Index: 3, Custodian: "custodian-3"}}},
		Nonce: random(r.t, sentinel.HeartbeatNonceBytes)}
	for _, e := range edit {
		e(&h)
	}
	h, err := sentinel.AttestHeartbeat(h, s.chip, tee.ProviderSimulated)
	must(r.t, err)
	h, err = sentinel.SignHeartbeat(h, s.key)
	must(r.t, err)
	raw, err := json.Marshal(h)
	must(r.t, err)
	return raw
}

// Seen is the ring as a custodian tells of it at that moment: it went through
// those servers in order, from the one the policy takes it up on, and is on the
// last. Each move ended an hour after the one before, the latest at last. The
// other servers are ready, one a point better than the one before it.
func (r *Ring) Seen(at, last time.Time, through ...uint32) *failover.RingSeen {
	r.t.Helper()
	from := r.Policy.RingFrom()
	seen := &failover.RingSeen{CountedAt: at.UTC(), Turn: from + uint64(len(through)-1), Primary: through[len(through)-1]}
	for n, to := range through[1:] {
		seen.Moves = append(seen.Moves, failover.MoveSeen{Turn: from + uint64(n), From: through[n], To: to, Trigger: failover.TriggerHeartbeatTimeout,
			ContinuedAt: last.Add(-time.Duration(len(through)-2-n) * time.Hour).UTC()})
	}
	seen.Moves = seen.Moves[max(0, len(seen.Moves)-failover.MaxMovesSeen):]
	for i := range r.servers {
		n := uint32(i + 1)
		s := failover.ServerSeen{Server: n, Score: 90 + int(n), Parts: &failover.PartsSeen{Copy: 40000, Answer: 19996, Headroom: 20000, Processor: 11000 + 1000*int(n)},
			AskedAt: at.Add(-3 * time.Second).UTC(), TookMillis: 7, LagMillis: 1500}
		if n == seen.Primary {
			s = failover.ServerSeen{Server: n, Failed: failover.FilterPrimary}
		}
		seen.Servers = append(seen.Servers, s)
	}
	return seen
}

// StopList is a stop list the operator signed, as its file has it.
func (r *Ring) StopList(serial uint64, stop bool, at time.Time, edit ...func(l *revocation.List)) []byte {
	r.t.Helper()
	l := revocation.List{Serial: serial, IssuedAt: at.UTC().Truncate(time.Second), StopAll: stop, SigningKeyID: OperatorKeyID}
	for _, e := range edit {
		e(&l)
	}
	l, err := revocation.Sign(l, r.Operator)
	must(r.t, err)
	raw, err := json.MarshalIndent(l, "", "  ")
	must(r.t, err)
	return append(raw, '\n')
}

func signingKey(t testing.TB) *crypto.SigningKey {
	t.Helper()
	k, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	return k
}

func random(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	must(t, err)
	return b
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
