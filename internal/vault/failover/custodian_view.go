// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A person's console asks the machines that keep a fleet's keys — its
// custodians, and the machines of their reserve —, each for itself (ADR
// 0046). The person's computer holds the operator's signed policy, and the
// policy names each of these machines by the key it signs under: what the
// machine knows of the fleet, given to one person's one question, is held to
// that key on the person's computer, and nothing between the two is trusted
// with it.

// FleetViewSchema names what a machine knows, as it is given.
const FleetViewSchema = "vault-genome/fleet-view/v1"

// MaxFleetViewBytes bounds a view as it is read: one heartbeat, which is at
// most 1 MiB as a record of a sentinel's outbox, the servers of the largest
// fleet a policy names, and a stop list. MaxConsoleNonce bounds the number a
// console asks with.
const (
	MaxFleetViewBytes = 4 << 20
	MaxConsoleNonce   = 64
)

// custodyMachine is the machine of a fleet's custody that signs under that
// key ID: a custodian, or a machine of the reserve, whose Index is 0.
func (p Policy) custodyMachine(signingKeyID string) (Custodian, error) {
	if !p.NamesFleet() {
		return Custodian{}, fmt.Errorf("failover: policy serial %d names no fleet: a console asks the custody of one", p.Serial)
	}
	m, ok := p.machine(signingKeyID)
	if !ok {
		return Custodian{}, fmt.Errorf("failover: policy serial %d names no machine that signs under %q", p.Serial, signingKeyID)
	}
	return m, nil
}

// ConsoleAsk is one person's question to one machine: the person's public
// key, in hex, as the machine took it from the connection, and the number
// the person's console asked with.
type ConsoleAsk struct {
	Asker string
	Nonce []byte
}

func (a ConsoleAsk) form() error {
	if !isSHA256Hex(a.Asker) { // an Ed25519 key is 32 bytes, as a digest is
		return errors.New("failover: a person asks under an Ed25519 key, named in lower-case hex")
	}
	if len(a.Nonce) < tee.NonceMinBytes || len(a.Nonce) > MaxConsoleNonce {
		return fmt.Errorf("failover: a console asks with a number of %d to %d bytes, not %d", tee.NonceMinBytes, MaxConsoleNonce, len(a.Nonce))
	}
	return nil
}

// FleetView is what one machine of a fleet's custody knows, given to one
// person's question and signed under the machine's key.
type FleetView struct {
	Schema string `json:"schema"`
	// PolicySerial and PolicySHA256 are the operator's policy the machine
	// stands under.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Custodian is the machine's signing key ID, and Index its place among
	// the custodians: 0 for a machine of the reserve that has none.
	Custodian string `json:"custodian"`
	Index     uint32 `json:"index"`
	// Asker is the public key of the person it was given to, in hex, and
	// Nonce the number that person's console asked with.
	Asker string `json:"asker"`
	Nonce []byte `json:"nonce"`
	// At is the machine's clock when it answered: every time in the view
	// that is by this clock is read against it. The heartbeat and the stop
	// list are those it held then; when it counted the rest of the ring, the
	// ring says.
	At time.Time `json:"at"`
	// Ring is what the custodian knows of its ring; a machine that has no
	// place among the custodians keeps none.
	Ring *RingSeen `json:"ring,omitempty"`
	Stop StopSeen  `json:"stop"`
	// Alg is the signature suite the view was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

// StopSeen is the operator's stop list as the machine holds it: the list in
// force, or why it has none it can read. Under a list it cannot read a
// machine releases nothing.
type StopSeen struct {
	// List is the list in force, byte for byte as the operator signed it.
	List  []byte `json:"list,omitempty"`
	Error string `json:"error,omitempty"`
	// NotRecorded says of that list, a stop, why the machine's audit log does
	// not have it yet. Until it does, whoever writes files on the machine may
	// have the stop forgotten when the custodian is started again.
	NotRecorded string `json:"not_recorded,omitempty"`
}

// InForce is the stop list the machine holds, held to the operator's key;
// ok is false where the machine says it can read none.
func (s StopSeen) InForce(operator crypto.SuitePublicKey, keyID string) (list revocation.List, ok bool, err error) {
	if s.Error != "" {
		return revocation.List{}, false, nil
	}
	if list, err = revocation.Parse(s.List, operator, keyID); err != nil {
		return revocation.List{}, false, err
	}
	return list, true, nil
}

func (v FleetView) unsigned() any { v.Signature = nil; return v }

// form holds a view of machine m to the policy p: the machine is told of in
// a place it can have, the ring as p's fleet has it, and a stop list or the
// reason there is none.
func (v FleetView) form(p Policy, m Custodian) error {
	switch {
	case m.Index != 0 && v.Index != m.Index:
		return fmt.Errorf("failover: %s is custodian %d of policy serial %d, and says it is custodian %d", m.SigningKeyID, m.Index, p.Serial, v.Index)
	case int(v.Index) > len(p.Custody.Custodians):
		return fmt.Errorf("failover: %s says it is custodian %d of %d", m.SigningKeyID, v.Index, len(p.Custody.Custodians))
	case (v.Ring == nil) != (v.Index == 0):
		return errors.New("failover: a machine that has a place among the custodians tells of its ring, and one that has none tells of none")
	case v.At.IsZero():
		return errors.New("failover: a view of the fleet says when it was given")
	case (len(v.Stop.List) == 0) == (v.Stop.Error == ""), v.Stop.Error != "" && v.Stop.NotRecorded != "":
		return errors.New("failover: a machine tells of the stop list it holds, or why it holds none")
	}
	if err := (ConsoleAsk{Asker: v.Asker, Nonce: v.Nonce}).form(); err != nil {
		return err
	}
	if v.Ring == nil {
		return nil
	}
	return v.Ring.form(p)
}

// SignFleetView is what machine me knows, under p, given to one person's
// question at that time: its ring, where me has a place among the
// custodians — me.Index, the place it holds now —, and nil where it has
// none. It is signed under me's signing key, which signs through sign.
func SignFleetView(p Policy, ring *RingSeen, stop StopSeen, ask ConsoleAsk, at time.Time, me Custodian, sign func(msg []byte) ([]byte, error)) (FleetView, error) {
	named, err := p.custodyMachine(me.SigningKeyID)
	if err != nil {
		return FleetView{}, err
	}
	v := FleetView{Schema: FleetViewSchema, PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()),
		Custodian: me.SigningKeyID, Index: me.Index, Asker: ask.Asker, Nonce: ask.Nonce, At: at.UTC(), Ring: ring, Stop: stop,
		Alg: crypto.RecordAlg(me.SigningKey().Suite)}
	if err := v.form(p, named); err != nil {
		return FleetView{}, err
	}
	if v.Signature, err = signUnder(v.unsigned(), sign); err != nil {
		return FleetView{}, fmt.Errorf("failover: sign the view of the fleet: %w", err)
	}
	return v, nil
}

// EncodeFleetView is the view as it is given. One larger than a reader
// takes is not given.
func EncodeFleetView(v FleetView) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxFleetViewBytes {
		return nil, fmt.Errorf("failover: a view of the fleet of %d bytes; a reader takes at most %d", len(raw), MaxFleetViewBytes)
	}
	return raw, nil
}

// OtherPolicyError says, under a machine's own key, that the machine stands
// under another policy than the one it was asked about the fleet under: one
// from before, or one issued since. What it knows of a fleet is of that
// policy's. The stop list it holds is the operator's under any.
type OtherPolicyError struct {
	Custodian    string
	PolicySerial uint64
	Stop         StopSeen
	asked        uint64
}

func (e *OtherPolicyError) Error() string {
	return fmt.Sprintf("failover: %s stands under policy serial %d; it was asked under serial %d", e.Custodian, e.PolicySerial, e.asked)
}

// ParseFleetView decodes the view that the machine of p's custody with that
// signing key ID gave to a person's question, and accepts it only when it
// is well formed, is under p and of p's fleet, is that machine's — under
// the key the policy names for it — and answers that question: the person
// and the number are the ones it was asked with. A view that is all this and
// under another policy is an *OtherPolicyError.
//
// What the view carries of others is held to their keys where it is read:
// the heartbeat to the sentinel's (RingSeen.Heard), the stop list to the
// operator's (StopSeen.InForce).
func ParseFleetView(raw []byte, p Policy, signingKeyID string, ask ConsoleAsk) (FleetView, error) {
	var v FleetView
	if err := decodeAtMost(raw, MaxFleetViewBytes, &v); err != nil {
		return FleetView{}, err
	}
	m, err := p.custodyMachine(signingKeyID)
	if err != nil {
		return FleetView{}, err
	}
	switch {
	case v.Schema != FleetViewSchema:
		return FleetView{}, fmt.Errorf("failover: schema %q, want %q", v.Schema, FleetViewSchema)
	case v.PolicySerial == 0 || !isSHA256Hex(v.PolicySHA256):
		return FleetView{}, errors.New("failover: a view of the fleet names the policy it is under, by serial and digest")
	case v.Custodian != signingKeyID:
		return FleetView{}, fmt.Errorf("failover: the view is of %q; %q was asked", v.Custodian, signingKeyID)
	case v.Asker != ask.Asker || !bytes.Equal(v.Nonce, ask.Nonce):
		return FleetView{}, errors.New("failover: the view answers another question than the one asked: it is not taken")
	}
	if err := verifyUnder(m, v.Alg, v.unsigned(), v.Signature); err != nil {
		return FleetView{}, fmt.Errorf("failover: the view's signature does not verify under the key of %s: %w", signingKeyID, err)
	}
	if v.PolicySerial != p.Serial || v.PolicySHA256 != hex.EncodeToString(p.Digest()) {
		return FleetView{}, &OtherPolicyError{Custodian: signingKeyID, PolicySerial: v.PolicySerial, Stop: v.Stop, asked: p.Serial}
	}
	if err := v.form(p, m); err != nil {
		return FleetView{}, err
	}
	return v, nil
}
