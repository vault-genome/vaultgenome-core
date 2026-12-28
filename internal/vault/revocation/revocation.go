// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package revocation implements the operator stop (ADR 0010): a list,
// signed with an operator key that never lives on the release host,
// that either stops every cross-cloud key release or revokes specific
// destination measurements. The release authority applies the list it
// is given on every release and refuses to run without a valid one, so
// the people who hold the operator key — not the release authority,
// and not any workload — decide whether keys may move at all.
//
// The list also carries the operator's removals of custodians (ADR 0042,
// decision 8). A removal names a failover policy, a place in its set and
// the signing key of the machine there, and nothing else; every custodian
// of that set that reads it holds that machine lost, whether or not it
// answers. A list that removes custodians is of version 2 of the format;
// one that removes none is of version 1, byte for byte as before, so that
// a reader of version 1 reads every list it could read.
//
// Lists carry a serial, and a host goes by the newest it ever went by: its
// signed audit log is the memory of it (Newest). A release decided or a gate
// job admitted under a list names it by its serial and digest, and its signer
// (Under); a list a person put in force at a console is on the record whole.
// An older list put back in its place undoes nothing (Newest.InForce), nor
// does another key put in the place of the one that signs them (Holder).
//
// A list names no host: it is of every host that trusts its key under the
// name it is signed under. Hosts that take one sequence of lists share that
// name. A server whose stop a person holds at its console has a sequence of
// its own, and a name of its own for it (Signer).
package revocation

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// Schema identifies version 1 of the list format: a list that removes no
// custodian.
const Schema = "vault-genome/revocation/v1"

// SchemaRemovals identifies version 2: a list that removes custodians as
// well (RemovedCustodians). A list that removes none is of version 1.
const SchemaRemovals = "vault-genome/revocation/v2"

// MaxRemovals bounds the removals one list carries: as many as a set has
// places. A removal of a machine that a re-dealing has replaced since
// names no custodian any more, and the operator's next list can leave it
// out.
const MaxRemovals = keyshare.MaxShares

// maxKeyID bounds the signing key ID a removal names, as the statements
// of the custodians bound a machine's (statement.MaxMachineID).
const maxKeyID = 128

// Removal removes one custodian from the set of one failover policy: the
// machine in that place with that signing key (ADR 0042, decision 8). It
// names nothing else. Every custodian of that set that reads it holds that
// machine lost, and the machine's answers do not end the holding; the
// custodians replace it as they replace a custodian that went silent.
type Removal struct {
	// PolicySerial and PolicySHA256 name the policy: its serial, and the
	// SHA-256 of the signed policy in lowercase hex, as recorded with every
	// decision taken under it.
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Place is the custodian's place in the set, from 1, and SigningKeyID
	// the signing key ID the policy names for the machine in it.
	Place        uint32 `json:"place"`
	SigningKeyID string `json:"signing_key_id"`
}

// compare orders removals by their policies' serials and digests, then by
// place and signing key ID: the one order a list has them in.
func (r Removal) compare(o Removal) int {
	return cmp.Or(cmp.Compare(r.PolicySerial, o.PolicySerial), strings.Compare(r.PolicySHA256, o.PolicySHA256),
		cmp.Compare(r.Place, o.Place), strings.Compare(r.SigningKeyID, o.SigningKeyID))
}

func (r Removal) validate() error {
	switch {
	case r.PolicySerial == 0:
		return errors.New("a policy's serial is at least 1")
	case len(r.PolicySHA256) != 2*sha256.Size || strings.Trim(r.PolicySHA256, "0123456789abcdef") != "":
		return fmt.Errorf("the policy's digest %q is not %d lowercase hex digits", r.PolicySHA256, 2*sha256.Size)
	case r.Place < 1 || r.Place > keyshare.MaxShares:
		return fmt.Errorf("a custodian in place %d; a place is 1 to %d", r.Place, keyshare.MaxShares)
	case r.SigningKeyID == "" || len(r.SigningKeyID) > maxKeyID:
		return fmt.Errorf("a signing key ID of %d bytes; one is 1 to %d", len(r.SigningKeyID), maxKeyID)
	}
	return nil
}

// List is one signed operator decision about which releases may happen,
// and which custodians are removed.
type List struct {
	Schema string `json:"schema"`
	// Serial orders lists; each new list takes a higher serial.
	Serial   uint64    `json:"serial"`
	IssuedAt time.Time `json:"issued_at"`
	// StopAll refuses every release, whatever the destination.
	StopAll bool `json:"stop_all"`
	// RevokedMeasurements refuses releases to these measurements (hex),
	// per TEE provider.
	RevokedMeasurements map[string][]string `json:"revoked_measurements,omitempty"`
	// RemovedCustodians removes custodians from the sets of failover
	// policies, in the order compare gives, each machine of a policy once.
	// Of a list of SchemaRemovals only, which has one at least.
	RemovedCustodians []Removal `json:"removed_custodians,omitempty"`
	// Reason is recorded with every refusal the list causes.
	Reason       string `json:"reason,omitempty"`
	SigningKeyID string `json:"signing_key_id"`
	// Alg is the signature suite the list was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`

	// by is the key that this reader verified the signature under, or made it
	// with; zero for a list that nobody here verified. It is no part of the
	// list: what is done under the list names it (Under).
	by crypto.SuitePublicKey
}

func (l List) signedBytes() ([]byte, error) {
	l.Signature = nil
	return crypto.CanonicalJSON(l)
}

func (l List) validate() error {
	switch l.Schema {
	case Schema:
		if len(l.RemovedCustodians) > 0 {
			return fmt.Errorf("revocation: a list that removes custodians is of schema %q", SchemaRemovals)
		}
	case SchemaRemovals:
		if len(l.RemovedCustodians) == 0 {
			return fmt.Errorf("revocation: a list of schema %q removes a custodian at least; one that removes none is of schema %q", SchemaRemovals, Schema)
		}
	default:
		return fmt.Errorf("revocation: schema %q, want %q or %q", l.Schema, Schema, SchemaRemovals)
	}
	if l.Serial == 0 {
		return errors.New("revocation: serial must be at least 1")
	}
	if l.IssuedAt.IsZero() {
		return errors.New("revocation: issued_at required")
	}
	if l.SigningKeyID == "" {
		return errors.New("revocation: signing_key_id required")
	}
	if _, err := crypto.RecordSuite(l.Alg); err != nil {
		return fmt.Errorf("revocation: alg: %w", err)
	}
	for provider, list := range l.RevokedMeasurements {
		if _, err := tee.ParseProvider(provider); err != nil {
			return fmt.Errorf("revocation: revoked_measurements: %w", err)
		}
		for _, h := range list {
			b, err := hex.DecodeString(h)
			if err != nil {
				return fmt.Errorf("revocation: revoked_measurements[%s]: %q is not hex", provider, h)
			}
			if _, err := tee.MeasurementFromBytes(b); err != nil {
				return fmt.Errorf("revocation: revoked_measurements[%s]: %w", provider, err)
			}
		}
	}
	if len(l.RemovedCustodians) > MaxRemovals {
		return fmt.Errorf("revocation: %d removals of custodians; a list carries %d at most", len(l.RemovedCustodians), MaxRemovals)
	}
	type machine struct {
		serial      uint64
		digest, key string
	}
	removed := map[machine]bool{}
	for i, r := range l.RemovedCustodians {
		if err := r.validate(); err != nil {
			return fmt.Errorf("revocation: removed_custodians[%d]: %w", i, err)
		}
		if i > 0 && l.RemovedCustodians[i-1].compare(r) >= 0 {
			return fmt.Errorf("revocation: removed_custodians[%d] is not after the removal before it: removals are in the order of their policies' serials and digests, places and signing key IDs", i)
		}
		m := machine{r.PolicySerial, r.PolicySHA256, r.SigningKeyID}
		if removed[m] {
			return fmt.Errorf("revocation: removed_custodians[%d] removes %q of policy serial %d a second time", i, r.SigningKeyID, r.PolicySerial)
		}
		removed[m] = true
	}
	return nil
}

// Validate holds a list read inside another document — a custodian's word
// carries it whole (ADR 0045, decision 2) — to the format, as Parse holds
// one it decodes. It checks no signature.
func (l List) Validate() error { return l.validate() }

// Sign validates l and signs it with the operator key. Schema is filled
// in when empty: version 2 when l removes custodians, version 1 when it
// does not. The removals are signed in their one order.
func Sign(l List, key *crypto.SigningKey) (List, error) {
	if key == nil {
		return List{}, errors.New("revocation: operator key required")
	}
	if l.Schema == "" {
		l.Schema = Schema
		if len(l.RemovedCustodians) > 0 {
			l.Schema = SchemaRemovals
		}
	}
	l.RemovedCustodians = slices.SortedFunc(slices.Values(l.RemovedCustodians), Removal.compare)
	l.Alg = crypto.RecordAlg(key.Suite())
	if err := l.validate(); err != nil {
		return List{}, err
	}
	msg, err := l.signedBytes()
	if err != nil {
		return List{}, err
	}
	l.Signature, err = key.Sign(msg)
	if err != nil {
		return List{}, err
	}
	l.by = key.Public()
	return l, nil
}

// decode reads a list as it is written, field by field, and holds it to
// the format. It checks no signature. It is one document, with nothing
// after it, and it reads the same to every reader (safejson.Exact; finding
// A6-10).
func decode(raw []byte) (List, error) {
	var l List
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return List{}, fmt.Errorf("revocation: decode: %w", err)
	}
	if !safejson.Ended(dec) {
		return List{}, errors.New("revocation: decode: trailing data after the list")
	}
	if err := safejson.Exact(raw, l); err != nil {
		return List{}, fmt.Errorf("revocation: decode: %w", err)
	}
	if err := l.validate(); err != nil {
		return List{}, err
	}
	return l, nil
}

// Parse decodes a signed list and accepts it only if it is well formed,
// names kid as its signer, and verifies under pub.
func Parse(raw []byte, pub crypto.SuitePublicKey, kid string) (List, error) {
	l, err := decode(raw)
	if err != nil {
		return List{}, err
	}
	return l.signedBy(pub, kid)
}

// Signer is the operator, as one host takes lists from them.
type Signer struct {
	// Key verifies the operator's lists.
	Key crypto.SuitePublicKey
	// KeyID is the name the lists of this host are signed under.
	KeyID string
	// Shared is a name that lists of other hosts are signed under with the
	// same key; empty where KeyID is the one name there is. A list under it,
	// or under a name made of it for another host (Shared, "@" and what
	// names that host), is this host's own where its record has that list,
	// and where the operator brings it in person (Parse).
	Shared string
}

// Parse is a list that the operator brings to this host in person, held to
// their key: under this host's own name, or under the one it shares.
func (s Signer) Parse(raw []byte) (List, error) {
	l, err := decode(raw)
	if err != nil {
		return List{}, err
	}
	if l.SigningKeyID == s.Shared {
		return l.signedBy(s.Key, s.Shared)
	}
	return l.signedBy(s.Key, s.KeyID)
}

// GoesBy reports whether name is one that this host's lists may be signed
// under.
func (s Signer) GoesBy(name string) bool { return name == s.KeyID || s.knows(name) }

// knows reports whether name is one that the operator signs the lists of
// hosts like this one under: the name they share, or one of them's own.
func (s Signer) knows(name string) bool {
	return s.Shared != "" && (name == s.Shared || strings.HasPrefix(name, s.Shared+"@"))
}

// Verify holds a list read inside another document — a custodian's word
// carries it whole (ADR 0045, decision 2) — as Parse holds one it decodes:
// to the format, to kid as its signer, and to its signature under pub.
func (l List) Verify(pub crypto.SuitePublicKey, kid string) error {
	if err := l.validate(); err != nil {
		return err
	}
	_, err := l.signedBy(pub, kid)
	return err
}

// signedBy holds a list to kid as its signer, and to its signature under
// pub, and gives it back as one that was: with that key.
func (l List) signedBy(pub crypto.SuitePublicKey, kid string) (List, error) {
	if l.SigningKeyID != kid {
		return l, fmt.Errorf("revocation: list is signed by %q; this authority trusts %q", l.SigningKeyID, kid)
	}
	msg, err := l.signedBytes()
	if err != nil {
		return l, err
	}
	if err := pub.VerifyRecord(l.Alg, msg, l.Signature); err != nil {
		return l, fmt.Errorf("revocation: signature does not verify under the operator key: %w", err)
	}
	l.by = pub
	return l, nil
}

// Denies reports whether the list refuses a release to measurement on
// kind, and why.
func (l List) Denies(kind tee.Provider, measurement []byte) (bool, string) {
	if l.StopAll {
		return true, fmt.Sprintf("operator stop in force (revocation serial %d): %s", l.Serial, l.reason())
	}
	if slices.Contains(l.RevokedMeasurements[string(kind)], hex.EncodeToString(measurement)) {
		return true, fmt.Sprintf("destination measurement revoked by the operator (revocation serial %d): %s", l.Serial, l.reason())
	}
	return false, ""
}

func (l List) reason() string {
	if l.Reason == "" {
		return "no reason given"
	}
	return l.Reason
}

// Removes returns the list's removals of custodians from the set of the
// failover policy of that serial and digest (lowercase hex), in the order
// of their places.
func (l List) Removes(policySerial uint64, policySHA256 string) []Removal {
	var out []Removal
	for _, r := range l.RemovedCustodians {
		if r.PolicySerial == policySerial && r.PolicySHA256 == policySHA256 {
			out = append(out, r)
		}
	}
	return out
}

// Digest is the SHA-256 of the signed list, as a custodian records it
// beside a holding that stands on one of the list's removals, or ends
// because the list no longer has it.
func (l List) Digest() []byte {
	raw, _ := crypto.CanonicalJSON(l)
	sum := sha256.Sum256(raw)
	return sum[:]
}

// Is reports whether raw is this very list, in whatever form its JSON is
// written.
func (l List) Is(raw []byte) bool {
	var o List
	return json.Unmarshal(raw, &o) == nil && bytes.Equal(l.Digest(), o.Digest())
}

// Gate applies an operator list in front of a release policy: whatever
// the list refuses is refused before the inner policy is consulted.
//
// A gate made with NewGate applies one list for as long as it lives: it is
// for a release that is one decision. A gate made with NewLiveGate reads
// the list anew before every decision (ADR 0042, decision 10): it is for
// what releases over a time — a custodian's decision stays open for as long
// as the policy says, and a stop the operator issues in that time stops the
// next release. Safe for use by several goroutines.
type Gate struct {
	inner kms.KeyReleasePolicy
	read  func() (List, error)
	hold  func() (done func())

	mu   sync.Mutex
	list List
}

// NewGate wraps inner with list.
func NewGate(inner kms.KeyReleasePolicy, list List) *Gate {
	return &Gate{inner: inner, list: list}
}

// NewLiveGate wraps inner with the operator's list as it stands at each
// decision: first is the list as it was read when the gate was made, and
// read reads it anew, verified. A list that cannot be read releases
// nothing, and neither does one older than a list this gate has applied —
// a stop is not undone by putting an earlier list back —: the decision is
// then not taken, and whoever asked comes again (an operational error; no
// verdict is recorded of it).
func NewLiveGate(inner kms.KeyReleasePolicy, first List, read func() (List, error)) *Gate {
	return &Gate{inner: inner, list: first, read: read}
}

// HeldBy has the gate hold back, by hold, any other list from coming into
// force on this host between its answer and the record of the release it was
// asked for (kms.HeldPolicy).
func (g *Gate) HeldBy(hold func() (done func())) *Gate {
	g.hold = hold
	return g
}

// Hold implements kms.HeldPolicy.
func (g *Gate) Hold() (done func()) {
	if g.hold == nil {
		return func() {}
	}
	return g.hold()
}

// current is the list this decision is taken under: the one the gate was
// made with, or — of a gate that reads the list anew — the list as it
// stands now.
func (g *Gate) current() (List, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.read == nil {
		return g.list, nil
	}
	list, err := g.read()
	switch {
	case err != nil:
		return List{}, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			"revocation: the operator's stop list could not be read, and without a valid list nothing is released", err)
	case list.Serial < g.list.Serial:
		return List{}, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("revocation: the operator's stop list is serial %d, older than serial %d already applied (rollback refused): nothing is released under it", list.Serial, g.list.Serial), nil)
	}
	g.list = list
	return list, nil
}

// AuthorizeKeyRelease implements kms.KeyReleasePolicy.
func (g *Gate) AuthorizeKeyRelease(kind tee.Provider, measurement []byte, decision ids.DecisionID, keyIDs []ids.KeyID) (kms.PolicyVerdict, error) {
	list, err := g.current()
	if err != nil {
		return kms.PolicyVerdict{}, err
	}
	if denied, why := list.Denies(kind, measurement); denied {
		return kms.PolicyVerdict{Authorized: false, Reason: why}, nil
	}
	return g.inner.AuthorizeKeyRelease(kind, measurement, decision, keyIDs)
}

// PolicyVersion implements kms.KeyReleasePolicy. It names the list's
// serial alongside the inner policy's version, so every release
// decision on record says which operator list it was made under: of a
// gate that reads the list anew, the list its last decision was taken
// under.
func (g *Gate) PolicyVersion() string {
	version, _ := g.Under()
	return version
}

// Under implements kms.ListedPolicy.
func (g *Gate) Under() (version string, list kms.PolicyList) {
	g.mu.Lock()
	under := g.list.Under()
	g.mu.Unlock()
	return fmt.Sprintf("%s;revocation=%d", g.inner.PolicyVersion(), under.StopSerial),
		kms.PolicyList{StopSHA256: under.StopSHA256, StopKeyID: under.StopKeyID, StopKeySHA256: under.StopKeySHA256}
}
