// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package revocation

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// Under is the operator's list that an act of a host was done under, as the
// record of that act names it. Every payload that names one embeds it. The
// host is held to all of it when it reads its list again: to the serial, to
// the digest (List.Digest, in hex), since two lists can have one serial, and
// to who signed the list (Holder). Zero where there was no list.
type Under struct {
	StopSerial uint64 `json:"stop_serial,omitempty"`
	StopSHA256 string `json:"stop_sha256,omitempty"`
	// StopKeyID is the name that the list is signed under, and StopKeySHA256
	// the SHA-256, in hex, of the key that its signature was verified with.
	StopKeyID     string `json:"stop_key_id,omitempty"`
	StopKeySHA256 string `json:"stop_key_sha256,omitempty"`
}

// Under is l as the list that an act is done under.
func (l List) Under() Under {
	if l.Serial == 0 {
		return Under{}
	}
	u := Under{StopSerial: l.Serial, StopSHA256: hex.EncodeToString(l.Digest())}
	if !l.by.IsZero() {
		u.StopKeyID, u.StopKeySHA256 = l.SigningKeyID, keyDigest(l.by.Bytes)
	}
	return u
}

// newest is what a host knows of the operator's stop by one record that names
// the list u.
func (u Under) newest() Newest {
	n := Newest{Serial: u.StopSerial, Digest: u.StopSHA256}
	if u.StopKeyID != "" && u.StopKeySHA256 != "" {
		n.Holder = Holder{KeySHA256: u.StopKeySHA256, SignsAs: u.StopKeyID}
	}
	return n
}

// keyDigest is the SHA-256, in hex, of a public key's bytes.
func keyDigest(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

// Newest is what a host remembers of the operator's stop, as its audit log
// has it: the newest list it went by, which the one in its place is held to,
// and who holds the stop.
type Newest struct {
	// Serial is that list's serial, 0 where the host went by none.
	Serial uint64 `json:"serial,omitempty"`
	// Digest is that list's (List.Digest), in hex: it tells the list from any
	// other of its serial. A record of v0.15.0 or before gives none.
	Digest string `json:"digest,omitempty"`
	// Signed is the list as the operator signed it, which the record of a
	// list a person put in force holds; nil where it is not on the record.
	Signed []byte `json:"list,omitempty"`
	// SHA256 is the digest (FileDigest) of that list's file where the record
	// gives no more of it: a console of v0.15.0 recorded no more.
	SHA256 string `json:"list_sha256,omitempty"`
	// Replaces is the digest (FileDigest) of the file whose place Signed
	// took; empty where there was none.
	Replaces string `json:"replaces_sha256,omitempty"`
	// Holder is who signs this host's lists.
	Holder Holder `json:"holder,omitzero"`
}

// Holder is who signs a host's lists: whoever signed the newest that it went
// by, or, where there is none yet, the first owner of a server's console, to
// whom it gave the stop.
type Holder struct {
	// KeySHA256 is the SHA-256, in hex, of the key they sign with.
	KeySHA256 string `json:"key_sha256,omitempty"`
	// KeyHex is the key itself, where this host read it or a console recorded
	// it: a record of what was done under a list has its digest alone.
	KeyHex string `json:"key_hex,omitempty"`
	// KeySuite is that key's signature suite, where it is not Ed25519.
	KeySuite crypto.SignatureSuite `json:"key_suite,omitempty"`
	// SignsAs is the name under which the host takes their lists. A console of
	// v0.15.0 did not record it.
	SignsAs string `json:"signs_as,omitempty"`
}

// HolderOf is whoever signs with that key under that name. A list that nobody
// verified has no key, and no holder.
func HolderOf(key crypto.SuitePublicKey, signsAs string) Holder {
	if len(key.Bytes) == 0 {
		return Holder{}
	}
	return Holder{KeySHA256: keyDigest(key.Bytes), KeyHex: hex.EncodeToString(key.Bytes), KeySuite: crypto.RecordAlg(key.Suite), SignsAs: signsAs}
}

// holderOf is HolderOf for a person's key, as a console records it.
func holderOf(keyHex, signsAs string) Holder {
	key, _ := hex.DecodeString(keyHex) // what is no key names nobody
	return HolderOf(crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: key}, signsAs)
}

// Key is the key they sign with, where it is known whole.
func (h Holder) Key() (key crypto.SuitePublicKey, err error) {
	if key.Bytes, err = hex.DecodeString(h.KeyHex); err == nil {
		key.Suite, err = crypto.RecordSuite(h.KeySuite)
	}
	return key, err
}

// AsRead is a list that was read in its place, and stood.
func AsRead(l List) Newest {
	n := l.Under().newest()
	n.Holder = HolderOf(l.by, l.SigningKeyID)
	return n
}

// AsBrought is a list as its holder brought it to a console: signed is what
// they brought, and replaces the digest (FileDigest) of the file whose place
// it takes.
func AsBrought(l List, signed []byte, replaces string) Newest {
	n := AsRead(l)
	n.Signed, n.Replaces = signed, replaces
	return n
}

// Under is the newest list as the one that an act is done under. Whatever
// gave its digest said who signed it as well; where a console of v0.15.0
// recorded its number alone, the holder may be known by a list before it.
func (n Newest) Under() Under {
	u := Under{StopSerial: n.Serial, StopSHA256: n.Digest}
	if n.Digest != "" && n.Holder.SignsAs != "" {
		u.StopKeyID, u.StopKeySHA256 = n.Holder.SignsAs, n.Holder.KeySHA256
	}
	return u
}

// has reports whether l, read as raw, is the newest list itself; known is
// false where no more than its serial is known.
func (n Newest) has(l List, raw []byte) (is, known bool) {
	switch {
	case n.Digest != "":
		return l.Under().StopSHA256 == n.Digest, true
	case n.SHA256 != "":
		return FileDigest(raw) == n.SHA256, true
	}
	return false, false
}

// FileDigest is the SHA-256, in hex, of a stop list's file as it was read;
// empty for a file that is not there, or that holds nothing.
func FileDigest(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// SignedUnder is the name the newest list is signed under, where the record
// holds that list; empty otherwise.
func (n Newest) SignedUnder() string {
	l, _ := decode(n.Signed) // one that is not there has no name
	return l.SigningKeyID
}

// Take goes on to what o has, which the record says after what n has: to its
// list, where that is newer, or is the same and more is known of it, and to
// its holder of the stop, where it names one and not by a list that is older.
// Of the same holder everything stays known that o does not say.
func (n *Newest) Take(o Newest) {
	holder := o.Holder
	switch was := n.Holder; {
	case holder.KeySHA256 == "", was.KeySHA256 != "" && o.Serial > 0 && o.Serial < n.Serial:
		holder = was
	case holder.KeySHA256 == was.KeySHA256:
		if holder.KeyHex == "" {
			holder.KeyHex, holder.KeySuite = was.KeyHex, was.KeySuite
		}
		holder.SignsAs = cmp.Or(holder.SignsAs, was.SignsAs)
	}
	switch {
	case o.Serial > n.Serial, o.Serial == n.Serial && n.Signed == nil && o.Signed != nil:
		*n = o
	case o.Serial == n.Serial && n.Signed == nil:
		n.Digest, n.SHA256 = cmp.Or(n.Digest, o.Digest), cmp.Or(n.SHA256, o.SHA256)
	}
	n.Holder = holder
}

// Fits holds the key by which a host takes the operator's lists (by) to the
// one that its record has for the same name. The key's file may have been
// replaced: a list signed with another key would lift a stop that its holder
// did not lift. A new key takes a new name in the host's configuration, and
// what the record has under the name before it binds it to nothing.
func (h Holder) Fits(by Signer) error {
	if !by.GoesBy(h.SignsAs) || keyDigest(by.Key.Bytes) == h.KeySHA256 {
		return nil
	}
	return fmt.Errorf("revocation: this is not the key that signs the lists under %q by this host's record: a new key takes a new key ID", h.SignsAs)
}

// ErrRollback says that the list in its place is not the newest a host went
// by: nothing is released under it. A new list takes a higher serial.
var ErrRollback = errors.New("rollback refused")

// AnotherHosts says that the list in its place can be another host's: nothing
// is released under it. The operator signed it all the same, and may sign the
// next one over it.
type AnotherHosts struct {
	List   List
	Signed []byte
	own    string // the name under which this host would take it
}

// Error implements error.
func (e *AnotherHosts) Error() string {
	return fmt.Sprintf("revocation: list serial %d is signed under %q, as lists of other hosts are, and is not on this host's record (a list of another host's is not taken): one that is put here by hand is signed under %q", e.List.Serial, e.List.SigningKeyID, e.own)
}

// InForce is the list in force on a host that went by n and reads raw where
// its list is kept (nil: there is no file), held to the operator's key, and
// how the operator signed it.
//
// Where raw is the very file that the newest list took the place of, the
// newest is in force: the host was cut off between the record of it and its
// file, or the file was put back. Any other list that is not the newest is
// refused, and nothing is released: a list the operator signed with too low
// a serial is not passed over in silence, whatever it stops. So is a list
// under a name that is not this host's own, where the record names the newest
// and this is another (AnotherHosts): the operator may have signed it for
// another host, and it would lift a stop here that they did not lift. Where
// the record names none there is no stop to lift, and the first list may have
// the name that hosts share (Signer.Shared).
func (n Newest) InForce(raw []byte, by Signer) (List, []byte, error) {
	if n.Signed != nil && FileDigest(raw) == n.Replaces {
		raw = n.Signed
	}
	l, err := decode(raw)
	if err != nil {
		return List{}, nil, err
	}
	name := by.KeyID
	if by.knows(l.SigningKeyID) {
		name = l.SigningKeyID
	}
	if l, err = l.signedBy(by.Key, name); err != nil {
		return List{}, nil, err
	}
	is, known := n.has(l, raw)
	switch {
	case l.Serial < n.Serial:
		return List{}, nil, fmt.Errorf("revocation: list serial %d is older than serial %d this host went by (%w)", l.Serial, n.Serial, ErrRollback)
	case l.Serial == n.Serial && known && !is:
		return List{}, nil, fmt.Errorf("revocation: this is another list of serial %d than the one this host went by (%w)", n.Serial, ErrRollback)
	case name != by.KeyID && !is && (name != by.Shared || n.Serial > 0 && l.Serial > n.Serial):
		return List{}, nil, &AnotherHosts{List: l, Signed: raw, own: by.KeyID}
	}
	return l, raw, nil
}

// The actions of a CONSOLE_ACTION record that put a list of the operator's
// in force: the first list of whoever holds the stop, a stop, and a list
// that stops nothing.
const (
	ActionStopReady  = "stop_ready"
	ActionStopSet    = "stop_set"
	ActionStopLifted = "stop_lifted"
)

var serialInPolicyVersion = regexp.MustCompile(`;revocation=(\d+)$`)

// OnRecord is what a host remembers of the operator's stop by the events of
// its audit log, in their order. They should come from a verified log.
func OnRecord(events []audit_event.AuditEvent) Newest {
	var n Newest
	for _, e := range events {
		n.Take(Named(e))
	}
	return n
}

// Named is what one record of a host's audit log says of the operator's stop:
// the list that the host went by, and who signs its lists; zero where it says
// neither. A kind of record that comes to name a list is added here: what it
// says is lost to the host that starts again otherwise.
func Named(e audit_event.AuditEvent) Newest {
	switch e.Kind {
	case audit_event.KindKeyReleaseAuthorized, audit_event.KindKeyReleaseDenied:
		// The policy a release was decided under names the list last.
		var p struct {
			PolicyVersion string `json:"policy_version"`
			kms.PolicyList
		}
		if json.Unmarshal(e.Payload, &p) != nil {
			return Newest{}
		}
		if m := serialInPolicyVersion.FindStringSubmatch(p.PolicyVersion); m != nil {
			if serial, err := strconv.ParseUint(m[1], 10, 64); err == nil {
				return Under{StopSerial: serial, StopSHA256: p.StopSHA256, StopKeyID: p.StopKeyID, StopKeySHA256: p.StopKeySHA256}.newest()
			}
		}
	case audit_event.KindTrustEvaluated, audit_event.KindReleaseDecided, audit_event.KindFailoverDecided, audit_event.KindFailoverNotCompleted:
		// A gate job admitted or denied, its answer released or denied; a
		// custodian's decision declined, or closed, under the stop.
		var p Under
		if json.Unmarshal(e.Payload, &p) == nil {
			return p.newest()
		}
	case audit_event.KindCustodianLost, audit_event.KindCustodianHeard:
		// A custodian the operator removed, or removes no longer.
		var p struct {
			Removal struct {
				ListSerial    uint64 `json:"list_serial"`
				ListSHA256    string `json:"list_sha256"`
				ListKeyID     string `json:"list_key_id"`
				ListKeySHA256 string `json:"list_key_sha256"`
			} `json:"removal"`
		}
		if json.Unmarshal(e.Payload, &p) == nil {
			r := p.Removal
			return Under{StopSerial: r.ListSerial, StopSHA256: r.ListSHA256, StopKeyID: r.ListKeyID, StopKeySHA256: r.ListKeySHA256}.newest()
		}
	case audit_event.KindConsoleAction:
		return namedAtAConsole(e.Payload)
	case audit_event.KindAuditSegmentClosed:
		// What the closed segments name, to a host that reads the live one.
		var p struct {
			OperatorStop Newest `json:"operator_stop"`
		}
		if json.Unmarshal(e.Payload, &p) == nil {
			return p.OperatorStop
		}
	}
	return Newest{}
}

// namedAtAConsole is Named of what a person did at a console: a list that
// they put in force, or any other act, under the list that was in force. The
// first owner to come in is given the stop.
func namedAtAConsole(payload []byte) Newest {
	var p struct {
		Action       string `json:"action"`
		ByKeyHex     string `json:"by_key_hex"`
		PublicKeyHex string `json:"public_key_hex"`
		HoldsStop    bool   `json:"holds_stop"`
		SignAs       string `json:"sign_as"`
		Serial       uint64 `json:"serial"`
		List         []byte `json:"list"`
		ListSHA256   string `json:"list_sha256"`
		Replaces     string `json:"replaces_sha256"`
		Under
	}
	if json.Unmarshal(payload, &p) != nil {
		return Newest{}
	}
	switch p.Action {
	case ActionStopReady, ActionStopSet, ActionStopLifted:
		if l, err := decode(p.List); err == nil {
			n := AsBrought(l, p.List, p.Replaces)
			n.Holder = holderOf(p.ByKeyHex, l.SigningKeyID)
			return n
		}
		return Newest{Serial: p.Serial, SHA256: p.ListSHA256}
	}
	n := p.Under.newest()
	if p.HoldsStop {
		n.Holder = holderOf(p.PublicKeyHex, p.SignAs)
	}
	return n
}
