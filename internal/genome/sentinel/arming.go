// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// ArmingSchema is the schema of an arming record, and ArmingFile the
// outbox file that holds the one a sentinel stands on.
const (
	ArmingSchema = "vault-genome/sentinel-arming/v1"
	ArmingFile   = "arming.json"
)

// MaxArmedWires bounds how many tripwires an arming record names.
const MaxArmedWires = 1024

// Wire kinds, as a trip and an arming record name them.
const (
	wirePath  = "path"
	wireProbe = "probe"
)

// ArmedWire is one tripwire as it was armed: what is watched and, for a
// path, what it was then.
type ArmedWire struct {
	// Wire is "path" or "probe".
	Wire string `json:"wire"`
	// Target is the path, absolute, or the probe's command.
	Target string `json:"target"`
	// Baseline is the digest the path had when it was armed (PathWire).
	Baseline string `json:"baseline,omitempty"`
	// Argv is the probe's command, word by word.
	Argv []string `json:"argv,omitempty"`
}

// same reports whether b is the same tripwire: the same kind over the same
// path or the same command. What the path was when it was armed is not
// part of which wire it is.
func (a ArmedWire) same(b ArmedWire) bool {
	return a.Wire == b.Wire && a.Target == b.Target && slices.Equal(a.Argv, b.Argv)
}

func (a ArmedWire) validate() error {
	switch {
	case a.Target == "":
		return errors.New("sentinel: an armed tripwire names what it watches")
	case a.Wire == wirePath && (!hexDigestRE.MatchString(a.Baseline) || len(a.Argv) != 0 || !filepath.IsAbs(a.Target)):
		return fmt.Errorf("sentinel: the armed path %q has an absolute path and the digest it was armed with, and no command", a.Target)
	case a.Wire == wireProbe && (len(a.Argv) == 0 || a.Baseline != "" || a.Target != strings.Join(a.Argv, " ")):
		return fmt.Errorf("sentinel: the armed probe %q has its command, word by word, and no digest", a.Target)
	case a.Wire != wirePath && a.Wire != wireProbe:
		return fmt.Errorf("sentinel: an armed tripwire of kind %q", a.Wire)
	}
	return nil
}

// Arming is the sentinel's signed statement of what its tripwires were
// armed with: every wire, and for a path the digest it had at that moment.
// It is written once, when the sentinel is first armed in an outbox, and a
// sentinel that is started again holds its wires to it, not to what it
// finds — what was changed while it was down fires at its first tick.
// Nothing replaces it but the operator's own act (Rearm), and the digest
// of the arming a sentinel stands on is in every heartbeat and every
// compromise report it writes: a policy that names that digest counts
// nothing said on another.
type Arming struct {
	Schema   string    `json:"schema"`
	Sentinel string    `json:"sentinel"`
	ArmedAt  time.Time `json:"armed_at"`
	// Wires are the tripwires, in the order the sentinel was given them.
	Wires []ArmedWire `json:"wires"`
	// Replaces is the digest of the arming this one took the place of;
	// absent in the first of an outbox.
	Replaces string `json:"replaces,omitempty"`
	// Attestation is the primary's TEE report over this record, when the
	// sentinel attests.
	Attestation *Attestation `json:"attestation,omitempty"`
	// Alg is the signature suite the record was signed under (ADR 0031):
	// absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature,omitempty"`
}

func (a Arming) validate() error {
	switch {
	case a.Schema != ArmingSchema:
		return fmt.Errorf("sentinel: schema %q, want %q", a.Schema, ArmingSchema)
	case !sentinelIDRE.MatchString(a.Sentinel):
		return fmt.Errorf("sentinel: %q is not a sentinel key id", a.Sentinel)
	case a.ArmedAt.IsZero():
		return errors.New("sentinel: an arming record says when the tripwires were armed")
	case len(a.Wires) > MaxArmedWires:
		return fmt.Errorf("sentinel: an arming record of %d tripwires; at most %d", len(a.Wires), MaxArmedWires)
	case a.Replaces != "" && !hexDigestRE.MatchString(a.Replaces):
		return errors.New("sentinel: malformed digest of the arming replaced")
	}
	for i, w := range a.Wires {
		if err := w.validate(); err != nil {
			return err
		}
		for _, other := range a.Wires[:i] {
			if w.same(other) {
				return fmt.Errorf("sentinel: an arming record names the %s tripwire %q twice", w.Wire, w.Target)
			}
		}
	}
	return a.Attestation.validate()
}

func (a Arming) unsigned() any              { a.Signature = nil; return a }
func (a Arming) unattested() any            { a.Signature, a.Alg, a.Attestation = nil, "", nil; return a }
func (a Arming) attestation() *Attestation  { return a.Attestation }
func (a Arming) signature() []byte          { return a.Signature }
func (a Arming) alg() crypto.SignatureSuite { return a.Alg }
func (a Arming) sentinel() string           { return a.Sentinel }

// Digest names the arming: the SHA-256 (hex) of its canonical form without
// signature and without the TEE's report — who armed, when, which wires
// and with what. It is what a heartbeat carries and a policy pins.
func (a Arming) Digest() string {
	a.Schema = ArmingSchema
	msg, err := crypto.CanonicalJSON(a.unattested())
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:])
}

// AttestArming attaches the primary TEE's report over the arming record;
// sign it afterwards, so the signature covers the report.
func AttestArming(a Arming, producer tee.Producer, kind tee.Provider) (Arming, error) {
	a.Schema = ArmingSchema
	att, err := attest(a, producer, kind)
	a.Attestation = att
	return a, err
}

// Attested verifies the arming record's attestation under verifier and
// returns the measurement the primary's TEE attests; ErrUnattested when
// the record carries none.
func (a Arming) Attested(verifier tee.Verifier) (tee.Measurement, error) {
	return verifyAttestation(a, verifier)
}

// SignArming signs the arming record with the sentinel key.
func SignArming(a Arming, key *crypto.SigningKey) (Arming, error) {
	a.Schema = ArmingSchema
	a.Alg = crypto.RecordAlg(key.Suite())
	sig, err := signatureOver(a, key)
	a.Signature = sig
	return a, err
}

// ParseArming decodes an arming record and accepts it only if it is well
// formed and verifies under pub.
func ParseArming(raw []byte, pub crypto.SuitePublicKey) (Arming, error) {
	var a Arming
	if err := decode(raw, &a); err != nil {
		return Arming{}, err
	}
	return a, verify(a, pub)
}

// ReadArming reads the arming record an outbox holds, and its raw bytes.
// ErrAbsent when it holds none; one that is present and does not verify
// is an error, never ErrAbsent.
func ReadArming(dir string, pub crypto.SuitePublicKey) (Arming, []byte, error) {
	raw, err := readRecord(dir, ArmingFile)
	if err != nil {
		return Arming{}, nil, err
	}
	a, err := ParseArming(raw, pub)
	return a, raw, err
}

// replacedArmingName is the outbox file an arming record is kept under
// once another has taken its place: the record of a change stays.
// unverifiedArmingName is the one a file is kept under that stood where
// the arming record does and was none of this sentinel's, by the SHA-256
// of its bytes: what a rearm found there is not thrown away.
func replacedArmingName(digest string) string {
	return "arming-" + digest[:16] + ".json"
}

func unverifiedArmingName(sum string) string {
	return "arming-unverified-" + sum[:16] + ".json"
}

// armer is what arming needs of a sentinel's configuration.
type armer struct {
	outbox       string
	key          *crypto.SigningKey
	attestor     tee.Producer
	attestorKind tee.Provider
	wires        []Wire
	// given is the arming record to stand on in an outbox the sentinel has
	// not run in (Config.Arming).
	given []byte
	now   func() time.Time
}

func (cfg Config) armer() armer {
	return armer{outbox: cfg.Outbox, key: cfg.Key, attestor: cfg.Attestor, attestorKind: cfg.AttestorKind, wires: cfg.Wires, given: cfg.Arming, now: cfg.Clock}
}

// worked reports whether the sentinel has run in the outbox before: it
// holds a seal record, a heartbeat or a compromise report. Whether those
// verify is not asked — a file that was this sentinel's and was spoiled
// still says that something ran here. An outbox that cannot be listed is
// not taken for one that holds none.
func worked(dir string) (bool, error) {
	for _, name := range []string{HeartbeatFile, CompromiseFile} {
		if _, err := readRecord(dir, name); !errors.Is(err, ErrAbsent) {
			return true, nil
		}
	}
	held, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("sentinel: whether it has run in %s before cannot be told: %w", dir, err)
	}
	return slices.ContainsFunc(held, func(e os.DirEntry) bool { return recordNameRE.MatchString(e.Name()) }), nil
}

// make arms every wire on what it finds and returns the arming record of
// it, signed, and its bytes: the first of an outbox, or, with replaces,
// the one that takes the place of the arming of that digest. Nothing is
// written.
func (ar armer) make(replaces string) (Arming, []byte, error) {
	a := Arming{Sentinel: KeyID(ar.key.Public()), ArmedAt: ar.now().UTC(), Replaces: replaces, Wires: []ArmedWire{}}
	for _, w := range ar.wires {
		if err := w.Arm(); err != nil {
			return Arming{}, nil, err
		}
		armed := w.Armed()
		if slices.ContainsFunc(a.Wires, armed.same) {
			return Arming{}, nil, fmt.Errorf("sentinel: the %s tripwire %q is given twice", armed.Wire, armed.Target)
		}
		a.Wires = append(a.Wires, armed)
	}
	var err error
	if ar.attestor != nil {
		// An arming the chip will not vouch for is not written: the sentinel
		// does not stand on a baseline it cannot show was taken on its chip.
		if a, err = AttestArming(a, ar.attestor, ar.attestorKind); err != nil {
			return Arming{}, nil, err
		}
	}
	if a, err = SignArming(a, ar.key); err != nil {
		return Arming{}, nil, err
	}
	raw, err := encode(a)
	return a, raw, err
}

// standOn puts the arming record it is given on record in an outbox the
// sentinel has not run in, and holds the tripwires to it as a start holds
// them to the record it finds (Config.Arming).
func (ar armer) standOn() (Arming, error) {
	a, err := ar.givenArming()
	if err != nil {
		return Arming{}, err
	}
	if err := ar.adopt(a); err != nil {
		return Arming{}, err
	}
	return a, writeAtomic(ar.outbox, ArmingFile, ar.given, true)
}

// givenArming is the arming record the start is given, under the
// sentinel's key.
func (ar armer) givenArming() (Arming, error) {
	a, err := ParseArming(ar.given, ar.key.Public())
	if err != nil {
		return Arming{}, fmt.Errorf("sentinel: the arming record given does not check out: %w", err)
	}
	return a, nil
}

// holdsGiven holds the arming record an outbox holds to the one the start
// is given, when it is given one: the start stands on that arming — the
// one the policy names; a sentinel on another reports what the
// custodians do not count — and takes no other in its place.
func (ar armer) holdsGiven(found Arming) error {
	if ar.given == nil {
		return nil
	}
	given, err := ar.givenArming()
	if err != nil {
		return err
	}
	if given.Digest() != found.Digest() {
		return fmt.Errorf("sentinel: %s holds the arming %s, and this start is given the arming %s: a start stands on the arming it is given, and on no other. Look at what changed; an arming is changed by the operator, with `acpctl sentinel rearm` and a policy that names it",
			filepath.Join(ar.outbox, ArmingFile), found.Digest(), given.Digest())
	}
	return nil
}

// first arms the wires and writes the first arming record of an outbox.
func (ar armer) first() (Arming, error) {
	a, raw, err := ar.make("")
	if err != nil {
		return Arming{}, err
	}
	return a, writeAtomic(ar.outbox, ArmingFile, raw, true)
}

// adopt arms every wire with what the record keeps of it, in place of
// arming it on what is there now. The wires given must be those of the
// record, each once, in any order: a wire that was taken out, or put in,
// is a change of the arming, and that is not this start's to make.
func (ar armer) adopt(a Arming) error {
	armed, err := a.match(ar.wires)
	if err != nil {
		return err
	}
	for i, w := range ar.wires {
		if err := w.Adopt(armed[i]); err != nil {
			return err
		}
	}
	return nil
}

// Fits says whether wires are the tripwires the arming was armed with —
// each once, in any order, none put in and none taken out —: what a start
// holds them to before it adopts what each was armed with. A fleet server
// holds the tripwires it is configured with to the arming its policy
// names when it starts, and not first at a move (ADR 0044, decision 1).
func (a Arming) Fits(wires []Wire) error {
	_, err := a.match(wires)
	return err
}

// match is the armed wire of the arming each of wires is, in their order.
func (a Arming) match(wires []Wire) ([]ArmedWire, error) {
	left := slices.Clone(a.Wires)
	armed := make([]ArmedWire, len(wires))
	for n, w := range wires {
		given := w.Armed()
		for _, earlier := range wires[:n] {
			if given.same(earlier.Armed()) {
				return nil, fmt.Errorf("sentinel: the %s tripwire %q is given twice", given.Wire, given.Target)
			}
		}
		i := slices.IndexFunc(left, given.same)
		if i < 0 {
			return nil, fmt.Errorf("sentinel: the %s tripwire %q is not one this sentinel was armed with (%s, armed %s): the tripwires are changed with `acpctl sentinel rearm`, by the operator, and not by a start",
				given.Wire, given.Target, ArmingFile, a.ArmedAt.Format(time.RFC3339))
		}
		armed[n] = left[i]
		left = slices.Delete(left, i, i+1)
	}
	if len(left) > 0 {
		return nil, fmt.Errorf("sentinel: this sentinel was armed with the %s tripwire %q (%s, armed %s) and is started without it: the tripwires are changed with `acpctl sentinel rearm`, by the operator, and not by a start",
			left[0].Wire, left[0].Target, ArmingFile, a.ArmedAt.Format(time.RFC3339))
	}
	return armed, nil
}

// arm is what a start does with the tripwires. In an outbox the sentinel
// has not run in, it arms them on what it finds and puts that on record —
// or stands on the arming record it is given. In one that holds its arming
// record, it holds them to the record — the one it is given, when it is
// given one. And in one it has run in whose
// arming record is gone, it does not start: what the wires were armed with
// is not known, and what is there now may be what an intruder left.
func (ar armer) arm() (Arming, error) {
	a, _, err := ReadArming(ar.outbox, ar.key.Public())
	switch {
	case err == nil:
		if err := ar.holdsGiven(a); err != nil {
			return Arming{}, err
		}
		return a, ar.adopt(a)
	case !errors.Is(err, ErrAbsent):
		return Arming{}, fmt.Errorf("sentinel: the arming record in %s does not check out: %w", ar.outbox, err)
	}
	ran, err := worked(ar.outbox)
	switch {
	case err != nil:
		return Arming{}, err
	case ran:
		return Arming{}, fmt.Errorf("sentinel: %s holds this sentinel's records and no arming record (%s): what its tripwires were armed with is gone, and it does not arm them anew on what it finds. Look at what changed; then `acpctl sentinel rearm`, and a policy that names the new arming", ar.outbox, ArmingFile)
	}
	if ar.given != nil {
		return ar.standOn()
	}
	return ar.first()
}

// Arm arms the tripwires of cfg in an outbox the sentinel has not run in,
// and returns the arming record it wrote: what `acpctl sentinel arm` does,
// so that the operator's policy can name the arming before the sentinel
// watches under it. Source, interval and what the keys go to are not
// looked at.
func Arm(cfg Config) (Arming, error) {
	ar, err := cfg.armerFor()
	if err != nil {
		return Arming{}, err
	}
	if err := os.MkdirAll(ar.outbox, 0o755); err != nil {
		return Arming{}, err
	}
	switch a, _, err := ReadArming(ar.outbox, ar.key.Public()); {
	case err == nil:
		return Arming{}, fmt.Errorf("sentinel: %s holds an arming record already (armed %s): a sentinel is armed once; changing its tripwires is `acpctl sentinel rearm`", ar.outbox, a.ArmedAt.Format(time.RFC3339))
	case !errors.Is(err, ErrAbsent):
		return Arming{}, fmt.Errorf("sentinel: %s holds an arming record already, and it does not check out: %w", ar.outbox, err)
	}
	return ar.arm()
}

// Rearm arms the tripwires of cfg as they are now in an outbox the
// sentinel has run in, in place of what they were armed with: the
// operator's act, after a change the operator made — the sentinel's own
// binary was updated, a credential was rotated, a wire was added. The
// arming replaced is kept beside the new one, which names it. Until the
// operator's policy names the new arming, nothing the sentinel says on it
// counts under a policy that names the old.
//
// It is also how an outbox that holds no arming record comes to hold one:
// the record is gone and the operator has looked at what changed, or the
// outbox is of a release that kept none. The new arming then replaces
// none, and names none. A file that stands where the record should and
// does not verify is no record of this sentinel's: it is kept beside the
// new one under a name that says so.
//
// It is refused while the sentinel may be running — the newest heartbeat
// does not say it was stopped — in an outbox a compromise report closed,
// and in one the sentinel has not run in, which `acpctl sentinel arm`
// arms.
func Rearm(cfg Config) (Arming, error) {
	ar, err := cfg.armerFor()
	if err != nil {
		return Arming{}, err
	}
	pub := ar.key.Public()
	if _, err := readRecord(ar.outbox, CompromiseFile); !errors.Is(err, ErrAbsent) {
		return Arming{}, fmt.Errorf("sentinel: %s holds a compromise report: this outbox is closed, and its tripwires are not armed again", ar.outbox)
	}
	// What stands where the arming record does: the sentinel's own record,
	// which the new one names; nothing; or a file that is not its record.
	var replaces, keepAs string
	old, raw, err := ReadArming(ar.outbox, pub)
	switch {
	case err == nil:
		replaces = old.Digest()
		keepAs = replacedArmingName(replaces)
	case errors.Is(err, ErrAbsent):
		ran, err := worked(ar.outbox)
		switch {
		case err != nil:
			return Arming{}, err
		case !ran:
			return Arming{}, fmt.Errorf("sentinel: the sentinel has not run in %s: there is no arming to change; it is armed with `acpctl sentinel arm`", ar.outbox)
		}
	case raw != nil:
		sum := sha256.Sum256(raw)
		keepAs = unverifiedArmingName(hex.EncodeToString(sum[:]))
	default:
		return Arming{}, fmt.Errorf("sentinel: the arming record in %s cannot be read: %w", ar.outbox, err)
	}
	switch h, _, err := ReadHeartbeat(ar.outbox, pub); {
	case errors.Is(err, ErrAbsent):
	case err != nil:
		return Arming{}, fmt.Errorf("sentinel: the heartbeat in %s does not verify (%w): whether the sentinel is stopped is not known", ar.outbox, err)
	case h.Status != StatusStopped:
		return Arming{}, fmt.Errorf("sentinel: the newest heartbeat in %s says %q, not %q: stop the sentinel before its tripwires are armed again. One that died without a word is not armed again in its outbox: the authority fails over on its silence, and what runs here next starts an outbox of its own", ar.outbox, h.Status, StatusStopped)
	case !h.Ended():
		return Arming{}, fmt.Errorf("sentinel: the newest heartbeat in %s says the sentinel halted (%s) and runs on: stop it before its tripwires are armed again", ar.outbox, h.Halt.Reason)
	}
	// The wires are armed first: a rearm that cannot arm one of them leaves
	// the outbox as it was. Then what stood there is put beside, and the
	// new record takes its place.
	a, fresh, err := ar.make(replaces)
	if err != nil {
		return Arming{}, err
	}
	if keepAs != "" {
		if err := writeAtomic(ar.outbox, keepAs, raw, false); err != nil {
			return Arming{}, err
		}
	}
	return a, writeAtomic(ar.outbox, ArmingFile, fresh, false)
}

// armerFor checks what arming needs of cfg.
func (cfg Config) armerFor() (armer, error) {
	switch {
	case cfg.Outbox == "" || cfg.Key == nil || !cfg.Key.Suite().Valid():
		return armer{}, errors.New("sentinel: outbox and sentinel key required")
	case (cfg.Attestor == nil) != (cfg.AttestorKind == ""):
		return armer{}, errors.New("sentinel: attestor and attestor kind go together")
	case cfg.Arming != nil:
		return armer{}, errors.New("sentinel: an arming record to stand on is a start's (Config.Arming): arm and rearm make one")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return cfg.armer(), nil
}
