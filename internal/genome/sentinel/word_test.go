// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// wordRig is one custodian as a policy names it: a signing key, a TEE and
// a standing escrow key, and what a sentinel holds its word to.
type wordRig struct {
	t      *testing.T
	key    *crypto.SigningKey
	chip   *tee.Simulated
	check  WordCheck
	policy string
}

func newWordRig(t *testing.T) *wordRig {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	sentinelKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	chip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{0x22}, 32))
	must(t, err)
	policy := strings.Repeat("ab", 32)
	return &wordRig{t: t, key: key, chip: chip, policy: policy, check: WordCheck{
		PolicySerial: 7, PolicySHA256: policy, Sentinel: KeyID(sentinelKey.Public()),
		Custodian: "custodian-2", Index: 2, Key: key.Public(), Suite: kms.PolicyForThisProcess().Writes(),
		Verifier:     tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement()),
		Measurements: []string{hexOf(chip.Measurement())},
	}}
}

func hexOf(m tee.Measurement) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(m))
	for _, b := range m {
		out = append(out, digits[b>>4], digits[b&15])
	}
	return string(out)
}

// nextKey makes a key a word can offer, under the suite of this process.
func (r *wordRig) nextKey() (*escrow.PrivateKey, string) {
	r.t.Helper()
	k, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(r.t, err)
	pemBytes, err := escrow.PublicPEM(k.PublicKey())
	must(r.t, err)
	return k, string(pemBytes)
}

// word is a word of the rig's custodian that holds generation 4.
func (r *wordRig) word() Word {
	r.t.Helper()
	_, next := r.nextKey()
	return Word{
		PolicySerial: r.check.PolicySerial, PolicySHA256: r.policy, Sentinel: r.check.Sentinel,
		Custodian: r.check.Custodian, SigningKey: SigningKeyDigest(r.key.Public()), Index: r.check.Index,
		Seq: 3, At: time.Date(2026, 11, 18, 18, 0, 0, 0, time.UTC),
		Held: []HeldShare{
			{Generation: 3, KeyID: genomeKeyID(3), Sharing: strings.Repeat("3", 64)},
			{Generation: 4, KeyID: genomeKeyID(4), Sharing: strings.Repeat("4", 64)},
		},
		NextKeyPEM: next,
	}
}

func genomeKeyID(generation uint64) string {
	return "genome-aaaaaaaaaaaa-g" + string(rune('0'+generation)) + "-bbbbbbbbbbbb"
}

// said is the word as the custodian gives it: quoted by its chip, signed
// under its key, encoded.
func (r *wordRig) said(w Word) []byte {
	r.t.Helper()
	w, err := AttestWord(w, r.chip, tee.ProviderSimulated)
	must(r.t, err)
	return r.signed(w)
}

func (r *wordRig) signed(w Word) []byte {
	r.t.Helper()
	w, err := SignWord(w, r.key.Public(), r.key.Sign)
	must(r.t, err)
	raw, err := EncodeWord(w)
	must(r.t, err)
	return raw
}

// A word the custodian's chip quoted and its key signed is taken, and
// gives the key the next share goes to.
func TestWordIsTakenAsSaid(t *testing.T) {
	r := newWordRig(t)
	want := r.word()
	got, next, err := ParseWord(r.said(want), r.check)
	must(t, err)
	if got.Seq != 3 || got.Schema != WordSchema || got.Attestation == nil || len(got.Signature) == 0 {
		t.Fatalf("word %+v", got)
	}
	offered, err := want.NextKey()
	must(t, err)
	if !next.Equal(offered) {
		t.Fatal("the key ParseWord returns is not the key the word offers")
	}
	newest, ok := got.Newest()
	if !ok || newest.Generation != 4 {
		t.Fatalf("newest %+v %v", newest, ok)
	}
	holds := func(generation uint64, sharing string) bool {
		return slices.Contains(got.Held, HeldShare{Generation: generation, KeyID: genomeKeyID(generation), Sharing: strings.Repeat(sharing, 64)})
	}
	if !holds(3, "3") || holds(3, "4") || holds(5, "5") {
		t.Fatalf("the word taken says the custodian holds %+v", got.Held)
	}
	if _, ok := (Word{}).Newest(); ok {
		t.Fatal("a word that holds nothing has a newest generation")
	}
	if WordFile(2) != "custodian-2.word.json" {
		t.Fatalf("word file %q", WordFile(2))
	}
	if got.InForce != "" {
		t.Fatalf("a word of the policy's own set names the re-dealing %q", got.InForce)
	}
	// A word names the re-dealing its custodian's set in force came by,
	// under the custodian's signature and its chip's report: another in its
	// place is no word of the custodian's.
	in := r.word()
	in.InForce = strings.Repeat("c", 64)
	raw := r.said(in)
	got, _, err = ParseWord(raw, r.check)
	must(t, err)
	if got.InForce != in.InForce {
		t.Fatalf("the word names the re-dealing %q; it was said with %q", got.InForce, in.InForce)
	}
	moved := bytes.Replace(raw, []byte(in.InForce), []byte(strings.Repeat("d", 64)), 1)
	if bytes.Equal(moved, raw) {
		t.Fatal("the re-dealing is not where the word says it")
	}
	if _, _, err := ParseWord(moved, r.check); err == nil {
		t.Fatal("a word whose set in force was changed after it was signed is taken")
	}
}

// A word may report a share it could not take.
func TestWordReportsAFault(t *testing.T) {
	r := newWordRig(t)
	w := r.word()
	w.Faults = []ShareFault{{Generation: 5, KeyID: genomeKeyID(5), Reason: "the share does not check against the record's commitments"}}
	got, _, err := ParseWord(r.said(w), r.check)
	must(t, err)
	f, ok := got.FaultOn(5, genomeKeyID(5))
	if !ok || !strings.Contains(f.Reason, "does not check") {
		t.Fatalf("fault %+v %v", f, ok)
	}
	if _, ok := got.FaultOn(4, genomeKeyID(4)); ok {
		t.Fatal("a fault on a generation the word holds")
	}
}

// Each thing a word is held to, by name.
func TestWordRefusals(t *testing.T) {
	r := newWordRig(t)
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	twin, err := tee.NewSimulated([]byte("custodian-v2"), bytes.Repeat([]byte{0x22}, 32))
	must(t, err)

	// What the sentinel asks for decides.
	asked := func(change func(*WordCheck)) WordCheck {
		c := r.check
		change(&c)
		return c
	}
	raw := r.said(r.word())
	for name, tc := range map[string]struct {
		check WordCheck
		want  string
	}{
		"another policy serial":   {asked(func(c *WordCheck) { c.PolicySerial = 8 }), "this sentinel deals under serial 8"},
		"another policy":          {asked(func(c *WordCheck) { c.PolicySHA256 = "cd" }), "this sentinel deals under serial 7 (cd)"},
		"another sentinel":        {asked(func(c *WordCheck) { c.Sentinel = "sentinel-0123456789abcdef" }), "this sentinel is sentinel-0123456789abcdef"},
		"another custodian":       {asked(func(c *WordCheck) { c.Custodian = "custodian-3" }), "it was asked of custodian 2 (custodian-3)"},
		"another index":           {asked(func(c *WordCheck) { c.Index = 3 }), "it was asked of custodian 3"},
		"another signing key":     {asked(func(c *WordCheck) { c.Key = other.Public() }), "the policy's custodian 2 signs under"},
		"no verifier":             {asked(func(c *WordCheck) { c.Verifier = nil }), "no verifier"},
		"another chip":            {asked(func(c *WordCheck) { c.Verifier = tee.NewSimulatedVerifier(twin.PublicKey(), twin.Measurement()) }), "attestation does not verify"},
		"a measurement not named": {asked(func(c *WordCheck) { c.Measurements = []string{strings.Repeat("0", 64)} }), "which the policy does not pin for it"},
		"another suite's family":  {asked(func(c *WordCheck) { c.Suite = otherFamily(t, c.Suite) }), "its escrow key in the policy is under"},
	} {
		if _, _, err := ParseWord(raw, tc.check); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}

	// What the word says decides.
	for name, tc := range map[string]struct {
		change func(*Word)
		want   string
	}{
		"no policy":        {func(w *Word) { w.PolicySHA256 = "" }, "names the policy it is under"},
		"no serial":        {func(w *Word) { w.PolicySerial = 0 }, "names the policy it is under"},
		"no sentinel":      {func(w *Word) { w.Sentinel = "primary" }, "is not a sentinel key id"},
		"no custodian":     {func(w *Word) { w.Custodian = "" }, "names its custodian"},
		"a long custodian": {func(w *Word) { w.Custodian = strings.Repeat("c", 129) }, "names its custodian"},
		"index 0":          {func(w *Word) { w.Index = 0 }, "an index is 1 to 255"},
		"index 256":        {func(w *Word) { w.Index = 256 }, "an index is 1 to 255"},
		"no seq":           {func(w *Word) { w.Seq = 0 }, "seq and at required"},
		"a set in force by what is no re-dealing's ID": {func(w *Word) { w.InForce = "re-dealing-1" }, "names the re-dealing its custodian's set in force came by"},
		"a set in force by a short ID":                 {func(w *Word) { w.InForce = strings.Repeat("a", 63) }, "names the re-dealing its custodian's set in force came by"},
		"no time":                                      {func(w *Word) { w.At = time.Time{} }, "seq and at required"},
		"held out of order":                            {func(w *Word) { w.Held[0], w.Held[1] = w.Held[1], w.Held[0] }, "in the order of their generations"},
		"held twice":                                   {func(w *Word) { w.Held[1] = w.Held[0] }, "in the order of their generations"},
		"another key's id":                             {func(w *Word) { w.Held[1].KeyID = genomeKeyID(9) }, "as the key of generation 4"},
		"not a key id":                                 {func(w *Word) { w.Held[1].KeyID = "key-4" }, "as the key of generation 4"},
		"no sharing":                                   {func(w *Word) { w.Held[1].Sharing = "abc" }, "names no sharing for generation 4"},
		"too many held":                                {func(w *Word) { w.Held = make([]HeldShare, MaxWordHeld+1) }, "at most 64 and 8"},
		"too many faults":                              {func(w *Word) { w.Faults = make([]ShareFault, MaxWordFaults+1) }, "at most 64 and 8"},
		"a fault no reason":                            {func(w *Word) { w.Faults = []ShareFault{{Generation: 5, KeyID: genomeKeyID(5)}} }, "a reason of 1 to 256 bytes"},
		"a fault long reason": {func(w *Word) {
			w.Faults = []ShareFault{{Generation: 5, KeyID: genomeKeyID(5), Reason: strings.Repeat("r", 257)}}
		}, "a reason of 1 to 256 bytes"},
		"a fault wrong key": {func(w *Word) { w.Faults = []ShareFault{{Generation: 5, KeyID: genomeKeyID(6), Reason: "r"}} }, "as the key of generation 5"},
		"held and faulted":  {func(w *Word) { w.Faults = []ShareFault{{Generation: 4, KeyID: genomeKeyID(4), Reason: "r"}} }, "both that its share is held and that it is not"},
		"faulted twice": {func(w *Word) {
			f := ShareFault{Generation: 5, KeyID: genomeKeyID(5), Reason: "r"}
			w.Faults = []ShareFault{f, f}
		}, "or the second twice"},
		"no next key":         {func(w *Word) { w.NextKeyPEM = "" }, "the word's next key"},
		"a key that is none":  {func(w *Word) { w.NextKeyPEM = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n" }, "the word's next key"},
		"an attestation kind": {func(w *Word) { w.Attestation = &Attestation{Kind: "abacus", Evidence: []byte{1}} }, "attestation kind"},
	} {
		w := r.word()
		tc.change(&w)
		if _, err := SignWord(w, r.key.Public(), r.key.Sign); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: sign: %v, want %q", name, err, tc.want)
		}
		// And as a reader meets it: a word is validated before its signature is looked at.
		w.Schema = WordSchema
		enc, err := EncodeWord(w)
		must(t, err)
		if _, _, err := ParseWord(enc, r.check); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: parse: %v, want %q", name, err, tc.want)
		}
	}
}

// otherFamily is a KEM suite of another family than s.
func otherFamily(t *testing.T, s kms.Suite) kms.Suite {
	t.Helper()
	for _, o := range []kms.Suite{kms.SuiteHPKEX25519, kms.SuiteHPKEP384} {
		if !o.SameFamily(s) {
			return o
		}
	}
	t.Fatal("no KEM suite of another family")
	return ""
}

// A word is the custodian's only as its chip quoted it and its key signed
// it: not unsigned, not re-signed after a change, not under another key,
// not without the chip's report, not with a report moved from another
// word.
func TestWordVerifiesOnlyAsSaid(t *testing.T) {
	r := newWordRig(t)
	good := r.word()
	raw := r.said(good)
	parsed, _, err := ParseWord(raw, r.check)
	must(t, err)

	// A thief of the signing key changes the key the share goes to and
	// signs again: the chip's report binds the word as the chip saw it.
	_, mine := r.nextKey()
	forged := parsed
	forged.NextKeyPEM = mine
	if _, _, err := ParseWord(r.signed(forged), r.check); err == nil || !strings.Contains(err.Error(), "attestation does not verify") {
		t.Fatalf("a word with another key, signed again: %v", err)
	}

	// The same thief with a word and no report at all.
	bare := good
	bare.NextKeyPEM = mine
	if _, _, err := ParseWord(r.signed(bare), r.check); !errors.Is(err, ErrUnattested) {
		t.Fatalf("a word with no report: %v", err)
	}

	// A machine of the same image that is not the custodian: its own
	// signing key, its chip's report. Signed again under the stolen key
	// it still names the key it was made under.
	twinKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	twin := good
	twin.SigningKey = SigningKeyDigest(twinKey.Public())
	twin, err = AttestWord(twin, r.chip, tee.ProviderSimulated)
	must(t, err)
	twin.Alg = crypto.RecordAlg(r.key.Public().Suite)
	msg, err := crypto.CanonicalJSON(twin.unsigned())
	must(t, err)
	twin.Signature, err = r.key.Sign(msg)
	must(t, err)
	enc, err := EncodeWord(twin)
	must(t, err)
	if _, _, err := ParseWord(enc, r.check); err == nil || !strings.Contains(err.Error(), "the word names the signing key") {
		t.Fatalf("a twin's word signed under the stolen key: %v", err)
	}
	// And SignWord itself refuses to sign a word that names another key.
	if _, err := SignWord(twin, r.key.Public(), r.key.Sign); err == nil || !strings.Contains(err.Error(), "the word names the signing key") {
		t.Fatalf("SignWord of a word that names another key: %v", err)
	}

	// The chip's report without the custodian's signature: changed, absent.
	unsigned := parsed
	unsigned.Signature = nil
	enc, err = EncodeWord(unsigned)
	must(t, err)
	if _, _, err := ParseWord(enc, r.check); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("an unsigned word: %v", err)
	}
	flipped := parsed
	flipped.Signature = append([]byte(nil), parsed.Signature...)
	flipped.Signature[0] ^= 1
	enc, err = EncodeWord(flipped)
	must(t, err)
	if _, _, err := ParseWord(enc, r.check); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("a word with a changed signature: %v", err)
	}

	// A report moved from another word of the same custodian.
	later := r.word()
	later.Seq = 4
	later.Attestation = parsed.Attestation
	if _, _, err := ParseWord(r.signed(later), r.check); err == nil || !strings.Contains(err.Error(), "attestation does not verify") {
		t.Fatalf("a word with a borrowed report: %v", err)
	}

	// Not a word at all.
	otherSchema := parsed
	otherSchema.Schema = HeartbeatSchema
	asHeartbeat, err := EncodeWord(otherSchema)
	must(t, err)
	for name, raw := range map[string][]byte{
		"another schema": asHeartbeat,
		"not json":       []byte("word"),
		"unknown field":  append([]byte(`{"mood":"fine",`), raw[1:]...),
		"trailing data":  append(append([]byte(nil), raw...), raw...),
	} {
		if _, _, err := ParseWord(raw, r.check); err == nil {
			t.Errorf("%s was taken as a word", name)
		}
	}
	// A word with a brace or a bracket after it is no word: what follows a
	// document is trailing data, whatever it is.
	for _, after := range []string{"}", "]", "\n}", " ]"} {
		if _, _, err := ParseWord(append(bytes.Clone(raw), after...), r.check); err == nil || !strings.Contains(err.Error(), "trailing data") {
			t.Errorf("a word with %q after it: %v", after, err)
		}
	}

	// A signer that fails, and none.
	if _, err := SignWord(good, r.key.Public(), func([]byte) ([]byte, error) { return nil, errors.New("the key is gone") }); err == nil || !strings.Contains(err.Error(), "the key is gone") {
		t.Fatalf("a signer that fails: %v", err)
	}
	if _, err := SignWord(good, r.key.Public(), nil); err == nil {
		t.Fatal("a word signed by nobody")
	}
	// A chip that will not quote.
	if _, err := AttestWord(good, refusingChip{}, tee.ProviderSimulated); err == nil {
		t.Fatal("a word attested by a chip that refused")
	}
}

type refusingChip struct{}

func (refusingChip) Quote(tee.Nonce) (tee.Evidence, error) { return nil, errors.New("no quote") }
func (refusingChip) Measurement() tee.Measurement          { return nil }

// A word that stands beside a share already dealt is held to the
// custodian the policy names, under whichever of the operator's policies
// it was given (WordCheck.Earlier): what the sentinel sealed under one
// policy is still its custodians' to release under the next. A sentinel
// that asks takes a word under its own policy only. And Earlier loosens
// nothing else: not the policy when the serial is this one, not a later
// serial, not the signature, not the chip.
func TestWordUnderAnEarlierPolicy(t *testing.T) {
	r := newWordRig(t)
	given := r.said(r.word()) // under serial 7

	next := r.check // the operator's next policy: the same custodian, the same sentinel
	next.PolicySerial, next.PolicySHA256 = 8, strings.Repeat("cd", 32)
	if _, _, err := ParseWord(given, next); err == nil || !strings.Contains(err.Error(), "the word is under policy serial 7") {
		t.Fatalf("a sentinel under serial 8 took a word under serial 7: %v", err)
	}
	next.Earlier = true
	w, offered, err := ParseWord(given, next)
	must(t, err)
	if w.PolicySerial != 7 || offered.IsZero() {
		t.Fatalf("the word beside a share, under the next policy: %+v", w)
	}

	another, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	otherChip, err := tee.NewSimulated([]byte("another-image"), bytes.Repeat([]byte{0x33}, 32))
	must(t, err)
	cases := map[string]struct {
		edit func(*WordCheck)
		want string
	}{
		"this serial, another policy":              {func(c *WordCheck) { c.PolicySerial = 7 }, "the word is under policy serial 7"},
		"a serial after the policy's":              {func(c *WordCheck) { c.PolicySerial = 6 }, "the word is under policy serial 7"},
		"another machine in the custodian's place": {func(c *WordCheck) { c.Key = another.Public() }, "the word names the signing key"},
		"another sentinel":                         {func(c *WordCheck) { c.Sentinel = "sentinel-0000000000000000" }, "the word speaks of the generations of"},
		"another place":                            {func(c *WordCheck) { c.Index = 1 }, "the word is custodian 2's"},
		"a measurement the policy does not pin":    {func(c *WordCheck) { c.Measurements = []string{hexOf(otherChip.Measurement())} }, "which the policy does not pin for it"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := next
			tc.edit(&c)
			if _, _, err := ParseWord(given, c); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}
