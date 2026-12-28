// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// silenced is the verifier of a custodian's chip once its maker does not
// answer: it verifies nothing. What a report claims it reads as the verifier
// under it does (tee.ClaimerOf): that asks no chip's maker.
type silenced struct{ tee.Verifier }

func (silenced) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return noMaker{}.Verify(nil, nil)
}

func (s silenced) Unwrap() tee.Verifier { return s.Verifier }

// A word read long after it was taken, beside a share already dealt
// (WordCheck.Later), is held to its custodian's signature and to what its
// report claims — the measurement it names, over the word, is one the
// policy pins —, and not to its chip's maker again (ADR 0042, "What a later
// reader cannot check"; finding N9): with the maker silent it is taken all
// the same, where a word as it comes from its custodian is not. What the
// report claims is held all the same: a measurement the policy does not
// pin, the report of another word of the custodian under its signature,
// and a report of another attestor than the policy pins are refused; a
// verifier that reads no claims has not checked the word (tee.ErrUnreachable).
func TestWordReadLaterIsHeldToWhatItsReportClaims(t *testing.T) {
	r := newWordRig(t)
	given := r.said(r.word())
	later := r.check
	later.Earlier, later.Later = true, true
	later.Verifier = silenced{r.check.Verifier}
	if _, offered, err := ParseWord(given, later); err != nil || offered.IsZero() {
		t.Fatalf("a word read later while its chip's maker is silent: %v", err)
	}
	asked := later
	asked.Later = false
	if _, _, err := ParseWord(given, asked); !errors.Is(err, tee.ErrUnreachable) {
		t.Fatalf("a word read as it comes while its chip's maker is silent: %v", err)
	}

	// The report of another word of the custodian, signed again with this one.
	w := r.word()
	other, err := AttestWord(r.word(), r.chip, tee.ProviderSimulated)
	must(t, err)
	w.Attestation = other.Attestation
	moved := r.signed(w)
	otherChip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{0x23}, 32))
	must(t, err)
	for name, tc := range map[string]struct {
		raw       []byte
		edit      func(c *WordCheck)
		want      string
		unchecked bool
	}{
		"a measurement the policy does not pin": {given, func(c *WordCheck) { c.Measurements = []string{strings.Repeat("5a", 32)} }, "which the policy does not pin for it", false},
		"the report of another word":            {moved, nil, "claims nothing of it", false},
		"a report of another attestor": {given, func(c *WordCheck) {
			c.Verifier = silenced{tee.NewSimulatedVerifier(otherChip.PublicKey(), r.chip.Measurement())}
		}, "claims nothing of it", false},
		"a verifier that reads no claims": {given, func(c *WordCheck) { c.Verifier = noMaker{} }, "read by no verifier here", true},
	} {
		c := later
		if tc.edit != nil {
			tc.edit(&c)
		}
		_, _, err := ParseWord(tc.raw, c)
		if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, tee.ErrUnreachable) != tc.unchecked {
			t.Fatalf("%s: %v; want an error with %q, unchecked %v", name, err, tc.want, tc.unchecked)
		}
	}
}
