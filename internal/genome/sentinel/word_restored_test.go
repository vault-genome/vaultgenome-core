// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"strings"
	"testing"
)

// A word to the sentinel the standby goes on with names the generation of
// the primary's chain that sentinel's chain goes on from (ADR 0042,
// decision 11): by its number and its bundle's SHA-256, under the
// custodian's signature. That sentinel takes a word that names its own,
// and no word that names another or none; a reader that holds the word to
// no restore — the primary's sentinel, whoever looks for the key a share
// went to — takes it all the same. A digest that is no SHA-256 is no
// word.
func TestWordNamesTheGenerationRestored(t *testing.T) {
	r := newWordRig(t)
	restored := RestoredGeneration{Generation: 4, BundleSHA256: strings.Repeat("e4", 32)}
	w := r.word()
	w.Restored = &restored
	raw := r.said(w)

	c := r.check
	c.Restored = &restored
	got, _, err := ParseWord(raw, c)
	if err != nil || got.Restored == nil || *got.Restored != restored {
		t.Fatalf("a word that names this sentinel's restore: %+v, %v", got.Restored, err)
	}
	if _, _, err := ParseWord(raw, r.check); err != nil {
		t.Fatalf("held to no restore: %v", err)
	}
	for name, other := range map[string]*RestoredGeneration{
		"another generation": {Generation: 3, BundleSHA256: restored.BundleSHA256},
		"another bundle":     {Generation: 4, BundleSHA256: strings.Repeat("e5", 32)},
	} {
		c := r.check
		c.Restored = other
		if _, _, err := ParseWord(raw, c); err == nil || !strings.Contains(err.Error(), "as the generation restored") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	none := r.said(r.word())
	if _, _, err := ParseWord(none, c); err == nil || !strings.Contains(err.Error(), "names none as the generation restored") {
		t.Fatalf("a word that names no restore, to a sentinel that goes on from one: %v", err)
	}
	// A custodian's own code makes no such word (AttestWord holds it to
	// its form); bytes edited after it was signed are no word.
	bad := []byte(strings.Replace(string(raw), restored.BundleSHA256, "e4", 1))
	if _, _, err := ParseWord(bad, r.check); err == nil || !strings.Contains(err.Error(), "the SHA-256 of its bundle") {
		t.Fatalf("a restore named by no SHA-256: %v", err)
	}
}
