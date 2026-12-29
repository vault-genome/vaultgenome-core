// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// A copy of the outbox is let run late, little by little, by whoever carries
// it: the primary's words come at their pace, each later after it was written
// than the one before, and the authority, which counts the silence from when
// they come, sees a primary that is alive. It says so, once, when a word comes
// further from its own time than the policy lets the sentinel be silent, and
// says when they come in their time again. The clock of a primary that is
// ahead looks the same, the other way round. No trigger comes of it.
func TestWatcherSaysThatTheWordsComeLate(t *testing.T) {
	const late, again = "came far from the time it gives", "come in their time again"
	for name, c := range map[string]struct {
		timeout int64
		// behind is how long after its own time each word comes, and says what
		// is said of it: how far it was, "" for nothing.
		behind []time.Duration
		says   []string
	}{
		"a copy that runs late": {30,
			[]time.Duration{0, 20, 30, 31, 60, 3600, 40, 29, 16, 15, 0, 30, 45},
			[]string{"", "", "", late + " 31s", "", "", "", "", "", again + " 15s", "", "", late + " 45s"}},
		"a clock that is ahead": {30, []time.Duration{0, -30, -31, -16, -15}, []string{"", "", late + " -31s", "", again + " -15s"}},
		"another timeout":       {120, []time.Duration{31, 120, 121, 61, 60}, []string{"", "", late + " 2m1s", "", again + " 1m0s"}},
		"no silence counted":    {0, []time.Duration{30, 31, 15}, []string{"", late + " 31s", again + " 15s"}},
		"late from the start":   {30, []time.Duration{7200, 7200}, []string{late + " 2h0m0s", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
			must(t, err)
			outbox, now := t.TempDir(), t0
			p := testPolicy(sKey.Public())
			p.Triggers.HeartbeatTimeoutSeconds = c.timeout
			w := NewWatcher(p, outbox, func() time.Time { return now }, nil)
			var log logged
			must(t, w.Keep(t.TempDir(), toLog(&log)))
			read := len(log.String())
			for i, behind := range c.behind {
				now = now.Add(10 * time.Second)
				word(t, outbox, sKey, uint64(i+1), now.Add(-behind*time.Second), "", false)
				// Looked at twice: a word is counted once.
				for range 2 {
					if tr := w.Observe(); tr != nil || w.State != "watching" {
						t.Fatalf("word %d, %ds behind: trigger %+v, state %q", i+1, behind, tr, w.State)
					}
				}
				var said []string
				for _, raw := range strings.Split(strings.TrimSpace(log.String()[read:]), "\n") {
					var line struct {
						Level, Msg, Watching, Behind string
						Seq                          uint64
						At                           time.Time
					}
					if raw == "" {
						continue
					}
					must(t, json.Unmarshal([]byte(raw), &line))
					level := map[bool]string{true: "WARN", false: "INFO"}[strings.Contains(line.Msg, late)]
					if line.Level != level || line.Watching != "the primary" || line.Seq != uint64(i+1) || !line.At.Equal(now.Add(-behind*time.Second)) {
						t.Fatalf("word %d, %ds behind: %s", i+1, behind, raw)
					}
					for _, what := range []string{late, again} {
						if strings.Contains(line.Msg, what) {
							said = append(said, what+" "+line.Behind)
						}
					}
				}
				read = len(log.String())
				if got := strings.Join(said, "; "); got != c.says[i] {
					t.Fatalf("word %d, %ds behind: the log says %q, want %q", i+1, behind, got, c.says[i])
				}
			}
		})
	}
}

// The heartbeat an authority started again takes up from its own record is as
// old as the time it was down: that says nothing of the copy.
func TestWatcherSaysNothingOfTheAgeOfTheWordItKept(t *testing.T) {
	sKey, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	outbox, place, now := t.TempDir(), t.TempDir(), t0
	p := testPolicy(sKey.Public())
	clock := func() time.Time { return now }
	w := NewWatcher(p, outbox, clock, nil)
	must(t, w.Keep(place, nil))
	word(t, outbox, sKey, 5, now, "", false)
	if tr := w.Observe(); tr != nil || w.hb.Seq != 5 {
		t.Fatalf("a heartbeat: %+v, %+v", tr, w.hb)
	}
	now = now.Add(time.Hour)
	var log logged
	w = NewWatcher(p, outbox, clock, nil)
	must(t, w.Keep(place, toLog(&log)))
	if tr := w.Observe(); tr != nil || w.hb.Seq != 5 || strings.Contains(log.String(), "came far from the time it gives") {
		t.Fatalf("started again: trigger %+v, heartbeat %+v\n%s", tr, w.hb, log.String())
	}
	word(t, outbox, sKey, 6, now.Add(-time.Hour), "", false)
	if tr := w.Observe(); tr != nil || w.hb.Seq != 6 || strings.Count(log.String(), "came far from the time it gives") != 1 {
		t.Fatalf("a word an hour old: trigger %+v, heartbeat %+v\n%s", tr, w.hb, log.String())
	}
}
