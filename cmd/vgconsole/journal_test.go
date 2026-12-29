// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/chain/chaintest"
	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// aJournal is a server's journal as its listener gives it: records signed and
// linked, in pages, those of closed segments left out.
type aJournal struct {
	records *chain.PersistentChain
	keys    *keys.InMemoryStore
	base    int
	asked   []int                      // where each page that was asked for begins
	changes func(*console.JournalPage) // what becomes of a page on its way
	names   func(*console.AuditState)  // what becomes of what a chip's answer names
}

func newJournal(t *testing.T, signer *keys.InMemoryStore) *aJournal {
	t.Helper()
	if signer == nil {
		signer = keys.NewInMemoryStore(shared_time.NewSystemClock())
		_, err := signer.GenerateSigning("audit-test", keys.PurposeSigningAudit)
		require.NoError(t, err)
	}
	return &aJournal{records: chaintest.New(), keys: signer}
}

// adds has the journal go on up to n records.
func (j *aJournal) adds(t *testing.T, n int, action string) {
	t.Helper()
	for j.records.Len() < n {
		j.has(t, audit_event.KindConsoleAction, `{"action":"`+action+`"}`)
	}
}

// has is one more record of it.
func (j *aJournal) has(t *testing.T, kind audit_event.Kind, payload string) {
	t.Helper()
	i := j.records.Len()
	_, err := j.records.Append(audit_event.AuditEvent{
		SchemaVersion: audit_event.SchemaVersionCurrent, EventID: ids.AuditEventID(fmt.Sprintf("%08x", i+1)),
		Kind: kind, OccurredAt: time.Date(2026, 12, 26, 0, 0, i, 0, time.UTC),
		Payload: []byte(payload), SigningKeyID: "audit-test",
	}, j.keys)
	require.NoError(t, err)
}

// stands is where it stands now, as a chip's answer names it.
func (j *aJournal) stands() console.AuditState {
	is := console.AuditState{Events: j.records.Len(), Base: j.base, TipHex: hex.EncodeToString(j.records.Tip()), KeyID: "audit-test"}
	if j.names != nil {
		j.names(&is)
	}
	return is
}

func (j *aJournal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	from, err := strconv.Atoi(r.URL.Query().Get("from"))
	if err != nil || r.URL.Path != "/v1/console/journal" {
		http.NotFound(w, r)
		return
	}
	j.asked = append(j.asked, from)
	page := console.JournalPage{Base: j.base, Total: j.records.Len(), From: max(from, j.base)}
	for i := page.From; i < page.Total && len(page.Events) < 500; i++ {
		evt, _, _ := j.records.EventAt(i)
		page.Events = append(page.Events, evt)
	}
	if j.changes != nil {
		j.changes(&page)
	}
	_ = json.NewEncoder(w).Encode(page)
}

// The window reads the newest records of a long journal and goes on from
// there. The last record that the chip's answer named is in its place, and so
// is the last one that this computer verified before, for as long as the live
// segment has it: a journal that was put back as it was is known for one by
// its length, and by that record once it has grown longer than it had been. So
// it is when this program was started again.
func TestReadJournal_HoldsItToHowFarItWasVerified(t *testing.T) {
	t.Parallel()
	const before, after, pass = "person_joined", "person_removed", "a-pass"
	j := newJournal(t, nil)
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { j.ServeHTTP(w, r) }))
	t.Cleanup(listener.Close)
	s := &server{base: listener.URL, client: listener.Client(), resolver: j.keys, marks: marks{dir: filepath.Join(t.TempDir(), "marks"), since: pass}, known: &known{since: pass}}
	startedAgain := func() {
		again := *s
		again.known = &known{since: pass}
		s = &again
	}
	named := func() console.AuditState {
		return console.AuditState{Events: j.records.Len(), Base: j.base, TipHex: hex.EncodeToString(j.records.Tip())}
	}
	reads := func(as console.AuditState) error {
		j.asked = nil
		s.last = &checkResult{n: s.read + 1, mark: s.marked(), State: console.State{Audit: as}}
		return s.refreshJournal(t.Context())
	}
	a, err := newApp(t.TempDir())
	require.NoError(t, err)
	line := func() CheckLine {
		l := lineTitled(a.overview(s, "en"), "The journal")
		require.NotNil(t, l)
		return *l
	}
	// kept is the file of the one mark that is on the disk.
	kept := func() os.FileInfo {
		t.Helper()
		files, err := os.ReadDir(s.marks.dir)
		require.NoError(t, err)
		require.Len(t, files, 1)
		info, err := files[0].Info()
		require.NoError(t, err)
		return info
	}
	// holds has the window keep the last records of the journal, and know how
	// far it goes, now and when it is started again.
	holds := func(first int) {
		t.Helper()
		require.Equal(t, first, s.first)
		require.Len(t, s.events, min(journalWindow, j.records.Len()-j.base))
		is := journalMark{Events: j.records.Len(), TipHex: hex.EncodeToString(j.records.Tip())}
		require.Equal(t, is, s.mark)
		onDisk, err := s.marks.newest()
		require.NoError(t, err)
		require.Equal(t, is, onDisk)
		kept()
		require.Equal(t, "The journal is intact", line().Title)
	}
	brokenAt := func(index int, err error) {
		t.Helper()
		var broken *console.BrokenJournalError
		require.ErrorAs(t, err, &broken)
		require.Equal(t, index, broken.Index)
		require.ErrorIs(t, s.wrong, broken)
		require.Equal(t, "The journal is damaged", line().Title)
		require.Contains(t, line().Text, fmt.Sprintf("Record number %d failed its check", index+1))
	}

	j.adds(t, 2600, before)
	require.NoError(t, reads(named()))
	require.Equal(t, []int{600, 1100, 1600, 2100}, j.asked)
	holds(600)
	j.adds(t, 3300, before)
	require.NoError(t, reads(named()))
	require.Equal(t, []int{2600, 3100}, j.asked, "it goes on from where it was")
	holds(1300)
	was := kept()
	require.NoError(t, reads(named()))
	require.Empty(t, j.asked)
	require.True(t, os.SameFile(was, kept()), "nothing is written where nothing is new")

	// The chip named another record than the one that is there. A server of
	// v0.15.0 may do so while a new one comes in: that is asked anew (refresh),
	// and is no damage.
	other := named()
	other.TipHex = hex.EncodeToString(make([]byte, audit_event.HashSize))
	require.ErrorIs(t, reads(other), errNotNamed)
	require.Equal(t, "The journal and the chip's answer do not agree", line().Title)
	require.NoError(t, reads(named()))
	holds(1300)

	// Started again, it reads the newest records anew, and all from the marked
	// one on where that one is older.
	startedAgain()
	j.adds(t, 3400, before)
	require.NoError(t, reads(named()))
	require.Equal(t, []int{1400, 1900, 2400, 2900}, j.asked)
	holds(1400)
	startedAgain()
	j.adds(t, 5900, before)
	require.NoError(t, reads(named()))
	require.Equal(t, []int{3399, 3899, 4399, 4899, 5399, 5899}, j.asked)
	holds(3900)

	// The journal as it was at an earlier time, put back, and what went on
	// from there. It was verified as far as 5900 here, by this program or by one
	// that was started again since.
	genuine := j
	as5900 := journalMark{Events: 5900, TipHex: hex.EncodeToString(genuine.records.Tip())}
	verified := func(by string) {
		t.Helper()
		startedAgain()
		s.marks.dir = filepath.Join(t.TempDir(), by)
		require.NoError(t, s.marks.raise(as5900))
	}
	shows := func(first int) { // what is there now
		t.Helper()
		require.Equal(t, first, s.first)
		require.Equal(t, j.records.Len(), first+len(s.events))
		require.Equal(t, j.records.Tip(), s.events[len(s.events)-1].Hash)
		onDisk, err := s.marks.newest()
		require.NoError(t, err)
		require.Equal(t, as5900, onDisk, "it goes no further")
	}
	shorterThan := func(had, has int, as console.AuditState) {
		t.Helper()
		var shorter *shorterJournal
		require.ErrorAs(t, reads(as), &shorter)
		require.Equal(t, shorterJournal{had: had, has: has}, *shorter)
		require.EqualError(t, shorter, fmt.Sprintf("the journal has %d records and had %d", has, had))
		require.Equal(t, "The journal is damaged", line().Title)
		require.Contains(t, line().Text, fmt.Sprintf("it had %d and has %d", had, has))
	}
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	nowhere := filepath.Join(file, "marks") // it neither reads nor takes a mark
	j = newJournal(t, genuine.keys)
	j.adds(t, 5000, before)
	verified("shorter")
	shorterThan(5900, 5000, named())
	require.Equal(t, 3000, j.asked[0], "what is there now is read all the same")
	shows(3000)
	shorterThan(5900, 5000, named())
	require.Empty(t, j.asked, "it was read already")
	shows(3000)
	startedAgain()
	shorterThan(5900, 5000, named())
	shows(3000)
	// So it stays, whatever comes after it.
	j.adds(t, 6000, after)
	shorterThan(5900, 5000, named())
	require.Equal(t, []int{5000, 5500}, j.asked, "it goes on from where it was")
	shows(4000)
	longer, fewer := j, newJournal(t, genuine.keys)
	fewer.adds(t, 5400, before)
	putBackOnceMore := func() {
		t.Helper()
		j = fewer
		shorterThan(5900, 5000, named())
		shows(3400)
		j = longer
	}
	putBackOnceMore()
	j.base = 5950 // the segment that had the last record verified before is closed
	startedAgain()
	shorterThan(5900, 5000, named())
	require.Equal(t, []int{5950}, j.asked)
	shows(5950)
	j.base = 0
	putBackOnceMore()
	j.changes = func(p *console.JournalPage) { p.Events = nil }
	shorterThan(5900, 5000, named()) // and while it cannot be read
	j.changes = nil
	// Another program of this person's that is open beside this one knows it.
	other5900 := *s
	other5900.known = &known{since: pass, mark: as5900}
	was2 := s
	s = &other5900
	shorterThan(5900, 5000, named())
	s = was2
	// Where the disk does not take it, it is known for as long as this runs.
	verified("nowhere")
	s.last = &checkResult{mark: s.marked()}
	s.mark, s.marks.dir = as5900, nowhere
	j = fewer
	shorterThan(5900, 5400, named())
	j = longer
	shorterThan(5900, 5400, named())

	// What was put back has gone on for longer by now than what was verified.
	verified("another")
	brokenAt(5899, reads(named())) // among the newest
	require.Equal(t, 4000, j.asked[0])
	shows(4000)
	j.adds(t, 8000, after)
	verified("another, further on")
	brokenAt(5899, reads(named())) // the first that is read
	require.Equal(t, []int{5899, 6000, 6500, 7000, 7500}, j.asked)
	shows(6000)
	j.base = 5899
	verified("another, further on, whose segment begins with it")
	brokenAt(5899, reads(named()))
	j.base = 0
	j.changes = func(p *console.JournalPage) {
		if p.From == 5899 {
			p.Events[0].Hash = genuine.records.Tip() // it says that it is the one
		}
	}
	verified("one that says it is the one")
	brokenAt(5899, reads(named()))
	the, _, err := genuine.records.EventAt(5899)
	require.NoError(t, err)
	j.changes = func(p *console.JournalPage) {
		if p.From == 5899 {
			p.Events[0] = the // it is the one, and what follows is not linked to it
		}
	}
	verified("what follows is not linked to it")
	brokenAt(5900, reads(named()))
	j.changes = nil

	// A server of now names its journal at one moment: what is there is another.
	verified("not the one that was named")
	s.known.mark, j = as5900, genuine
	as := named()
	as.TipHex = other.TipHex
	s.last = &checkResult{n: 1, mark: s.marked(), State: console.State{Audit: as, Stop: console.StopState{SignAs: "its own"}}}
	brokenAt(5899, s.refreshJournal(t.Context()))
	require.Empty(t, s.events, "nothing says that this is the server's")
	brokenAt(5899, reads(named()))
	shows(3900)

	// Damaged in a record that is among those there now, it shows what was
	// verified before.
	verified("a record was changed")
	require.NoError(t, reads(named()))
	was5900 := s.events
	j.adds(t, 5910, before)
	j.changes = func(p *console.JournalPage) {
		if i := 5904 - p.From; i >= 0 && i < len(p.Events) {
			p.Events[i].Payload = []byte(`{}`)
		}
	}
	brokenAt(5904, reads(named()))
	require.Equal(t, was5900, s.events)
	brokenAt(5904, reads(named()))
	require.Equal(t, was5900, s.events)
	j.changes = nil

	// From here on it is the journal that this program verified, as far as 8000.
	j = longer
	verified("the next one")
	s.marks.dir = filepath.Join(t.TempDir(), "marks")
	j.base = 5900
	require.NoError(t, reads(named()))
	require.NotContains(t, j.asked, 5899)
	holds(6000)

	// One that has no record says nothing of those before it.
	startedAgain()
	base := j.base
	j.base = j.records.Len()
	require.ErrorContains(t, reads(named()), "no record in it")
	require.Equal(t, "The journal could not be read just now", line().Title)
	require.Equal(t, 8000, s.mark.Events)
	// So does one that no longer has what the chip named a moment ago: that is
	// asked anew (refresh).
	as = named()
	as.Base = base
	require.ErrorIs(t, reads(as), errSegmentClosed)
	require.Equal(t, "The journal could not be read just now", line().Title)
	j.base = base
	require.NoError(t, reads(named()))
	holds(6000)

	// Given up in the middle, it is being read: what was verified by then is
	// kept, and the next one goes on from there.
	startedAgain()
	ctx, giveUp := context.WithCancel(t.Context())
	given := make(chan struct{})
	j.changes = func(p *console.JournalPage) {
		if p.From == 7000 {
			giveUp()
			<-given
		}
	}
	s.last = &checkResult{n: 1, mark: s.mark, State: console.State{Audit: named()}}
	err = s.refreshJournal(ctx)
	close(given)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, "The journal is being read", line().Title)
	require.Len(t, s.events, 1000)
	j.changes = nil
	require.NoError(t, reads(named()))
	require.Equal(t, []int{7000, 7500}, j.asked)
	holds(6000)

	// Where it cannot be written how far it was verified, a person is told, and
	// this program knows it all the same.
	j.adds(t, 8001, after)
	there := s.marks.dir
	s.marks.dir = nowhere
	saysFirst(t, reads(named()), errNotNoted)
	require.Equal(t, "The journal was checked, and that was not saved", line().Title)
	require.Equal(t, 8001, s.mark.Events)
	s.marks.dir = there
	require.NoError(t, reads(named()))
	holds(6001)
	s.marks.dir = nowhere
	one := named()
	one.Events--
	shorterThan(8001, 8000, one)
}

// A reading goes on from what was read, and what it comes to is told of the
// server as it is: where it ends early, what was shown stays.
func TestRefreshJournal(t *testing.T) {
	t.Parallel()
	const toJournal = "/v1/console/journal"
	for name, does := range map[string]func(t *testing.T, p *page, s *server, x *script, checks func()){
		"no check has named it": func(t *testing.T, _ *page, s *server, _ *script, _ func()) {
			require.ErrorContains(t, s.refreshJournal(t.Context()), "no check has named the journal yet")
		},
		"it does not come, and is asked for again": func(t *testing.T, p *page, s *server, x *script, checks func()) {
			checks()
			script := s.client.Transport
			onItsWay(s, toJournal, cutsOff)
			require.Error(t, s.refreshJournal(t.Context()))
			require.NotNil(t, lineTitled(p.app.overview(s, "en"), "could not be read just now"))
			s.client.Transport = script
			require.NoError(t, s.refreshJournal(t.Context()))
			require.NotNil(t, lineTitled(p.app.overview(s, "en"), "The journal is intact"))
			require.Len(t, s.events, 3)
			require.Equal(t, x.journal.stands().TipHex, s.marked().TipHex)
		},
		"whoever asked goes when all of it has come": func(t *testing.T, p *page, s *server, _ *script, checks func()) {
			checks()
			ctx, goes := context.WithCancel(t.Context())
			onItsWay(s, toJournal, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				defer goes()
				return send(r)
			})
			require.NoError(t, s.refreshJournal(ctx))
			require.Error(t, ctx.Err())
			require.NotNil(t, lineTitled(p.app.overview(s, "en"), "The journal is intact"))
		},
		"a new pass is opened while it is read": func(t *testing.T, p *page, s *server, x *script, checks func()) {
			checks()
			onItsWay(s, toJournal, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				again, err := p.app.newServer(x.pass)
				assert.NoError(t, err)
				assert.NoError(t, p.app.takeIn(again, "a new pass", true))
				return send(r)
			})
			require.NoError(t, s.refreshJournal(t.Context()))
			require.Empty(t, s.events)
			require.Zero(t, s.mark)
			require.Zero(t, s.read)
		},
		"its segment has one record so far": func(t *testing.T, _ *page, s *server, x *script, checks func()) {
			x.journal.base = 2
			checks()
			require.NoError(t, s.refreshJournal(t.Context()))
			require.Len(t, s.events, 1)
			require.Equal(t, journalMark{Events: 3, TipHex: x.journal.stands().TipHex}, s.marked())
			// What comes after it is linked to it, and that of another journal is not.
			another := newJournal(t, x.journal.keys)
			another.adds(t, 5, "person_removed")
			another.base, x.journal = 2, another
			checks()
			var broken *console.BrokenJournalError
			require.ErrorAs(t, s.refreshJournal(t.Context()), &broken)
			require.Equal(t, 3, broken.Index)
		},
		"a segment was closed right after what was read": func(t *testing.T, _ *page, s *server, x *script, checks func()) {
			checks()
			require.NoError(t, s.refreshJournal(t.Context()))
			x.journal.adds(t, 5, "stop_set")
			x.journal.base, x.journal.asked = 3, nil
			checks()
			require.NoError(t, s.refreshJournal(t.Context()))
			require.Equal(t, []int{3}, x.journal.asked)
			require.Zero(t, s.first)
			require.Len(t, s.events, 5, "each is linked to the one before it, over the segment's end")
		},
		"a segment was closed with some that were not read, and then it does not come": func(t *testing.T, _ *page, s *server, x *script, checks func()) {
			checks()
			require.NoError(t, s.refreshJournal(t.Context()))
			x.journal.adds(t, 6, "stop_set")
			x.journal.base = 4
			checks()
			onItsWay(s, toJournal, cutsOff)
			require.Error(t, s.refreshJournal(t.Context()))
			require.Zero(t, s.first)
			require.Len(t, s.events, 3, "what was shown stays")
		},
		"the records of one page do not follow those of the one before": func(t *testing.T, _ *page, s *server, x *script, checks func()) {
			// Each is genuine, and each page is linked in itself.
			x.journal.adds(t, 600, "stop_set")
			another := newJournal(t, x.journal.keys)
			another.adds(t, 600, "person_removed")
			x.journal.changes = func(page *console.JournalPage) {
				for i := range page.Events {
					if page.From == 0 {
						page.Events[i], _, _ = another.records.EventAt(i)
					}
				}
			}
			checks()
			var broken *console.BrokenJournalError
			require.ErrorAs(t, s.refreshJournal(t.Context()), &broken)
			require.Equal(t, 500, broken.Index)
			require.Empty(t, s.events)
		},
		"it ends early, and how far it came is not kept": func(t *testing.T, p *page, s *server, x *script, checks func()) {
			x.journal.adds(t, 600, "stop_set")
			x.journal.changes = func(page *console.JournalPage) {
				if page.From > 0 {
					page.Events = nil
				}
			}
			checks()
			s.marks.dir = filepath.Join(s.path, "marks") // in a file
			err := s.refreshJournal(t.Context())
			require.ErrorIs(t, err, errSegmentClosed)
			require.NotErrorIs(t, err, errNotNoted)
			require.NotNil(t, lineTitled(p.app.overview(s, "en"), "could not be read just now"))
			require.Len(t, s.events, 500)
		},
		"it is found wrong while an earlier reading goes on": func(t *testing.T, p *page, s *server, x *script, checks func()) {
			checks()
			script := s.client.Transport
			var later error
			onItsWay(s, toJournal, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				resp, err := send(r)
				s.client.Transport = script
				assert.NoError(t, s.marks.raise(journalMark{Events: 9, TipHex: "a0"})) // by another program of this person's
				checks()
				later = s.refreshJournal(t.Context())
				return resp, err
			})
			require.NoError(t, s.refreshJournal(t.Context()))
			var shorter *shorterJournal
			require.ErrorAs(t, later, &shorter)
			require.ErrorIs(t, s.wrong, shorter)
			require.NotNil(t, lineTitled(p.app.overview(s, "en"), "The journal is damaged"))
		},
		"it becomes shorter while it is read": func(t *testing.T, p *page, s *server, x *script, checks func()) {
			x.journal.adds(t, 600, "stop_set")
			checks()
			x.journal.changes = func(page *console.JournalPage) {
				if page.From > 0 {
					page.Total--
				}
			}
			require.Error(t, s.refreshJournal(t.Context()))
			require.Contains(t, lineTitled(p.app.overview(s, "en"), "The journal is damaged").Text, "it had 600 and has 599")
			require.Empty(t, s.events, "nothing says what those are that came before")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, s, x := scripted(t, t.TempDir(), false)
			does(t, p, s, x, func() {
				t.Helper()
				_, err := s.check(t.Context())
				require.NoError(t, err)
			})
		})
	}
	mine, theirs := journalMark{Events: 5, TipHex: "a0"}, journalMark{Events: 5, TipHex: "b0"}
	require.Equal(t, mine, mine.or(theirs), "where neither came further it is one's own")
	theirs.Events++
	require.Equal(t, theirs, mine.or(theirs))
}

// Two programs of a person's keep one mark between them, whichever writes
// first: it only goes up, until a new pass begins the count anew.
func TestMarks_OnlyGoUp(t *testing.T) {
	t.Parallel()
	is := func(n int) journalMark {
		return journalMark{Events: n, TipHex: hex.EncodeToString([]byte{byte(n), byte(n >> 8)})}
	}
	dir := filepath.Join(t.TempDir(), "journals", "a-server")
	one := marks{dir: dir, since: "pass-1"}
	stands := func(m marks, want journalMark) {
		t.Helper()
		got, err := m.newest()
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	stands(one, journalMark{})
	require.NoError(t, one.raise(is(5)))
	require.NoError(t, one.raise(is(3)))
	stands(one, is(5))

	var all sync.WaitGroup
	for program := range 4 {
		all.Go(func() {
			for n := range 60 {
				assert.NoError(t, one.raise(is(10+n*4+program)))
				got, err := one.newest()
				assert.NoError(t, err)
				assert.GreaterOrEqual(t, got.Events, 10+n*4+program)
			}
		})
	}
	all.Wait()
	stands(one, is(10+59*4+3))
	require.NoError(t, one.raise(is(1000)))
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, 1)

	// Those of another pass count for nothing, and go when that one begins.
	two := marks{dir: dir, since: "pass-2"}
	stands(two, journalMark{})
	require.NoError(t, two.raise(is(7)))
	stands(two, is(7))
	stands(one, is(1000))
	require.NoError(t, marks{dir: dir, since: "pass-3"}.raise(is(2000)))
	stands(one, is(1000))
	two.begin()
	stands(two, is(7))
	stands(one, journalMark{})

	// What is wrong with the journal is told beside them, and stands whatever
	// comes after it, until another pass begins.
	require.NoError(t, two.wrong())
	for _, wrong := range []error{&shorterJournal{had: 7, has: 4}, &console.BrokenJournalError{Index: 6, Err: errors.New("of its signature")}} {
		three := marks{dir: filepath.Join(t.TempDir(), "journals", "a-server"), since: "pass-3"}
		require.NoError(t, three.note(fmt.Errorf("the journal: %w", wrong)))
		require.NoError(t, three.raise(is(8)))
		stands(three, is(8))
		require.Equal(t, journalLine("en", wrong, false, 0, 1), journalLine("en", three.wrong(), false, 0, 1))
		require.NoError(t, marks{dir: three.dir, since: "pass-2"}.wrong(), "of another pass it is none")
		four := marks{dir: three.dir, since: "pass-4"}
		four.begin()
		require.NoError(t, three.wrong())
		stands(three, journalMark{})
	}

	// What is no mark is passed over and left alone, also where a server was
	// kept by a program that wrote down no pass.
	others := []string{".replace-1", "notes-pass-2", "0000000000042"}
	for _, name := range others {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("a0"), 0o600))
	}
	stands(two, is(7))
	stands(marks{dir: dir}, journalMark{})
	two.begin()
	for _, name := range others {
		require.FileExists(t, filepath.Join(dir, name))
	}

	// A mark that does not say which record it is of is told of, and none is
	// put above it.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "000000000008-pass-2"), []byte("a0no"), 0o600))
	_, err = two.newest()
	require.ErrorContains(t, err, "000000000008-pass-2 holds no record's hash")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "000000000009-pass-2"), nil, 0o600))
	_, err = two.newest()
	require.ErrorContains(t, err, "000000000009-pass-2 holds no record's hash")
	require.Error(t, two.raise(is(12)))

	// So is one that this computer cannot read, and a directory it cannot.
	var at *fs.PathError
	require.NoError(t, os.Mkdir(filepath.Join(dir, "000000000010-pass-2"), 0o700))
	_, err = two.newest()
	require.ErrorAs(t, err, &at)
	file := filepath.Join(t.TempDir(), "a file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err = marks{dir: file, since: "pass-2"}.newest()
	require.ErrorAs(t, err, &at)
	require.Error(t, marks{dir: file, since: "pass-2"}.raise(is(1)))
	require.Error(t, marks{dir: t.TempDir(), since: filepath.Join("no", "such")}.raise(is(1)), "it was not written")
}

// A program looks for the mark while others raise it: the one it has found in
// the directory is gone when it is read, and there is a higher one. It looks
// again, and never tells of an earlier one than before.
func TestMarks_LookedForWhileTheyAreRaised(t *testing.T) {
	t.Parallel()
	dir, hash := t.TempDir(), filepath.Join(t.TempDir(), "hash")
	require.NoError(t, os.WriteFile(hash, []byte("ab"), 0o600))
	put := func(n int, since string) error {
		return os.Link(hash, filepath.Join(dir, fmt.Sprintf("%012d-%s", n, since)))
	}
	for n := range 100 { // beside so many of another pass it takes a while to find the newest of its own
		require.NoError(t, put(1_000_000+n, "pass-2"))
	}
	top := 1
	require.NoError(t, put(top, "pass-1"))
	m := marks{dir: dir, since: "pass-1"}
	for range 10 {
		from := top
		top += 99 // each that goes spoils one look at most, and it looks a hundred times more
		raised := make(chan struct{})
		go func() {
			defer close(raised)
			for n := from; n < from+99; n++ {
				assert.NoError(t, put(n+1, "pass-1"))
				assert.NoError(t, os.Remove(filepath.Join(dir, fmt.Sprintf("%012d-pass-1", n))))
			}
		}()
		for last, over := from, false; !over; {
			select {
			case <-raised:
				over = true
			default:
			}
			is, err := m.newest()
			require.NoError(t, err)
			if is.Events > 0 { // a list of so many may pass by the one that comes and the one that goes
				require.GreaterOrEqual(t, is.Events, last)
				last = is.Events
			}
		}
		is, err := m.newest()
		require.NoError(t, err)
		require.Equal(t, journalMark{Events: top, TipHex: "ab"}, is)
	}
}

// A pass for a server that is known here is opened again, or another one for
// it. What is known of the server stays, and so does how far its journal was
// verified: only a pass that was not opened here before, and has not run out,
// begins that anew. Which one did is on the disk with the server; where the
// disk does not take it, the marks of the one before stay there with it.
func TestTakeIn(t *testing.T) {
	t.Parallel()
	a, err := newApp(t.TempDir())
	require.NoError(t, err)
	servers, journals := filepath.Join(a.dir, "servers"), filepath.Join(a.dir, "journals", "x")
	opens := func(pass string, good bool) (*server, error) {
		s := &server{id: "x", path: filepath.Join(servers, "x.json"), marks: marks{dir: journals}, known: &known{}}
		err := a.takeIn(s, pass, good)
		require.Same(t, s, a.servers["x"])
		return s, err
	}
	verified := func(s *server, to journalMark) {
		require.NoError(t, s.marks.raise(to))
		require.NoError(t, s.marks.note(&shorterJournal{had: to.Events, has: 2}))
		s.mark, s.read, s.first, s.journalErr, s.wrong = to, 3, 1, errors.New("cut off"), s.marks.wrong()
		s.events, s.last = make([]audit_event.AuditEvent, to.Events-1), &checkResult{}
		s.lastErr, s.unproven = errors.New("no answer"), errors.New("another chip")
	}
	marked := func(since string, want journalMark) {
		t.Helper()
		got, err := marks{dir: journals, since: since}.newest()
		require.NoError(t, err)
		require.Equal(t, want, got)
		require.Equal(t, want.Events > 0, marks{dir: journals, since: since}.wrong() != nil)
	}
	kept := func(since string, opened ...string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(servers, "x.json"))
		require.NoError(t, err)
		var is storedServer
		require.NoError(t, json.Unmarshal(raw, &is))
		require.Equal(t, storedServer{Opened: opened, Since: since}, is)
	}

	first, err := opens("A", true)
	require.NoError(t, err)
	kept("A", "A")
	five := journalMark{Events: 5, TipHex: "ab"}
	verified(first, five)
	for _, c := range []struct {
		pass   string
		good   bool
		opened []string
	}{
		{"A", true, []string{"A"}},
		{"A", false, []string{"A"}},
		{"B", false, []string{"A", "B"}}, // it let nobody in: whoever is in already comes in with it
		{"B", true, []string{"A", "B"}},
	} {
		s, err := opens(c.pass, c.good)
		require.NoError(t, err)
		require.Same(t, first.known, s.known)
		require.Equal(t, "A", s.since)
		require.Equal(t, five, s.mark)
		require.Len(t, s.events, 4)
		require.NotNil(t, s.last)
		require.Error(t, s.wrong)
		kept("A", c.opened...)
		marked("A", five)
	}

	next, err := opens("C", true)
	require.NoError(t, err)
	require.Same(t, first.known, next.known)
	require.Equal(t, known{since: "C", shown: next.shown}, known{since: next.since, mark: next.mark, read: next.read, shown: next.shown,
		last: next.last, lastErr: next.lastErr, unproven: next.unproven, events: next.events, first: next.first, journalErr: next.journalErr, wrong: next.wrong})
	kept("C", "A", "B", "C")
	marked("A", journalMark{})
	six := journalMark{Events: 6, TipHex: "cd"}
	verified(next, six)
	back, err := opens("A", true)
	require.NoError(t, err)
	require.Equal(t, six, back.mark)
	kept("C", "A", "B", "C")
	marked("C", six)

	require.NoError(t, os.Rename(servers, servers+"-away"))
	last, err := opens("D", true)
	saysFirst(t, err, errNotKept)
	require.Equal(t, "D", last.since)
	require.Zero(t, last.mark)
	marked("C", six)
}

// Of the passes for a server that is known here only a new one begins its
// journal anew: not one that has run out, which the server uses up all the
// same, nor one that somebody had used up already. A server of v0.15.0 does
// not say whether somebody had. Whoever opens a pass sees what a check says that
// was begun with it, whatever else is under way there.
func TestJoin_WhichPassBeginsTheJournalAnew(t *testing.T) {
	t.Parallel()
	p := startedOver(t, t.TempDir())
	_, x := p.has("Bank 1", false)
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	of := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{console.ServerName}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, of, of, public, key)
	require.NoError(t, err)
	yes, no := true, false
	var usedUp atomic.Pointer[bool]
	var checks atomic.Int32
	listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == toCheck {
			checks.Add(1)
		}
		if r.URL.Path != "/v1/console/join" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(console.JoinResponse{Person: console.Person{Name: "Anna", Role: console.RoleOwner}, UsedUp: usedUp.Load()})
	}))
	listener.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}
	listener.StartTLS()
	defer listener.Close()
	pass := x.pass
	pass.Address = listener.Listener.Addr().String()
	pass.ServerCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	since := ""
	var was *server
	for i, c := range []struct {
		what string
		left time.Duration
		used *bool
		anew bool
	}{
		{"the first", time.Hour, &yes, true},
		{"another", time.Hour, &yes, true},
		{"one that has run out", -time.Second, &yes, false},
		{"one that somebody had used up", time.Hour, &no, false},
		{"one of a server of v0.15.0", time.Hour, nil, true},
		{"one of a server of v0.15.0 that has run out", -time.Second, nil, false},
	} {
		pass.InviteCode, pass.ExpiresAt = fmt.Sprintf("code-%d", i), time.Now().Add(c.left)
		raw, err := json.Marshal(pass)
		require.NoError(t, err)
		usedUp.Store(c.used)
		if was != nil {
			under := make(chan struct{})
			was.with(func() { was.looking = under })
			time.AfterFunc(time.Second, func() { close(under) })
		}
		s, err := p.app.Join(raw)
		require.NoError(t, err, c.what)
		require.EqualValues(t, i+1, checks.Load(), c.what)
		was = s
		if c.anew {
			since = console.InviteKey(pass.InviteCode)
		}
		require.Equal(t, since, s.marks.since, c.what)
	}
}

// Where it can keep no server the program does not begin: with what they had
// in their pass a person would come in once.
func TestNewApp_WhereNothingIsKept(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "servers"), nil, 0o600))
	_, err := newApp(dir)
	require.Error(t, err)
}

// What a power cut left of a server's file is no server. One whose file does not
// read, or does not suit this program, is told of on the page until the person
// has read it or has opened its pass again, and keeps them from no other.
func TestNewApp_ReadsTheServersThatWereKept(t *testing.T) {
	t.Parallel()
	p, s, _ := scripted(t, t.TempDir(), false)
	dir := p.app.dir
	keeps := func(name string, of any) {
		raw, err := json.Marshal(of)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "servers", name), raw, 0o600))
	}
	good := storedServer{Pass: s.pass, You: s.you}
	unfit := good
	unfit.Pass.ServerLabel, unfit.Pass.Pin.AMDKDSURL = "Bank 2", "https://kdsintf.amd.com" // this kind of chip has no such service
	named := func(digit string) string { return strings.Repeat(digit, 16) + ".json" }
	keeps(s.id+".json", good)
	keeps(named("2"), unfit)
	keeps(".replace-1", "")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "servers", named("3")), []byte("{"), 0o600))
	// Somebody's copy of an older pass for it, which has another address, is
	// not taken for it, whatever its name.
	older := good
	older.Pass.Address = "10.0.0.1:9"
	for _, name := range []string{s.id + "_old.json", s.id + ".json.bak", "z" + s.id + ".json", "notes.json"} {
		keeps(name, older)
	}
	older.Pass.ServerLabel = "Bank 1, before"
	keeps(named("f"), older)

	p = startedOver(t, dir)
	require.Len(t, p.app.Servers(), 1)
	require.Equal(t, "Bank 1", p.app.Servers()[0].pass.ServerLabel)
	require.Equal(t, s.base, p.app.Servers()[0].base)
	two, three := filepath.Join("servers", named("2")), filepath.Join("servers", named("3"))
	told := func(file, title string) {
		t.Helper()
		act := p.act("en", file, actOpen)
		require.NotNil(t, act)
		require.True(t, act.Over)
		require.Equal(t, title, act.Title)
		require.Contains(t, act.Text, file)
		ru := p.act("ru", file, actOpen)
		require.NotEqual(t, act.Title, ru.Title)
		for _, said := range []string{act.Title, act.Text, ru.Title, ru.Text} {
			noJargon(t, file, said)
		}
	}
	told(two, "A server was not opened: Bank 2")
	told(three, "One of the servers was not opened")
	told(filepath.Join("servers", named("f")), "A server was not opened: Bank 1, before")
	require.Len(t, p.app.unopened, 3)
	var syntax *json.SyntaxError
	_, _, err := p.app.openServer(filepath.Join(dir, three))
	require.ErrorAs(t, err, &syntax)
	_, _, err = p.app.openServer(filepath.Join(dir, "servers", named("4")))
	require.ErrorIs(t, err, fs.ErrNotExist)

	// A person has read it.
	code, body := p.do(http.MethodPost, "/api/seen?what=open&server="+url.QueryEscape(three), "", nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Nil(t, p.act("en", three, actOpen))
	told(two, "A server was not opened: Bank 2")

	// A person has opened its pass again: what they had ordered there before is
	// told then, and how the stop stood there is known.
	id := p.app.Servers()[0].id
	stands := console.StopState{HolderPublicKeyHex: p.app.publicKeyHex(), Serial: 7}
	ordered, err := json.Marshal(storedActs{Stop: &stopOrder{Stop: true}, InForce: &stands})
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "acts"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "acts", id+".json"), ordered, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "servers", id+".json"), nil, 0o600))
	p = startedOver(t, dir)
	require.Empty(t, p.app.Servers())
	file := filepath.Join("servers", id+".json")
	told(file, "One of the servers was not opened")
	opened, err := p.app.newServer(s.pass)
	require.NoError(t, err)
	require.NoError(t, p.app.takeIn(opened, "a pass", true))
	require.Nil(t, p.act("en", file, actOpen))
	require.Contains(t, p.act("en", id, actStop).Text, "The program ended before it had answered")
	require.EqualValues(t, 7, opened.stood.Serial)
	told(two, "A server was not opened: Bank 2")
}

// A pass with a part that this program can make nothing of makes no server, and
// it is told which part that is.
func TestNewServer_APassThatDoesNotSuit(t *testing.T) {
	t.Parallel()
	p, s, _ := scripted(t, t.TempDir(), false)
	for why, changes := range map[string]func(*console.Pass){
		"the pass carries no server certificate": func(p *console.Pass) { p.ServerCertPEM = "" },
		"the pass's server certificate: ": func(p *console.Pass) {
			p.ServerCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("cut short")}))
		},
		"the pin's provider: ":   func(p *console.Pass) { p.Pin.Provider = "a chip that nobody makes" },
		"the pass's audit key: ": func(p *console.Pass) { p.AuditPublicKeyPEM = "" },
	} {
		pass := s.pass
		changes(&pass)
		made, err := p.app.newServer(pass)
		require.Nil(t, made, why)
		saysFirst(t, err, errUnfit)
		require.ErrorContains(t, err, errUnfit.Error()+": console: "+why)
	}
}
