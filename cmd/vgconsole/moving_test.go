// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// handover is two servers of this person's, each a script: the old one hands
// its model over when it is asked to, and the new one brings it back. A test has
// one request answered in its own way by ways, and finds in asks what was asked
// for.
type handover struct {
	*page
	from, to   *server
	old, young *script
	ways       map[string]func(*http.Request) (*http.Response, error)

	mu   sync.Mutex // the two may be asked at once
	asks []asking
}

// asking is a request: which of the two was asked for what, and what this
// computer's disk had of the move by then.
type asking struct {
	what string
	kept *modelMove
}

const aJob = "job-0123456789abcdef"

// theMove is what a move asks for beside checks and journals, in its order.
var theMove = []string{"new invites", "old move", "new people/remove", "new restore-check", "new jobs/" + aJob}

func handsOver(t *testing.T, dir string) *handover {
	t.Helper()
	h := &handover{page: startedOver(t, dir)}
	h.from, h.old = h.has("Bank 1", false)
	h.to, h.young = h.has("Bank 2", false)
	h.old.says.Genomes = []string{"gen-1.genome"}
	h.ways = map[string]func(*http.Request) (*http.Response, error){
		theMove[0]: h.says(console.InviteResponse{Code: "a code"}),
		theMove[1]: h.says(console.MoveResponse{Bundle: "gen-1.genome"}),
		theMove[2]: h.says(struct{}{}),
		theMove[3]: h.says(console.RestoreResponse{JobID: aJob}),
		theMove[4]: h.says(console.JobSummary{Status: "succeeded", GateLevel: "EXACT"}),
	}
	for which, s := range map[string]*server{"old": h.from, "new": h.to} {
		script := s.client.Transport
		s.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			what := which + " " + strings.TrimPrefix(r.URL.Path, "/v1/console/")
			var kept storedActs
			if raw, err := os.ReadFile(h.from.actsPath); err == nil {
				assert.NoError(t, json.Unmarshal(raw, &kept))
			}
			h.mu.Lock()
			h.asks = append(h.asks, asking{what: what, kept: kept.Move})
			h.mu.Unlock()
			if way := h.ways[what]; way != nil {
				return way(r)
			}
			return script.RoundTrip(r)
		})
	}
	return h
}

func (h *handover) says(body any) func(*http.Request) (*http.Response, error) {
	return func(*http.Request) (*http.Response, error) { return answer(h.t, http.StatusOK, body), nil }
}

func (h *handover) refuses(status int, code string) func(*http.Request) (*http.Response, error) {
	return func(*http.Request) (*http.Response, error) { return refusal(h.t, status, code), nil }
}

// begins has the model move, as the page's button does.
func (h *handover) begins() (int, string) {
	h.t.Helper()
	return h.do(http.MethodPost, "/api/move?server="+h.from.id+"&to="+h.to.id, "", nil)
}

// asked is how often the two were asked for something, now that nothing goes on
// at this moment.
func (h *handover) asked(what string) (n int) {
	synctest.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range h.asks {
		if a.what == what {
			n++
		}
	}
	return n
}

// told is what the page tells of the move.
func (h *handover) told() Act {
	h.t.Helper()
	act := h.act("en", h.from.id, actMove)
	require.NotNil(h.t, act)
	return *act
}

// A model moves: each server is asked for its part, one after the other. Where
// something stands in the way nothing more is asked for, and the page says what
// it is, and at which server.
func TestAMove(t *testing.T) {
	t.Parallel()
	another := finds{err: errors.New("the chip of another server")}
	for name, c := range map[string]struct {
		sets  func(h *handover)
		asks  int // how many of theMove
		title string
		text  string
	}{
		"it arrives, and comes back": {asks: 5, title: "The model has moved", text: "exactly the same. Two steps remain"},
		"the old server cannot record that it arrived": {sets: func(h *handover) {
			h.ways["old move"] = h.says(console.MoveResponse{Bundle: "gen-1.genome", NotRecorded: "its disk is full"})
		}, asks: 5, title: "The model has moved", text: "could not write to its journal that the model arrived"},
		"the old server does not prove itself": {sets: func(h *handover) { h.from.verifier = another },
			title: "The move did not finish", text: "Bank 1: "},
		"the new server does not prove itself": {sets: func(h *handover) { h.to.verifier = another },
			title: "The move did not finish", text: "Bank 2: "},
		"the old server's stop is somebody else's": {sets: func(h *handover) { h.old.stop.HolderPublicKeyHex = "ab" },
			title: "The move did not finish", text: "is not yours"},
		"there is no model on the old server": {sets: func(h *handover) { h.old.says.Genomes = nil },
			title: "The move did not finish", text: "There is no sealed model"},
		"the old server cannot read its models": {sets: func(h *handover) { h.old.says.Genomes, h.old.says.GenomesUnread = nil, true },
			title: "The move did not finish", text: "The server could not say what is on it. Tell your IT department."},
		"there is only one without its key": {sets: func(h *handover) { h.old.says.Keyless = h.old.says.Genomes },
			title: "The move did not finish", text: "There is no sealed model"},
		"the old server has it signed under another's name": {sets: func(h *handover) { h.old.stop.SignAs = h.young.stop.SignAs },
			title: "The move did not finish", text: "Nothing was signed"},
		"the new server lets no server in": {sets: func(h *handover) { h.ways["new invites"] = h.refuses(http.StatusForbidden, "role_refused") },
			asks: 1, title: "The move did not finish", text: "Bank 2: Your access does not allow this"},
		// The place at the new server is the other move's as well.
		"another computer has one moved from there": {sets: func(h *handover) { h.ways["old move"] = h.refuses(http.StatusConflict, "move_under_way") },
			asks: 2, title: "The move did not finish", text: "This server is moving a model already"},
		"the old server refuses": {sets: func(h *handover) { h.ways["old move"] = h.refuses(http.StatusForbidden, "role_refused") },
			asks: 3, title: "The move did not finish", text: "Your access does not allow this"},
		"the new server does not begin to bring it back": {sets: func(h *handover) { h.ways["new restore-check"] = h.refuses(http.StatusForbidden, "role_refused") },
			asks: 4, title: "The model is on the new server, and was not checked there", text: "Bank 2: Your access does not allow this"},
		"it does not come back": {sets: func(h *handover) { h.ways["new jobs/"+aJob] = h.says(console.JobSummary{Status: "failed"}) },
			asks: 5, title: "The model was handed over, and did not come back on the new server", text: "See the journal"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				h := handsOver(t, dir)
				if c.sets != nil {
					c.sets(h)
				}
				code, body := h.begins()
				require.Equal(t, http.StatusOK, code, body)
				h.settles()
				told := h.told()
				require.True(t, told.Over)
				require.Contains(t, told.Title, c.title)
				require.Contains(t, told.Text, c.text)
				const unrecorded = "could not write to its journal"
				require.Equal(t, strings.Contains(c.text, unrecorded), strings.Contains(told.Text, unrecorded), told.Text)
				var asked []string
				for _, a := range h.asks {
					if slices.Contains(theMove, a.what) {
						asked = append(asked, a.what)
					}
				}
				require.Equal(t, theMove[:c.asks], append([]string{}, asked...))
			})
		})
	}
}

// A person has a server bring its model back and compare it. The program watches
// that for every page, and goes on with it where they are closed: none begins
// another meanwhile, and each shows what came of the last one.
func TestAModelIsBroughtBack(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		h := handsOver(t, dir)
		var mu sync.Mutex
		var now console.JobSummary
		stands := func(j console.JobSummary) {
			mu.Lock()
			defer mu.Unlock()
			now = j
		}
		slowly := func(way func(*http.Request) (*http.Response, error)) func(*http.Request) (*http.Response, error) {
			return func(r *http.Request) (*http.Response, error) {
				time.Sleep(time.Second)
				return way(r)
			}
		}
		h.ways["old restore-check"] = slowly(h.says(console.RestoreResponse{JobID: aJob}))
		h.ways["old jobs/"+aJob] = func(*http.Request) (*http.Response, error) {
			mu.Lock()
			defer mu.Unlock()
			return answer(t, http.StatusOK, now), nil
		}
		at := "?lang=en&server=" + h.from.id
		shown := func() (o Overview) {
			t.Helper()
			synctest.Wait()
			code, body := h.do(http.MethodGet, "/api/overview"+at, "", &o)
			require.Equal(t, http.StatusOK, code, body)
			return o
		}
		presses := func() (o Overview) {
			t.Helper()
			began := time.Now()
			code, body := h.do(http.MethodPost, "/api/restore"+at, "", &o)
			require.Equal(t, http.StatusOK, code, body)
			require.Zero(t, time.Since(began), "a page waits for no server")
			return o
		}
		before := h.overview(h.from.id)
		require.Nil(t, before.Trial)

		stands(console.JobSummary{Status: "queued", State: "unstarted"})
		o := presses()
		require.Equal(t, TrialLine{Step: 1, Steps: checkSteps}, *o.Trial)
		require.Greater(t, o.Shown, before.Shown, "and every other page asks how it goes")
		require.False(t, h.app.underWay(), "it goes on at the server, whoever closes the program")
		time.Sleep(10 * time.Second)
		o = shown()
		require.Equal(t, TrialLine{Stage: "The check is waiting for a worker server", Step: 1, Steps: checkSteps}, *o.Trial)
		require.Equal(t, *o.Trial, *presses().Trial)
		time.Sleep(10 * time.Second)
		require.Equal(t, o.Shown, shown().Shown, "there is nothing more to show")
		require.Equal(t, 1, h.asked("old restore-check"))

		// The server got another address meanwhile.
		moved, err := h.app.newServer(h.old.pass)
		require.NoError(t, err)
		moved.client.Transport, moved.you = h.from.client.Transport, h.from.you
		h.from.client.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errCutOff })
		require.NoError(t, h.app.takeIn(moved, "a new pass", true))
		o = shown()
		stands(console.JobSummary{Status: "running", State: "disclosure"})
		time.Sleep(time.Second)
		require.Greater(t, shown().Shown, o.Shown, "it has come further")
		require.Equal(t, 2, shown().Trial.Step)
		checks := h.asked("old check")
		ended := time.Now()
		stands(console.JobSummary{Status: "succeeded", GateLevel: "EXACT", Fixtures: 4, SubmittedAt: ended.Add(-7 * time.Second), CompletedAt: &ended})
		h.settles()
		o = shown()
		require.True(t, o.Trial.Over)
		require.Contains(t, o.Trial.Done, "exactly the same")
		require.Empty(t, o.Trial.Failed)
		require.Equal(t, time.Now().UTC().Format(time.RFC3339), o.Trial.At)
		require.InDelta(t, 7, o.Trial.Seconds, 0)
		require.Equal(t, checks+1, h.asked("old check"), "and what its journal has of it is shown")
		require.Equal(t, 1, h.asked("old restore-check"))

		// The next one is refused.
		h.ways["old restore-check"] = slowly(h.refuses(http.StatusConflict, "no_genome"))
		require.Equal(t, TrialLine{Step: 1, Steps: checkSteps}, *presses().Trial)
		h.settles()
		o = shown()
		require.True(t, o.Trial.Over)
		require.Equal(t, "There is no sealed model on the server yet.", o.Trial.Failed)
		require.Empty(t, o.Trial.Done)

		// The program is told to go in the middle of one.
		h.ways["old restore-check"] = slowly(h.says(console.RestoreResponse{JobID: aJob}))
		stands(console.JobSummary{Status: "running", State: "disclosure"})
		presses()
		time.Sleep(3 * time.Second)
		require.NoError(t, h.app.finish(t.Context()))
		o = shown()
		require.False(t, o.Trial.Over, "nobody knows what comes of it")
		begun := h.asked("old restore-check")
		require.Equal(t, o.Trial, presses().Trial, "it is that one still")
		require.Equal(t, begun, h.asked("old restore-check"))
		code, body := h.do(http.MethodPost, "/api/restore?lang=en&server="+h.to.id, "", nil)
		require.Equal(t, http.StatusUnprocessableEntity, code)
		require.Contains(t, body, "The program is closing")
		require.Nil(t, h.app.overview(h.to, "en").Trial)
	})
}

// Nothing is waited for without an end, and each for as long as it may take: a
// model may be on its way for six hours.
func TestHowLongItWaits(t *testing.T) {
	t.Parallel()
	silent := func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	for name, c := range map[string]struct {
		does func(t *testing.T, h *handover)
		ends time.Duration
	}{
		"for a server's answer": {func(t *testing.T, h *handover) {
			h.ways["old check"] = silent
			h.app.checks(t.Context(), h.from, false)
		}, time.Minute},
		"for the maker of its chip": {func(t *testing.T, h *handover) {
			h.from.verifier = finds{err: tee.ErrUnreachable, after: maker}
			h.app.checks(t.Context(), h.from, false)
		}, 90 * time.Second},
		"for the new server to let the old one go": {func(t *testing.T, h *handover) {
			h.ways["new people/remove"] = silent
			_, err := h.app.Move(t.Context(), h.from, h.to)
			require.NoError(t, err)
		}, 30 * time.Second},
		"for the old server to hand its model over": {func(t *testing.T, h *handover) {
			h.ways["old move"] = silent
			require.NoError(t, h.app.startMove(h.from, h.to))
			h.app.acts.Wait()
			require.Contains(t, h.told().Title, "The move did not finish")
		}, 7 * time.Hour},
		"for what a page asks": {func(_ *testing.T, h *handover) {
			w := newWeb(h.app, "tk", h.host)
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Host = h.host
			r.Header.Set(tokenHeader, "tk")
			w.api(func(ctx context.Context, _ *http.Request, _ string) (any, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			})(httptest.NewRecorder(), r)
		}, 90 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				defer time.Sleep(maker) // until that maker has answered
				h := handsOver(t, dir)
				began := time.Now()
				c.does(t, h)
				require.Equal(t, c.ends, time.Since(began))
			})
		})
	}
}

// Of a move whose end is not known it is told first that it is not, and then
// what was heard.
func TestMove_WhoseEndIsNotKnown(t *testing.T) {
	t.Parallel()
	h := handsOver(t, t.TempDir())
	for what, way := range map[error]func(*http.Request) (*http.Response, error){
		errMoveUnheard:    func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF },
		errMoveUnrecorded: h.refuses(http.StatusServiceUnavailable, "audit_unavailable"),
	} {
		h.ways["old move"] = way
		_, err := h.app.Move(t.Context(), h.from, h.to)
		saysFirst(t, err, what)
	}
}

// How far a move has come is on this computer's disk before the next thing is
// asked for: the program may be gone at any moment.
func TestAMoveIsOnTheDisk(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		h := handsOver(t, dir)
		began := time.Now()
		code, body := h.begins()
		require.Equal(t, http.StatusOK, code, body)
		h.settles()
		last := map[string]*modelMove{}
		for _, a := range h.asks {
			last[a.what] = a.kept
		}
		require.Equal(t, &modelMove{To: h.to.id, ToLabel: "Bank 2", At: began.UTC()}, last["old move"])
		require.True(t, last["new restore-check"].Arrived && !last["new restore-check"].Over)
		require.True(t, last["new check"].Over && last["new check"].proved(), "it is over, and both are looked at once more")

		// The next move is another one: with the first of its requests nothing of
		// this one is there any more.
		h.ways["old move"], h.asks = h.refuses(http.StatusForbidden, "role_refused"), nil
		_, _ = h.begins()
		h.settles()
		require.False(t, h.asks[0].kept.Arrived || h.asks[0].kept.Over)
		require.Contains(t, h.told().Title, "The move did not finish")
	})
}

// Once a model has moved, whoever holds the stop of its old server can stop it
// from there, for as long as it is not stopped: as its last check had it, or,
// where none has come yet, as it was last known.
func TestTheOldServerCanBeStopped(t *testing.T) {
	t.Parallel()
	p, s, _ := scripted(t, t.TempDir(), false)
	mine := p.app.publicKeyHex()
	goesOn, stopped := console.StopState{HolderPublicKeyHex: mine}, console.StopState{HolderPublicKeyHex: mine, StopAll: true}
	theirs, unread := console.StopState{HolderPublicKeyHex: "ab"}, console.StopState{HolderPublicKeyHex: mine, Error: "it does not read"}
	for name, c := range map[string]struct {
		shows, stood *console.StopState
		can          bool
		says         string
	}{
		"it goes on":                                   {shows: &goesOn, stood: &goesOn, can: true, says: "Two steps remain"},
		"it is stopped":                                {shows: &stopped, stood: &stopped, says: "The old server is stopped"},
		"its stop is somebody else's":                  {shows: &theirs, stood: &theirs, says: "Two steps remain"},
		"no check has come, and it went on":            {stood: &goesOn, can: true, says: "Two steps remain"},
		"no check has come, and it was stopped":        {stood: &stopped, says: "The old server is stopped"},
		"nothing is known of it":                       {says: "Two steps remain"},
		"it was stopped, and cannot say so any more":   {shows: &unread, stood: &stopped, can: true, says: "Two steps remain"},
		"it was somebody else's, and is this person's": {shows: &goesOn, stood: &theirs, can: true, says: "Two steps remain"},
	} {
		s.with(func() {
			s.away = &modelMove{Over: true, Arrived: true, Check: &console.JobSummary{Status: "succeeded"}}
			s.last, s.stood = nil, c.stood
			if c.shows != nil {
				s.last = &checkResult{State: console.State{Stop: *c.shows}}
			}
		})
		act := p.act("en", s.id, actMove)
		require.NotNil(t, act, name)
		require.Equal(t, c.can, act.CanStopOld, name)
		require.Contains(t, act.Text, c.says, name)
	}
}

// Once the program goes no move is begun any more, and the one before is told as
// it was.
func TestNoMoveIsBegunAtTheEnd(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		h := handsOver(t, dir)
		_, _ = h.begins()
		h.settles()
		was := h.told()
		require.True(t, was.OK)
		require.NoError(t, h.app.finish(t.Context()))
		h.asks = nil
		code, body := h.begins()
		require.Equal(t, http.StatusUnprocessableEntity, code)
		require.Contains(t, body, "The program is closing")
		require.Equal(t, was, h.told())
		require.Empty(t, h.asks)
	})
}

// The program is told to go while a model is on its way. It says that the move
// was cut where it was, and only there.
func TestTheProgramGoesWhileAModelMoves(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		at    string // what it waits for when it is told to go
		says  func(h *handover) (*http.Response, error)
		cut   bool
		title string
	}{
		"the last answer comes all the same": {at: theMove[4], says: func(h *handover) (*http.Response, error) {
			return h.says(console.JobSummary{Status: "succeeded", GateLevel: "EXACT"})(nil)
		}, title: "The model has moved"},
		"its check goes on": {at: theMove[4], says: func(h *handover) (*http.Response, error) {
			return h.says(console.JobSummary{Status: "running", State: "trust"})(nil)
		}, cut: true, title: "was not checked there"},
		"it is given up": {at: theMove[1], says: func(*handover) (*http.Response, error) { return nil, context.Canceled }, cut: true, title: "The move was cut off"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				h := handsOver(t, dir)
				asked := make(chan struct{})
				h.ways[c.at] = func(*http.Request) (*http.Response, error) {
					close(asked)
					<-h.app.alive.Done()
					return c.says(h)
				}
				_, _ = h.begins()
				<-asked
				err := h.app.finish(t.Context())
				if c.cut {
					require.ErrorIs(t, err, errMoveCut)
				} else {
					require.NoError(t, err)
				}
				require.Contains(t, h.told().Title, c.title)
				again := startedOver(t, dir)
				require.Contains(t, again.act("en", h.from.id, actMove).Title, c.title)
				require.NoError(t, again.app.finish(t.Context()), "what the one before had cut this one did not")
			})
		})
	}

	// One that does not end in the time there is.
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		h := handsOver(t, dir)
		asked, over := make(chan struct{}), make(chan struct{})
		h.ways["old move"] = func(*http.Request) (*http.Response, error) {
			close(asked)
			<-over
			return nil, errCutOff
		}
		_, _ = h.begins()
		<-asked
		within, enough := context.WithTimeout(t.Context(), time.Second)
		defer enough()
		require.ErrorIs(t, h.app.finish(within), errMoveCut)
		require.Contains(t, startedOver(t, dir).act("en", h.from.id, actMove).Title, "The move was cut off")
		close(over)
		h.settles()
	})
}

// What the program before this one had ordered is told as far as that one knew
// of it, and what it did not see the end of is told as that. A file that does not
// read holds no order, and a server can be stopped all the same.
func TestWhatTheProgramBeforeLeft(t *testing.T) {
	t.Parallel()
	why := inBoth(func(lang string) string { return tr(lang, "Причина.", "The reason.") })
	for name, c := range map[string]struct {
		left        any // what is in the file: as it is, where it is a string
		what        string
		title, text string
	}{
		"nothing":                    {},
		"what does not read":         {left: "{"},
		"what reads in part":         {left: `{"stop": {"stop": true}, "move": 5}`},
		"a stop":                     {left: storedActs{Stop: &stopOrder{Stop: true}}, what: actStop, title: "The server did not answer the stop", text: "The program ended before it had answered"},
		"a stop that was refused":    {left: storedActs{Stop: &stopOrder{Stop: true, Ended: endedRefused, Why: why}}, what: actStop, title: "The stop was NOT switched on", text: "The reason."},
		"a model on its way":         {left: storedActs{Move: &modelMove{}}, what: actMove, title: "The move was cut off", text: "The program ended before the move was over"},
		"a model that had arrived":   {left: storedActs{Move: &modelMove{Arrived: true}}, what: actMove, title: "was not checked there", text: "The program ended before the check was over"},
		"a model that was checked":   {left: storedActs{Move: &modelMove{Arrived: true, Check: &console.JobSummary{Status: "running"}}}, what: actMove, title: "was not checked there", text: "The program ended before the check was over"},
		"a move that did not finish": {left: storedActs{Move: &modelMove{Over: true, Failed: why}}, what: actMove, title: "The move did not finish", text: "The reason."},
		"a move that says only that": {left: storedActs{Move: &modelMove{Over: true, Arrived: true}}, what: actMove, title: "was not checked there", text: "The program ended before the check was over"},
		"a move that was over":       {left: storedActs{Move: &modelMove{Over: true, Arrived: true, Check: &console.JobSummary{Status: "succeeded"}}}, what: actMove, title: "The model has moved", text: "exactly the same"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, s, x := scripted(t, t.TempDir(), false)
			if c.left != nil {
				raw, isText := c.left.(string)
				if !isText {
					whole, err := json.Marshal(c.left)
					require.NoError(t, err)
					raw = string(whole)
				}
				require.NoError(t, os.MkdirAll(filepath.Dir(s.actsPath), 0o700))
				require.NoError(t, os.WriteFile(s.actsPath, []byte(raw), 0o600))
			}
			p, s = x.startedAgain(p)
			for _, what := range []string{actStop, actMove} {
				told := p.act("en", s.id, what)
				if what != c.what {
					require.Nil(t, told)
					continue
				}
				require.True(t, told.Over)
				require.Contains(t, told.Title, c.title)
				require.Contains(t, told.Text, c.text)
			}
			require.False(t, p.app.underWay())
			s.keepActs()
			if c.left == nil {
				require.NoFileExists(t, s.actsPath, "nothing was ordered")
			}
			p.orders(s.id, true, "")
			require.Equal(t, []uint64{2}, x.came())
			require.Nil(t, p.act("en", s.id, actStop), "it was carried out, whatever was told of the one before")
		})
	}
}

// What there is to keep of what was ordered goes to the disk when it has
// changed, and not with each check; and what the disk did not take goes there
// with the next one.
func TestWhatWasOrderedIsKept(t *testing.T) {
	t.Parallel()
	p, _, x := scripted(t, t.TempDir(), false)
	_, s := x.startedAgain(p)
	stands := func(serial uint64) {
		s.with(func() { s.stood = &console.StopState{Serial: serial} })
		s.keepActs()
	}
	stands(4)
	require.NoError(t, os.Remove(s.actsPath))
	s.keepActs()
	require.NoFileExists(t, s.actsPath, "it was there already")

	acts := filepath.Dir(s.actsPath)
	require.NoError(t, os.Remove(acts))
	require.NoError(t, os.WriteFile(acts, nil, 0o600)) // a disk that takes nothing there
	stands(5)
	require.NoError(t, os.Remove(acts))
	s.keepActs()
	raw, err := os.ReadFile(s.actsPath)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"serial": 5`)
}

// A person takes off the pages what they have read, and nothing besides: what
// goes on stays.
func TestSeen(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what               string
		stopOver, moveOver bool
		stop, move         bool // what is still told
	}{
		{actStop, true, true, false, true},
		{actMove, true, true, true, false},
		{actStop, false, true, true, true},
		{actMove, true, false, true, true},
		{"another", true, true, true, true},
	} {
		p, s, _ := scripted(t, t.TempDir(), false)
		s.with(func() {
			s.order = &stopOrder{Stop: true, over: c.stopOver, Ended: endedRefused}
			s.away = &modelMove{Over: c.moveOver, Lost: true}
		})
		code, body := p.do(http.MethodPost, "/api/seen?server="+s.id+"&what="+c.what, "", nil)
		require.Equal(t, http.StatusOK, code, body)
		require.Equal(t, c.stop, p.act("en", s.id, actStop) != nil, "%+v", c)
		require.Equal(t, c.move, p.act("en", s.id, actMove) != nil, "%+v", c)
	}
}

// A script asks for proofs from the command line, and one is no proof where the
// journal was not read to its end.
func TestProve(t *testing.T) {
	t.Parallel()
	p, s, x := scripted(t, t.TempDir(), false)
	proves := func(ctx context.Context) bool {
		var said strings.Builder
		all := p.app.prove(ctx, "en", &said)
		require.Contains(t, said.String(), `"server_label": "Bank 1"`)
		return all
	}
	require.True(t, proves(t.Context()))
	journal := s.client.Transport
	const toJournal = "/v1/console/journal"

	x.journal.adds(t, 4, "person_joined")
	ctx, giveUp := context.WithCancel(t.Context())
	onItsWay(s, toJournal, func(*http.Request, func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		giveUp()
		return nil, context.Canceled
	})
	require.False(t, proves(ctx), "it was given up")
	onItsWay(s, toJournal, cutsOff)
	require.False(t, proves(t.Context()), "it did not come")
	s.client.Transport = journal
	require.True(t, proves(t.Context()))
	s.verifier = finds{err: tee.ErrUnreachable}
	require.False(t, proves(t.Context()))

	// A command takes no orders, and writes nothing of them: the program of the
	// window may be running beside it.
	a, err := newApp(p.app.dir)
	require.NoError(t, err)
	command, err := a.Server("")
	require.NoError(t, err)
	command.client.Transport = journal
	require.NoError(t, os.RemoveAll(filepath.Join(a.dir, "acts")))
	require.True(t, a.prove(t.Context(), "en", io.Discard))
	require.Empty(t, command.actsPath)
	require.NoDirExists(t, filepath.Join(a.dir, "acts"))
}
