// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// What a person orders on a page is carried out by the program, and told on
// every page until it is seen: against the real daemon, whose answers a test
// holds, loses or changes on their way.

// owns is the page of the person who holds a deployment's emergency stop.
func owns(t *testing.T, d *deployment) (*page, *server) {
	t.Helper()
	p := newPage(t)
	s, err := p.app.Join(d.pass(t, "Anna", console.RoleOwner))
	require.NoError(t, err)
	return p, s
}

// onItsWay has what goes to one place of a server go through do.
func onItsWay(s *server, path string, do func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error)) {
	daemon := s.client.Transport
	s.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != path {
			return daemon.RoundTrip(r)
		}
		return do(r, daemon.RoundTrip)
	})
}

// times is how many of a server's records say it.
func times(o Overview, text string) int {
	n := 0
	for _, j := range o.Journal {
		if strings.Contains(j.Text, text) {
			n++
		}
	}
	return n
}

const (
	setOn = "АВАРИЙНАЯ ОСТАНОВКА ВКЛЮЧЕНА"
	off   = "Аварийная остановка снята"
)

// A person presses the stop, and the page goes: it is closed or loaded anew,
// and what it asked for is given up. The program brings the stop all the same,
// and every other page tells of it meanwhile.
func TestAStopOutlivesItsPage(t *testing.T) {
	p, s := owns(t, startDeployment(t, false))
	pages := httptest.NewServer(nil)
	defer pages.Close()
	pages.Config.Handler = newWeb(p.app, "tk", strings.TrimPrefix(pages.URL, "http://")).handler()

	asked, goOn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	daemon := s.client.Transport
	s.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		once.Do(func() { close(asked) })
		select {
		case <-goOn:
			return daemon.RoundTrip(r)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	ctx, leaves := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pages.URL+"/api/stop?server="+s.id, strings.NewReader(`{"stop":true,"reason":"test"}`))
	require.NoError(t, err)
	req.Header.Set(tokenHeader, "tk")
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-asked
	leaves()
	<-gone
	require.Equal(t, Act{Server: s.id, What: actStop, Title: "Switching the stop on: Anna's server"}, *p.act("en", s.id, actStop))
	require.True(t, p.app.underWay())
	close(goOn)
	p.settles()
	require.False(t, p.app.underWay())
	require.Nil(t, p.act("en", s.id, actStop))
	require.True(t, p.shown("").Stopped)
	require.True(t, p.overview("").Stopped)
}

// The server takes a list and its answer is lost: the same list goes to it
// again, and the stop is on its record once. A server of v0.15.0 says of a
// list it has already that it is an old one.
func TestAStopWhoseAnswerIsLost(t *testing.T) {
	for name, again := range map[string]func(*http.Response) *http.Response{
		"a server of this release": func(r *http.Response) *http.Response { return r },
		"one of v0.15.0": func(r *http.Response) *http.Response {
			_ = r.Body.Close()
			return answer(t, http.StatusConflict, console.ErrorBody{Code: "list_old", Message: "not newer"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, s := owns(t, startDeployment(t, false))
			var lists [][]byte
			onItsWay(s, "/v1/console/stop", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				list, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				r.Body = io.NopCloser(bytes.NewReader(list))
				lists = append(lists, list)
				resp, err := send(r)
				if err != nil {
					return nil, err
				}
				if len(lists) == 1 {
					_ = resp.Body.Close()
					return nil, io.ErrUnexpectedEOF
				}
				return again(resp), nil
			})
			p.orders("", true, "test")
			require.Len(t, lists, 2)
			require.Equal(t, lists[0], lists[1])
			o := p.shown("")
			require.True(t, o.Stopped)
			require.EqualValues(t, 2, o.StopSerial)
			require.Equal(t, 1, times(o, setOn))
			require.Nil(t, p.act("ru", s.id, actStop))
		})
	}
}

// The server takes the stop and answers nothing after it. The page shows what
// the server took, and since when that is not checked.
func TestAStopThatWasTaken(t *testing.T) {
	p, s := owns(t, startDeployment(t, false))
	var gone atomic.Bool
	daemon := s.client.Transport
	s.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if gone.Load() {
			return nil, io.ErrUnexpectedEOF
		}
		resp, err := daemon.RoundTrip(r)
		gone.Store(r.URL.Path == "/v1/console/stop")
		return resp, err
	})
	for _, stop := range []bool{true, false} {
		p.orders("", stop, "")
		o := p.shown("")
		require.Equal(t, stop, o.Stopped)
		require.Equal(t, "offline", o.Verdict)
		require.Contains(t, lineTitled(o, "Аварийная остановка").Text, "Сервер принял это решение")
		require.Nil(t, p.act("ru", s.id, actStop), "nothing has failed")
		gone.Store(false)
		o = p.overview("")
		require.Equal(t, stop, o.Stopped)
		require.NotContains(t, lineTitled(o, "Аварийная остановка").Text, "Сервер принял это решение")
	}
}

// A person has their servers on two computers. A stop is set after whatever
// the other one brought there since; and a lift is of the stop that they saw,
// and of no other.
func TestAStopFromTwoComputers(t *testing.T) {
	p, s := owns(t, startDeployment(t, false))
	other := *p
	other.app = startedOver(t, p.app.dir).app
	other.h = newWeb(other.app, "tk", p.host).handler()
	require.EqualValues(t, 1, other.overview("").StopSerial)

	other.orders("", true, "first")
	other.orders("", false, "")
	require.EqualValues(t, 1, p.shown("").StopSerial, "it has not looked since")
	p.orders("", true, "second")
	o := p.shown("")
	require.True(t, o.Stopped)
	require.EqualValues(t, 4, o.StopSerial)
	require.Equal(t, "second", o.StopReason)

	other.orders("", true, "third")
	p.orders("", false, "")
	o = p.shown("")
	require.True(t, o.Stopped, "what they saw is not what is in force")
	require.EqualValues(t, 5, o.StopSerial)
	a := p.act("en", s.id, actStop)
	require.NotNil(t, a)
	require.True(t, a.Over && a.Lift)
	require.Contains(t, a.Title, "The stop was NOT lifted")
	require.Contains(t, a.Text, "another decision came into force")
	p.orders("", false, "")
	o = p.shown("")
	require.False(t, o.Stopped)
	require.Equal(t, 1, times(o, off+". Кто: Anna")-1, "one of each computer")
	require.Nil(t, p.act("en", s.id, actStop))
}

// A stop asks for no proof of the server, and a lift does: only the server of
// the pass is given either, and in anybody's hands a stop can only stop.
func TestAStopWithoutAProof(t *testing.T) {
	d := startDeployment(t, false)
	p, s := owns(t, d)
	honest := s.verifier
	wrong := s.pass.Pin
	wrong.MeasurementHex = strings.Repeat("ab", 32)
	_, dishonest, err := wrong.Verifier(s.cacheDir)
	require.NoError(t, err)

	s.verifier = dishonest
	require.Equal(t, "unproven", p.overview("").Verdict)
	p.orders("", true, "test")
	o := p.shown("")
	require.Equal(t, "unproven", o.Verdict)
	require.True(t, o.Stopped)
	require.False(t, o.CanStop)
	p.orders("", false, "")
	require.Contains(t, p.act("en", s.id, actStop).Title, "The stop was NOT lifted")
	require.Contains(t, p.act("en", s.id, actStop).Text, "failed the check")
	s.verifier = honest
	o = p.overview("")
	require.True(t, o.Stopped)
	require.Equal(t, 1, times(o, setOn))
	p.orders("", false, "")
	require.False(t, p.shown("").Stopped)

	// The program was just started, and knows of no list there yet.
	again := startedOver(t, p.app.dir)
	s, err = again.app.Server("")
	require.NoError(t, err)
	s.verifier = dishonest
	require.Equal(t, uint64(0), again.app.overview(s, "ru").StopSerial)
	require.NoError(t, again.app.orderStop(s, true, "test", 0))
	again.settles()
	require.True(t, again.shown("").Stopped)
	require.True(t, p.overview("").Stopped)
}

// A server refuses a stop, or takes it and cannot keep it. Every page tells
// that, over a new start of the program too, until the person has read it, or
// until the server is seen to stand as they wanted.
func TestAStopThatIsRefused(t *testing.T) {
	d := startDeployment(t, false)
	p, s := owns(t, d)
	boris := newPage(t)
	_, err := boris.app.Join(d.pass(t, "Boris", console.RoleOwner))
	require.NoError(t, err)

	tells := func(p *page, title, text string) {
		t.Helper()
		for _, p := range []*page{p, startedOver(t, p.app.dir)} {
			a := p.act("en", s.id, actStop)
			require.NotNil(t, a)
			require.True(t, a.Over)
			require.False(t, a.OK)
			require.Contains(t, a.Title, title)
			require.Contains(t, a.Text, text)
		}
	}
	quiet := func(p *page) {
		t.Helper()
		for _, p := range []*page{p, startedOver(t, p.app.dir)} {
			require.Nil(t, p.act("en", s.id, actStop))
		}
	}
	refusal := "The emergency stop of this server is not yours"
	boris.orders("", true, "")
	tells(boris, "The stop was NOT switched on", refusal)
	code, body := boris.do(http.MethodPost, "/api/seen?what=stop&server="+s.id, "", nil)
	require.Equal(t, http.StatusOK, code, body)
	quiet(boris)
	boris.orders("", true, "")
	boris.overview("")
	tells(boris, "The stop was NOT switched on", refusal)
	p.orders("", true, "")
	boris.overview("")
	quiet(boris)

	// The list is on the record and in force, and its place takes no file.
	place := filepath.Join(d.dir, "d", "console", "stop_list.json")
	require.NoError(t, os.Remove(place))
	require.NoError(t, os.Mkdir(place, 0o700))
	p.orders("", false, "")
	require.False(t, p.shown("").Stopped)
	tells(p, "The stop is lifted, and the server has not saved that", "could not write it to its disk")
	p.overview("")
	tells(p, "The stop is lifted, and the server has not saved that", "could not write it to its disk")
	require.NoError(t, os.Remove(place))
	p.orders("", true, "")
	quiet(p)
}

// The order that was given last stands: one that is still on its way is given
// up for it.
func TestAStopAndALiftAtOnce(t *testing.T) {
	p, s := owns(t, startDeployment(t, false))
	p.orders("", true, "first")
	var waits atomic.Bool
	waits.Store(true)
	onItsWay(s, "/v1/console/check", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		if waits.CompareAndSwap(true, false) { // the chip gives no answer to the lift
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		return send(r)
	})
	code, body := p.do(http.MethodPost, "/api/stop", `{"stop":false}`, nil)
	require.Equal(t, http.StatusUnprocessableEntity, code, "it does not say which decision")
	require.Contains(t, body, "This page is of another version of the program.")
	code, body = p.do(http.MethodPost, "/api/stop", `{"stop":false,"serial":2}`, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Eventually(t, func() bool { return !waits.Load() }, 10*time.Second, time.Millisecond)
	require.Contains(t, p.act("en", s.id, actStop).Title, "Lifting the stop")
	began := time.Now()
	p.orders("", true, "second")
	require.Less(t, time.Since(began), 30*time.Second)
	o := p.overview("")
	require.True(t, o.Stopped)
	require.Equal(t, "second", o.StopReason)
	require.Zero(t, times(o, off))
	require.Nil(t, p.act("en", s.id, actStop))
}

// What this person signs for a server is under the server's own name, or the
// one that a server of v0.15.0 was configured with; and never under a name
// that is another's, where it would be good too.
func TestTheNameAListIsSignedUnder(t *testing.T) {
	a, s := aServer(t, tee.ProviderAWSSEVSNP, func(*App, *known) {})
	s.certDER = []byte("the listener's certificate")
	own := console.StopKeyIDAt("stop", s.certDER)
	for name, c := range map[string]struct {
		stop console.StopState
		as   string
	}{
		"its own":                      {console.StopState{KeyID: "stop", SignAs: own}, own},
		"its own, by the list":         {console.StopState{KeyID: own}, own},
		"a server of v0.15.0":          {console.StopState{KeyID: "stop"}, "stop"},
		"another server's":             {console.StopState{KeyID: "stop", SignAs: console.StopKeyIDAt("stop", []byte("another"))}, ""},
		"another server's, as v0.15.0": {console.StopState{KeyID: console.StopKeyIDAt("stop", []byte("another"))}, ""},
	} {
		as, err := a.signsAs(s, c.stop)
		require.Equal(t, c.as, as, name)
		require.Equal(t, c.as == "", errors.Is(err, errOtherName), name)
	}
	// The operator of a fleet signs for its machines by the same key.
	for _, operator := range []bool{false, true} {
		a.fleet = &fleet{operator: operator, pass: console.FleetPass{OperatorKeyID: "operator-1"}}
		_, err := a.signsAs(s, console.StopState{KeyID: "operator-1"})
		require.Equal(t, operator, errors.Is(err, errOtherName))
		_, err = a.signsAs(s, console.StopState{KeyID: "stop"})
		require.NoError(t, err)
	}
}

// Where the fleet of this computer could not be read nothing says which name is
// its operator's: until it is, only one that a console is configured with is
// known to be another.
func TestTheNameAListIsSignedUnderWhereTheFleetIsNotRead(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "identity.seed"), c.ring.Operator.Seed(), 0o600))
	require.NoError(t, startedOver(t, dir).app.Open(c.pass("")))
	signs := func(a *App, as string) error {
		_, s := aServer(t, tee.ProviderAWSSEVSNP, func(*App, *known) {})
		_, err := a.signsAs(s, console.StopState{KeyID: as})
		return err
	}
	whole := startedOver(t, dir).app
	fleets, err := os.ReadFile(whole.fleetPath())
	require.NoError(t, err)
	require.ErrorIs(t, signs(whole, fleettest.OperatorKeyID), errOtherName)
	require.NoError(t, signs(whole, "stop"))
	require.NoError(t, signs(startedOver(t, t.TempDir()).app, fleettest.OperatorKeyID), "who has no fleet signs for none")

	require.NoError(t, os.WriteFile(whole.fleetPath(), []byte("{"), 0o600))
	a := startedOver(t, dir).app
	for _, seen := range []bool{false, true} {
		require.ErrorIs(t, signs(a, fleettest.OperatorKeyID), errOtherName)
		require.ErrorIs(t, signs(a, "stop"), errOtherName)
		require.NoError(t, signs(a, console.StopKeyID))
		require.NoError(t, signs(a, console.StopKeyID+"-2"))
		if !seen {
			require.Len(t, a.unopened, 1)
			a.opens(a.unopened[0].file) // whoever has read of it knows no more than before
			require.Empty(t, a.unopened)
		}
	}
	require.NoError(t, os.WriteFile(a.fleetPath(), fleets, 0o600))
	require.NoError(t, a.Open(c.pass("")))
	require.ErrorIs(t, signs(a, fleettest.OperatorKeyID), errOtherName)
	require.NoError(t, signs(a, "stop"))
}

// A check that whoever asked it gives up says nothing of the server.
func TestACheckThatIsGivenUp(t *testing.T) {
	p, s := owns(t, startDeployment(t, false))
	before := p.shown("")
	asked, daemon := make(chan struct{}), s.client.Transport
	onItsWay(s, "/v1/console/check", func(r *http.Request, _ func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		close(asked)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, giveUp := context.WithCancel(t.Context())
	go func() {
		<-asked
		giveUp()
	}()
	_, err := s.check(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, before, p.shown(""))

	// So it is where the maker of the chip was being asked by then: nobody waits
	// for what it says.
	asked, ends := make(chan struct{}), make(chan struct{})
	defer close(ends)
	s.client.Transport = daemon
	s.verifier = verifies(func() error {
		close(asked)
		<-ends
		return errors.New("the chip of another server")
	})
	ctx, giveUp = context.WithCancel(t.Context())
	go func() {
		<-asked
		giveUp()
	}()
	_, err = s.check(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, before, p.shown(""))
}

// A check is given up once its time is over, whatever the maker of the chip
// does then: it was not told whether the server is genuine.
func TestACheckWhoseMakerIsSilent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		p, s, _ := scripted(t, dir, false)
		s.verifier = finds{err: errors.New("the chip of another server"), after: 160 * time.Second}
		began := time.Now()
		require.Equal(t, "unverified", p.overview("").Verdict)
		require.Equal(t, patience, time.Since(began).Truncate(time.Second))
		time.Sleep(maker)
		require.Equal(t, "unverified", p.app.overview(s, "en").Verdict, "nobody waits for what comes after that")

		// Another page asks for one ten seconds after the first: the pages show
		// that one is under way until the later is over.
		for range 2 {
			page, closed := context.WithTimeout(t.Context(), time.Second)
			p.app.checks(page, s, false)
			closed()
			time.Sleep(9 * time.Second)
		}
		time.Sleep(patience - 15*time.Second)
		require.True(t, p.app.overview(s, "en").Checking)
		time.Sleep(10 * time.Second)
		require.False(t, p.app.overview(s, "en").Checking)
		time.Sleep(maker)
	})
}

// A check that a person pressed for is over once it is, whatever other pages of
// the same server ask for by themselves meanwhile: each of those joins the one
// that is under way.
func TestACheckThatOtherPagesAskForMeanwhile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		p, s, _ := scripted(t, dir, false)
		p.overview("")
		s.verifier = finds{err: tee.ErrUnreachable, after: 80 * time.Second}
		began := time.Now()
		for at, asks := range []string{"?join", "", "?join"} { // the second is pressed for, and over 80 s after that
			time.Sleep(time.Until(began.Add(time.Duration(at) * 45 * time.Second)))
			require.Equal(t, at > 0, p.shown("").Checking, "the first is over by the time of the third, and the second is not")
			var o Overview
			code, body := p.do(http.MethodPost, "/api/check"+asks, "", &o)
			require.Equal(t, http.StatusOK, code, body)
			require.True(t, o.Checking)
		}
		time.Sleep(time.Until(began.Add(124 * time.Second)))
		require.True(t, p.shown("").Checking)
		time.Sleep(3 * time.Second)
		require.False(t, p.shown("").Checking)
		time.Sleep(maker)
	})
}

// A browser makes six connections to one address, however many pages it shows
// from there. Whatever a person has asked of servers that are silent, all else
// gets to the program at once, and first of all the stop of one that is well.
func TestNoServerHoldsUpThePages(t *testing.T) {
	t.Parallel()
	p := newPage(t)
	asked := make(chan string, 100)
	var silent []string
	for i := range 3 {
		s, _ := p.has(fmt.Sprintf("Bank %d", i+1), false)
		s.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			asked <- r.URL.Path
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		silent = append(silent, s.id)
	}
	well, x := p.has("Bank 4", false)

	program := httptest.NewServer(p.h)
	defer program.Close()
	browser := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 6}}
	asks := func(ctx context.Context, path, body string) (int, string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, program.URL+path, strings.NewReader(body))
		assert.NoError(t, err)
		req.Host = p.host
		req.Header.Set(tokenHeader, "tk")
		resp, err := browser.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		said, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(said)
	}
	open, closes := context.WithCancel(t.Context())
	defer closes()
	var pages sync.WaitGroup
	const invite = `{"name":"Oleg","role":"viewer"}`
	for _, id := range silent {
		pages.Go(func() { asks(open, "/api/invite?server="+id, invite) })
	}
	for invites := 0; invites < len(silent); {
		select {
		case path := <-asked:
			require.Equal(t, "/v1/console/invites", path)
			invites++
		case <-time.After(10 * time.Second):
			t.Fatal("the servers were not asked")
		}
	}
	for _, id := range slices.Concat(silent, silent) {
		pages.Go(func() { asks(open, "/api/check?server="+id, "") })
		pages.Go(func() { asks(open, "/api/restore?server="+id, "") })
	}
	began := time.Now()
	in, enough := context.WithTimeout(t.Context(), 10*time.Second)
	defer enough()
	code, said := asks(in, "/api/stop?server="+well.id, `{"stop":true}`)
	require.Equal(t, http.StatusOK, code, said)
	require.Less(t, time.Since(began), 5*time.Second)
	require.Eventually(t, func() bool { return x.inForce().StopAll }, 5*time.Second, 5*time.Millisecond)

	// One more that would wait is told so instead, and can be asked again when
	// those before it are over.
	for _, path := range []string{"/api/invite", "/api/remove", "/api/join", "/api/open"} {
		code, said = asks(in, path+"?lang=en&server="+well.id, invite)
		require.Equal(t, http.StatusUnprocessableEntity, code)
		require.Contains(t, said, plainError("en", errTooMany), path)
	}
	closes()
	pages.Wait()
	require.Eventually(t, func() bool {
		_, said = asks(t.Context(), "/api/invite?lang=en&server="+well.id, invite)
		return !strings.Contains(said, plainError("en", errTooMany))
	}, 5*time.Second, 5*time.Millisecond)
	require.Contains(t, said, "not_scripted")
	require.NoError(t, p.app.finish(t.Context()), "and what goes on beside them ends with the program")
}

// No answer is remembered as what it was. Of two checks the one that was asked
// later counts, whichever comes to its end first; and one that was asked before
// a new pass was opened says nothing any more.
func TestWhichCheckCounts(t *testing.T) {
	t.Parallel()
	p, s, x := scripted(t, t.TempDir(), false)
	script := s.client.Transport
	// held has the server asked, and its answer come when the test says so.
	held := func() (comes func()) {
		there, goOn, over := make(chan struct{}), make(chan struct{}), make(chan struct{})
		s.client.Transport = script
		onItsWay(s, toCheck, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			resp, err := send(r)
			close(there)
			<-goOn
			return resp, err
		})
		go func() {
			defer close(over)
			_, err := s.check(t.Context())
			assert.NoError(t, err)
		}()
		<-there
		return func() {
			close(goOn)
			<-over
		}
	}
	comes := held()
	onItsWay(s, toCheck, cutsOff)
	_, err := s.check(t.Context())
	require.ErrorIs(t, err, errCutOff)
	for range 2 {
		require.ErrorIs(t, s.lastErr, errCutOff)
		require.NoError(t, s.unproven)
		require.Nil(t, s.last)
		if comes != nil {
			comes()
			comes = nil
		}
	}

	comes = held()
	again, err := p.app.newServer(x.pass)
	require.NoError(t, err)
	require.NoError(t, p.app.takeIn(again, "a new pass", true))
	comes()
	require.Nil(t, again.last)
	require.NoError(t, errors.Join(again.lastErr, again.unproven))
}

// A new pass for a server begins what is known of it anew. What was asked
// under the one before it comes to nothing here.
func TestANewPassBeginsAnew(t *testing.T) {
	d := startDeployment(t, false)
	p, s := owns(t, d)
	held, goOn, over := make(chan struct{}), make(chan struct{}), make(chan struct{})
	onItsWay(s, "/v1/console/check", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		resp, err := send(r)
		close(held)
		<-goOn
		return resp, err
	})
	go func() {
		defer close(over)
		_, _ = s.refresh(t.Context())
	}()
	<-held
	now, err := p.app.Join(d.pass(t, "Anna", console.RoleOwner))
	require.NoError(t, err)
	require.NotSame(t, s, now)
	shown, last := p.shown(""), now.last
	close(goOn)
	<-over
	require.Same(t, last, now.last)
	is := p.shown("")
	is.Shown = shown.Shown
	require.Equal(t, shown, is)
	require.NotNil(t, lineTitled(is, "Журнал цел"))

	// The first list, which lets everything go, is signed where there is none:
	// a new pass lifts no stop.
	p.orders("", true, "a drill")
	again, err := p.app.Join(d.pass(t, "Anna", console.RoleOwner))
	require.NoError(t, err)
	require.True(t, again.last.State.Stop.StopAll)
	require.EqualValues(t, 2, again.last.State.Stop.Serial)
}

// A segment may be closed while the journal is read. Then the chip is asked
// once more where the journal begins, and no more often: the next check is a
// minute away. Where it gives no answer, neither does the journal.
func TestRefresh_ASegmentClosedMeanwhile(t *testing.T) {
	_, s := owns(t, startDeployment(t, false))
	var checks, pages, gone, silent int
	onItsWay(s, "/v1/console/check", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		if checks++; checks == silent {
			return nil, io.ErrUnexpectedEOF
		}
		return send(r)
	})
	onItsWay(s, "/v1/console/journal", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		if pages++; pages <= gone {
			return answer(t, http.StatusOK, console.JournalPage{Total: 1 << 20, From: 1 << 19}), nil
		}
		return send(r)
	})
	for name, c := range map[string]struct{ gone, silent, checks, pages int }{
		"as it is":                {0, 0, 1, 1},
		"closed once":             {1, 0, 2, 2},
		"closed again":            {2, 0, 2, 2},
		"closed, and then silent": {1, 2, 2, 1},
		"silent":                  {0, 1, 1, 0},
	} {
		s.with(func() { s.events = nil }) // it is read anew from the last record that was verified
		checks, pages, gone, silent = 0, 0, c.gone, c.silent
		res, err := s.refresh(t.Context())
		require.Equal(t, []int{c.checks, c.pages}, []int{checks, pages}, name)
		if silent > 0 {
			require.ErrorIs(t, err, io.ErrUnexpectedEOF, name)
			continue
		}
		require.NoError(t, err, name)
		require.Same(t, s.last, res, name)
		if gone > 1 {
			require.ErrorIs(t, s.journalErr, errSegmentClosed, name)
			continue
		}
		require.NoError(t, s.journalErr, name)
		require.NotEmpty(t, s.events, name)
	}
}

// A server of v0.15.0 counts its records first and looks at the last one then.
// Where one came in between, the chip is asked once more, and no more often.
func TestRefresh_ARecordAddedMeanwhile(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		between int // in how many of the checks one comes in
		checks  int
		err     error
	}{
		"as it is":      {0, 1, nil},
		"one was added": {1, 2, nil},
		"one each time": {2, 2, errNotNamed},
	} {
		_, s, x := scripted(t, t.TempDir(), true)
		checks := 0
		x.journal.names = func(as *console.AuditState) {
			if checks++; checks <= c.between {
				x.journal.adds(t, as.Events+1, "stop_set")
				as.TipHex = hex.EncodeToString(x.journal.records.Tip())
			}
		}
		_, err := s.refresh(t.Context())
		require.NoError(t, err, name)
		require.Equal(t, c.checks, checks, name)
		require.ErrorIs(t, s.journalErr, c.err, name)
		require.NoError(t, s.wrong, name)
	}
}

// A journal that is found wrong is read all the same as it is now, and where a
// segment is closed meanwhile the chip is asked once more for that as well.
func TestRefresh_ASegmentOfAWrongJournalClosedMeanwhile(t *testing.T) {
	t.Parallel()
	_, s, x := scripted(t, t.TempDir(), false)
	require.NoError(t, s.marks.raise(journalMark{Events: 9, TipHex: "a0"}))
	x.journal.changes = func(p *console.JournalPage) {
		p.Events, x.journal.changes = nil, nil
	}
	_, err := s.refresh(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 2, s.asked)
	require.Equal(t, &shorterJournal{had: 9, has: 3}, s.wrong)
	require.Len(t, s.events, 3)
}

// The server lets a person in, and this computer cannot write that down. They
// are told, and see the server all the same; the same pass keeps it later.
func TestAPassThatIsNotKept(t *testing.T) {
	d := startDeployment(t, false)
	p := newPage(t)
	pass := string(d.pass(t, "Anna", console.RoleOwner))
	servers := filepath.Join(p.app.dir, "servers")
	require.NoError(t, os.Remove(servers))
	require.NoError(t, os.WriteFile(servers, nil, 0o600))
	var o Overview
	code, body := p.do(http.MethodPost, "/api/join?lang=en", pass, &o)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, o.Note, "The server let you in, but this computer could not save that")
	require.Equal(t, "Anna", o.You)
	require.True(t, o.CanStop)
	require.NoError(t, os.Remove(servers))
	require.NoError(t, os.Mkdir(servers, 0o700))
	o = Overview{}
	code, body = p.do(http.MethodPost, "/api/join?lang=en", pass, &o)
	require.Equal(t, http.StatusOK, code, body)
	require.Empty(t, o.Note)
	require.Len(t, startedOver(t, p.app.dir).app.Servers(), 1)
}

// The first server hands the model over, and what it says of that is lost, or
// is that it could not record it. Nobody is told that nothing has happened.
func TestAMoveWhoseEndIsNotHeard(t *testing.T) {
	first, second := startDeployment(t, true), startDeployment(t, false)
	p, source := owns(t, first)
	target, err := p.app.Join(second.pass(t, "Anna", console.RoleOwner))
	require.NoError(t, err)
	says := make(chan func() (*http.Response, error), 1)
	onItsWay(source, "/v1/console/move", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		resp, err := send(r)
		if err != nil {
			return nil, err
		}
		_ = resp.Body.Close()
		return (<-says)()
	})
	for _, c := range []struct {
		says func() (*http.Response, error)
		text string
	}{
		{func() (*http.Response, error) { return nil, io.ErrUnexpectedEOF }, "The connection to the old server broke during the move. The new server's journal shows"},
		{func() (*http.Response, error) {
			return answer(t, http.StatusServiceUnavailable, console.ErrorBody{Code: "audit_unavailable", Message: "the model was sent and the record of it could not be written"}), nil
		}, "The old server could not write to its journal about the move. The new server's journal shows"},
	} {
		says <- c.says
		code, body := p.do(http.MethodPost, "/api/move?server="+source.id+"&to="+target.id, "", nil)
		require.Equal(t, http.StatusOK, code, body)
		p.settles()
		a := p.act("en", source.id, actMove)
		require.True(t, a.Over)
		require.False(t, a.OK || a.CanStopOld)
		require.Contains(t, a.Text, c.text)
		o := p.shown(target.id)
		require.True(t, journalHas(o, "Получена модель от сервера"))
		require.Len(t, o.People, 1, "its business there is done")
		for _, name := range []string{"gen-0.genome", "gen-0.genome.escrow"} {
			require.NoError(t, os.Remove(filepath.Join(second.dir, "d", "genomes", name)))
		}
	}
}

// The program is told to go while a server has not answered a stop: it waits
// for the answer a while, and tells of it when it is started next.
func TestTheProgramEndsInTheMiddleOfAStop(t *testing.T) {
	p, s := owns(t, startDeployment(t, false))
	require.NoError(t, p.app.finish(t.Context()), "nothing is under way")
	p = startedOver(t, p.app.dir)
	s, err := p.app.Server(s.id)
	require.NoError(t, err)
	p.overview("")

	var silent atomic.Bool
	silent.Store(true)
	asked := make(chan struct{}, 100)
	daemon := s.client.Transport
	s.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		asked <- struct{}{}
		if silent.Load() {
			return nil, io.ErrUnexpectedEOF
		}
		return daemon.RoundTrip(r)
	})
	order := func() {
		t.Helper()
		code, body := p.do(http.MethodPost, "/api/stop", `{"stop":true,"reason":"test"}`, nil)
		require.Equal(t, http.StatusOK, code, body)
		<-asked
	}
	order()
	require.Eventually(t, func() bool {
		var kept storedActs // the order waits for no disk, and the check before it was kept there too
		raw, _ := os.ReadFile(s.actsPath)
		return json.Unmarshal(raw, &kept) == nil && kept.Stop != nil && strings.Contains(p.act("en", s.id, actStop).Text, "again and again")
	}, time.Minute, 10*time.Millisecond)
	within, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, p.app.finish(within), errStopCut)
	again := startedOver(t, p.app.dir)
	a := again.act("en", s.id, actStop)
	require.NotNil(t, a)
	require.True(t, a.Over)
	require.Contains(t, a.Title, "The server did not answer the stop")
	require.Contains(t, a.Text, "The program ended before it had answered. The check shows whether it is stopped")
	silent.Store(false)
	p.settles()
	require.True(t, again.overview("").Stopped, "the server answered at last, and a check shows how it stands")
	require.Nil(t, again.act("en", s.id, actStop))
	require.Nil(t, startedOver(t, p.app.dir).act("en", s.id, actStop))

	// One that is answered in time.
	p = again
	s, err = p.app.Server(s.id)
	require.NoError(t, err)
	p.orders("", false, "")
	onItsWay(s, "/v1/console/stop", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		asked <- struct{}{}
		time.Sleep(200 * time.Millisecond)
		return send(r)
	})
	for len(asked) > 0 {
		<-asked
	}
	order()
	require.NoError(t, p.app.finish(t.Context()))
	require.True(t, startedOver(t, p.app.dir).overview("").Stopped)

	// And nothing is begun any more.
	code, body := p.do(http.MethodPost, "/api/stop", `{"stop":true}`, nil)
	require.Equal(t, http.StatusUnprocessableEntity, code)
	require.Contains(t, body, "The program is closing")
	require.Nil(t, p.act("en", s.id, actStop))
}

// Where it ends in the middle of both it says both: where to look for the
// model, and that the server may not be stopped.
func TestTheProgramEndsInTheMiddleOfAMoveAndAStop(t *testing.T) {
	p, s, _ := scripted(t, t.TempDir(), false)
	s.with(func() { s.away, s.order = &modelMove{}, &stopOrder{Stop: true} })
	require.EqualError(t, p.app.finish(t.Context()), errMoveCut.Error()+"\n"+errStopCut.Error())
}

// The program begins, and the server gives no answer, or none that proves it.
// The page has the stop at once all the same, and nothing on it speaks of a
// server that was not asked in this run as if it had been.
func TestAStopFromTheStart(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sets    func(s *server, x *script)
		verdict string
	}{
		"it gives no answer": {func(s *server, _ *script) {
			onItsWay(s, toCheck, func(r *http.Request, _ func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				<-r.Context().Done()
				return nil, r.Context().Err()
			})
		}, "offline"},
		"it does not prove itself":   {func(s *server, _ *script) { s.verifier = finds{err: errors.New("another chip")} }, "unproven"},
		"its chip's maker is silent": {func(s *server, _ *script) { s.verifier = finds{err: tee.ErrUnreachable, after: 20 * time.Second} }, "unverified"},
		"its chip gives no answer": {func(s *server, x *script) {
			onItsWay(s, toCheck, x.refuses(http.StatusServiceUnavailable, "chip_unavailable"))
		}, "offline"},
		"it answers, and all is well": {func(*server, *script) {}, "stopped"},
	} {
		for _, stopped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, stopped before: %v", name, stopped), func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				synctest.Test(t, func(t *testing.T) {
					p, _, x := scripted(t, dir, false)
					if stopped {
						x.enforces(x.signed(p.app, revocation.List{Serial: 2, StopAll: true}))
					}
					p.overview("")
					if name != "its chip gives no answer" { // for then nothing says which list a stop has to follow
						x.enforces(x.signed(p.app, revocation.List{Serial: 3, StopAll: stopped})) // by another computer, since
					}
					p, s := x.startedAgain(p)
					c.sets(s, x)
					looks := func() (o Overview) {
						t.Helper()
						code, body := p.do(http.MethodGet, "/api/overview?lang=en", "", &o)
						require.Equal(t, http.StatusOK, code, body)
						return o
					}
					began := time.Now()
					o := looks()
					require.LessOrEqual(t, time.Since(began), time.Second)
					if o.Verdict == "unknown" {
						require.Equal(t, "The server is being checked", o.Headline)
						require.True(t, o.CanStop)
						require.False(t, o.Stopped, "nothing is said of now that is known from before")
						require.Zero(t, o.StopSerial)
						require.Empty(t, o.Lines)
						require.Equal(t, "unknown", looks().Verdict, "one look at a time")
					}
					code, body := p.do(http.MethodPost, "/api/stop", `{"stop":true}`, nil)
					require.Equal(t, http.StatusOK, code, body)
					var order *stopOrder
					s.with(func() { order = s.order })
					select {
					case <-order.done:
						require.True(t, x.inForce().StopAll)
						require.True(t, p.app.overview(s, "en").Stopped)
						require.Empty(t, order.Ended)
					case <-time.After(3 * time.Second):
						require.Equal(t, "it gives no answer", name)
						order.cut()
					}
					p.settles()
					require.Equal(t, c.verdict, looks().Verdict)
				})
			})
		}
	}
}

// Several pages show a server that this run of the program knows nothing of: it
// is asked once, and that goes on where they are closed meanwhile. A program
// that is ending asks nobody any more.
func TestTheFirstLook(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		p, _, x := scripted(t, dir, false)
		p, s := x.startedAgain(p)
		var asked atomic.Int32
		onItsWay(s, toCheck, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			asked.Add(1)
			time.Sleep(20 * time.Second)
			return send(r)
		})
		var pages sync.WaitGroup
		began := time.Now()
		for range 5 {
			pages.Go(func() {
				ctx, closed := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer closed()
				p.app.look(ctx, s)
			})
		}
		pages.Wait()
		require.Equal(t, "unknown", p.app.overview(s, "en").Verdict)
		ctx, closed := context.WithTimeout(t.Context(), time.Minute)
		defer closed()
		p.app.look(ctx, s)
		require.Equal(t, 20*time.Second, time.Since(began), "a page that stays shows it as soon as it has come")
		require.Equal(t, "attention", p.app.overview(s, "en").Verdict)
		require.EqualValues(t, 1, asked.Load())
		p.app.look(t.Context(), s)
		require.EqualValues(t, 1, asked.Load(), "it is known by now")

		// A new pass begins it anew, and with it the first look.
		again, err := p.app.newServer(x.pass)
		require.NoError(t, err)
		again.client.Transport = s.client.Transport
		require.NoError(t, p.app.takeIn(again, "a new pass", true))
		p.app.look(t.Context(), again)
		require.EqualValues(t, 2, asked.Load())
		require.Equal(t, "attention", p.app.overview(again, "en").Verdict)

		// One that did not prove itself is known for that.
		p, s = x.startedAgain(p)
		s.client.Transport, s.verifier = again.client.Transport, finds{err: errors.New("the chip of another server")}
		for range 2 {
			p.app.look(t.Context(), s)
			require.EqualValues(t, 3, asked.Load())
			require.Equal(t, "unproven", p.app.overview(s, "en").Verdict)
		}
		said, err := s.check(t.Context())
		require.ErrorContains(t, err, "the chip of another server")
		require.Nil(t, said, "nobody is given what did not verify")

		p, s = x.startedAgain(p)
		onItsWay(s, toCheck, func(*http.Request, func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			t.Error("asked by a program that is ending")
			return nil, errCutOff
		})
		require.NoError(t, p.app.finish(t.Context()))
		p.app.look(t.Context(), s)
		require.Equal(t, "unknown", p.app.overview(s, "en").Verdict)
	})
}

// relay is a way to a listener that a test can stop: a connection on which
// more than most bytes were sent there, and once it is silent all that comes
// back.
type relay struct {
	addr   string
	held   chan struct{} // closed once a connection is stopped
	silent atomic.Bool
}

func newRelay(t *testing.T, to string, most int64) *relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	r := &relay{addr: ln.Addr().String(), held: make(chan struct{})}
	over, end := context.WithCancel(context.Background())
	t.Cleanup(func() { end(); _ = ln.Close() })
	hold := sync.OnceFunc(func() { close(r.held) })
	carry := func(c net.Conn) {
		up, err := net.Dial("tcp", to)
		if err != nil {
			_ = c.Close()
			return
		}
		go func() {
			defer func() { _ = c.Close() }()
			buf := make([]byte, 32<<10)
			for {
				n, err := up.Read(buf)
				if r.silent.Load() {
					<-over.Done()
				}
				if _, werr := c.Write(buf[:n]); err != nil || werr != nil {
					return
				}
			}
		}()
		defer func() { _ = up.Close() }()
		if n, err := io.CopyN(up, c, most); n < most || err != nil {
			return
		}
		hold()
		_, _ = io.Copy(io.Discard, c) // what comes is kept, and its end is heard
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go carry(c)
		}
	}()
	return r
}

// The program is told to go in the middle of a move, while a page waits for an
// answer that does not come. It ends in a few seconds, says what it cut, and
// leaves the old server no place at the new one.
func TestTheProgramEndsInTheMiddleOfAMove(t *testing.T) {
	first, second := startDeployment(t, false), startDeployment(t, false)
	content := filepath.Join(first.dir, "content")
	require.NoError(t, os.MkdirAll(content, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(content, "weights.bin"), bytes.Repeat([]byte("a model"), 1<<20), 0o600))
	run(t, filepath.Join(binaries(t), "acpctl"), "genome", "seal", "--content-dir", content,
		"--output", filepath.Join(first.dir, "d", "genomes", "gen-0.genome"), "--key-out", filepath.Join(first.dir, "d", "genomes", "gen-0.key"))
	toFirst, toSecond := newRelay(t, first.address, 1<<40), newRelay(t, second.address, 1<<20)
	first.address, second.address = toFirst.addr, toSecond.addr
	p, source := owns(t, first)
	target, err := p.app.Join(second.pass(t, "Anna", console.RoleOwner))
	require.NoError(t, err)

	ctx, goes := context.WithCancel(t.Context())
	defer goes()
	ended := make(chan error, 1)
	go func() {
		ended <- runConsole(ctx, []string{"--data-dir", p.app.dir, "--no-open"}, strings.NewReader(""), io.Discard)
	}()
	var url string
	require.Eventually(t, func() (runs bool) {
		url, runs = alreadyRunning(filepath.Join(p.app.dir, "running.url"))
		return runs
	}, 10*time.Second, 10*time.Millisecond)
	require.NoError(t, askRunning(url, http.MethodPost, "/api/move?server="+source.id+"&to="+target.id, nil, time.Minute))
	select {
	case <-toSecond.held:
	case <-time.After(30 * time.Second):
		t.Fatal("the model is not on its way")
	}
	require.Len(t, p.overview(target.id).People, 2)
	toFirst.silent.Store(true)
	asking := make(chan error, 1)
	go func() { asking <- askRunning(url, http.MethodPost, "/api/check?server="+source.id, nil, time.Minute) }()
	time.Sleep(200 * time.Millisecond) // it is on its way

	began := time.Now()
	goes()
	select {
	case err = <-ended:
	case <-time.After(30 * time.Second):
		t.Fatal("the program does not end")
	}
	require.ErrorIs(t, err, errMoveCut)
	require.Less(t, time.Since(began), 7*time.Second)
	<-asking
	require.Len(t, p.overview(target.id).People, 1)
	require.Contains(t, startedOver(t, p.app.dir).act("en", source.id, actMove).Title, "The move was cut off")
}

// Everything at once, for the race detector: every page asks and orders
// whatever it can, and the pass is opened again and again.
func TestAllAtOnce(t *testing.T) {
	first, second := startDeployment(t, true), startDeployment(t, false)
	p := newPage(t)
	pass := string(first.pass(t, "Anna", console.RoleOwner))
	code, body := p.do(http.MethodPost, "/api/join", pass, nil)
	require.Equal(t, http.StatusOK, code, body)
	target, err := p.app.Join(second.pass(t, "Anna", console.RoleOwner))
	require.NoError(t, err)
	ids := []string{}
	for _, s := range p.app.Servers() {
		ids = append(ids, s.id)
	}
	from := ids[(slices.Index(ids, target.id)+1)%2]
	until := time.Now().Add(3 * time.Second)
	var all sync.WaitGroup
	does := func(method, target, body string) {
		all.Go(func() {
			for time.Now().Before(until) {
				req := httptest.NewRequest(method, target, strings.NewReader(body))
				req.Host = p.host
				req.Header.Set(tokenHeader, "tk")
				p.h.ServeHTTP(httptest.NewRecorder(), req)
				time.Sleep(3 * time.Millisecond)
			}
		})
	}
	for _, id := range ids {
		does(http.MethodPost, "/api/check?server="+id, "")
		does(http.MethodGet, "/api/overview?lang=ru&server="+id, "")
		does(http.MethodPost, "/api/seen?what=stop&server="+id, "")
		does(http.MethodPost, "/api/seen?what=move&server="+id, "")
	}
	does(http.MethodGet, "/api/servers", "")
	does(http.MethodGet, "/api/acts", "")
	does(http.MethodPost, "/api/stop?server="+from, `{"stop":true}`)
	does(http.MethodPost, "/api/stop?server="+from, `{"stop":false,"serial":2}`)
	does(http.MethodPost, "/api/move?server="+from+"&to="+target.id, "")
	does(http.MethodPost, "/api/join", pass)
	all.Wait()
	p.settles()
	require.False(t, p.app.underWay())
	for _, id := range ids {
		o := p.overview(id)
		require.NotNil(t, lineTitled(o, "Журнал цел"), o.Lines)
	}
}
