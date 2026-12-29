// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
)

// indexHTML is the page of single servers, and fleetHTML the screen of a fleet
// and, while this person has no pass, the first screen.
var (
	//go:embed ui/index.html
	indexHTML []byte
	//go:embed ui/fleet.html
	fleetHTML []byte
)

// tokenHeader carries the page's token on every request. The page itself holds
// nothing: it gets the token from the address's fragment, which never leaves the
// browser. A page from anywhere else cannot know it, cannot set this header
// without asking, and, because the Host header is checked, cannot come in through
// a name that resolves here. No cookie: there is nothing a browser sends by itself.
const tokenHeader = "X-VG-Token"

// web is the page on loopback.
type web struct {
	app   *App
	token string
	addr  string
	asked atomic.Bool   // whether a page has asked anything since the last look (unneeded)
	waits chan struct{} // holds one for each request that waits for a server (atServer)
}

func newWeb(app *App, token, addr string) *web {
	return &web{app: app, token: token, addr: addr, waits: make(chan struct{}, 3)}
}

func (w *web) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", w.front)
	mux.HandleFunc("GET /servers", func(rw http.ResponseWriter, _ *http.Request) { sendPage(rw, indexHTML) })
	mux.HandleFunc("GET /api/ping", w.api(func(context.Context, *http.Request, string) (any, error) { return "vgconsole", nil }))
	mux.HandleFunc("POST /api/open", w.api(w.atServer(w.open)))
	mux.HandleFunc("GET /api/fleet", w.api(w.fleet))
	mux.HandleFunc("POST /api/fleet/stop", w.api(w.fleetStop))
	mux.HandleFunc("GET /api/servers", w.api(w.servers))
	mux.HandleFunc("GET /api/overview", w.api(w.overviewAPI))
	mux.HandleFunc("POST /api/join", w.api(w.atServer(w.join)))
	mux.HandleFunc("POST /api/check", w.api(w.check))
	mux.HandleFunc("POST /api/restore", w.api(w.restore))
	mux.HandleFunc("POST /api/stop", w.api(w.stop))
	mux.HandleFunc("POST /api/invite", w.api(w.atServer(w.invite)))
	mux.HandleFunc("POST /api/remove", w.api(w.atServer(w.remove)))
	mux.HandleFunc("POST /api/move", w.api(w.move))
	mux.HandleFunc("GET /api/acts", w.api(w.acts))
	mux.HandleFunc("POST /api/seen", w.api(w.seen))
	return w.guard(mux)
}

// policy is what a browser may do with an answer of this program: nothing. A
// page has what it needs beside that (sendPage).
const policy = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func (w *web) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !w.hostAllowed(r.Host) {
			http.Error(rw, "wrong host", http.StatusForbidden)
			return
		}
		rw.Header().Set("Content-Security-Policy", policy)
		rw.Header().Set("X-Content-Type-Options", "nosniff")
		rw.Header().Set("Referrer-Policy", "no-referrer")
		rw.Header().Set("Cache-Control", "no-store")
		w.asked.Store(true)
		next.ServeHTTP(rw, r)
	})
}

// hostAllowed admits only this listener's own address, by number or as
// localhost: a site that points its own name here is refused.
func (w *web) hostAllowed(host string) bool {
	if host == w.addr {
		return true
	}
	_, port, err := net.SplitHostPort(w.addr)
	return err == nil && host == net.JoinHostPort("localhost", port)
}

func (w *web) authorized(r *http.Request) bool {
	return subtle.ConstantTimeCompare([]byte(r.Header.Get(tokenHeader)), []byte(w.token)) == 1
}

// sendPage gives the same static page to anyone who asks; it can do nothing
// without the token. The one script a browser runs there is the page's own: none
// that came in with what a server says, and no rules by which it would ask for
// other pages ahead.
func sendPage(rw http.ResponseWriter, html []byte) {
	_, script, _ := bytes.Cut(html, []byte("<script>"))
	script, _, _ = bytes.Cut(script, []byte("</script>"))
	own := sha256.Sum256(script)
	rw.Header().Set("Content-Security-Policy", fmt.Sprintf("%s; script-src 'sha256-%s'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:",
		policy, base64.StdEncoding.EncodeToString(own[:])))
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = rw.Write(html)
}

// front is the page this person's passes are for: of their fleet, or of the
// single servers they have where they watch no fleet.
func (w *web) front(rw http.ResponseWriter, _ *http.Request) {
	if servers, _ := w.app.beside(); servers && w.app.Fleet() == nil {
		sendPage(rw, indexHTML)
		return
	}
	sendPage(rw, fleetHTML)
}

// beside says whether the page of the single servers has anything on it: a
// server, or one that could not be opened, or the word that the fleet could not
// be. told says that something this person ordered goes on there, or ended.
func (a *App) beside() (servers, told bool) {
	acts := a.actsNow("en").Acts
	return len(acts) > 0 || len(a.Servers()) > 0, len(acts) > 0
}

// opened says which page shows what a pass is for.
type opened struct {
	Page string `json:"page"`
}

// open takes a pass of either kind.
func (w *web) open(_ context.Context, r *http.Request, _ string) (any, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, console.MaxFleetPassBytes+1))
	if err != nil {
		return nil, err
	}
	page := opened{Page: "/servers"}
	if console.IsFleetPass(raw) {
		page.Page = "/"
	}
	return page, w.app.Open(raw)
}

// fleetAnswer is the fleet as its page draws it; Pass is false while this
// person has the pass of none.
type fleetAnswer struct {
	Pass bool `json:"pass"`
	// CanStop says that this person holds the operator's key.
	CanStop bool `json:"can_stop"`
	// Servers says that this person has single servers too, on a page of their
	// own, and Told that something is told there (App.beside).
	Servers bool `json:"servers_too,omitempty"`
	Told    bool `json:"told,omitempty"`
	*console.FleetShown
}

func (f *fleet) answer() fleetAnswer { return f.drawn(f.See()) }

func (f *fleet) drawn(shown console.FleetShown) fleetAnswer {
	return fleetAnswer{Pass: true, CanStop: f.operator, FleetShown: &shown}
}

func (w *web) fleet(context.Context, *http.Request, string) (any, error) {
	var out fleetAnswer
	if f := w.app.Fleet(); f != nil {
		out = f.answer()
	}
	out.Servers, out.Told = w.app.beside()
	return out, nil
}

// fleetStop signs the operator's next list and has it brought to the
// custodians. The answer waits for none of them.
func (w *web) fleetStop(ctx context.Context, r *http.Request, lang string) (any, error) {
	order, err := ordered(r)
	if err != nil {
		return nil, err
	}
	f := w.app.Fleet()
	if f == nil {
		return nil, errNoFleet
	}
	if err := f.Stop(*order.Stop); err != nil {
		return nil, err
	}
	return w.fleet(ctx, r, lang)
}

// errAsked is a request that no page of this program makes, and errNeither one
// of those: a request that does not say what it wants lifts nothing.
var (
	errAsked   = errors.New("this program does not know what the page asks for")
	errNeither = fmt.Errorf("%w: neither a stop nor a lift", errAsked)
)

// asked reads what a page's request has in its body.
func asked(r *http.Request, into any) error {
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(into); err != nil {
		return fmt.Errorf("%w: %w", errAsked, err)
	}
	return nil
}

// order is a press of the stop, or of its lifting, as a page brings it: why, and
// of a lift which decision it is of: 0 where the server has none.
type order struct {
	Stop   *bool   `json:"stop"`
	Reason string  `json:"reason"`
	Serial *uint64 `json:"serial"`
}

func ordered(r *http.Request) (o order, err error) {
	if err = asked(r, &o); err != nil {
		return o, err
	}
	if o.Stop == nil {
		return o, errNeither
	}
	return o, nil
}

type apiFunc func(ctx context.Context, r *http.Request, lang string) (any, error)

func (w *web) api(f apiFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if !w.authorized(r) {
			http.Error(rw, "forbidden", http.StatusForbidden)
			return
		}
		lang := r.URL.Query().Get("lang")
		if lang != "ru" {
			lang = "en"
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		out, err := f(ctx, r, lang)
		rw.Header().Set("Content-Type", "application/json")
		if err != nil {
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(rw).Encode(map[string]string{"error": plainError(lang, err)})
			return
		}
		_ = json.NewEncoder(rw).Encode(out)
	}
}

// errTooMany is a request that would wait for a server while as many do as may.
var errTooMany = errors.New("this program waits for the answers of servers to three other requests")

// atServer is what a page asks for that is not answered before a server has
// answered. A browser makes six connections to one address, in whatever number
// of its tabs, and a request that waits holds one of them. The stop that a
// person confirms needs one: no more than three wait at a time, and all else
// that the pages ask for is answered within a second.
func (w *web) atServer(f apiFunc) apiFunc {
	return func(ctx context.Context, r *http.Request, lang string) (any, error) {
		select {
		case w.waits <- struct{}{}:
			defer func() { <-w.waits }()
			return f(ctx, r, lang)
		default:
			return nil, errTooMany
		}
	}
}

func (w *web) servers(context.Context, *http.Request, string) (any, error) {
	out := []TargetLine{}
	for _, s := range w.app.Servers() {
		out = append(out, TargetLine{ID: s.id, Label: s.pass.ServerLabel})
	}
	return out, nil
}

// acts tells what this person ordered at their servers, how that goes and how
// it ended.
func (w *web) acts(_ context.Context, _ *http.Request, lang string) (any, error) {
	return w.app.actsNow(lang), nil
}

// seen takes what is over off the pages, once the person has read it.
func (w *web) seen(_ context.Context, r *http.Request, lang string) (any, error) {
	of, what := r.URL.Query().Get("server"), r.URL.Query().Get("what")
	if what == actOpen {
		w.app.opens(of)
		return w.app.actsNow(lang), nil
	}
	s, err := w.app.Server(of)
	if err != nil {
		return nil, err
	}
	s.seen(what)
	return w.app.actsNow(lang), nil
}

// move has a model move from one server this person holds a pass for to
// another, with the restore check there, on the target's own record. The answer
// waits for none of it.
func (w *web) move(_ context.Context, r *http.Request, lang string) (any, error) {
	from, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	to, err := w.app.Server(r.URL.Query().Get("to"))
	if err != nil {
		return nil, err
	}
	if from.id == to.id {
		return nil, errSameServer
	}
	if err := w.app.startMove(from, to); err != nil {
		return nil, err
	}
	return w.app.actsNow(lang), nil
}

// oneLook is how long a page that has a server checked, or shows one for the
// first time, waits for its answer: from then on the page has its buttons,
// whatever the server does.
const oneLook = time.Second

func (w *web) overviewAPI(ctx context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	look, enough := context.WithTimeout(ctx, oneLook)
	defer enough()
	w.app.look(look, s)
	return w.app.overview(s, lang), nil
}

func (w *web) join(_ context.Context, r *http.Request, lang string) (any, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, console.MaxFleetPassBytes+1))
	if err != nil {
		return nil, err
	}
	if console.IsFleetPass(raw) {
		return opened{Page: "/"}, w.app.Open(raw)
	}
	s, err := w.app.Join(raw)
	if s == nil {
		return nil, err
	}
	o := w.app.overview(s, lang)
	if err != nil {
		o.Note = plainError(lang, err)
	}
	return o, nil
}

// check has the server checked now. What that comes to is in the answer where it
// comes at once, and is shown later where it does not. A check that nobody
// pressed for, as a page asks for one every minute, joins one that is under way
// (join): of two pages the one would keep the other waiting for ever where each
// check takes longer than that.
func (w *web) check(ctx context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	look, enough := context.WithTimeout(ctx, oneLook)
	defer enough()
	w.app.checks(look, s, r.URL.Query().Has("join"))
	return w.app.overview(s, lang), nil
}

// restore has the server bring its model back and compare it. The answer waits
// for none of it.
func (w *web) restore(_ context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	if err := w.app.tryBack(s); err != nil {
		return nil, err
	}
	return w.app.overview(s, lang), nil
}

// stop has the stop set at a server, or lifted. A lift names the decision that
// it is of, as the page showed it to the person. The answer waits for no
// server.
func (w *web) stop(_ context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	order, err := ordered(r)
	if err != nil {
		return nil, err
	}
	var of uint64
	if !*order.Stop {
		if order.Serial == nil {
			return nil, fmt.Errorf("%w: a lift that does not say of which decision", errAsked)
		}
		of = *order.Serial
	}
	if err := w.app.orderStop(s, *order.Stop, order.Reason, of); err != nil {
		return nil, err
	}
	return w.app.actsNow(lang), nil
}

func (w *web) invite(ctx context.Context, r *http.Request, _ string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	var req struct {
		Name string       `json:"name"`
		Role console.Role `json:"role"`
	}
	if err := asked(r, &req); err != nil {
		return nil, err
	}
	raw, err := w.app.Invite(ctx, s, req.Name, req.Role)
	if err != nil {
		return nil, err
	}
	return map[string]any{"pass": string(raw)}, nil
}

func (w *web) remove(ctx context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	var req console.RemoveRequest
	if err := asked(r, &req); err != nil {
		return nil, err
	}
	if err := s.callJSON(ctx, http.MethodPost, "/v1/console/people/remove", req, nil); err != nil {
		return nil, err
	}
	return w.check(ctx, r, lang)
}
