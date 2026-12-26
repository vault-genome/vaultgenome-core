// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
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
	asked atomic.Bool // whether a page has asked anything since the last look (unneeded)
}

func newWeb(app *App, token, addr string) *web {
	return &web{app: app, token: token, addr: addr}
}

func (w *web) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", w.front)
	mux.HandleFunc("GET /servers", func(rw http.ResponseWriter, _ *http.Request) { sendPage(rw, indexHTML) })
	mux.HandleFunc("GET /api/ping", w.api(func(context.Context, *http.Request, string) (any, error) { return "vgconsole", nil }))
	mux.HandleFunc("POST /api/open", w.api(w.open))
	mux.HandleFunc("GET /api/fleet", w.api(w.fleet))
	mux.HandleFunc("POST /api/fleet/stop", w.api(w.fleetStop))
	mux.HandleFunc("GET /api/servers", w.api(w.servers))
	mux.HandleFunc("GET /api/overview", w.api(w.overviewAPI))
	mux.HandleFunc("POST /api/join", w.api(w.join))
	mux.HandleFunc("POST /api/check", w.api(w.check))
	mux.HandleFunc("POST /api/restore", w.api(w.restore))
	mux.HandleFunc("GET /api/job", w.api(w.jobAPI))
	mux.HandleFunc("POST /api/stop", w.api(w.stop))
	mux.HandleFunc("POST /api/invite", w.api(w.invite))
	mux.HandleFunc("POST /api/remove", w.api(w.remove))
	mux.HandleFunc("POST /api/move", w.longAPI(w.move))
	mux.HandleFunc("POST /api/forget-peers", w.api(w.forgetPeers))
	return w.guard(mux)
}

func (w *web) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !w.hostAllowed(r.Host) {
			http.Error(rw, "wrong host", http.StatusForbidden)
			return
		}
		rw.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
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
// without the token.
func sendPage(rw http.ResponseWriter, html []byte) {
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = rw.Write(html)
}

// front is the page this person's passes are for: of their fleet, or of the
// single servers they have where they watch no fleet.
func (w *web) front(rw http.ResponseWriter, _ *http.Request) {
	if w.app.Fleet() == nil && len(w.app.Servers()) > 0 {
		sendPage(rw, indexHTML)
		return
	}
	sendPage(rw, fleetHTML)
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
	*console.FleetShown
}

func (f *fleet) answer() fleetAnswer { return f.drawn(f.See()) }

func (f *fleet) drawn(shown console.FleetShown) fleetAnswer {
	return fleetAnswer{Pass: true, CanStop: f.operator, FleetShown: &shown}
}

func (w *web) fleet(context.Context, *http.Request, string) (any, error) {
	f := w.app.Fleet()
	if f == nil {
		return fleetAnswer{}, nil
	}
	return f.answer(), nil
}

// fleetStop signs the operator's next list and has it brought to the
// custodians. The answer waits for none of them.
func (w *web) fleetStop(_ context.Context, r *http.Request, _ string) (any, error) {
	var req struct {
		Stop *bool `json:"stop"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		return nil, err
	}
	if req.Stop == nil {
		return nil, errors.New("neither a stop nor a lift: nothing is lifted by a request that does not say so")
	}
	f := w.app.Fleet()
	if f == nil {
		return nil, errNoFleet
	}
	if err := f.Stop(*req.Stop); err != nil {
		return nil, err
	}
	return f.answer(), nil
}

type apiFunc func(ctx context.Context, r *http.Request, lang string) (any, error)

func (w *web) api(f apiFunc) http.HandlerFunc { return w.apiWithin(90*time.Second, f) }

// longAPI is for what takes as long as a model is large.
func (w *web) longAPI(f apiFunc) http.HandlerFunc { return w.apiWithin(6*time.Hour, f) }

func (w *web) apiWithin(limit time.Duration, f apiFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if !w.authorized(r) {
			http.Error(rw, "forbidden", http.StatusForbidden)
			return
		}
		lang := r.URL.Query().Get("lang")
		if lang != "ru" {
			lang = "en"
		}
		ctx, cancel := context.WithTimeout(r.Context(), limit)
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

func (w *web) servers(context.Context, *http.Request, string) (any, error) {
	type row struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	out := []row{}
	for _, s := range w.app.Servers() {
		out = append(out, row{s.id, s.pass.ServerLabel})
	}
	return out, nil
}

// move carries out a planned move from one server this person holds a pass
// for to another. The restore on the target is the page's next step, on the
// target's own record.
func (w *web) move(ctx context.Context, r *http.Request, _ string) (any, error) {
	from, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	to, err := w.app.Server(r.URL.Query().Get("to"))
	if err != nil {
		return nil, err
	}
	if from == to {
		return nil, errors.New("the same server")
	}
	return w.app.Move(ctx, from, to)
}

func (w *web) forgetPeers(ctx context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	if err := s.forgetPeers(ctx); err != nil {
		return nil, err
	}
	refresh(ctx, s)
	return w.app.overview(s, lang), nil
}

// refresh asks the chip and reads the journal; what fails stays on the server
// object and the overview says so.
func refresh(ctx context.Context, s *server) {
	if _, err := s.check(ctx); err == nil {
		_ = s.refreshJournal(ctx)
	}
}

func (w *web) overviewAPI(ctx context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	never := s.last == nil && s.lastErr == nil && s.unproven == nil
	s.mu.Unlock()
	if never {
		refresh(ctx, s)
	}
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
	if err != nil {
		return nil, err
	}
	return w.app.overview(s, lang), nil
}

func (w *web) check(ctx context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	refresh(ctx, s)
	return w.app.overview(s, lang), nil
}

func (w *web) restore(ctx context.Context, r *http.Request, _ string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	return s.restoreCheck(ctx, r.URL.Query().Get("bundle"))
}

func (w *web) jobAPI(ctx context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	j, err := s.job(ctx, r.URL.Query().Get("id"))
	if err != nil {
		return nil, err
	}
	return jobView(lang, j), nil
}

// jobView is a restore check as the page shows it, at any stage.
func jobView(lang string, j console.JobSummary) map[string]any {
	text, step := stageText(lang, j.State)
	out := map[string]any{"status": j.Status, "stage": text, "step": step, "steps": 5, "level": j.GateLevel, "fixtures": j.Fixtures}
	if j.CompletedAt != nil {
		out["seconds"] = j.CompletedAt.Sub(j.SubmittedAt).Seconds()
	}
	switch {
	case j.Status == "succeeded":
		out["done"] = tr(lang, "Модель вернулась точно такой же", "The model came back exactly the same")
		if j.GateLevel == "EQUIVALENT" {
			out["done"] = tr(lang, "Модель вернулась в пределах допуска", "The model came back within tolerance")
		}
	case j.Status == "failed":
		out["failed"] = refusalText(lang, j)
	}
	return out
}

func refusalText(lang string, j console.JobSummary) string {
	if j.ErrorCode == "trust.operator_stop" || containsStop(j.ErrorCode) || containsStop(j.ErrorMessage) {
		return tr(lang, "Отказано: включена аварийная остановка", "Refused: the emergency stop is on")
	}
	return tr(lang, "Модель не вернулась. Подробности в журнале.", "The model did not come back. See the journal.")
}

func (w *web) stop(ctx context.Context, r *http.Request, lang string) (any, error) {
	s, err := w.app.Server(r.URL.Query().Get("server"))
	if err != nil {
		return nil, err
	}
	var req struct {
		Stop   bool   `json:"stop"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		return nil, err
	}
	res, err := s.check(ctx)
	if err != nil {
		return nil, err
	}
	if err := w.app.setStop(ctx, s, res.State.Stop, req.Stop, req.Reason); err != nil {
		return nil, err
	}
	refresh(ctx, s)
	return w.app.overview(s, lang), nil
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
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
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
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		return nil, err
	}
	if err := s.callJSON(ctx, http.MethodPost, "/v1/console/people/remove", req, nil); err != nil {
		return nil, err
	}
	refresh(ctx, s)
	return w.app.overview(s, lang), nil
}
