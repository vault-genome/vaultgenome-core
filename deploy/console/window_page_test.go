// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build window && (darwin || linux || windows)

package console

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shows opens the application with a page of the test's that runs that script. Its
// /away sends whoever comes to another address.
func shows(t *testing.T, script, away string) (home string, asked func(path string) int) {
	t.Helper()
	return showsWhat(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, away, http.StatusTemporaryRedirect) // a form goes on as a form
		case "/page":
			_, _ = fmt.Fprintf(w, `<!doctype html><title>Vault Genome</title><body><script>setInterval(() => fetch("/still"), 1000);%s</script>`, script)
		}
	})
}

// showsWhat opens the application with the page that serves gives at /page. A
// program runs in home already, as the next one hears, and this is its page: the
// address it says goes on there while it is itself still being loaded. A window whose
// page says that it is closed runs its program again, and so comes for this page once
// more. asked is how often the window, or the page, came for something.
func showsWhat(t *testing.T, serves http.HandlerFunc) (home string, asked func(path string) int) {
	t.Helper()
	app := os.Getenv("VG_APP")
	require.NotEmpty(t, app, "VG_APP names the application")
	var mu sync.Mutex
	came := map[string]int{}
	program := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		came[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
		case "/api/ping":
			return
		default:
			serves(w, r)
			return
		}
		// An engine may look at nothing before some kilobytes have come.
		_, _ = fmt.Fprintf(w, `<!doctype html><title>Vault Genome</title><!--%8192s--><script>location.assign("/page")</script>`, "")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(program.Close)
	home = filepath.Join(t.TempDir(), "home")
	require.NoError(t, os.Mkdir(home, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, "running.url"), []byte(program.URL+"/#t=it"), 0o600))
	t.Cleanup(func() { ends(t, windowOf(home)) })
	runs(t, app, home)
	asked = func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return came[path]
	}
	require.Eventually(t, func() bool { return asked("/page") > 0 && windowOf(home) != 0 }, time.Minute, 100*time.Millisecond)
	return home, asked
}

// ends kills a window, and is done once the engine's part of it is gone too: the next
// window would share what is left of that.
func ends(t *testing.T, window int) {
	t.Helper()
	kills(window)
	for _, of := range engine {
		require.Eventually(t, func() bool { return len(of(window)) == 0 }, time.Minute, 100*time.Millisecond)
	}
}

// stays is for longer than a window waits before it runs a program again: the page
// is there still, and is the one that came first.
func stays(t *testing.T, asked func(string) int) {
	t.Helper()
	by := asked("/still") + 12
	require.Eventually(t, func() bool { return asked("/still") >= by }, time.Minute, 100*time.Millisecond, "the page is there still")
	require.Equal(t, 1, asked("/"), "its program was not run again")
	require.Equal(t, 1, asked("/page"), "the page was not loaded anew")
}

// What a person opens is given to one page after another until one has answered for it.
// The first page here goes to another with a pass, as it says, and is slow to: what is
// opened meanwhile is for that other. That one is gone before it has answered, and the
// third is given the same. Then the engine dies with a pass, and another waits. A page
// may be given one twice, where it came as the page before it was: that does no harm.
func TestWindowGivesEveryPass(t *testing.T) {
	var mu sync.Mutex
	var given []string
	home, _ := showsWhat(t, func(w http.ResponseWriter, r *http.Request) {
		if what, ok := strings.CutPrefix(r.URL.Path, "/given/"); ok {
			mu.Lock()
			given = append(given, what)
			mu.Unlock()
		} else if r.URL.Path == "/page" {
			_, _ = io.WriteString(w, `<!doctype html><title>Vault Genome</title><body><script>
const nth = Number(location.search.slice(1)) || 1, goes = () => location.assign("/page?" + (nth + 1)), never = new Promise(() => {});
async function openPass(pass) {
	const what = await pass.text() + nth;
	await fetch("/given/" + what);
	switch (what) {
	case "anna1": setTimeout(goes, 5000); return true;
	case "boris2": goes(); return never;
	case "clara3": return never;
	}
	return false;
}</script>`)
		}
	})
	until := func(want ...string) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			mu.Lock()
			defer mu.Unlock()
			assert.Equal(c, want, slices.Compact(slices.Clone(given)))
		}, time.Minute, 100*time.Millisecond)
	}
	opensPass(t, "anna")
	until("anna1")
	opensPass(t, "boris")
	until("anna1", "boris2", "boris3")
	opensPass(t, "clara")
	until("anna1", "boris2", "boris3", "clara3")
	opensPass(t, "dora")
	for _, pid := range engine[0](windowOf(home)) {
		kills(pid)
	}
	until("anna1", "boris2", "boris3", "clara3", "clara1", "dora1")
	time.Sleep(3 * time.Second)
	until("anna1", "boris2", "boris3", "clara3", "clara1", "dora1")
}

// opensPass has a person open a pass, which says no more than whose it is.
func opensPass(t *testing.T, whose string) {
	t.Helper()
	pass := filepath.Join(t.TempDir(), whose+".vgpass")
	require.NoError(t, os.WriteFile(pass, []byte(whose), 0o600))
	ways := opens(os.Getenv("VG_APP"))
	with := append(ways[len(ways)-1], pass)
	said, err := exec.Command(with[0], with[1:]...).CombinedOutput()
	require.NoError(t, err, "%s", said)
}

// The page gives a person a file, such as the pass of somebody they invited. The
// system's own dialog asks where it goes, with the name the page gave it. The person
// puts a 2 before that name, and there the file is. It is still of its kind: the dialogs
// of Windows and macOS hide that at first, and give it to a name that has none.
func TestWindowSaves(t *testing.T) {
	const name, kind, file = "Олег", ".vgpass", `{"name": "Олег"}`
	folder := t.TempDir()
	home, asked := shows(t, fmt.Sprintf(`
const a = document.createElement("a");
a.href = URL.createObjectURL(new Blob([%q], {type: "application/json"}));
a.download = %q; document.body.appendChild(a); a.click(); a.remove();`, file, name+kind), "")
	saves(t, windowOf(home), folder, "2", name)
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(filepath.Join(folder, "2"+name+kind))
		return err == nil && string(raw) == file
	}, time.Minute, 100*time.Millisecond, "the file is where the person said")
	stays(t, asked)
}

// Nothing but the program's page is shown, neither in its place nor beside it nor in
// a frame of it, and no other address so much as hears of it, in whatever way the page
// goes there. An engine may ask for a page before it knows whether it is to be shown,
// and does so now and then: the page goes each way twenty times. Then it goes each as
// often once more, at once, which is faster than a window can say anything of it.
func TestWindowShowsNothingElse(t *testing.T) {
	goesElsewhere(t, []string{
		`open(there + "/beside")`,
		`location.assign(there + "/instead")`,
		`location.assign("/away")`,
		`location.assign("about:blank")`,
		`made("a", {href: there + "/given", download: "it"}).click()`,
		`made("iframe", {src: there + "/framed"})`,
		`made("iframe", {src: "/away"})`,
		`made("iframe", {sandbox: "allow-scripts", srcdoc: "<script>location = '" + there + "/by-itself'<\/script>"})`,
	})
}

// So it is with a page that goes before all of it has come, or by an address of the
// program's, or while it is on its way to another of its pages, and with one that gives
// that way up. None of them has failed: the page that is there stays, and is given what a
// person opened meanwhile. One that nobody answers has, and the program is run again.
func TestWindowStaysHalfWay(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(other.Close)
	rest, next := make(chan struct{}), make(chan string)
	_, asked := showsWhat(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest":
			<-rest
		case "/slow":
			<-r.Context().Done()
		case "/away":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case "/nobody":
			panic(http.ErrAbortHandler)
		case "/still":
			select {
			case script := <-next:
				_, _ = io.WriteString(w, script)
			default:
			}
		case "/page":
			_, _ = fmt.Fprintf(w, `<!doctype html><title>Vault Genome</title><body><img src="/rest"><script>
const there = %q;
async function openPass(pass) { await fetch("/given/" + await pass.text()); return false; }
setInterval(async () => eval(await (await fetch("/still")).text()), 1000);</script>`, other.URL)
		}
	})
	comes := sync.OnceFunc(func() { close(rest) })
	t.Cleanup(comes)
	came := func(what string) {
		t.Helper()
		require.Eventually(t, func() bool { return asked(what) == 1 }, time.Minute, 100*time.Millisecond, "%s", what)
	}
	does := func(script string) {
		t.Helper()
		select {
		case next <- script:
		case <-time.After(time.Minute):
			require.Fail(t, "the page asks no more", "%s", script)
		}
	}

	does(`fetch("/state/" + document.readyState); location.assign(there)`)
	came("/state/interactive")
	opensPass(t, "anna")
	comes()
	came("/given/anna")

	does(`location.assign("/away")`)
	came("/away")
	opensPass(t, "boris")
	came("/given/boris")

	does(`location.assign("/slow"); setTimeout(() => location.assign(there), 5000); setTimeout(() => stop(), 6000)`)
	came("/slow")
	opensPass(t, "clara")
	came("/given/clara")
	stays(t, asked)
	require.Zero(t, elsewhere.Load(), "nobody came to another address")

	does(`location.assign("/nobody")`)
	require.Eventually(t, func() bool { return asked("/page") == 2 }, time.Minute, 100*time.Millisecond, "its program was run again")
}

// So it is with a form, which carries something there: by itself, sent on by the
// program's own address, and into a frame.
func TestWindowSendsNoFormElsewhere(t *testing.T) {
	goesElsewhere(t, []string{
		`made("form", {action: there + "/sent", method: "post"}).submit()`,
		`made("form", {action: "/away", method: "post"}).submit()`,
		`(made("iframe", {name: "in"}), made("form", {action: there + "/sent-into-a-frame", method: "post", target: "in"}).submit())`,
	})
}

// goesElsewhere has the page go each of the ways to another address, twenty times one
// after another, and twenty times at once.
func goesElsewhere(t *testing.T, ways []string) {
	t.Helper()
	var mu sync.Mutex
	var elsewhere []string
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		elsewhere = append(elsewhere, fmt.Sprint(r.Method, " ", r.URL.Path, " ", r.Header))
	}))
	t.Cleanup(other.Close)
	_, asked := shows(t, fmt.Sprintf(`
const there = %q, made = (what, is) => document.body.appendChild(Object.assign(document.createElement(what), is));
const ways = [() => %s];
for (let i = 0; i < 40 * ways.length; i++) setTimeout(ways[i %% ways.length], 50 * Math.min(i, 20 * ways.length));`, other.URL, strings.Join(ways, ", () => ")), other.URL+"/away")
	defer func() { // whatever became of the page
		mu.Lock()
		defer mu.Unlock()
		assert.Empty(t, elsewhere, "nobody came to another address")
	}()
	stays(t, asked)
}

// showsServers opens the application with the page of single servers, a and b. The
// program behind it is the test's, which has the answers. script comes after the
// page's own and does what a person does there: it waits until something is so,
// presses, and tells the test what it sees. A page that closes is seen in the moment it
// does. came counts the answers that the page has had time to show, and lost those that
// were cut off on their way. The program says
// at once which servers there are, but for a test that has its own servers. Where a page
// tells nothing for a minute, what it asked for is told in its place.
func showsServers(t *testing.T, script string, answers http.HandlerFunc, servers ...http.HandlerFunc) (sees func() string) {
	t.Helper()
	page, err := os.ReadFile(filepath.Join("..", "..", "cmd", "vgconsole", "ui", "index.html"))
	require.NoError(t, err)
	said := make(chan string, 16)
	var mu sync.Mutex
	var asked []string
	from := time.Now()
	showsWhat(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, fmt.Sprintf("%.2f %s %s", time.Since(from).Seconds(), r.Method, r.URL.Path))
		mu.Unlock()
		switch r.URL.Path {
		case "/page":
			_, _ = fmt.Fprintf(w, `%s<script>
(async () => {
	const until = async (is) => { while (!is()) await new Promise((z) => setTimeout(z, 50)); };
	const there = (what) => until(() => document.querySelector(what));
	const press = (what) => document.querySelector(what).click();
	const all = (what, is) => [...document.querySelectorAll(what)].map(is);
	const text = (x) => x.innerText;
	const sees = () => fetch("/said?" + new URLSearchParams({it: [...all("h1", text), ...all(".act b", text), ...all(".lang a", text), ...all("[data-srv][aria-pressed=true]", text),
		...all(".err", text), ...all(".big:enabled", (x) => x.id), ...all(".progress b, .progress .where", text), ...all("#dlg[open] h3, #dlg[open] b", text)].join(", ")}), {keepalive: true});
	const closes = () => new Promise((z) => new MutationObserver(() => { if (!app.querySelector("button")) z(); }).observe(app, {childList: true}));
	const came = {}, lost = {}, asks = window.fetch;
	window.fetch = async (...what) => {
		const path = what[0].split("?")[0], one = (of) => setTimeout(() => { of[path] = (of[path] || 0) + 1; }, 500);
		const r = await asks(...what);
		r.clone().text().then(() => one(came), () => one(lost));
		return r;
	};
	await there("#b-stop");
	press("[data-lang=en]");
	await there("#b-stop");
	%s
})();</script>`, page, script)
		case "/said":
			said <- r.URL.Query().Get("it")
		case "/api/servers":
			for _, first := range servers {
				first(w, r)
			}
			_, _ = fmt.Fprint(w, `[{"id": "a", "label": "Server a"}, {"id": "b", "label": "Server b"}]`)
		default:
			answers(w, r)
		}
	})
	return func() string {
		select {
		case it := <-said:
			return it
		case <-time.After(time.Minute):
			mu.Lock()
			defer mu.Unlock()
			return fmt.Sprintf("nothing in %.2f s; asked last: %s", time.Since(from).Seconds(), strings.Join(asked[max(0, len(asked)-30):], ", "))
		}
	}
}

// overviewOf is what the program says of a server that every button is for. shown
// counts what there was to say of it.
func overviewOf(id, headline string, shown int) string {
	return fmt.Sprintf(`{"server_id": %q, "server_label": "Server %[1]s", "where": "", "verdict": "ok", "headline": %q, "subline": "", "shown": %d,
		"lines": [], "journal": [], "people": [], "targets": [], "can_restore": true, "can_stop": true, "can_move": true, "stop_serial": 1,
		"all_servers": [{"id": "a", "label": "Server a"}, {"id": "b", "label": "Server b"}]}`, id, headline, shown)
}

// cuts sends a part of an answer, and no more. (One that has not begun is asked for
// again by the browser itself.)
func cuts(w http.ResponseWriter) {
	w.Header().Set("Content-Length", "100")
	_, _ = fmt.Fprint(w, `{"server_id": "a", `)
	_ = http.NewResponseController(w).Flush()
	panic(http.ErrAbortHandler)
}

// waits is for an answer that is slow to come.
func waits(r *http.Request, until <-chan struct{}) {
	select {
	case <-until:
	case <-r.Context().Done(): // the window is gone
	}
}

// The page of single servers shows one of them, and its buttons act on that one. The
// person has the first asked again, and while it is slow to answer goes to the second,
// which is asked for the first time. A stop is there for the first all the time, and
// for the second once it has answered; and the first's answer, when it comes, does not
// take its place.
func TestWindowActsOnTheServerItShows(t *testing.T) {
	first, second := make(chan struct{}), make(chan struct{})
	stopped := make(chan string, 1)
	sees := showsServers(t, `
	press("#b-check");
	await sees();
	press("[data-srv=b]");
	await sees();
	await until(() => came["/api/check"]);
	await sees();
	press("[data-srv=b]");
	await sees();
	await there("#b-stop");
	press("#b-stop");
	await sees();
	press("#dlg [data-go]");`, func(w http.ResponseWriter, r *http.Request) {
		of := r.URL.Query().Get("server")
		switch r.URL.Path {
		case "/api/overview":
			if of == "b" {
				waits(r, second)
			}
		case "/api/check":
			assert.False(t, r.URL.Query().Has("join"), "a person pressed for it")
			waits(r, first)
		case "/api/stop":
			stopped <- of
			fallthrough
		default:
			_, _ = fmt.Fprint(w, `{"acts": [], "shown": {}}`)
			return
		}
		_, _ = fmt.Fprint(w, overviewOf(of, "This is "+of, 1))
	})
	require.Equal(t, "This is a, Server a, b-restore, b-stop, b-move", sees(), "it is asked, and the stop is there")
	require.Equal(t, "The server is being checked, Server b", sees(), "it has not answered yet")
	close(first)
	require.Equal(t, "The server is being checked, Server b", sees(), "the other one's answer came")
	require.Equal(t, "The server is being checked, Server b", sees(), "it is asked for once more")
	close(second)
	require.Equal(t, "This is b, Server b, b-check, b-restore, b-stop, b-move, Switch on the emergency stop?, Server b", sees(), "the question names it")
	select {
	case of := <-stopped:
		require.Equal(t, "b", of)
	case <-time.After(time.Minute):
		t.Fatal("nothing was stopped")
	}
}

// A lift is of the decision that the page shows, by its number: 0 where the server has
// none. While it is on its way the stop can be ordered again.
func TestWindowActsOnTheDecisionItShows(t *testing.T) {
	var number atomic.Int32
	number.Store(3)
	lifted, looked := make(chan string, 1), make(chan struct{})
	sees := showsServers(t, `
	for (const n of [3, 0]) {
		press("[data-srv=b]");
		await until(() => here().ov?.stop_serial === n && document.querySelector("#b-lift"));
		await sees();
		press("#b-lift");
		await sees();
		press("#dlg [data-go]");
		await there("#b-stop");
		await sees();
		await until(() => !pressed.length);
	}`, func(w http.ResponseWriter, r *http.Request) {
		of := r.URL.Query().Get("server")
		switch r.URL.Path {
		case "/api/stop":
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			lifted <- of + " " + string(body)
			waits(r, looked)
			number.Store(0)
			fallthrough
		case "/api/acts":
			_, _ = fmt.Fprint(w, `{"acts": [], "shown": {}}`)
			return
		}
		is := overviewOf(of, "This is "+of, 1)
		if of == "b" {
			is = strings.Replace(is, `"stop_serial": 1`, fmt.Sprintf(`"stopped": true, "stop_serial": %d`, number.Load()), 1)
		}
		_, _ = fmt.Fprint(w, is)
	})
	for _, n := range []int{3, 0} {
		require.Equal(t, "This is b, Server b, b-check, b-restore, b-lift, b-move", sees())
		require.Equal(t, "This is b, Server b, b-check, b-restore, b-lift, b-move, Lift the emergency stop?, Server b", sees())
		require.Equal(t, "This is b, Lifting the stop: Server b, Server b, b-check, b-restore, b-stop, b-move", sees())
		select {
		case it := <-lifted:
			require.Equal(t, fmt.Sprintf(`b {"stop":false,"serial":%d}`, n), it)
		case <-time.After(time.Minute):
			t.Fatal("nothing was lifted")
		}
		looked <- struct{}{}
	}
}

// What a person ordered at one server is told on the page of the other too, until they
// have read how it ended: here a stop that the server refused. While a question is open
// nothing moves behind it, and what came meanwhile is there once it is answered.
func TestWindowTellsWhatWasOrdered(t *testing.T) {
	const (
		nothing = iota
		underWay
		refused
		read
	)
	var now atomic.Int32
	sees := showsServers(t, `
	const told = (what) => until(() => all(".act b", text).join() === what);
	await sees();
	await asks("/next");
	await told("Being stopped: b");
	await sees();
	press("[data-srv=b]");
	await there("#b-move");
	await sees();
	everyMinute();
	press("#b-move");
	const by = came["/api/acts"] + 2;
	await asks("/next");
	await until(() => came["/api/acts"] >= by);
	await sees();
	press("#dlg [data-cancel]");
	await told("NOT stopped: b");
	await sees();
	press("[data-srv=a]");
	await sees();
	press("[data-seen]");
	await told("");
	await sees();`, func(w http.ResponseWriter, r *http.Request) {
		of, at := r.URL.Query().Get("server"), now.Load()
		if r.URL.Path == "/next" {
			now.Add(1)
			return
		}
		shown := 1
		if of == "b" && at >= refused {
			shown = 2
		}
		switch r.URL.Path {
		case "/api/overview":
			_, _ = fmt.Fprint(w, overviewOf(of, []string{"This is " + of, "This is still " + of}[shown-1], shown))
			return
		case "/api/check":
			assert.True(t, r.URL.Query().Has("join"), "nobody pressed for it")
			<-r.Context().Done() // it never answers
			return
		case "/api/seen":
			if r.URL.RawQuery == "what=stop&lang=en&server=b" && at == refused {
				now.Store(read)
				at = read
			}
		}
		acts, ofB := "", 1
		switch at {
		case underWay:
			acts = `{"server": "b", "what": "stop", "title": "Being stopped: b"}`
		case refused:
			acts, ofB = `{"server": "b", "what": "stop", "over": true, "title": "NOT stopped: b", "text": "Why."}`, 2
		}
		_, _ = fmt.Fprintf(w, `{"acts": [%s], "shown": {"a": 1, "b": %d}}`, acts, ofB)
	})
	require.Equal(t, "This is a, Server a, b-check, b-restore, b-stop, b-move", sees())
	require.Equal(t, "This is a, Being stopped: b, Server a, b-check, b-restore, b-stop, b-move", sees())
	require.Equal(t, "This is b, Being stopped: b, Server b, b-check, b-restore, b-move", sees(), "its stop is on its way")
	require.Equal(t, "This is b, Being stopped: b, Server b, b-check, b-restore, b-move, A second server is needed", sees(), "nothing moves behind a question")
	require.Equal(t, "This is still b, NOT stopped: b, Server b, b-check, b-restore, b-stop, b-move", sees())
	require.Equal(t, "This is a, NOT stopped: b, Server a, b-check, b-restore, b-stop, b-move", sees())
	require.Equal(t, "This is a, Server a, b-check, b-restore, b-stop, b-move", sees(), "the person has read it")
	require.EqualValues(t, read, now.Load())
}

// When the program is gone, the page says so and has no button left, until it is there
// again. The page opens by itself then, and the person goes on in it: to the other
// server. On a machine that is slow the window's ten seconds may be over by that time, and
// it runs its program again. The page is a new one then, and is asked the same.
func TestWindowWhenTheProgramIsGone(t *testing.T) {
	var gone atomic.Bool
	sees := showsServers(t, `
	await sees();
	await closes();
	await sees();
	await there("#b-stop");
	press("[data-srv=b]");
	await until(() => all("h1", text).join() === "This is b");
	await sees();`, func(w http.ResponseWriter, r *http.Request) {
		of := r.URL.Query().Get("server")
		switch {
		case gone.Load():
			panic(http.ErrAbortHandler)
		case r.URL.Path == "/api/acts":
			_, _ = fmt.Fprint(w, `{"acts": [], "shown": {}}`)
		default:
			_, _ = fmt.Fprint(w, overviewOf(of, "This is "+of, 1))
		}
	})
	const first = "This is a, Server a, b-check, b-restore, b-stop, b-move"
	require.Equal(t, first, sees())
	for range 3 {
		gone.Store(true)
		require.Equal(t, "Closed", sees())
		gone.Store(false)
		it := sees()
		if it == "This is b, Server b, b-check, b-restore, b-stop, b-move" {
			return
		}
		require.Equal(t, first, it, "a new page")
	}
	t.Fatal("a page that closed did not open again by itself")
}

// The window runs a program that is gone again, whatever language its page is in, and the
// page is that program's.
func TestWindowWhenTheProgramHasToBeRunAgain(t *testing.T) {
	var gone atomic.Bool
	var pages atomic.Int32
	sees := showsServers(t, `
	press("[data-lang=ru]");
	await there("#b-stop");
	await sees();
	await closes();
	await sees();`, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case gone.Load():
			panic(http.ErrAbortHandler)
		case r.URL.Path == "/api/acts":
			_, _ = fmt.Fprint(w, `{"acts": [], "shown": {}}`)
		default:
			_, _ = fmt.Fprint(w, overviewOf("a", "This is a", 1))
		}
	}, func(http.ResponseWriter, *http.Request) { pages.Add(1) })
	const there = "This is a, Server a, b-check, b-restore, b-stop, b-move"
	require.Equal(t, there, sees())
	gone.Store(true)
	require.Equal(t, "Закрыто", sees())
	require.Eventually(t, func() bool { return pages.Load() == 2 }, time.Minute, 100*time.Millisecond)
	gone.Store(false)
	require.Equal(t, there, sees())
}

// An answer that is lost on its way says nothing of the program, which is there: the
// page asks again for what it does not know, and often until a server has been checked;
// it keeps a question open that a person is about to answer; and where they pressed
// something it tells them, until the server is known again. Of two answers on what was
// ordered the one that was asked for last stands, whichever comes first. A program that
// turns the page away is not this page's any more.
func TestWindowWhenAnAnswerIsLost(t *testing.T) {
	const often = 8
	var overviews, checks, acts atomic.Int32
	var holds, stopped, turnsAway, turned atomic.Bool
	first, fast := sync.OnceValue(time.Now), make(chan time.Duration, 1)
	held, late, taken := make(chan struct{}), make(chan struct{}), make(chan struct{})
	sees := showsServers(t, `
	await sees();
	await until(() => all("h1", text).join() === "This is a");
	press("#b-check");
	await there(".err");
	await sees();
	again(server);
	await until(() => !document.querySelector(".err"));
	await sees();
	press("#b-stop");
	clearTimeout(next);
	await new Promise((z) => setTimeout(z, 3500)); // a page with nothing under way asks as seldom as that
	everyMinute();
	await until(() => lost["/api/check"] === 2);
	await sees();
	await hear();
	await asks("/holds");
	const old = hear();
	await asks("/held");
	press("#dlg [data-go]");
	await there(".act");
	await sees();
	await asks("/taken");
	await until(() => all(".act b", text).join() === "Being stopped: a");
	await asks("/late");
	await old;
	clearTimeout(next);
	await sees();
	await asks("/away");
	press("#b-check");
	await closes();
	await sees();`, func(w http.ResponseWriter, r *http.Request) {
		if turnsAway.Load() {
			if turned.Swap(true) {
				<-r.Context().Done() // it has been told once
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error": "Open the page anew."}`)
			return
		}
		switch r.URL.Path {
		case "/api/overview":
			switch {
			case overviews.Add(1) == 1:
				cuts(w)
			case acts.Load() < often:
				_, _ = fmt.Fprint(w, strings.Replace(overviewOf("a", "It is being checked", 1), `"ok"`, `"unknown"`, 1))
			default:
				_, _ = fmt.Fprint(w, overviewOf("a", "This is a", 2))
			}
		case "/api/check":
			checks.Add(1)
			cuts(w)
		case "/holds":
			holds.Store(true)
		case "/held":
			waits(r, held)
		case "/taken":
			close(taken)
		case "/late":
			close(late)
		case "/away":
			turnsAway.Store(true)
		case "/api/stop":
			waits(r, taken)
			stopped.Store(true)
			_, _ = fmt.Fprint(w, `{"acts": [{"server": "a", "what": "stop", "title": "Being stopped: a"}], "shown": {"a": 2}, "fleet": true}`)
		case "/api/acts":
			took, n := time.Since(first()), acts.Add(1)
			if n == often {
				fast <- took
			}
			if stopped.Load() {
				<-r.Context().Done() // no more answers
				return
			}
			if holds.Load() {
				close(held)
				waits(r, late)
			}
			_, _ = fmt.Fprintf(w, `{"acts": [], "shown": {"a": %d}}`, min(1+n/often, 2))
		}
	})
	const buttons = "b-check, b-restore, b-stop, b-move"
	require.Equal(t, "It is being checked, Server a, "+buttons, sees())
	require.Equal(t, "This is a, Server a, The program did not answer. Press again., "+buttons, sees())
	require.Less(t, <-fast, 15*time.Second, "it asks every second until the server has been checked")
	require.Equal(t, "This is a, Server a, "+buttons, sees())
	require.Equal(t, "This is a, Server a, "+buttons+", Switch on the emergency stop?, Server a", sees(), "the question is open still")
	require.Equal(t, "This is a, Switching the stop on: Server a, Server a, b-check, b-restore, b-move", sees(), "it is told before the program has answered")
	require.Equal(t, "This is a, Being stopped: a, Fleet, Server a, b-check, b-restore, b-move", sees(), "what was asked for before that is told no more")
	require.Equal(t, "Closed", sees(), "it is closed at once")
	require.EqualValues(t, 2, checks.Load())
}

// An engine may lose a question on its way, or its answer, and never say so. A page that
// waited for ever would be one that hears nothing more, and shows what was as what is: here
// it would never show its server. And an order that is lost so is told to be lost, for the
// person goes by it.
func TestWindowWhenAnAnswerNeverComes(t *testing.T) {
	var acts, overviews atomic.Int32
	never := func(r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // a server looks for whether a page has left once it has read all that it sent
		<-r.Context().Done()
	}
	sees := showsServers(t, `
	await sees();
	press("#b-stop");
	press("#dlg [data-go]");
	await there(".act");
	await sees();
	await until(() => !document.querySelector(".act"));
	await sees();`, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/acts":
			if acts.Add(1) == 1 {
				never(r)
				return
			}
			_, _ = fmt.Fprint(w, `{"acts": [], "shown": {}}`)
		case "/api/overview":
			if overviews.Add(1) == 1 {
				cuts(w)
			}
			_, _ = fmt.Fprint(w, overviewOf("a", "This is a", 1))
		case "/api/stop":
			never(r)
		}
	})
	require.Equal(t, "This is a, Server a, b-check, b-restore, b-stop, b-move", sees())
	require.Equal(t, "This is a, Switching the stop on: Server a, Server a, b-check, b-restore, b-move", sees())
	require.Equal(t, "This is a, Server a, The program did not answer. Press again., b-check, b-restore, b-stop, b-move", sees())
}

// A check, and a test of bringing the model back, go on in the program. The page shows how
// they go and what they came to as it hears of it, with the button shut meanwhile; and for
// as long as they do it asks every second.
func TestWindowTellsHowItGoes(t *testing.T) {
	const often = 6
	at := []string{1: `"checking": true`, 3: `"checking": true`, 5: `"trial": {"step": 1, "steps": 5}`,
		6: `"trial": {"step": 3, "steps": 5, "stage": "It comes back in parts"}`,
		7: `"trial": {"step": 5, "steps": 5, "over": true, "at": "2026-12-26T12:00:00Z", "done": "It came back", "fixtures": 4, "seconds": 7.04}`,
		8: `"trial": {"step": 1, "steps": 5}`,
		9: `"trial": {"step": 2, "steps": 5, "over": true, "at": "2026-12-26T12:00:00Z", "failed": "It is NOT back"}`,
	}
	var (
		mu    sync.Mutex
		now   int
		asked int // how often it was asked how this goes, and since when
		since time.Time
		fast  = make(chan time.Duration, 2)
	)
	sees := showsServers(t, `
	const shows = (what) => until(() => document.querySelector(".progress")?.innerText.includes(what));
	await sees();
	document.querySelector("#b-check").before = true;
	await asks("/next");
	await until(() => here().ov.checking);
	await sees();
	await asks("/next");
	await until(() => !here().ov.checking);
	await asks("/said?it=" + document.querySelector("#b-check").before);
	press("#b-check");
	await until(() => came["/api/check"]);
	everyMinute();
	await sees();
	await there("#b-check:enabled");
	await sees();
	press("#b-restore");
	await until(() => came["/api/restore"]);
	await sees();
	await asks("/next");
	await shows("in parts");
	await sees();
	await shows("came back");
	await sees();
	press("#b-restore");
	await until(() => came["/api/restore"] === 2);
	await sees();
	await asks("/next");
	await shows("NOT");
	await sees();`, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/next", "/api/check", "/api/restore":
			assert.False(t, now == 3 && r.URL.Query().Has("join"), "the page asks for a check while it waits for one that was pressed for")
			now, asked, since = now+1, 0, time.Now()
		case "/api/acts":
			if asked++; asked == often && (now == 3 || now == 6) {
				fast <- time.Since(since)
				now++
			}
			_, _ = fmt.Fprintf(w, `{"acts": [], "shown": {"a": %d}}`, now)
			return
		}
		of := overviewOf("a", "This is a", now)
		if at[now] != "" {
			of = strings.Replace(of, `"lines": []`, `"lines": [], `+at[now], 1)
		}
		_, _ = fmt.Fprint(w, of)
	})
	const all, stops, test = "This is a, Server a, b-check, b-restore, b-stop, b-move", "b-stop, b-move", "Testing that the model comes back"
	require.Equal(t, all, sees())
	require.Equal(t, all, sees(), "a check that was not asked for here shuts nothing")
	require.Equal(t, "true", sees(), "the page was drawn anew for it: a person's place on it is lost")
	require.Equal(t, "This is a, Server a, b-restore, "+stops, sees(), "it is being checked still")
	require.Equal(t, all, sees())
	require.Equal(t, "This is a, Server a, b-check, "+stops+", "+test+", ", sees())
	require.Equal(t, "This is a, Server a, b-check, "+stops+", "+test+", It comes back in parts", sees())
	require.Regexp(t, "^"+all+`, It came back · 4/4 · 7\.0 s · \d\d/12 \d\d:\d\d:00$`, sees())
	require.Equal(t, "This is a, Server a, b-check, "+stops+", "+test+", ", sees(), "what came of the last one is told no more")
	require.Regexp(t, "^"+all+`, It is NOT back · \d\d/12 \d\d:\d\d:00$`, sees())
	for range 2 {
		require.Less(t, <-fast, 15*time.Second)
	}
}

// The program is slow to begin, and the page says that it is closed. Once it answers, the
// page has its servers.
func TestWindowWhenTheProgramIsLate(t *testing.T) {
	first := sync.OnceValue(time.Now)
	sees := showsServers(t, `await sees();`, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/acts" {
			_, _ = fmt.Fprint(w, `{"acts": [], "shown": {}}`)
			return
		}
		_, _ = fmt.Fprint(w, overviewOf("a", "This is a", 1))
	}, func(w http.ResponseWriter, _ *http.Request) {
		if time.Since(first()) < 6*time.Second {
			cuts(w)
		}
	})
	require.Equal(t, "This is a, Server a, b-check, b-restore, b-stop, b-move", sees())
}

// A person presses the stop and closes the page at once, while as many requests of it as
// an engine makes at a time are waited for: the stop gets to the program all the same,
// from the page of a fleet and from that of single servers. (The page is within another
// one here, which takes it away: with a window goes the whole application.)
func TestWindowIsLeftAfterAStop(t *testing.T) {
	for name, of := range map[string]struct {
		page, first, then string // what is pressed, one after the other
		stop, order       string // where that goes, and what it says
		answers           map[string]string
	}{
		"a fleet": {
			"fleet.html", "#act .danger", "#act .danger", "/api/fleet/stop", `{"stop":true}`,
			map[string]string{"/api/fleet": `{"pass": true, "can_stop": true, "state": "unreached", "servers": [], "custodians": []}`},
		},
		"single servers": {
			"index.html", "#b-stop", "#dlg [data-go]", "/api/stop", `a: {"stop":true,"reason":""}`,
			map[string]string{
				"/api/servers":  `[{"id": "a", "label": "Server a"}]`,
				"/api/acts":     `{"acts": [], "shown": {}}`,
				"/api/overview": overviewOf("a", "This is a", 1),
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			page, err := os.ReadFile(filepath.Join("..", "..", "cmd", "vgconsole", "ui", of.page))
			require.NoError(t, err)
			stopped := make(chan string, 1)
			showsWhat(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/page":
					_, _ = fmt.Fprint(w, `<!doctype html><iframe src="/within"></iframe>
<script>addEventListener("message", () => document.querySelector("iframe").remove());</script>`)
				case "/within":
					_, _ = fmt.Fprintf(w, `%s<script>(async () => {
	const waits = (ms) => new Promise((z) => setTimeout(z, ms));
	const [first, then] = [%q, %q];
	while (!document.querySelector(first)) await waits(50);
	for (let i = 0; i < 8; i++) fetch("/held?" + i).catch(() => {});
	await waits(1000);
	document.querySelector(first).click();
	document.querySelector(then).click();
	parent.postMessage("pressed", "*");
})();</script>`, page, of.first, of.then)
				case "/held":
					<-r.Context().Done()
				case of.stop:
					order, _ := io.ReadAll(r.Body)
					if server := r.URL.Query().Get("server"); server != "" {
						order = append([]byte(server+": "), order...)
					}
					stopped <- string(order)
				default:
					_, _ = fmt.Fprint(w, of.answers[r.URL.Path])
				}
			})
			select {
			case order := <-stopped:
				require.Equal(t, of.order, order)
			case <-time.After(time.Minute):
				t.Fatal("the stop is lost")
			}
		})
	}
}

// A pass may lead to another page. The page says so to the application's window, which
// may have more passes for it to open: those are for the next one.
func TestWindowGoesWhereAPassLeads(t *testing.T) {
	sees := showsServers(t, `
	const leads = await openPass(new File(["a pass"], "a.vgpass"));
	fetch("/said?it=" + leads, {keepalive: true});`, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/join":
			_, _ = fmt.Fprint(w, `{"page": "/said?it=another page"}`)
		case "/api/acts":
			_, _ = fmt.Fprint(w, `{"acts": [], "shown": {}}`)
		default:
			_, _ = fmt.Fprint(w, overviewOf("a", "This is a", 1))
		}
	})
	require.ElementsMatch(t, []string{"true", "another page"}, []string{sees(), sees()})
}

// A person who has a fleet and single servers has a page for each, and on each the way
// to the other. The fleet's comes first, and has a mark on that way where something is
// told on the other.
func TestWindowGoesFromPageToPage(t *testing.T) {
	page := func(name, script string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", "cmd", "vgconsole", "ui", name))
		require.NoError(t, err)
		return fmt.Sprintf(`%s<script>(async () => {
	const until = async (is) => { while (!is()) await new Promise((z) => setTimeout(z, 50)); };
	const says = (it) => fetch("/said?" + new URLSearchParams({it}));
	%s
})();</script>`, raw, script)
	}
	said := make(chan string, 16)
	var now atomic.Int32
	_, asked := showsWhat(t, func(w http.ResponseWriter, r *http.Request) {
		at := now.Load()
		switch r.URL.Path {
		case "/page":
			_, _ = fmt.Fprint(w, page("fleet.html", `
	const way = () => { const a = document.querySelector("#single"); return a.hidden ? "no way" : a.innerText + a.className; };
	await until(() => document.querySelector("#state").textContent === "Open your pass");
	for (const next of ["Single servers", "Single servers •warn", "Single servers", "no way", "Single servers"]) {
		await says(way());
		await until(() => way() === next);
	}
	document.querySelector("#single").click();`))
		case "/servers":
			_, _ = fmt.Fprint(w, page("index.html", `
	await until(() => document.querySelector(".lang a"));
	await says(document.querySelector(".lang a").getAttribute("href"));
	document.querySelector(".lang a").click();`))
		case "/said":
			said <- r.URL.Query().Get("it")
			now.Add(1)
		case "/api/fleet":
			_, _ = fmt.Fprintf(w, `{"pass": false, "can_stop": false, "servers_too": %t, "told": %t}`, at > 0 && at != 4, at == 2)
		case "/api/servers":
			_, _ = fmt.Fprint(w, `[]`)
		case "/api/acts":
			_, _ = fmt.Fprint(w, `{"acts": [], "shown": {}, "fleet": true}`)
		}
	})
	for _, it := range []string{"no way", "Single servers", "Single servers •warn", "Single servers", "no way", "/"} {
		select {
		case is := <-said:
			require.Equal(t, it, is)
		case <-time.After(time.Minute):
			t.Fatalf("nothing in place of %q", it)
		}
	}
	require.Eventually(t, func() bool { return asked("/page") == 2 }, time.Minute, 50*time.Millisecond)
}
