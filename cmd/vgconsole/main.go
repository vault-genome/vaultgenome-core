// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// vgconsole is the console: the application a person opens to see that the
// model is safe and to act on it, without a terminal (ADR 0039). It runs on
// the person's own computer and serves one page to their own browser on
// loopback. Everything the page shows was verified here: the chip's answer to
// a challenge made here, the journal's signatures, what the custodians of a
// fleet tell of it (ADR 0046), the stop list signed with a key that was made
// here and has never left.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/buildinfo"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
)

var (
	version = "dev"
	commit  = "unknown"
)

// usage is what the program says of itself.
const usage = `vgconsole — the console: a person sees that the model is safe, and acts on it

Usage:
  vgconsole [--data-dir DIR] [--port N] [--no-open] [PASS.vgpass]...
  vgconsole check [--data-dir DIR] [--lang en|ru]
  vgconsole key [--data-dir DIR]
  vgconsole invite --name NAME [--role viewer|owner] --out FILE [--data-dir DIR]
  vgconsole people [--data-dir DIR]
  vgconsole remove --key KEY [--data-dir DIR]
  vgconsole version
  vgconsole help

Description:
  With no command it opens its page in the browser, and the passes it is
  given on it (docs/operator/10_console.md). What the page shows is verified
  on this computer.

  check asks every server this person has a pass for, now, and every machine
  that keeps the keys of their fleet, and prints what the page would show; it
  exits 0 only when every one proved itself, and the fleet's custodians agree
  on where the model is. turn and primary are what the fleet's next policy is
  signed with (acpctl failover issue --after-turn, --fleet-primary).

  key prints this person's public key: the operator's is the one a fleet's
  policy and stop lists are signed under. invite makes a pass of the fleet
  for one more person, people lists who is let in, and remove takes a person
  off, on every machine that keeps the fleet's keys.

Flags:
  --data-dir DIR   where this person's key and passes are kept; the user's
                   configuration directory unless given
`

// drillMain is `vgconsole drill`, in the kit's build only (the drill build tag):
// a person's application carries no test of itself.
var drillMain func([]string) int

func main() {
	version, commit = buildinfo.Resolve(version, commit)
	if len(os.Args) > 1 {
		if run, ok := peopleCmds[os.Args[1]]; ok {
			if err := run(os.Args[2:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
				fmt.Fprintf(os.Stderr, "vgconsole %s: %v\n", os.Args[1], err)
				os.Exit(1)
			}
			return
		}
		switch os.Args[1] {
		case "version":
			fmt.Printf("vgconsole %s (%s)\n", version, commit)
			return
		case "help", "--help", "-h":
			fmt.Print(usage)
			return
		case "drill":
			if drillMain != nil {
				os.Exit(drillMain(os.Args[2:]))
			}
		case "check":
			os.Exit(checkCmd(os.Args[2:], os.Stdout))
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := runConsole(ctx, os.Args[1:], os.Stdin, os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgconsole:", err)
		os.Exit(1)
	}
}

// consoleDir is where this person's key and passes are kept: the directory
// they name, or the one the operating system has for it.
func consoleDir(named string) (string, error) {
	if named != "" {
		return named, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "VaultGenome"), nil
}

// runConsole runs the console until ctx ends, or until nobody needs it.
//
// The application's own window (deploy/console) runs it with --window. The
// first line on out is then the page's address, or why there is none. The
// window holds in open for as long as it stands, and never ends the program:
// that goes by itself when the window is gone (unneeded).
func runConsole(ctx context.Context, args []string, in io.Reader, out io.Writer) (err error) {
	fs := flag.NewFlagSet("vgconsole", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "Where this person's key and servers are kept (default: the user's configuration directory)")
	port := fs.Int("port", 0, "Local port (default: any free one)")
	noOpen := fs.Bool("no-open", false, "Do not open the browser")
	window := fs.Bool("window", false, "Run for the application's own window: say on standard output where the page is, open no browser, and leave soon after standard input ends")
	tokenFlag := fs.String("token", "", "The page's access token (default: a fresh random one)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *window {
		signal.Ignore(syscall.SIGPIPE) // what reads here may be gone before this is
		defer func() {
			if err != nil {
				fmt.Fprintln(out, err)
			}
		}()
	}
	dir, err := consoleDir(*dataDir)
	if err != nil {
		return err
	}
	passes := make([][]byte, fs.NArg())
	for i, path := range fs.Args() {
		if passes[i], err = os.ReadFile(path); err != nil {
			return err
		}
	}
	// One console per person: opened again, it gives the passes it was opened
	// with to the one running, and shows that one's page.
	runningPath := filepath.Join(dir, "running.url")
	url, running := alreadyRunning(runningPath)
	var app *App
	open := func(raw []byte) error { return handOver(url, raw) }
	if !running {
		if app, err = newApp(dir); err != nil {
			return err
		}
		app.takeUp()
		open = app.Open
	}
	for i, raw := range passes {
		if err := open(raw); err != nil {
			fmt.Fprintf(os.Stderr, "vgconsole: %s: %v\n", fs.Arg(i), err)
		}
	}
	show := func() {
		switch {
		case *window:
			fmt.Fprintln(out, url)
		case !*noOpen:
			openBrowser(url)
		}
	}
	if running {
		show()
		fmt.Fprintln(os.Stderr, "vgconsole: already running:", url)
		return nil
	}
	token := *tokenFlag
	if token == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		token = hex.EncodeToString(buf)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return err
	}
	addr := ln.Addr().String()
	url = "http://" + addr + "/#t=" + token
	if err := os.WriteFile(runningPath, []byte(url), 0o600); err != nil {
		complain("a console that is opened beside this one will not know of it", err) // and a stop waits for no disk
	}
	defer func() {
		if raw, err := os.ReadFile(runningPath); err == nil && string(raw) == url {
			_ = os.Remove(runningPath)
		}
	}()
	fmt.Fprintln(os.Stderr, "vgconsole: open", url)
	w := newWeb(app, token, addr)
	asking, enough := context.WithCancel(context.Background()) // what the pages ask
	defer enough()
	srv := &http.Server{
		Handler: w.handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: idle.Server,
		BaseContext: func(net.Listener) context.Context { return asking },
	}
	app.attend()
	defer app.close()
	show()
	var windowGone <-chan struct{}
	if *window {
		windowGone = ended(in)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	select {
	case err := <-served:
		return err
	case <-w.unneeded(ctx, windowGone):
	}
	ending, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = app.finish(ending)
	// No page waits for an answer any more, and the answers that are on their way
	// get there. A connection that a browser opened in advance, and asked nothing
	// over, may stay to the end.
	enough()
	closing, closed := context.WithTimeout(context.Background(), 2*time.Second)
	defer closed()
	_ = srv.Shutdown(closing)
	if app.bringing() {
		err = errors.Join(errOnItsWay, err)
	}
	return err
}

// errOnItsWay is how the program ends when it is told to go before the
// custodians have what the operator signed here.
var errOnItsWay = errors.New("what you signed is still on its way to the custodians: open vgconsole again, and it goes on")

// ended is closed once in has no more to read.
func ended(in io.Reader) <-chan struct{} {
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		_, _ = io.Copy(io.Discard, in)
	}()
	return gone
}

// idleLimit is how long the process stays with no page asking anything, and
// idleWindowGone how long where it was started by a window, once that is gone:
// while it stands the process does too. A page that is open asks every minute.
const (
	idleLimit      = 20 * time.Minute
	idleWindowGone = 90 * time.Second
)

// unneeded is closed when the process may go. With no page open for a while
// there is no one to serve, and the next opening starts a fresh one; but what
// the operator signed here is brought to the custodians first, a server that
// this person stops is stopped, and a model that is on its way from one server
// to another arrives. When ctx ends it goes at once: a list still on its way to
// the custodians is brought by the next one.
// windowGone is nil where no window started this.
//
// It looks once a second and counts its looks, and no clock: while the
// computer sleeps nobody can ask, and some clocks run on.
func (w *web) unneeded(ctx context.Context, windowGone <-chan struct{}) <-chan struct{} {
	unneeded := make(chan struct{})
	go func() {
		defer close(unneeded)
		look := time.NewTicker(time.Second)
		defer look.Stop()
		limit := time.Duration(idleLimit)
		if windowGone != nil {
			limit = math.MaxInt64
		}
		for idle := time.Duration(0); idle < limit || w.app.bringing(); {
			select {
			case <-ctx.Done():
				return
			case <-windowGone:
				limit, windowGone, idle = idleWindowGone, nil, 0
			case <-look.C:
				if idle += time.Second; w.asked.Swap(false) || w.app.underWay() {
					idle = 0
				}
			}
		}
	}()
	return unneeded
}

// alreadyRunning reads the address a console left and asks whether it answers.
func alreadyRunning(path string) (string, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	url := strings.TrimSpace(string(raw))
	return url, askRunning(url, http.MethodGet, "/api/ping", nil, 2*time.Second) == nil
}

// handOver gives a pass to the console that runs at url. To open a server's it
// calls that server first.
func handOver(url string, pass []byte) error {
	return askRunning(url, http.MethodPost, "/api/open", pass, 2*time.Minute)
}

// askRunning asks the console at url something, as its own page does.
func askRunning(url, method, path string, body []byte, within time.Duration) error {
	base, token, ok := strings.Cut(url, "/#t=")
	if !ok || !loopbackURLRE.MatchString(base) {
		return fmt.Errorf("%q is not the address of a console", url)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set(tokenHeader, token)
	resp, err := (&http.Client{Timeout: within}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var said struct {
		Error string `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&said) != nil || said.Error == "" {
		return errors.New(resp.Status)
	}
	return errors.New(said.Error)
}

// loopbackURLRE is the only place a console's own address can be.
var loopbackURLRE = regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]{1,5}$`)

// checkCmd asks every server this person holds a pass for, now, and every
// machine that keeps the keys of their fleet, and prints what the page would
// show: for a script, for a kit proving a server after a restart, and for the
// operator who signs the fleet's next policy. It exits 0 only when every one
// proved itself, and the custodians agree on where the model is.
func checkCmd(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("vgconsole check", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "This person's directory (default: the user's configuration directory)")
	lang := fs.String("lang", "en", "ru or en")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir, err := consoleDir(*dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgconsole check:", err)
		return 1
	}
	app, err := newApp(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgconsole check:", err)
		return 1
	}
	if len(app.unopened) == 0 && len(app.Servers()) == 0 && app.Fleet() == nil {
		fmt.Fprintf(os.Stderr, "vgconsole check: %s has no pass: open one first\n", dir)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if !app.prove(ctx, *lang, out) {
		return 1
	}
	return 0
}

// prove asks every server of this person's, and their fleet, prints what the
// page would show of each, and says whether all of them proved themselves: that
// takes an answer of the chip and a journal that is whole, read to its end. One
// that could not be opened proved nothing (newApp has said which).
func (a *App) prove(ctx context.Context, lang string, out io.Writer) bool {
	all := len(a.unopened) == 0
	show := func(shown any) {
		raw, _ := json.MarshalIndent(shown, "", "  ")
		fmt.Fprintln(out, string(raw))
	}
	for _, s := range a.Servers() {
		_, err := s.refresh(ctx)
		s.with(func() {
			all = all && err == nil && s.wrong == nil && s.journalErr == nil && s.read == s.last.n
		})
		show(a.overview(s, lang))
	}
	if f := a.Fleet(); f != nil {
		shown := f.check(ctx)
		all = all && proved(shown)
		show(f.drawn(shown))
	}
	return all
}

// openBrowser hands the page to the person's own browser.
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(context.Background(), "open", url)
	case "windows":
		cmd = exec.CommandContext(context.Background(), "rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.CommandContext(context.Background(), "xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "vgconsole: open this in a browser:", url)
		return
	}
	go func() { _ = cmd.Wait() }()
}
