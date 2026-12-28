// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// App is this person's console: their key, the servers they may reach, and the
// fleet they watch.
type App struct {
	dir  string
	seed []byte
	priv ed25519.PrivateKey
	cert tls.Certificate

	joins sync.Mutex // held while a pass's server takes its place among them

	mu      sync.Mutex
	servers map[string]*server
	// fleet is the fleet this person watches, and attending says that its
	// machines are asked (attend).
	fleet     *fleet
	attending bool
	// unopened is what this computer keeps and this program cannot use.
	unopened []unopened

	// acts are what this program carries out for this person beside the pages
	// (begin). A model's move goes on for as long as the program is alive; once
	// it is ending, nothing more is begun. ordersIn is where what they ordered is
	// kept: nowhere in a command, which takes no orders (takeUp).
	acts     sync.WaitGroup
	alive    context.Context
	end      context.CancelFunc
	ending   bool
	ordersIn string

	fleetUnread bool // the fleet's files are here, and could not be read when the program began
}

// unopened is a server, or the fleet, that could not be opened from the file
// this computer keeps it in. The rest of the program works all the same.
type unopened struct {
	file  string // under the program's directory
	label string // the server's name, where the file gives it
	fleet bool
}

// server is one server this person reached: how this computer calls it, and
// what it holds it to, as their pass says. A pass that is opened again makes
// another of these. What is known of the server is one for all of them.
type server struct {
	id       string
	base     string // https:// and the pass's address, checked
	pass     console.Pass
	you      console.Person
	certDER  []byte
	client   *http.Client
	cacheDir string
	keyHex   string // the key of its own listener: under it, it is on the list of another that it hands a model to
	provider tee.Provider
	verifier tee.Verifier
	resolver keys.Resolver

	path     string   // the file this server is kept in
	actsPath string   // the file of what was ordered there (storedActs), where this program takes orders
	marks    marks    // how far its journal was verified, on this computer
	opened   []string // the passes for it that were opened here (console.InviteKey)

	*known
}

// known is what was last verified of a server, and what this program does for
// this person there.
type known struct {
	mu sync.Mutex
	// since is the pass that all of it was verified under (marks). What a
	// request that was made under an earlier one comes to is not kept.
	since string
	// Checks may be under way beside each other: a page's of every minute, and
	// the one after a stop. They are numbered as they are begun. told is the
	// one that is shown, and read the one whose journal is.
	asked, told, read uint64
	// shown counts what there was to show: a page that has shown less asks
	// again.
	shown uint64

	last     *checkResult
	lastErr  error
	unproven error
	looking  chan struct{} // while a check that a page asked for is under way (checks), the last of them: closed once it is over

	events     []audit_event.AuditEvent
	first      int
	mark       journalMark
	journalErr error // of the last reading
	wrong      error // what was found wrong with the journal since its count began: it stays

	order  *stopOrder         // the stop, or its lifting, that was ordered here last
	took   *tookStop          // the last list the server took from here
	stood  *console.StopState // the stop as it was last known to stand there, by this run or one before it, and in whose hands
	usedUp uint64             // the highest number that a list was refused for there, its own or one above it being on the record
	away   *modelMove         // the last model that was moved from here
	keeps  sync.Mutex         // held while these go to the disk
	kept   []byte             // what of them the disk has: nil where that is not known

	trial *modelTrial // the last test of bringing the model back that was begun from here
}

// checkResult is one verified check, by its number. mark is how far the
// server's journal was verified here before the chip was asked.
type checkResult struct {
	n           uint64
	At          time.Time
	mark        journalMark
	State       console.State
	Measurement tee.Measurement
	Detail      *tee.AttestationDetail
}

// storedServer is what stays on disk of a server: the pass without its code,
// which passes for it were opened here, and which of them its journal is
// verified under (marks).
type storedServer struct {
	Pass   console.Pass   `json:"pass"`
	You    console.Person `json:"you"`
	Opened []string       `json:"opened,omitempty"`
	Since  string         `json:"since,omitempty"`
}

// newApp opens or makes this person's key, and opens the servers and the fleet
// they have passes for. One that cannot be opened keeps nobody from the others.
func newApp(dir string) (*App, error) {
	if err := os.MkdirAll(filepath.Join(dir, "servers"), 0o700); err != nil {
		return nil, err
	}
	seedPath := filepath.Join(dir, "identity.seed")
	seed, err := os.ReadFile(seedPath)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := durable.Replace(seedPath, seed, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a key", seedPath)
	}
	a := &App{dir: dir, seed: seed, priv: ed25519.NewKeyFromSeed(seed), servers: map[string]*server{}}
	a.alive, a.end = context.WithCancel(context.Background())
	if a.cert, err = selfSigned(a.priv); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "servers"))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !serverFileRE.MatchString(e.Name()) { // what a power cut left of one, or somebody's copy
			continue
		}
		file := filepath.Join("servers", e.Name())
		s, label, err := a.openServer(filepath.Join(dir, file))
		if err != nil {
			a.unopened = append(a.unopened, unopened{file: file, label: label})
			complain(file, err)
			continue
		}
		a.servers[s.id] = s
	}
	if err := a.loadFleet(); err != nil {
		a.unopened, a.fleetUnread = append(a.unopened, unopened{file: filepath.Base(a.fleetPath()), fleet: true}), true
		complain("the fleet", err)
	}
	return a, nil
}

// serverFileRE is how the file of a server is named (serverPath).
var serverFileRE = regexp.MustCompile(`^[0-9a-f]{16}\.json$`)

// openServer is the server that is kept in a file. label is its name, as far
// as the file gives it.
func (a *App) openServer(path string) (s *server, label string, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var st storedServer
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, "", err
	}
	if s, err = a.newServer(st.Pass); err == nil && s.path != path {
		err = fmt.Errorf("%w: the file is named for another server", errUnfit)
	}
	if err != nil {
		return nil, st.Pass.ServerLabel, err
	}
	s.you, s.opened, s.marks.since, s.since = st.You, st.Opened, st.Since, st.Since
	return s, st.Pass.ServerLabel, nil
}

// opens says that a server, or the fleet, was opened after all, or that the
// person has read that it was not.
func (a *App) opens(file string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.unopened = slices.DeleteFunc(a.unopened, func(u unopened) bool { return u.file == file })
}

// selfSigned is the certificate this person's key shows in the handshake.
// The server does not check who signed it: the key must be on its list.
func selfSigned(priv ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "vgconsole"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(20, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func (a *App) publicKey() ed25519.PublicKey { return a.priv.Public().(ed25519.PublicKey) }
func (a *App) publicKeyHex() string         { return console.PublicKeyHex(a.publicKey()) }

// errUnfit is a pass whose parts this program can make nothing of.
var errUnfit = errors.New("this pass does not suit this program")

// newServer builds the connection a pass describes: the listener's
// certificate pinned, the verifier and the audit key from the pass.
func (a *App) newServer(pass console.Pass) (*server, error) {
	address := pass.Address
	if !console.AddressRE.MatchString(address) {
		return nil, console.ErrNotAPass
	}
	der, err := pass.CertDER()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnfit, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnfit, err)
	}
	pub, _ := leaf.PublicKey.(ed25519.PublicKey)
	sum := sha256.Sum256(der)
	id := hex.EncodeToString(sum[:8])
	cacheDir := filepath.Join(a.dir, "cache", id)
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, err
	}
	provider, verifier, err := pass.Pin.Verifier(cacheDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnfit, err)
	}
	resolver, err := console.NewAuditResolver(pass.AuditKeyID, []byte(pass.AuditPublicKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnfit, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	s := &server{
		id: id, base: "https://" + address, pass: pass, certDER: der, client: a.caller(pool, 60*time.Second), cacheDir: cacheDir,
		keyHex: console.PublicKeyHex(pub), provider: provider, verifier: verifier, resolver: resolver,
		path: a.serverPath(id), marks: marks{dir: filepath.Join(a.dir, "journals", id)}, known: &known{},
	}
	if a.ordersIn != "" {
		s.actsPath = filepath.Join(a.ordersIn, id+".json")
	}
	return s, nil
}

func (a *App) serverPath(id string) string { return filepath.Join(a.dir, "servers", id+".json") }

// caller is what this computer calls one listener with: this person's key in
// the handshake, and nothing sent before the listener has shown a certificate
// under roots. A listener has no other place to send a person to: an answer
// that does is a refusal like any other, and is not followed.
func (a *App) caller(roots *x509.CertPool, within time.Duration) *http.Client {
	return &http.Client{
		Timeout:       within,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{RootCAs: roots, ServerName: console.ServerName, Certificates: []tls.Certificate{a.cert}, MinVersion: tls.VersionTLS13},
			TLSHandshakeTimeout: 15 * time.Second,
			IdleConnTimeout:     idle.Asker,
		},
	}
}

// apiError is the listener saying no.
type apiError struct {
	Status int
	console.ErrorBody
}

func (e *apiError) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

// refusedFor says that a listener said no with that code.
func refusedFor(err error, code string) bool {
	var refused *apiError
	return errors.As(err, &refused) && refused.Code == code
}

// ofServer is what went wrong at one of two servers: the page says at which.
type ofServer struct {
	label string
	err   error
}

func (e *ofServer) Error() string { return e.label + ": " + e.err.Error() }
func (e *ofServer) Unwrap() error { return e.err }

func (s *server) says(err error) error { return &ofServer{s.pass.ServerLabel, err} }

// noAnswer is a request the listener did not answer: no connection, or one
// that ended before the response was whole. The words the transport has for
// it — refused, reset, EOF — depend on the instant a server stopped and on the
// operating system, not on what happened to the server; the one that made the
// request says what it knows, that no answer came.
type noAnswer struct{ err error }

func (e *noAnswer) Error() string { return e.err.Error() }
func (e *noAnswer) Unwrap() error { return e.err }

// exchange makes one request over client, and is the body of the answer. An
// answer longer than most is cut there: what is cut does not read.
func exchange(ctx context.Context, client *http.Client, method, url string, body []byte, most int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, &noAnswer{err}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, most))
	if err != nil {
		return nil, &noAnswer{err}
	}
	if resp.StatusCode >= 300 {
		e := &apiError{Status: resp.StatusCode}
		_ = json.Unmarshal(raw, &e.ErrorBody)
		return nil, e
	}
	return raw, nil
}

// call makes one request of the listener.
func (s *server) call(ctx context.Context, method, path string, body []byte, out any) error {
	return s.ask(ctx, s.client, method, path, body, 64<<20, out)
}

// longCall is a call without the client's usual time limit: a large model takes
// as long as it takes, under ctx.
func (s *server) longCall(ctx context.Context, method, path string, body []byte, out any) error {
	patient := *s.client
	patient.Timeout = 0
	return s.ask(ctx, &patient, method, path, body, 1<<20, out)
}

func (s *server) ask(ctx context.Context, client *http.Client, method, path string, body []byte, most int64, out any) error {
	raw, err := exchange(ctx, client, method, s.base+path, body, most)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func (s *server) callJSON(ctx context.Context, method, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return s.call(ctx, method, path, body, out)
}

// errNotKept says that the server let this person in, and that this computer
// could not write that down: the pass is used up, and works here again.
var errNotKept = errors.New("this computer could not keep the pass")

// Join redeems a pass: this person's key goes on the server's list, and the
// pass is kept without its code. An error with no server says that this person
// was not let in. How the server answers from there on is remembered, and the
// overview says it.
//
// A pass for a server that is known here changes how it is called and what it
// is held to; what is known of it stays, and so does what this program does
// there. A new pass begins its journal anew: one that was not opened here
// before, has not run out, and was none that somebody had used up already.
func (a *App) Join(raw []byte) (*server, error) {
	pass, err := console.ParsePass(raw)
	if err != nil {
		return nil, err
	}
	s, err := a.newServer(pass)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var in console.JoinResponse
	if err := s.callJSON(ctx, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: pass.InviteCode}, &in); err != nil {
		return nil, err
	}
	s.you = in.Person
	s.pass.InviteCode, s.pass.InviteName, s.pass.InviteRole, s.pass.ExpiresAt = "", "", "", time.Time{}
	kept := a.takeIn(s, console.InviteKey(pass.InviteCode), time.Now().Before(pass.ExpiresAt) && (in.UsedUp == nil || *in.UsedUp))

	a.checks(ctx, s, false)
	return s, kept
}

// takeIn has the server of a pass that was just opened among this person's, in
// place of the one an earlier pass for it made. pass is what its code hashes
// to, and good says that it was a new one: not run out, and not used before.
func (a *App) takeIn(s *server, pass string, good bool) error {
	a.joins.Lock()
	defer a.joins.Unlock()
	a.mu.Lock()
	had := a.servers[s.id]
	a.mu.Unlock()
	anew := true
	if had != nil {
		anew = good && !slices.Contains(had.opened, pass)
		s.known, s.opened, s.marks.since = had.known, slices.Clone(had.opened), had.marks.since
	} else if s.actsPath != "" {
		s.takeUp() // of one that could not be opened when the program began
	}
	if !slices.Contains(s.opened, pass) {
		s.opened = append(s.opened, pass)
	}
	if anew {
		s.marks.since = pass
	}
	err := s.keep()
	if anew {
		if err == nil {
			s.marks.begin()
		}
		s.note(func() {
			s.since, s.mark, s.read = pass, journalMark{}, 0
			s.last, s.lastErr, s.unproven = nil, nil, nil
			s.events, s.first, s.journalErr, s.wrong = nil, 0, nil, nil
		})
	}
	a.mu.Lock()
	a.servers[s.id] = s
	a.mu.Unlock()
	a.opens(filepath.Join("servers", filepath.Base(s.path)))
	if err != nil {
		return fmt.Errorf("%w: %w", errNotKept, err)
	}
	return nil
}

// keep has the server on disk.
func (s *server) keep() error {
	raw, err := json.MarshalIndent(storedServer{Pass: s.pass, You: s.you, Opened: s.opened, Since: s.marks.since}, "", "  ")
	if err != nil {
		return err
	}
	return durable.Replace(s.path, raw, 0o600)
}

// Servers lists the servers in the order this person got them.
func (a *App) Servers() []*server {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*server, 0, len(a.servers))
	for _, s := range a.servers {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].you.AddedAt.Equal(out[j].you.AddedAt) {
			return out[i].you.AddedAt.Before(out[j].you.AddedAt)
		}
		return out[i].id < out[j].id
	})
	return out
}

// newest is a server as this person's newest pass for it has it: with that one
// it may have got another address.
func (a *App) newest(s *server) *server {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now := a.servers[s.id]; now != nil {
		return now
	}
	return s
}

// Server finds one server; empty id means the first.
func (a *App) Server(id string) (*server, error) {
	all := a.Servers()
	for _, s := range all {
		if id == "" || s.id == id {
			return s, nil
		}
	}
	return nil, errNoServer
}

// errNoServer is a server this person has no pass for, and errSameServer a move
// to where the model is.
var (
	errNoServer   = errors.New("no such server")
	errSameServer = errors.New("a server hands no model to itself")
)

// refresh is a check and the reading of the journal it names. What fails is
// remembered, and the overview says so. How the stop stands by it goes to the
// disk, and so does what became of an order (known.settle), and what the disk
// did not take before.
func (s *server) refresh(ctx context.Context) (res *checkResult, err error) {
	for range 2 {
		if res, err = s.check(ctx); err != nil {
			break
		}
		if read := s.refreshJournal(ctx); !errors.Is(read, errSegmentClosed) && !errors.Is(read, errNotNamed) {
			break // of what changed while it was read the next check names how it is now
		}
	}
	s.keepActs()
	return res, err
}

// look has a server checked of which this run of the program knows nothing
// yet, and waits for that no longer than ctx lasts.
func (a *App) look(ctx context.Context, s *server) {
	known := false
	s.with(func() { known = s.last != nil || s.lastErr != nil || s.unproven != nil })
	if !known {
		a.checks(ctx, s, true)
	}
}

// checks has a server checked beside the pages, and waits for that no longer
// than ctx lasts. The check goes on: no page is held up by a server that is
// silent, or by the maker of its chip, and each shows what the check came to
// once it has come. join says that one which is under way already will do. A
// server that has no stop list yet gets its first one by it (signsFirst).
func (a *App) checks(ctx context.Context, s *server, join bool) {
	var over, begun chan struct{}
	s.with(func() {
		if over = s.looking; over == nil || !join {
			begun = make(chan struct{})
			over, s.looking = begun, begun
		}
	})
	if begun != nil {
		ended := func() {
			s.note(func() {
				if s.looking == begun {
					s.looking = nil
				}
			})
			close(begun)
		}
		if err := a.begin(func() {
			defer ended()
			within, enough := context.WithTimeout(a.alive, patience)
			defer enough()
			if res, err := s.refresh(within); err == nil && a.signsFirst(within, s, res) {
				_, _ = s.refresh(within)
			}
		}); err != nil {
			ended()
		}
	}
	select {
	case <-over:
	case <-ctx.Done():
	}
}

// itself is what the server says of itself now, signed by its chip over nonce,
// which was made here for this. None of it is verified yet.
func (s *server) itself(ctx context.Context) (nonce []byte, says console.CheckResponse, err error) {
	nonce, asked, err := challenge()
	if err == nil {
		err = s.call(ctx, http.MethodPost, "/v1/console/check", asked, &says)
	}
	return nonce, says, err
}

// check asks the chip now: a fresh challenge made here, the answer verified
// here. A failed verification is remembered: nothing this server says is
// believed until a check passes again.
func (s *server) check(ctx context.Context) (*checkResult, error) {
	mark, n := s.marked(), uint64(0)
	s.with(func() { s.asked++; n = s.asked })

	nonce, says, err := s.itself(ctx)
	var (
		res     *checkResult
		silent  *noAnswer
		refused *apiError
	)
	answered := !errors.As(err, &silent) && !errors.As(err, &refused)
	if err == nil {
		var verdict console.Verdict
		if verdict, err = s.verify(ctx, nonce, says); err == nil {
			res = &checkResult{n: n, At: time.Now(), mark: mark, State: verdict.State, Measurement: verdict.Measurement, Detail: verdict.Detail}
		}
	}
	if errors.Is(err, context.Canceled) {
		return nil, err // whoever asked gave it up: that says nothing of the server
	}
	s.note(func() {
		if s.since != s.marks.since {
			return
		}
		newest := n > s.told
		if newest {
			s.told, s.lastErr = n, nil
		}
		switch {
		case answered && err != nil && !errors.Is(err, tee.ErrUnreachable):
			s.unproven = err // whenever it was asked: a genuine server has no such answer
		case !newest:
		case err != nil:
			s.lastErr = err // no answer, a refusal, or nobody to ask whether it is so
		default:
			s.last, s.unproven = res, nil
			s.settle(res)
		}
	})
	return res, err
}

// verify holds what a server said to its chip. The maker of the chip may have
// to be asked, and is waited for longer than whoever asks may want to: once ctx
// is over so is the check, and nobody has what comes after that.
func (s *server) verify(ctx context.Context, nonce []byte, says console.CheckResponse) (console.Verdict, error) {
	type answer struct {
		verdict console.Verdict
		err     error
	}
	came := make(chan answer, 1)
	go func() {
		verdict, err := console.VerifyCheck(s.verifier, nonce, s.certDER, says)
		came <- answer{verdict, err}
	}()
	select {
	case a := <-came:
		return a.verdict, a.err
	case <-ctx.Done():
		return console.Verdict{}, fmt.Errorf("%w: %w", tee.ErrUnreachable, ctx.Err())
	}
}

// with does something while nothing else changes what is known of the server.
func (s *server) with(what func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	what()
}

// note changes what is known of the server, which a page then has to show.
func (s *server) note(what func()) {
	s.with(func() {
		what()
		s.shown++
	})
}

// RestoreCheck starts a restore check on the server.
func (s *server) restoreCheck(ctx context.Context, bundle string) (console.RestoreResponse, error) {
	var out console.RestoreResponse
	err := s.callJSON(ctx, http.MethodPost, "/v1/console/restore-check", console.RestoreRequest{Bundle: bundle}, &out)
	return out, err
}

func (s *server) job(ctx context.Context, id string) (console.JobSummary, error) {
	var out console.JobSummary
	if !console.JobIDRE.MatchString(id) {
		return out, &apiError{Status: 404, ErrorBody: console.ErrorBody{Code: "job_not_found", Message: "no such job"}}
	}
	err := s.call(ctx, http.MethodGet, "/v1/console/jobs/"+id, nil, &out)
	return out, err
}

// Move signs the order on this computer and hands it to the source. Before
// signing, this computer asks both chips itself: an order goes out only for a
// target that has just proved itself here. When it returns the sealed model and
// its key are on the target, and the target's own restore check is what proves
// the move.
func (a *App) Move(ctx context.Context, from, to *server) (console.MoveResponse, error) {
	var out console.MoveResponse
	src, err := from.refresh(ctx)
	if err != nil {
		return out, from.says(err)
	}
	if _, err := to.refresh(ctx); err != nil {
		return out, to.says(err)
	}
	if src.State.Stop.HolderPublicKeyHex != a.publicKeyHex() {
		return out, errNotHolder
	}
	if src.State.GenomesUnread {
		return out, &apiError{Status: 500, ErrorBody: console.ErrorBody{Code: "state_unreadable", Message: "the source cannot read its sealed models"}}
	}
	bundle := src.State.Newest()
	if bundle == "" {
		return out, &apiError{Status: 409, ErrorBody: console.ErrorBody{Code: "no_genome", Message: "no sealed model on the source"}}
	}
	as, err := a.signsAs(from, src.State.Stop)
	if err != nil {
		return out, err
	}
	var code console.InviteResponse
	if err := to.callJSON(ctx, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: peerName(from.pass.ServerLabel), Role: console.RolePeer, Hours: console.MovePeerHours}, &code); err != nil {
		return out, to.says(err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return out, err
	}
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, a.seed)
	if err != nil {
		return out, err
	}
	defer key.Zeroize()
	now := time.Now().UTC().Truncate(time.Second)
	order, err := console.SignMoveOrder(console.MoveOrder{
		OrderID: hex.EncodeToString(id), IssuedAt: now, ExpiresAt: now.Add(console.MoveOrderMaxAge),
		FromCertSHA256: console.CertSHA256(from.certDER), Bundle: bundle, SigningKeyID: as,
		To: console.MoveTarget{Label: to.pass.ServerLabel, Address: to.pass.Address, ServerCertPEM: to.pass.ServerCertPEM, Pin: to.pass.Pin, JoinCode: code.Code},
	}, key)
	if err != nil {
		return out, err
	}
	raw, err := json.Marshal(order)
	if err != nil {
		return out, err
	}
	err = from.longCall(ctx, http.MethodPost, "/v1/console/move", raw, &out)
	if refusedFor(err, "move_under_way") {
		return out, err // that other move needs the source's place there
	}
	var silent *noAnswer
	switch {
	case errors.As(err, &silent):
		err = fmt.Errorf("%w: %w", errMoveUnheard, err)
	case refusedFor(err, "audit_unavailable"):
		err = fmt.Errorf("%w: %w", errMoveUnrecorded, err)
	}
	// Whatever came of it, the source has no more business on the target's
	// list. A place that is not given up now ends by itself.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_ = to.callJSON(cleanup, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: from.keyHex}, nil)
	return out, err
}

// peerName is the name a source server goes by on a target's list.
func peerName(label string) string {
	var b strings.Builder
	for _, r := range label {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 55 {
			break
		}
	}
	name := strings.TrimSpace(b.String())
	if name == "" {
		name = "Server"
	}
	return name + " (server)"
}

// Invite asks the server for a code and writes a pass from this one: the
// server, its pin and its audit key as this console holds them.
func (a *App) Invite(ctx context.Context, s *server, name string, role console.Role) ([]byte, error) {
	var resp console.InviteResponse
	if err := s.callJSON(ctx, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: name, Role: role}, &resp); err != nil {
		return nil, err
	}
	pass := s.pass
	pass.InviteCode, pass.InviteName, pass.InviteRole, pass.ExpiresAt = resp.Code, name, role, resp.ExpiresAt
	return json.MarshalIndent(pass, "", "  ")
}
