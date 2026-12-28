// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// A person's fleet (ADR 0046). The machines that keep the fleet's keys are
// asked from this computer, each for itself, once a second while the page is
// open. Each issued the certificate its listener shows, under the key the
// operator's policy names for it, so that a question, a code or a stop goes to
// that machine or to nobody. What they answer is held to the policy's keys
// too, and put together here (console.FleetPass.See). Whoever holds the
// operator's key signs the stop here, and it goes to every one of the
// machines, each on its own connection, until it has it.

const (
	// askEvery is how often each machine is asked, and askWithin how long it
	// has to answer.
	askEvery  = time.Second
	askWithin = 5 * time.Second
	// watchedFor is how long after the page last asked for the fleet the
	// machines are asked still.
	watchedFor = 10 * time.Second
	// passAgain is how long after a machine said that it cannot take this
	// person's pass it is brought to it again: what is wrong there somebody
	// has to put right.
	passAgain = time.Minute
	// bringAgain is how long a list that a machine refused is not brought to
	// it again.
	bringAgain = 10 * time.Second
	// maxAnswer bounds what a machine answers with, besides a view.
	maxAnswer = 1 << 20
)

// What a person is told who opens a pass, or presses a button, that this
// console does not take.
var (
	errNoFleet      = errors.New("this console has the pass of no fleet")
	errAnotherFleet = errors.New("this console has the pass of another fleet")
	errOlderPass    = errors.New("the pass is older than the one this console has")
	errNotOperator  = errors.New("this person does not hold the operator's key")
	errTooFewToLift = errors.New("fewer of the custodians answer than it takes to know the stop list in force")
)

// unproven is an answer of a machine that does not verify.
type unproven struct{ err error }

func (e *unproven) Error() string { return e.err.Error() }
func (e *unproven) Unwrap() error { return e.err }

// passUntaken is a machine's word that it cannot take this person's pass, for
// a reason of its own.
type passUntaken struct {
	err error
	at  time.Time
}

func (e *passUntaken) Error() string { return e.err.Error() }

// fleet is the fleet this person watches.
type fleet struct {
	app  *App
	pass console.FleetPass
	// operator says that this person holds the operator's key.
	operator bool
	machines []*machine

	mu      sync.Mutex
	stops   stopLists
	watched time.Time
	// outrun is since when the primary is known to be at work under a list
	// that no machine told of, of a higher number than the stop that was
	// signed here last; zero while it is not.
	outrun time.Time

	ended context.CancelFunc
	runs  sync.WaitGroup
}

// machine is one machine that keeps the fleet's keys, as this computer
// reaches it.
type machine struct {
	fleet  *fleet
	id     string // its signing key ID, as the policy names it
	at     string // where it answers
	client *http.Client
	// look and carry wake the two that attend it.
	look, carry chan struct{}

	// Under the fleet's lock. code lets this person in, once, and untaken is
	// the machine's last word that it cannot take it, if any. told is what the
	// machine told last, state what the last question to it came to, and
	// policy the policy it stands under, where that is another.
	code    string
	untaken *passUntaken
	told    *console.Told
	state   console.MachineState
	policy  uint64
	// holds is the number of the stop list it holds, 0 where it can read
	// none, unrecorded that its record does not have that list yet, listed when
	// it last said so, and refused the one it did not take, until then.
	holds      uint64
	unrecorded bool
	listed     time.Time
	refused    uint64
	until      time.Time
}

func (a *App) fleetPath() string { return filepath.Join(a.dir, "fleet.json") }
func (a *App) stopsPath() string { return filepath.Join(a.dir, "fleet-stops.json") }

// Fleet is the fleet this person has the pass of; nil for none.
func (a *App) Fleet() *fleet {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.fleet
}

// loadFleet takes up the fleet whose pass this console keeps.
func (a *App) loadFleet() error {
	raw, err := os.ReadFile(a.fleetPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	pass, err := console.ParseFleetPass(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", a.fleetPath(), err)
	}
	a.fleet, err = a.newFleet(pass)
	return err
}

// errStopsUnread says that the lists the operator signed here cannot be read.
// The fleet is not opened without them: one may not have reached the custodians.
var errStopsUnread = errors.New("the stop lists of the fleet that this computer keeps cannot be read")

// newFleet is the fleet of a pass, with the stop lists of it this console
// keeps. Nobody is asked yet.
func (a *App) newFleet(pass console.FleetPass) (*fleet, error) {
	f := &fleet{app: a, pass: pass, operator: console.PublicKeyHex(pass.Operator().Bytes) == a.publicKeyHex()}
	raw, err := os.ReadFile(a.stopsPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errStopsUnread, err)
	default:
		if f.stops, err = readStopLists(raw, pass.Operator(), pass.OperatorKeyID); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", errStopsUnread, a.stopsPath(), err)
		}
	}
	policy := pass.Policy()
	for _, named := range pass.Machines {
		issuer, err := policy.ConsoleIssuer(named.SigningKeyID)
		if err != nil {
			return nil, err
		}
		f.machines = append(f.machines, &machine{fleet: f, id: named.SigningKeyID, at: named.Address, code: named.InviteCode, state: console.MachineAsking,
			client: a.caller(issuer, askWithin), look: make(chan struct{}, 1), carry: make(chan struct{}, 1)})
	}
	return f, nil
}

// Open takes a pass a person opened: of a fleet, or of one server.
func (a *App) Open(raw []byte) error {
	if console.IsFleetPass(raw) {
		return a.openFleet(raw)
	}
	_, err := a.Join(raw)
	return err
}

// openFleet takes the pass of a fleet. A console watches one fleet: a later
// pass of the same operator takes the place of the one before.
func (a *App) openFleet(raw []byte) error {
	pass, err := console.ParseFleetPass(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	was := a.fleet
	if was != nil {
		if err := was.followedBy(pass); err != nil {
			return err
		}
		was.close()
	}
	next, err := a.newFleet(pass)
	if err == nil {
		next.takeOver(was)
		err = next.keepPass()
	}
	if err == nil {
		a.fleet = next
		a.unopened = slices.DeleteFunc(a.unopened, func(u unopened) bool { return u.fleet })
	}
	if a.attending && a.fleet != nil {
		a.fleet.attend()
	}
	return err
}

// followedBy says why a pass does not take the place of this fleet's.
func (f *fleet) followedBy(pass console.FleetPass) error {
	now, before := pass.Policy(), f.pass.Policy()
	switch {
	case pass.OperatorKeyID != f.pass.OperatorKeyID, pass.Operator().Suite != f.pass.Operator().Suite, !bytes.Equal(pass.Operator().Bytes, f.pass.Operator().Bytes):
		return errAnotherFleet
	case now.Serial < before.Serial, now.Serial == before.Serial && !bytes.Equal(now.Digest(), before.Digest()):
		return errOlderPass
	}
	return nil
}

// takeOver has a code of the pass before used still, where this one has none
// for the machine.
func (f *fleet) takeOver(was *fleet) {
	if was == nil {
		return
	}
	for _, m := range f.machines {
		for _, old := range was.machines {
			if old.id == m.id && m.code == "" {
				m.code = old.code
			}
		}
	}
}

// keepPass writes the pass where the next start of this console reads it,
// without the codes that were used.
func (f *fleet) keepPass() error {
	pass := f.pass
	pass.Machines = nil
	for _, m := range f.machines {
		pass.Machines = append(pass.Machines, console.FleetMachine{SigningKeyID: m.id, Address: m.at, InviteCode: m.code})
	}
	raw, err := json.MarshalIndent(pass, "", "  ")
	if err != nil {
		return err
	}
	return durable.Replace(f.app.fleetPath(), raw, 0o600)
}

// attend has the machines of this person's fleet asked while the page is
// open, and brought the operator's lists, until close: of the fleet they have,
// and of the one whose pass they open.
func (a *App) attend() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.attending = true; a.fleet != nil {
		a.fleet.attend()
	}
}

func (a *App) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.attending = false; a.fleet != nil {
		a.fleet.close()
	}
}

// bringing says that a list the operator signed here is on its way: this
// program does not leave before it has arrived.
func (a *App) bringing() bool {
	f := a.Fleet()
	return f != nil && f.bringing()
}

// attend has every machine asked, and brought the operator's lists, until
// close.
func (f *fleet) attend() {
	ctx, cancel := context.WithCancel(context.Background())
	f.ended = cancel
	for _, m := range f.machines {
		f.runs.Go(func() { every(ctx, m.look, m.ask) })
		// A list goes beside the questions, so that a stop waits for none.
		f.runs.Go(func() { every(ctx, m.carry, m.bring) })
	}
}

// close ends what attend began, and waits for it.
func (f *fleet) close() {
	if f.ended != nil {
		f.ended()
		f.runs.Wait()
		for _, m := range f.machines {
			m.client.CloseIdleConnections()
		}
	}
}

// every does something once a second, and at once when it is woken.
func every(ctx context.Context, woken <-chan struct{}, do func(context.Context)) {
	for {
		do(ctx)
		select {
		case <-ctx.Done():
			return
		case <-woken:
		case <-time.After(askEvery):
		}
	}
}

func wake(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// wallClock is now, by the clock on the wall: the other one stands still
// while a computer sleeps, and an answer from before would look new.
func wallClock() time.Time { return time.Now().Round(0) }

// lately says whether that was less than so long ago: never what is still to
// come, where the clock was set back in between.
func lately(then time.Time, within time.Duration) bool {
	ago := wallClock().Sub(then)
	return ago >= 0 && ago < within
}

// See is the fleet as this person's screen draws it now. Whoever asks has the
// machines asked for a while from then on, and anew where they were not
// being asked.
func (f *fleet) See() console.FleetShown {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !lately(f.watched, watchedFor) {
		for _, m := range f.machines {
			m.told, m.state = nil, console.MachineAsking
			wake(m.look)
		}
	}
	f.watched = wallClock()
	return f.now()
}

// now is what the machines told, put together. The fleet's lock is held.
func (f *fleet) now() console.FleetShown {
	asked := make([]console.Asked, len(f.machines))
	for i, m := range f.machines {
		asked[i] = console.Asked{Told: m.told, State: m.state, Policy: m.policy, Holds: m.holds, NotRecorded: m.unrecorded}
	}
	var last *revocation.List
	if newest := f.stops.newest(); newest != nil {
		last = &newest.List
	}
	return f.pass.See(asked, last, wallClock())
}

// ask has the machine tell of the fleet, while the page is open, and while a
// list is on its way: to it, to its record, or, where it has not said yet
// which it holds, perhaps to it.
func (m *machine) ask(ctx context.Context) {
	f := m.fleet
	f.mu.Lock()
	wanted := lately(f.watched, watchedFor) || m.lacks() != nil || (m.unrecorded || m.listed.IsZero()) && f.onItsWay()
	f.mu.Unlock()
	if !wanted {
		return
	}
	told, err := m.question(ctx)
	if ctx.Err() == nil {
		m.came(told, err)
	}
}

// question is one question to the machine, and its answer, held to the keys
// it is under.
func (m *machine) question(ctx context.Context) (*console.Told, error) {
	untaken, err := m.join(ctx)
	if err != nil {
		return nil, err
	}
	nonce, asked, err := challenge()
	if err != nil {
		return nil, err
	}
	raw, err := m.call(ctx, http.MethodPost, console.FleetPath, asked, failover.MaxFleetViewBytes+1)
	if untaken != nil && stateOf(err) == console.MachineClosed {
		return nil, untaken // the pass would have let them in
	}
	if err != nil {
		return nil, err
	}
	told, err := m.fleet.pass.Take(raw, m.id, failover.ConsoleAsk{Asker: m.fleet.app.publicKeyHex(), Nonce: nonce}, wallClock())
	var under *failover.OtherPolicyError
	if err != nil && !errors.As(err, &under) {
		return nil, &unproven{err}
	}
	return told, err
}

// challenge is a number to ask with, and the request that asks with it.
func challenge() (nonce, asked []byte, err error) {
	nonce = make([]byte, console.NonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	asked, err = json.Marshal(console.CheckRequest{NonceHex: hex.EncodeToString(nonce)})
	return nonce, asked, err
}

// join uses the code the pass has for this machine, once: from then on the
// machine knows this person by their key. The operator needs none, and leaves
// it to the person it was made for. A machine that said that it cannot take the
// code is brought it again a minute later (passUntaken).
func (m *machine) join(ctx context.Context) (*passUntaken, error) {
	f := m.fleet
	f.mu.Lock()
	code, untaken := m.code, m.untaken
	f.mu.Unlock()
	switch {
	case code == "" || f.operator:
		return nil, nil
	case untaken != nil && lately(untaken.at, passAgain):
		return untaken, nil
	}
	asked, err := json.Marshal(console.JoinRequest{Code: code})
	if err != nil {
		return nil, err
	}
	_, err = m.call(ctx, http.MethodPost, "/v1/console/join", asked, maxAnswer)
	f.mu.Lock()
	defer f.mu.Unlock()
	var said *apiError
	if errors.As(err, &said) {
		switch said.Code {
		case "invite_unknown", "invite_expired":
			err = nil // a code that is of no use now: whether this person is let in, the question tells
		case "invite_unreadable", "invite_not_consumed", "people_not_written":
			m.untaken = &passUntaken{err, wallClock()}
			return m.untaken, nil // and so it does here
		}
	}
	if err != nil {
		return nil, err
	}
	m.code, m.untaken = "", nil
	return nil, f.keepPass()
}

// came takes what a question to the machine came to.
func (m *machine) came(told *console.Told, err error) {
	f := m.fleet
	f.mu.Lock()
	defer f.mu.Unlock()
	m.state = stateOf(err)
	stop := f.stopAt(told, err)
	m.policy = stop.policy
	switch m.state {
	case console.MachineAnswers:
		m.told = told
	case console.MachineOtherPolicy, console.MachineClosed, console.MachinePassUntaken, console.MachineUnproven:
		m.told = nil
	}
	// What a machine told that is silent or busy now counts for a while yet
	// (console.AnswerKept).
	switch {
	case stop.list != nil:
		m.lists(*stop.list, stop.unrecorded)
	case stop.unread:
		m.holds, m.unrecorded, m.listed = 0, false, wallClock()
	}
	if m.state == console.MachineAnswers {
		f.overtake()
	}
}

// stopToldOf is what a machine says of the stop list it goes by.
type stopToldOf struct {
	list       *signedList // nil where it says none
	unrecorded bool        // its record does not have that list yet
	unread     bool        // it says that it can read none
	policy     uint64      // the one it stands under, where that is another than the pass's
}

// stopAt is what a question to a machine told of its stop list. One that
// stands under another policy than the pass's tells of no fleet, and of its
// list all the same.
func (f *fleet) stopAt(told *console.Told, err error) (t stopToldOf) {
	if err == nil {
		if told.Stop != nil {
			t.list = &signedList{List: *told.Stop, raw: told.View.Stop.List}
		}
		t.unrecorded, t.unread = told.View.Stop.NotRecorded != "", t.list == nil
		return t
	}
	var under *failover.OtherPolicyError
	if !errors.As(err, &under) {
		return t
	}
	if l, ok, err := under.Stop.InForce(f.pass.Operator(), f.pass.OperatorKeyID); err == nil && ok {
		t.list = &signedList{List: l, raw: under.Stop.List}
	}
	t.unrecorded, t.unread, t.policy = under.Stop.NotRecorded != "", under.Stop.Error != "", under.PolicySerial
	return t
}

// check asks every machine once, all of them at the same time, and gives the
// fleet as the page draws it. The page may be open meanwhile, in a program of
// its own that keeps the operator's lists and brings them: here none is kept,
// signed or brought.
func (f *fleet) check(ctx context.Context) console.FleetShown {
	asked, stops := make([]console.Asked, len(f.machines)), make([]stopToldOf, len(f.machines))
	var asking sync.WaitGroup
	for i, m := range f.machines {
		asking.Go(func() {
			told, err := m.question(ctx)
			stops[i] = f.stopAt(told, err)
			asked[i] = console.Asked{Told: told, State: stateOf(err), Policy: stops[i].policy, NotRecorded: stops[i].unrecorded}
		})
	}
	asking.Wait()
	f.mu.Lock()
	newest := f.stops.newest()
	f.mu.Unlock()
	for _, s := range stops {
		if s.list != nil && (newest == nil || s.list.Serial > newest.Serial) {
			newest = s.list
		}
	}
	if newest == nil {
		return f.pass.See(asked, nil, wallClock())
	}
	for i, s := range stops {
		// Who holds an older list does not hold the newest, nor who holds
		// another of its number: two may have one, signed without knowing of
		// each other (stopLists.learn).
		if s.list != nil && newest.is(s.list.List) {
			asked[i].Holds = s.list.Serial
		}
	}
	return f.pass.See(asked, &newest.List, wallClock())
}

// proved says whether every machine of the custody answered for itself, and
// as many custodians as give a key back agree on where the model is. Of one
// that was replaced nothing is asked any more.
func proved(shown console.FleetShown) bool {
	return shown.Primary != 0 && !slices.ContainsFunc(shown.Custodians, func(c console.CustodianShown) bool {
		return c.State != console.MachineAnswers && c.State != console.MachineReplaced
	})
}

// stateOf is what a question to a machine came to, in one word.
func stateOf(err error) console.MachineState {
	var (
		under   *failover.OtherPolicyError
		untaken *passUntaken
		fake    *unproven
		another *tls.CertificateVerificationError
		noTLS   tls.RecordHeaderError
		said    *apiError
	)
	switch {
	case err == nil:
		return console.MachineAnswers
	case errors.As(err, &under):
		return console.MachineOtherPolicy
	case errors.As(err, &untaken):
		return console.MachinePassUntaken
	case errors.As(err, &fake), errors.As(err, &another), errors.As(err, &noTLS), errors.Is(err, http.ErrSchemeMismatch):
		return console.MachineUnproven
	case errors.As(err, &said) && said.Status == http.StatusForbidden:
		return console.MachineClosed
	case errors.As(err, &said):
		return console.MachineBusy
	}
	return console.MachineSilent
}

// overtake has the stop that was signed here last signed again, where the
// primary is at work under a list of a higher number: it takes only one of a
// higher number still. It has that list of a machine that does not answer
// now, once each that does has said since which it holds. The fleet's lock is
// held.
func (f *fleet) overtake() {
	shown, mine := f.now(), f.stops.mine()
	if shown.State != console.FleetStopping || mine == nil || mine != f.stops.newest() || !f.stops.unseen(shown.Under) {
		f.outrun = time.Time{}
		return
	}
	if f.outrun.IsZero() {
		f.outrun = wallClock()
	}
	for _, m := range f.machines {
		if m.state == console.MachineAnswers && !m.told.At.After(f.outrun) {
			return
		}
	}
	if err := f.sign(true); err != nil {
		complain("the stop lists of the fleet", err)
	}
}

// call makes one request of the machine.
func (m *machine) call(ctx context.Context, method, path string, body []byte, most int64) ([]byte, error) {
	return exchange(ctx, m.client, method, "https://"+m.at+path, body, most)
}

// Stop signs the operator's next list, which stops everything or lifts the
// stop, and has it brought to every machine. A stop needs nobody's answer.
// To lift one takes answers of as many custodians as give a key back: a list
// that is in force on fewer than would keep them from it stops nothing.
func (f *fleet) Stop(stop bool) error {
	if !f.operator {
		return errNotOperator
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops.press()
	if f.stops.says(stop, f.now().Under) {
		return nil
	}
	if !stop && f.listing() < f.pass.Policy().Custody.Threshold {
		return errTooFewToLift
	}
	return f.sign(stop)
}

// listing is how many custodians said lately which list they hold. The
// fleet's lock is held.
func (f *fleet) listing() int {
	n := 0
	for i, m := range f.machines {
		if f.placed(i) && lately(m.listed, console.AnswerKept) {
			n++
		}
	}
	return n
}

// placed says whether machine i holds a custodian's place: as it told last,
// or else as the policy names it.
func (f *fleet) placed(i int) bool {
	if told := f.machines[i].told; told != nil {
		return told.View.Ring != nil
	}
	return i < len(f.pass.Policy().Custody.Custodians)
}

// sign signs the list that follows all that are known, and has it brought to
// every machine. A stop goes out though it cannot be kept here; any other
// list is kept first, as at the custodians. The fleet's lock is held.
func (f *fleet) sign(stop bool) error {
	l, err := f.app.signList(f.stops.next(stop, f.now().Under, f.pass.OperatorKeyID, wallClock()))
	if err != nil {
		return err
	}
	was := f.stops
	f.stops.signed(l)
	if err := f.keepStops(); err != nil {
		if !stop {
			f.stops = was
			return err
		}
		complain("the stop lists of the fleet", err)
	}
	for _, m := range f.machines {
		wake(m.carry)
	}
	return nil
}

// keepStops keeps the lists on this computer, each in the bytes it was signed
// in: the machines have the digest of those bytes on their logs, and one that
// is brought the list after a start of this program has the same. The fleet's
// lock is held.
func (f *fleet) keepStops() error {
	raw, err := json.MarshalIndent(f.stops, "", "  ")
	if err != nil {
		return err
	}
	return durable.Replace(f.app.stopsPath(), raw, 0o600)
}

// lists takes the list the machine holds, and whether its record does not have
// it yet. The fleet's lock is held.
func (m *machine) lists(l signedList, unrecorded bool) {
	f := m.fleet
	m.holds, m.unrecorded, m.listed = l.Serial, unrecorded, wallClock()
	again, stop, news := f.stops.learn(l)
	if newest := f.stops.newest(); newest.Serial > f.stops.Arrived && f.arrived(newest) {
		f.stops.Arrived, news = newest.Serial, true
	}
	var err error
	switch {
	case again && f.operator:
		err = f.sign(stop)
	case news:
		err = f.keepStops()
	}
	if err != nil {
		complain("the stop lists of the fleet", err)
	}
}

// complain says what went wrong with something, where nobody asked for it.
func complain(with string, err error) { fmt.Fprintf(os.Stderr, "vgconsole: %s: %v\n", with, err) }

// arrived says whether that list, the operator's newest, is in force to stay.
// A stop is, once fewer custodians lack it than give a key back, and any other
// list once as many hold it. One that goes by a stop and does not have it on
// its record yet may still lose it, and counts as lacking it. The fleet's lock
// is held.
func (f *fleet) arrived(newest *signedList) bool {
	holding, lacking, needed := 0, 0, f.pass.Policy().Custody.Threshold
	for i, m := range f.machines {
		switch {
		case !f.placed(i):
		case m.holds >= newest.Serial && !m.unrecorded:
			holding++
		default:
			lacking++
		}
	}
	if newest.StopAll {
		return lacking < needed
	}
	return holding >= needed
}

// lacks is the operator's newest list, where this person is who brings it and
// the machine is not known to hold it. A stop on its way goes to a machine
// that has not said yet which it holds, too. Any other list waits until it
// has: it may be the very one that is there, and the machine would record an
// act of the operator's that nobody did. The fleet's lock is held.
func (m *machine) lacks() *signedList {
	f := m.fleet
	newest := f.stops.newest()
	switch {
	case !f.operator, newest == nil, m.holds >= newest.Serial, m.listed.IsZero() && (!newest.StopAll || newest.Serial <= f.stops.Arrived):
		return nil
	}
	return newest
}

// bring brings the machine the operator's newest list, where it has another.
func (m *machine) bring(ctx context.Context) {
	f := m.fleet
	f.mu.Lock()
	list := m.lacks()
	if list != nil && list.Serial == m.refused && wallClock().Before(m.until) {
		list = nil
	}
	f.mu.Unlock()
	if list == nil {
		return
	}
	raw, err := m.call(ctx, http.MethodPut, "/v1/console/stop", list.raw, maxAnswer)
	f.mu.Lock()
	defer f.mu.Unlock()
	var (
		said *apiError
		now  console.StopState
	)
	switch {
	case err == nil:
		m.lists(*list, json.Unmarshal(raw, &now) != nil || now.NotRecorded != "")
	case errors.As(err, &said) && said.Status < http.StatusInternalServerError:
		m.refused, m.until = list.Serial, wallClock().Add(bringAgain)
	}
}

// bringing says that the operator's newest list is on its way from here
// (onItsWay).
func (f *fleet) bringing() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.onItsWay()
}

// onItsWay says that the operator's newest list is on its way from here, and
// has not arrived yet. The fleet's lock is held.
func (f *fleet) onItsWay() bool { return f.operator && f.stops.last() > f.stops.Arrived }
