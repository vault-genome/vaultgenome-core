// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// stopOrder is a stop that this person ordered at a server, or its lifting.
type stopOrder struct {
	Stop   bool      `json:"stop"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
	// Ended is how it ended where the person has to know of it, and Why what
	// stood in the way. Serial is the list that is in force by it, where the
	// server has not put that one on its disk.
	Ended  string  `json:"ended,omitempty"`
	Why    *phrase `json:"why,omitempty"`
	Serial uint64  `json:"serial,omitempty"`

	lifts  uint64 // the number of the list the person saw, the one to be lifted
	silent bool   // the server has not answered yet
	over   bool
	after  uint64 // how many checks had been asked when it was over
	cut    context.CancelFunc
	done   chan struct{} // closed once nothing of it goes out any more
}

const (
	endedRefused = "refused"  // nothing has changed at the server
	endedUnknown = "unknown"  // a list went out, and nothing says whether it was taken
	endedNotKept = "not_kept" // in force at the server, and not on its disk
)

const (
	// stopWithin is how long an order is brought to a server that does not
	// answer, and tryWithin how long one request of it is waited for: a
	// connection may be dead, and nothing says so.
	stopWithin = 2 * time.Minute
	tryWithin  = 10 * time.Second
	// stopTries is how often a server is asked for one order how the stop
	// stands there, because another list came to it in between.
	stopTries = 5
)

var (
	errNotHolder   = errors.New("this person does not hold the emergency stop of this server")
	errStopChanged = errors.New("another decision on the stop is in force than the one that was seen: nothing is lifted")
	errNoList      = errors.New("the server shows no stop list in force that this person signed: none is signed after it")
	errOtherName   = errors.New("the server asks for a signature under a name that is not its own: nothing is signed")
	// errOldStands is what a server of v0.15.0 means where it could not write a
	// list to its disk: it goes by its file, which is the list before that one.
	errOldStands = errors.New("the server could not write the decision to its disk, and goes by the one before it")
	errUnsaid    = errors.New("the server could not write the stop list, and does not say which one it goes by")
)

// tookStop is a list that the server took from this computer. Until a check
// that was asked after that has shown how the stop stands there, this is how:
// whatever one that was asked before comes to, and where the next one comes to
// nothing.
type tookStop struct {
	at    time.Time
	after uint64 // how many checks had been asked by then
	state console.StopState
}

// stopNow is the stop of this server as this run of the program knows it to
// stand, and when the server took it where no check has shown it since; nil
// where nothing is known. Called with mu held.
func (k *known) stopNow() (*console.StopState, time.Time) {
	switch {
	case k.took != nil:
		return &k.took.state, k.took.at
	case k.last != nil:
		return &k.last.State.Stop, time.Time{}
	}
	return nil, time.Time{}
}

// settle has a check's answer in place of what this program could only take to
// be so when it asked for it: the list the server took from here, and an order
// that failed, where the server stands as the person wanted it all the same. A
// list that is not on the server's disk is told of for as long as it is the one
// in force. Called with mu held.
func (k *known) settle(res *checkResult) {
	now := &res.State.Stop
	if k.took != nil && res.n > k.took.after {
		k.took = nil
	}
	if k.took == nil && tellsStop(now) && !unnamed(now) {
		k.stood = now
	}
	o := k.order
	if o == nil || res.n <= o.after || now.Error != "" {
		return
	}
	switch o.Ended {
	case endedRefused, endedUnknown:
		if now.StopAll == o.Stop {
			k.order = nil
		}
	case endedNotKept:
		if now.Serial != o.Serial {
			k.order = nil
		}
	}
}

// tellsStop says that a server gives the list its stop stands by: one that
// cannot read what is in its place may still have that list on its record.
func tellsStop(stop *console.StopState) bool { return stop.Error == "" || len(stop.List) > 0 }

// unnamed says that a server cannot read who holds its stop. That is not to
// say that nobody does.
func unnamed(stop *console.StopState) bool { return stop.Error != "" && stop.HolderPublicKeyHex == "" }

// noList says that a server has no stop list, and knows of none that it had:
// whoever holds its stop has yet to say whether it is stopped, and it gives out
// nothing until they do.
func noList(stop *console.StopState) bool {
	return stop.Error != "" && stop.Serial == 0 && stop.HolderPublicKeyHex != ""
}

// holder is who holds the stop of this server, as far as is known: whoever held
// it before, where the server cannot read that. known is false where nothing
// says it. Called with mu held.
func (k *known) holder() (keyHex string, known bool) {
	now, _ := k.stopNow()
	if now == nil || unnamed(now) {
		now = k.stood
	}
	if now == nil {
		return "", false
	}
	return now.HolderPublicKeyHex, true
}

// orderStop has the stop set at a server, or the one of number lifts lifted, in
// place of what was ordered there before and is still under way. It waits for
// nothing: the pages are told how it goes (Acts). And no order waits for this
// computer's disk.
func (a *App) orderStop(s *server, stop bool, reason string, lifts uint64) error {
	ctx, enough := context.WithCancel(context.Background())
	alive, leave := context.WithCancel(a.alive)
	o := &stopOrder{
		Stop: stop, Reason: reason, At: time.Now().UTC(), lifts: lifts,
		done: make(chan struct{}), cut: func() { enough(); leave() },
	}
	var before *stopOrder
	s.with(func() { before, s.order = s.order, o })
	err := a.begin(func() {
		defer o.cut()
		if before != nil && before.done != nil {
			before.cut()
			<-before.done
		}
		var noted sync.WaitGroup
		noted.Go(s.keepActs)
		within, late := context.WithTimeout(ctx, stopWithin)
		defer late()
		list, unheard, err := a.carry(within, s, o)
		s.note(func() {
			o.over, o.after = true, s.asked
			switch {
			case list != nil:
				s.took, s.stood = &tookStop{at: time.Now(), after: s.asked, state: *list}, list
				if err != nil {
					o.Ended, o.Serial = endedNotKept, list.Serial
				}
			case unheard:
				o.Ended = endedUnknown
			default:
				o.Ended = endedRefused
			}
			if err != nil {
				o.Why = inBoth(func(lang string) string { return plainError(lang, err) })
			}
		})
		close(o.done)
		noted.Wait()
		s.keepActs()
		look, over := context.WithTimeout(alive, patience)
		defer over()
		_, _ = a.newest(s).refresh(look)
	})
	if err != nil {
		s.with(func() { s.order = before })
	}
	return err
}

// carry brings an order to the server, and gives the list that is in force
// there by it. unheard says that one went out, and that nothing since then has
// shown whether the server took it.
//
// A stop follows the list that was last known to be in force there, and so it
// waits for no answer of the chip. A server that has another one refuses that
// stop, is asked how its own stands, and gets one that follows this. What is not
// answered goes out again and again: the same list, for the server may have
// taken it.
func (a *App) carry(ctx context.Context, s *server, o *stopOrder) (took *console.StopState, unheard bool, err error) {
	var (
		next    *console.StopState // the list on its way
		gone    *console.StopState // the one before it, which the server refused
		refusal error              // what it said to that one
		asked   int                // how often it was asked how the stop stands
	)
	if o.Stop {
		var stood *console.StopState
		s.with(func() { stood = s.stood })
		if stood != nil { // where none can follow this one, the server may show one that can be followed
			next, _ = a.signStop(s, *stood, true, o.Reason)
		}
	}
	for {
		s = a.newest(s)
		if next == nil {
			asked++
			var now *console.StopState
			if now, err = s.stopThere(ctx, o.Stop); err == nil {
				if gone != nil && bytes.Equal(now.List, gone.List) {
					return gone, false, nil // the server had taken it, and its answer was lost
				}
				unheard = unheard && !tellsStop(now)
				switch {
				case !o.Stop && now.Serial != o.lifts:
					return nil, unheard, errStopChanged
				case !unnamed(now):
					next, err = a.signStop(s, *now, o.Stop, o.Reason) // what is not signed is the end of it
				case refusal != nil:
					return nil, unheard, refusal
				default:
					return nil, unheard, &apiError{Status: http.StatusConflict, ErrorBody: console.ErrorBody{Code: "stop_key_unreadable", Message: now.Error}}
				}
			}
		}
		if next != nil {
			err = s.bringStop(ctx, next)
			var refused *apiError
			if refusedFor(err, "list_old") || refusedFor(err, "list_not_written") {
				s.with(func() { s.usedUp = max(s.usedUp, next.Serial) })
			}
			switch {
			case err == nil:
				return next, false, nil
			case refusedFor(err, "list_not_written") && next.SignAs != "":
				return next, false, err // it goes by it all the same
			case refusedFor(err, "list_not_written"):
				// One of v0.15.0 goes by the list before it, unless it was
				// brought up to date since it was last asked.
				now, silent := s.stopThere(ctx, o.Stop)
				switch {
				case silent != nil:
					return nil, true, errUnsaid
				case bytes.Equal(now.List, next.List):
					return next, false, err
				}
				return nil, false, errOldStands
			case errors.As(err, &refused) && (asked == 0 || refused.Code == "list_old" && asked < stopTries):
				gone, next, refusal = next, nil, err
				s.with(func() { o.silent = false })
				continue
			}
		}
		var silent *noAnswer
		if !errors.As(err, &silent) {
			return nil, unheard, err
		}
		unheard = unheard || next != nil
		s.with(func() { o.silent = true })
		select {
		case <-ctx.Done():
			return nil, unheard, err
		case <-time.After(time.Second):
		}
	}
}

// stopThere is how the stop stands at the server now. For a stop to be lifted
// the server has to prove itself. For one to be set its own word is enough, and
// the maker of its chip is not waited for: only the server of the pass answers
// under its certificate, the list that is followed is held to this person's key
// (nextStop), and all that a signed stop can do in anybody's hands is to stop.
func (s *server) stopThere(ctx context.Context, stop bool) (*console.StopState, error) {
	if !stop {
		res, err := s.check(ctx)
		if err != nil {
			return nil, err
		}
		return &res.State.Stop, nil
	}
	ctx, enough := context.WithTimeout(ctx, tryWithin)
	defer enough()
	_, says, err := s.itself(ctx)
	if err != nil {
		return nil, err
	}
	var now console.State
	if err := json.Unmarshal(says.State, &now); err != nil {
		return nil, err
	}
	return &now.Stop, nil
}

// signsFirst has this person sign the first stop list of a server whose stop
// they hold (signStop signs none for anybody else): it stops nothing, and until
// the server has it nothing is released there. By itself that is done only for a
// server that proved itself and never had a list: one that is gone may have been
// a stop, and to lift that is for a person to decide (noList).
func (a *App) signsFirst(ctx context.Context, s *server, res *checkResult) (signed bool) {
	never := false
	s.with(func() { never = s.neverListed(res) })
	return never && a.setStop(ctx, s, res.State.Stop, false, "") == nil
}

// neverListed says that the server of that check never had a stop list, as far
// as it can be told: it has none, this computer knows of none, and its log was
// read whole and names none. One of v0.15.0 reads no more of its log than the
// segment it writes now, and does not say so: that one is held to the journal,
// as this check verified it from its first record on. Called with mu held.
func (k *known) neverListed(res *checkResult) bool {
	now := &res.State.Stop
	if now.Serial != 0 || k.stood != nil && k.stood.Serial != 0 {
		return false
	}
	if now.SignAs != "" {
		return !now.LogUnread
	}
	return k.read == res.n && k.journalErr == nil && k.wrong == nil && k.first == 0 && revocation.OnRecord(k.events).Serial == 0
}

// setStop signs the list that follows cur, and brings it to the server once.
func (a *App) setStop(ctx context.Context, s *server, cur console.StopState, stop bool, reason string) error {
	next, err := a.signStop(s, cur, stop, reason)
	if err != nil {
		return err
	}
	return s.bringStop(ctx, next)
}

// bringStop brings a signed list to the server, once.
func (s *server) bringStop(ctx context.Context, list *console.StopState) error {
	ctx, enough := context.WithTimeout(ctx, tryWithin)
	defer enough()
	return s.call(ctx, http.MethodPut, "/v1/console/stop", list.List, nil)
}

// signStop signs the list that follows the one in force, on this computer: the
// server can verify such a list, and cannot make one. Its number is above every
// one that is used up there too: a server of v0.15.0 may have a list on its
// record and not in force, and takes none that is not above that one.
func (a *App) signStop(s *server, cur console.StopState, stop bool, reason string) (*console.StopState, error) {
	if cur.HolderPublicKeyHex != a.publicKeyHex() {
		return nil, errNotHolder
	}
	as, err := a.signsAs(s, cur)
	if err != nil {
		return nil, err
	}
	above := uint64(0)
	s.with(func() { above = s.usedUp })
	next, err := nextStop(cur, above, crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: a.publicKey()}, as, stop, reason, time.Now())
	if err != nil {
		return nil, err
	}
	signed, err := a.signList(next)
	if err != nil {
		return nil, err
	}
	return &console.StopState{
		HolderPublicKeyHex: a.publicKeyHex(), KeyID: as, SignAs: cur.SignAs,
		Serial: signed.Serial, StopAll: signed.StopAll, Reason: signed.Reason, IssuedAt: signed.IssuedAt, List: signed.raw,
	}, nil
}

// signsAs is the name this person signs a server's lists and orders under: the
// server's own (console.StopKeyIDAt). One of v0.15.0 has none, and goes by the
// name it was configured with. The server is not believed in it: a signature
// under another server's name, or under the one that a fleet's operator signs
// for the fleet (signsForFleet), would be good there.
func (a *App) signsAs(s *server, cur console.StopState) (string, error) {
	as := cur.SignAs
	if as == "" {
		as = cur.KeyID
	}
	if strings.HasSuffix(as, "@"+console.CertSHA256(s.certDER)) {
		return as, nil
	}
	if strings.Contains(as, "@") || a.signsForFleet(as) {
		return "", fmt.Errorf("%w (%q)", errOtherName, as)
	}
	return as, nil
}

// signsForFleet says that this person signs for their fleet under that name. So
// they may where the fleet could not be opened, and nothing says under which:
// then only a name that a server's console is configured with is none of it.
func (a *App) signsForFleet(name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fleet == nil {
		return a.fleetUnread && !strings.HasPrefix(name, console.StopKeyID)
	}
	return a.fleet.operator && name == a.fleet.pass.OperatorKeyID
}

// nextStop is the list that follows the one in force: the stop set or
// lifted, and what the list in force revokes and removes carried as it is,
// for a list leaves out nothing the person did not ask it to — a removal
// it left out would be withdrawn. The list in force is held to this
// person's key first: what is carried is what they signed. A server that
// has a list in force and does not give it, or gives one that is not
// theirs, gets nothing signed. Before the first list there is nothing to
// carry: one of number 1 is taken by a server that has none, and by no other.
// The number is above the one in force, and above.
func nextStop(cur console.StopState, above uint64, pub crypto.SuitePublicKey, as string, stop bool, reason string, now time.Time) (revocation.List, error) {
	next := revocation.List{Serial: max(cur.Serial, above) + 1, IssuedAt: now.UTC().Truncate(time.Second), StopAll: stop, Reason: reason, SigningKeyID: as}
	if len(cur.List) == 0 {
		switch {
		case next.Serial == 1:
			return next, nil
		case cur.Error != "":
			return revocation.List{}, fmt.Errorf("%w: the server cannot read it (%s)", errNoList, cur.Error)
		}
		return revocation.List{}, fmt.Errorf("%w: the server does not give it", errNoList)
	}
	inForce, err := revocation.Parse(cur.List, pub, cur.KeyID)
	if err != nil {
		return revocation.List{}, fmt.Errorf("%w: %w", errNoList, err)
	}
	if inForce.Serial != cur.Serial {
		return revocation.List{}, fmt.Errorf("%w: it is of serial %d, and the server says %d", errNoList, inForce.Serial, cur.Serial)
	}
	next.RevokedMeasurements, next.RemovedCustodians = inForce.RevokedMeasurements, inForce.RemovedCustodians
	return next, nil
}
