// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The list that follows the one in force sets or lifts the stop, and
// carries what the list in force revokes and removes as it is: a removal
// it left out would be withdrawn. What is carried is what this person
// signed; a server that does not give the list in force, or gives another
// one, gets nothing signed.
func TestNextStop_CarriesWhatTheListInForceRevokesAndRemoves(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	now := time.Date(2026, 11, 22, 17, 0, 0, 0, time.UTC)
	revoked := map[string][]string{"gcp-sev-snp": {strings.Repeat("ab", 48)}}
	removed := []revocation.Removal{{PolicySerial: 7, PolicySHA256: strings.Repeat("cd", 32), Place: 3, SigningKeyID: "custodian-3"}}
	inForce := func(signer *crypto.SigningKey, serial uint64) []byte {
		t.Helper()
		l, err := revocation.Sign(revocation.List{Serial: serial, IssuedAt: now.Add(-time.Hour), RevokedMeasurements: revoked, RemovedCustodians: removed,
			Reason: "before", SigningKeyID: console.StopKeyID}, signer)
		require.NoError(t, err)
		raw, err := json.Marshal(l)
		require.NoError(t, err)
		return raw
	}

	for _, before := range []string{"", "list_path: no such file"} {
		first, err := nextStop(console.StopState{KeyID: console.StopKeyID, Error: before}, 0, key.Public(), console.StopKeyID, false, "", now)
		require.NoError(t, err)
		require.Equal(t, revocation.List{Serial: 1, IssuedAt: now, SigningKeyID: console.StopKeyID}, first, "before the first list there is nothing to carry")
	}

	// It is read under the name it was signed under, and followed by one under
	// the name asked for.
	next, err := nextStop(console.StopState{KeyID: console.StopKeyID, Serial: 4, List: inForce(key, 4)}, 0, key.Public(), "a server's own", true, "drill", now)
	require.NoError(t, err)
	require.Equal(t, revocation.List{Serial: 5, IssuedAt: now, StopAll: true, Reason: "drill", SigningKeyID: "a server's own",
		RevokedMeasurements: revoked, RemovedCustodians: removed}, next)
	signed, err := revocation.Sign(next, key)
	require.NoError(t, err)
	require.Equal(t, revocation.SchemaRemovals, signed.Schema)

	for name, tc := range map[string]struct {
		cur  console.StopState
		says string
	}{
		"no list given":          {console.StopState{KeyID: console.StopKeyID, Serial: 4}, "the server does not give it"},
		"a list it cannot read":  {console.StopState{KeyID: console.StopKeyID, Serial: 4, Error: "list_path: no such file"}, "the server cannot read it (list_path: no such file)"},
		"a list of another key":  {console.StopState{KeyID: console.StopKeyID, Serial: 4, List: inForce(other, 4)}, "signature"},
		"a list of another kid":  {console.StopState{KeyID: "operator-2", Serial: 4, List: inForce(key, 4)}, console.StopKeyID},
		"a list of other serial": {console.StopState{KeyID: console.StopKeyID, Serial: 4, List: inForce(key, 3)}, "is of serial 3, and the server says 4"},
		"not a list":             {console.StopState{KeyID: console.StopKeyID, Serial: 4, List: []byte("stop")}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := nextStop(tc.cur, 0, key.Public(), console.StopKeyID, true, "drill", now)
			saysFirst(t, err, errNoList)
			require.ErrorContains(t, err, tc.says)
		})
	}
}

// way is what becomes of a request on its way to a server (onItsWay).
type way = func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error)

const toCheck, toStop = "/v1/console/check", "/v1/console/stop"

func cutsOff(*http.Request, func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	return nil, errCutOff
}

// refuses is a server that refuses whatever comes to it on this way.
func (x *script) refuses(status int, code string) way {
	return func(r *http.Request, _ func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		if r.Method == http.MethodPut {
			x.arrives(r)
		}
		return refusal(x.t, status, code), nil
	}
}

// losesAnAnswer is a server that takes the first list, and whose answer to that
// is lost; then comes what a test has come.
func losesAnAnswer(then func()) way {
	first := true
	return func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		resp, err := send(r)
		if first {
			first = false
			then()
			return nil, errCutOff
		}
		return resp, err
	}
}

// An order is brought to the server until that has taken it or refused it, and
// what came of it is told as it was: an order that may have been taken is never
// told as one that was not, and none that was not is told as taken.
func TestAnOrderIsCarriedOut(t *testing.T) {
	const min = time.Minute
	for name, c := range map[string]struct {
		v0150 bool
		lift  bool // the stop is on, and is to be lifted
		knows bool // the program has checked the server before
		sets  func(p *page, s *server, x *script, since func() time.Duration)
		came  []uint64 // the lists that came there, each number once
		ended string
		after time.Duration
		is    bool   // the server is stopped at the end
		says  string // in what the page tells of it
	}{
		"it takes a stop": {knows: true, came: []uint64{2}, is: true},
		"it takes a stop, and nothing was known of it": {came: []uint64{2}, is: true},
		"it takes a lift": {knows: true, lift: true, came: []uint64{3}},
		"it gives no answer": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toCheck, cutsOff)
			onItsWay(s, toStop, func(r *http.Request, _ func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				x.arrives(r)
				return nil, errCutOff
			})
		}, came: []uint64{2}, ended: endedUnknown, after: 2 * min, says: "does not answer"},
		"it gives no answer, and nothing was known of it": {sets: func(_ *page, s *server, _ *script, _ func() time.Duration) {
			onItsWay(s, toCheck, cutsOff)
			onItsWay(s, toStop, cutsOff)
		}, ended: endedRefused, after: 2 * min, says: "does not answer"},
		"its connection is dead for a while": {knows: true, sets: func(_ *page, s *server, _ *script, since func() time.Duration) {
			onItsWay(s, toStop, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				if since() < 5*time.Second {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return send(r)
			})
		}, came: []uint64{2}, after: 11 * time.Second, is: true},
		"its chip gives no answer": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toCheck, x.refuses(http.StatusServiceUnavailable, "chip_unavailable"))
		}, came: []uint64{2}, is: true},
		"another computer brought a list since": {knows: true, sets: func(p *page, _ *server, x *script, _ func() time.Duration) {
			x.enforces(x.signed(p.app, revocation.List{Serial: 3}))
		}, came: []uint64{2, 4}, is: true},
		"another computer brought a list since, and the chip's maker is silent": {knows: true, sets: func(p *page, s *server, x *script, _ func() time.Duration) {
			x.enforces(x.signed(p.app, revocation.List{Serial: 3}))
			s.verifier = finds{err: tee.ErrUnreachable, after: 130 * time.Second}
		}, came: []uint64{2, 4}, is: true},
		"another computer's list since does not say whose the stop is, for the server cannot read that": {knows: true, sets: func(p *page, s *server, x *script, _ func() time.Duration) {
			x.enforces(x.signed(p.app, revocation.List{Serial: 3}))
			x.unread()
			onItsWay(s, toStop, x.refuses(http.StatusConflict, "stop_key_unreadable"))
		}, came: []uint64{2}, ended: endedRefused, says: "cannot read who holds the emergency stop"},
		"nothing is known, and it cannot read whose the stop is": {sets: func(_ *page, _ *server, x *script, _ func() time.Duration) {
			x.unread()
		}, ended: endedRefused, says: "cannot read who holds the emergency stop"},
		"nothing is known, and it can read neither its list nor whose the stop is": {sets: func(_ *page, _ *server, x *script, _ func() time.Duration) {
			x.enforces(revocation.List{}, nil)
			x.unread()
		}, ended: endedRefused, says: "cannot read who holds the emergency stop"},
		"it refuses a list, and then cannot read whose the stop is": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				x.unread()
				return x.refuses(http.StatusServiceUnavailable, "audit_unavailable")(r, send)
			})
		}, came: []uint64{2}, ended: endedRefused, says: "could not write to its journal"},
		"a server of v0.15.0 was brought up to date since, and cannot write": {knows: true, v0150: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			x.broughtUpToDate()
			onItsWay(s, toStop, x.keepsNothing)
		}, came: []uint64{2}, ended: endedNotKept, is: true, says: "The stop is on, and the server has not saved it"},
		"a server of v0.15.0 was brought up to date since, cannot write, and its chip gives no answer": {knows: true, v0150: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			x.broughtUpToDate()
			onItsWay(s, toStop, x.keepsNothing)
			onItsWay(s, toCheck, x.refuses(http.StatusServiceUnavailable, "chip_unavailable"))
		}, came: []uint64{2}, ended: endedUnknown, is: true, says: "has not said whether it goes by it"},
		"it cannot write, and its chip gives no answer": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, x.keepsNothing)
			onItsWay(s, toCheck, x.refuses(http.StatusServiceUnavailable, "chip_unavailable"))
		}, came: []uint64{2}, ended: endedNotKept, is: true, says: "The stop is on, and the server has not saved it"},
		"another computer brought a list since, and the server does not say at once": {knows: true, sets: func(p *page, s *server, x *script, since func() time.Duration) {
			x.enforces(x.signed(p.app, revocation.List{Serial: 3}))
			onItsWay(s, toCheck, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				if since() < 3*time.Second {
					return nil, errCutOff
				}
				return send(r)
			})
		}, came: []uint64{2, 4}, after: 3 * time.Second, is: true},
		"another computer brings a list before each of them": {knows: true, sets: func(p *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, func(r *http.Request, _ func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				l, _ := x.arrives(r)
				x.enforces(x.signed(p.app, revocation.List{Serial: l.Serial}))
				return refusal(x.t, http.StatusConflict, "list_old"), nil
			})
		}, came: []uint64{2, 3, 4, 5, 6, 7}, ended: endedRefused, says: "A newer decision"},
		"it took the stop, and its answer was lost": {knows: true, sets: func(_ *page, s *server, _ *script, _ func() time.Duration) {
			onItsWay(s, toStop, losesAnAnswer(func() {}))
		}, came: []uint64{2}, after: time.Second, is: true},
		"it took the stop, its answer was lost, and then its chip gives none": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, losesAnAnswer(func() { onItsWay(s, toCheck, x.refuses(http.StatusServiceUnavailable, "chip_unavailable")) }))
		}, came: []uint64{2}, ended: endedUnknown, after: time.Second, is: true, says: "The check shows whether"},
		"it took the stop, its answer was lost, and then it cannot read it": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, losesAnAnswer(func() {
				x.mu.Lock()
				defer x.mu.Unlock()
				x.stop.Error, x.stop.List = "it does not read", nil
			}))
		}, came: []uint64{2}, ended: endedUnknown, after: time.Second, is: true, says: "The check shows whether"},
		"it took the stop, its answer was lost, and it says nothing more once it has refused the same": {knows: true, sets: func(_ *page, s *server, _ *script, _ func() time.Duration) {
			onItsWay(s, toStop, losesAnAnswer(func() { onItsWay(s, toCheck, cutsOff) }))
		}, came: []uint64{2}, ended: endedUnknown, after: 2 * min, is: true, says: "does not answer"},
		"it took the lift, its answer was lost, and then its chip gives none": {knows: true, lift: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, losesAnAnswer(func() { onItsWay(s, toCheck, x.refuses(http.StatusServiceUnavailable, "chip_unavailable")) }))
		}, came: []uint64{3}, ended: endedUnknown, after: time.Second, says: "The check shows whether"},
		"it took the lift, its answer was lost, and then the chip's maker is silent": {knows: true, lift: true, sets: func(_ *page, s *server, _ *script, _ func() time.Duration) {
			onItsWay(s, toStop, losesAnAnswer(func() { s.verifier = finds{err: tee.ErrUnreachable} }))
		}, came: []uint64{3}, ended: endedUnknown, after: time.Second, says: "The check shows whether"},
		"it did not take the stop, and that was not heard, and somebody's else is in force": {knows: true, sets: func(p *page, s *server, x *script, _ func() time.Duration) {
			tries := 0
			onItsWay(s, toStop, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				if tries++; tries == 1 {
					x.enforces(x.signed(p.app, revocation.List{Serial: 2, Reason: "by another computer"}))
					return nil, errCutOff
				}
				return x.refuses(http.StatusConflict, "list_old")(r, send)
			})
		}, came: []uint64{2, 3, 4, 5, 6, 7}, ended: endedRefused, after: time.Second, says: "A newer decision"},
		"it cannot write the stop to its disk, and has it in force": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, func(r *http.Request, _ func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				x.enforces(x.arrives(r))
				return refusal(x.t, http.StatusInternalServerError, "list_not_written"), nil
			})
		}, came: []uint64{2}, ended: endedNotKept, is: true, says: "has not saved"},
		"one of v0.15.0 cannot write the stop to its disk, and goes by the one there": {v0150: true, knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, x.refuses(http.StatusInternalServerError, "list_not_written"))
		}, came: []uint64{2}, ended: endedRefused, says: "goes by the one before it"},
		"it refuses the first list for something else than its number, and takes the next": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			tries := 0
			onItsWay(s, toStop, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				if tries++; tries == 1 {
					return x.refuses(http.StatusServiceUnavailable, "audit_unavailable")(r, send)
				}
				return send(r)
			})
		}, came: []uint64{2}, is: true},
		"it refuses the stop": {knows: true, sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toStop, x.refuses(http.StatusForbidden, "not_the_holder"))
		}, came: []uint64{2}, ended: endedRefused, says: "NOT switched on"},
		"what it says of itself does not read": {sets: func(_ *page, s *server, x *script, _ func() time.Duration) {
			onItsWay(s, toCheck, func(*http.Request, func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				return answer(x.t, http.StatusOK, console.CheckResponse{State: []byte("5")}), nil
			})
		}, ended: endedRefused, says: "The server's answer failed the check"},
		"its stop is somebody else's": {sets: func(_ *page, _ *server, x *script, _ func() time.Duration) {
			x.stop.HolderPublicKeyHex = "ab"
		}, ended: endedRefused, says: "NOT switched on"},
		"another decision than the one that was seen would be lifted": {knows: true, lift: true, sets: func(p *page, _ *server, x *script, _ func() time.Duration) {
			x.enforces(x.signed(p.app, revocation.List{Serial: 5, StopAll: true}))
		}, ended: endedRefused, is: true, says: "NOT lifted"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				p, s, x := scripted(t, dir, c.v0150)
				lifts := uint64(0)
				if c.lift {
					x.enforces(x.signed(p.app, revocation.List{Serial: 2, StopAll: true}))
					lifts = 2
				}
				if c.knows {
					p.overview("")
				}
				began := time.Now()
				since := func() time.Duration { return time.Since(began) }
				if c.sets != nil {
					c.sets(p, s, x, since)
				}
				require.NoError(t, p.app.orderStop(s, !c.lift, "", lifts))
				var o *stopOrder
				s.with(func() { o = s.order })
				<-o.done
				require.Equal(t, c.after, since())
				require.Equal(t, c.ended, o.Ended)
				require.Equal(t, c.is, x.inForce().StopAll)
				require.Equal(t, c.came, slices.Compact(x.came()))
				for i, a := range x.lists[:max(0, len(x.lists)-1)] {
					if next := x.lists[i+1]; next.list.Serial == a.list.Serial {
						require.Equal(t, a.raw, next.raw, "what is not answered goes out again as it was")
					}
				}
				told := p.act("en", s.id, actStop)
				if c.ended == "" {
					require.Nil(t, told)
				} else {
					require.Contains(t, told.Title+" "+told.Text, c.says)
				}
				s.with(func() {
					if known, _ := s.stopNow(); known != nil && c.ended != endedUnknown {
						require.Equal(t, !c.lift && (c.ended == "" || c.ended == endedNotKept) || c.lift && c.ended != "", known.StopAll, "what the page says of the stop")
					}
				})
				p.app.acts.Wait()
				time.Sleep(maker) // what was asked of a chip's maker comes to its end
			})
		})
	}
}

// maker is longer than a verifier waits for the maker of a chip.
const maker = 3 * time.Minute

// A server of v0.15.0 that cannot write a list has it on its record all the
// same: it goes by the one in its file, and takes none after that which is not
// above the one on its record. Once it can write, the next press gets there,
// however often it was pressed in vain, and by whichever run of the program.
func TestAStopThatAServerOfV0150CouldNotWrite(t *testing.T) {
	t.Parallel()
	for _, presses := range []int{1, 10} {
		t.Run(fmt.Sprint(presses), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				p, s, x := scripted(t, dir, true)
				onRecord, full := uint64(1), true
				listens := func() {
					onItsWay(s, toStop, func(r *http.Request, _ func(*http.Request) (*http.Response, error)) (*http.Response, error) {
						l, raw := x.arrives(r)
						if l.Serial <= onRecord {
							return refusal(t, http.StatusConflict, "list_old"), nil
						}
						onRecord = l.Serial
						if full {
							return refusal(t, http.StatusInternalServerError, "list_not_written"), nil
						}
						x.enforces(l, raw)
						return answer(t, http.StatusOK, x.inForce()), nil
					})
				}
				listens()
				p.overview("")
				var came []uint64
				for n := range presses {
					p.orders("", true, "test")
					came = append(came, uint64(n)+2)
					require.False(t, x.inForce().StopAll)
					o := p.app.overview(s, "en")
					require.False(t, o.Stopped)
					require.True(t, o.CanStop)
					require.Contains(t, p.act("en", s.id, actStop).Text, "goes by the one before it")
					p.overview("")
					require.NotNil(t, p.act("en", s.id, actStop), "it is still so")
				}
				p, s = x.startedAgain(p)
				listens()

				full = false
				p.orders("", true, "test")
				require.True(t, x.inForce().StopAll)
				require.True(t, p.app.overview(s, "en").Stopped)
				require.Nil(t, p.act("en", s.id, actStop))
				require.Equal(t, append(came, uint64(presses)+2), x.came(), "each is above those that are used up")
			})
		})
	}
}

// A person lifts a stop, sees that it was too early, and presses it again. By
// then the lifting may wait for anything, such as the maker of the server's
// chip. It is given up, and the stop has all of its own time from there.
func TestAStopOverALift(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sets  func(s *server, x *script)
		after time.Duration
	}{
		"its answer was lost, and the chip's maker is silent": {sets: func(s *server, _ *script) {
			onItsWay(s, toStop, losesAnAnswer(func() { s.verifier = finds{err: tee.ErrUnreachable, after: 130 * time.Second} }))
		}},
		"it does not hear that it is given up": {sets: func(s *server, _ *script) {
			first := true
			onItsWay(s, toStop, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				if first {
					first = false
					time.Sleep(3 * time.Minute)
					return nil, errCutOff
				}
				return send(r)
			})
		}, after: 2*time.Minute + 55*time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				p, s, x := scripted(t, dir, false)
				x.enforces(x.signed(p.app, revocation.List{Serial: 2, StopAll: true}))
				p.overview("")
				c.sets(s, x)
				require.NoError(t, p.app.orderStop(s, false, "", 2))
				time.Sleep(5 * time.Second)
				pressed := time.Now()
				require.NoError(t, p.app.orderStop(s, true, "test", 0))
				var o *stopOrder
				s.with(func() { o = s.order })
				<-o.done
				require.Equal(t, c.after, time.Since(pressed))
				require.Empty(t, o.Ended)
				require.True(t, x.inForce().StopAll)
				require.True(t, p.app.overview(s, "en").Stopped)
				p.app.acts.Wait()
				time.Sleep(maker)
			})
		})
	}
}

// A server got another address, and the person opens the pass that has it while
// a stop goes out to the one before: from then on it goes to the new one.
func TestANewPassWhileAStopIsOnItsWay(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		p, s, x := scripted(t, dir, false)
		p.overview("")
		s.client.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errCutOff })
		require.NoError(t, p.app.orderStop(s, true, "test", 0))
		time.Sleep(2500 * time.Millisecond)
		pass := x.pass
		pass.Address = "127.0.0.1:2"
		now, err := p.app.newServer(pass)
		require.NoError(t, err)
		now.client.Transport, now.you = x, s.you
		require.NoError(t, p.app.takeIn(now, "a new pass", true))
		require.False(t, x.inForce().StopAll)
		time.Sleep(time.Second)
		require.True(t, x.inForce().StopAll)
		p.settles()
		require.Nil(t, p.act("en", s.id, actStop))
		require.Equal(t, "stopped", p.app.overview(now, "en").Verdict, "and it was asked there how it stands")
	})
}

// A server gives nothing out until whoever holds its stop has signed a first
// list, which stops nothing. That is done at the first check that proves the
// server, whenever it comes to that; and by nobody else, nor where one may have
// stood before: this computer knows of one, or the server's log names one, or
// was not read whole.
func TestTheFirstStopList(t *testing.T) {
	t.Parallel()
	const once = "It has no stop list." // what a server says that has none
	for name, c := range map[string]struct {
		v0150 bool
		knows bool // of a list that stood there
		does  func(p *page, s *server, x *script)
		came  []uint64
	}{
		"it proves itself": {does: func(p *page, _ *server, _ *script) { p.overview("") }, came: []uint64{1}},
		"it is looked at":  {does: func(p *page, _ *server, _ *script) { p.shown("") }, came: []uint64{1}},
		"it proves itself later": {does: func(p *page, s *server, x *script) {
			honest := s.verifier
			s.verifier = finds{err: errors.New("the chip of another server")}
			p.overview("")
			require.Empty(p.t, x.came())
			s.verifier = honest
			for range 3 {
				p.overview("")
			}
		}, came: []uint64{1}},
		"nobody held its stop before": {does: func(p *page, _ *server, x *script) {
			x.stop.HolderPublicKeyHex, x.stop.Error = "", ""
			p.overview("")
			x.stop.HolderPublicKeyHex, x.stop.Error = p.app.publicKeyHex(), once
			p.overview("")
		}, came: []uint64{1}},
		"it had one, and that is on its record": {does: func(p *page, _ *server, x *script) {
			x.stop.Serial = 4
			p.overview("")
		}},
		"it had one, and this computer knows": {knows: true, does: func(p *page, _ *server, _ *script) { p.overview("") }},
		"its stop is somebody else's": {does: func(p *page, _ *server, x *script) {
			x.stop.HolderPublicKeyHex = "ab"
			p.overview("")
		}},
		"a command asks for a check": {does: func(p *page, _ *server, _ *script) { p.app.prove(p.t.Context(), "en", io.Discard) }},
		"a segment of its log was not read": {does: func(p *page, _ *server, x *script) {
			x.stop.LogUnread = true
			p.overview("")
		}},
		"one of v0.15.0": {v0150: true, does: func(p *page, _ *server, _ *script) { p.overview("") }, came: []uint64{1}},
		"one of v0.15.0 has closed a segment": {v0150: true, does: func(p *page, _ *server, x *script) {
			x.journal.base = 2
			p.overview("")
		}},
		"one of v0.15.0 has done something under a list": {v0150: true, does: func(p *page, _ *server, x *script) {
			x.journal.has(p.t, audit_event.KindReleaseDecided, `{"stop_serial": 2}`)
			p.overview("")
		}},
		"the journal of one of v0.15.0 does not read": {v0150: true, does: func(p *page, s *server, _ *script) {
			onItsWay(s, "/v1/console/journal", cutsOff)
			p.overview("")
		}},
		"one of v0.15.0 had one, and its pass is opened anew while the journal is read": {v0150: true, does: func(p *page, s *server, x *script) {
			x.journal.has(p.t, audit_event.KindReleaseDecided, `{"stop_serial": 2}`)
			onItsWay(s, "/v1/console/journal", func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
				again, err := p.app.newServer(x.pass)
				if err == nil {
					again.you = s.you
					err = p.app.takeIn(again, "another pass", true)
				}
				if err != nil {
					p.t.Error(err)
				}
				return send(r)
			})
			p.app.checks(p.t.Context(), s, false)
		}},
		"the journal of one of v0.15.0 is damaged": {v0150: true, does: func(p *page, s *server, x *script) {
			x.stop.HolderPublicKeyHex = "ab" // for as long as that is found out
			p.overview("")
			s.with(func() { s.wrong = &shorterJournal{had: 5, has: 3} })
			x.stop.HolderPublicKeyHex = p.app.publicKeyHex()
			p.overview("")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, s, x := scripted(t, t.TempDir(), c.v0150)
			if c.knows {
				p.overview("")
			}
			x.stop = console.StopState{HolderPublicKeyHex: p.app.publicKeyHex(), KeyID: x.stop.KeyID, SignAs: x.stop.SignAs, Error: once}
			c.does(p, s, x)
			require.Equal(t, c.came, x.came())
			if c.came != nil {
				require.False(t, x.inForce().StopAll)
				o := p.app.overview(s, "en")
				require.False(t, o.Stopped)
				require.EqualValues(t, 1, o.StopSerial, "and it was asked again")
			}
		})
	}
}

// A server may have lost the list it went by, and say no more than that it has
// none. Nothing is signed for it then by itself: the page says so, and the person
// who holds its stop decides. What they lift is that, and no stop that somebody
// set meanwhile.
func TestTheListOfAServerIsGone(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ v0150, meanwhile bool }{
		"it says that a segment of its log was not read": {},
		"one of v0.15.0":                       {v0150: true},
		"another computer stops it meanwhile":  {meanwhile: true},
		"another one of v0.15.0, stopped then": {v0150: true, meanwhile: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, s, x := scripted(t, t.TempDir(), c.v0150)
			x.journal.base = 2
			x.stop = console.StopState{HolderPublicKeyHex: p.app.publicKeyHex(), KeyID: x.stop.KeyID, SignAs: x.stop.SignAs, Error: "no such file", LogUnread: !c.v0150}
			p.overview("")
			o := p.app.overview(s, "en")
			require.Equal(t, "stopped", o.Verdict)
			require.True(t, o.CanStop && o.Stopped, "the button lifts")
			require.False(t, o.CanMove)
			require.Contains(t, o.Subline, "It has no decision on the emergency stop.")
			require.Contains(t, lineTitled(o, "There is no decision on the emergency stop").Text, "Only Anna can let it give out again, with “Lift the stop”.")
			plainly(t, p.app, s)
			require.Empty(t, x.came())
			_, page := p.do(http.MethodGet, "/api/overview", "", nil)
			require.Contains(t, page, `"stop_serial":0`, "the page is told which decision its button lifts")

			if c.meanwhile {
				x.enforces(x.signed(p.app, revocation.List{Serial: 1, StopAll: true}))
			}
			code, body := p.do(http.MethodPost, "/api/stop?lang=en", `{"stop":false,"serial":0}`, nil)
			require.Equal(t, http.StatusOK, code, body)
			p.settles()
			o = p.shown("")
			require.Equal(t, c.meanwhile, o.Stopped)
			require.EqualValues(t, 1, o.StopSerial)
			if c.meanwhile {
				require.Empty(t, x.came())
				require.Contains(t, p.act("en", s.id, actStop).Text, "another decision")
				return
			}
			require.Equal(t, []uint64{1}, x.came())
			require.False(t, x.inForce().StopAll)
		})
	}
}

// No check lifts a stop. Whatever this computer remembers of a server, nothing
// is signed over the list that it says it has unless a person orders that.
func TestNothingIsSignedOverAListByItself(t *testing.T) {
	t.Parallel()
	p, s, x := scripted(t, t.TempDir(), false)
	x.enforces(x.signed(p.app, revocation.List{Serial: 4, StopAll: true}))
	res, err := s.check(t.Context())
	require.NoError(t, err)
	require.True(t, res.State.Stop.StopAll)
	s.with(func() { s.stood = nil })
	require.False(t, p.app.signsFirst(t.Context(), s, res))
	require.Empty(t, x.came())
	require.True(t, x.inForce().StopAll)
}

// A server that cannot read for a while whose its stop is has given it to
// nobody else: whoever held it still has the button for it.
func TestWhoHoldsAStopThatIsNotRead(t *testing.T) {
	t.Parallel()
	p, s, x := scripted(t, t.TempDir(), false)
	s.with(func() {
		s.away = &modelMove{To: "b", ToLabel: "Bank 2", Arrived: true, Over: true, Check: &console.JobSummary{Status: "succeeded"}}
	})
	p.overview("")
	x.unread()
	for range 2 {
		o := p.overview("")
		require.True(t, o.CanStop)
		require.False(t, o.CanMove)
		require.True(t, p.act("en", s.id, actMove).CanStopOld)
		p, s = x.startedAgain(p)
		require.True(t, p.app.overview(s, "en").CanStop, "before anything is asked")
		require.True(t, p.act("en", s.id, actMove).CanStopOld)
	}

	// Where this computer never knew it is the owners', of whom one holds it.
	p, s, x = scripted(t, t.TempDir(), false)
	x.unread()
	require.True(t, p.overview("").CanStop)
	s.you.Role = console.RoleOperator
	require.False(t, p.overview("").CanStop)

	// Somebody else's is nobody's here, whatever the server can read later.
	p, _, x = scripted(t, t.TempDir(), false)
	x.stop.HolderPublicKeyHex = "ab"
	require.False(t, p.overview("").CanStop)
	x.unread()
	require.False(t, p.overview("").CanStop)
}

// A page says of an order that the server does not answer for as long as it
// does not, and no longer.
func TestAnOrderToAServerThatIsSilentForAWhile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		p, s, x := scripted(t, dir, false)
		p.overview("")
		x.enforces(x.signed(p.app, revocation.List{Serial: 3})) // by another computer
		began := time.Now()
		onItsWay(s, toStop, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			if time.Since(began) < 3*time.Second {
				return nil, errCutOff
			}
			return send(r)
		})
		onItsWay(s, toCheck, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			time.Sleep(5 * time.Second)
			return send(r)
		})
		require.NoError(t, p.app.orderStop(s, true, "", 0))
		for after, silent := range map[time.Duration]bool{2500 * time.Millisecond: true, 4 * time.Second: false} {
			time.AfterFunc(after, func() {
				assert.Equal(t, silent, strings.Contains(p.act("en", s.id, actStop).Text, "does not answer yet"), "after %s", after)
			})
		}
		p.settles()
		require.True(t, x.inForce().StopAll)
	})
}

// What became of a stop is on this computer's disk before the server is looked
// at once more, which may take a while: the program may be gone at any moment.
func TestAStopIsOnTheDisk(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		p, s, _ := scripted(t, dir, false)
		p.overview("")
		onDisk := func() (acts storedActs) {
			raw, err := os.ReadFile(s.actsPath)
			assert.NoError(t, err)
			assert.NoError(t, json.Unmarshal(raw, &acts))
			return acts
		}
		onItsWay(s, toStop, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			time.Sleep(time.Second) // it is written beside the order, which waits for no disk
			assert.NotNil(t, onDisk().Stop, "it is under way")
			return send(r)
		})
		var kept storedActs
		onItsWay(s, toCheck, func(r *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			kept = onDisk()
			return send(r)
		})
		p.orders("", true, "test")
		require.Nil(t, kept.Stop, "it is over")
		require.NotNil(t, kept.InForce)
		require.EqualValues(t, 2, kept.InForce.Serial)
		require.True(t, kept.InForce.StopAll)
	})
}

// What a check shows takes the place of what this program could only take to be
// so when it was asked: of a list the server took from here, and of an order
// that failed, where the server stands as the person wanted it all the same. A
// list that is not on the server's disk is told of until another is in force.
func TestSettle(t *testing.T) {
	t.Parallel()
	stands := func(serial uint64, stop bool) console.StopState {
		return console.StopState{Serial: serial, StopAll: stop, List: []byte("a list")}
	}
	unread := console.StopState{Serial: 2, StopAll: true, Error: "it does not read"}
	type orders struct{ told, took bool }
	for name, c := range map[string]struct {
		order *stopOrder
		took  bool // the server took list 2, a stop, from here
		n     uint64
		now   console.StopState
		want  orders
		stood uint64 // the list that is known to be in force afterwards
	}{
		"a check asked before it was taken":     {took: true, n: 3, now: stands(1, false), want: orders{took: true}, stood: 9},
		"a check asked after it was taken":      {took: true, n: 4, now: stands(2, true), want: orders{}, stood: 2},
		"another list since":                    {took: true, n: 4, now: stands(5, false), want: orders{}, stood: 5},
		"it has no list yet":                    {n: 4, now: console.StopState{}, want: orders{}, stood: 0},
		"it cannot say":                         {n: 4, now: unread, want: orders{}, stood: 9},
		"it cannot read it, and has it":         {n: 4, now: console.StopState{Serial: 2, Error: "it does not read", List: []byte("a list"), HolderPublicKeyHex: "ab"}, want: orders{}, stood: 2},
		"it cannot read whose it is":            {n: 4, now: console.StopState{Serial: 2, Error: "it does not read", List: []byte("a list")}, want: orders{}, stood: 9},
		"it goes on":                            {order: &stopOrder{Stop: true}, n: 4, now: stands(2, true), want: orders{told: true}, stood: 2},
		"it was refused, and is so by now":      {order: &stopOrder{Stop: true, Ended: endedRefused, after: 3}, n: 4, now: stands(2, true), stood: 2},
		"it was refused, and is not so":         {order: &stopOrder{Stop: true, Ended: endedRefused, after: 3}, n: 4, now: stands(1, false), want: orders{told: true}, stood: 1},
		"it was refused, and that was before":   {order: &stopOrder{Stop: true, Ended: endedRefused, after: 3}, n: 3, now: stands(2, true), want: orders{told: true}, stood: 2},
		"it was refused, and nothing is known":  {order: &stopOrder{Stop: true, Ended: endedRefused, after: 3}, n: 4, now: unread, want: orders{told: true}, stood: 9},
		"it was not answered, and is so by now": {order: &stopOrder{Ended: endedUnknown, after: 3}, n: 4, now: stands(3, false), stood: 3},
		"it was not answered, and is not so":    {order: &stopOrder{Ended: endedUnknown, after: 3}, n: 4, now: stands(2, true), want: orders{told: true}, stood: 2},
		"it is not on the disk":                 {order: &stopOrder{Stop: true, Ended: endedNotKept, Serial: 2, after: 3}, n: 4, now: stands(2, true), want: orders{told: true}, stood: 2},
		"another is in force by now":            {order: &stopOrder{Stop: true, Ended: endedNotKept, Serial: 2, after: 3}, n: 4, now: stands(3, false), stood: 3},
	} {
		t.Run(name, func(t *testing.T) {
			was := stands(9, false)
			k := &known{order: c.order, stood: &was}
			if c.took {
				k.took = &tookStop{after: 3, state: stands(2, true)}
			}
			k.settle(&checkResult{n: c.n, State: console.State{Stop: c.now}})
			require.Equal(t, c.want, orders{told: k.order != nil, took: k.took != nil})
			require.Equal(t, c.stood, k.stood.Serial)
		})
	}
}

// Nothing is signed for a server but by the one who holds its stop, over a list
// that they signed, and under the name that is the server's.
func TestSignStop(t *testing.T) {
	t.Parallel()
	p, s, x := scripted(t, t.TempDir(), false)
	stands := x.inForce()
	signs := func(changes func(*console.StopState), reason string) (*console.StopState, error) {
		of := stands
		changes(&of)
		return p.app.signStop(s, of, true, reason)
	}
	next, err := signs(func(*console.StopState) {}, "test")
	require.NoError(t, err)
	require.Equal(t, uint64(2), next.Serial)
	require.True(t, next.StopAll)
	require.Equal(t, stands.SignAs, next.KeyID)
	_, err = signs(func(of *console.StopState) { of.HolderPublicKeyHex = "ab" }, "test")
	require.ErrorIs(t, err, errNotHolder)
	_, err = signs(func(of *console.StopState) {
		of.SignAs = console.StopKeyIDAt(console.StopKeyID, []byte("another server"))
	}, "test")
	require.ErrorIs(t, err, errOtherName)
	_, err = signs(func(of *console.StopState) { of.List = []byte("{}") }, "test")
	require.ErrorIs(t, err, errNoList)
	_, err = signs(func(of *console.StopState) { of.SignAs, of.KeyID, of.Serial, of.List = "", "", 0, nil }, "test")
	require.ErrorContains(t, err, "signing_key_id required", "a server that gives no name at all")

	require.Empty(t, x.came())
	require.NoError(t, p.app.setStop(t.Context(), s, stands, true, "test"))
	require.Equal(t, []uint64{2}, x.came())
	require.ErrorIs(t, p.app.setStop(t.Context(), s, console.StopState{HolderPublicKeyHex: "ab"}, true, "test"), errNotHolder)
	require.Equal(t, []uint64{2}, x.came())
}
