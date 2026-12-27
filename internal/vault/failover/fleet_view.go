// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
)

// RingView is what a fleet server knows of its ring (ADR 0044, decisions 3
// and 7; ADR 0045, decision 6): the latest turn it has seen shown, and the
// server that is the primary of that turn. The custodians' logs say it to
// the custodians; a server learns it from the policy — which turn the policy
// takes the ring up in, and on which server (Policy.RingFrom) —, from its own
// sentinel, and from what the other servers of the fleet say of themselves. A
// server that says it is the primary of a turn carries the words of as many
// custodians as give a key back, and is taken so only on them (StatementAsk).
//
// A view goes to a later turn, and in one turn to the server of the lower
// index (ADR 0044, decision 5); it never goes back.
type RingView struct {
	cfg RingViewConfig
	mu  sync.Mutex
	at  Shown
}

// Shown is a turn of the ring and its primary, as a fleet server has seen
// them shown.
type Shown struct {
	Turn    uint64
	Primary uint32
	// By says what showed it: the policy, this server's sentinel, or
	// another server's statement. At is when this server saw it.
	By string
	At time.Time
}

// RingViewConfig is what a fleet server's view of its ring is made of.
type RingViewConfig struct {
	Policy Policy
	// Server is this server's index in the policy's fleet.
	Server uint32
	// Ask is how this server asks another what it says of itself: as
	// fleet server Server, under its sentinel's key, under Policy.
	Ask StatementAsk
	// Own says what this server's own sentinel shows: the turn it went on
	// in, and true while it is the primary — its words held, the model at
	// work (the ring's hand). Nil: this server runs no sentinel.
	Own func() (turn uint64, primary bool)
	// Every is the time between two looks at one server, and at this one's
	// own sentinel (Run).
	Every time.Duration
	Clock shared_time.Clock
	Log   *slog.Logger
}

// NewRingView is the view of a fleet server that has seen nothing yet but
// its policy: the turn the policy takes the ring up in, and its primary.
func NewRingView(cfg RingViewConfig) (*RingView, error) {
	p := cfg.Policy
	switch {
	case !p.NamesFleet():
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: a server of no fleet has no ring to view", p.Serial)
	case cfg.Clock == nil || cfg.Log == nil || cfg.Every <= 0:
		return nil, errors.New("failover: a ring's view needs a clock, a log and a time between looks")
	case cfg.Ask.Asker != (sentinel.Asker{Server: cfg.Server}):
		return nil, fmt.Errorf("failover: fleet server %d views its ring asking as itself, not as %s", cfg.Server, cfg.Ask.Asker)
	case cfg.Ask.Policy.Serial != p.Serial || !slices.Equal(cfg.Ask.Policy.Digest(), p.Digest()):
		return nil, fmt.Errorf("failover: fleet server %d asks under another policy than the one it views its ring under (serial %d)", cfg.Server, p.Serial)
	}
	if _, ok := p.FleetServer(cfg.Server); !ok {
		return nil, fmt.Errorf("failover: policy serial %d names no fleet server of index %d", p.Serial, cfg.Server)
	}
	return &RingView{cfg: cfg, at: Shown{Turn: p.RingFrom(), Primary: p.Fleet.Primary, By: "the policy", At: cfg.Clock.Now().UTC()}}, nil
}

// Primary is the latest turn this server has seen shown, and its primary.
func (v *RingView) Primary() Shown {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.at
}

// ViewReport is what one pass found: what each server asked said it is,
// in which turn, and why a statement was not taken.
type ViewReport struct {
	Said    map[uint32]sentinel.ServerRole
	Turns   map[uint32]uint64
	Refused map[uint32]string
	// Now is the view after the pass, and Moved whether the pass moved it.
	Now   Shown
	Moved bool
}

// Pass looks once: at this server's own sentinel, and at what every other
// server of the fleet says of itself, each asked beside the others.
func (v *RingView) Pass(ctx context.Context) ViewReport {
	rep := ViewReport{Said: map[uint32]sentinel.ServerRole{}, Turns: map[uint32]uint64{}, Refused: map[uint32]string{}}
	before := v.Primary()
	v.lookAtOwn()
	var (
		mu     sync.Mutex
		asking sync.WaitGroup
	)
	for _, server := range v.others() {
		asking.Go(func() {
			st, err := v.lookAt(ctx, server)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				rep.Refused[server] = err.Error()
				return
			}
			rep.Said[server] = st.Role
			if st.Turn != nil {
				rep.Turns[server] = *st.Turn
			}
		})
	}
	asking.Wait()
	rep.Now = v.Primary()
	rep.Moved = rep.Now.Turn != before.Turn || rep.Now.Primary != before.Primary
	return rep
}

// others are the fleet's servers but this one, by index.
func (v *RingView) others() []uint32 {
	out := make([]uint32, 0, len(v.cfg.Policy.Fleet.Servers))
	for _, s := range v.cfg.Policy.Fleet.Servers {
		if s.Index != v.cfg.Server {
			out = append(out, s.Index)
		}
	}
	return out
}

// lookAtOwn takes what this server's own sentinel shows.
func (v *RingView) lookAtOwn() {
	if v.cfg.Own == nil {
		return
	}
	if turn, primary := v.cfg.Own(); primary {
		v.see(turn, v.cfg.Server, "this server's sentinel")
	}
}

// lookAt asks a server of the fleet what it says of itself, and takes the
// turn it says it is the primary of.
func (v *RingView) lookAt(ctx context.Context, server uint32) (sentinel.Statement, error) {
	got, err := v.cfg.Ask.Of(ctx, server)
	if err != nil {
		return sentinel.Statement{}, err
	}
	if got.Statement.Role == sentinel.RolePrimary {
		v.see(*got.Statement.Turn, server, fmt.Sprintf("fleet server %d's statement", server))
	}
	return got.Statement, nil
}

// see takes a turn and its primary as shown: a later turn than the view's,
// or the same turn on a server of a lower index.
func (v *RingView) see(turn uint64, server uint32, by string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if turn < v.at.Turn || (turn == v.at.Turn && server >= v.at.Primary) {
		return
	}
	v.at = Shown{Turn: turn, Primary: server, By: by, At: v.cfg.Clock.Now().UTC()}
	v.cfg.Log.Info("the ring is shown in a turn, with its primary", slog.Uint64("turn", turn), slog.Uint64("primary", uint64(server)), slog.String("by", by))
}

// Run looks until ctx ends: at its own sentinel, and at each other server
// beside the others, Every after the look before it. A server that is gone is
// waited for by its own looks alone: the turn the ring went into while it is,
// and the primary of that turn, are seen from the others meanwhile.
func (v *RingView) Run(ctx context.Context) {
	var looking sync.WaitGroup
	looking.Go(func() { v.each(ctx, v.lookAtOwn) })
	for _, server := range v.others() {
		looking.Go(func() {
			var said trouble.Said
			v.each(ctx, func() {
				if _, err := v.lookAt(ctx, server); ctx.Err() == nil {
					v.tell(server, err, &said)
				}
			})
		})
	}
	looking.Wait()
}

// tell says in the log that a server gives this one no statement, and why,
// and that it gives one again. What stands between two servers of a ring —
// a network that is closed, a certificate that is another's — stands between
// their copies too.
func (v *RingView) tell(server uint32, err error, said *trouble.Said) {
	switch {
	case err != nil && said.New(err.Error(), v.cfg.Clock.Now()):
		v.cfg.Log.Warn("a fleet server gave this server no statement it takes", slog.Uint64("server", uint64(server)), slog.String("reason", err.Error()))
	case err == nil && said.Over():
		v.cfg.Log.Info("a fleet server gives this server its statement again", slog.Uint64("server", uint64(server)))
	}
}

// each looks until ctx ends, Every after the look before.
func (v *RingView) each(ctx context.Context, look func()) {
	for {
		look()
		select {
		case <-ctx.Done():
			return
		case <-time.After(v.cfg.Every):
		}
	}
}
