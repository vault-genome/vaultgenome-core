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
)

// RingView is what a fleet server knows of its ring (ADR 0044, decisions 3
// and 7; ADR 0045, decision 6): the latest turn it has seen shown, and the
// server that is the primary of that turn. The custodians' logs say it to
// the custodians; a server learns it from the policy — the server the ring
// starts on is the primary of turn 0 —, from its own sentinel, and from
// what the other servers of the fleet say of themselves. A server that
// says it is the primary of a turn carries the words of as many custodians
// as give a key back, and is taken so only on them (StatementAsk).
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
	// Every is the time between two passes (Run).
	Every time.Duration
	Clock shared_time.Clock
	Log   *slog.Logger
}

// NewRingView is the view of a fleet server that has seen nothing yet but
// its policy: turn 0, and the server the ring starts on.
func NewRingView(cfg RingViewConfig) (*RingView, error) {
	p := cfg.Policy
	switch {
	case !p.NamesFleet():
		return nil, fmt.Errorf("failover: policy serial %d names no fleet: a server of no fleet has no ring to view", p.Serial)
	case cfg.Clock == nil || cfg.Log == nil || cfg.Every <= 0:
		return nil, errors.New("failover: a ring's view needs a clock, a log and a time between passes")
	case cfg.Ask.Asker != (sentinel.Asker{Server: cfg.Server}):
		return nil, fmt.Errorf("failover: fleet server %d views its ring asking as itself, not as %s", cfg.Server, cfg.Ask.Asker)
	case cfg.Ask.Policy.Serial != p.Serial || !slices.Equal(cfg.Ask.Policy.Digest(), p.Digest()):
		return nil, fmt.Errorf("failover: fleet server %d asks under another policy than the one it views its ring under (serial %d)", cfg.Server, p.Serial)
	}
	if _, ok := p.FleetServer(cfg.Server); !ok {
		return nil, fmt.Errorf("failover: policy serial %d names no fleet server of index %d", p.Serial, cfg.Server)
	}
	return &RingView{cfg: cfg, at: Shown{Turn: 0, Primary: p.Fleet.Primary, By: "the policy", At: cfg.Clock.Now().UTC()}}, nil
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
// server of the fleet says of itself.
func (v *RingView) Pass(ctx context.Context) ViewReport {
	rep := ViewReport{Said: map[uint32]sentinel.ServerRole{}, Turns: map[uint32]uint64{}, Refused: map[uint32]string{}}
	before := v.Primary()
	if v.cfg.Own != nil {
		if turn, primary := v.cfg.Own(); primary {
			v.see(turn, v.cfg.Server, "this server's sentinel")
		}
	}
	for _, s := range v.cfg.Policy.Fleet.Servers {
		if s.Index == v.cfg.Server {
			continue
		}
		got, err := v.cfg.Ask.Of(ctx, s.Index)
		if err != nil {
			rep.Refused[s.Index] = err.Error()
			continue
		}
		st := got.Statement
		rep.Said[s.Index] = st.Role
		if st.Turn != nil {
			rep.Turns[s.Index] = *st.Turn
		}
		if st.Role == sentinel.RolePrimary {
			v.see(*st.Turn, s.Index, fmt.Sprintf("fleet server %d's statement", s.Index))
		}
	}
	rep.Now = v.Primary()
	rep.Moved = rep.Now.Turn != before.Turn || rep.Now.Primary != before.Primary
	return rep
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

// Run passes until ctx ends, one pass every Every.
func (v *RingView) Run(ctx context.Context) {
	for {
		rep := v.Pass(ctx)
		for server, why := range rep.Refused {
			v.cfg.Log.Debug("a fleet server's statement was not taken", slog.Uint64("server", uint64(server)), slog.String("why", why))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(v.cfg.Every):
		}
	}
}
