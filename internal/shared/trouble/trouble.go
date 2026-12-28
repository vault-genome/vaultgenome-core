// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package trouble keeps the log of a daemon readable where the daemon tries
// one thing again and again: it asks a server, it copies a file. What stands
// in the way is said when it begins and when it has become something else,
// and that it is over is said once; nothing is said at every try.
package trouble

import (
	"sync"
	"time"
)

// A change is said as it comes, so that the log has its time: AtOnce lines one
// after another. But a reason may read otherwise at every try — it carries a
// time, or the port a connection had —, and a thing may go well at every
// other: past those, a line is said once in Apart, for as long as it goes on
// so.
const (
	AtOnce = 3
	Apart  = time.Minute
)

// Said is what a log was told of the trouble with one thing. The zero value
// is a thing nothing stands in the way of. Its user guards it.
type Said struct {
	stands bool
	reason string
	// paid is when the lines said so far are paid for, each with Apart.
	paid time.Time
}

// New reports whether the reason a try came to nothing for is to be said
// now, and takes it for said when it is.
func (s *Said) New(reason string, now time.Time) bool {
	if s.stands && reason == s.reason {
		return false
	}
	paid := s.paid
	switch owed := paid.Sub(now); {
	case owed < 0, owed > AtOnce*Apart: // paid long since, or by a clock that was set back
		paid = now
	case owed > (AtOnce-1)*Apart:
		return false // too many, too soon; it is said later, if it stands
	}
	s.stands, s.reason, s.paid = true, reason, paid.Add(Apart)
	return true
}

// Over reports, of a try that went well, whether it ends trouble the log was
// told of: that is to be said.
func (s *Said) Over() bool {
	was := s.stands
	s.stands = false
	return was
}

// Kinds is what the log of a daemon was told of the questions that came to
// nothing, by their kind. Anybody asks, and asks again: each question is one of
// its own, so the same reason is said once more, the first few times, and then
// once in Apart for as long as it is asked. The zero value has said nothing.
type Kinds struct {
	mu   sync.Mutex
	said map[string]Said
}

// New reports whether the reason that a question of this kind came to nothing
// for is to be said now, and takes it for said when it is.
func (k *Kinds) New(kind, reason string, now time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.said == nil {
		k.said = map[string]Said{}
	}
	said := k.said[kind]
	is := said.New(reason, now)
	said.Over()
	k.said[kind] = said
	return is
}
