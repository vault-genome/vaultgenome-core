// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import "testing"

// What a heartbeat says of a stop, by one rule each: the operator stopped
// the sentinel (StoppedByOperator) — its process, or under the stop list —;
// the operator stopped its process (ProcessStopped), the one stop a
// custodian stands down for; and the sentinel ended (Ended). A sentinel of
// a ring halted under the stop list, or by itself, speaks on.
func TestHeartbeat_SaysWhichStop(t *testing.T) {
	two := uint64(2)
	for name, c := range map[string]struct {
		h                                Heartbeat
		byOperator, processStopped, ends bool
	}{
		"watching":                         {Heartbeat{Status: StatusWatching}, false, false, false},
		"its process stopped":              {Heartbeat{Status: StatusStopped}, true, true, true},
		"halted under the stop list":       {Heartbeat{Status: StatusStopped, StopSerial: 2, Halt: &Halt{Reason: HaltOperator}}, true, false, false},
		"halted, its custodians not heard": {Heartbeat{Status: StatusStopped, Halt: &Halt{Reason: HaltNotHeard}}, false, false, false},
		"halted, the ring moved on":        {Heartbeat{Status: StatusStopped, Halt: &Halt{Reason: HaltTurnMoved, Turn: &two, Server: 3}}, false, false, true},
		"compromised":                      {Heartbeat{Status: StatusCompromised}, false, false, false},
	} {
		if got := c.h.StoppedByOperator(); got != c.byOperator {
			t.Errorf("%s: stopped by its operator: %v", name, got)
		}
		if got := c.h.ProcessStopped(); got != c.processStopped {
			t.Errorf("%s: its process stopped: %v", name, got)
		}
		if got := c.h.Ended(); got != c.ends {
			t.Errorf("%s: ended: %v", name, got)
		}
	}
}
