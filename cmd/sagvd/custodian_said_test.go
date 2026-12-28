// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a round came to that the operator is to know the host says once, and
// again only when it changes (ADR 0042, decision 8): what a round left for
// the next one; that a re-dealing is of the other side — this custodian
// accepted the openings of one that leaves another custodian out, and
// takes no part in it; and that the machine of the reserve a replacement
// brings in has kept silent to this custodian longer than the policy's time
// to hold a custodian lost, and is gone past (failover.Replacements.Next).
func TestCustodianHost_SaysWhatARoundCameTo(t *testing.T) {
	var logged bytes.Buffer
	h := &custodianHost{said: map[string]string{}, logger: slog.New(slog.NewJSONHandler(&logged, nil))}
	set := []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	r := statement.Redealing{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Rank: 1, From: set,
		To: []statement.Seat{{Place: 1, ID: "reserve-1"}, set[1], set[2]}}
	said := func() []map[string]string {
		t.Helper()
		var out []map[string]string
		lines := bufio.NewScanner(bytes.NewReader(logged.Bytes()))
		for lines.Scan() {
			var l map[string]string
			if err := json.Unmarshal(lines.Bytes(), &l); err == nil {
				out = append(out, map[string]string{"level": l["level"], "msg": l["msg"], "what": l["what"]})
			}
		}
		return out
	}

	side := replace.Turned{OtherSide: true, Side: "redeal: custodian-2 has accepted the openings of the re-dealing of rank 0, which leaves custodian-3 out"}
	h.sayRound(r, side)
	h.sayRound(r, side)
	require.Equal(t, []map[string]string{{"level": "INFO",
		"msg":  "this custodian accepted the openings of a re-dealing of the set that leaves another custodian out, and takes no part in this one",
		"what": fmt.Sprintf("the re-dealing %.12s: %s", r.ID(), side.Side)}}, said(), "a re-dealing of the other side, said once")

	logged.Reset()
	later := replace.Turned{Later: []error{errors.New("an offer that is still missing")}}
	h.sayRound(r, later)
	h.sayRound(r, later)
	require.Equal(t, []map[string]string{{"level": "INFO", "msg": "a round in a re-dealing left something for the next", "what": "an offer that is still missing"}}, said(),
		"what a round left for the next, said once")

	// However much that is, the log has its beginning and its end.
	logged.Reset()
	for i := range 1000 {
		later.Later = append(later.Later, fmt.Errorf("file %d did not come", i))
	}
	h.sayRound(r, later)
	what := said()[0]["what"]
	require.Len(t, what, 8<<10)
	require.True(t, strings.HasPrefix(what, "an offer that is still missing; file 0 did not come; ") && strings.HasSuffix(what, "; file 999 did not come"), "%s", what)

	logged.Reset()
	since := time.Date(2026, 11, 26, 23, 0, 0, 0, time.UTC)
	h.saySilent(failover.Silence{Redealing: r, Since: since})
	h.saySilent(failover.Silence{Redealing: r, Since: since})
	silent := func(at string) map[string]string {
		return map[string]string{"level": "INFO",
			"msg":  "the machine of the reserve a replacement brings in has kept silent to this custodian longer than the policy's time to hold a custodian lost, and is gone past",
			"what": fmt.Sprintf("reserve-1, by the re-dealing %.12s to the machine at rank 1 of the reserve, into place 1: silent since %s", r.ID(), at)}
	}
	require.Equal(t, []map[string]string{silent("2026-11-26T23:00:00Z")}, said(), "a machine of the reserve gone past, said once")
	// It answered again, and keeps silent anew: that is said again.
	h.saySilent(failover.Silence{Redealing: r, Since: since.Add(time.Minute)})
	require.Equal(t, []map[string]string{silent("2026-11-26T23:00:00Z"), silent("2026-11-26T23:01:00Z")}, said())
}
