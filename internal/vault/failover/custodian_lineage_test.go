// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// What a custodian carries in its handshake with the standby (ADR 0042,
// decision 9): its lineage, once a re-dealing made its set; nothing for a
// custodian whose set no re-dealing made; and nothing — said on its log —
// when its lineage cannot be read, is no lineage, or is past what a
// handshake carries. The handshake goes on either way.
func TestCustodians_WhatACustodianCarriesInItsHandshake(t *testing.T) {
	q := newQuorum(t)
	q.withReserve(1)
	c := q.custodians[1]
	of := func(lineage func() ([]byte, error)) *Executor {
		t.Helper()
		e, err := New(q.configOf(c, func(cfg *Config) { cfg.Held, cfg.Lineage = &fakeHeld{}, lineage }))
		must(t, err)
		return e
	}
	oneStep, err := json.Marshal(replace.Lineage{Schema: replace.LineageSchema, Steps: []replace.Step{{}}})
	must(t, err)
	noStep, err := json.Marshal(replace.Lineage{Schema: replace.LineageSchema})
	must(t, err)
	tooMany, err := json.Marshal(replace.Lineage{Schema: replace.LineageSchema, Steps: make([]replace.Step, replace.MaxSteps+1)})
	must(t, err)
	const unread = "this custodian's lineage could not be read: its handshake with the standby goes without it"
	for _, tc := range []struct {
		name string
		give func() ([]byte, error)
		want []byte
		said string
	}{
		{"a lineage of a re-dealing", func() ([]byte, error) { return oneStep, nil }, oneStep, ""},
		{"a lineage of no re-dealing", func() ([]byte, error) { return noStep, nil }, nil, ""},
		{"no lineage at all", noRedealing, nil, ""},
		{"a lineage that cannot be read", func() ([]byte, error) { return nil, errors.New("the store does not answer") }, nil, "the store does not answer"},
		{"what is no lineage", func() ([]byte, error) { return []byte("{"), nil }, nil, "unexpected end of JSON input"},
		{"more re-dealings than a lineage holds", func() ([]byte, error) { return tooMany, nil }, nil, "a list holds more than its reader takes: more than 255"},
		{"a lineage past what a handshake carries", func() ([]byte, error) { return make([]byte, cchr.MaxCustodyLineageBytes+1), nil }, nil, "a handshake carries at most"},
	} {
		before := strings.Count(c.log.String(), unread)
		got := of(tc.give).carried()
		if !bytes.Equal(got, tc.want) {
			t.Errorf("%s: carried %d bytes, want %d", tc.name, len(got), len(tc.want))
		}
		log := c.log.String()
		switch said := strings.Count(log, unread) - before; {
		case tc.said == "" && said != 0:
			t.Errorf("%s: said that the lineage could not be read:\n%s", tc.name, log)
		case tc.said != "" && (said != 1 || !strings.Contains(log, tc.said)):
			t.Errorf("%s: said it %d times, and %q is not in the log:\n%s", tc.name, said, tc.said, log)
		}
	}
}
