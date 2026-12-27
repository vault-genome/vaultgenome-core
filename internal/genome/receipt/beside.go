// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
)

// Beside the restore of a key assembled in a turn of a fleet's ring, a
// destination keeps two more public statements, each a key's identifier,
// times and words, no genome material (ADR 0045, decision 7): when the
// last of the decisions the key's shares came under ends, by the
// destination's count — kept before the restore begins —; and, once the
// restore is closed because its server did not go on by that end, why.
// Neither is signed: the destination keeps them for itself and for the
// operator who reads its disk, and what it restored stays under its
// receipt.

// DecisionEnd is when the decision a key came under ends, by the
// destination's count.
type DecisionEnd struct {
	KeyID  string    `json:"key_id"`
	EndsAt time.Time `json:"ends_at"`
}

// Closed says that the restore of a key was closed, when, and why, and
// when the decision its key came under ended.
type Closed struct {
	KeyID    string    `json:"key_id"`
	EndsAt   time.Time `json:"ends_at"`
	ClosedAt time.Time `json:"closed_at"`
	Reason   string    `json:"reason"`
}

// SaveDecisionEnd writes e to path as Save writes a receipt: whole or not
// at all. It names a key and a time.
func SaveDecisionEnd(path string, e DecisionEnd) error {
	if e.KeyID == "" || e.EndsAt.IsZero() {
		return errors.New("receipt: the end of a decision names a key and a time")
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return writeWhole(path, raw)
}

// LoadDecisionEnd reads what SaveDecisionEnd wrote at path, refusing
// unknown fields and trailing data.
func LoadDecisionEnd(path string) (DecisionEnd, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return DecisionEnd{}, fmt.Errorf("receipt: load: %w", err)
	}
	var e DecisionEnd
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || !safejson.Ended(dec) || e.KeyID == "" || e.EndsAt.IsZero() {
		return DecisionEnd{}, fmt.Errorf("receipt: load %s: not the end of a decision", path)
	}
	return e, nil
}

// SaveClosed writes c to path as Save writes a receipt: whole or not at
// all. It names the key, the end of its decision, when the restore was
// closed and why.
func SaveClosed(path string, c Closed) error {
	if c.KeyID == "" || c.EndsAt.IsZero() || c.ClosedAt.IsZero() || c.Reason == "" {
		return errors.New("receipt: a restore closed names its key, the end of its decision, when it was closed and why")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeWhole(path, raw)
}
