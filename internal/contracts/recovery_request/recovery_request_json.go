// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package recovery_request

import (
	"bytes"
	"encoding/json"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
)

// UnmarshalJSON rejects unknown fields and checks SchemaVersion BEFORE the
// rest of the fields are interpreted. Full Validate() is NOT called here:
// the caller calls it by itself, and so tells a request that does not
// decode from one that is not valid.
func (r *RecoveryRequest) UnmarshalJSON(data []byte) error {
	// Use a type alias to avoid recursing into this method.
	type alias RecoveryRequest
	tmp := (*alias)(r)

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(tmp); err != nil {
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"recovery_request: decode error",
			err,
		)
	}

	// Tail sanity: the decoder is fed a single JSON value; trailing garbage
	// after it is rejected.
	if !safejson.Ended(dec) {
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"recovery_request: trailing content after JSON value",
			nil,
		)
	}

	if r.SchemaVersion < SchemaVersionMin || r.SchemaVersion > SchemaVersionMax {
		return shared_errors.Structural(
			shared_errors.CodeSchemaVersionUnsupported,
			"recovery_request: schema_version out of supported range",
			nil,
		)
	}
	return nil
}
