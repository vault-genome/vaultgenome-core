// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package validation_result

import (
	"bytes"
	"encoding/json"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
)

// UnmarshalJSON rejects unknown fields and gates SchemaVersion.
func (v *ValidationResult) UnmarshalJSON(data []byte) error {
	type alias ValidationResult
	tmp := (*alias)(v)

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(tmp); err != nil {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "validation_result: decode error", err)
	}
	if !safejson.Ended(dec) {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "validation_result: trailing content after JSON value", nil)
	}
	if v.SchemaVersion < SchemaVersionMin || v.SchemaVersion > SchemaVersionMax {
		return shared_errors.Structural(shared_errors.CodeSchemaVersionUnsupported, "validation_result: schema_version out of supported range", nil)
	}
	return nil
}
