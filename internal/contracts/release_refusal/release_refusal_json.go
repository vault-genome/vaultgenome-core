// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package release_refusal

import (
	"bytes"
	"encoding/json"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
)

// UnmarshalJSON rejects unknown fields, anything after the value, and a
// schema version outside the supported range.
func (r *ReleaseRefusal) UnmarshalJSON(data []byte) error {
	type alias ReleaseRefusal
	tmp := (*alias)(r)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(tmp); err != nil {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "release_refusal: decode error", err)
	}
	if !safejson.Ended(dec) {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "release_refusal: trailing content after JSON value", nil)
	}
	if r.SchemaVersion < SchemaVersionMin || r.SchemaVersion > SchemaVersionMax {
		return shared_errors.Structural(shared_errors.CodeSchemaVersionUnsupported, "release_refusal: schema_version out of supported range", nil)
	}
	return nil
}

// CanonicalBytes returns the bytes covered by Signature: the refusal
// without its signature, in canonical JSON.
func (r *ReleaseRefusal) CanonicalBytes() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	cp := *r
	cp.Signature = nil
	b, err := crypto.CanonicalJSON(&cp)
	if err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "release_refusal: canonical encode failed", err)
	}
	return b, nil
}
