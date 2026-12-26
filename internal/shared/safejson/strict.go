// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package safejson

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Strict decodes raw, a file a person writes by hand, into v, and refuses
// what of the file v would not hold: a name that is no field's, a name given
// twice in one object — a decoder keeps the last of the two and says nothing
// of the first —, and anything that stands after the value. What is written
// in such a file is in force, or the file is refused: a setting that nobody
// read is one its author believes in.
func Strict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := once(raw); err != nil {
		return err
	}
	if !Ended(dec) {
		return errors.New("there is more after the end of the document")
	}
	return nil
}
