// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package sentinel

// attrsOf is what the guarded attributes of a path say (wires_attrs_linux.go).
// A sentinel watches a machine that runs Linux; on another system a path
// wire reads no extended attribute, and what a path is there is its type,
// its mode, its owner and its content.
var attrsOf = func(string) (string, error) { return "", nil }
