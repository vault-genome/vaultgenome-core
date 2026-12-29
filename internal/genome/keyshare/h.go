// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

// pedersenHBytes is the compressed encoding of the second generator of
// the commitments: RFC 9380's hash_to_curve of hLabel under hDST
// (group.go). TestPedersenH derives it again from the label.
var pedersenHBytes = mustHex("03629e939755548f58f8d7f30a943aba6420f954fee630082b5aa92d6d61f7f4db6a0fd1fc350dba8b246aaa36181dca98")
