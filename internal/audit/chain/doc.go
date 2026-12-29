// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package chain keeps the hash chain of the audit log. Every AuditEvent
// carries PrevHash = SHA-256(canonical form of the event before it),
// and the first event of a log carries 32 zero bytes.
//
// Anyone who has the events and the audit verifying key can check the
// chain offline, without the vault's other keys (`acpctl audit
// verify`). A program that opens a log to write in it checks the live
// segment first, and refuses one that was edited, reordered or signed
// by another key.
//
// The chain does not show that its end was cut off. The programs that
// write to a log print its tip afterwards, and a tip recorded elsewhere
// shows whether events are missing.
package chain
