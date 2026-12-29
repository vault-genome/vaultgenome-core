// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// auditCmd dispatches `acpctl audit <subcommand>`. Subcommands:
//
//	query   — list events filtered by kind / session / time range
//	verify  — replay the chain and verify hashes + signatures
//
// Both operate directly on the bbolt audit file. They do NOT need a
// running sagvd process — useful in DR scenarios where the vault
// process is unhealthy but the on-disk audit log is the source of
// truth.
func auditCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: acpctl audit <query|verify> [flags]")
		return 2
	}
	switch args[0] {
	case "query":
		return auditQueryCmd(args[1:], stdout, stderr)
	case "verify":
		return auditVerifyCmd(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, "audit subcommands:")
		fmt.Fprintln(stdout, "  query   — list events filtered by kind / session / time range")
		fmt.Fprintln(stdout, "  verify  — replay the chain and verify every hash + signature")
		return 0
	default:
		fmt.Fprintf(stderr, "acpctl audit: unknown subcommand %q\n", args[0])
		return 2
	}
}

// ----------------------------------------------------------------------------
// audit query
// ----------------------------------------------------------------------------

func auditQueryCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit query", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		auditPath = fs.String("audit", "", "Path to the audit bbolt file (required)")
		kindFlag  = fs.String("kind", "", "Filter by event kind (e.g. RELEASE_DECIDED). Empty = all kinds.")
		sessFlag  = fs.String("session", "", "Filter by session ID. Empty = all sessions.")
		manFlag   = fs.String("manifest", "", "Filter by manifest ID. Empty = all manifests.")
		sinceStr  = fs.String("since", "", "Only events at or after this RFC3339 time")
		untilStr  = fs.String("until", "", "Only events at or before this RFC3339 time")
		reqFlag   = fs.String("request", "", "Filter by request ID — the id POST /v1/jobs returned beside the job id. The events that name only the request's session are among them. Empty = all requests.")
		archive   = fs.String("archive-dir", "", "Directory of the log's closed segments, read before the live file (default: \"archive\" beside --audit; ADR 0027)")
		limit     = fs.Int("limit", 100, "Print no more than this many matching events, the oldest first; 0 prints them all")
		jsonOut   = fs.Bool("json", false, "Emit machine-readable JSON (one event per line)")
	)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: acpctl audit query --audit PATH [--archive-dir DIR] [--kind X] [--session Y]")
		fmt.Fprintln(stderr, "                          [--manifest Z] [--request R] [--since TIME] [--until TIME]")
		fmt.Fprintln(stderr, "                          [--limit N] [--json]")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *auditPath == "" {
		fmt.Fprintln(stderr, "acpctl audit query: --audit is required")
		return 2
	}

	since, err := parseOptionalTime(*sinceStr, "--since")
	if err != nil {
		fmt.Fprintln(stderr, "acpctl audit query:", err)
		return 2
	}
	until, err := parseOptionalTime(*untilStr, "--until")
	if err != nil {
		fmt.Fprintln(stderr, "acpctl audit query:", err)
		return 2
	}

	log, err := openAuditLog(*auditPath, *archive)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl audit query: open audit store: %v\n", err)
		return 1
	}
	events, err := log.load()
	if err != nil {
		fmt.Fprintf(stderr, "acpctl audit query: load: %v\n", err)
		return 1
	}

	request := requestIn(events, ids.RequestID(*reqFlag))
	matched, printed := 0, 0
	for i := range events {
		evt := &events[i]
		if !request.has(evt) || !matchesFilters(evt, *kindFlag, *sessFlag, *manFlag, since, until) {
			continue
		}
		if matched++; *limit > 0 && printed == *limit {
			continue
		}
		emitEvent(stdout, *jsonOut, evt)
		printed++
	}
	if !*jsonOut {
		fmt.Fprintf(stdout, "\nmatched: %d of %d events\n", matched, len(events))
	}
	if printed < matched {
		fmt.Fprintf(stderr, "acpctl audit query: the oldest %d of %d matching events are printed; --limit 0 prints them all\n", printed, matched)
	}
	return 0
}

func parseOptionalTime(s, flagName string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: must be RFC3339, got %q (%w)", flagName, s, err)
	}
	return t, nil
}

// requestRecord picks the events of one request out of a log. Most of them
// name the request. Those of disclosure, of validation and of a refused
// answer's incident name only its session, and a session serves one request.
type requestRecord struct {
	id       ids.RequestID
	sessions map[ids.SessionID]bool
}

// requestIn reads from the log which sessions request id had: one for every
// time that its job was given to a worker. The event that issues a session
// names both.
func requestIn(events []audit_event.AuditEvent, id ids.RequestID) requestRecord {
	r := requestRecord{id: id, sessions: map[ids.SessionID]bool{}}
	for i := range events {
		if e := &events[i]; e.RequestID == id && !e.SessionID.IsZero() {
			r.sessions[e.SessionID] = true
		}
	}
	return r
}

// has reports whether evt is of the request. With no request asked for, every
// event is.
func (r requestRecord) has(evt *audit_event.AuditEvent) bool {
	return r.id.IsZero() || evt.RequestID == r.id || evt.RequestID.IsZero() && r.sessions[evt.SessionID]
}

func matchesFilters(evt *audit_event.AuditEvent, kind, sess, man string, since, until time.Time) bool {
	if kind != "" && string(evt.Kind) != kind {
		return false
	}
	if sess != "" && string(evt.SessionID) != sess {
		return false
	}
	if man != "" && string(evt.ManifestID) != man {
		return false
	}
	if !since.IsZero() && evt.OccurredAt.Before(since) {
		return false
	}
	if !until.IsZero() && evt.OccurredAt.After(until) {
		return false
	}
	return true
}

func emitEvent(w io.Writer, asJSON bool, evt *audit_event.AuditEvent) {
	if asJSON {
		// The payload is JSON for every kind the daemons write; it is
		// embedded as such, so a reader gets the decision's fields, not a
		// blob. A payload that is not JSON travels base64 under
		// payload_base64 instead.
		record := map[string]any{
			"event_id":    string(evt.EventID),
			"kind":        string(evt.Kind),
			"occurred_at": evt.OccurredAt.UTC().Format(time.RFC3339Nano),
			"session_id":  string(evt.SessionID),
			"manifest_id": string(evt.ManifestID),
			"request_id":  string(evt.RequestID),
		}
		if json.Valid(evt.Payload) {
			record["payload"] = json.RawMessage(evt.Payload)
		} else {
			record["payload_base64"] = base64.StdEncoding.EncodeToString(evt.Payload)
		}
		_ = json.NewEncoder(w).Encode(record)
		return
	}
	fmt.Fprintf(w, "%s  %-30s  %s",
		evt.OccurredAt.UTC().Format(time.RFC3339),
		evt.Kind,
		evt.EventID)
	if evt.SessionID != "" {
		fmt.Fprintf(w, "  session=%s", evt.SessionID)
	}
	if evt.ManifestID != "" {
		fmt.Fprintf(w, "  manifest=%s", evt.ManifestID)
	}
	fmt.Fprintln(w)
}

// ----------------------------------------------------------------------------
// audit verify
// ----------------------------------------------------------------------------

func auditVerifyCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		auditPath = fs.String("audit", "", "Path to the audit bbolt file (required)")
		pubKey    = fs.String("audit-pubkey", "", "Path to the audit public key: PEM as sagvd identity prints it (Ed25519, ECDSA P-384 or ML-DSA-87 — the suite is read from the key) or 32 raw bytes (Ed25519) (required)")
		pubKID    = fs.String("audit-kid", "", "KeyID under which the audit-signing key is registered (required)")
		archive   = fs.String("archive-dir", "", "Directory of the log's closed segments, verified before the live file (default: \"archive\" beside --audit; ADR 0027)")
		fromTip   = fs.String("from-tip", "", "Hash (hex) the oldest present segment continues from, when the segments before it were moved away and verified where they are")
		jsonOut   = fs.Bool("json", false, "Emit machine-readable JSON output")
	)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: acpctl audit verify --audit PATH --audit-pubkey PATH --audit-kid KID")
		fmt.Fprintln(stderr, "                           [--archive-dir DIR] [--from-tip HEX] [--json]")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Replay the audit chain — the closed segments in the archive directory, then")
		fmt.Fprintln(stderr, "the live file — and verify every hash and signature, that each segment")
		fmt.Fprintln(stderr, "continues the one before it, and that each archive is the file the chain")
		fmt.Fprintln(stderr, "recorded when it closed it. Exits 0 on ok, 4 on the first integrity")
		fmt.Fprintln(stderr, "violation or when the chain cannot be followed back to genesis (pass")
		fmt.Fprintln(stderr, "--from-tip for segments verified elsewhere). The audit-pubkey + audit-kid")
		fmt.Fprintln(stderr, "should match keys.audit_signing in the daemon's config.")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *auditPath == "" || *pubKey == "" || *pubKID == "" {
		fmt.Fprintln(stderr, "acpctl audit verify: --audit, --audit-pubkey, --audit-kid all required")
		return 2
	}

	pub, err := readSigningPublicKey(*pubKey)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl audit verify: %v\n", err)
		return 1
	}

	var from []byte
	if *fromTip != "" {
		from, err = hex.DecodeString(*fromTip)
		if err != nil || len(from) != audit_event.HashSize {
			fmt.Fprintln(stderr, "acpctl audit verify: --from-tip must be a 32-byte hash in hex")
			return 2
		}
	}
	log, err := openAuditLog(*auditPath, *archive)
	if err != nil {
		fmt.Fprintf(stderr, "acpctl audit verify: open audit store: %v\n", err)
		return 1
	}

	resolver := newSinglePubkeyResolver(ids.KeyID(*pubKID), pub.Suite, pub.Bytes)
	verified, verifyErr := verifyAuditLog(log, resolver, from)
	res := auditVerifyResult{
		AuditPath:  *auditPath,
		ArchiveDir: log.archiveDir,
		Suite:      string(pub.Suite),
		EventCount: verified.Count,
		Segments:   verified.Segments,
	}
	if verified.Count > 0 && len(verified.Tip) > 0 {
		res.Tip = hex.EncodeToString(verified.Tip)
	}
	if verified.StartsAfter != nil {
		res.StartsAfter = hex.EncodeToString(verified.StartsAfter)
	}
	if verifyErr != nil {
		if !isVerdict(verifyErr) {
			// Not a verdict on the chain: a file that could not be read.
			fmt.Fprintf(stderr, "acpctl audit verify: load: %v\n", verifyErr)
			return 1
		}
		res.OK = false
		res.Error = verifyErr.Error()
		emitAuditVerify(stdout, *jsonOut, res)
		fmt.Fprintf(stderr, "acpctl audit verify: chain BROKEN — %v\n", verifyErr)
		return 4
	}
	res.OK = true
	emitAuditVerify(stdout, *jsonOut, res)
	return 0
}

type auditVerifyResult struct {
	OK         bool   `json:"ok"`
	AuditPath  string `json:"audit_path"`
	ArchiveDir string `json:"archive_dir,omitempty"`
	// Suite is the signature suite of the audit key (ADR 0031): every
	// event verified was signed under it.
	Suite      string `json:"signature_suite"`
	EventCount int    `json:"event_count"`
	// Tip is the hash of the last event. A log whose tail was cut off
	// still verifies; compare the tip with one recorded earlier.
	Tip string `json:"tip,omitempty"`
	// Segments is every file of the log in order: the archives, with
	// their hashes, then the live file (ADR 0027).
	Segments []segmentReport `json:"segments,omitempty"`
	// StartsAfter is the tip the oldest present segment continues from,
	// when the segments before it are not here.
	StartsAfter string `json:"starts_after_tip,omitempty"`
	Error       string `json:"error,omitempty"`
}

func emitAuditVerify(w io.Writer, asJSON bool, r auditVerifyResult) {
	if asJSON {
		_ = json.NewEncoder(w).Encode(r)
		return
	}
	if r.OK {
		fmt.Fprintf(w, "audit chain ok — %d events verified under %s, tip %s\n", r.EventCount, r.Suite, r.Tip)
	} else {
		fmt.Fprintf(w, "audit chain BROKEN: %s\n", r.Error)
	}
	if len(r.Segments) <= 1 && r.StartsAfter == "" {
		return
	}
	for _, seg := range r.Segments {
		kind := "archive"
		if seg.Live {
			kind = "live"
		}
		if seg.Events == 0 {
			fmt.Fprintf(w, "  %-7s %s: no events yet", kind, seg.Path)
		} else {
			fmt.Fprintf(w, "  %-7s %s: events #%d..#%d", kind, seg.Path, seg.FirstIndex, seg.FirstIndex+seg.Events-1)
		}
		if seg.SHA256 != "" {
			fmt.Fprintf(w, "  sha256 %s (%d bytes)", seg.SHA256, seg.Bytes)
		}
		fmt.Fprintln(w)
	}
	if r.StartsAfter != "" {
		fmt.Fprintf(w, "  starts after tip %s: the segments before it are not here\n", r.StartsAfter)
	}
}

// singlePubkeyResolver is a minimal Resolver that returns the same
// pubkey, of one signature suite, for a single registered KID.
type singlePubkeyResolver struct {
	kid    ids.KeyID
	suite  crypto.SignatureSuite
	pubkey []byte
}

func newSinglePubkeyResolver(kid ids.KeyID, suite crypto.SignatureSuite, pub []byte) keys.Resolver {
	return &singlePubkeyResolver{kid: kid, suite: suite, pubkey: append([]byte(nil), pub...)}
}

func (r *singlePubkeyResolver) Resolve(kid ids.KeyID, want keys.Purpose) (keys.VerifyingKey, error) {
	if kid != r.kid {
		return keys.VerifyingKey{}, shared_errors.Authority(
			shared_errors.CodeRequiredFieldMissing,
			fmt.Sprintf("acpctl audit verify: kid %q not registered (expected %q)", kid, r.kid),
			nil,
		)
	}
	if want != keys.PurposeSigningAudit {
		// Be strict: this resolver is purpose-bound to audit signing.
		// A caller who asks for any other purpose has a bug or is being
		// abused; return a clear error rather than silently allowing.
		return keys.VerifyingKey{}, shared_errors.Integrity(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("acpctl audit verify: purpose %s not accepted (only signing_audit)", want),
			nil,
		)
	}
	return keys.VerifyingKey{
		KeyID:     r.kid,
		Purpose:   keys.PurposeSigningAudit,
		Suite:     r.suite,
		PublicKey: r.pubkey,
	}, nil
}
