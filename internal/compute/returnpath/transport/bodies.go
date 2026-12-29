// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// FrameType is the on-wire `type` discriminator that every frame body
// carries as its first field. A change of any of the strings takes a new
// version of the wire.
//
// The constants stand in the order the frames appear in a session: the
// handshake (four), the job cycle (four), and the frames either side may
// send (three).
type FrameType string

const (
	// --- handshake ---

	FrameTypeHelloClient  FrameType = "HELLO_CLIENT"
	FrameTypeHelloServer  FrameType = "HELLO_SERVER"
	FrameTypeAttestClient FrameType = "ATTEST_CLIENT"
	FrameTypeSessionReady FrameType = "SESSION_READY"

	// --- job cycle ---

	FrameTypeJobRequest      FrameType = "JOB_REQUEST"
	FrameTypeJobAccept       FrameType = "JOB_ACCEPT"
	FrameTypeJobReject       FrameType = "JOB_REJECT"
	FrameTypeCandidateOutput FrameType = "CANDIDATE_OUTPUT"

	// --- utility / shared ---

	FrameTypeError     FrameType = "ERROR"
	FrameTypeHeartbeat FrameType = "HEARTBEAT"
	FrameTypeShutdown  FrameType = "SHUTDOWN"
)

// validFrameTypes enumerates every legal wire-format discriminator.
// An unknown `type` on a decoded frame is a Structural /
// CodeProtocolViolation.
var validFrameTypes = map[FrameType]struct{}{
	FrameTypeHelloClient:     {},
	FrameTypeHelloServer:     {},
	FrameTypeAttestClient:    {},
	FrameTypeSessionReady:    {},
	FrameTypeJobRequest:      {},
	FrameTypeJobAccept:       {},
	FrameTypeJobReject:       {},
	FrameTypeCandidateOutput: {},
	FrameTypeError:           {},
	FrameTypeHeartbeat:       {},
	FrameTypeShutdown:        {},
}

// IsValidFrameType reports whether t is one of the eleven frame types.
func IsValidFrameType(t FrameType) bool {
	_, ok := validFrameTypes[t]
	return ok
}

// ----------------------------------------------------------------------------
// Handshake bodies
// ----------------------------------------------------------------------------

// HelloClient is the first frame on every connection: the client
// asserts what wire version it wants to speak, offers a fresh nonce,
// and supplies the challenge bytes the server must cover in its
// subsequent TEE evidence.
//
// ProposedChallenge is opaque to transport — the client chose it, the
// server's TEE evidence must demonstrate it (i.e. the server-side
// attestation must bind ProposedChallenge into its quote_data). The
// server does NOT interpret ProposedChallenge as a structured value;
// the client may embed whatever context its attestation policy wants.
type HelloClient struct {
	Type              FrameType `json:"type"`
	WireMajor         uint8     `json:"wire_major"`
	WireMinor         uint8     `json:"wire_minor"`
	ClientNonce       []byte    `json:"client_nonce"`
	ProposedChallenge []byte    `json:"proposed_challenge,omitempty"`
}

// NewHelloClient constructs a HelloClient with the current Type tag and
// the negotiated wire version. Returns Structural / CodeNonceTooShort
// if nonce is shorter than NonceMinBytes.
func NewHelloClient(nonce, challenge []byte) (HelloClient, error) {
	if len(nonce) < NonceMinBytes {
		return HelloClient{}, shared_errors.Structural(
			CodeNonceTooShort,
			"returnpath/transport: HelloClient.ClientNonce below NonceMinBytes",
			nil,
		)
	}
	return HelloClient{
		Type:              FrameTypeHelloClient,
		WireMajor:         WireMajor,
		WireMinor:         WireMinor,
		ClientNonce:       append([]byte(nil), nonce...),
		ProposedChallenge: append([]byte(nil), challenge...),
	}, nil
}

// Validate runs structural checks on a decoded HelloClient: Type discriminator
// is correct, the wire version is this side's, nonce meets NonceMinBytes.
func (h HelloClient) Validate() error {
	if h.Type != FrameTypeHelloClient {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: HelloClient.type mismatch",
			nil,
		)
	}
	if h.WireMajor != WireMajor || h.WireMinor != WireMinor {
		return shared_errors.Structural(
			CodeUnsupportedWireVersion,
			fmt.Sprintf("returnpath/transport: HelloClient declares wire %d.%d; this side speaks %d.%d (1.1 carries Evidence as a CMW record, RFC 9999)", h.WireMajor, h.WireMinor, WireMajor, WireMinor),
			nil,
		)
	}
	if len(h.ClientNonce) < NonceMinBytes {
		return shared_errors.Structural(
			CodeNonceTooShort,
			"returnpath/transport: HelloClient.ClientNonce below NonceMinBytes",
			nil,
		)
	}
	return nil
}

// HelloServer is the server's handshake-phase response: it echoes the
// client's nonce (so the client can prove freshness), adds its own
// nonce, presents its TEE evidence, and publishes the session-key
// derivation context both sides will feed into HKDF.
//
// ServerEvidence is opaque to transport — the client's attestation
// verifier (provided by the caller of Dial/Handshake) is responsible
// for interpreting it. The transport layer only ensures the frame is
// well-formed and relays ServerEvidence upward.
type HelloServer struct {
	Type            FrameType `json:"type"`
	ClientNonceEcho []byte    `json:"client_nonce_echo"`
	ServerNonce     []byte    `json:"server_nonce"`
	ServerEvidence  CMWRecord `json:"server_evidence"`

	// DerivationContext is the HKDF info-string both sides feed into
	// the session-key derivation (deriveSessionKeys). It is public on the
	// wire; its role is to domain-separate this session's MAC key from
	// any other session's.
	DerivationContext []byte `json:"derivation_context"`
}

// NewHelloServer constructs a HelloServer. Returns Structural /
// CodeNonceTooShort when either nonce fails the minimum-length check;
// clientNonceEcho must match the HelloClient.ClientNonce this server
// just received.
func NewHelloServer(clientNonceEcho, serverNonce []byte, serverEvidence CMWRecord, derivationContext []byte) (HelloServer, error) {
	if len(clientNonceEcho) < NonceMinBytes {
		return HelloServer{}, shared_errors.Structural(
			CodeNonceTooShort,
			"returnpath/transport: HelloServer.ClientNonceEcho below NonceMinBytes",
			nil,
		)
	}
	if len(serverNonce) < NonceMinBytes {
		return HelloServer{}, shared_errors.Structural(
			CodeNonceTooShort,
			"returnpath/transport: HelloServer.ServerNonce below NonceMinBytes",
			nil,
		)
	}
	if err := serverEvidence.check(); err != nil {
		return HelloServer{}, err
	}
	return HelloServer{
		Type:              FrameTypeHelloServer,
		ClientNonceEcho:   append([]byte(nil), clientNonceEcho...),
		ServerNonce:       append([]byte(nil), serverNonce...),
		ServerEvidence:    CMWRecord{Type: serverEvidence.Type, Value: append([]byte(nil), serverEvidence.Value...), Ind: serverEvidence.Ind},
		DerivationContext: append([]byte(nil), derivationContext...),
	}, nil
}

// Validate runs structural checks on a decoded HelloServer.
func (h HelloServer) Validate() error {
	if h.Type != FrameTypeHelloServer {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: HelloServer.type mismatch",
			nil,
		)
	}
	if len(h.ClientNonceEcho) < NonceMinBytes {
		return shared_errors.Structural(
			CodeNonceTooShort,
			"returnpath/transport: HelloServer.ClientNonceEcho below NonceMinBytes",
			nil,
		)
	}
	if len(h.ServerNonce) < NonceMinBytes {
		return shared_errors.Structural(
			CodeNonceTooShort,
			"returnpath/transport: HelloServer.ServerNonce below NonceMinBytes",
			nil,
		)
	}
	if err := h.ServerEvidence.check(); err != nil {
		return err
	}
	if len(h.DerivationContext) == 0 {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: HelloServer.DerivationContext required",
			nil,
		)
	}
	return nil
}

// AttestClient is the third handshake frame: the client's own TEE
// evidence. It covers both nonces and the derivation context
// (transcriptClientChallenge), so a quote made for another session does
// not verify. With it both peers have shown that they are TEE-bound,
// before any sealed material moves.
type AttestClient struct {
	Type           FrameType `json:"type"`
	ClientEvidence CMWRecord `json:"client_evidence"`
}

// NewAttestClient constructs an AttestClient. Evidence must be
// non-empty.
func NewAttestClient(evidence CMWRecord) (AttestClient, error) {
	if err := evidence.check(); err != nil {
		return AttestClient{}, err
	}
	return AttestClient{
		Type:           FrameTypeAttestClient,
		ClientEvidence: CMWRecord{Type: evidence.Type, Value: append([]byte(nil), evidence.Value...), Ind: evidence.Ind},
	}, nil
}

// Validate runs structural checks on a decoded AttestClient.
func (a AttestClient) Validate() error {
	if a.Type != FrameTypeAttestClient {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: AttestClient.type mismatch",
			nil,
		)
	}
	if err := a.ClientEvidence.check(); err != nil {
		return err
	}
	return nil
}

// SessionReady is the fourth and final handshake frame: the server
// confirms that both TEE evidences verified and that every later frame
// carries a MAC.
//
// ReadyAt is when the session became ready by the server's clock, for the
// logs of both sides.
type SessionReady struct {
	Type    FrameType `json:"type"`
	ReadyAt time.Time `json:"ready_at"`
}

// NewSessionReady constructs a SessionReady frame.
func NewSessionReady(now time.Time) SessionReady {
	return SessionReady{
		Type:    FrameTypeSessionReady,
		ReadyAt: now.UTC(),
	}
}

// Validate runs structural checks on a decoded SessionReady.
func (s SessionReady) Validate() error {
	if s.Type != FrameTypeSessionReady {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: SessionReady.type mismatch",
			nil,
		)
	}
	if s.ReadyAt.IsZero() {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: SessionReady.ReadyAt required",
			nil,
		)
	}
	return nil
}

// ----------------------------------------------------------------------------
// Job-cycle bodies
// ----------------------------------------------------------------------------

// SealedMaterialRef is one sealed component of a JobRequest: the nonce,
// the ciphertext and the AAD of AES-256-GCM, and the id of the key in the
// worker's keystore that opens them.
//
// StoreKey is room for the name of sealed bytes kept elsewhere. No
// program sets or reads it: a component travels inside the frame.
type SealedMaterialRef struct {
	StoreKey       string `json:"store_key,omitempty"`
	RecipientKeyID string `json:"recipient_key_id"`
	Nonce          []byte `json:"nonce"`
	Ciphertext     []byte `json:"ciphertext"`
	AAD            []byte `json:"aad,omitempty"`
}

// JobRequest is the server-to-client frame that carries one job: fields
// of the authority's ReconstructionJobManifest under the same names, and
// the sealed material the worker is asked to operate on.
//
// SchemaVersion is the version of this body, 1, and not the manifest's.
type JobRequest struct {
	Type                   FrameType           `json:"type"`
	SchemaVersion          uint16              `json:"schema_version"`
	ManifestID             string              `json:"manifest_id"`
	SessionID              string              `json:"session_id"`
	ExpectedOutputKind     string              `json:"expected_output_kind"`
	ExpectedOutputMaxBytes uint64              `json:"expected_output_max_bytes"`
	Deadline               time.Time           `json:"deadline"`
	IssuedAt               time.Time           `json:"issued_at"`
	SealedMaterial         []SealedMaterialRef `json:"sealed_material"`
}

// Validate checks JobRequest structurally. The manifest's signature is
// not part of it: the signed manifest stays with the authority, and the
// worker takes the job on the handshake that attested the authority.
func (j JobRequest) Validate() error {
	if j.Type != FrameTypeJobRequest {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.type mismatch",
			nil,
		)
	}
	if j.SchemaVersion != 1 {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.schema_version must be 1",
			nil,
		)
	}
	if j.ManifestID == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.manifest_id required",
			nil,
		)
	}
	if j.SessionID == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.session_id required",
			nil,
		)
	}
	if j.ExpectedOutputKind == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.expected_output_kind required",
			nil,
		)
	}
	if j.ExpectedOutputMaxBytes == 0 {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.expected_output_max_bytes must be > 0",
			nil,
		)
	}
	if j.Deadline.IsZero() {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.deadline required",
			nil,
		)
	}
	if j.IssuedAt.IsZero() {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.issued_at required",
			nil,
		)
	}
	if !j.Deadline.After(j.IssuedAt) {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.deadline must be after issued_at",
			nil,
		)
	}
	if len(j.SealedMaterial) == 0 {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobRequest.sealed_material required",
			nil,
		)
	}
	for i, m := range j.SealedMaterial {
		if m.RecipientKeyID == "" || len(m.Nonce) == 0 || len(m.Ciphertext) == 0 {
			return shared_errors.Structural(
				CodeProtocolViolation,
				"returnpath/transport: JobRequest.sealed_material["+itoa(i)+"] missing mandatory fields",
				nil,
			)
		}
	}
	return nil
}

// JobAccept is the worker's yes to a job: it has the manifest, it has
// opened the material, and it will compute, in about EstimatedDuration. A
// worker that declines says so with a JobReject.
type JobAccept struct {
	Type              FrameType     `json:"type"`
	ManifestID        string        `json:"manifest_id"`
	AcceptedAt        time.Time     `json:"accepted_at"`
	EstimatedDuration time.Duration `json:"estimated_duration_ns"`
}

// Validate structural-checks a JobAccept.
func (j JobAccept) Validate() error {
	if j.Type != FrameTypeJobAccept {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobAccept.type mismatch",
			nil,
		)
	}
	if j.ManifestID == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobAccept.manifest_id required",
			nil,
		)
	}
	if j.AcceptedAt.IsZero() {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobAccept.accepted_at required",
			nil,
		)
	}
	if j.EstimatedDuration <= 0 {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobAccept.estimated_duration_ns must be > 0",
			nil,
		)
	}
	return nil
}

// JobReject is the worker's negative acknowledgement. The Reason
// field MUST be a stable canonical code (either one of shared/errors
// Code* or a transport-local Code*) so the server can classify the
// rejection without parsing HumanMessage.
type JobReject struct {
	Type         FrameType `json:"type"`
	ManifestID   string    `json:"manifest_id"`
	RejectedAt   time.Time `json:"rejected_at"`
	Reason       string    `json:"reason"`
	HumanMessage string    `json:"human_message,omitempty"`
}

// Validate structural-checks a JobReject.
func (j JobReject) Validate() error {
	if j.Type != FrameTypeJobReject {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobReject.type mismatch",
			nil,
		)
	}
	if j.ManifestID == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobReject.manifest_id required",
			nil,
		)
	}
	if j.RejectedAt.IsZero() {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobReject.rejected_at required",
			nil,
		)
	}
	if j.Reason == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: JobReject.reason required",
			nil,
		)
	}
	return nil
}

// CandidateOutputFrame is the worker-to-server frame that carries the
// proposed output: the fields of returnpath.CandidateOutput, which the
// server translates it into, and the worker's signature over the
// canonical encoding of all the rest (CoverBytes).
type CandidateOutputFrame struct {
	Type               FrameType `json:"type"`
	ManifestID         string    `json:"manifest_id"`
	SessionID          string    `json:"session_id"`
	OutputKind         string    `json:"output_kind"`
	Bytes              []byte    `json:"bytes"`
	ProducedAt         time.Time `json:"produced_at"`
	WorkerSigningKeyID string    `json:"worker_signing_key_id"`
	// WorkerSignatureAlg is the signature suite the frame was signed
	// under (ADR 0031): absent for ed25519, the suite id otherwise. Under
	// the signature (CoverBytes keeps it), so the suite cannot be swapped.
	WorkerSignatureAlg crypto.SignatureSuite `json:"worker_signature_alg,omitempty"`
	WorkerSignature    []byte                `json:"worker_signature"`
}

// Validate structural-checks a CandidateOutputFrame. Does NOT verify
// WorkerSignature — that is the caller's responsibility (the caller
// has the Resolver for worker keys; transport does not).
func (c CandidateOutputFrame) Validate() error {
	if c.Type != FrameTypeCandidateOutput {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: CandidateOutputFrame.type mismatch",
			nil,
		)
	}
	if c.ManifestID == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: CandidateOutputFrame.manifest_id required",
			nil,
		)
	}
	if c.SessionID == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: CandidateOutputFrame.session_id required",
			nil,
		)
	}
	if c.OutputKind == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: CandidateOutputFrame.output_kind required",
			nil,
		)
	}
	if len(c.Bytes) == 0 {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: CandidateOutputFrame.bytes required (empty success is a protocol violation per /internal/compute/returnpath/candidate_output.go)",
			nil,
		)
	}
	if c.ProducedAt.IsZero() {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: CandidateOutputFrame.produced_at required",
			nil,
		)
	}
	if c.WorkerSigningKeyID == "" {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: CandidateOutputFrame.worker_signing_key_id required",
			nil,
		)
	}
	if len(c.WorkerSignature) == 0 {
		return shared_errors.Structural(
			CodeProtocolViolation,
			"returnpath/transport: CandidateOutputFrame.worker_signature required",
			nil,
		)
	}
	return nil
}

// CoverBytes returns the canonical-JSON bytes the worker must sign.
// This is the body with WorkerSignature zeroed out. The server
// re-encodes the received frame the same way and verifies the
// signature against CoverBytes.
func (c CandidateOutputFrame) CoverBytes() ([]byte, error) {
	cp := c
	cp.WorkerSignature = nil
	return EncodeBody(cp)
}

// ----------------------------------------------------------------------------
// Utility bodies
// ----------------------------------------------------------------------------

// ErrorFrame wraps ErrorEnvelope in a frame-typed shell. ErrorEnvelope
// itself is defined in errors.go (where the classified-error mapping
// lives); the frame wrapper adds the `type` discriminator. Whoever reads
// one makes a classified error of its envelope
// (ErrorEnvelope.AsClassifiedError).
type ErrorFrame struct {
	Type     FrameType     `json:"type"`
	Envelope ErrorEnvelope `json:"envelope"`
}

// NewErrorFrame wraps an ErrorEnvelope for the wire.
func NewErrorFrame(env ErrorEnvelope) ErrorFrame {
	return ErrorFrame{
		Type:     FrameTypeError,
		Envelope: env,
	}
}

// Heartbeat says that its sender is still there. Either side may send one
// while the other waits for a frame: the receiver skips it and reads on.
// SentAt is all it carries. It is a frame of the protocol; no program sends
// one.
type Heartbeat struct {
	Type   FrameType `json:"type"`
	SentAt time.Time `json:"sent_at"`
}

// NewHeartbeat constructs a Heartbeat, for tests.
func NewHeartbeat(now time.Time) Heartbeat {
	return Heartbeat{
		Type:   FrameTypeHeartbeat,
		SentAt: now.UTC(),
	}
}

// Shutdown is a graceful-close announcement. After sending a Shutdown
// frame the sender SHOULD NOT send any further frames except a final
// ErrorFrame if something goes wrong during close; the receiver
// SHOULD finish any in-flight job (CandidateOutput or JobReject) and
// then close its own half of the connection.
//
// Reason is a stable canonical code (typically "normal_close" for
// clean shutdowns, or a shared/errors Code* value when closing due to
// a detected condition).
type Shutdown struct {
	Type         FrameType `json:"type"`
	SentAt       time.Time `json:"sent_at"`
	Reason       string    `json:"reason"`
	HumanMessage string    `json:"human_message,omitempty"`
}

// CodeShutdownNormal is the canonical reason code for a graceful
// close that was not triggered by an error.
const CodeShutdownNormal = "normal_close"

// NewShutdown constructs a Shutdown frame.
func NewShutdown(now time.Time, reason, msg string) Shutdown {
	if reason == "" {
		reason = CodeShutdownNormal
	}
	return Shutdown{
		Type:         FrameTypeShutdown,
		SentAt:       now.UTC(),
		Reason:       reason,
		HumanMessage: msg,
	}
}

// itoa writes i in decimal, for the index in a message of
// JobRequest.Validate.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}
