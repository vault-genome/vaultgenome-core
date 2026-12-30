// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

// The vTPM sealer. A TDX Trust Domain and an Azure confidential VM give the
// guest no sealing key of their own, but both give it a virtual TPM, and the
// TPM's business is exactly this: to hold a secret that only a machine in a
// known state can have back.
//
// Seal makes a fresh AES-256 key, hands it to the vTPM as a sealed object
// under a storage key of this TPM's own with a policy that only this
// boot's PCR values satisfy, and encrypts the plaintext under that key
// (AES-256-GCM, with the caller's AAD). The blob carries the sealed
// object's public and private parts, the PCR selection and the
// ciphertext; the AES key is never written to disk (tpm2_create reads it
// from stdin) and is zeroed once used. Unseal loads the object and asks
// the vTPM for the key under a PCR policy session: on another boot — a
// changed kernel or firmware, another machine, a cleared TPM — the policy
// fails and the vTPM refuses, and so does the AEAD if anything else was
// touched.
//
// The storage key is a primary key of the endorsement hierarchy, the one that a
// TPM is known by. The first seal has it made, and the TPM keeps it: a primary
// key made again is the same one only while the TPM's program derives it in the
// same way, and a cloud can change that program.
//
// The tools are tpm2-tools (tpm2_readpublic, tpm2_createprimary,
// tpm2_evictcontrol, tpm2_createpolicy, tpm2_create, tpm2_load, tpm2_unseal),
// run as processes like the azure-cgpu producer's quote; no TPM library enters
// the build.
//
// A TPM guards authorizations against guessing (its dictionary-attack
// protection). A hard reset or a power cut counts as a wrong guess, and a few
// of them lock every guarded key for a time: on Compute Engine and on Azure
// three, and one is forgotten in 1000 seconds. There is nothing to guess here,
// a PCR policy has no password, so neither the sealed object nor the storage
// key is under that guard (noda).
//
// The PCR selection is the operator's: by default the fifteen PCRs the
// azure-cgpu registry pin covers (0 to 14), so the escrow key opens only on
// the boot the operator pinned.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// VTPMSealedSchema names the sealed blob's shape, and with it the key its object
// is loaded under. A v1 or v2 blob's is a primary key of the owner hierarchy,
// made again at each use. v1's has the attributes that tpm2_createprimary gives
// by default, and so stands under the TPM's guard against guessing: such a blob
// does not open while the TPM is locked.
const (
	VTPMSealedSchema   = "vault-genome/vtpm-sealed/v3"
	vtpmSealedSchemaV2 = "vault-genome/vtpm-sealed/v2"
	vtpmSealedSchemaV1 = "vault-genome/vtpm-sealed/v1"
)

// vtpmStorageAttributes are the default ones of tpm2_createprimary and noda.
const vtpmStorageAttributes = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt"

// vtpmStorageHandle is where the TPM keeps the storage key: in the range that
// TCG's registry of handles leaves to applications for keys of the endorsement
// hierarchy, 0x81018000 to 0x8101FFFF.
const vtpmStorageHandle = "0x8101D647"

// vtpmStoragePublic begins the storage key's public area (TPMT_PUBLIC), all but
// its point on the curve.
var vtpmStoragePublic = []byte{
	0x00, 0x23, // an elliptic curve key
	0x00, 0x0b, // named by SHA-256
	0x00, 0x03, 0x04, 0x72, // vtpmStorageAttributes
	0x00, 0x00, // no policy
	0x00, 0x06, 0x00, 0x80, 0x00, 0x43, // AES-128-CFB for what is under it
	0x00, 0x10, // no scheme
	0x00, 0x03, // NIST P-256
	0x00, 0x10, // no KDF
}

// tpmEndorsement is the endorsement hierarchy's handle (TPM_RH_ENDORSEMENT).
const tpmEndorsement = 0x4000000b

// DefaultVTPMSealPCRs is the PCR selection a sealed key is bound to when
// the operator names none: the same PCRs the azure-cgpu quote covers.
const DefaultVTPMSealPCRs = DefaultTPMQuotePCRs

// vtpmSealedObjectAttributes leaves the sealed object usable under its
// policy only (no userwithauth: a password never opens it), pinned to
// this TPM and parent, and outside the TPM's guard against guessing.
const vtpmSealedObjectAttributes = "fixedtpm|fixedparent|noda"

// ifLocked adds to a tool's failure what it means where the TPM's guard
// against guessing is the reason (TPM_RC_LOCKOUT) and nobody has guessed.
func ifLocked(err error) error {
	if err == nil || !strings.Contains(err.Error(), "(0x921)") {
		return err
	}
	return fmt.Errorf("the TPM is locked: it counts each hard reset as a wrong guess, and forgets them one by one with time (tpm2_getcap properties-variable): %w", err)
}

// runCommandInput runs a tool with stdin, as runCommand does without.
var runCommandInput = func(timeout time.Duration, stdin []byte, argv ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // argv is the operator's configuration
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(stdin), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(argv[0]), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// VTPMSealerConfig configures a VTPMSealer.
type VTPMSealerConfig struct {
	// TPM2ToolsDir is where the tpm2_* tools live; empty means PATH.
	TPM2ToolsDir string
	// PCRs is the selection the sealed key is bound to ("sha256:0,1,...");
	// empty means DefaultVTPMSealPCRs.
	PCRs string
	// Timeout bounds each tool invocation; zero means one minute.
	Timeout time.Duration
}

// VTPMSealer seals to the guest's vTPM. See the file comment.
type VTPMSealer struct {
	cfg VTPMSealerConfig
}

// NewVTPMSealer checks the PCR selection and returns the sealer. Nothing
// is run against the TPM until Seal or Unseal.
func NewVTPMSealer(cfg VTPMSealerConfig) (*VTPMSealer, error) {
	if cfg.PCRs == "" {
		cfg.PCRs = DefaultVTPMSealPCRs
	}
	if err := ValidatePCRSelection(cfg.PCRs); err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "vtpm-sealer: "+err.Error(), nil)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = time.Minute
	}
	return &VTPMSealer{cfg: cfg}, nil
}

// ValidatePCRSelection accepts "sha256:<n>[,<n>...]" with every n in
// 0..23, the form tpm2-tools take and the only bank this sealer binds.
func ValidatePCRSelection(sel string) error {
	bank, list, ok := strings.Cut(sel, ":")
	if !ok || bank != "sha256" || list == "" {
		return fmt.Errorf("PCR selection %q: want sha256:<n>[,<n>] with n in 0-23", sel)
	}
	seen := map[int]bool{}
	for _, f := range strings.Split(list, ",") {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n > 23 {
			return fmt.Errorf("PCR selection %q: %q is not a PCR index (0-23)", sel, f)
		}
		if seen[n] {
			return fmt.Errorf("PCR selection %q: PCR %d listed twice", sel, n)
		}
		seen[n] = true
	}
	return nil
}

// PCRs is the selection this sealer binds to.
func (s *VTPMSealer) PCRs() string { return s.cfg.PCRs }

func (s *VTPMSealer) tool(name string) string {
	if s.cfg.TPM2ToolsDir == "" {
		return name
	}
	return filepath.Join(s.cfg.TPM2ToolsDir, name)
}

// vtpmSealedBlob is the sealed form: what the TPM needs to give the key
// back, and what the key protects.
type vtpmSealedBlob struct {
	Schema  string `json:"schema"`
	PCRs    string `json:"pcrs"`
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
	Box     []byte `json:"box"`
}

// primary makes a primary key of a hierarchy in dir and returns its context
// file. The same hierarchy, attributes and TPM give the same key.
func (s *VTPMSealer) primary(dir, hierarchy, attributes string) (string, error) {
	ctx := filepath.Join(dir, "primary.ctx")
	argv := []string{s.tool("tpm2_createprimary"), "-C", hierarchy, "-g", "sha256", "-G", "ecc", "-c", ctx, "-Q"}
	if attributes != "" {
		argv = append(argv, "-a", attributes)
	}
	if _, err := runCommand(s.cfg.Timeout, argv...); err != nil {
		return "", fmt.Errorf("vtpm-sealer: primary key: %w", err)
	}
	return ctx, nil
}

// parent is the key that the object of a blob of a schema stands under.
func (s *VTPMSealer) parent(dir, schema string) (string, error) {
	switch schema {
	case vtpmSealedSchemaV1:
		return s.primary(dir, "o", "")
	case vtpmSealedSchemaV2:
		return s.primary(dir, "o", vtpmStorageAttributes)
	}
	return vtpmStorageHandle, s.storageKey(dir)
}

// errNotStorageKey is why a key at vtpmStorageHandle is not used.
var errNotStorageKey = errors.New("the key that the TPM keeps there is not one that this program made in it")

// storageKey sees that the TPM keeps the storage key, and has it made where it
// does not yet, or no longer.
func (s *VTPMSealer) storageKey(dir string) error {
	missing := s.readStorageKey(dir)
	if missing == nil || errors.Is(missing, errNotStorageKey) {
		return missing
	}
	ctx, err := s.primary(dir, "e", vtpmStorageAttributes)
	if err != nil {
		return err
	}
	// Where two come here at once, the second finds the place taken, by the
	// same key: what counts is what the TPM keeps now.
	_, kept := runCommand(s.cfg.Timeout, s.tool("tpm2_evictcontrol"), "-C", "o", "-c", ctx, vtpmStorageHandle, "-Q")
	if err := s.readStorageKey(dir); err != nil {
		return fmt.Errorf("vtpm-sealer: the TPM did not keep the storage key: %w", errors.Join(kept, err))
	}
	return nil
}

// readStorageKey reads the key at vtpmStorageHandle and holds it to what
// storageKey makes. Whoever knows a storage key opens what is under it, so a
// key that somebody has brought there is not used.
func (s *VTPMSealer) readStorageKey(dir string) error {
	pub, qualified := filepath.Join(dir, "storage.pub"), filepath.Join(dir, "storage.qname")
	if _, err := runCommand(s.cfg.Timeout, s.tool("tpm2_readpublic"), "-c", vtpmStorageHandle, "-o", pub, "-q", qualified, "-Q"); err != nil {
		return err
	}
	area, err := os.ReadFile(pub)
	if err != nil {
		return err
	}
	name, err := os.ReadFile(qualified)
	if err != nil {
		return err
	}
	if !isStorageKey(area, name) {
		return shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "vtpm-sealer: handle "+vtpmStorageHandle, errNotStorageKey)
	}
	return nil
}

// isStorageKey says whether a public area (TPM2B_PUBLIC) and the qualified name
// that the TPM gives for it are the storage key's. A qualified name is the hash
// of all that a key stands under and of its own name. This one shows a primary
// key of the endorsement hierarchy, which the TPM derived from its own seed; the
// attributes in the public area, that no part of it ever leaves the TPM.
func isStorageKey(public, qualified []byte) bool {
	if len(public) < 2 || !bytes.HasPrefix(public[2:], vtpmStoragePublic) {
		return false
	}
	name := tpmName(public[2:])
	return bytes.Equal(qualified, tpmName(append(binary.BigEndian.AppendUint32(nil, tpmEndorsement), name...)))
}

// tpmName is how a TPM names what it hashes with SHA-256: the algorithm, then
// the hash.
func tpmName(b []byte) []byte {
	h := sha256.Sum256(b)
	return append([]byte{0x00, 0x0b}, h[:]...)
}

// Seal implements Sealer.
func (s *VTPMSealer) Seal(plaintext, aad []byte) (sealed []byte, err error) {
	const pattern = "vg-vtpm-seal-*"
	defer func() { err = shared_errors.Unnumbered(err, pattern) }()
	dir, err := os.MkdirTemp("", pattern)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	parent, err := s.parent(dir, VTPMSealedSchema)
	if err != nil {
		return nil, err
	}
	policy := filepath.Join(dir, "pcr.policy")
	if _, err := runCommand(s.cfg.Timeout, s.tool("tpm2_createpolicy"), "--policy-pcr", "-l", s.cfg.PCRs, "-L", policy, "-Q"); err != nil {
		return nil, fmt.Errorf("vtpm-sealer: PCR policy for %s: %w", s.cfg.PCRs, err)
	}
	key := make([]byte, crypto.AES256KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	defer zeroize(key)
	pub, priv := filepath.Join(dir, "seal.pub"), filepath.Join(dir, "seal.priv")
	if _, err := runCommandInput(s.cfg.Timeout, key, s.tool("tpm2_create"), "-C", parent, "-L", policy, "-a", vtpmSealedObjectAttributes,
		"-i", "-", "-u", pub, "-r", priv, "-Q"); err != nil {
		return nil, fmt.Errorf("vtpm-sealer: seal the key to the vTPM: %w", err)
	}
	pubB, err := os.ReadFile(pub)
	if err != nil {
		return nil, err
	}
	privB, err := os.ReadFile(priv)
	if err != nil {
		return nil, err
	}
	if len(pubB) == 0 || len(privB) == 0 {
		return nil, errors.New("vtpm-sealer: tpm2_create wrote an empty sealed object")
	}
	box, err := sevAEADSeal(key, plaintext, aad)
	if err != nil {
		return nil, fmt.Errorf("vtpm-sealer: AEAD seal: %w", err)
	}
	return json.Marshal(vtpmSealedBlob{Schema: VTPMSealedSchema, PCRs: s.cfg.PCRs, Public: pubB, Private: privB, Box: box})
}

// Unseal implements Sealer.
func (s *VTPMSealer) Unseal(sealed, aad []byte) (plaintext []byte, err error) {
	const pattern = "vg-vtpm-unseal-*"
	defer func() { err = shared_errors.Unnumbered(err, pattern) }()
	var b vtpmSealedBlob
	dec := json.NewDecoder(bytes.NewReader(sealed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "vtpm-sealer: not a sealed blob", err)
	}
	switch {
	case b.Schema != VTPMSealedSchema && b.Schema != vtpmSealedSchemaV2 && b.Schema != vtpmSealedSchemaV1:
		return nil, shared_errors.Structural(shared_errors.CodeSchemaVersionUnsupported, fmt.Sprintf("vtpm-sealer: blob schema %q, want %q", b.Schema, VTPMSealedSchema), nil)
	case b.PCRs != s.cfg.PCRs:
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, fmt.Sprintf("vtpm-sealer: the blob is bound to PCRs %q, this sealer binds %q", b.PCRs, s.cfg.PCRs), nil)
	case len(b.Public) == 0 || len(b.Private) == 0 || len(b.Box) == 0:
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "vtpm-sealer: blob lacks the sealed object or the ciphertext", nil)
	}
	dir, err := os.MkdirTemp("", pattern)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	parent, err := s.parent(dir, b.Schema)
	if err != nil {
		return nil, err
	}
	pub, priv, ctx := filepath.Join(dir, "seal.pub"), filepath.Join(dir, "seal.priv"), filepath.Join(dir, "seal.ctx")
	if err := os.WriteFile(pub, b.Public, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(priv, b.Private, 0o600); err != nil {
		return nil, err
	}
	if _, err := runCommand(s.cfg.Timeout, s.tool("tpm2_load"), "-C", parent, "-u", pub, "-r", priv, "-c", ctx, "-Q"); err != nil {
		if why := ifLocked(err); why != err {
			return nil, fmt.Errorf("vtpm-sealer: %w", why)
		}
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid,
			"vtpm-sealer: the vTPM did not load the sealed object (another TPM, or one that was cleared?)", err)
	}
	key, err := runCommand(s.cfg.Timeout, s.tool("tpm2_unseal"), "-c", ctx, "-p", "pcr:"+b.PCRs)
	if err != nil {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("vtpm-sealer: the vTPM refused to unseal under this boot's PCRs %s (another boot, another machine?)", b.PCRs), err)
	}
	defer zeroize(key)
	if len(key) != crypto.AES256KeySize {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid,
			fmt.Sprintf("vtpm-sealer: the vTPM returned %d bytes, want %d", len(key), crypto.AES256KeySize), nil)
	}
	plaintext, err = sevAEADOpen(key, b.Box, aad)
	if err != nil {
		return nil, shared_errors.Integrity(shared_errors.CodeSignatureInvalid, "vtpm-sealer: AEAD open", err)
	}
	return plaintext, nil
}
