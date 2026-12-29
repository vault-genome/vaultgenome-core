// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// fakeVTPM stands in for tpm2-tools over a vTPM: a primary key that is
// the same every time for the same attributes, a policy digest that is a
// function of the boot's PCR state and the selection, sealed objects it hands
// back only under that same primary and policy, and a guard against guessing
// that, once locked, refuses every key without noda. It also records every
// call and every argument the sealer passes, which is the contract this file
// pins.
type fakeVTPM struct {
	t       *testing.T
	boot    string // what the PCRs measure this boot
	locked  bool   // by hard resets in a row
	secrets map[string][]byte
	under   map[string]string // the primary each object was made under
	calls   []string
	args    map[string][]string
	fail    map[string]error
	stdin   map[string][]byte
}

func newFakeVTPM(t *testing.T) *fakeVTPM {
	t.Helper()
	f := &fakeVTPM{t: t, boot: "boot-1", secrets: map[string][]byte{}, under: map[string]string{}, args: map[string][]string{}, fail: map[string]error{}, stdin: map[string][]byte{}}
	oldRun, oldIn := runCommand, runCommandInput
	t.Cleanup(func() { runCommand, runCommandInput = oldRun, oldIn })
	runCommand = func(timeout time.Duration, argv ...string) ([]byte, error) { return f.run(timeout, nil, argv...) }
	runCommandInput = f.run
	return f
}

func (f *fakeVTPM) policy(sel string) []byte {
	d := sha256.Sum256([]byte(f.boot + "|" + sel))
	return d[:]
}

func (f *fakeVTPM) run(_ time.Duration, stdin []byte, argv ...string) ([]byte, error) {
	name := filepath.Base(argv[0])
	f.calls = append(f.calls, name)
	f.args[name] = argv[1:]
	if stdin != nil {
		f.stdin[name] = append([]byte(nil), stdin...)
	}
	if err := f.fail[name]; err != nil {
		return nil, err
	}
	arg := func(flag string) string {
		for i := range argv {
			if argv[i] == flag && i+1 < len(argv) {
				return argv[i+1]
			}
		}
		return ""
	}
	has := func(flag string) bool {
		for _, a := range argv {
			if a == flag {
				return true
			}
		}
		return false
	}
	// parent is the primary key a tool is given; a locked TPM lets nobody use
	// one that its guard covers.
	parent := func() (string, error) {
		p, _ := os.ReadFile(arg("-C"))
		switch {
		case !strings.HasPrefix(string(p), "primary:owner:ecc:sha256:"):
			return "", errors.New("no primary")
		case f.locked && !strings.Contains(string(p), "|noda|"):
			return "", errors.New(name + ": exit status 1: ERROR: Esys_Load(0x921) - tpm:warn(2.0): authorizations for objects subject to DA protection are not allowed at this time because the TPM is in DA lockout mode")
		}
		return string(p), nil
	}
	switch name {
	case "tpm2_createprimary":
		return nil, os.WriteFile(arg("-c"), []byte("primary:owner:ecc:sha256:"+arg("-a")), 0o600)
	case "tpm2_createpolicy":
		if !has("--policy-pcr") {
			return nil, errors.New("not a PCR policy")
		}
		return nil, os.WriteFile(arg("-L"), f.policy(arg("-l")), 0o600)
	case "tpm2_create":
		under, err := parent()
		if err != nil {
			return nil, err
		}
		if arg("-i") != "-" {
			return nil, errors.New("the secret must come on stdin")
		}
		policy, err := os.ReadFile(arg("-L"))
		if err != nil {
			return nil, err
		}
		id := sha256.Sum256(append([]byte("priv|"+under+"|"), stdin...))
		f.under[hex.EncodeToString(id[:])] = under
		f.secrets[hex.EncodeToString(id[:])] = append([]byte(nil), stdin...)
		if err := os.WriteFile(arg("-u"), policy, 0o600); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(arg("-r"), id[:], 0o600)
	case "tpm2_load":
		under, err := parent()
		if err != nil {
			return nil, err
		}
		pub, err := os.ReadFile(arg("-u"))
		if err != nil {
			return nil, err
		}
		priv, err := os.ReadFile(arg("-r"))
		if err != nil {
			return nil, err
		}
		if of, ok := f.under[hex.EncodeToString(priv)]; !ok || of != under {
			return nil, errors.New("integrity check failed: not an object of this TPM")
		}
		return nil, os.WriteFile(arg("-c"), append(append([]byte(nil), pub...), priv...), 0o600)
	case "tpm2_unseal":
		ctx, err := os.ReadFile(arg("-c"))
		if err != nil {
			return nil, err
		}
		pub, priv := ctx[:32], ctx[32:]
		sel := strings.TrimPrefix(arg("-p"), "pcr:")
		if !bytes.Equal(pub, f.policy(sel)) {
			return nil, errors.New("policy check failed (TPM_RC_POLICY_FAIL)")
		}
		// A TPM hands out a fresh copy on every unseal; the sealer zeroes
		// what it gets, so the fake must not hand out its own slice.
		return append([]byte(nil), f.secrets[hex.EncodeToString(priv)]...), nil
	}
	return nil, os.ErrNotExist
}

func TestVTPMSealerRoundTripsAndBindsTheBoot(t *testing.T) {
	f := newFakeVTPM(t)
	s, err := NewVTPMSealer(VTPMSealerConfig{TPM2ToolsDir: "/opt/tpm2"})
	require.NoError(t, err)
	require.Equal(t, DefaultVTPMSealPCRs, s.PCRs())
	pt, aad := []byte("the escrow private key"), []byte("vault-genome sealed-escrow-key v1")

	sealed, err := s.Seal(pt, aad)
	require.NoError(t, err)
	require.Equal(t, []string{"tpm2_createprimary", "tpm2_createpolicy", "tpm2_create"}, f.calls)
	require.Equal(t, "/opt/tpm2/tpm2_createprimary", "/opt/tpm2/"+f.calls[0], "the tools come from the configured directory")
	var blob vtpmSealedBlob
	require.NoError(t, json.Unmarshal(sealed, &blob))
	require.Equal(t, VTPMSealedSchema, blob.Schema)
	require.Equal(t, DefaultVTPMSealPCRs, blob.PCRs)
	require.NotEmpty(t, blob.Public)
	require.NotEmpty(t, blob.Private)
	require.NotContains(t, string(sealed), string(pt))
	require.Len(t, f.stdin["tpm2_create"], 32, "the AES key went to tpm2_create on stdin")
	require.NotContains(t, string(sealed), hex.EncodeToString(f.stdin["tpm2_create"]), "the key is not in the blob")
	// The exact tool contract.
	require.Equal(t, []string{"-C", "o", "-g", "sha256", "-G", "ecc"}, f.args["tpm2_createprimary"][:6], "the owner hierarchy's primary, ECC, sha256")
	require.Contains(t, strings.Join(f.args["tpm2_createprimary"], " "), "-a fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt")
	require.Equal(t, []string{"--policy-pcr", "-l", DefaultVTPMSealPCRs}, f.args["tpm2_createpolicy"][:3])
	create := strings.Join(f.args["tpm2_create"], " ")
	require.Contains(t, create, "-a fixedtpm|fixedparent|noda -i", "policy-only: no userwithauth; not under the guard against guessing")
	require.Contains(t, create, "-i -", "the secret on stdin, never a file")

	f.calls = nil
	got, err := s.Unseal(sealed, aad)
	require.NoError(t, err)
	require.Equal(t, pt, got)
	require.Equal(t, []string{"tpm2_createprimary", "tpm2_load", "tpm2_unseal"}, f.calls)
	require.Equal(t, "pcr:"+DefaultVTPMSealPCRs, f.args["tpm2_unseal"][3], "unsealed under a PCR policy session for the blob's selection")

	// Another AAD: the AEAD refuses.
	_, err = s.Unseal(sealed, []byte("another key's AAD"))
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))

	// A touched ciphertext: refused.
	blob.Box[len(blob.Box)-1] ^= 0x01
	touched, err := json.Marshal(blob)
	require.NoError(t, err)
	_, err = s.Unseal(touched, aad)
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))

	// Another boot: the vTPM's policy fails and it refuses to unseal.
	f.boot = "boot-2: a new kernel"
	_, err = s.Unseal(sealed, aad)
	require.Error(t, err)
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
	require.ErrorContains(t, err, "refused to unseal under this boot's PCRs")
	f.boot = "boot-1"

	// A fresh key and object per seal.
	again, err := s.Seal(pt, aad)
	require.NoError(t, err)
	require.False(t, bytes.Equal(sealed, again))
}

func TestVTPMSealerRefusesWhatItCannotOpen(t *testing.T) {
	f := newFakeVTPM(t)
	s, err := NewVTPMSealer(VTPMSealerConfig{PCRs: "sha256:0,1,2,3,4,5,6,7"})
	require.NoError(t, err)
	aad := []byte("aad")
	sealed, err := s.Seal([]byte("secret"), aad)
	require.NoError(t, err)

	for name, blob := range map[string][]byte{
		"not json":       []byte("not a blob"),
		"unknown field":  []byte(`{"schema":"` + VTPMSealedSchema + `","pcrs":"sha256:0,1,2,3,4,5,6,7","public":"AA==","private":"AA==","box":"AA==","extra":1}`),
		"other schema":   []byte(`{"schema":"vault-genome/vtpm-sealed/v0","pcrs":"sha256:0,1,2,3,4,5,6,7","public":"AA==","private":"AA==","box":"AA=="}`),
		"other PCRs":     []byte(`{"schema":"` + VTPMSealedSchema + `","pcrs":"sha256:0","public":"AA==","private":"AA==","box":"AA=="}`),
		"missing object": []byte(`{"schema":"` + VTPMSealedSchema + `","pcrs":"sha256:0,1,2,3,4,5,6,7","public":"","private":"AA==","box":"AA=="}`),
	} {
		t.Run(name, func(t *testing.T) {
			calls := len(f.calls)
			_, err := s.Unseal(blob, aad)
			require.Error(t, err)
			require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err), "%v", err)
			require.Len(t, f.calls, calls, "a malformed blob never reaches the TPM")
		})
	}

	// An object of another TPM does not load.
	var blob vtpmSealedBlob
	require.NoError(t, json.Unmarshal(sealed, &blob))
	blob.Private = bytes.Repeat([]byte{7}, 32)
	foreign, err := json.Marshal(blob)
	require.NoError(t, err)
	_, err = s.Unseal(foreign, aad)
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
	require.ErrorContains(t, err, "did not load")

	// A tool that fails is named, and a short key is refused.
	f.fail["tpm2_createprimary"] = errors.New("tpm2_createprimary: no TPM at /dev/tpmrm0")
	_, err = s.Seal([]byte("x"), aad)
	require.ErrorContains(t, err, "primary key")
	require.ErrorContains(t, err, "tpm2_createprimary")
	delete(f.fail, "tpm2_createprimary")
	f.fail["tpm2_createpolicy"] = errors.New("boom")
	_, err = s.Seal([]byte("x"), aad)
	require.ErrorContains(t, err, "PCR policy")
	delete(f.fail, "tpm2_createpolicy")
	f.fail["tpm2_create"] = errors.New("boom")
	_, err = s.Seal([]byte("x"), aad)
	require.ErrorContains(t, err, "seal the key")
}

// A TPM counts a hard reset as a wrong guess and locks after a few. Nothing of a
// sealed key file is to be guessed, and it opens there all the same. One sealed as
// v1 stands under the guard: it opens before and after, and the refusal between
// says what it is, not that the file is another TPM's. So does a quote.
func TestVTPM_HardResetsInARowDoNotLockTheKeyFiles(t *testing.T) {
	f := newFakeVTPM(t)
	s, err := NewVTPMSealer(VTPMSealerConfig{})
	require.NoError(t, err)
	key, aad := []byte("a key"), []byte("its name")
	sealed, err := s.Seal(key, aad)
	require.NoError(t, err)

	// What an earlier version wrote: the same, under the default primary.
	old := runCommand
	runCommand = func(timeout time.Duration, argv ...string) ([]byte, error) {
		if filepath.Base(argv[0]) == "tpm2_createprimary" {
			argv = argv[:len(argv)-2]
			require.NotContains(t, strings.Join(argv, " "), "noda")
		}
		return old(timeout, argv...)
	}
	v1, err := s.Seal(key, aad)
	require.NoError(t, err)
	runCommand = old
	mislabelled := v1
	require.Equal(t, 1, bytes.Count(v1, []byte("vtpm-sealed/v2")))
	v1 = bytes.Replace(v1, []byte("vtpm-sealed/v2"), []byte("vtpm-sealed/v1"), 1)

	for _, f.locked = range []bool{false, true, false} {
		got, err := s.Unseal(sealed, aad)
		require.NoError(t, err)
		require.Equal(t, key, got)
		_, err = s.Seal(key, aad)
		require.NoError(t, err)
		got, err = s.Unseal(v1, aad)
		if !f.locked {
			require.NoError(t, err)
			require.Equal(t, key, got)
			continue
		}
		require.ErrorContains(t, err, "the TPM is locked: it counts each hard reset as a wrong guess")
		require.ErrorContains(t, err, "DA lockout mode", "the tool's own words stay")
		require.NotContains(t, err.Error(), "another TPM")
	}
	_, err = s.Unseal(mislabelled, aad)
	require.ErrorContains(t, err, "another TPM", "each form is loaded under its own primary")

	tool := func(name string) string { return name }
	f.fail["tpm2_quote"] = errors.New("tpm2_quote: exit status 1: ERROR: Esys_Quote(0x921) - tpm:warn(2.0): … the TPM is in DA lockout mode")
	_, _, err = (&azureVTPM{tool: tool}).quote([32]byte{})
	require.ErrorContains(t, err, "TPM quote: the TPM is locked")
	_, _, err = (&gceVTPM{tool: tool}).quoteOnce([32]byte{})
	require.ErrorContains(t, err, "TPM quote: the TPM is locked")
	f.fail["tpm2_quote"] = errors.New("tpm2_quote: exit status 1: ERROR: Esys_Quote(0x98B) - tpm:handle(1): the handle is not correct for the use")
	_, _, err = (&gceVTPM{tool: tool}).quoteOnce([32]byte{})
	require.NotContains(t, err.Error(), "locked")
}

// Each try of the vTPM's tools has a directory of its own. What stands in its way
// reads the same at every try, whoever says so: the system, or a tool.
func TestVTPM_AFaultReadsTheSameAtEachTry(t *testing.T) {
	newFakeVTPM(t)
	sealer, err := NewVTPMSealer(VTPMSealerConfig{PCRs: "sha256:0"})
	require.NoError(t, err)
	sealed, err := sealer.Seal([]byte("a key"), nil)
	require.NoError(t, err)
	tool := func(name string) string { return name }
	tries := map[string]func() error{
		"vg-quote-* on Azure":  func() error { _, _, err := (&azureVTPM{tool: tool}).quote([32]byte{}); return err },
		"vg-quote-* on Google": func() error { _, _, err := (&gceVTPM{tool: tool}).quoteOnce([32]byte{}); return err },
		"vg-vtpm-seal-*":       func() error { _, err := sealer.Seal([]byte("a key"), nil); return err },
		"vg-vtpm-unseal-*":     func() error { _, err := sealer.Unseal(sealed, nil); return err },
	}
	says := func(before, after string) {
		t.Helper()
		for name, try := range tries {
			pattern, _, _ := strings.Cut(name, " ")
			require.ErrorContains(t, try(), before+filepath.Join(os.TempDir(), pattern)+after, name)
		}
	}
	runCommand = func(_ time.Duration, argv ...string) ([]byte, error) {
		return nil, errors.New("ERROR: no room for" + strings.Join(argv, " "))
	}
	says("", "/")
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	t.Setenv("TMPDIR", file)
	says("mkdir ", ": ")
}

func TestNewVTPMSealerValidatesTheSelection(t *testing.T) {
	t.Parallel()
	s, err := NewVTPMSealer(VTPMSealerConfig{})
	require.NoError(t, err)
	require.Equal(t, DefaultVTPMSealPCRs, s.PCRs())
	for _, bad := range []string{"sha1:0,1", "sha256:", "0,1,2", "sha256:0,24", "sha256:0,x", "sha256:0,0", "sha384:0"} {
		_, err := NewVTPMSealer(VTPMSealerConfig{PCRs: bad})
		require.Error(t, err, bad)
		require.Equal(t, shared_errors.CategoryStructural, shared_errors.CategoryOf(err))
	}
	require.NoError(t, ValidatePCRSelection("sha256:0,1,2,3,4,5,6,7"))
	require.NoError(t, ValidatePCRSelection("sha256:7"))
}

// The boot without IMA's PCR 10 is the default quote selection less that
// one PCR, well formed, and the families whose vTPM quotes the boot are
// the ones that take it (ADR 0037).
func TestTPMBootPCRsWithoutIMA(t *testing.T) {
	t.Parallel()
	require.NoError(t, ValidatePCRSelection(TPMBootPCRsWithoutIMA))
	require.NoError(t, ValidatePCRSelection(DefaultTPMQuotePCRs))
	require.Equal(t, strings.Replace(DefaultTPMQuotePCRs, ",10,", ",", 1), TPMBootPCRsWithoutIMA)
	require.NotContains(t, strings.Split(strings.TrimPrefix(TPMBootPCRsWithoutIMA, "sha256:"), ","), "10")
	require.Equal(t, DefaultTPMQuotePCRs, DefaultVTPMSealPCRs, "the sealer's default is the quote's")
	for _, p := range AllProviders() {
		want := p == ProviderGCPSEVSNPVTPM || p == ProviderAzureSEVSNP || p == ProviderAzureCGPU
		require.Equal(t, want, QuotesTheBoot(p), string(p))
	}
	require.False(t, QuotesTheBoot(ProviderAuto))
}

// The contract every sealer in this package keeps.
func TestContract_VTPM_Sealer(t *testing.T) {
	newFakeVTPM(t)
	s, err := NewVTPMSealer(VTPMSealerConfig{})
	require.NoError(t, err)
	var _ Sealer = s
	sealed, err := s.Seal([]byte("plaintext"), []byte("aad"))
	require.NoError(t, err)
	got, err := s.Unseal(sealed, []byte("aad"))
	require.NoError(t, err)
	require.Equal(t, []byte("plaintext"), got)
}
