// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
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

// fakeVTPM stands in for tpm2-tools over a vTPM: primary keys that follow
// from a hierarchy's seed, their attributes and the TPM's program, a store that
// keeps keys under their handles, a policy digest that is a function of the
// boot's PCR state and the selection, sealed objects it hands back only under
// the same key and policy, and a guard against guessing that, once locked,
// refuses every key without noda. It also records every call and every argument
// the sealer passes, which is the contract this file pins.
type fakeVTPM struct {
	t       *testing.T
	seeds   map[string]string // of each hierarchy, by the letter the tools take
	program string            // how this TPM derives a key from a seed
	keeps   map[string]fakeKey
	boot    string // what the PCRs measure this boot
	locked  bool   // by hard resets in a row
	secrets map[string][]byte
	under   map[string]string // the key each object was made under
	calls   []string
	args    map[string][]string
	fail    map[string]error
	stdin   map[string][]byte
}

// fakeKey is a storage key: what it stands under, as its qualified name begins,
// its attributes and what the TPM derived.
type fakeKey struct {
	Over       []byte
	Attributes string
	Derived    string
}

// public is the key's TPM2B_PUBLIC.
func (k fakeKey) public() []byte {
	bits := map[string]uint32{
		"fixedtpm": 1 << 1, "fixedparent": 1 << 4, "sensitivedataorigin": 1 << 5, "userwithauth": 1 << 6,
		"noda": 1 << 10, "restricted": 1 << 16, "decrypt": 1 << 17,
	}
	var word uint32
	for _, a := range strings.Split(k.Attributes, "|") {
		word |= bits[a]
	}
	b := binary.BigEndian.AppendUint32([]byte{0, 0x23, 0, 0x0b}, word)
	b = append(b, 0, 0, 0, 6, 0, 128, 0, 0x43, 0, 0x10, 0, 3, 0, 0x10)
	for _, half := range []string{"x", "y"} {
		h := sha256.Sum256([]byte(k.Derived + half))
		b = append(append(b, 0, 32), h[:]...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

// qualified is the key's qualified name.
func (k fakeKey) qualified() []byte {
	h := sha256.Sum256(k.public()[2:])
	q := sha256.Sum256(append(append(append([]byte(nil), k.Over...), 0, 0x0b), h[:]...))
	return append([]byte{0, 0x0b}, q[:]...)
}

func newFakeVTPM(t *testing.T) *fakeVTPM {
	t.Helper()
	f := &fakeVTPM{
		t: t, seeds: map[string]string{"o": "the owner's", "e": "the endorsement's"}, program: "program-1", keeps: map[string]fakeKey{},
		boot: "boot-1", secrets: map[string][]byte{}, under: map[string]string{}, args: map[string][]string{}, fail: map[string]error{}, stdin: map[string][]byte{},
	}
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
	// key is the one a tool is given, by its context file or by its handle.
	key := func(from string) (k fakeKey, err error) {
		if strings.HasPrefix(from, "0x81") {
			k, ok := f.keeps[from]
			if !ok {
				return k, errors.New(name + ": exit status 1: ERROR: Esys_TR_FromTPMPublic(0x18B) - tpm:handle(1):the handle is not correct for the use")
			}
			return k, nil
		}
		raw, err := os.ReadFile(from)
		if err != nil {
			return k, err
		}
		return k, json.Unmarshal(raw, &k)
	}
	// parent is the key that an object is made or loaded under; a locked TPM
	// lets nobody use one that its guard covers.
	parent := func() (string, error) {
		k, err := key(arg("-C"))
		if err == nil && f.locked && !strings.Contains(k.Attributes, "|noda|") {
			err = errors.New(name + ": exit status 1: ERROR: Esys_Load(0x921) - tpm:warn(2.0): authorizations for objects subject to DA protection are not allowed at this time because the TPM is in DA lockout mode")
		}
		return k.Derived, err
	}
	switch name {
	case "tpm2_createprimary":
		handle, ok := map[string][]byte{"o": {0x40, 0, 0, 0x01}, "e": {0x40, 0, 0, 0x0b}}[arg("-C")]
		if !ok || arg("-g") != "sha256" || arg("-G") != "ecc" {
			return nil, errors.New("no such primary key")
		}
		k := fakeKey{Over: handle, Attributes: arg("-a")}
		if k.Attributes == "" {
			k.Attributes = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt"
		}
		k.Derived = strings.Join([]string{f.seeds[arg("-C")], f.program, k.Attributes}, "/")
		raw, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		return nil, os.WriteFile(arg("-c"), raw, 0o600)
	case "tpm2_evictcontrol":
		k, err := key(arg("-c"))
		if err != nil {
			return nil, err
		}
		at := ""
		for _, a := range argv {
			if strings.HasPrefix(a, "0x81") {
				at = a
			}
		}
		if _, taken := f.keeps[at]; taken || at == "" || arg("-C") != "o" {
			return nil, errors.New("tpm2_evictcontrol: exit status 1: ERROR: Esys_EvictControl(0x14C) - tpm:error(2.0): NV Index or persistent object already defined")
		}
		f.keeps[at] = k
		return nil, nil
	case "tpm2_readpublic":
		k, err := key(arg("-c"))
		if err != nil {
			return nil, err
		}
		return nil, errors.Join(os.WriteFile(arg("-o"), k.public(), 0o600), os.WriteFile(arg("-q"), k.qualified(), 0o600))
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
	require.Equal(t, []string{"tpm2_readpublic", "tpm2_createprimary", "tpm2_evictcontrol", "tpm2_readpublic", "tpm2_createpolicy", "tpm2_create"}, f.calls)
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
	require.Equal(t, []string{"-C", "e", "-g", "sha256", "-G", "ecc"}, f.args["tpm2_createprimary"][:6], "the endorsement hierarchy's primary, ECC, sha256")
	require.Contains(t, strings.Join(f.args["tpm2_createprimary"], " "), "-a fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt")
	require.Equal(t, []string{"-C", "o", "-c"}, f.args["tpm2_evictcontrol"][:3])
	require.Equal(t, []string{"0x8101D647", "-Q"}, f.args["tpm2_evictcontrol"][4:], "kept, in the range left to applications")
	require.Equal(t, []string{"-c", "0x8101D647", "-o"}, f.args["tpm2_readpublic"][:3])
	require.Equal(t, []string{"--policy-pcr", "-l", DefaultVTPMSealPCRs}, f.args["tpm2_createpolicy"][:3])
	create := strings.Join(f.args["tpm2_create"], " ")
	require.Contains(t, create, "-C 0x8101D647 ")
	require.Contains(t, create, "-a fixedtpm|fixedparent|noda -i", "policy-only: no userwithauth; not under the guard against guessing")
	require.Contains(t, create, "-i -", "the secret on stdin, never a file")

	f.calls = nil
	got, err := s.Unseal(sealed, aad)
	require.NoError(t, err)
	require.Equal(t, pt, got)
	require.Equal(t, []string{"tpm2_readpublic", "tpm2_load", "tpm2_unseal"}, f.calls)
	require.Equal(t, []string{"-C", "0x8101D647"}, f.args["tpm2_load"][:2])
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

	// A fresh key and object per seal, under the one storage key.
	f.calls = nil
	again, err := s.Seal(pt, aad)
	require.NoError(t, err)
	require.Equal(t, []string{"tpm2_readpublic", "tpm2_createpolicy", "tpm2_create"}, f.calls)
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
	f.keeps = map[string]fakeKey{}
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

// sealedBefore is a blob as an earlier release wrote it: under a primary key of
// the owner hierarchy that is made for each use, in v1 with the attributes that
// the tool gives by default.
func sealedBefore(t *testing.T, schema string, attributes []string, key, aad []byte) []byte {
	t.Helper()
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	aes := make([]byte, 32)
	_, err := rand.Read(aes)
	require.NoError(t, err)
	_, err = runCommand(time.Minute, append([]string{"tpm2_createprimary", "-C", "o", "-g", "sha256", "-G", "ecc", "-c", at("ctx"), "-Q"}, attributes...)...)
	require.NoError(t, err)
	_, err = runCommand(time.Minute, "tpm2_createpolicy", "--policy-pcr", "-l", DefaultVTPMSealPCRs, "-L", at("policy"), "-Q")
	require.NoError(t, err)
	_, err = runCommandInput(time.Minute, aes, "tpm2_create", "-C", at("ctx"), "-L", at("policy"), "-a", vtpmSealedObjectAttributes, "-i", "-", "-u", at("pub"), "-r", at("priv"), "-Q")
	require.NoError(t, err)
	b := vtpmSealedBlob{Schema: schema, PCRs: DefaultVTPMSealPCRs}
	b.Public, err = os.ReadFile(at("pub"))
	require.NoError(t, err)
	b.Private, err = os.ReadFile(at("priv"))
	require.NoError(t, err)
	b.Box, err = sevAEADSeal(aes, key, aad)
	require.NoError(t, err)
	raw, err := json.Marshal(b)
	require.NoError(t, err)
	return raw
}

func sealedAsV1(t *testing.T, key, aad []byte) []byte {
	t.Helper()
	return sealedBefore(t, "vault-genome/vtpm-sealed/v1", nil, key, aad)
}

func sealedAsV2(t *testing.T, key, aad []byte) []byte {
	t.Helper()
	return sealedBefore(t, "vault-genome/vtpm-sealed/v2", []string{"-a", "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt"}, key, aad)
}

// A key file goes with its TPM's endorsement hierarchy, and still opens when the
// cloud gives the TPM another program. A file that an earlier release sealed
// stands under a key of the owner hierarchy that is made again at each use.
func TestVTPM_AKeyFileGoesWithItsTPM(t *testing.T) {
	f := newFakeVTPM(t)
	s, err := NewVTPMSealer(VTPMSealerConfig{})
	require.NoError(t, err)
	key, aad := []byte("a key"), []byte("its name")
	sealed, err := s.Seal(key, aad)
	require.NoError(t, err)
	before := sealedAsV2(t, key, aad)
	opens := func(blob []byte) error {
		got, err := s.Unseal(blob, aad)
		if err == nil {
			require.Equal(t, key, got)
		}
		return err
	}
	require.NoError(t, opens(sealed))
	require.NoError(t, opens(before))

	// Another TPM, the same but for the endorsement hierarchy.
	own, kept := f.seeds["e"], f.keeps
	f.seeds["e"], f.keeps = "another endorsement's", map[string]fakeKey{}
	err = opens(sealed)
	require.ErrorContains(t, err, "another TPM")
	require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
	f.seeds["e"], f.keeps = own, kept

	// The TPM's program derives other keys from the same seeds.
	f.program = "program-2"
	require.NoError(t, opens(sealed))
	require.ErrorContains(t, opens(before), "another TPM")
	again, err := s.Seal(key, aad)
	require.NoError(t, err)
	require.NoError(t, opens(again))
	f.program = "program-1"
	require.NoError(t, opens(again))

	// The TPM lost the key, and derives it as it did.
	f.keeps = map[string]fakeKey{}
	require.NoError(t, opens(sealed))
	require.Len(t, f.keeps, 1, "it is kept again")

	// The TPM was cleared.
	f.keeps, f.seeds["e"] = map[string]fakeKey{}, "after tpm2_clear"
	require.ErrorContains(t, opens(sealed), "one that was cleared")
	again, err = s.Seal(key, aad)
	require.NoError(t, err)
	require.NoError(t, opens(again))
}

// Whoever knows the storage key opens what is sealed under it. So a key that
// somebody else has put in its place seals nothing and opens nothing.
func TestVTPM_AnotherKeyInItsPlaceIsNotUsed(t *testing.T) {
	f := newFakeVTPM(t)
	s, err := NewVTPMSealer(VTPMSealerConfig{})
	require.NoError(t, err)
	sealed, err := s.Seal([]byte("a key"), nil)
	require.NoError(t, err)
	ours := f.keeps[vtpmStorageHandle]
	require.True(t, isStorageKey(ours.public(), ours.qualified()))
	with := func(change func(*fakeKey)) fakeKey { k := ours; change(&k); return k }
	for name, k := range map[string]fakeKey{
		"of the owner hierarchy": with(func(k *fakeKey) { k.Over = []byte{0x40, 0, 0, 0x01} }),
		"under a key, brought from outside": with(func(k *fakeKey) {
			k.Over = with(func(k *fakeKey) { k.Derived = "a parent" }).qualified()
		}),
		"one that may leave the TPM":       with(func(k *fakeKey) { k.Attributes = strings.TrimPrefix(k.Attributes, "fixedtpm|") }),
		"one that is guarded by the count": with(func(k *fakeKey) { k.Attributes = strings.Replace(k.Attributes, "|noda", "", 1) }),
	} {
		t.Run(name, func(t *testing.T) {
			f.keeps[vtpmStorageHandle], f.calls = k, nil
			_, err := s.Seal([]byte("a key"), nil)
			require.ErrorContains(t, err, "handle 0x8101D647: the key that the TPM keeps there is not one that this program made in it")
			require.Equal(t, shared_errors.CategoryIntegrity, shared_errors.CategoryOf(err))
			_, err = s.Unseal(sealed, nil)
			require.ErrorIs(t, err, errNotStorageKey)
			require.Equal(t, []string{"tpm2_readpublic", "tpm2_readpublic"}, f.calls, "it stays there, and nothing is put under it")
		})
	}
	public := ours.public()
	require.False(t, isStorageKey(nil, ours.qualified()))
	require.False(t, isStorageKey(public[:len(public)-1], ours.qualified()), "cut short")
	require.False(t, isStorageKey(public, nil))
}

// The public area of the storage key and its qualified name, as the vTPMs of
// three machines gave them for the key that this sealer had made in them.
func TestVTPM_TheStorageKeysOfTheClouds(t *testing.T) {
	for cloud, read := range map[string][2]string{
		"Google Cloud, Intel TDX": {"005a0023000b000304720000000600800043001000030010" +
			"002020a4d8ab13991de267f45a700f7c37d22285991018e8d5749cdb7ccc9517befa0020619e934e0740e4b8eef04e7b30c24b8766d1b77613d0123507b959e0b686d380",
			"000b64c232c865a749c1f4c71cb76c52e0993031b596d721e1433cef60ede120b908"},
		"Google Cloud, AMD SEV-SNP": {"005a0023000b000304720000000600800043001000030010" +
			"0020c3aa8a708a613c196cb9eccdaf3b04c8c0700b787a740b5d130f80b5ed54fb920020454125adb5877506083e5ed72cdd00d6a8bf0cde093789824203803f4ab679cc",
			"000b86912da10b4fd104ff64f70843c99b8e120ba37091431373ca70cdba88c8bee2"},
		"Azure, AMD SEV-SNP": {"005a0023000b000304720000000600800043001000030010" +
			"00205cf9db782f0625d50139a548c060f4b87ba5321bedf39405639f6e9ce7400f0f00202bd0f297b04047a89d5d0466ae4e8a85240aae73649bc0a737e65daa339f7c16",
			"000ba4798b7598a618d89ae5fbf9433a3bff0f8d49dda9f547064f299abdce55fb03"},
	} {
		public, err := hex.DecodeString(read[0])
		require.NoError(t, err)
		qualified, err := hex.DecodeString(read[1])
		require.NoError(t, err)
		require.True(t, isStorageKey(public, qualified), cloud)
		require.False(t, isStorageKey(public, tpmName(append([]byte{0x40, 0, 0, 0x01}, tpmName(public[2:])...))), "%s: the same key, of the owner hierarchy", cloud)
	}
}

// Two that seal at once make the same key, and one of them finds it kept. Where
// the TPM keeps none, what stood in the way is said.
func TestVTPM_TheStorageKeyIsKeptOnce(t *testing.T) {
	f := newFakeVTPM(t)
	s, err := NewVTPMSealer(VTPMSealerConfig{})
	require.NoError(t, err)
	inner := runCommand
	var other *fakeKey
	runCommand = func(timeout time.Duration, argv ...string) ([]byte, error) {
		if filepath.Base(argv[0]) == "tpm2_evictcontrol" && other != nil {
			f.keeps[vtpmStorageHandle] = *other
		}
		return inner(timeout, argv...)
	}
	_, err = s.Seal([]byte("a key"), nil)
	require.NoError(t, err)
	k := f.keeps[vtpmStorageHandle]
	other, f.keeps = &k, map[string]fakeKey{}
	sealed, err := s.Seal([]byte("a key"), nil)
	require.NoError(t, err, "the other was first")
	got, err := s.Unseal(sealed, nil)
	require.NoError(t, err)
	require.Equal(t, []byte("a key"), got)

	other, f.keeps = nil, map[string]fakeKey{}
	f.fail["tpm2_evictcontrol"] = errors.New("tpm2_evictcontrol: exit status 1: ERROR: Esys_EvictControl(0x14B) - tpm:error(2.0): Insufficient space for NV allocation")
	_, err = s.Seal([]byte("a key"), nil)
	require.ErrorContains(t, err, "the TPM did not keep the storage key: tpm2_evictcontrol: exit status 1: ERROR: Esys_EvictControl(0x14B) - tpm:error(2.0): Insufficient space for NV allocation")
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

	v1, v2 := sealedAsV1(t, key, aad), sealedAsV2(t, key, aad)
	for _, f.locked = range []bool{false, true, false} {
		for _, blob := range [][]byte{sealed, v2} {
			got, err := s.Unseal(blob, aad)
			require.NoError(t, err)
			require.Equal(t, key, got)
		}
		_, err = s.Seal(key, aad)
		require.NoError(t, err)
		got, err := s.Unseal(v1, aad)
		if !f.locked {
			require.NoError(t, err)
			require.Equal(t, key, got)
			continue
		}
		require.ErrorContains(t, err, "the TPM is locked: it counts each hard reset as a wrong guess")
		require.ErrorContains(t, err, "DA lockout mode", "the tool's own words stay")
		require.NotContains(t, err.Error(), "another TPM")
	}
	for _, to := range []string{"v2", "v3"} {
		_, err = s.Unseal(bytes.Replace(v1, []byte("vtpm-sealed/v1"), []byte("vtpm-sealed/"+to), 1), aad)
		require.ErrorContains(t, err, "another TPM", "each form is loaded under its own key")
	}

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
