// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/test/heldtest"
)

// The binding separates every input: another challenge, another listener or
// another state is another nonce.
func TestBindingNonceSeparatesItsInputs(t *testing.T) {
	a, b, c := []byte("challenge"), []byte("certificate"), []byte("state")
	base := BindingNonce(a, b, c)
	require.Len(t, []byte(base), 64)
	require.NotEqual(t, base, BindingNonce([]byte("challengX"), b, c))
	require.NotEqual(t, base, BindingNonce(a, []byte("certificatX"), c))
	require.NotEqual(t, base, BindingNonce(a, b, []byte("statX")))
	require.Equal(t, base, BindingNonce(a, b, c))
}

func simulatedChip(t *testing.T) (*tee.Simulated, tee.Verifier) {
	t.Helper()
	chip, err := tee.NewSimulated([]byte("console-test"), bytes.Repeat([]byte{7}, crypto.Ed25519SeedSize))
	require.NoError(t, err)
	return chip, tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement())
}

// A check verifies only for the challenge, the listener and the state the
// chip signed, and only for the measurement the verifier pins.
func TestVerifyCheck(t *testing.T) {
	chip, v := simulatedChip(t)
	challenge := bytes.Repeat([]byte{1}, NonceBytes)
	cert := []byte("the listener's certificate")
	state, err := json.Marshal(State{Schema: StateSchema, Version: "v-test", Provider: "simulated"})
	require.NoError(t, err)
	ev, err := chip.Quote(BindingNonce(challenge, cert, state))
	require.NoError(t, err)
	resp := CheckResponse{State: state, Evidence: ev}

	got, err := VerifyCheck(v, challenge, cert, resp)
	require.NoError(t, err)
	require.Equal(t, "v-test", got.State.Version)
	require.True(t, got.Measurement.Equal(chip.Measurement()))

	_, err = VerifyCheck(v, bytes.Repeat([]byte{2}, NonceBytes), cert, resp)
	require.Error(t, err, "an old answer for a new question")
	_, err = VerifyCheck(v, challenge, []byte("another listener"), resp)
	require.Error(t, err, "an answer made for another listener")
	forged := append([]byte(nil), state...)
	forged[len(forged)/2] ^= 1
	_, err = VerifyCheck(v, challenge, cert, CheckResponse{State: forged, Evidence: ev})
	require.Error(t, err, "one bit of the state")
	wrong := tee.NewSimulatedVerifier(chip.PublicKey(), bytes.Repeat([]byte{0xaa}, 32))
	_, err = VerifyCheck(wrong, challenge, cert, resp)
	require.Error(t, err, "the real chip against another pin")

	other, err := json.Marshal(State{Schema: "something else"})
	require.NoError(t, err)
	ev2, err := chip.Quote(BindingNonce(challenge, cert, other))
	require.NoError(t, err)
	_, err = VerifyCheck(v, challenge, cert, CheckResponse{State: other, Evidence: ev2})
	require.Error(t, err, "a state of another schema, even signed")
}

func signedChain(t *testing.T, n int) ([]audit_event.AuditEvent, keys.Resolver) {
	t.Helper()
	clock := shared_time.NewSystemClock()
	store := keys.NewInMemoryStore(clock)
	kid := ids.KeyID("audit-test")
	_, err := store.GenerateSigning(kid, keys.PurposeSigningAudit)
	require.NoError(t, err)
	prev := make([]byte, audit_event.HashSize)
	out := make([]audit_event.AuditEvent, 0, n)
	for i := range n {
		e := audit_event.AuditEvent{
			SchemaVersion: audit_event.SchemaVersionCurrent, EventID: ids.AuditEventID(hex.EncodeToString([]byte{byte(i + 1), 0, 0, 0})),
			Kind: audit_event.KindConsoleAction, OccurredAt: time.Date(2026, 10, 30, 12, 0, i, 0, time.UTC),
			Payload: []byte(`{"action":"person_joined"}`), PrevHash: append([]byte(nil), prev...), SigningKeyID: kid,
		}
		require.NoError(t, e.SignWith(store))
		require.NoError(t, e.Validate())
		out = append(out, e)
		prev = e.Hash
	}
	return out, store
}

// A journal walk verifies signatures and links, and names the record that
// fails.
func TestVerifyEvents(t *testing.T) {
	events, resolver := signedChain(t, 4)
	tip, err := VerifyEvents(events, 10, nil, resolver)
	require.NoError(t, err)
	require.Equal(t, events[3].Hash, tip)

	changed := append([]audit_event.AuditEvent(nil), events...)
	e := changed[2]
	e.Payload = []byte(`{"action":"person_removed"}`)
	changed[2] = e
	_, err = VerifyEvents(changed, 10, nil, resolver)
	var broken *BrokenJournalError
	require.True(t, errors.As(err, &broken))
	require.Equal(t, 12, broken.Index)

	missing := append(append([]audit_event.AuditEvent(nil), events[:1]...), events[2:]...)
	_, err = VerifyEvents(missing, 0, nil, resolver)
	require.True(t, errors.As(err, &broken), "a removed record")
	require.Equal(t, 1, broken.Index)

	_, err = VerifyEvents(events[1:], 1, make([]byte, audit_event.HashSize), resolver)
	require.True(t, errors.As(err, &broken), "a walk that must continue from a known record")
}

func TestParsePass(t *testing.T) {
	_, err := ParsePass([]byte("not json"))
	require.ErrorIs(t, err, ErrNotAPass)
	_, err = ParsePass([]byte(`{"schema":"something else"}`))
	require.ErrorContains(t, err, "not a pass file")
	_, err = ParsePass([]byte(`{"schema":"` + PassSchema + `"}`))
	require.ErrorContains(t, err, "names no server")
	require.ErrorIs(t, err, ErrNotAPass)
	_, err = ParsePass([]byte(`{"schema":"` + PassSchema + `","address":"a:1","server_cert_pem":"x","audit_public_key_pem":"x","audit_key_id":"k"}`))
	require.ErrorContains(t, err, "no server certificate")
	_, err = ParsePass([]byte(`{"schema":"` + PassSchema + `","extra":1}`))
	require.Error(t, err, "unknown fields are refused")
}

func TestPinVerifierRefusesWhatItCannotCheck(t *testing.T) {
	_, _, err := Pin{Provider: "nonsense"}.Verifier("")
	require.Error(t, err)
	_, _, err = Pin{Provider: "azure-sgx", MeasurementHex: "00"}.Verifier("")
	require.ErrorContains(t, err, `unknown provider "azure-sgx"`)
	_, _, err = Pin{Provider: string(tee.ProviderAWSNitro), MeasurementHex: "00"}.Verifier("")
	require.ErrorContains(t, err, "does not verify")
	_, _, err = Pin{Provider: string(tee.ProviderSimulated), MeasurementHex: "zz"}.Verifier("")
	require.Error(t, err)
	_, _, err = Pin{Provider: string(tee.ProviderAzureSEVSNP), MeasurementHex: "00", PCRDigests: []string{"short"}}.Verifier("")
	require.ErrorContains(t, err, "pcr_digests")
}

// What the pin of a pass says of the server's chip is held by the verifier the
// person's console builds, or the pin is refused: for every setting, and every
// kind a console verifies.
func TestPin_EverySettingIsHeldOrRefused(t *testing.T) {
	heldtest.Reader{
		Section: Pin{},
		Kinds: []tee.Provider{tee.ProviderSimulated, tee.ProviderGCPSEVSNP, tee.ProviderGCPSEVSNPVTPM, tee.ProviderAWSSEVSNP,
			tee.ProviderAzureSEVSNP, tee.ProviderGCPTDX},
		Names: map[string]string{"measurement_path": "measurement_hex", "public_key_path": "attestor_public_key_hex",
			"amd_cert_chain_path": "amd_cert_chain_pem", "gce_ek_ak_roots_path": "gce_ek_ak_roots_pem"},
		// The caches are the console's own (Verifier's cacheDir), and it
		// verifies neither a confidential GPU nor a Nitro Enclave.
		Without: []string{"vcek_cache_dir", "pcs_cache_dir", "nras_jwks_url", "nras_cache_dir", "gpu_policy", "nitro"},
		Says:    "console: the pin's ",
		Build: func(_ *testing.T, pin []byte) (tee.Verifier, error) {
			var p Pin
			if err := json.Unmarshal(pin, &p); err != nil {
				return nil, err
			}
			_, v, err := p.Verifier("")
			return v, err
		},
	}.Hold(t)
}

// What a vendor serves is kept where the console says.
func TestPinVerifier_KeepsWhatAVendorServesWhereItIsTold(t *testing.T) {
	m := hex.EncodeToString(bytes.Repeat([]byte{0xab}, 48))
	chain, err := os.ReadFile("../shared/tee/testdata/amd/kds-Genoa-cert_chain.pem")
	require.NoError(t, err)
	for _, p := range []Pin{
		{Provider: string(tee.ProviderGCPSEVSNP), MeasurementHex: m, AMDCertChainPEM: string(chain)},
		{Provider: string(tee.ProviderGCPSEVSNPVTPM), MeasurementHex: m, AMDCertChainPEM: string(chain), PCRDigests: []string{m[:64]}},
		{Provider: string(tee.ProviderAzureSEVSNP), MeasurementHex: m, AMDCertChainPEM: string(chain), PCRDigests: []string{m[:64]}},
		{Provider: string(tee.ProviderGCPTDX), MeasurementHex: m},
	} {
		dir := t.TempDir()
		_, v, err := p.Verifier(dir)
		require.NoError(t, err, p.Provider)
		require.True(t, slices.ContainsFunc(heldtest.Places(v, dir), func(at string) bool { return strings.HasSuffix(at, ".cache.dir") }), p.Provider)
	}
	_, _, err = Pin{Provider: string(tee.ProviderSimulated), MeasurementHex: "00", AttestorPublicKeyHex: "00"}.Verifier("")
	require.ErrorContains(t, err, "attestor key")
}

// An order is good only as signed, for this server, in its time; every field it
// must carry is required before it is signed.
func TestMoveOrder(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	defer key.Zeroize()
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	defer other.Zeroize()
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	cert := []byte("this listener")
	good := MoveOrder{
		OrderID: "o1", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), FromCertSHA256: CertSHA256(cert), Bundle: "gen-0.genome", SigningKeyID: StopKeyID,
		To: MoveTarget{Address: "a:1", ServerCertPEM: "x", Pin: Pin{Provider: "aws-sev-snp"}, JoinCode: "c"},
	}
	signed, err := SignMoveOrder(good, key)
	require.NoError(t, err)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	got, err := ParseMoveOrder(raw, key.Public(), StopKeyID, cert, now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, "o1", got.OrderID)

	_, err = ParseMoveOrder(raw, other.Public(), StopKeyID, cert, now)
	require.ErrorContains(t, err, "does not verify")
	_, err = ParseMoveOrder(raw, key.Public(), "another", cert, now)
	require.ErrorContains(t, err, "signed by")
	_, err = ParseMoveOrder(raw, key.Public(), StopKeyID, []byte("another listener"), now)
	require.ErrorContains(t, err, "another server")
	_, err = ParseMoveOrder(raw, key.Public(), StopKeyID, cert, now.Add(time.Hour))
	require.ErrorContains(t, err, "out of its time")
	_, err = ParseMoveOrder(raw, key.Public(), StopKeyID, cert, now.Add(-time.Hour))
	require.ErrorContains(t, err, "out of its time")
	_, err = ParseMoveOrder([]byte("not json"), key.Public(), StopKeyID, cert, now)
	require.ErrorContains(t, err, "does not read")
	tampered := bytes.Replace(raw, []byte("gen-0.genome"), []byte("gen-1.genome"), 1)
	_, err = ParseMoveOrder(tampered, key.Public(), StopKeyID, cert, now)
	require.ErrorContains(t, err, "does not verify", "a word changed after signing")
	badAlg := bytes.Replace(raw, []byte(`"order_id"`), []byte(`"alg":"nonsense","order_id"`), 1)
	_, err = ParseMoveOrder(badAlg, key.Public(), StopKeyID, cert, now)
	require.ErrorContains(t, err, "alg")

	// A console that signs under the server's own name does so here too; the
	// name of another server is another signer's.
	good.SigningKeyID = StopKeyIDAt(StopKeyID, cert)
	signed, err = SignMoveOrder(good, key)
	require.NoError(t, err)
	raw, err = json.Marshal(signed)
	require.NoError(t, err)
	got, err = ParseMoveOrder(raw, key.Public(), StopKeyID, cert, now)
	require.NoError(t, err)
	require.Equal(t, StopKeyID+"@"+CertSHA256(cert), got.SigningKeyID)
	of := good
	of.SigningKeyID = StopKeyIDAt(StopKeyID, []byte("another listener"))
	signed, err = SignMoveOrder(of, key)
	require.NoError(t, err)
	raw, err = json.Marshal(signed)
	require.NoError(t, err)
	_, err = ParseMoveOrder(raw, key.Public(), StopKeyID, cert, now)
	require.ErrorContains(t, err, "signed by")

	_, err = SignMoveOrder(good, nil)
	require.Error(t, err)
	for name, mutate := range map[string]func(*MoveOrder){
		"schema":   func(o *MoveOrder) { o.Schema = "other" },
		"id":       func(o *MoveOrder) { o.OrderID = "" },
		"time":     func(o *MoveOrder) { o.IssuedAt = time.Time{} },
		"too long": func(o *MoveOrder) { o.ExpiresAt = o.IssuedAt.Add(24 * time.Hour) },
		"source":   func(o *MoveOrder) { o.FromCertSHA256 = "" },
		"model":    func(o *MoveOrder) { o.Bundle = "../escape" },
		"target":   func(o *MoveOrder) { o.To.Address = "" },
		"signer":   func(o *MoveOrder) { o.SigningKeyID = "" },
	} {
		o := good
		mutate(&o)
		_, err := SignMoveOrder(o, key)
		require.Error(t, err, name)
	}
}

// An order is good for fifteen minutes at the most, and from five minutes
// before its time on: the clocks of two machines differ. What it orders may
// take six hours, and the key goes last: its source is let in for seven.
func TestMoveOrder_ItsTimes(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	defer key.Zeroize()
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	cert := []byte("this listener")
	order := MoveOrder{
		OrderID: "o1", IssuedAt: now, ExpiresAt: now.Add(15*time.Minute + 1), FromCertSHA256: CertSHA256(cert), Bundle: "gen-0.genome", SigningKeyID: StopKeyID,
		To: MoveTarget{Address: "a:1", ServerCertPEM: "x", Pin: Pin{Provider: "aws-sev-snp"}, JoinCode: "c"},
	}
	_, err = SignMoveOrder(order, key)
	require.ErrorContains(t, err, "good for too long")
	order.ExpiresAt = now.Add(15 * time.Minute)
	signed, err := SignMoveOrder(order, key)
	require.NoError(t, err)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	for at, good := range map[time.Duration]bool{-5*time.Minute - 1: false, -5 * time.Minute: true, 15 * time.Minute: true, 15*time.Minute + 1: false} {
		_, err = ParseMoveOrder(raw, key.Public(), StopKeyID, cert, now.Add(at))
		require.Equal(t, good, err == nil, "at %s: %v", at, err)
	}
	require.Equal(t, 6*time.Hour, MoveMaxTime)
	require.Equal(t, 7, MovePeerHours)
}

// The floor of the TCB an order names for the target's chip is under the
// order's signature whole: an AMD TCB whose microcode is 0x80
// or more is past 2^63, and the order with its boot loader's version
// lowered by one does not verify.
func TestMoveOrder_TheFloorIsSignedWhole(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	defer key.Zeroize()
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	cert := []byte("this listener")
	const floor = uint64(0xDB18_0000_0000_0004) // microcode 0xDB, SNP 0x18, boot loader 4
	order := MoveOrder{
		OrderID: "o1", IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), FromCertSHA256: CertSHA256(cert), Bundle: "gen-0.genome", SigningKeyID: StopKeyID,
		To: MoveTarget{Address: "a:1", ServerCertPEM: "x", Pin: Pin{Provider: "aws-sev-snp", MinReportedTCB: floor}, JoinCode: "c"},
	}
	signed, err := SignMoveOrder(order, key)
	require.NoError(t, err)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	got, err := ParseMoveOrder(raw, key.Public(), StopKeyID, cert, now)
	require.NoError(t, err)
	require.Equal(t, floor, got.To.Pin.MinReportedTCB)

	lowered := bytes.Replace(raw, []byte(`"min_reported_tcb":15787368493747273732`), []byte(`"min_reported_tcb":15787368493747273731`), 1)
	require.NotEqual(t, raw, lowered, "the floor is in the order as its digits")
	_, err = ParseMoveOrder(lowered, key.Public(), StopKeyID, cert, now)
	require.ErrorContains(t, err, "does not verify", "the floor's boot loader lowered after signing")
}

// An address is a host and a port and cannot change where a request goes.
func TestAddresses(t *testing.T) {
	for _, good := range []string{"203.0.113.10:9444", "console.bank.example:9444", "[2001:db8::1]:9444", "localhost:1"} {
		require.True(t, AddressRE.MatchString(good), good)
	}
	for _, bad := range []string{"", "host", "host:", ":9444", "host:port", "host:9444/path", "user@host:9444", "host:9444?x=1", "host:9444#f", "ho st:1", "https://host:1", "evil.example/:1"} {
		require.False(t, AddressRE.MatchString(bad), bad)
	}
	require.True(t, JobIDRE.MatchString("3e58aeb8e02128bf064b888fbf42a4c0"))
	require.False(t, JobIDRE.MatchString("../escape"))
	cert := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	_, err := ParsePass([]byte(`{"schema":"` + PassSchema + `","address":"evil.example/path:1","server_cert_pem":"` + strings.ReplaceAll(cert, "\n", "\\n") + `","audit_public_key_pem":"x","audit_key_id":"k"}`))
	require.ErrorContains(t, err, "host and a port")
}

// A model that arrived here with no key of its own opens nowhere, and is no
// newest one.
func TestState_Newest(t *testing.T) {
	for want, s := range map[string]State{
		"c.genome": {Genomes: []string{"c.genome", "b.genome"}, Keyless: []string{"b.genome"}},
		"b.genome": {Genomes: []string{"c.genome", "b.genome"}, Keyless: []string{"c.genome"}},
		"":         {Genomes: []string{"c.genome"}, Keyless: []string{"c.genome"}},
	} {
		require.Equal(t, want, s.Newest())
	}
}

func TestBundleNames(t *testing.T) {
	require.True(t, ValidBundleName("gen-0.genome"))
	for _, bad := range []string{"", ".genome", "../x.genome", "a/b.genome", "x.key", "x.genome.escrow", strings.Repeat("a", 200) + ".genome"} {
		require.False(t, ValidBundleName(bad), bad)
	}
}

// What the person's computer is told is the audit key resolves that key, for that
// purpose, and nothing else.
func TestAuditResolver(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	defer key.Zeroize()
	pemKey, err := key.Public().PEM()
	require.NoError(t, err)
	r, err := NewAuditResolver("audit", pemKey)
	require.NoError(t, err)
	_, err = r.Resolve("audit", keys.PurposeSigningAudit)
	require.NoError(t, err)
	_, err = r.Resolve("other", keys.PurposeSigningAudit)
	require.Error(t, err)
	_, err = r.Resolve("audit", keys.PurposeSigningAuthority)
	require.Error(t, err)
	_, err = NewAuditResolver("audit", []byte("not a key"))
	require.Error(t, err)
}

func TestPassCertificate(t *testing.T) {
	_, err := Pass{ServerCertPEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}.CertDER()
	require.ErrorContains(t, err, "server certificate")
}

func TestRoles(t *testing.T) {
	require.True(t, RoleViewer.Valid() && RoleOperator.Valid() && RoleOwner.Valid())
	require.False(t, Role("admin").Valid())
	require.False(t, RoleViewer.CanRestore())
	require.True(t, RoleOperator.CanRestore())
	require.False(t, RoleOperator.CanAdminister())
	require.True(t, RoleOwner.CanAdminister())

	require.True(t, RolePeer.Valid())
	require.False(t, RolePeer.CanRestore() || RolePeer.CanAdminister())
	require.False(t, RolePeer.Allows(RoleViewer), "a server on the list does not read the journal")
	require.True(t, RolePeer.Allows(RolePeer))
	require.True(t, RoleViewer.Allows(RoleViewer) && !RoleViewer.Allows(RoleOperator))
	require.True(t, RoleOperator.Allows(RoleOperator) && !RoleOperator.Allows(RoleOwner))
	require.True(t, RoleOwner.Allows(RoleOwner) && RoleOwner.Allows(RoleOperator) && RoleOwner.Allows(RoleViewer))
	require.False(t, RoleOwner.Allows(Role("other")))
}
