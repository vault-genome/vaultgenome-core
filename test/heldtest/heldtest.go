// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package heldtest asks of everything that reads how a peer is verified — a
// daemon's tee.peer, an entry of the verifier registry, the pin of a console's
// pass — the one question an operator's trust in it rests on: is what the file
// says in force? A setting passed over leaves the peer to the default in its
// place, and nothing says so.
//
// One table (settings) names each setting, the kinds of TEE whose verifier reads
// it, and what must stand in a verifier built of a file that has it. A Reader is
// held to the whole of it: it has a field for every setting, a setting of a kind
// is in the verifier the reader builds for that kind, and a setting that a kind
// does not read is refused. The table is written here a second time, apart from
// the product's own (tee.Setting), so that the two hold each other.
//
// It is a package of the tests, and lives under test/ with them.
package heldtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// Reader is something that reads a section of a file saying how a peer is
// verified, and builds the verifier.
type Reader struct {
	// Section is the struct the section is read into. Its names in JSON are
	// held to the table's: a field added to it and not to the table fails.
	Section any
	// Kinds are the kinds of TEE it builds a verifier for.
	Kinds []tee.Provider
	// Names are its own names for settings that tee.peer has another for. The
	// end of a name says how the setting is written: _path, a file; _pem, its
	// text; _hex, its bytes.
	Names map[string]string
	// Apart are names of Section that are no setting of a verifier.
	Apart []string
	// Without are settings of the table that the section has no place for.
	Without []string
	// Left are settings of a kind that it takes, and does not give the
	// verifier. Why not is said where one is named.
	Left []string
	// Says is what stands before a setting's name in its refusal, where that
	// names the one setting: the way to it in the file. Without Says a refusal
	// has to have the name in it.
	Says string
	// Build reads the section and builds its verifier.
	Build func(t *testing.T, section []byte) (tee.Verifier, error)
}

// setting is a line of the table.
type setting struct {
	name string // as in a daemon's tee.peer
	of   string // the kinds that read it
	// The value: what stands in a file of its own, or in the section.
	file  func(m *material, kind tee.Provider) []byte
	value func(m *material, kind tee.Provider) any
	// at is where the value stands in the verifier: the end of the way to it, by
	// the names of the verifier's own fields. It is what the verifier acts on,
	// and not the copy of its configuration that it keeps beside.
	at string
	// held is, of a value the verifier keeps as others, where each of them stands.
	held func(m *material, kind tee.Provider) map[string]any
	// policy is, of a setting of the chip's policy, what the policy the verifier
	// holds must say, as JSON, and what it says.
	policy func(got tee.SEVSNPPolicySummary) (want string, is any)
}

const (
	onSEVSNP = "gcp-sev-snp gcp-sev-snp-vtpm azure-sev-snp azure-cgpu aws-sev-snp"
	withVCEK = "gcp-sev-snp gcp-sev-snp-vtpm azure-sev-snp azure-cgpu"
	withBoot = "gcp-sev-snp-vtpm azure-sev-snp azure-cgpu"
)

// settings is the table.
var settings = []setting{
	{name: "public_key_path", of: "simulated", at: ".attestorPub",
		file: func(m *material, _ tee.Provider) []byte { return m.key }},
	{name: "measurement_path", of: "simulated gcp-tdx aws-nitro " + onSEVSNP,
		file: func(m *material, kind tee.Provider) []byte { return m.measurement(kind) },
		held: func(m *material, kind tee.Provider) map[string]any {
			if kind == tee.ProviderSimulated {
				return map[string]any{".expected": m.measurement(kind)}
			}
			return map[string]any{".acceptable[]": m.measurement(kind)}
		}},
	{name: "amd_cert_chain_path", of: onSEVSNP, at: ".chainPEM",
		file: func(m *material, kind tee.Provider) []byte { return m.chain(kind) }},
	{name: "amd_kds_url", of: withVCEK, at: ".chips.kdsURL", value: text("https://kds.held.example")},
	{name: "vcek_cache_dir", of: withVCEK, at: ".chips.cache.dir", value: text("/held/vcek")},
	{name: "min_reported_tcb", of: onSEVSNP,
		value:  func(*material, tee.Provider) any { return uint64(0x7f00_0000_0000_0007) },
		policy: func(got tee.SEVSNPPolicySummary) (string, any) { return "9151314442816847879", got.MinReportedTCB }},
	{name: "sev_snp", of: onSEVSNP,
		value: func(*material, tee.Provider) any { return json.RawMessage(chipPolicy) },
		policy: func(got tee.SEVSNPPolicySummary) (string, any) {
			// Three of its settings are read in what each chip is held to: by
			// default a Genoa to the alias check, a Turin to bits of the
			// mitigation vector and not to the IOMMU's word.
			genoa, turin := got.Floors["Genoa"], got.Floors["Turin"]
			return `{"accept_without":["AMD-SB-3037"],"tcb_floor":{"bootloader":2},"tcb_floor_by_variant":{"Genoa":{"microcode":92}},"accept_below_bulletin":true,` +
					`"no_alias_check":true,"iommu_write_safe":true,"no_mitigation_bits":true,` +
					`"require_smt_disallowed":true,"require_migrate_ma_disallowed":false,"require_page_swap_disable":true}`,
				struct {
					AcceptWithout              []string                   `json:"accept_without"`
					TCBFloor                   *tee.SEVTCBFloor           `json:"tcb_floor"`
					TCBFloorByVariant          map[string]tee.SEVTCBFloor `json:"tcb_floor_by_variant"`
					AcceptBelowBulletin        bool                       `json:"accept_below_bulletin"`
					NoAliasCheck               bool                       `json:"no_alias_check"`
					IOMMUWriteSafe             bool                       `json:"iommu_write_safe"`
					NoMitigationBits           bool                       `json:"no_mitigation_bits"`
					RequireSMTDisallowed       bool                       `json:"require_smt_disallowed"`
					RequireMigrateMADisallowed *bool                      `json:"require_migrate_ma_disallowed"`
					RequirePageSwapDisable     bool                       `json:"require_page_swap_disable"`
				}{got.AcceptWithout, got.OperatorFloor, got.OperatorFloorByVariant, got.AcceptBelowBulletin,
					!strings.Contains(genoa, "alias check"), strings.Contains(turin, "IOMMU write safe"), !strings.Contains(turin, "mitigation vector"),
					got.RequireSMTDisallowed, got.RequireMigrateMADisallowed, got.RequirePageSwapDisable}
		}},
	{name: "sev_snp.chip_ids", of: withVCEK,
		value:  func(*material, tee.Provider) any { return []string{chipID} },
		policy: func(got tee.SEVSNPPolicySummary) (string, any) { return `["` + chipID + `"]`, got.ChipIDs }},
	{name: "csp_ids", of: "aws-sev-snp",
		value:  func(*material, tee.Provider) any { return []string{"CN=cc-held.amazonaws.com"} },
		policy: func(got tee.SEVSNPPolicySummary) (string, any) { return `["CN=cc-held.amazonaws.com"]`, got.CSPIDs }},
	{name: "pcs_url", of: "gcp-tdx", at: ".pcs.baseURL", value: text("https://pcs.held.example")},
	{name: "pcs_cache_dir", of: "gcp-tdx", at: ".pcs.cache.dir", value: text("/held/pcs")},
	{name: "acceptable_tcb_statuses", of: "gcp-tdx",
		value: func(*material, tee.Provider) any { return []string{tee.TCBSWHardeningNeeded} },
		held: func(*material, tee.Provider) map[string]any {
			return map[string]any{".statuses": map[string]bool{tee.TCBSWHardeningNeeded: true}}
		}},
	{name: "nras_jwks_url", of: "azure-cgpu", at: ".jwks.url", value: text("https://nras.held.example/jwks.json")},
	{name: "nras_cache_dir", of: "azure-cgpu", at: ".jwks.dir", value: text("/held/nras")},
	{name: "gpu_policy", of: "azure-cgpu",
		value: func(m *material, _ tee.Provider) any { return m.gpu },
		held: func(m *material, _ tee.Provider) map[string]any {
			return map[string]any{
				".cfg.GPU": tee.GPUClaimsPolicy{AllowSecureBootOff: true, AllowDebug: true, AllowUnsignedRIM: true, AcceptableHWModels: []string{"held model"},
					AcceptableDriverVersions: []string{"held driver"}, AcceptableVBIOSVersions: []string{"held vbios"}},
				".cfg.GPUEvaluation": tee.GPUEvaluationBoth, ".gpuEval.RIMs.BaseURL": "https://rim.held.example", ".gpuEval.RIMs.CacheDir": "/held/rim",
				".gpuEval.OCSP.URL": "https://ocsp.held.example", ".gpuEval.DeviceRoot.Raw": m.deviceRoot.Raw, ".gpuEval.RIMRoot.Raw": m.rimRoot.Raw,
			}
		}},
	{name: "pcr_digests", of: withBoot,
		value: func(m *material, _ tee.Provider) any { return []string{hex.EncodeToString(m.boot)} },
		held: func(m *material, kind tee.Provider) map[string]any {
			if kind == tee.ProviderGCPSEVSNPVTPM {
				return map[string]any{".cfg.AcceptablePCRDigests": [][]byte{m.boot}}
			}
			return map[string]any{".snp.pcrDigests": [][]byte{m.boot}}
		}},
	{name: "pcr_selection", of: "gcp-sev-snp-vtpm", at: ".cfg.PCRs", value: text("sha256:0,1,2,3,4,5,7,9")},
	{name: "gce_project_ids", of: "gcp-sev-snp-vtpm",
		value: func(*material, tee.Provider) any { return []string{"held-project"} },
		held: func(*material, tee.Provider) map[string]any {
			return map[string]any{".projects": map[string]bool{"held-project": true}}
		}},
	{name: "gce_ek_ak_roots_path", of: "gcp-sev-snp-vtpm",
		file: func(m *material, _ tee.Provider) []byte { return pemOf(m.akRoot) },
		held: func(m *material, _ tee.Provider) map[string]any {
			return map[string]any{".rawSubject": m.akRoot.RawSubject}
		}},
	{name: "nitro", of: "aws-nitro",
		value: func(m *material, _ tee.Provider) any {
			return tee.AWSNitroPolicyConfig{PCRs: map[string]string{"3": hex.EncodeToString(m.role)}, MaxClockSkewSeconds: 77}
		},
		held: func(m *material, _ tee.Provider) map[string]any {
			return map[string]any{".pins": map[int][]byte{3: m.role}, ".maxClockSkew": 77 * time.Second}
		}},
}

// chipPolicy sets every field of sev_snp but chip_ids, each to what is not its
// default.
const chipPolicy = `{"accept_without":["AMD-SB-3037"],"tcb_floor":{"bootloader":2},"tcb_floor_by_variant":{"Genoa":{"microcode":92}},"accept_below_bulletin":true,` +
	`"require_alias_check_complete":false,"require_iommu_write_safe":true,"require_mitigation_bits":false,` +
	`"require_smt_disallowed":true,"require_migrate_ma_disallowed":false,"require_page_swap_disable":true}`

// chipID is a chip's name in a report.
var chipID = strings.Repeat("c5", 64)

func text(s string) func(*material, tee.Provider) any {
	return func(*material, tee.Provider) any { return s }
}

// Hold holds r to every line of the table.
func (r Reader) Hold(t *testing.T) {
	t.Helper()
	for _, fault := range r.names() {
		t.Error(fault)
	}
	m := newMaterial(t)
	for _, kind := range r.Kinds {
		t.Run(string(kind), func(t *testing.T) {
			for _, fault := range r.faults(t, m, kind) {
				t.Error(fault)
			}
		})
	}
}

// faults are the settings r does not hold a peer of kind to, and the ones of
// other kinds that it takes, each in words.
func (r Reader) faults(t *testing.T, m *material, kind tee.Provider) []string {
	t.Helper()
	var faults []string
	fault := func(format string, args ...any) { faults = append(faults, fmt.Sprintf(format, args...)) }
	whole := func() map[string]any {
		section := map[string]any{"provider": string(kind)}
		for _, s := range settings {
			if s.readBy(kind) && !slices.Contains(r.Without, s.name) {
				r.write(t, m, section, s, kind)
			}
		}
		return section
	}
	v, err := r.build(t, whole())
	if err != nil {
		fault("with every setting a %s verifier reads: %v", kind, err)
		return faults
	}
	for _, s := range settings {
		switch {
		case slices.Contains(r.Without, s.name):
		case s.readBy(kind):
			if err := s.in(m, kind, v); err != nil && !slices.Contains(r.Left, s.name) {
				fault("%s: %v", r.nameOf(s.name), err)
			} else if err == nil && slices.Contains(r.Left, s.name) {
				fault("%s is said to be left out, and the verifier has it", r.nameOf(s.name))
			}
		default:
			other := whole()
			r.write(t, m, other, s, s.any())
			_, err := r.build(t, other)
			if err == nil {
				fault("%s was taken for a peer of %s, whose verifier does not read it", r.nameOf(s.name), kind)
			} else if want := r.refusal(s, kind); !strings.Contains(err.Error(), want) {
				fault("%s was refused for a peer of %s, and not by %q: %v", r.nameOf(s.name), kind, want, err)
			}
		}
	}
	return faults
}

// refusal is what the refusal of s for a peer of kind has to say: the name its
// author wrote, or, for a field of a setting that kind does not read either,
// that setting's.
func (r Reader) refusal(s setting, kind tee.Provider) string {
	name := r.nameOf(s.name)
	if parent, _, nested := strings.Cut(s.name, "."); nested {
		if slices.ContainsFunc(settings, func(of setting) bool { return of.name == parent && !of.readBy(kind) }) {
			name = r.nameOf(parent)
		}
	}
	if r.Says == "" {
		return name
	}
	return r.Says + name + " applies to "
}

// names are the settings r's section has and the table does not, and the other
// way round, each in words.
func (r Reader) names() []string {
	var faults []string
	fault := func(format string, args ...any) { faults = append(faults, fmt.Sprintf(format, args...)) }
	of := Names(r.Section)
	for _, name := range append([]string{"provider"}, r.Apart...) {
		if !slices.Contains(of, name) {
			fault("%T has no %s", r.Section, name)
		}
		of = slices.DeleteFunc(of, func(n string) bool { return n == name })
	}
	for _, s := range settings {
		name := r.nameOf(s.name)
		if strings.Contains(name, ".") { // a field of a setting that stands by itself
			continue
		}
		if has := slices.Contains(of, name); has == slices.Contains(r.Without, s.name) {
			fault("%T has %s: %v; it is said to be without it: %v", r.Section, name, has, !has)
		}
		of = slices.DeleteFunc(of, func(n string) bool { return n == name })
	}
	if len(of) != 0 {
		fault("%T has settings the table does not: %s", r.Section, strings.Join(of, ", "))
	}
	return faults
}

// Names are the names in JSON of the fields of a struct.
func Names(section any) []string {
	var names []string
	for f := range fields(reflect.TypeOf(section)) {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		names = append(names, name)
	}
	return names
}

func fields(of reflect.Type) func(func(reflect.StructField) bool) {
	return func(yield func(reflect.StructField) bool) {
		for i := range of.NumField() {
			if !yield(of.Field(i)) {
				return
			}
		}
	}
}

func (r Reader) nameOf(name string) string {
	if own, ok := r.Names[name]; ok {
		return own
	}
	return name
}

// write puts s into section, in the form its name there asks for.
func (r Reader) write(t *testing.T, m *material, section map[string]any, s setting, kind tee.Provider) {
	t.Helper()
	name := r.nameOf(s.name)
	switch parent, field, nested := strings.Cut(name, "."); {
	case nested: // a field of a setting that stands by itself
		whole := map[string]any{}
		if raw, ok := section[parent].(json.RawMessage); ok {
			if err := json.Unmarshal(raw, &whole); err != nil {
				t.Fatal(err)
			}
		}
		whole[field] = s.value(m, kind)
		raw, err := json.Marshal(whole)
		if err != nil {
			t.Fatal(err)
		}
		section[parent] = json.RawMessage(raw)
	case s.file == nil:
		section[name] = s.value(m, kind)
	case strings.HasSuffix(name, "_path"):
		path := filepath.Join(t.TempDir(), s.name)
		if err := os.WriteFile(path, s.file(m, kind), 0o600); err != nil {
			t.Fatal(err)
		}
		section[name] = path
	case strings.HasSuffix(name, "_pem"):
		section[name] = string(s.file(m, kind))
	case strings.HasSuffix(name, "_hex"):
		section[name] = hex.EncodeToString(s.file(m, kind))
	default:
		t.Fatalf("%s: its name does not say how a file's contents are written there", name)
	}
}

func (r Reader) build(t *testing.T, section map[string]any) (tee.Verifier, error) {
	t.Helper()
	raw, err := json.Marshal(section)
	if err != nil {
		t.Fatal(err)
	}
	return r.Build(t, raw)
}

func (s setting) readBy(kind tee.Provider) bool {
	return slices.Contains(strings.Fields(s.of), string(kind))
}

// any is a kind that reads s.
func (s setting) any() tee.Provider { return tee.Provider(strings.Fields(s.of)[0]) }

// in says what of s is not in v.
func (s setting) in(m *material, kind tee.Provider, v tee.Verifier) error {
	if s.policy != nil {
		got, ok := tee.SEVSNPPolicyOf(v)
		if !ok {
			return fmt.Errorf("a %T says no policy for its chip", v)
		}
		want, is := s.policy(got)
		g, err := json.Marshal(is)
		if err != nil {
			return err
		}
		if string(g) != want {
			return fmt.Errorf("the verifier holds its chip to %s, not to %s", g, want)
		}
		return nil
	}
	want := map[string]any{}
	switch {
	case s.held != nil:
		want = s.held(m, kind)
	case s.file != nil:
		want[s.at] = s.file(m, kind)
	default:
		want[s.at] = s.value(m, kind)
	}
	for at, w := range want {
		if places := Places(v, w); !slices.ContainsFunc(places, func(p string) bool { return strings.HasSuffix(p, at) }) {
			return fmt.Errorf("a %T has it at %q, not at %s: %v", v, places, at, w)
		}
	}
	return nil
}

// Places are the places in v where want stands: the way to each by the names of
// the fields, exported or not, through pointers and interfaces, with [] for an
// element of a slice or an array and {} for a key or a value of a map. Two
// values are the same when they are of one kind and have the same contents,
// whatever their types are called; structs only when they are of one type.
func Places(v, want any) []string {
	var places []string
	w, seen := reflect.ValueOf(want), map[uintptr]bool{}
	var look func(v reflect.Value, at string)
	look = func(v reflect.Value, at string) {
		if same(v, w) {
			places = append(places, at)
		}
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() && !seen[v.Pointer()] {
				seen[v.Pointer()] = true
				look(v.Elem(), at)
			}
		case reflect.Interface:
			if !v.IsNil() {
				look(v.Elem(), at)
			}
		case reflect.Struct:
			for i := range v.NumField() {
				look(v.Field(i), at+"."+v.Type().Field(i).Name)
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				look(v.Index(i), at+"[]")
			}
		case reflect.Map:
			for in := v.MapRange(); in.Next(); {
				look(in.Key(), at+"{}")
				look(in.Value(), at+"{}")
			}
		}
	}
	look(reflect.ValueOf(v), "")
	return places
}

func same(a, b reflect.Value) bool {
	if a.Kind() != b.Kind() {
		return false
	}
	switch {
	case a.CanInt():
		return a.Int() == b.Int()
	case a.CanUint():
		return a.Uint() == b.Uint()
	case a.Kind() == reflect.String:
		return a.String() == b.String()
	case a.Kind() == reflect.Bool:
		return a.Bool() == b.Bool()
	case a.Kind() == reflect.Slice || a.Kind() == reflect.Array:
		if a.Len() != b.Len() {
			return false
		}
		for i := range a.Len() {
			if !same(a.Index(i), b.Index(i)) {
				return false
			}
		}
		return true
	case a.Kind() == reflect.Map:
		if a.Len() != b.Len() || a.Type().Key().Kind() != b.Type().Key().Kind() {
			return false
		}
		for at := b.MapRange(); at.Next(); {
			if is := a.MapIndex(at.Key().Convert(a.Type().Key())); !is.IsValid() || !same(is, at.Value()) {
				return false
			}
		}
		return true
	case a.Kind() == reflect.Struct:
		if a.Type() != b.Type() {
			return false
		}
		for i := range a.NumField() {
			if !same(a.Field(i), b.Field(i)) {
				return false
			}
		}
		return true
	case a.Kind() == reflect.Pointer || a.Kind() == reflect.Interface:
		return a.IsNil() == b.IsNil() && (a.IsNil() || same(a.Elem(), b.Elem()))
	}
	return false
}

// material is what the settings are made of, none of it a default.
type material struct {
	key, boot, role             []byte
	deviceRoot, rimRoot, akRoot *x509.Certificate
	gpu                         *tee.GPUPolicyConfig
	chains                      map[bool][]byte // AMD's own, genuine: of an EC2 machine, or not
}

func newMaterial(t *testing.T) *material {
	t.Helper()
	m := &material{key: bytes.Repeat([]byte{0x5e}, 32), boot: bytes.Repeat([]byte{0xb0}, 32), role: bytes.Repeat([]byte{0x03}, 48),
		deviceRoot: rootOf(t, "the root of NVIDIA's devices, for a test"), rimRoot: rootOf(t, "the root of NVIDIA's manifests, for a test"),
		akRoot: rootOf(t, "the root of Google's vTPM keys, for a test"), chains: map[bool][]byte{}}
	dir := t.TempDir()
	for name, root := range map[string]*x509.Certificate{"device.pem": m.deviceRoot, "rim.pem": m.rimRoot} {
		if err := os.WriteFile(filepath.Join(dir, name), pemOf(root), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m.gpu = &tee.GPUPolicyConfig{AllowSecureBootOff: true, AllowDebug: true, AllowUnsignedRIM: true, HWModels: []string{"held model"}, DriverVersions: []string{"held driver"},
		VBIOSVersions: []string{"held vbios"}, Evaluation: tee.GPUEvaluationBoth, RIMServiceURL: "https://rim.held.example", RIMCacheDir: "/held/rim",
		NVIDIADeviceRootPath: filepath.Join(dir, "device.pem"), NVIDIARIMRootPath: filepath.Join(dir, "rim.pem"), Revocation: tee.GPURevocationOCSP, OCSPURL: "https://ocsp.held.example"}
	for f, v := range eachField(*m.gpu) {
		if v.IsZero() {
			t.Fatalf("gpu_policy: %s is not set: say here what it is to be, and where a verifier has it", f)
		}
	}
	var policy tee.SEVSNPPolicyConfig
	if err := json.Unmarshal([]byte(chipPolicy), &policy); err != nil {
		t.Fatal(err)
	}
	for f, v := range eachField(policy) {
		if v.IsZero() && f != "chip_ids" {
			t.Fatalf("sev_snp: %s is not set: say here what it is to be", f)
		}
	}
	for aws, name := range map[bool]string{false: "kds-Genoa-cert_chain.pem", true: "kds-vlek-Genoa-cert_chain.pem"} {
		chain, err := os.ReadFile(filepath.Join(repository(t), "internal", "shared", "tee", "testdata", "amd", name))
		if err != nil {
			t.Fatal(err)
		}
		m.chains[aws] = chain
	}
	return m
}

func eachField(of any) func(func(string, reflect.Value) bool) {
	return func(yield func(string, reflect.Value) bool) {
		v := reflect.ValueOf(of)
		for i, name := range Names(of) {
			if !yield(name, v.Field(i)) {
				return
			}
		}
	}
}

func (m *material) chain(kind tee.Provider) []byte { return m.chains[kind == tee.ProviderAWSSEVSNP] }

func (m *material) measurement(kind tee.Provider) []byte {
	if kind == tee.ProviderSimulated {
		return bytes.Repeat([]byte{0xa7}, 32)
	}
	return bytes.Repeat([]byte{0xa7}, 48)
}

// repository is the directory of go.mod: a test runs in its package's.
func repository(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			t.Fatal("no go.mod above the test's directory")
		}
		dir = up
	}
}

func rootOf(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
