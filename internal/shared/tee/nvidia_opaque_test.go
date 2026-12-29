// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The header of the opaque data as driver 595.112.13 writes it: the magic,
// profile 0, version 2.0.0, a byte of padding.
const headerOf595112 = "NVDAOD\x00\x00\x02\x00\x00\x00"

// fieldOf is a field of the opaque data in the newer packing.
func fieldOf(id, kind uint16, value string) string {
	var b []byte
	for _, n := range []uint16{id, kind, uint16(len(value))} { //nolint:gosec // the tests' own short values
		b = binary.LittleEndian.AppendUint16(b, n)
	}
	return string(b) + value
}

// withOpaque is the report raw with this opaque data in place of its own. Its
// signature is over the old one.
func withOpaque(raw []byte, data string) []byte {
	resp := raw[gpuReportRequestLen:]
	at := gpuReportRequestLen + 8 + (int(resp[5]) | int(resp[6])<<8 | int(resp[7])<<16) + gpuReportNonceLen
	out := binary.LittleEndian.AppendUint16(slices.Clone(raw[:at]), uint16(len(data))) //nolint:gosec // short
	return append(append(out, data...), raw[len(raw)-gpuReportSignatureLen:]...)
}

// repacked is the captured report as the newer driver would write it: the same
// fields behind the header, each with the kind of its value, and these after them.
func repacked(t *testing.T, more ...string) []byte {
	t.Helper()
	rep, _ := capturedReport(t)
	data := headerOf595112
	for id, f := range rep.Opaque {
		kind := uint16(0x82)
		switch id {
		case opaqueDriverVersion, opaqueVBIOSVersion:
			kind = 0x86
		case opaqueDataVersion:
			f.Value = []byte{0x00, 0x02} // so the newer driver writes it: not the number that the older packing has there
		}
		data += fieldOf(id, kind, string(f.Value))
	}
	return withOpaque(readEvidence(t, "gpu0-attestation-report.bin"), data+strings.Join(more, ""))
}

// The two packings say the same of the same GPU. The newer says as well what
// kind of value each field holds, and a security version is one only there.
func TestGPUReport_EitherPackingOfTheOpaqueData(t *testing.T) {
	t.Parallel()
	older, _ := capturedReport(t)
	newer, err := ParseGPUReport(repacked(t, fieldOf(37, 0x87, "\x04\x00"), fieldOf(900, 0x82, "not known here")))
	require.NoError(t, err)

	require.Equal(t, older.DriverVersion(), newer.DriverVersion())
	require.Equal(t, older.DriverRIMID(), newer.DriverRIMID())
	oldID, err := older.VBIOSRIMID()
	require.NoError(t, err)
	newID, err := newer.VBIOSRIMID()
	require.NoError(t, err)
	require.Equal(t, oldID, newID)
	require.Equal(t, older.FWID(), newer.FWID())
	require.True(t, older.NVDEC0Disabled() && newer.NVDEC0Disabled())
	require.Equal(t, older.Blocks, newer.Blocks)
	require.Len(t, newer.Opaque, len(older.Opaque)+2)
	for id, f := range older.Opaque {
		require.Zero(t, f.Kind, "field %d: the older packing does not say it", id)
		if id != opaqueDataVersion {
			require.Equal(t, f.Value, newer.Opaque[id].Value, "field %d", id)
		}
		require.NotZero(t, newer.Opaque[id].Kind, "field %d", id)
	}
	require.Equal(t, OpaqueField{Kind: 0x82, Value: []byte("not known here")}, newer.Opaque[900])

	svn, ok := newer.SVN(37)
	require.True(t, ok)
	require.EqualValues(t, 4, svn)
	for name, r := range map[string]*GPUReport{
		"absent":              older,
		"of another kind":     {Opaque: map[uint16]OpaqueField{37: {Kind: 0x82, Value: []byte{4, 0}}}},
		"a digest of one":     {Opaque: map[uint16]OpaqueField{37: {Kind: 0x07, Value: []byte{4, 0}}}},
		"of the older kind":   {Opaque: map[uint16]OpaqueField{37: {Value: []byte{4, 0}}}},
		"of a byte":           {Opaque: map[uint16]OpaqueField{37: {Kind: 0x87, Value: []byte{4}}}},
		"of more than it has": {Opaque: map[uint16]OpaqueField{37: {Kind: 0x87, Value: []byte{4, 0, 0, 0}}}},
	} {
		_, ok := r.SVN(37)
		require.False(t, ok, name)
	}
}

func TestGPUReport_RefusesOpaqueDataItCannotRead(t *testing.T) {
	t.Parallel()
	raw := readEvidence(t, "gpu0-attestation-report.bin")
	version := fieldOf(opaqueDriverVersion, 0x86, "595.112.13\x00")
	older := func(id uint16, value string) string {
		b := binary.LittleEndian.AppendUint16(nil, id)
		return string(binary.LittleEndian.AppendUint16(b, uint16(len(value)))) + value //nolint:gosec // short
	}
	for name, c := range map[string]struct{ data, says string }{
		"a header cut short":                  {headerOf595112[:11], "the header of the opaque data runs past it"},
		"another profile":                     {"NVDAOD\x01\x00\x02\x00\x00\x00" + version, "of profile 1, not 0"},
		"a profile in its second byte":        {"NVDAOD\x00\x01\x02\x00\x00\x00" + version, "of profile 256, not 0"},
		"a later major version":               {"NVDAOD\x00\x00\x03\x00\x00\x00" + version, "of version 3, and this build reads up to version 2"},
		"a later version, laid out anew":      {"NVDAOD\x00\x00\x03\x00\x00\x00\x01", "of version 3, and this build reads up to version 2"},
		"a field's header cut short":          {headerOf595112 + version + "\x06\x00\x86\x00\x08", "opaque field header runs past the data"},
		"a field that runs past the data":     {headerOf595112 + version[:len(version)-1], "opaque field 3 runs past the data"},
		"a later version, the older packing":  {older(opaqueDataVersion, "\x03\x00"), "of version 3, and this build reads up to version 2"},
		"a version past what can be counted":  {older(opaqueDataVersion, "\x01\x00\x00\x00\x00\x00\x00\x00\x00"), "the version of the opaque data is 9 bytes long"},
		"a later version in its highest byte": {older(opaqueDataVersion, "\x01\x00\x00\x00\x00\x00\x00\x01"), "of version 72057594037927937, "},
	} {
		_, err := ParseGPUReport(withOpaque(raw, c.data))
		require.ErrorContains(t, err, c.says, name)
	}
	for name, data := range map[string]string{
		"nothing but the header":             headerOf595112,
		"a later minor version and patch":    "NVDAOD\x00\x00\x02\x09\x07\x00" + version,
		"an earlier major version":           "NVDAOD\x00\x00\x01\x00\x00\x00" + version,
		"padding that is not zero":           "NVDAOD\x00\x00\x02\x00\x00\x05" + version,
		"the older packing at version 2":     older(opaqueDataVersion, "\x02\x00"),
		"the older packing with no version":  older(opaqueDriverVersion, "535.86.05"),
		"no opaque data":                     "",
		"a version that the header outranks": headerOf595112 + fieldOf(opaqueDataVersion, 0x86, "\x00\x02"),
	} {
		_, err := ParseGPUReport(withOpaque(raw, data))
		require.NoError(t, err, name)
	}
}

// svnRecord is a manifest's record that takes no lower security version than this.
func svnRecord(attrs string) string {
	return `<Resource xmlns:o="https://docs.nvidia.com/attestation/specs/latest/opaque-data.html" type="Measurement" size="2" alternatives="1" ` + attrs + `/>`
}

// withRecords is NVIDIA's manifest with these records at the end of its payload.
// Its signature does not hold any more.
func withRecords(t *testing.T, id string, records ...string) *RIM {
	t.Helper()
	raw := bytes.Replace(capturedRIM(t, id).Raw, []byte("</ns0:Payload>"), []byte(strings.Join(records, "")+"</ns0:Payload>"), 1)
	rim, err := ParseRIM(raw)
	require.NoError(t, err)
	return rim
}

func TestRIM_TheLowestSecurityVersionsItTakes(t *testing.T) {
	t.Parallel()
	require.Empty(t, capturedRIM(t, capturedDriverRIM).MinSVNs)
	rim := withRecords(t, capturedDriverRIM,
		svnRecord(`name="FSP_UCODE_MIN_SVN" index="4133" active="True" o:minSvn="4" o:includeInResult="True"`),
		svnRecord(`name="LAST" index="69631" active="True" o:minSvn="18446744073709551615"`),
		svnRecord(`name="OFF" index="4134" active="False"`))
	require.Equal(t, map[uint16]MinSVN{37: {"FSP_UCODE_MIN_SVN", 4}, 65535: {"LAST", 1<<64 - 1}}, rim.MinSVNs)
	require.Len(t, rim.Measurements, 64, "they are no golden measurements")

	payload := capturedRIM(t, capturedDriverRIM).Raw
	one := svnRecord(`name="A" index="4133" active="True" o:minSvn="4"`)
	for name, c := range map[string]struct{ record, says string }{
		"no lowest version":               {svnRecord(`name="A" index="4133" active="True"`), `record 4133 ("A") gives no lowest security version`},
		"an attribute of no namespace":    {svnRecord(`name="A" index="4133" active="True" minSvn="4"`), "gives no lowest security version"},
		"a hash in its place":             {svnRecord(`name="A" index="4133" active="True" xmlns:h="http://www.w3.org/2001/04/xmlenc#sha384" h:Hash0="ab"`), "gives no lowest security version"},
		"no name":                         {svnRecord(`index="4133" active="True" o:minSvn="4"`), "gives no lowest security version"},
		"a version that is no number":     {svnRecord(`name="A" index="4133" active="True" o:minSvn="4a"`), `lowest security version "4a"`},
		"a version below zero":            {svnRecord(`name="A" index="4133" active="True" o:minSvn="-1"`), `lowest security version "-1"`},
		"one that does not say it is off": {svnRecord(`name="A" index="4133"`), "gives no lowest security version"},
		"the same field twice":            {one + one, "binds index 4133 twice"},
		"an index past the last field":    {svnRecord(`name="A" index="69632" active="True" o:minSvn="4"`), `measurement index "69632"`},
	} {
		_, err := ParseRIM(bytes.Replace(payload, []byte("</ns0:Payload>"), []byte(c.record+"</ns0:Payload>"), 1))
		require.ErrorContains(t, err, c.says, name)
	}
}

func TestCompareSVNs(t *testing.T) {
	t.Parallel()
	driver := &RIM{MinSVNs: map[uint16]MinSVN{37: {"FSP_UCODE_MIN_SVN", 4}, 40: {"B", 1}}}
	vbios := &RIM{MinSVNs: map[uint16]MinSVN{41: {"C", 0}}}
	lowest, err := LowestSVNs(driver, vbios)
	require.NoError(t, err)
	require.Equal(t, map[uint16]MinSVN{37: {"FSP_UCODE_MIN_SVN", 4}, 40: {"B", 1}, 41: {"C", 0}}, lowest)
	for name, m := range map[string]map[uint16]MinSVN{"the same field": {37: {"D", 1}}, "the same name": {42: {"B", 1}}} {
		_, err := LowestSVNs(driver, &RIM{MinSVNs: m})
		require.ErrorContains(t, err, "both bind", name)
	}
	none, err := LowestSVNs(&RIM{}, &RIM{})
	require.NoError(t, err)
	require.Empty(t, none)

	states := func(at map[uint16]uint16) *GPUReport {
		r := &GPUReport{Opaque: map[uint16]OpaqueField{}}
		for id, v := range at {
			r.Opaque[id] = OpaqueField{Kind: 0x87, Value: binary.LittleEndian.AppendUint16(nil, v)}
		}
		return r
	}
	for name, c := range map[string]struct {
		at     map[uint16]uint16
		missed []int
		says   []string
	}{
		"each at its lowest":       {map[uint16]uint16{37: 4, 40: 1, 41: 0}, nil, nil},
		"each higher":              {map[uint16]uint16{37: 5, 40: 256, 41: 65535}, nil, nil},
		"one too low":              {map[uint16]uint16{37: 3, 40: 1, 41: 0}, []int{4133}, []string{`"FSP_UCODE_MIN_SVN" is 3 in the report, the manifest takes 4 or later`}},
		"one that is not there":    {map[uint16]uint16{37: 4, 40: 1}, []int{4137}, []string{`no security version for "C" (opaque field 41), the manifest takes 0 or later`}},
		"all, in the ids' order":   {map[uint16]uint16{40: 0}, []int{4133, 4136, 4137}, []string{"field 37", `"B" is 0`, "field 41"}},
		"one that no manifest has": {map[uint16]uint16{37: 4, 40: 1, 41: 0, 50: 0}, nil, nil},
	} {
		missed, why := CompareSVNs(states(c.at), lowest)
		require.Equal(t, c.missed, missed, name)
		require.Len(t, why, len(c.says), name)
		for i, says := range c.says {
			require.ErrorContains(t, why[i], says, name)
		}
	}
	other := states(map[uint16]uint16{40: 1, 41: 0})
	other.Opaque[37] = OpaqueField{Kind: 0x82, Value: []byte{9, 0}}
	missed, _ := CompareSVNs(other, lowest)
	require.Equal(t, []int{4133}, missed, "a value of another kind is no security version, however high")
}

// The evaluation holds the report to the security versions of both manifests,
// beside the golden measurements, and its record says which it misses.
func TestGPUEvaluator_HoldsTheSecurityVersionsOfTheManifests(t *testing.T) {
	t.Parallel()
	device, rimRoot := nvidiaRoots(t)
	fsp := func(lowest string) string {
		return svnRecord(`name="FSP_UCODE_MIN_SVN" index="4133" active="True" o:minSvn="` + lowest + `"`)
	}
	report := repacked(t, fieldOf(37, 0x87, "\x04\x00"))
	changed := slices.Clone(report)
	changed[gpuReportRequestLen+8+7+1*55+10] ^= 0x01 // in the second block, which the VBIOS's manifest binds
	for name, c := range map[string]struct {
		report        []byte
		driver, vbios []string
		missed        []int
		says          []string
	}{
		"nothing asked":              {report, nil, nil, nil, nil},
		"as high as the driver asks": {report, []string{fsp("4")}, nil, nil, nil},
		"as high as the VBIOS asks":  {report, nil, []string{fsp("4")}, nil, nil},
		"lower than the driver asks": {report, []string{fsp("5")}, nil, []int{4133}, []string{`"FSP_UCODE_MIN_SVN" is 4 in the report`}},
		"lower than the VBIOS asks":  {report, nil, []string{fsp("5")}, []int{4133}, []string{`"FSP_UCODE_MIN_SVN" is 4 in the report`}},
		"asked of the older packing": {readEvidence(t, "gpu0-attestation-report.bin"), []string{fsp("0")}, nil, []int{4133}, []string{"states no security version"}},
		"asked by both":              {report, []string{fsp("4")}, []string{fsp("4")}, nil, []string{"both bind the security version"}},
		"and a measurement":          {changed, []string{fsp("5")}, nil, []int{1, 4133}, []string{"miss the golden ones at [1]", `"FSP_UCODE_MIN_SVN" is 4 in the report`}},
	} {
		served := map[string]*RIM{capturedDriverRIM: withRecords(t, capturedDriverRIM, c.driver...), capturedVBIOSRIM: withRecords(t, capturedVBIOSRIM, c.vbios...)}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rim := served[strings.TrimPrefix(r.URL.Path, "/")]
			_ = json.NewEncoder(w).Encode(map[string]string{"id": rim.ID, "rim": base64.StdEncoding.EncodeToString(rim.Raw)})
		}))
		ev := &GPUEvaluator{DeviceRoot: device, RIMRoot: rimRoot, Now: func() time.Time { return captureTime }, RIMs: &RIMFetcher{BaseURL: srv.URL + "/", Client: srv.Client()}}
		e := ev.Evaluate(context.Background(), c.report, readEvidence(t, "gpu0-cert-chain.pem"), capturedNonce(t))
		srv.Close()
		require.Equal(t, c.missed, e.Mismatched, name)
		require.Equal(t, len(c.says) == 0, e.MeasurementsMatch, name)
		require.True(t, e.DriverRIM.Fetched && e.VBIOSRIM.Fetched && e.FWIDMatch && e.NonceMatch, name)
		words := strings.Join(e.Errors, "\n")
		for _, says := range c.says {
			require.Contains(t, words, says, name)
		}
		if len(c.says) == 0 {
			require.NotContains(t, words, "security version", name)
		}
	}
}

// Where NVIDIA does not confirm a GPU, the refusal says why, in NVIDIA's own
// words where it gives a reason, else by the claim that does not hold.
func TestEvaluateGPUClaims_SaysWhyNVIDIADoesNotConfirm(t *testing.T) {
	t.Parallel()
	now := captureTime
	nonce := strings.Repeat("ab", 32)
	overall := overallClaims(nonce, now, false)
	refused := func(gpus map[string]map[string]any) string {
		_, err := evaluateGPUClaims(overall, gpus, nonce, GPUClaimsPolicy{})
		require.Error(t, err)
		return err.Error()
	}
	newer := map[string]any{"iss": "https://nras.attestation.nvidia.com", "x-nvidia-error-details": map[string]any{
		"code": float64(4024), "fieldName": "claims_version", "httpStatus": "400 BAD_REQUEST", "message": "EVIDENCE_REQUIRES_NEWER_CLAIMS_VERSION",
		"description": "The evidence requires a newer claims version than the one requested. Retry with claims_version 4.0 or later."}}
	require.Equal(t, `NVIDIA's overall attestation result is not success; GPU-0: NVIDIA says "EVIDENCE_REQUIRES_NEWER_CLAIMS_VERSION": `+
		`"The evidence requires a newer claims version than the one requested. Retry with claims_version 4.0 or later."`, refused(map[string]map[string]any{"GPU-0": newer}))

	missed := gpuClaims(nonce, now)
	missed["measres"] = "fail"
	require.Equal(t, `NVIDIA's overall attestation result is not success; GPU-0: measurements did not match NVIDIA's reference (measres "fail"); GPU-2: NVIDIA says "": "a\nb"`,
		refused(map[string]map[string]any{"GPU-2": {"x-nvidia-error-details": map[string]any{"description": "a\nb"}}, "GPU-1": gpuClaims(nonce, now), "GPU-0": missed}))
	require.Equal(t, "NVIDIA's overall attestation result is not success", refused(nil))

	// Each GPU has to hold, and they are told of in the order of their names.
	overall["x-nvidia-overall-att-result"] = true
	_, err := evaluateGPUClaims(overall, map[string]map[string]any{"GPU-0": gpuClaims(nonce, now), "GPU-1": missed}, nonce, GPUClaimsPolicy{})
	require.ErrorContains(t, err, "GPU-1: measurements did not match")
	for range 20 {
		gpus, err := evaluateGPUClaims(overall, map[string]map[string]any{"GPU-1": gpuClaims(nonce, now), "GPU-0": gpuClaims(nonce, now), "GPU-2": gpuClaims(nonce, now)}, nonce, GPUClaimsPolicy{})
		require.NoError(t, err)
		require.Equal(t, []string{"GPU-0", "GPU-1", "GPU-2"}, []string{gpus[0].Key, gpus[1].Key, gpus[2].Key})
	}
	overall["x-nvidia-overall-att-result"] = false

	long := map[string]any{"x-nvidia-error-details": map[string]any{"message": strings.Repeat("m", 5000), "description": strings.Repeat("d", 5000)}}
	said := refused(map[string]map[string]any{"GPU-0": long})
	require.Contains(t, said, `"`+strings.Repeat("m", 100)+`": "`+strings.Repeat("d", 400)+`"`, "a long reason is cut")
	require.Less(t, len(said), 600)
}
