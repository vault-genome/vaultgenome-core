// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// sevRawReport builds a version-5 report with the fields the policy reads
// at their offsets; the signature is not set (the policy runs after the
// signature check).
type sevRawReport struct {
	fam, model, step uint8
	policy           uint64
	platformInfo     uint64
	tcb              uint64 // written to CURRENT, REPORTED, COMMITTED and LAUNCH unless the per-field values are set
	launchTCB        uint64
	mitVector        uint64 // written to CURRENT and LAUNCH, but the bits launchLacks names, to CURRENT alone
	launchLacks      uint64
	chip             byte
}

func (s sevRawReport) bytes() []byte {
	raw := make([]byte, sevReportLen)
	binary.LittleEndian.PutUint32(raw[sevOffVersion:], 5)
	binary.LittleEndian.PutUint64(raw[sevOffPolicy:], s.policy)
	binary.LittleEndian.PutUint64(raw[sevOffPlatformInfo:], s.platformInfo)
	binary.LittleEndian.PutUint32(raw[sevOffSigAlgo:], 1)
	for i := range raw[sevOffMeasurement : sevOffMeasurement+48] {
		raw[sevOffMeasurement+i] = 0xAB
	}
	raw[sevOffCPUIDFam], raw[sevOffCPUIDFam+1], raw[sevOffCPUIDFam+2] = s.fam, s.model, s.step
	for i := range raw[sevOffChipID : sevOffChipID+64] {
		raw[sevOffChipID+i] = s.chip
	}
	launch := s.tcb
	if s.launchTCB != 0 {
		launch = s.launchTCB
	}
	binary.LittleEndian.PutUint64(raw[sevOffCurrentTCB:], s.tcb)
	binary.LittleEndian.PutUint64(raw[sevOffReportedTCB:], s.tcb)
	binary.LittleEndian.PutUint64(raw[sevOffCommittedTCB:], s.tcb)
	binary.LittleEndian.PutUint64(raw[sevOffLaunchTCB:], launch)
	binary.LittleEndian.PutUint64(raw[sevOffLaunchMitVec:], s.mitVector&^s.launchLacks)
	binary.LittleEndian.PutUint64(raw[sevOffCurrentMitVec:], s.mitVector)
	raw[sevOffCurrentBuild], raw[sevOffCurrentBuild+1], raw[sevOffCurrentBuild+2] = 1, 58, 1
	raw[sevOffCommittedBuild], raw[sevOffCommittedBuild+1], raw[sevOffCommittedBuild+2] = 1, 58, 1
	return raw
}

// milanGenoaTCB packs a Milan/Genoa TCB_VERSION (Table 5).
func milanGenoaTCB(bl, tee, snp, ucode uint8) uint64 {
	var b [8]byte
	b[0], b[1], b[6], b[7] = bl, tee, snp, ucode
	return binary.LittleEndian.Uint64(b[:])
}

// turinTCB packs a Turin TCB_VERSION (Table 4): FMC, BOOT_LOADER, TEE, SNP, MICROCODE.
func turinTCB(fmc, bl, tee, snp, ucode uint8) uint64 {
	var b [8]byte
	b[0], b[1], b[2], b[3], b[7] = fmc, bl, tee, snp, ucode
	return binary.LittleEndian.Uint64(b[:])
}

// milanAtFloor is a GCP Milan report as the records since 2026-10-28 show
// one: SMT allowed, ECC, the alias check complete, TCB 4/0/0x1f/0xe1,
// mitigation vector 0xfeb.
func milanAtFloor() sevRawReport {
	return sevRawReport{fam: 0x19, model: 0x01, step: 0x01, policy: 0x30000, platformInfo: 0x25,
		tcb: milanGenoaTCB(0x04, 0x00, 0x1F, 0xE1), mitVector: 0xfeb, chip: 0x11}
}

func parseRaw(t *testing.T, raw []byte) *sevSNPReport {
	t.Helper()
	r, err := realParseSEVSNPReport(raw)
	require.NoError(t, err)
	return r
}

func denied(t *testing.T, err error, want ...string) {
	t.Helper()
	require.Error(t, err)
	require.Equal(t, shared_errors.CodeAttestationDenied, shared_errors.CodeOf(err), err.Error())
	for _, w := range want {
		require.Contains(t, err.Error(), w)
	}
}

func TestSEVSNPPolicy_DefaultsAdmitTheMilanOfTheRecord(t *testing.T) {
	d, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), SEVSNPPolicy{}, "sev-snp")
	require.NoError(t, err)
	require.Equal(t, "Milan", d.Product)
	require.Equal(t, "Milan", d.Variant)
	require.Equal(t, SEVTCB{BootLoader: 4, SNP: 0x1F, Microcode: 0xE1}, d.TCB.Reported)
	require.Equal(t, SEVTCB{BootLoader: 4, SNP: 0x1F, Microcode: 0xE1}, d.TCB.Launch)
	require.True(t, d.PlatformInfo.AliasCheckComplete)
	require.True(t, d.PlatformInfo.SMTEn)
	require.True(t, d.GuestPolicy.SMT)
	require.False(t, d.GuestPolicy.MigrateMA)
	require.Equal(t, "0xfeb", d.MitigationVector.Current)
	require.Equal(t, "1.58.1", d.Firmware.Current)
	require.Equal(t, SEVTCBFloor{BootLoader: 0x03, SNP: 0x1F, Microcode: 0xE1}, d.Floor)
	require.Equal(t, "AMD bulletins read "+sevBulletinsReadOn+" for Milan: bootloader 0x3 AMD-SB-3002; snp 0x1f AMD-SB-3059; microcode 0xe1 AMD-SB-3061", d.FloorSource)
}

func TestSEVSNPPolicy_TCBFloorRefusals(t *testing.T) {
	t.Run("snp below the bulletin floor", func(t *testing.T) {
		r := milanAtFloor()
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x1E, 0xE1)
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "TCB floor", "reported TCB snp 0x1e below 0x1f (AMD bulletins read "+sevBulletinsReadOn+" for Milan: snp 0x1f AMD-SB-3059)")
	})
	t.Run("microcode below the bulletin floor", func(t *testing.T) {
		r := milanAtFloor()
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x1F, 0xE0)
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "reported TCB microcode 0xe0 below 0xe1 (AMD bulletins read "+sevBulletinsReadOn+" for Milan: microcode 0xe1 AMD-SB-3061)")
	})
	t.Run("boot loader below the bulletin floor", func(t *testing.T) {
		r := milanAtFloor()
		r.tcb = milanGenoaTCB(0x02, 0x00, 0x1F, 0xE1)
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "reported TCB bootloader 0x2 below 0x3 (AMD bulletins read "+sevBulletinsReadOn+" for Milan: bootloader 0x3 AMD-SB-3002)")
	})
	t.Run("launch TCB below while the rest are at the floor", func(t *testing.T) {
		r := milanAtFloor()
		r.launchTCB = milanGenoaTCB(0x04, 0x00, 0x18, 0xE1)
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "launch TCB snp 0x18 below 0x1f")
	})
	t.Run("each of the four TCBs is held to the floor", func(t *testing.T) {
		for name, at := range map[string]int{"reported": sevOffReportedTCB, "current": sevOffCurrentTCB, "committed": sevOffCommittedTCB, "launch": sevOffLaunchTCB} {
			raw := milanAtFloor().bytes()
			binary.LittleEndian.PutUint64(raw[at:], milanGenoaTCB(0x04, 0x00, 0x1E, 0xE1))
			_, err := checkSEVSNPPolicy(parseRaw(t, raw), SEVSNPPolicy{}, "sev-snp")
			denied(t, err, "TCB floor: "+name+" TCB snp 0x1e below 0x1f", "the report shows no fix for AMD-SB-3059 (")
		}
	})
	t.Run("every bulletin that prints the floor's version is named", func(t *testing.T) {
		r := milanAtFloor()
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x1D, 0xE1)
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{AcceptWithout: []string{"AMD-SB-3059"}}, "sev-snp")
		denied(t, err, "snp 0x1d below 0x1e (AMD bulletins read "+sevBulletinsReadOn+" for Milan: snp 0x1e AMD-SB-3037, AMD-SB-3038, AMD-SB-3054)")
	})
	t.Run("the operator's floor above the chip", func(t *testing.T) {
		pol, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 0x20}}).Policy()
		require.NoError(t, err)
		_, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
		denied(t, err, "snp 0x1f below 0x20 (sev_snp.tcb_floor)")
	})
	t.Run("what the operator's floor leaves out stays with the bulletins", func(t *testing.T) {
		pol, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{BootLoader: 0x04, SNP: 0x1F}}).Policy()
		require.NoError(t, err)
		d, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, SEVTCBFloor{BootLoader: 0x04, SNP: 0x1F, Microcode: 0xE1}, d.Floor)
		require.Equal(t, "sev_snp.tcb_floor: bootloader 0x4 snp 0x1f; AMD bulletins read "+sevBulletinsReadOn+" for Milan: microcode 0xe1 AMD-SB-3061", d.FloorSource)
		r := milanAtFloor()
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x1F, 0xDE)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "microcode 0xde below 0xe1 (AMD bulletins read")
		r.tcb = milanGenoaTCB(0x03, 0x00, 0x1F, 0xE1)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "bootloader 0x3 below 0x4 (sev_snp.tcb_floor)")
	})
	t.Run("the operator's floor below the bulletins' is refused at configuration unless accepted on the record", func(t *testing.T) {
		for _, below := range []SEVTCBFloor{{BootLoader: 0x02}, {SNP: 0x10}, {SNP: 0x1E}, {Microcode: 0xE0}, {SNP: 0x1F, Microcode: 0xDE}} {
			_, err := (&SEVSNPPolicyConfig{TCBFloor: &below}).Policy()
			require.ErrorContains(t, err, "accept_below_bulletin", "%+v", below)
			require.ErrorContains(t, err, "for Milan (bootloader 0x3 snp 0x1f microcode 0xe1, read ")
		}
		pol, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 0x10}, AcceptBelowBulletin: true}).Policy()
		require.NoError(t, err)
		r := milanAtFloor()
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x12, 0xE1)
		d, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, uint8(0x10), d.Floor.SNP)
		require.True(t, strings.HasPrefix(d.FloorSource, "sev_snp.tcb_floor: snp 0x10; "), d.FloorSource)
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x12, 0xE0)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "microcode 0xe0 below 0xe1")
		// Where the operator's own floor stands below a bulletin's, the bulletin asks nothing.
		pol, err = (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 0x01}, AcceptBelowBulletin: true}).Policy()
		require.NoError(t, err)
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x00, 0xE1)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "snp 0x0 below 0x1 (sev_snp.tcb_floor)")
		require.NotContains(t, err.Error(), "the report shows no fix")
	})
	t.Run("a floor pinned for the machine stands beside the bulletins', and not in their place", func(t *testing.T) {
		// The Milan of the record is at boot loader 4, SNP 0x1f, microcode 0xe1.
		at := SEVSNPPolicy{AlsoAbove: &SEVTCBFloor{BootLoader: 0x04, SNP: 0x1F, Microcode: 0xE1}}
		d, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), at, "sev-snp")
		require.NoError(t, err)
		// The record has the whole floor the machine was held to, and says what
		// of it is the pin's: the boot loader alone, for on the rest it asks
		// for no more than the bulletins do.
		const bulletins = "AMD bulletins read " + sevBulletinsReadOn + " for Milan: bootloader 0x3 AMD-SB-3002; snp 0x1f AMD-SB-3059; microcode 0xe1 AMD-SB-3061"
		require.Equal(t, SEVTCBFloor{BootLoader: 0x04, SNP: 0x1F, Microcode: 0xE1}, d.Floor)
		require.Equal(t, "pinned for this machine: bootloader 0x4; "+bulletins, d.FloorSource)
		// A pin that raises nothing changes nothing on the record.
		d, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), SEVSNPPolicy{AlsoAbove: &SEVTCBFloor{BootLoader: 0x03, SNP: 0x1E}}, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, SEVTCBFloor{BootLoader: 0x03, SNP: 0x1F, Microcode: 0xE1}, d.Floor)
		require.Equal(t, bulletins, d.FloorSource)
		// And a refusal has it too: what the machine was to be at, and is not.
		d, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), SEVSNPPolicy{AlsoAbove: &SEVTCBFloor{TEE: 0x01, Microcode: 0xE2}}, "sev-snp")
		denied(t, err, "TCB floor pinned for this machine: reported TCB")
		require.Equal(t, SEVTCBFloor{BootLoader: 0x03, TEE: 0x01, SNP: 0x1F, Microcode: 0xE2}, d.Floor)
		require.Equal(t, "pinned for this machine: tee 0x1 microcode 0xe2; "+bulletins, d.FloorSource)
		for name, above := range map[string]SEVTCBFloor{
			"boot loader": {BootLoader: 0x05},
			"snp":         {SNP: 0x20},
			"microcode":   {Microcode: 0xE2},
		} {
			_, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), SEVSNPPolicy{AlsoAbove: &above}, "sev-snp")
			denied(t, err, "TCB floor pinned for this machine: reported TCB")
			require.NotContains(t, err.Error(), "AMD-SB", name)
		}
		// A pinned floor that says nothing of SNP leaves the bulletins' on it.
		r := milanAtFloor()
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x1A, 0xE1)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{AlsoAbove: &SEVTCBFloor{BootLoader: 0x04}}, "sev-snp")
		denied(t, err, "TCB floor: reported TCB snp 0x1a below 0x1f", "AMD-SB-3059")
		// And beside the operator's own floor: both are held.
		pol, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 0x1F, Microcode: 0xE1}}).Policy()
		require.NoError(t, err)
		pol.AlsoAbove = &SEVTCBFloor{BootLoader: 0x05}
		_, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
		denied(t, err, "TCB floor pinned for this machine: reported TCB bootloader 0x4 below 0x5")
		pol.AlsoAbove = &SEVTCBFloor{BootLoader: 0x04}
		d, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, "pinned for this machine: bootloader 0x4; sev_snp.tcb_floor: snp 0x1f microcode 0xe1; AMD bulletins read "+sevBulletinsReadOn+" for Milan: bootloader 0x3 AMD-SB-3002", d.FloorSource, "the pin, the operator's own on the two components it names, and the bulletins' on the third")
		// The launch TCB is held to it as the reported one is.
		r = milanAtFloor()
		r.launchTCB = milanGenoaTCB(0x03, 0x00, 0x1F, 0xE1)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{AlsoAbove: &SEVTCBFloor{BootLoader: 0x04}}, "sev-snp")
		denied(t, err, "TCB floor pinned for this machine: launch TCB bootloader 0x3 below 0x4")
	})
	t.Run("a chip the table does not know is refused until the operator names a whole floor", func(t *testing.T) {
		r := milanAtFloor()
		r.model = 0x12
		half := func(f SEVTCBFloor) SEVSNPPolicy {
			pol, err := (&SEVSNPPolicyConfig{TCBFloor: &f, AcceptBelowBulletin: true}).Policy()
			require.NoError(t, err)
			return pol
		}
		byVariant, err := (&SEVSNPPolicyConfig{TCBFloorByVariant: map[string]SEVTCBFloor{"Milan": {SNP: 0x1F, Microcode: 0xE1}}}).Policy()
		require.NoError(t, err)
		for name, pol := range map[string]SEVSNPPolicy{
			"none":                  {},
			"microcode alone":       half(SEVTCBFloor{Microcode: 0xE1}),
			"SNP alone":             half(SEVTCBFloor{SNP: 0x1F}),
			"neither of the two":    half(SEVTCBFloor{BootLoader: 0x04, TEE: 0x01}),
			"both, for a neighbour": byVariant,
		} {
			d, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
			denied(t, err, "no TCB floor is on record", "model 0x12", "only under a sev_snp.tcb_floor that names its snp and its microcode")
			require.Nil(t, d.Bulletins, name)
		}
		pol, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 0x1F, Microcode: 0xE1}}).Policy()
		require.NoError(t, err)
		d, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, "sev_snp.tcb_floor: snp 0x1f microcode 0xe1", d.FloorSource)
		require.Nil(t, d.Bulletins, "no bulletin names the chip, so none is said to be shown or not")
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x1E, 0xE1)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "snp 0x1e below 0x1f (sev_snp.tcb_floor)")
	})
	t.Run("a report that does not name its chip is refused, whatever the policy", func(t *testing.T) {
		// A report of version 2 has no CPUID: the bytes are reserved, and zero.
		// The platform behind this one is a Milan of 2021.
		old := milanAtFloor()
		old.fam, old.model, old.step = 0, 0, 0
		old.tcb, old.mitVector, old.platformInfo = milanGenoaTCB(0x02, 0x00, 0x05, 0xE1), 0, 0x01
		whole, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 0x05, Microcode: 0xE1}, AcceptBelowBulletin: true}).Policy()
		require.NoError(t, err)
		one, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{Microcode: 0xE1}}).Policy()
		require.NoError(t, err)
		for name, r := range map[string]sevRawReport{"an old platform": old, "a platform at the floors": milanAtFloor()} {
			for _, version := range []uint32{0, 1, 2} {
				raw := r.bytes()
				binary.LittleEndian.PutUint32(raw[sevOffVersion:], version)
				for _, pol := range []SEVSNPPolicy{{}, one, whole} {
					d, err := checkSEVSNPPolicy(parseRaw(t, raw), pol, "sev-snp")
					denied(t, err, fmt.Sprintf("the report (version %d) does not say which chip it is of", version))
					require.Nil(t, d.Bulletins, name)
				}
			}
		}
		for _, version := range []uint32{3, 4, 5, 6} {
			raw := milanAtFloor().bytes()
			binary.LittleEndian.PutUint32(raw[sevOffVersion:], version)
			_, err := checkSEVSNPPolicy(parseRaw(t, raw), SEVSNPPolicy{}, "sev-snp")
			require.NoError(t, err, "version %d names it", version)
		}
	})
	t.Run("a floor that names nothing is refused at configuration", func(t *testing.T) {
		for _, empty := range []string{`{"tcb_floor":{}}`, `{"tcb_floor":{"snp":0}}`, `{"tcb_floor":{"snp":0,"microcode":0},"accept_below_bulletin":true}`,
			`{"tcb_floor_by_variant":{"Milan":{}}}`, `{"tcb_floor":{"snp":31},"tcb_floor_by_variant":{"Milan":{"snp":31},"Turin":{"fmc":0}}}`} {
			_, err := policyOf(t, empty)
			require.ErrorContains(t, err, "names no component of the firmware", empty)
		}
	})
	t.Run("a refusal under the operator's own floor names every bulletin", func(t *testing.T) {
		all := "the report shows no fix for AMD-SB-3011, AMD-SB-3015, AMD-SB-3016, AMD-SB-3019, AMD-SB-3020, AMD-SB-3023, AMD-SB-3027, AMD-SB-3029, AMD-SB-3037, AMD-SB-3038, AMD-SB-3054, AMD-SB-3059, AMD-SB-3061"
		r := milanAtFloor()
		r.tcb, r.mitVector = milanGenoaTCB(0x04, 0x00, 0x16, 0xD5), 0
		byDefault, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, all+" (sev_snp.accept_without")
		require.Equal(t, all, "the report shows no fix for "+strings.Join(byDefault.Bulletins.NotShown, ", "))
		for own, at := range map[string]string{
			`{"tcb_floor":{"snp":32}}`:                               "snp 0x16 below 0x20 (sev_snp.tcb_floor)",
			`{"tcb_floor":{"snp":31}}`:                               "snp 0x16 below 0x1f (sev_snp.tcb_floor)",
			`{"tcb_floor_by_variant":{"Milan":{"snp":31}}}`:          "snp 0x16 below 0x1f (sev_snp.tcb_floor_by_variant)",
			`{"tcb_floor":{"snp":31,"microcode":225}}`:               "snp 0x16 below 0x1f (sev_snp.tcb_floor)",
			`{"tcb_floor":{"bootloader":4,"microcode":225}}`:         "snp 0x16 below 0x1f (AMD bulletins read ",
			`{"tcb_floor":{"bootloader":5,"microcode":225}}`:         "bootloader 0x4 below 0x5 (sev_snp.tcb_floor)",
			`{"tcb_floor_by_variant":{"Genoa":{"snp":31}}}`:          "snp 0x16 below 0x1f (AMD bulletins read ",
			`{"tcb_floor":{"snp":31},"accept_without":null}`:         "snp 0x16 below 0x1f (sev_snp.tcb_floor)",
			`{"tcb_floor":{"snp":31},"require_smt_disallowed":true}`: "snp 0x16 below 0x1f (sev_snp.tcb_floor)",
		} {
			pol, err := policyOf(t, own)
			require.NoError(t, err, own)
			_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
			denied(t, err, at, all)
			// The way out by a bulletin's name is told where a bulletin holds the chip, and only there.
			require.Equal(t, strings.Contains(at, "AMD"), strings.Contains(err.Error(), "accept_without names the bulletins"), "%s: %s", own, err)
		}
		// Under a floor below the bulletins', on the record, what stands above it is not asked for.
		pol, err := policyOf(t, `{"tcb_floor":{"snp":27},"accept_below_bulletin":true}`)
		require.NoError(t, err)
		r = milanAtFloor()
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x1A, 0xE1)
		d, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "snp 0x1a below 0x1b (sev_snp.tcb_floor); the report shows no fix for AMD-SB-3016, AMD-SB-3020, AMD-SB-3023")
		require.NotContains(t, err.Error(), "AMD-SB-3059")
		require.Contains(t, d.Bulletins.NotShown, "AMD-SB-3059", "and is on the record all the same")
		// A chip that has every fix, and is below the operator's own floor, lacks none.
		pol, err = policyOf(t, `{"tcb_floor":{"microcode":226}}`)
		require.NoError(t, err)
		_, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
		denied(t, err, "microcode 0xe1 below 0xe2 (sev_snp.tcb_floor)")
		require.NotContains(t, err.Error(), "the report shows no fix")
	})
	t.Run("a refusal under a floor pinned for the machine names them too", func(t *testing.T) {
		r := milanAtFloor()
		r.mitVector = 0xeeb
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{AlsoAbove: &SEVTCBFloor{Microcode: 0xE2}}, "sev-snp")
		denied(t, err, "TCB floor pinned for this machine: reported TCB microcode 0xe1 below 0xe2; the report shows no fix for AMD-SB-3059")
		require.NotContains(t, err.Error(), "accept_without")
	})
}

// policyOf is the policy a configuration file's sev_snp gives.
func policyOf(t *testing.T, sevSNP string) (SEVSNPPolicy, error) {
	t.Helper()
	var c SEVSNPPolicyConfig
	require.NoError(t, json.Unmarshal([]byte(sevSNP), &c), sevSNP)
	return c.Policy()
}

// AMD counts the microcode and the SNP firmware of each line apart: Genoa's
// 0x5c is after its 0x5b, and long before Milan's 0xe1. A floor for the chips
// of one variant raises that line alone.
func TestSEVSNPPolicy_AFloorOfOneVariant(t *testing.T) {
	genoa := func(ucode uint8) sevRawReport {
		at := SEVSNPPolicy{}.demandOn(sevChipOf(0x19, 0x11, 0x01)).at(sevChipOf(0x19, 0x11, 0x01))
		at.tcb = milanGenoaTCB(0x0B, 0x00, 0x1E, ucode)
		return at
	}
	const bulletins = "AMD bulletins read " + sevBulletinsReadOn + " for "

	// For every chip the number is below Milan's floor, and is refused with the way to say it.
	_, err := policyOf(t, `{"tcb_floor":{"microcode":92}}`)
	require.ErrorContains(t, err, "sev_snp.tcb_floor is below the bulletins' floor for Milan (bootloader 0x3 snp 0x1f microcode 0xe1, read "+sevBulletinsReadOn+"): put a floor that is for one chip in tcb_floor_by_variant, or set accept_below_bulletin")

	pol, err := policyOf(t, `{"tcb_floor_by_variant":{"Genoa":{"microcode":92}}}`)
	require.NoError(t, err)
	_, err = checkSEVSNPPolicy(parseRaw(t, genoa(0x5B).bytes()), SEVSNPPolicy{}, "sev-snp")
	require.NoError(t, err)
	_, err = checkSEVSNPPolicy(parseRaw(t, genoa(0x5B).bytes()), pol, "sev-snp")
	denied(t, err, "reported TCB microcode 0x5b below 0x5c (sev_snp.tcb_floor_by_variant)")
	d, err := checkSEVSNPPolicy(parseRaw(t, genoa(0x5C).bytes()), pol, "sev-snp")
	require.NoError(t, err)
	require.Equal(t, "Genoa", d.Variant)
	require.Equal(t, SEVTCBFloor{SNP: 0x1E, Microcode: 0x5C}, d.Floor)
	require.Equal(t, "sev_snp.tcb_floor_by_variant: microcode 0x5c; "+bulletins+"Genoa: snp 0x1e AMD-SB-3059", d.FloorSource)
	// Milan stays where the bulletins hold it.
	d, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
	require.NoError(t, err)
	require.Equal(t, SEVTCBFloor{BootLoader: 0x03, SNP: 0x1F, Microcode: 0xE1}, d.Floor)
	milan := milanAtFloor()
	milan.tcb = milanGenoaTCB(0x04, 0x00, 0x1F, 0xE0)
	_, err = checkSEVSNPPolicy(parseRaw(t, milan.bytes()), pol, "sev-snp")
	denied(t, err, "microcode 0xe0 below 0xe1 (AMD bulletins read ")

	// It stands before the floor on every chip, on what it names, and leaves the rest to it.
	pol, err = policyOf(t, `{"tcb_floor":{"bootloader":4,"snp":31},"tcb_floor_by_variant":{"Milan":{"snp":32}}}`)
	require.NoError(t, err)
	milan.tcb = milanGenoaTCB(0x04, 0x00, 0x20, 0xE1)
	d, err = checkSEVSNPPolicy(parseRaw(t, milan.bytes()), pol, "sev-snp")
	require.NoError(t, err)
	require.Equal(t, SEVTCBFloor{BootLoader: 0x04, SNP: 0x20, Microcode: 0xE1}, d.Floor)
	require.Equal(t, "sev_snp.tcb_floor: bootloader 0x4; sev_snp.tcb_floor_by_variant: snp 0x20; "+bulletins+"Milan: microcode 0xe1 AMD-SB-3061", d.FloorSource)
	_, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
	denied(t, err, "snp 0x1f below 0x20 (sev_snp.tcb_floor_by_variant)")
	milan.tcb = milanGenoaTCB(0x03, 0x00, 0x20, 0xE1)
	_, err = checkSEVSNPPolicy(parseRaw(t, milan.bytes()), pol, "sev-snp")
	denied(t, err, "bootloader 0x3 below 0x4 (sev_snp.tcb_floor)")

	// Below the bulletins only on the record, as the other is; and there it lowers its own line alone.
	_, err = policyOf(t, `{"tcb_floor_by_variant":{"Genoa":{"microcode":90}}}`)
	require.ErrorContains(t, err, `sev_snp.tcb_floor_by_variant["Genoa"] is below the bulletins' floor for Genoa (snp 0x1e microcode 0x5b, read `+sevBulletinsReadOn+`); set accept_below_bulletin`)
	pol, err = policyOf(t, `{"tcb_floor_by_variant":{"Genoa":{"microcode":90}},"accept_below_bulletin":true}`)
	require.NoError(t, err)
	d, err = checkSEVSNPPolicy(parseRaw(t, genoa(0x5A).bytes()), pol, "sev-snp")
	require.NoError(t, err)
	require.Equal(t, []string{"AMD-SB-3061"}, slices.DeleteFunc(d.Bulletins.NotShown, func(id string) bool { return id == sevIOMMUBulletin }))
	milan.tcb = milanGenoaTCB(0x04, 0x00, 0x1F, 0x5A)
	_, err = checkSEVSNPPolicy(parseRaw(t, milan.bytes()), pol, "sev-snp")
	denied(t, err, "microcode 0x5a below 0xe1 (AMD bulletins read ")

	// A floor lowered for every chip is not lowered where its variant's own stands at the bulletins'.
	pol, err = policyOf(t, `{"tcb_floor":{"microcode":92},"tcb_floor_by_variant":{"Milan":{"microcode":225},"Milan-X":{"microcode":78},"Turin":{"microcode":118},"Turin Dense":{"microcode":103}},"accept_below_bulletin":true}`)
	require.NoError(t, err)
	milan.tcb = milanGenoaTCB(0x04, 0x00, 0x1F, 0xE0)
	_, err = checkSEVSNPPolicy(parseRaw(t, milan.bytes()), pol, "sev-snp")
	denied(t, err, "microcode 0xe0 below 0xe1 (sev_snp.tcb_floor_by_variant)")

	// A variant is named as the table does.
	for _, wrong := range []string{"", "genoa", "Bergamo", "Naples"} {
		_, err := policyOf(t, fmt.Sprintf(`{"tcb_floor_by_variant":{"Milan":{"snp":31},%q:{"snp":31}}}`, wrong))
		require.ErrorContains(t, err, fmt.Sprintf("sev_snp.tcb_floor_by_variant: %q is no chip of the table read %s, which has Milan, Milan-X, Genoa, Genoa-X, Bergamo/Siena, Turin, Turin Dense", wrong, sevBulletinsReadOn))
	}

	// identity prints it, and what each chip is held to under it.
	s := pol.Summary()
	require.Equal(t, pol.TCBFloorByVariant, s.OperatorFloorByVariant)
	require.Contains(t, s.Floors["Milan"], "microcode 0xe1,")
	require.Contains(t, s.Floors["Genoa"], "microcode 0x5c,")
	raw, err := json.Marshal(s)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"operator_floor_by_variant":{"Milan":{"microcode":225}`)
	raw, err = json.Marshal(SEVSNPPolicy{}.Summary())
	require.NoError(t, err)
	require.NotContains(t, string(raw), "operator_floor")
}

func TestSEVSNPPolicy_PlatformGuestAndMachine(t *testing.T) {
	t.Run("alias check incomplete", func(t *testing.T) {
		r := milanAtFloor()
		r.platformInfo = 0x05
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "ALIAS_CHECK_COMPLETE", "the report shows no fix for AMD-SB-3015 (")
		no, yes := false, true
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{RequireAliasCheckComplete: &no}, "sev-snp")
		require.NoError(t, err)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{RequireAliasCheckComplete: &yes}, "sev-snp")
		denied(t, err, "ALIAS_CHECK_COMPLETE", "the report shows no fix for AMD-SB-3015 (")
		r.platformInfo = 0x01
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{RequireAliasCheckComplete: &no}, "sev-snp")
		denied(t, err, "ECC_EN is not set")
		// No bulletin asks a Turin for it; an operator may.
		turin := turinAtFloor()
		_, err = checkSEVSNPPolicy(parseRaw(t, turin.bytes()), SEVSNPPolicy{RequireAliasCheckComplete: &yes}, "sev-snp")
		denied(t, err, "ALIAS_CHECK_COMPLETE")
		turin.platformInfo |= sevPlatformAliasCheckComplete
		_, err = checkSEVSNPPolicy(parseRaw(t, turin.bytes()), SEVSNPPolicy{RequireAliasCheckComplete: &yes}, "sev-snp")
		require.NoError(t, err)
	})
	t.Run("memory without ECC", func(t *testing.T) {
		r := milanAtFloor()
		r.platformInfo = 0x21
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "PLATFORM_INFO: ECC_EN is not set", "the report shows no fix for AMD-SB-3064 (")
		d, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{AcceptWithout: []string{"AMD-SB-3064"}}, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, []string{"AMD-SB-3064"}, d.Bulletins.AcceptedWithout)
	})
	t.Run("mitigation vector without a bulletin's bit", func(t *testing.T) {
		r := milanAtFloor()
		r.mitVector = 0xfe9
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "CURRENT_MIT_VECTOR 0xfe9 lacks bit(s) 0x2", "the report shows no fix for AMD-SB-3020 (")
		no := false
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{RequireMitigationBits: &no}, "sev-snp")
		require.NoError(t, err)
	})
	t.Run("a guest launched before its platform had the fix", func(t *testing.T) {
		r := milanAtFloor()
		r.launchLacks = 0x100
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "LAUNCH_MIT_VECTOR 0xeeb lacks bit(s) 0x100", "the report shows no fix for AMD-SB-3059 (")
	})
	t.Run("the fix of the IOMMU's writes only when required", func(t *testing.T) {
		want := SEVSNPPolicy{RequireIOMMUWriteSafe: true}
		r := milanAtFloor()
		d, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, []string{"AMD-SB-3016"}, d.Bulletins.NotShown, "on the record all the same")
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), want, "sev-snp")
		denied(t, err, "CURRENT_MIT_VECTOR 0xfeb lacks bit(s) 0x4", "the report shows no fix for AMD-SB-3016 (")
		// The bulletin's bit of the vector shows it, as EC2's reports do …
		r.mitVector = 0xfef
		d, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), want, "sev-snp")
		require.NoError(t, err)
		require.Empty(t, d.Bulletins.NotShown)
		// … and a chip whose hardware has the fix says so in PLATFORM_INFO.
		r = milanAtFloor()
		r.platformInfo |= sevPlatformIOMMUWriteSafe
		d, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), want, "sev-snp")
		require.NoError(t, err)
		require.Empty(t, d.Bulletins.NotShown)
		require.Equal(t, "0xfeb", d.MitigationVector.Current, "the record says what the report does")
		// On a line the bulletin does not name, the hardware's word is the one there is.
		turin := turinAtFloor()
		_, err = checkSEVSNPPolicy(parseRaw(t, turin.bytes()), want, "sev-snp")
		denied(t, err, "PLATFORM_INFO: IOMMU_WRITE_SAFE is not set")
		turin.platformInfo |= sevPlatformIOMMUWriteSafe
		_, err = checkSEVSNPPolicy(parseRaw(t, turin.bytes()), want, "sev-snp")
		require.NoError(t, err)
		_, err = (&SEVSNPPolicyConfig{RequireIOMMUWriteSafe: true, AcceptWithout: []string{"AMD-SB-3016"}}).Policy()
		require.ErrorContains(t, err, "one of the two")
	})
	t.Run("SMT disallowed only when required", func(t *testing.T) {
		_, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), SEVSNPPolicy{RequireSMTDisallowed: true}, "sev-snp")
		denied(t, err, "allows SMT", "AMD-SB-3027")
		r := milanAtFloor()
		r.policy = 0x20000
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{RequireSMTDisallowed: true}, "sev-snp")
		require.NoError(t, err)
	})
	t.Run("a migration agent is refused by default", func(t *testing.T) {
		r := milanAtFloor()
		r.policy = 0x30000 | sevPolicyMigrateMA
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "MIGRATE_MA")
		no := false
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{RequireMigrateMADisallowed: &no}, "sev-snp")
		require.NoError(t, err)
	})
	t.Run("PAGE_SWAP_DISABLE only when required", func(t *testing.T) {
		r := milanAtFloor()
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{RequirePageSwapDisable: true}, "sev-snp")
		denied(t, err, "PAGE_SWAP_DISABLE")
		r.policy |= sevPolicyPageSwapDisable
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{RequirePageSwapDisable: true}, "sev-snp")
		require.NoError(t, err)
	})
	t.Run("the machine: a chip the policy names, and one it does not", func(t *testing.T) {
		mine := strings.Repeat("11", 64)
		other := strings.Repeat("22", 64)
		pol, err := (&SEVSNPPolicyConfig{ChipIDs: []string{other}}).Policy()
		require.NoError(t, err)
		_, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
		denied(t, err, "CHIP_ID 1111111111111111… is not one the policy names")
		pol, err = (&SEVSNPPolicyConfig{ChipIDs: []string{other, mine}}).Policy()
		require.NoError(t, err)
		_, err = checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
		require.NoError(t, err)
		for _, none := range []string{"abcd", mine + "1", mine + "zz", ""} {
			_, err = (&SEVSNPPolicyConfig{ChipIDs: []string{other, none}}).Policy()
			require.ErrorContains(t, err, "sev_snp.chip_ids[1]: want 64 bytes of hex", none)
		}
	})
}

// A switch set to what it is when it is left out takes nothing away from what
// the bulletins ask for.
func TestSEVSNPPolicy_ASwitchThatIsSetAsksForNoLess(t *testing.T) {
	t.Parallel()
	yes := true
	set := SEVSNPPolicy{RequireMitigationBits: &yes, RequireAliasCheckComplete: &yes}
	for i := range sevChips {
		c := &sevChips[i]
		want := SEVSNPPolicy{}.demandOn(c)
		require.NotZero(t, want.platform&sevPlatformECCEn, c.Variant)
		want.platform |= sevPlatformAliasCheckComplete // which the bulletins ask of some of the chips
		require.Equal(t, want, set.demandOn(c), c.Variant)
	}
}

// turinAtFloor is a report of a Turin at the floors; no record has a genuine
// one.
func turinAtFloor() sevRawReport {
	return sevRawReport{fam: 0x1A, model: 0x02, step: 0x01, policy: 0x20000, platformInfo: 0x04,
		tcb: turinTCB(0x01, 0x02, 0x03, 0x08, 0x76), mitVector: 0x7fff, chip: 0x33}
}

func TestSEVSNPPolicy_TurinLayout(t *testing.T) {
	r := turinAtFloor()
	d, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
	require.NoError(t, err)
	require.Equal(t, "Turin", d.Product)
	require.Equal(t, SEVTCB{FMC: 1, BootLoader: 2, TEE: 3, SNP: 8, Microcode: 0x76}, d.TCB.Current)
	require.Equal(t, "fmc 0x1 bootloader 0x2 tee 0x3 snp 0x8 microcode 0x76", d.TCB.Current.String())
	require.Equal(t, "bootloader 0x3 tee 0x0 snp 0x1f microcode 0xe1", SEVTCB{BootLoader: 3, SNP: 0x1F, Microcode: 0xE1}.String(), "no other line has an FMC")
	r.tcb = turinTCB(0x01, 0x02, 0x03, 0x07, 0x76)
	_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
	denied(t, err, "snp 0x7 below 0x8")
}

// What the record says of a report is what stands in it, each field its own, at the place
// that AMD's table gives it (56860, "ATTESTATION_REPORT Structure") and under the names that
// whoever reads the record knows; and each bit of the guest's policy and of the platform's
// word under one name.
func TestSEVSNPReportDetail_IsTheReport(t *testing.T) {
	raw := milanAtFloor().bytes()
	put := func(off int, v uint64) { binary.LittleEndian.PutUint64(raw[off:], v) }
	binary.LittleEndian.PutUint32(raw[0x004:], 7)
	binary.LittleEndian.PutUint32(raw[0x048:], uint32(sevSigningKeyVLEK)<<2)
	put(0x008, 0x0137)
	put(0x040, 0)
	put(0x038, milanGenoaTCB(1, 2, 3, 4))
	put(0x180, milanGenoaTCB(5, 6, 7, 8))
	put(0x1E0, milanGenoaTCB(9, 10, 11, 12))
	put(0x1F0, milanGenoaTCB(13, 14, 15, 16))
	put(0x1F8, 0xA)
	put(0x200, 0xB)
	copy(raw[0x1E8:], []byte{3, 58, 1})
	copy(raw[0x1EC:], []byte{2, 57, 4})
	for i := range 32 {
		raw[0x140+i] = byte(i)
	}
	said := func() string {
		text, err := json.Marshal(sevSNPReportDetail(parseRaw(t, raw)))
		require.NoError(t, err)
		return string(text)
	}
	policy := `"guest_policy":{"raw_hex":"%#x","abi_major":1,"abi_minor":55,"smt":false,"migrate_ma":false,"debug":false,"single_socket":false,` +
		`"cxl_allow":false,"mem_aes_256_xts":false,"rapl_dis":false,"ciphertext_hiding":false,"page_swap_disable":false}`
	platform := `"platform_info":{"raw_hex":"%#x","smt_en":false,"tsme_en":false,"ecc_en":false,"rapl_dis":false,` +
		`"ciphertext_hiding_en":false,"alias_check_complete":false,"iommu_write_safe":false,"tio_en":false}`
	require.JSONEq(t, `{"version":5,"guest_svn":7,"product":"Milan","variant":"Milan","cpuid":{"family":25,"model":1,"stepping":1},`+
		fmt.Sprintf(policy, 0x137)+`,`+fmt.Sprintf(platform, 0)+`,
		"tcb":{"current":{"bootloader":1,"tee":2,"snp":3,"microcode":4},"reported":{"bootloader":5,"tee":6,"snp":7,"microcode":8},
			"committed":{"bootloader":9,"tee":10,"snp":11,"microcode":12},"launch":{"bootloader":13,"tee":14,"snp":15,"microcode":16}},
		"firmware":{"current":"1.58.3","committed":"4.57.2"},"mitigation_vector":{"launch_hex":"0xa","current_hex":"0xb"},
		"chip_id_hex":"`+strings.Repeat("11", 64)+`","reported_tcb_raw":578431077140399621,"signing_key":"vlek",
		"report_id_hex":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","floor":{},"floor_source":""}`, said())

	names := func(bit int, off int, was uint64, of, word string) {
		t.Helper()
		put(off, was|1<<bit)
		require.Contains(t, said(), strings.Replace(fmt.Sprintf(of, was|1<<bit), `"`+word+`":false`, `"`+word+`":true`, 1), "bit %d is %s", bit, word)
		put(off, was)
	}
	for bit, word := range map[int]string{16: "smt", 18: "migrate_ma", 19: "debug", 20: "single_socket", 21: "cxl_allow", 22: "mem_aes_256_xts", 23: "rapl_dis",
		24: "ciphertext_hiding", 25: "page_swap_disable"} {
		names(bit, 0x008, 0x137, policy, word)
	}
	for bit, word := range []string{"smt_en", "tsme_en", "ecc_en", "rapl_dis", "ciphertext_hiding_en", "alias_check_complete", "iommu_write_safe", "tio_en"} {
		names(bit, 0x040, 0, platform, word)
	}

	// A report of an earlier version has other bytes where a later one names its
	// chip, and what is no whole report is told of nothing.
	binary.LittleEndian.PutUint32(raw[0x000:], sevReportNamesChip-1)
	early := sevSNPReportDetail(parseRaw(t, raw))
	require.Zero(t, early.CPUID)
	require.Empty(t, early.Variant)
	require.Equal(t, &SEVSNPReportDetail{}, sevSNPReportDetail(&sevSNPReport{Raw: raw[:sevReportLen-1]}))
}

func TestSEVSNPPolicy_SummaryNamesTheFloorsAndTheDate(t *testing.T) {
	s := SEVSNPPolicy{}.Summary()
	require.Equal(t, sevBulletinsReadOn, s.BulletinsReadOn)
	keys := make([]string, 0, len(s.Floors))
	for k := range s.Floors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	require.Equal(t, []string{"Bergamo/Siena", "Genoa", "Genoa-X", "Milan", "Milan-X", "Turin", "Turin Dense"}, keys)
	require.Equal(t, "bootloader 0x3 snp 0x1f microcode 0xe1, mitigation vector bits 0xfea, alias check, ECC", s.Floors["Milan"])
	require.Equal(t, "snp 0x8 microcode 0x67, mitigation vector bits 0x7fff, ECC", s.Floors["Turin Dense"])

	// What the policy accepts a chip without, and the operator's own floor, are in it.
	pol, err := (&SEVSNPPolicyConfig{AcceptWithout: azureIsWithout, TCBFloor: &SEVTCBFloor{BootLoader: 0x04, Microcode: 0xE2}, RequireIOMMUWriteSafe: true}).Policy()
	require.NoError(t, err)
	s = pol.Summary()
	require.Equal(t, azureIsWithout, s.AcceptWithout)
	require.Equal(t, "bootloader 0x4 snp 0x1b microcode 0xe2, mitigation vector bits 0x7, alias check, ECC", s.Floors["Genoa"])
	require.Equal(t, "bootloader 0x4 snp 0x6 microcode 0xe2, mitigation vector bits 0x237, ECC, IOMMU write safe", s.Floors["Turin"])

	// A chip that is asked for nothing has nothing said of it.
	var every []string
	for i := range sevBulletins {
		every = append(every, sevBulletins[i].ID)
	}
	require.Empty(t, SEVSNPPolicy{AcceptWithout: every}.Summary().Floors["Milan"])
	yes := true
	require.Equal(t, "alias check", SEVSNPPolicy{AcceptWithout: every, RequireAliasCheckComplete: &yes}.Summary().Floors["Milan"])
}

// stampSEVReportAtFloors makes a synthetic report pass the default policy
// of ADR 0033 the way a genuine one does: the chip named by CPUID, the
// four TCBs, the mitigation vectors and PLATFORM_INFO at what the bulletins
// print for it. The fields a test set before (measurement, nonce, chip id,
// policy, version) are kept.
func stampSEVReportAtFloors(raw []byte, fam, model, step byte) {
	raw[sevOffCPUIDFam], raw[sevOffCPUIDFam+1], raw[sevOffCPUIDFam+2] = fam, model, step
	chip := sevChipOf(fam, model, step)
	if chip == nil {
		panic(fmt.Sprintf("stampSEVReportAtFloors: no bulletin names %#x/%#x/%#x", fam, model, step))
	}
	at := SEVSNPPolicy{}.demandOn(chip)
	tcb := milanGenoaTCB(0x04, 0x00, at.floor.SNP, at.floor.Microcode)
	if fam == 0x1A {
		tcb = turinTCB(0x01, 0x04, 0x00, at.floor.SNP, at.floor.Microcode)
	}
	for _, off := range []int{sevOffCurrentTCB, sevOffReportedTCB, sevOffCommittedTCB, sevOffLaunchTCB} {
		binary.LittleEndian.PutUint64(raw[off:], tcb)
	}
	binary.LittleEndian.PutUint64(raw[sevOffPlatformInfo:], binary.LittleEndian.Uint64(raw[sevOffPlatformInfo:])|at.platform)
	binary.LittleEndian.PutUint64(raw[sevOffLaunchMitVec:], at.bits)
	binary.LittleEndian.PutUint64(raw[sevOffCurrentMitVec:], at.bits)
}

// sevRawMilanAtFloors is a whole report at the Milan floors, for fakes
// that return a parsed struct without the chip's bytes.
func sevRawMilanAtFloors() []byte { return milanAtFloor().bytes() }
