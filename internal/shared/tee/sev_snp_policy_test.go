// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"encoding/binary"
	"fmt"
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
		denied(t, err, "snp 0x1f below 0x20 (tee.peer.sev_snp.tcb_floor)")
	})
	t.Run("what the operator's floor leaves out stays with the bulletins", func(t *testing.T) {
		pol, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{BootLoader: 0x04, SNP: 0x1F}}).Policy()
		require.NoError(t, err)
		d, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, SEVTCBFloor{BootLoader: 0x04, SNP: 0x1F, Microcode: 0xE1}, d.Floor)
		require.Equal(t, "tee.peer.sev_snp.tcb_floor; AMD bulletins read "+sevBulletinsReadOn+" for Milan: microcode 0xe1 AMD-SB-3061", d.FloorSource)
		r := milanAtFloor()
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x1F, 0xDE)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "microcode 0xde below 0xe1 (AMD bulletins read")
		r.tcb = milanGenoaTCB(0x03, 0x00, 0x1F, 0xE1)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "bootloader 0x3 below 0x4 (tee.peer.sev_snp.tcb_floor)")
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
		require.True(t, strings.HasPrefix(d.FloorSource, "tee.peer.sev_snp.tcb_floor; "), d.FloorSource)
		r.tcb = milanGenoaTCB(0x04, 0x00, 0x12, 0xE0)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		denied(t, err, "microcode 0xe0 below 0xe1")
	})
	t.Run("a floor pinned for the machine stands beside the bulletins', and not in their place", func(t *testing.T) {
		// The Milan of the record is at boot loader 4, SNP 0x1f, microcode 0xe1.
		at := SEVSNPPolicy{AlsoAbove: &SEVTCBFloor{BootLoader: 0x04, SNP: 0x1F, Microcode: 0xE1}}
		d, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), at, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, SEVTCBFloor{BootLoader: 0x03, SNP: 0x1F, Microcode: 0xE1}, d.Floor, "the floor on the record is still the bulletins'")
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
		require.Equal(t, "tee.peer.sev_snp.tcb_floor; AMD bulletins read "+sevBulletinsReadOn+" for Milan: bootloader 0x3 AMD-SB-3002", d.FloorSource, "the operator's own floor names both components the bulletins do")
		// The launch TCB is held to it as the reported one is.
		r = milanAtFloor()
		r.launchTCB = milanGenoaTCB(0x03, 0x00, 0x1F, 0xE1)
		_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{AlsoAbove: &SEVTCBFloor{BootLoader: 0x04}}, "sev-snp")
		denied(t, err, "TCB floor pinned for this machine: launch TCB bootloader 0x3 below 0x4")
	})
	t.Run("a chip the table does not know is refused until the operator names a floor", func(t *testing.T) {
		r := milanAtFloor()
		r.model = 0x12
		_, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
		denied(t, err, "no TCB floor is on record", "model 0x12", "tee.peer.sev_snp.tcb_floor")
		pol, err := (&SEVSNPPolicyConfig{TCBFloor: &SEVTCBFloor{SNP: 0x1F, Microcode: 0xE1}}).Policy()
		require.NoError(t, err)
		d, err := checkSEVSNPPolicy(parseRaw(t, r.bytes()), pol, "sev-snp")
		require.NoError(t, err)
		require.Equal(t, "tee.peer.sev_snp.tcb_floor", d.FloorSource)
		require.Nil(t, d.Bulletins, "no bulletin names the chip, so none is said to be shown or not")
	})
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
		_, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), SEVSNPPolicy{RequirePageSwapDisable: true}, "sev-snp")
		denied(t, err, "PAGE_SWAP_DISABLE")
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
		_, err = (&SEVSNPPolicyConfig{ChipIDs: []string{"abcd"}}).Policy()
		require.Error(t, err)
	})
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
	r.tcb = turinTCB(0x01, 0x02, 0x03, 0x07, 0x76)
	_, err = checkSEVSNPPolicy(parseRaw(t, r.bytes()), SEVSNPPolicy{}, "sev-snp")
	denied(t, err, "snp 0x7 below 0x8")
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
