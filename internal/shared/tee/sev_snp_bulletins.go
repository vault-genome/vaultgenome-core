// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

// AMD's security bulletins, as far as an attestation report shows whether
// its platform is past them (ADR 0033). A bulletin prints, for each product
// line it names, what a guest can read once the fix is in: the security
// versions of the firmware, the bits of the mitigation vector, a bit of
// PLATFORM_INFO; and for each chip the microcode. The table keeps them
// bulletin by bulletin. What a chip is held to is the largest version and
// every bit of the ones in force (SEVSNPPolicy.demandOn), so that a policy
// that accepts a chip without one bulletin still holds it to all the others.

// sevBulletinsReadOn is the day the table was read from AMD's bulletins. The
// table is a copy of docs/compliance/sev-snp-tcb-floors.md, which says what
// each bulletin closes; refresh both together.
const sevBulletinsReadOn = "2026-12-25"

// sevChip is a chip SEV-SNP runs on. AMD names it by its CPUID signature
// (Fn0000_0001_EAX), and a report by the family, the model and the stepping
// in that signature.
type sevChip struct {
	Variant   string
	Product   string // the product line AMD KDS serves the chip's certificate under
	Signature uint32
}

// sevChips are the chips the bulletins name.
var sevChips = []sevChip{
	{Variant: "Milan", Product: "Milan", Signature: 0x00A00F11},
	{Variant: "Milan-X", Product: "Milan", Signature: 0x00A00F12},
	{Variant: "Genoa", Product: "Genoa", Signature: 0x00A10F11},
	{Variant: "Genoa-X", Product: "Genoa", Signature: 0x00A10F12},
	{Variant: "Bergamo/Siena", Product: "Genoa", Signature: 0x00AA0F02},
	{Variant: "Turin", Product: "Turin", Signature: 0x00B00F21},
	{Variant: "Turin Dense", Product: "Turin", Signature: 0x00B10F10},
}

// cpuid is the family, the model and the stepping the signature spells: the
// extended family is added to the base one, and the extended model stands
// above the base one.
func (c sevChip) cpuid() (family, model, stepping uint8) {
	s := c.Signature
	return uint8(s>>8&0xF) + uint8(s>>20&0xFF), uint8(s>>16&0xF)<<4 | uint8(s>>4&0xF), uint8(s & 0xF)
}

// sevChipOf is the chip a report's CPUID names, nil for one no bulletin does.
func sevChipOf(family, model, stepping uint8) *sevChip {
	for i := range sevChips {
		if f, m, s := sevChips[i].cpuid(); f == family && m == model && s == stepping {
			return &sevChips[i]
		}
	}
	return nil
}

// sevPatch is a microcode patch level as the bulletins print it. AMD numbers
// a patch by the chip it is for: 0x0A0011E1 is the patch 0xE1 of the chip
// 00A00F11, and that 0xE1 is the TCB[MICROCODE] a report shows.
type sevPatch uint32

func (p sevPatch) chip() *sevChip {
	return sevChipOf(0xF+uint8(p>>24), uint8(p>>16&0xF0)|uint8(p>>12&0xF), uint8(p>>8&0xF))
}

func (p sevPatch) level() uint8 { return uint8(p) }

// sevLine is what a bulletin prints for a product line. A zero field is a
// value it does not print.
type sevLine struct {
	BootLoader uint8  // TCB[BOOT_LOADER], at least
	SNP        uint8  // TCB[SNP], at least
	Bits       uint64 // set in the mitigation vectors
	Platform   uint64 // set in PLATFORM_INFO
	Hardware   uint64 // the bit of PLATFORM_INFO a chip sets in the place of Bits, its hardware having the fix
}

// sevBulletin is one bulletin as it was read.
type sevBulletin struct {
	ID        string
	Revised   string             // the date of its last revision
	Lines     map[string]sevLine // by product line; a line it prints no value for is not there
	Microcode []sevPatch         // each names its chip
}

// sevIOMMUBulletin is the bulletin of the IOMMU's writes. Its bits are asked
// for on the operator's request alone (SEVSNPPolicy.RequireIOMMUWriteSafe),
// and recorded always.
const sevIOMMUBulletin = "AMD-SB-3016"

// sevMitBits is a mitigation vector with the bits set.
func sevMitBits(bits ...uint) uint64 {
	var v uint64
	for _, b := range bits {
		v |= 1 << b
	}
	return v
}

// sevBulletins is every bulletin that prints a value a report shows, in the
// order of their numbers. The numbers of the vector's bits are a product
// line's own.
var sevBulletins = []sevBulletin{
	{ID: "AMD-SB-3002", Revised: "2023-11-14", Lines: map[string]sevLine{"Milan": {BootLoader: 0x03, SNP: 0x0B}, "Genoa": {SNP: 0x0C}},
		Microcode: []sevPatch{0x0A0011A9, 0x0A00122F, 0x0A101108}},
	{ID: "AMD-SB-3003", Revised: "2024-08-13", Lines: map[string]sevLine{"Milan": {SNP: 0x15}, "Genoa": {SNP: 0x13}}},
	{ID: "AMD-SB-3005", Revised: "2023-11-14", Lines: map[string]sevLine{"Milan": {SNP: 0x14}},
		Microcode: []sevPatch{0x0A0011D1, 0x0A001234}},
	{ID: "AMD-SB-3007", Revised: "2024-02-13", Lines: map[string]sevLine{"Milan": {SNP: 0x14}, "Genoa": {SNP: 0x12}}},
	{ID: "AMD-SB-3009", Revised: "2025-02-11", Lines: map[string]sevLine{"Genoa": {SNP: 0x15}}},
	{ID: "AMD-SB-3011", Revised: "2024-11-07", Lines: map[string]sevLine{"Milan": {SNP: 0x17}, "Genoa": {SNP: 0x16}}},
	{ID: "AMD-SB-3014", Revised: "2026-02-27", Lines: map[string]sevLine{"Genoa": {SNP: 0x18}}},
	{ID: "AMD-SB-3015", Revised: "2024-12-10", Lines: map[string]sevLine{
		"Milan": {SNP: 0x17, Platform: sevPlatformAliasCheckComplete},
		"Genoa": {SNP: 0x16, Platform: sevPlatformAliasCheckComplete}}},
	{ID: sevIOMMUBulletin, Revised: "2026-04-14", Lines: map[string]sevLine{
		"Milan": {SNP: 0x1B, Bits: sevMitBits(2), Hardware: sevPlatformIOMMUWriteSafe},
		"Genoa": {SNP: 0x1B, Bits: sevMitBits(2), Hardware: sevPlatformIOMMUWriteSafe}}},
	{ID: "AMD-SB-3019", Revised: "2025-06-10", Lines: map[string]sevLine{"Milan": {SNP: 0x18}, "Genoa": {SNP: 0x17}},
		Microcode: []sevPatch{0x0A0011DB, 0x0A001244, 0x0A101154, 0x0A10124F, 0x0AA00219, 0x0B002147, 0x0B101047}},
	{ID: "AMD-SB-3020", Revised: "2026-02-23", Lines: map[string]sevLine{
		"Milan": {SNP: 0x1B, Bits: sevMitBits(1)}, "Genoa": {SNP: 0x1B, Bits: sevMitBits(1)}, "Turin": {SNP: 0x04, Bits: sevMitBits(0)}},
		Microcode: []sevPatch{0x0A0011DE, 0x0A001245, 0x0A101156, 0x0A101251, 0x0AA0021B, 0x0B002150, 0x0B10104D}},
	{ID: "AMD-SB-3023", Revised: "2026-04-14", Lines: map[string]sevLine{
		"Milan": {SNP: 0x1B}, "Genoa": {SNP: 0x1B, Bits: sevMitBits(0)}, "Turin": {SNP: 0x04, Bits: sevMitBits(1, 2, 4, 5)}},
		Microcode: []sevPatch{0x0A0011DE, 0x0A001247, 0x0A101156, 0x0A101251, 0x0AA0021B, 0x0B002151, 0x0B10104E}},
	{ID: "AMD-SB-3027", Revised: "2026-02-27",
		Microcode: []sevPatch{0x0A0011DE, 0x0A001247, 0x0A101156, 0x0A101251, 0x0AA0021B, 0x0B002151, 0x0B10104E}},
	{ID: "AMD-SB-3029", Revised: "2025-12-03",
		Microcode: []sevPatch{0x0A0011DB, 0x0A001244, 0x0A101154, 0x0A10124F, 0x0AA00219, 0x0B00211E, 0x0B101028}},
	{ID: "AMD-SB-3037", Revised: "2026-11-10", Lines: map[string]sevLine{
		"Milan": {SNP: 0x1E, Bits: sevMitBits(3, 7)}, "Genoa": {SNP: 0x1D, Bits: sevMitBits(3, 5)}, "Turin": {SNP: 0x06, Bits: sevMitBits(3, 6, 7, 8, 10, 11)}}},
	{ID: "AMD-SB-3038", Revised: "2026-11-10", Lines: map[string]sevLine{
		"Milan": {SNP: 0x1E, Bits: sevMitBits(5, 9, 10, 11)}, "Genoa": {SNP: 0x1D, Bits: sevMitBits(4, 7, 8, 9)}, "Turin": {SNP: 0x07, Bits: sevMitBits(13, 14)}}},
	{ID: "AMD-SB-3054", Revised: "2026-11-10", Lines: map[string]sevLine{"Milan": {SNP: 0x1E, Bits: sevMitBits(6)}, "Turin": {SNP: 0x06, Bits: sevMitBits(9)}}},
	{ID: "AMD-SB-3055", Revised: "2026-11-10", Microcode: []sevPatch{0x0B002175, 0x0B101066}},
	{ID: "AMD-SB-3058", Revised: "2026-11-10", Lines: map[string]sevLine{"Turin": {SNP: 0x05}}},
	{ID: "AMD-SB-3059", Revised: "2026-11-10", Lines: map[string]sevLine{
		"Milan": {SNP: 0x1F, Bits: sevMitBits(8)}, "Genoa": {SNP: 0x1E, Bits: sevMitBits(6)}, "Turin": {SNP: 0x08, Bits: sevMitBits(12)}}},
	{ID: "AMD-SB-3061", Revised: "2026-11-10",
		Microcode: []sevPatch{0x0A0011E1, 0x0A00124E, 0x0A10115B, 0x0A10125B, 0x0AA0021F, 0x0B002176, 0x0B101067}},
	{ID: "AMD-SB-3064", Revised: "2026-11-10", Lines: map[string]sevLine{
		"Milan": {Platform: sevPlatformECCEn}, "Genoa": {Platform: sevPlatformECCEn}, "Turin": {Platform: sevPlatformECCEn}}},
	{ID: "AMD-SB-7039", Revised: "2025-11-11", Lines: map[string]sevLine{"Milan": {SNP: 0x11}}},
	{ID: "AMD-SB-7073", Revised: "2026-11-10", Lines: map[string]sevLine{"Turin": {SNP: 0x06}}},
}

// sevBulletinKnown reports whether the table has a bulletin of that ID.
func sevBulletinKnown(id string) bool {
	for i := range sevBulletins {
		if sevBulletins[i].ID == id {
			return true
		}
	}
	return false
}

// sevVariants names the chips the table lists, in its order.
func sevVariants() []string {
	names := make([]string, len(sevChips))
	for i := range sevChips {
		names[i] = sevChips[i].Variant
	}
	return names
}

// sevFix is what a report shows once its platform is past a bulletin, or past
// several: each version at the floor or above it, every bit set.
type sevFix struct {
	floor    SEVTCBFloor
	bits     uint64 // of the mitigation vectors
	platform uint64 // of PLATFORM_INFO
}

// on is what a report from c shows once its platform is past the bulletin;
// the zero value where the bulletin prints nothing for c.
func (b *sevBulletin) on(c *sevChip) sevFix {
	l := b.Lines[c.Product]
	f := sevFix{floor: SEVTCBFloor{BootLoader: l.BootLoader, SNP: l.SNP}, bits: l.Bits, platform: l.Platform}
	for _, p := range b.Microcode {
		if p.chip() == c {
			f.floor.Microcode = p.level()
		}
	}
	return f
}

// sevReading is what a report says of its platform, for the bulletins: the
// four TCBs, the two mitigation vectors and PLATFORM_INFO.
type sevReading struct {
	tcbs            []sevNamedTCB
	current, launch uint64 // the mitigation vectors
	platform        uint64
}

type sevNamedTCB struct {
	name string
	tcb  SEVTCB
}

// shows reports whether the reading shows the whole of f: the versions in
// each of the four TCBs, the bits in both vectors — a guest launched before
// its platform had the fix ran without it.
func (r *sevReading) shows(f sevFix) bool {
	for _, t := range r.tcbs {
		if _, why := f.floor.below(t.tcb); why != "" {
			return false
		}
	}
	return f.bits&^(r.current&r.launch) == 0 && f.platform&^r.platform == 0
}
