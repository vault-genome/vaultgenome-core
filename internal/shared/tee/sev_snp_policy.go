// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

// The attack record in the verifier's policy (ADR 0033): what a SEV-SNP
// attestation report says about the platform beyond the launch
// measurement — the four TCB versions, the platform's word, the guest's
// policy, the mitigation vector, the chip — and the floors the operator's
// policy holds it to. What a verifier asks for when the operator sets nothing
// is what AMD's security bulletins print for the chip, as they were read
// (sev_snp_bulletins.go), and a report from a chip the table does not know is
// refused until the operator names a floor of its SNP firmware and its
// microcode.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
)

// Offsets in ATTESTATION_REPORT (AMD 56860 Rev. 1.59, Table "ATTESTATION_REPORT
// Structure") beyond those gcp_sev_snp_verify.go reads.
const (
	sevOffVersion        = 0x000 // u32
	sevOffGuestSVN       = 0x004 // u32
	sevOffReportID       = 0x140 // 32 bytes: the firmware's identity for this guest, this boot
	sevOffCurrentTCB     = 0x038 // u64
	sevOffPlatformInfo   = 0x040 // u64
	sevOffCommittedTCB   = 0x1E0 // u64
	sevOffCurrentBuild   = 0x1E8 // u8 build, u8 minor, u8 major
	sevOffCommittedBuild = 0x1EC // u8 build, u8 minor, u8 major
	sevOffLaunchTCB      = 0x1F0 // u64
	sevOffLaunchMitVec   = 0x1F8 // u64
	sevOffCurrentMitVec  = 0x200 // u64
)

// Guest policy bits (Table 12) beside sevPolicyDebug.
const (
	sevPolicySMT              = 1 << 16
	sevPolicyMigrateMA        = 1 << 18
	sevPolicySingleSocket     = 1 << 20
	sevPolicyCXLAllow         = 1 << 21
	sevPolicyMemAES256XTS     = 1 << 22
	sevPolicyRAPLDis          = 1 << 23
	sevPolicyCiphertextHiding = 1 << 24
	sevPolicyPageSwapDisable  = 1 << 25
)

// PLATFORM_INFO bits (Table 28).
const (
	sevPlatformSMTEn              = 1 << 0
	sevPlatformTSMEEn             = 1 << 1
	sevPlatformECCEn              = 1 << 2
	sevPlatformRAPLDis            = 1 << 3
	sevPlatformCiphertextHidingEn = 1 << 4
	sevPlatformAliasCheckComplete = 1 << 5
	sevPlatformIOMMUWriteSafe     = 1 << 6
	sevPlatformTIOEn              = 1 << 7
)

// SEVTCB is one TCB_VERSION, decomposed for the chip's product line
// (Table 5 for Milan and Genoa, Table 4 for Turin). A component the
// product does not have (FMC outside Turin) is zero.
type SEVTCB struct {
	FMC        uint8 `json:"fmc,omitempty"`
	BootLoader uint8 `json:"bootloader"`
	TEE        uint8 `json:"tee"`
	SNP        uint8 `json:"snp"`
	Microcode  uint8 `json:"microcode"`
}

func (t SEVTCB) String() string {
	fmc := ""
	if t.FMC != 0 {
		fmc = fmt.Sprintf("fmc %#x ", t.FMC)
	}
	return fmc + fmt.Sprintf("bootloader %#x tee %#x snp %#x microcode %#x", t.BootLoader, t.TEE, t.SNP, t.Microcode)
}

// sevTCBFromRaw decomposes a TCB_VERSION for the product line.
func sevTCBFromRaw(v uint64, turin bool) SEVTCB {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	if turin {
		return SEVTCB{FMC: b[0], BootLoader: b[1], TEE: b[2], SNP: b[3], Microcode: b[7]}
	}
	return SEVTCB{BootLoader: b[0], TEE: b[1], SNP: b[6], Microcode: b[7]}
}

// SEVTCBFloor is a floor on a TCB's components; a zero component is no
// floor on it.
type SEVTCBFloor struct {
	FMC        uint8 `json:"fmc,omitempty"`
	BootLoader uint8 `json:"bootloader,omitempty"`
	TEE        uint8 `json:"tee,omitempty"`
	SNP        uint8 `json:"snp,omitempty"`
	Microcode  uint8 `json:"microcode,omitempty"`
}

// sevPart is one component of a floor, by the name the configuration gives it.
type sevPart struct {
	name string
	at   *uint8
}

func (f *SEVTCBFloor) parts() [5]sevPart {
	return [...]sevPart{{"fmc", &f.FMC}, {"bootloader", &f.BootLoader}, {"tee", &f.TEE}, {"snp", &f.SNP}, {"microcode", &f.Microcode}}
}

// String names the components the floor is on.
func (f SEVTCBFloor) String() string {
	var on []string
	for _, c := range f.parts() {
		if *c.at != 0 {
			on = append(on, fmt.Sprintf("%s %#x", c.name, *c.at))
		}
	}
	return strings.Join(on, " ")
}

// below is the first component of t under the floor, and how far; "" for a
// TCB that is under it in none.
func (f SEVTCBFloor) below(t SEVTCB) (component, why string) {
	is := SEVTCBFloor(t)
	parts := is.parts()
	for i, c := range f.parts() {
		if *parts[i].at < *c.at {
			return c.name, fmt.Sprintf("%s %#x below %#x", c.name, *parts[i].at, *c.at)
		}
	}
	return "", ""
}

// under is the first component f is on that lies below the one of g; "" if
// none does.
func (f SEVTCBFloor) under(g SEVTCBFloor) string {
	parts := g.parts()
	for i, c := range f.parts() {
		if *c.at != 0 && *c.at < *parts[i].at {
			return c.name
		}
	}
	return ""
}

// SEVSNPPolicy is what the operator holds a SEV-SNP report to beyond the
// measurement, the DEBUG bit and the VMPL. The zero value is the default
// policy: everything AMD's bulletins print for the chip — the versions of the
// firmware and the microcode, the mitigation vector's bits, the alias check,
// ECC memory —, no migration agent; any chip; SMT, the fix of the IOMMU's
// writes and PAGE_SWAP_DISABLE not required.
type SEVSNPPolicy struct {
	// AcceptWithout names the bulletins a chip is accepted without, by ID:
	// what they print is not asked for, and what every other one prints is.
	AcceptWithout []string
	// TCBFloor is the operator's own floor, on every chip: a component it
	// names is held to it in the place of the bulletins' version, and one it
	// leaves out stays held to theirs. A floor below them is refused at
	// construction unless AcceptBelowBulletin says the operator knows. It is
	// all that a chip the table does not list is held to, and such a chip is
	// refused unless it names both the SNP firmware and the microcode.
	TCBFloor *SEVTCBFloor
	// TCBFloorByVariant is TCBFloor for the chips of one variant ("Genoa", as
	// the records print it), and stands before it on what it names. AMD counts
	// the versions of each line apart, so the number that raises one line's
	// floor lies below another's.
	TCBFloorByVariant   map[string]SEVTCBFloor
	AcceptBelowBulletin bool
	// RequireAliasCheckComplete: nil follows the bulletin table (true for
	// the Milan and Genoa families).
	RequireAliasCheckComplete *bool
	// RequireIOMMUWriteSafe asks for the fix of the IOMMU's writes
	// (AMD-SB-3016, CVE-2023-20585): PLATFORM_INFO's IOMMU_WRITE_SAFE on a
	// chip whose hardware has it, the bulletin's bit of the mitigation vector
	// on the lines it names. Half of that fix is the host's operating
	// system's, and a cloud may have it in place while its reports do not
	// show it: the record always says whether they do.
	RequireIOMMUWriteSafe bool
	// RequireSMTDisallowed requires the guest policy's SMT bit clear. The
	// microcode floor (AMD-SB-3027) is the other mitigation of StackWarp;
	// with it in force the default does not require SMT off.
	RequireSMTDisallowed bool
	// RequireMigrateMADisallowed: nil is true — a guest with a migration
	// agent can be moved by the host.
	RequireMigrateMADisallowed *bool
	RequirePageSwapDisable     bool
	// RequireMitigationBits: nil is true — the mitigation vectors must
	// carry the bits the bulletins name for the chip.
	RequireMitigationBits *bool
	// ChipIDs, when set, are the only chips accepted (ADR 0033: which
	// machine); empty accepts any chip the rest of the policy admits.
	ChipIDs [][64]byte
	// AlsoAbove is a floor held beside the one above — the operator's own
	// or the bulletins' —, and never in its place: what a policy pins for
	// one machine (VerifierSpec.PinnedTo). A report under either is refused.
	AlsoAbove *SEVTCBFloor
}

// SEVSNPPolicyConfig is SEVSNPPolicy as the daemons' configuration files
// carry it (tee.peer.sev_snp; a verifier_registry entry's sev_snp).
type SEVSNPPolicyConfig struct {
	// AcceptWithout are the bulletins a chip is accepted without, as
	// "AMD-SB-3059": a refusal names the ones a report lacks.
	AcceptWithout []string     `json:"accept_without,omitempty"`
	TCBFloor      *SEVTCBFloor `json:"tcb_floor,omitempty"`
	// TCBFloorByVariant is keyed by the variants `identity` and the records
	// name: {"Genoa": {"microcode": 92}}.
	TCBFloorByVariant          map[string]SEVTCBFloor `json:"tcb_floor_by_variant,omitempty"`
	AcceptBelowBulletin        bool                   `json:"accept_below_bulletin,omitempty"`
	RequireAliasCheckComplete  *bool                  `json:"require_alias_check_complete,omitempty"`
	RequireIOMMUWriteSafe      bool                   `json:"require_iommu_write_safe,omitempty"`
	RequireSMTDisallowed       bool                   `json:"require_smt_disallowed,omitempty"`
	RequireMigrateMADisallowed *bool                  `json:"require_migrate_ma_disallowed,omitempty"`
	RequirePageSwapDisable     bool                   `json:"require_page_swap_disable,omitempty"`
	RequireMitigationBits      *bool                  `json:"require_mitigation_bits,omitempty"`
	// ChipIDs are 64-byte CHIP_IDs in hex, as `identity` and the records print them.
	ChipIDs []string `json:"chip_ids,omitempty"`
}

// UnmarshalJSON refuses a name the policy does not have, and one given twice,
// whoever reads the file around it and however loosely: a setting passed over
// leaves a chip to the default in its place.
func (c *SEVSNPPolicyConfig) UnmarshalJSON(raw []byte) error {
	type fields SEVSNPPolicyConfig
	if err := safejson.Strict(raw, (*fields)(c)); err != nil {
		return fmt.Errorf("sev_snp: %w", err)
	}
	return nil
}

// Policy converts the configuration; a nil receiver is the default policy.
func (c *SEVSNPPolicyConfig) Policy() (SEVSNPPolicy, error) {
	if c == nil {
		return SEVSNPPolicy{}, nil
	}
	refuse := func(why string) (SEVSNPPolicy, error) { return SEVSNPPolicy{}, errors.New("sev_snp." + why) }
	p := SEVSNPPolicy{
		AcceptWithout:              c.AcceptWithout,
		TCBFloor:                   c.TCBFloor,
		TCBFloorByVariant:          c.TCBFloorByVariant,
		AcceptBelowBulletin:        c.AcceptBelowBulletin,
		RequireAliasCheckComplete:  c.RequireAliasCheckComplete,
		RequireIOMMUWriteSafe:      c.RequireIOMMUWriteSafe,
		RequireSMTDisallowed:       c.RequireSMTDisallowed,
		RequireMigrateMADisallowed: c.RequireMigrateMADisallowed,
		RequirePageSwapDisable:     c.RequirePageSwapDisable,
		RequireMitigationBits:      c.RequireMitigationBits,
	}
	for i, h := range c.ChipIDs {
		raw, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(raw) != 64 {
			return refuse(fmt.Sprintf("chip_ids[%d]: want 64 bytes of hex (a CHIP_ID as identity prints it)", i))
		}
		var id [64]byte
		copy(id[:], raw)
		p.ChipIDs = append(p.ChipIDs, id)
	}
	for i, id := range p.AcceptWithout {
		if !sevBulletinKnown(id) {
			return refuse(fmt.Sprintf("accept_without[%d]: %q is no bulletin of the table read %s (docs/compliance/sev-snp-tcb-floors.md); a refusal names the ones a chip lacks",
				i, id, sevBulletinsReadOn))
		}
		if p.RequireIOMMUWriteSafe && id == sevIOMMUBulletin {
			return refuse(fmt.Sprintf("accept_without names %s, and require_iommu_write_safe asks for its fix: one of the two", id))
		}
	}
	if p.TCBFloor != nil && *p.TCBFloor == (SEVTCBFloor{}) {
		return refuse("tcb_floor names no component of the firmware; leave it out for the bulletins' floors")
	}
	for _, variant := range slices.Sorted(maps.Keys(p.TCBFloorByVariant)) {
		if known := sevVariants(); !slices.Contains(known, variant) {
			return refuse(fmt.Sprintf("tcb_floor_by_variant: %q is no chip of the table read %s, which has %s", variant, sevBulletinsReadOn, strings.Join(known, ", ")))
		}
		if p.TCBFloorByVariant[variant] == (SEVTCBFloor{}) {
			return refuse(fmt.Sprintf("tcb_floor_by_variant[%q] names no component of the firmware; leave it out for the bulletins' floor", variant))
		}
	}
	if !p.AcceptBelowBulletin {
		printed := p
		printed.TCBFloor, printed.TCBFloorByVariant = nil, nil
		for i := range sevChips {
			chip := &sevChips[i]
			at := printed.demandOn(chip).floor
			own, from := p.own(chip)
			switch below := own.under(at); {
			case below == "":
			case from[below] == sevOperatorFloor:
				return refuse(fmt.Sprintf("tcb_floor is below the bulletins' floor for %s (%s, read %s): put a floor that is for one chip in tcb_floor_by_variant, or set accept_below_bulletin to run below the bulletins', on the record",
					chip.Variant, at, sevBulletinsReadOn))
			default:
				return refuse(fmt.Sprintf("tcb_floor_by_variant[%q] is below the bulletins' floor for %s (%s, read %s); set accept_below_bulletin to run below it, on the record",
					chip.Variant, chip.Variant, at, sevBulletinsReadOn))
			}
		}
	}
	return p, nil
}

// own is the operator's own floor on a chip of c (nil for one the table does
// not list), and by component the field it stands in: the floor for the
// chip's variant where that names the component, the one on every chip where
// it does not.
func (p SEVSNPPolicy) own(c *sevChip) (SEVTCBFloor, map[string]string) {
	var floor SEVTCBFloor
	from := map[string]string{}
	put := func(f SEVTCBFloor, field string) {
		on := f.parts()
		for i, c := range floor.parts() {
			if *on[i].at != 0 {
				*c.at, from[c.name] = *on[i].at, field
			}
		}
	}
	if p.TCBFloor != nil {
		put(*p.TCBFloor, sevOperatorFloor)
	}
	if c != nil {
		put(p.TCBFloorByVariant[c.Variant], sevOperatorFloorByVariant)
	}
	return floor, from
}

// sevDemand is what a policy asks of the reports of one chip: the fixes of
// the bulletins in one, and the operator's own floor.
type sevDemand struct {
	sevFix
	// printed names, by component, the version the bulletins print and the
	// ones that print it: "snp 0x1f AMD-SB-3059". The floor on a component
	// that is not in it is the operator's own, and own names its field.
	printed, own map[string]string
	bulletin     string // whose they are: "AMD bulletins read 2026-12-25 for Milan"
}

// raise holds the demand to the versions a bulletin prints as well.
func (d *sevDemand) raise(to SEVTCBFloor, id string) {
	by := to.parts()
	for i, c := range d.floor.parts() {
		switch v := *by[i].at; {
		case v > *c.at:
			*c.at, d.printed[c.name] = v, fmt.Sprintf("%s %#x %s", c.name, v, id)
		case v != 0 && v == *c.at:
			d.printed[c.name] += ", " + id
		}
	}
}

// What a floor of the operator's own is called on record: the one on every
// chip, and the one on the chips of a variant. The names are the settings',
// wherever they stand: in a daemon's tee.peer, in an entry of the registry, in
// the pin of a console's pass.
const (
	sevOperatorFloor          = "sev_snp.tcb_floor"
	sevOperatorFloorByVariant = "sev_snp.tcb_floor_by_variant"
)

// source says where the floor on a component came from.
func (d sevDemand) source(component string) string {
	if by, ok := d.printed[component]; ok {
		return d.bulletin + ": " + by
	}
	return d.own[component]
}

// sources says where the whole floor came from, for the record, and what it
// is on each component: the operator's own first, then the bulletins.
func (d sevDemand) sources() string {
	var from, printed []string
	parts := d.floor.parts()
	for _, c := range parts {
		if by, ok := d.printed[c.name]; ok {
			printed = append(printed, by)
		}
	}
	for _, field := range []string{sevOperatorFloor, sevOperatorFloorByVariant} {
		var on []string
		for _, c := range parts {
			if d.own[c.name] == field {
				on = append(on, fmt.Sprintf("%s %#x", c.name, *c.at))
			}
		}
		if len(on) != 0 {
			from = append(from, field+": "+strings.Join(on, " "))
		}
	}
	if len(printed) != 0 {
		from = append(from, d.bulletin+": "+strings.Join(printed, "; "))
	}
	return strings.Join(from, "; ")
}

// held is the whole floor a report of one machine is held to, and where it
// came from, for the record: the demand's, and over it the floor pinned for
// that machine (SEVSNPPolicy.AlsoAbove) on what it raises.
func (d sevDemand) held(pin *SEVTCBFloor) (SEVTCBFloor, string) {
	floor, from := d.floor, d.sources()
	if pin == nil {
		return floor, from
	}
	var raised SEVTCBFloor
	by, on := pin.parts(), raised.parts()
	for i, c := range floor.parts() {
		if *by[i].at > *c.at {
			*c.at, *on[i].at = *by[i].at, *by[i].at
		}
	}
	if raised == (SEVTCBFloor{}) {
		return floor, from
	}
	return floor, "pinned for this machine: " + raised.String() + "; " + from
}

func (d sevDemand) String() string {
	var parts []string
	if on := d.floor.String(); on != "" {
		parts = append(parts, on)
	}
	if d.bits != 0 {
		parts = append(parts, fmt.Sprintf("mitigation vector bits %#x", d.bits))
	}
	for _, w := range sevPlatformWords {
		if d.platform&w.bit != 0 {
			parts = append(parts, w.short)
		}
	}
	return strings.Join(parts, ", ")
}

// sevPlatformWords are the bits of PLATFORM_INFO a policy may ask for: the
// name in short, and what a report without the bit is refused with.
var sevPlatformWords = []struct {
	bit            uint64
	short, missing string
}{
	{sevPlatformAliasCheckComplete, "alias check", "ALIAS_CHECK_COMPLETE is not set — the platform has not confirmed the memory-aliasing mitigation (AMD-SB-3015)"},
	{sevPlatformECCEn, "ECC", "ECC_EN is not set — the platform runs without ECC memory, on which Rowhammer reaches the table that keeps guests apart (AMD-SB-3064)"},
	{sevPlatformIOMMUWriteSafe, "IOMMU write safe", "IOMMU_WRITE_SAFE is not set (CVE-2023-20585) and the policy requires it"},
}

// asks is what of a bulletin the policy asks a report of c for: nothing of
// one it accepts a chip without; no version where own, the operator's own
// floor on c, stands below it in its place; the bits and the alias check as
// the policy's switches say.
func (p SEVSNPPolicy) asks(b *sevBulletin, c *sevChip, own SEVTCBFloor) sevFix {
	if slices.Contains(p.AcceptWithout, b.ID) {
		return sevFix{}
	}
	f := b.on(c)
	on := own.parts()
	for i, c := range f.floor.parts() {
		if *on[i].at != 0 && *on[i].at < *c.at {
			*c.at = 0
		}
	}
	bits := p.RequireMitigationBits == nil || *p.RequireMitigationBits
	if b.ID == sevIOMMUBulletin {
		bits = p.RequireIOMMUWriteSafe
	}
	if !bits {
		f.bits = 0
	}
	if p.RequireAliasCheckComplete != nil && !*p.RequireAliasCheckComplete {
		f.platform &^= sevPlatformAliasCheckComplete
	}
	return f
}

// demandOn is what the policy asks of a report of c (nil for a chip no
// bulletin names): of the bulletins, the largest version of each component
// and every bit; and the operator's own floor on the components it names.
func (p SEVSNPPolicy) demandOn(c *sevChip) sevDemand {
	own, from := p.own(c)
	d := sevDemand{printed: map[string]string{}, own: from}
	iommu := p.RequireIOMMUWriteSafe
	if c != nil {
		d.bulletin = fmt.Sprintf("AMD bulletins read %s for %s", sevBulletinsReadOn, c.Variant)
		for i := range sevBulletins {
			b := &sevBulletins[i]
			f := p.asks(b, c, own)
			d.raise(f.floor, b.ID)
			d.bits |= f.bits
			d.platform |= f.platform
			if b.ID == sevIOMMUBulletin && f.bits != 0 {
				iommu = false // the vector's bit, or the hardware's in its place: sevReadingOf
			}
		}
	}
	on := own.parts()
	for i, c := range d.floor.parts() {
		if *on[i].at != 0 {
			*c.at = *on[i].at
			delete(d.printed, c.name)
		}
	}
	if p.RequireAliasCheckComplete != nil && *p.RequireAliasCheckComplete {
		d.platform |= sevPlatformAliasCheckComplete
	}
	if iommu {
		d.platform |= sevPlatformIOMMUWriteSafe
	}
	return d
}

// SEVSNPPolicySummary is the policy in force, as `identity` prints it.
type SEVSNPPolicySummary struct {
	BulletinsReadOn string `json:"bulletins_read_on"`
	// Floors is what a report of each chip is held to under this policy:
	// variant → "bootloader 0x3 snp 0x1f microcode 0xe1, mitigation vector bits 0xfea, alias check, ECC".
	Floors                     map[string]string      `json:"floors"`
	AcceptWithout              []string               `json:"accept_without,omitempty"`
	OperatorFloor              *SEVTCBFloor           `json:"operator_floor,omitempty"`
	OperatorFloorByVariant     map[string]SEVTCBFloor `json:"operator_floor_by_variant,omitempty"`
	AcceptBelowBulletin        bool                   `json:"accept_below_bulletin,omitempty"`
	RequireSMTDisallowed       bool                   `json:"require_smt_disallowed,omitempty"`
	RequireMigrateMADisallowed *bool                  `json:"require_migrate_ma_disallowed,omitempty"`
	RequirePageSwapDisable     bool                   `json:"require_page_swap_disable,omitempty"`
	ChipIDs                    []string               `json:"chip_ids,omitempty"`
	// CSPIDs are the providers whose VLEK an aws-sev-snp peer's report
	// may be signed by (tee.peer.csp_ids); empty means any VLEK that
	// chains to AMD's root, recorded (ADR 0038).
	CSPIDs []string `json:"csp_ids,omitempty"`
	// MinReportedTCB is the lowest TCB_VERSION, as a number, that the chip may
	// report (min_reported_tcb).
	MinReportedTCB uint64 `json:"min_reported_tcb,omitempty"`
}

// SEVSNPPolicyOf is the policy v holds a SEV-SNP chip to, read from the
// verifier itself: what a file asks for is in force as far as the verifier
// built of it holds it, and no further. False for a verifier of another
// family, and for one that has a Verifier outside appraise the chip.
func SEVSNPPolicyOf(v Verifier) (s SEVSNPPolicySummary, ok bool) {
	of := func(p SEVSNPPolicy, least uint64) (SEVSNPPolicySummary, bool) {
		s := p.Summary()
		s.MinReportedTCB = least
		return s, true
	}
	switch a := v.(type) {
	case *GCPSEVVerifier:
		return of(a.cfg.SEVSNP, a.minReportedTCB)
	case *GCPSEVVTPMVerifier:
		return SEVSNPPolicyOf(a.chip)
	case *AWSSEVSNPVerifier:
		s, ok = SEVSNPPolicyOf(a.chip)
		s.CSPIDs = slices.Sorted(maps.Keys(a.csps))
		return s, ok
	case *AzureSEVSNPVerifier:
		return of(a.snp.policy, a.snp.minTCB)
	case *AzureCGPUVerifier:
		return of(a.snp.policy, a.snp.minTCB)
	default:
		return SEVSNPPolicySummary{}, false
	}
}

// Summary is the policy in force, for identity.
func (p SEVSNPPolicy) Summary() SEVSNPPolicySummary {
	s := SEVSNPPolicySummary{BulletinsReadOn: sevBulletinsReadOn, Floors: map[string]string{}, AcceptWithout: p.AcceptWithout, OperatorFloor: p.TCBFloor, OperatorFloorByVariant: p.TCBFloorByVariant,
		AcceptBelowBulletin: p.AcceptBelowBulletin, RequireSMTDisallowed: p.RequireSMTDisallowed,
		RequireMigrateMADisallowed: p.RequireMigrateMADisallowed, RequirePageSwapDisable: p.RequirePageSwapDisable}
	for i := range sevChips {
		s.Floors[sevChips[i].Variant] = p.demandOn(&sevChips[i]).String()
	}
	for _, id := range p.ChipIDs {
		s.ChipIDs = append(s.ChipIDs, hex.EncodeToString(id[:]))
	}
	return s
}

// SEVSNPReportDetail is what the verifier read from the report beyond the
// measurement, on the record beside the verdict.
type SEVSNPReportDetail struct {
	Version  uint32 `json:"version"`
	GuestSVN uint32 `json:"guest_svn"`
	Product  string `json:"product"`
	Variant  string `json:"variant,omitempty"`
	CPUID    struct {
		Family   uint8 `json:"family"`
		Model    uint8 `json:"model"`
		Stepping uint8 `json:"stepping"`
	} `json:"cpuid"`
	GuestPolicy struct {
		Raw              string `json:"raw_hex"`
		ABIMajor         uint8  `json:"abi_major"`
		ABIMinor         uint8  `json:"abi_minor"`
		SMT              bool   `json:"smt"`
		MigrateMA        bool   `json:"migrate_ma"`
		Debug            bool   `json:"debug"`
		SingleSocket     bool   `json:"single_socket"`
		CXLAllow         bool   `json:"cxl_allow"`
		MemAES256XTS     bool   `json:"mem_aes_256_xts"`
		RAPLDis          bool   `json:"rapl_dis"`
		CiphertextHiding bool   `json:"ciphertext_hiding"`
		PageSwapDisable  bool   `json:"page_swap_disable"`
	} `json:"guest_policy"`
	PlatformInfo struct {
		Raw                string `json:"raw_hex"`
		SMTEn              bool   `json:"smt_en"`
		TSMEEn             bool   `json:"tsme_en"`
		ECCEn              bool   `json:"ecc_en"`
		RAPLDis            bool   `json:"rapl_dis"`
		CiphertextHidingEn bool   `json:"ciphertext_hiding_en"`
		AliasCheckComplete bool   `json:"alias_check_complete"`
		IOMMUWriteSafe     bool   `json:"iommu_write_safe"`
		TIOEn              bool   `json:"tio_en"`
	} `json:"platform_info"`
	TCB struct {
		Current   SEVTCB `json:"current"`
		Reported  SEVTCB `json:"reported"`
		Committed SEVTCB `json:"committed"`
		Launch    SEVTCB `json:"launch"`
	} `json:"tcb"`
	Firmware struct {
		Current   string `json:"current"`
		Committed string `json:"committed"`
	} `json:"firmware"`
	MitigationVector struct {
		Launch  string `json:"launch_hex"`
		Current string `json:"current_hex"`
	} `json:"mitigation_vector"`
	ChipIDHex      string `json:"chip_id_hex"`
	ReportedTCBRaw uint64 `json:"reported_tcb_raw"`
	// SigningKey names the key that signed the report (FLAGS.SIGNING_KEY):
	// vcek for a chip's own key, vlek for the key AMD issues to a cloud
	// provider (aws-sev-snp, ADR 0038), none.
	SigningKey string `json:"signing_key"`
	// ReportIDHex is REPORT_ID: the firmware's identity for this guest
	// for this boot — the only machine-side identity a report signed by a
	// VLEK carries, since its CHIP_ID is zero.
	ReportIDHex string `json:"report_id_hex"`
	// VLEK is what an aws-sev-snp verifier read from the VLEK beside the
	// report: whose it is (CSP_ID), for which product and TCB, until when.
	VLEK *VLEKDetail `json:"vlek,omitempty"`
	// Floor is the TCB floor the report was held to, one pinned for this
	// machine among it, and FloorSource where it came from, component by
	// component.
	Floor       SEVTCBFloor `json:"floor"`
	FloorSource string      `json:"floor_source"`
	// Bulletins is how the report stands to AMD's bulletins, whatever the
	// policy asked for; nil for a chip the table does not list, which was held
	// to no bulletin and has no Variant.
	Bulletins *SEVSNPBulletinsDetail `json:"bulletins,omitempty"`
}

// SEVSNPBulletinsDetail names the bulletins, of the table as it was read on
// a day, whose fix a report does not show; and of those the ones the
// operator's policy accepts a chip without.
type SEVSNPBulletinsDetail struct {
	ReadOn          string   `json:"read_on"`
	NotShown        []string `json:"not_shown"`
	AcceptedWithout []string `json:"accepted_without,omitempty"`
}

// sevSNPReportDetail reads the fields of a report that
// realParseSEVSNPReport leaves in Raw.
func sevSNPReportDetail(r *sevSNPReport) *SEVSNPReportDetail {
	d := &SEVSNPReportDetail{}
	raw := r.Raw
	if len(raw) < sevReportLen {
		return d
	}
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(raw[off : off+4]) }
	u64 := func(off int) uint64 { return binary.LittleEndian.Uint64(raw[off : off+8]) }
	d.Version = u32(sevOffVersion)
	d.GuestSVN = u32(sevOffGuestSVN)
	if d.Version >= sevReportNamesChip {
		d.CPUID.Family, d.CPUID.Model, d.CPUID.Stepping = raw[sevOffCPUIDFam], raw[sevOffCPUIDFam+1], raw[sevOffCPUIDFam+2]
	}
	d.Product = sevProductName(r)
	if chip := sevChipOf(d.CPUID.Family, d.CPUID.Model, d.CPUID.Stepping); chip != nil {
		d.Variant = chip.Variant
	}
	turin := d.CPUID.Family == 0x1A
	pol := r.Policy
	d.GuestPolicy.Raw = fmt.Sprintf("%#x", pol)
	d.GuestPolicy.ABIMajor, d.GuestPolicy.ABIMinor = uint8(pol>>8), uint8(pol)
	d.GuestPolicy.SMT = pol&sevPolicySMT != 0
	d.GuestPolicy.MigrateMA = pol&sevPolicyMigrateMA != 0
	d.GuestPolicy.Debug = pol&sevPolicyDebug != 0
	d.GuestPolicy.SingleSocket = pol&sevPolicySingleSocket != 0
	d.GuestPolicy.CXLAllow = pol&sevPolicyCXLAllow != 0
	d.GuestPolicy.MemAES256XTS = pol&sevPolicyMemAES256XTS != 0
	d.GuestPolicy.RAPLDis = pol&sevPolicyRAPLDis != 0
	d.GuestPolicy.CiphertextHiding = pol&sevPolicyCiphertextHiding != 0
	d.GuestPolicy.PageSwapDisable = pol&sevPolicyPageSwapDisable != 0
	pi := u64(sevOffPlatformInfo)
	d.PlatformInfo.Raw = fmt.Sprintf("%#x", pi)
	d.PlatformInfo.SMTEn = pi&sevPlatformSMTEn != 0
	d.PlatformInfo.TSMEEn = pi&sevPlatformTSMEEn != 0
	d.PlatformInfo.ECCEn = pi&sevPlatformECCEn != 0
	d.PlatformInfo.RAPLDis = pi&sevPlatformRAPLDis != 0
	d.PlatformInfo.CiphertextHidingEn = pi&sevPlatformCiphertextHidingEn != 0
	d.PlatformInfo.AliasCheckComplete = pi&sevPlatformAliasCheckComplete != 0
	d.PlatformInfo.IOMMUWriteSafe = pi&sevPlatformIOMMUWriteSafe != 0
	d.PlatformInfo.TIOEn = pi&sevPlatformTIOEn != 0
	d.TCB.Current = sevTCBFromRaw(u64(sevOffCurrentTCB), turin)
	d.TCB.Reported = sevTCBFromRaw(r.ReportedTCB, turin)
	d.TCB.Committed = sevTCBFromRaw(u64(sevOffCommittedTCB), turin)
	d.TCB.Launch = sevTCBFromRaw(u64(sevOffLaunchTCB), turin)
	d.Firmware.Current = fmt.Sprintf("%d.%d.%d", raw[sevOffCurrentBuild+2], raw[sevOffCurrentBuild+1], raw[sevOffCurrentBuild])
	d.Firmware.Committed = fmt.Sprintf("%d.%d.%d", raw[sevOffCommittedBuild+2], raw[sevOffCommittedBuild+1], raw[sevOffCommittedBuild])
	d.MitigationVector.Launch = fmt.Sprintf("%#x", u64(sevOffLaunchMitVec))
	d.MitigationVector.Current = fmt.Sprintf("%#x", u64(sevOffCurrentMitVec))
	d.ChipIDHex = hex.EncodeToString(r.ChipID[:])
	d.ReportedTCBRaw = r.ReportedTCB
	d.SigningKey = sevSigningKeyName(r.SigningKey)
	d.ReportIDHex = hex.EncodeToString(raw[sevOffReportID : sevOffReportID+32])
	return d
}

// sevReadingOf is what the report says of its platform. A chip whose hardware
// has a bulletin's fix sets a bit of PLATFORM_INFO in the place of the
// vector's (AMD 56860, table 28): it reads here as the vector's.
func sevReadingOf(r *sevSNPReport, d *SEVSNPReportDetail, c *sevChip) *sevReading {
	u64 := func(off int) uint64 { return binary.LittleEndian.Uint64(r.Raw[off : off+8]) }
	at := &sevReading{current: u64(sevOffCurrentMitVec), launch: u64(sevOffLaunchMitVec), platform: u64(sevOffPlatformInfo),
		tcbs: []sevNamedTCB{{"reported", d.TCB.Reported}, {"current", d.TCB.Current}, {"committed", d.TCB.Committed}, {"launch", d.TCB.Launch}}}
	if c != nil {
		for i := range sevBulletins {
			if l := sevBulletins[i].Lines[c.Product]; at.platform&l.Hardware != 0 {
				at.current |= l.Bits
				at.launch |= l.Bits
			}
		}
	}
	return at
}

// against is how a reading of c stands to the bulletins, for the record, and
// lacking the ones the policy asks for and the report does not show: all of
// them at once, so that an operator decides on the whole.
func (p SEVSNPPolicy) against(c *sevChip, at *sevReading) (d *SEVSNPBulletinsDetail, lacking []string) {
	if c == nil {
		return nil, nil
	}
	own, _ := p.own(c)
	d = &SEVSNPBulletinsDetail{ReadOn: sevBulletinsReadOn, NotShown: []string{}}
	for i := range sevBulletins {
		b := &sevBulletins[i]
		if !at.shows(b.on(c)) {
			d.NotShown = append(d.NotShown, b.ID)
			if slices.Contains(p.AcceptWithout, b.ID) {
				d.AcceptedWithout = append(d.AcceptedWithout, b.ID)
			}
		}
		if !at.shows(p.asks(b, c, own)) {
			lacking = append(lacking, b.ID)
		}
	}
	return d, lacking
}

// checkSEVSNPPolicy holds a parsed, signature-verified report to the
// policy and returns what it read. Every refusal is an Integrity error of
// code CodeAttestationDenied naming the predicate and, where one applies,
// the bulletin; family is the verifier's name for the message.
func checkSEVSNPPolicy(r *sevSNPReport, pol SEVSNPPolicy, family string) (*SEVSNPReportDetail, error) {
	d := sevSNPReportDetail(r)
	deny := func(msg string) (*SEVSNPReportDetail, error) {
		return d, shared_errors.Integrity(shared_errors.CodeAttestationDenied, family+": "+msg, nil)
	}
	if d.Version < sevReportNamesChip {
		return deny(fmt.Sprintf("the report (version %d) does not say which chip it is of, and so what it is held to: CPUID family, model and stepping are in a report of version %d and later",
			d.Version, sevReportNamesChip))
	}
	chip := sevChipOf(d.CPUID.Family, d.CPUID.Model, d.CPUID.Stepping)
	if own, _ := pol.own(nil); chip == nil && (own.SNP == 0 || own.Microcode == 0) {
		return deny(fmt.Sprintf("no TCB floor is on record for this chip (report version %d, CPUID family %#x model %#x stepping %#x, product %s); it is accepted only under a sev_snp.tcb_floor that names its snp and its microcode",
			d.Version, d.CPUID.Family, d.CPUID.Model, d.CPUID.Stepping, d.Product))
	}
	want := pol.demandOn(chip)
	at := sevReadingOf(r, d, chip)
	bulletins, lacking := pol.against(chip, at)
	d.Bulletins = bulletins
	// What a refusal says of them, and what it says where the fix of a
	// bulletin is what is missing. Under a floor of the operator's own that is
	// not the way: a bulletin accepted by name leaves the floor where it is.
	var named, accept string
	if len(lacking) != 0 {
		named = "; the report shows no fix for " + strings.Join(lacking, ", ")
		accept = named + " (sev_snp.accept_without names the bulletins a chip is accepted without, on the record)"
	}

	// The floor: the operator's own on what it names, the bulletins' for this
	// chip on the rest.
	d.Floor, d.FloorSource = want.held(pol.AlsoAbove)
	for _, t := range at.tcbs {
		if component, why := want.floor.below(t.tcb); why != "" {
			say := named
			if _, printed := want.printed[component]; printed {
				say = accept
			}
			return deny(fmt.Sprintf("TCB floor: %s TCB %s (%s)%s", t.name, why, want.source(component), say))
		}
		if pol.AlsoAbove != nil {
			if _, why := pol.AlsoAbove.below(t.tcb); why != "" {
				return deny(fmt.Sprintf("TCB floor pinned for this machine: %s TCB %s%s", t.name, why, named))
			}
		}
	}

	// The platform's word.
	for _, w := range sevPlatformWords {
		if want.platform&w.bit != 0 && at.platform&w.bit == 0 {
			return deny("PLATFORM_INFO: " + w.missing + accept)
		}
	}

	// The mitigation vectors: the platform's now, and at this guest's launch.
	for _, v := range []struct {
		name string
		is   uint64
		raw  string
	}{{"CURRENT_MIT_VECTOR", at.current, d.MitigationVector.Current}, {"LAUNCH_MIT_VECTOR", at.launch, d.MitigationVector.Launch}} {
		if missing := want.bits &^ v.is; missing != 0 {
			return deny(fmt.Sprintf("%s %s lacks bit(s) %#x the bulletins name for %s%s", v.name, v.raw, missing, chip.Variant, accept))
		}
	}

	// The guest's policy.
	if pol.RequireSMTDisallowed && d.GuestPolicy.SMT {
		return deny("guest policy allows SMT and the policy requires it disallowed (AMD-SB-3027, StackWarp)")
	}
	requireNoMA := true
	if pol.RequireMigrateMADisallowed != nil {
		requireNoMA = *pol.RequireMigrateMADisallowed
	}
	if requireNoMA && d.GuestPolicy.MigrateMA {
		return deny("guest policy allows a migration agent (MIGRATE_MA) — the host can move this guest")
	}
	if pol.RequirePageSwapDisable && !d.GuestPolicy.PageSwapDisable {
		return deny("guest policy does not set PAGE_SWAP_DISABLE and the policy requires it")
	}

	// The machine.
	if len(pol.ChipIDs) > 0 {
		ok := false
		for _, id := range pol.ChipIDs {
			if bytes.Equal(id[:], r.ChipID[:]) {
				ok = true
				break
			}
		}
		if !ok {
			return deny(fmt.Sprintf("CHIP_ID %s… is not one the policy names", d.ChipIDHex[:16]))
		}
	}
	return d, nil
}
