// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// azureIsWithout are the bulletins of 10 November 2026 whose fixes Azure's
// Genoa hosts did not have when the table was read.
var azureIsWithout = []string{"AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3059", "AMD-SB-3061"}

// The CPUID signatures are AMD's, as the bulletins print them, and a report
// names a chip by what they decompose to.
func TestSEVChipsAreTheOnesTheSignaturesName(t *testing.T) {
	want := map[string][3]uint8{
		"Milan": {0x19, 0x01, 0x01}, "Milan-X": {0x19, 0x01, 0x02},
		"Genoa": {0x19, 0x11, 0x01}, "Genoa-X": {0x19, 0x11, 0x02}, "Bergamo/Siena": {0x19, 0xA0, 0x02},
		"Turin": {0x1A, 0x02, 0x01}, "Turin Dense": {0x1A, 0x11, 0x00},
	}
	require.Len(t, sevChips, len(want))
	for i := range sevChips {
		c := &sevChips[i]
		family, model, stepping := c.cpuid()
		require.Equal(t, want[c.Variant], [3]uint8{family, model, stepping}, c.Variant)
		require.Same(t, c, sevChipOf(family, model, stepping))
	}
	require.Nil(t, sevChipOf(0x19, 0x12, 0x01))
	require.Nil(t, sevChipOf(0x1A, 0x10, 0x00), "no signature of AMD's decomposes to it")
}

// Every line of the table is one a report can be held to: the bulletins in
// the order of their numbers, each with the day of its last revision and with
// something printed; every patch level a chip of the table, once.
func TestSEVBulletinsAreWellFormed(t *testing.T) {
	readOn, err := time.Parse(time.DateOnly, sevBulletinsReadOn)
	require.NoError(t, err)
	id := regexp.MustCompile(`^AMD-SB-\d{4}$`)
	lines := map[string]bool{}
	for _, c := range sevChips {
		lines[c.Product] = true
	}
	require.True(t, slices.IsSortedFunc(sevBulletins, func(a, b sevBulletin) int { return strings.Compare(a.ID, b.ID) }))
	for i := range sevBulletins {
		b := &sevBulletins[i]
		require.Regexp(t, id, b.ID)
		require.True(t, sevBulletinKnown(b.ID))
		if i > 0 {
			require.NotEqual(t, sevBulletins[i-1].ID, b.ID)
		}
		revised, err := time.Parse(time.DateOnly, b.Revised)
		require.NoError(t, err, b.ID)
		require.False(t, revised.After(readOn), "%s was revised after the table was read", b.ID)
		require.NotEmpty(t, len(b.Lines)+len(b.Microcode), b.ID)
		for line, s := range b.Lines {
			require.True(t, lines[line], "%s: %s", b.ID, line)
			require.NotEqual(t, sevLine{}, s, "%s: %s", b.ID, line)
			require.Equal(t, b.ID == sevIOMMUBulletin, s.Hardware != 0, b.ID)
		}
		chips := map[*sevChip]bool{}
		for _, p := range b.Microcode {
			c := p.chip()
			require.NotNil(t, c, "%s: patch %#08x is of no chip of the table", b.ID, uint32(p))
			require.False(t, chips[c], "%s: two patches of %s", b.ID, c.Variant)
			chips[c] = true
			require.Equal(t, p.level(), b.on(c).floor.Microcode)
		}
	}
	require.False(t, sevBulletinKnown("AMD-SB-3030"), "a bulletin AMD withdrew its values from is not in the table")
	require.False(t, sevBulletinKnown(""))
}

// at is a report of the chip whose platform shows exactly what the policy
// asks for: each version at its floor, the bits and no other.
func (d sevDemand) at(c *sevChip) sevRawReport {
	family, model, stepping := c.cpuid()
	tcb := milanGenoaTCB(d.floor.BootLoader, d.floor.TEE, d.floor.SNP, d.floor.Microcode)
	if c.Product == "Turin" {
		tcb = turinTCB(d.floor.FMC, d.floor.BootLoader, d.floor.TEE, d.floor.SNP, d.floor.Microcode)
	}
	return sevRawReport{fam: family, model: model, step: stepping, policy: 0x20000, tcb: tcb, mitVector: d.bits, platformInfo: d.platform, chip: 0x44}
}

// accept_without lifts what the named bulletin asks for and nothing else. For
// every chip and every bulletin: a report that shows everything the others
// print is admitted by the policy that names this one, and is refused by the
// default policy, which names it — or, where the others print as much, shows
// it as well.
func TestSEVSNPPolicy_EachBulletinIsAcceptedAlone(t *testing.T) {
	asked := map[string]bool{}
	for i := range sevChips {
		chip := &sevChips[i]
		for j := range sevBulletins {
			id := sevBulletins[j].ID
			t.Run(chip.Variant+"/"+id, func(t *testing.T) {
				without, err := (&SEVSNPPolicyConfig{AcceptWithout: []string{id}}).Policy()
				require.NoError(t, err)
				report := without.demandOn(chip).at(chip)
				d, err := checkSEVSNPPolicy(parseRaw(t, report.bytes()), without, "sev-snp")
				require.NoError(t, err, "the others' values are enough for a policy that accepts a chip without %s", id)
				require.Equal(t, sevBulletinsReadOn, d.Bulletins.ReadOn)

				full := SEVSNPPolicy{}.demandOn(chip)
				lessOf := without.demandOn(chip)
				if lessOf.sevFix == full.sevFix {
					_, err = checkSEVSNPPolicy(parseRaw(t, report.bytes()), SEVSNPPolicy{}, "sev-snp")
					require.NoError(t, err)
					return
				}
				asked[id] = true
				require.Equal(t, []string{id}, d.Bulletins.AcceptedWithout)
				d, err = checkSEVSNPPolicy(parseRaw(t, report.bytes()), SEVSNPPolicy{}, "sev-snp")
				denied(t, err, "the report shows no fix for "+id+" (sev_snp.accept_without")
				require.Contains(t, d.Bulletins.NotShown, id)
				require.Empty(t, d.Bulletins.AcceptedWithout)
			})
		}
	}
	require.NotEmpty(t, asked)

	// One step under a floor, one bit short or one word of the platform's
	// missing is a refusal, on every chip.
	for i := range sevChips {
		chip := &sevChips[i]
		want := SEVSNPPolicy{}.demandOn(chip)
		_, err := checkSEVSNPPolicy(parseRaw(t, want.at(chip).bytes()), SEVSNPPolicy{}, "sev-snp")
		require.NoError(t, err, chip.Variant)
		var short []sevDemand
		for i, c := range want.floor.parts() {
			if *c.at != 0 {
				less := want
				*less.floor.parts()[i].at--
				short = append(short, less)
			}
		}
		for v := want.bits; v != 0; v &= v - 1 {
			less := want
			less.bits &^= 1 << bits.TrailingZeros64(v)
			short = append(short, less)
		}
		for v := want.platform; v != 0; v &= v - 1 {
			less := want
			less.platform &^= 1 << bits.TrailingZeros64(v)
			short = append(short, less)
		}
		for _, less := range short {
			_, err := checkSEVSNPPolicy(parseRaw(t, less.at(chip).bytes()), SEVSNPPolicy{}, "sev-snp")
			denied(t, err, "the report shows no fix for AMD-SB-")
		}
	}
}

func TestSEVSNPPolicy_AcceptWithoutIsRead(t *testing.T) {
	for _, wrong := range []string{"", "3059", "amd-sb-3059", "AMD-SB-3059 ", "AMD-SB-9999", "AMD-SB-3030"} {
		_, err := (&SEVSNPPolicyConfig{AcceptWithout: []string{"AMD-SB-3059", wrong}}).Policy()
		require.ErrorContains(t, err, fmt.Sprintf("sev_snp.accept_without[1]: %q is no bulletin of the table read %s", wrong, sevBulletinsReadOn))
	}
	// Named twice, or for a chip it is not about, it does no harm.
	pol, err := (&SEVSNPPolicyConfig{AcceptWithout: []string{"AMD-SB-3058", "AMD-SB-3058"}}).Policy()
	require.NoError(t, err)
	d, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
	require.NoError(t, err)
	require.Empty(t, d.Bulletins.AcceptedWithout)
	require.Equal(t, SEVSNPPolicy{}.demandOn(&sevChips[0]), pol.demandOn(&sevChips[0]))
	// The operator's own floor is measured against the bulletins it has not accepted a chip without.
	own := &SEVTCBFloor{SNP: 0x1E, Microcode: 0xDE}
	_, err = (&SEVSNPPolicyConfig{TCBFloor: own}).Policy()
	require.ErrorContains(t, err, "accept_below_bulletin")
	_, err = (&SEVSNPPolicyConfig{TCBFloor: own, AcceptWithout: azureIsWithout}).Policy()
	require.NoError(t, err)
}

// The genuine reports on the record, whole and as their chips wrote them,
// against the bulletins as they were read. The servers of Google and Amazon
// with the newest firmware show every fix a report can show. Azure's lack four
// of the bulletins of 10 November 2026 and are admitted by the policy that
// names them, and by no other. Older firmware is refused, with every bulletin
// it lacks named at once.
func TestSEVSNPPolicy_GenuineReportsAgainstTheBulletins(t *testing.T) {
	const tree = "../../../"
	for _, c := range []struct {
		report             string
		product            string
		snp, ucode         uint8
		running            uint8 // the microcode that the host has loaded, for which the chip need not vouch yet
		firmware, vector   string
		notShown, accepted []string
	}{
		{"test/corpus/sev-snp/reports/gcp-sev-snp-keyrelease-e2e-20261129T230453Z.bin", "Milan", 0x1F, 0xE1, 0xE1, "1.58.3", "0xfeb",
			[]string{"AMD-SB-3016"}, nil},
		{"test/captures/aws-sev-snp/capture/20261029T155800Z/host-a/configfs/report1.bin", "Milan", 0x1F, 0xE1, 0xE1, "1.58.3", "0xfef",
			[]string{}, nil},
		{"test/corpus/sev-snp/reports/azure-sev-snp-20261015T010417Z.bin", "Genoa", 0x1C, 0x58, 0x58, "1.58.2", "0x7",
			azureIsWithout, azureIsWithout},
		{"test/captures/azure-cgpu/20260916T133506Z/snp-report.bin", "Genoa", 0x1B, 0x58, 0x58, "1.55.49", "0x7",
			azureIsWithout, azureIsWithout},
		{"test/captures/gcp-sev-snp/boot-chain/20261024T153800Z/B/snp-report.bin", "Milan", 0x1D, 0xDE, 0xDE, "1.58.1", "0xb",
			[]string{"AMD-SB-3016", "AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3054", "AMD-SB-3059", "AMD-SB-3061"},
			[]string{"AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3054", "AMD-SB-3059", "AMD-SB-3061"}},
		{"test/corpus/sev-snp/reports/azure-sev-snp-20261015T042715Z.bin", "Genoa", 0x17, 0x54, 0x54, "1.55.40", "0x0",
			[]string{"AMD-SB-3014", "AMD-SB-3016", "AMD-SB-3020", "AMD-SB-3023", "AMD-SB-3027", "AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3059", "AMD-SB-3061"},
			[]string{"AMD-SB-3014", "AMD-SB-3016", "AMD-SB-3020", "AMD-SB-3023", "AMD-SB-3027", "AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3059", "AMD-SB-3061"}},
		{"test/corpus/sev-snp/reports/azure-hosts-20261230T014917Z-eastus-az1-1.bin", "Milan", 0x18, 0xDB, 0xE1, "1.55.29", "0x0",
			[]string{"AMD-SB-3016", "AMD-SB-3020", "AMD-SB-3023", "AMD-SB-3027", "AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3054", "AMD-SB-3059", "AMD-SB-3061"},
			[]string{"AMD-SB-3016", "AMD-SB-3020", "AMD-SB-3023", "AMD-SB-3027", "AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3054", "AMD-SB-3059", "AMD-SB-3061"}},
		{"test/corpus/sev-snp/reports/azure-hosts-20261230T014917Z-eastus-az1-3.bin", "Milan", 0x1C, 0xDE, 0xE1, "1.58.0", "0x3",
			[]string{"AMD-SB-3016", "AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3054", "AMD-SB-3059", "AMD-SB-3061"},
			[]string{"AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3054", "AMD-SB-3059", "AMD-SB-3061"}},
	} {
		t.Run(filepath.Base(filepath.Dir(c.report))+"/"+filepath.Base(c.report), func(t *testing.T) {
			raw, err := os.ReadFile(tree + c.report)
			require.NoError(t, err)
			d, err := checkSEVSNPPolicy(parseRaw(t, raw), SEVSNPPolicy{}, "sev-snp")
			require.Equal(t, c.product, d.Product)
			require.Equal(t, c.product, d.Variant)
			require.Equal(t, c.snp, d.TCB.Reported.SNP)
			require.Equal(t, c.ucode, d.TCB.Reported.Microcode)
			require.Equal(t, c.snp, d.TCB.Current.SNP)
			require.Equal(t, c.running, d.TCB.Current.Microcode)
			require.Equal(t, d.TCB.Reported, d.TCB.Committed)
			require.Equal(t, d.TCB.Reported, d.TCB.Launch)
			require.Equal(t, c.firmware, d.Firmware.Current)
			require.Equal(t, c.vector, d.MitigationVector.Current)
			require.Equal(t, c.vector, d.MitigationVector.Launch)
			require.True(t, d.PlatformInfo.AliasCheckComplete)
			require.True(t, d.PlatformInfo.ECCEn)
			require.False(t, d.GuestPolicy.Debug)
			require.False(t, d.GuestPolicy.MigrateMA)
			require.Equal(t, c.notShown, d.Bulletins.NotShown)
			require.Empty(t, d.Bulletins.AcceptedWithout)
			if c.accepted == nil {
				require.NoError(t, err)
				return
			}
			asked := slices.DeleteFunc(slices.Clone(c.notShown), func(id string) bool { return id == "AMD-SB-3016" && c.snp >= 0x1B })
			denied(t, err, "the report shows no fix for "+strings.Join(asked, ", ")+" (sev_snp.accept_without names the bulletins a chip is accepted without, on the record)")

			pol, err := (&SEVSNPPolicyConfig{AcceptWithout: c.accepted}).Policy()
			require.NoError(t, err)
			d, err = checkSEVSNPPolicy(parseRaw(t, raw), pol, "sev-snp")
			require.NoError(t, err)
			require.Equal(t, c.notShown, d.Bulletins.NotShown, "the record says what the report lacks, whatever the policy accepts")
			require.Equal(t, c.accepted, d.Bulletins.AcceptedWithout)
			for i := range c.accepted {
				fewer, err := (&SEVSNPPolicyConfig{AcceptWithout: slices.Delete(slices.Clone(c.accepted), i, i+1)}).Policy()
				require.NoError(t, err)
				_, err = checkSEVSNPPolicy(parseRaw(t, raw), fewer, "sev-snp")
				denied(t, err, "the report shows no fix for "+c.accepted[i]+" (")
			}
		})
	}
}

// What the template for Azure, and the project's own runs there, accept a
// chip without is what the genuine reports of Azure's hosts lack, and no
// more.
func TestSEVSNPPolicy_TheTemplateForAzureNamesWhatItsHostsLack(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/azure/accept-without.txt")
	require.NoError(t, err)
	require.Equal(t, strings.Join(azureIsWithout, ",")+"\n", string(raw))
}

// docRows are the lines of the document's table whose heading begins with
// head, its cells trimmed; the heading and the rule under it left out.
func docRows(t *testing.T, doc, head string) [][]string {
	t.Helper()
	_, after, ok := strings.Cut(doc, "\n| "+head+" |")
	require.True(t, ok, "no table that begins with %q", head)
	var rows [][]string
	for _, line := range strings.Split(after, "\n")[2:] {
		if !strings.HasPrefix(line, "|") {
			break
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		rows = append(rows, cells)
	}
	return rows
}

// freshDays is how many days ago AMD's word may have been read at the most
// when a release is made on it.
const freshDays = 14

// notFresh says what is amiss with the day something of AMD's was read, by
// the day it is now; nil when that was in the last freshDays days.
func notFresh(readOn string, now time.Time) error {
	read, err := time.Parse(time.DateOnly, readOn)
	if err != nil {
		return err
	}
	switch days := int(now.UTC().Truncate(24*time.Hour).Sub(read) / (24 * time.Hour)); {
	case days < 0:
		return fmt.Errorf("%s is still to come", readOn)
	case days > freshDays:
		return fmt.Errorf("%s is %d days ago; a release is made on what was read in the last %d", readOn, days, freshDays)
	}
	return nil
}

func TestNotFresh(t *testing.T) {
	now := time.Date(2026, time.December, 25, 23, 59, 0, 0, time.UTC)
	for readOn, amiss := range map[string]string{
		"2026-12-25": "",
		"2026-12-11": "",
		"2026-12-10": "2026-12-10 is 15 days ago; a release is made on what was read in the last 14",
		"2026-12-26": "2026-12-26 is still to come",
		"25.12.2026": "cannot parse",
	} {
		err := notFresh(readOn, now)
		if amiss == "" {
			require.NoError(t, err, readOn)
			continue
		}
		require.ErrorContains(t, err, amiss)
	}
}

// A release is made on what AMD says these days. `make bulletins-fresh` asks
// it, before a tag and in the release's workflow. The merge gate does not: a
// day goes by on every branch alike, whatever its change is about.
func TestAMDsWordIsOfTheseDays(t *testing.T) {
	if os.Getenv("VG_BULLETINS_FRESH") == "" {
		t.Skip("asked at a release: make bulletins-fresh")
	}
	for what, readOn := range map[string]string{
		"AMD's bulletins (sevBulletinsReadOn)":      sevBulletinsReadOn,
		"AMD's revocation lists (amdRevokedReadOn)": amdRevokedReadOn,
	} {
		if err := notFresh(readOn, time.Now()); err != nil {
			t.Errorf("%s are to be read again, as docs/compliance/sev-snp-tcb-floors.md says under \"How to refresh\": %v", what, err)
		}
	}
}

// bitList prints the numbers of the bits set.
func bitList(v uint64) string {
	var at []string
	for ; v != 0; v &= v - 1 {
		at = append(at, fmt.Sprint(bits.TrailingZeros64(v)))
	}
	return strings.Join(at, ", ")
}

// The tables in docs/compliance/sev-snp-tcb-floors.md are the ones in the
// code: what a chip is held to, and what each bulletin prints, row for row,
// as they were read on the day the document names.
func TestSEVSNPFloorsMatchTheDocument(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/compliance/sev-snp-tcb-floors.md")
	require.NoError(t, err)
	doc := string(raw)
	require.Contains(t, doc, "\nRead from AMD's live security bulletins on "+sevBulletinsReadOn)
	// The page's example of floor_source is what the record says.
	pol, err := policyOf(t, `{"tcb_floor":{"bootloader":4,"snp":31}}`)
	require.NoError(t, err)
	own, err := checkSEVSNPPolicy(parseRaw(t, milanAtFloor().bytes()), pol, "sev-snp")
	require.NoError(t, err)
	require.Contains(t, doc, "\n"+own.FloorSource+"\n")

	platform := func(v uint64) string {
		var on []string
		for _, w := range sevPlatformWords {
			if v&w.bit != 0 {
				on = append(on, w.short)
			}
		}
		return strings.Join(on, ", ")
	}
	var chips [][]string
	for i := range sevChips {
		c := &sevChips[i]
		family, model, stepping := c.cpuid()
		at := SEVSNPPolicy{}.demandOn(c)
		boot := "—"
		if at.floor.BootLoader != 0 {
			boot = fmt.Sprintf("0x%02x", at.floor.BootLoader)
		}
		chips = append(chips, []string{c.Variant, fmt.Sprintf("%08X", c.Signature), fmt.Sprintf("0x%02x/0x%02x/0x%02x", family, model, stepping), c.Product, boot,
			fmt.Sprintf("0x%02x", at.floor.SNP), fmt.Sprintf("0x%02x", at.floor.Microcode), fmt.Sprintf("%#x (%s)", at.bits, bitList(at.bits)), platform(at.platform)})
	}
	require.Equal(t, chips, docRows(t, doc, "Chip"))

	line := func(b *sevBulletin, product string) string {
		s, ok := b.Lines[product]
		if !ok {
			return "—"
		}
		var says []string
		if s.BootLoader != 0 {
			says = append(says, fmt.Sprintf("boot loader 0x%02x", s.BootLoader))
		}
		if s.SNP != 0 {
			says = append(says, fmt.Sprintf("SNP 0x%02x", s.SNP))
		}
		if s.Bits != 0 {
			says = append(says, "bits "+bitList(s.Bits))
		}
		if s.Platform != 0 {
			says = append(says, platform(s.Platform))
		}
		return strings.Join(says, ", ")
	}
	var bulletins [][]string
	for i := range sevBulletins {
		b := &sevBulletins[i]
		var patches []string
		for _, p := range b.Microcode {
			patches = append(patches, fmt.Sprintf("%08X", uint32(p)))
		}
		if patches == nil {
			patches = []string{"—"}
		}
		bulletins = append(bulletins, []string{b.ID, b.Revised, line(b, "Milan"), line(b, "Genoa"), line(b, "Turin"), strings.Join(patches, " ")})
	}
	rows := docRows(t, doc, "Bulletin")
	for i := range rows {
		require.Len(t, rows[i], 7, rows[i][0])
		require.NotEmpty(t, rows[i][6], "%s: what it closes", rows[i][0])
		rows[i] = rows[i][:6]
	}
	require.Equal(t, bulletins, rows)
}

// TestSEVSNPPolicy_TheDatacentersOfAzure: what the page of the deployment on
// Azure says of each datacenter is what the policy of its template makes of the
// reports that the kit azure-hosts read there.
func TestSEVSNPPolicy_TheDatacentersOfAzure(t *testing.T) {
	const tree = "../../../"
	pol, err := (&SEVSNPPolicyConfig{AcceptWithout: azureIsWithout}).Policy()
	require.NoError(t, err)
	reports, err := filepath.Glob(tree + "test/corpus/sev-snp/reports/azure-hosts-*.bin")
	require.NoError(t, err)
	vm := regexp.MustCompile(`^azure-hosts-\d{8}T\d{6}Z-([a-z0-9]+-az\d)-\d+\.bin$`)
	vms := map[[4]string]int{}
	for _, report := range reports {
		in := vm.FindStringSubmatch(filepath.Base(report))
		require.Len(t, in, 2, report)
		raw, err := os.ReadFile(report)
		require.NoError(t, err)
		d, err := checkSEVSNPPolicy(parseRaw(t, raw), pol, "sev-snp")
		answer := "takes it"
		if err != nil {
			denied(t, err)
			answer = "refuses it"
		}
		vms[[4]string{"`" + in[1] + "`", d.Product, fmt.Sprintf("%#02x", d.TCB.Reported.SNP), answer}]++
	}
	var want [][]string
	for is, n := range vms {
		want = append(want, []string{is[0], is[1], is[2], fmt.Sprint(n), is[3]})
	}
	slices.SortFunc(want, slices.Compare[[]string])
	page, err := os.ReadFile(tree + "deploy/azure/README.md")
	require.NoError(t, err)
	require.Equal(t, want, docRows(t, string(page), "Datacenter"))
}
