// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// On Azure the host of a machine is Azure's to choose, and the first thing
// the button's guest and the ring's kit read of it is the report its vTPM
// holds: which product of AMD's the chip is. A host whose firmware is too old
// for its report to say so is one the verifier refuses, and another is asked
// for. On 2026-12-27 the kit took such a report for one that it could not read,
// and ended a run there.

// part is what stands in a script of the repository from one line to another,
// both included.
func part(t *testing.T, path, from, to string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), filepath.FromSlash(path)))
	require.NoError(t, err)
	_, after, begins := strings.Cut(string(raw), "\n"+from)
	body, _, ends := strings.Cut(after, "\n"+to+"\n")
	require.Truef(t, begins && ends, "%s has no part from %q to %q", path, from, to)
	return from + body + "\n" + to + "\n"
}

// A script that names a chip's product names it as the verifier does
// (sevProductName), over the whole of AMD's table (57230, table 4): the product
// decides which chain of AMD's a guest is given. Every script is asked that reads
// the family and the model of a report's chip into fam and mod, wherever it is.
func TestChipProduct_ScriptsNameItAsTheVerifierDoes(t *testing.T) {
	const asks = `import contextlib, io, sys
for fam in range(0x17, 0x1C):
    for mod in range(256):
        r, said = bytearray(1184), io.StringIO()
        r[0x188], r[0x189] = fam, mod
        try:
            with contextlib.redirect_stdout(said):
                exec(sys.argv[1], {"r": r, "b": r, "sys": sys})
            what = said.getvalue().strip()
        except SystemExit:
            what = "none"
        print("%#x %#x %s" % (fam, mod, what))
`
	var want strings.Builder
	for family := 0x17; family < 0x1C; family++ {
		for model := range 256 {
			product := "none"
			switch extended := model >> 4; {
			case family == 0x19 && extended == 0x0:
				product = "milan"
			case family == 0x19 && (extended == 0x1 || extended == 0xA):
				product = "genoa"
			case family == 0x1A && extended <= 0x1:
				product = "turin"
			}
			fmt.Fprintf(&want, "%#x %#x %s\n", family, model, product)
		}
	}
	const begins = "fam, mod = "
	rule := regexp.MustCompile("(?ms)^(" + begins + ".*?)^PY(?:EOF)?$")
	asked := 0
	for _, top := range []string{"deploy", "scripts"} {
		require.NoError(t, filepath.WalkDir(filepath.Join(locateModuleRoot(t), top), func(path string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir() && d.Name() == "evidence":
				return filepath.SkipDir
			case !d.Type().IsRegular():
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rules := rule.FindAllSubmatch(raw, -1)
			require.Len(t, rules, strings.Count(string(raw), begins), "%s names a chip in a form that is not known here", path)
			for _, r := range rules {
				asked++
				said, err := exec.Command("python3", "-c", asks, string(r[1])).CombinedOutput()
				require.NoError(t, err, "%s: %s", path, said)
				require.Equal(t, want.String(), string(said), path)
			}
			return nil
		}))
	}
	require.GreaterOrEqual(t, asked, 8)
}

func TestChipProduct_AHostAzureChose(t *testing.T) {
	dir := t.TempDir()
	run := func(script string) (said string, ok bool) {
		t.Helper()
		cmd := exec.Command("bash", "-c", script)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err == nil
	}
	report := func(version uint32, family, model byte) {
		t.Helper()
		hcl := make([]byte, 32+1184)
		copy(hcl, "HCLA")
		binary.LittleEndian.PutUint32(hcl[32:], version)
		hcl[32+0x188], hcl[32+0x189] = family, model
		require.NoError(t, os.WriteFile(filepath.Join(dir, "report"), hcl, 0o600))
	}

	guest := `fail() { echo "FAILED: $*"; exit 1; }; note() { echo "$*"; }; OUT=.; VAR=.; WORK=.; cp report hcl-report.bin
` + part(t, "deploy/azure/guest.sh", `  PRODUCT=$(python3 - "$WORK/hcl-report.bin"`, `  rm -f "$WORK/hcl-report.bin" "$OUT/product.err"`)
	kit := `mkdir -p live; tpm2_nvread() { cp report hcl-report.bin; }; VG_TEE=azure-sev-snp
` + part(t, "scripts/hardware-test/fleet-ring/chip.sh", "chip_chain() {", "}") + `chip_chain && echo "product=$(cat product), $(cat chain)"`
	unfit := part(t, "scripts/hardware-test/fleet-ring/run.sh", "unfit() {", "}")
	asked := regexp.MustCompile(`grep -qE '([^']+)' "\$EVIDENCE/deploy.out"`).FindStringSubmatch(part(t, "scripts/hardware-test/azure-deploy/run.sh", "attempt=1", "done"))
	require.Len(t, asked, 2)
	again := regexp.MustCompile(asked[1])

	for _, c := range []struct {
		version       uint32
		family, model byte
		product, why  string // the product, or why there is none
		another       bool   // and whether another host is asked for
	}{
		{3, 0x19, 0x01, "milan", "", false},
		{5, 0x19, 0x11, "genoa", "", false},
		{3, 0x19, 0xA0, "genoa", "", false},
		{5, 0x1A, 0x02, "turin", "", false},
		{2, 0, 0, "", "a report of version 2 does not say which chip it is of", true},
		{1, 0, 0, "", "a report of version 1 does not say which chip it is of", true},
		{0, 0, 0, "", "the vTPM holds no report of the chip", false},
	} {
		report(c.version, c.family, c.model)
		said, ok := run(guest)
		if c.product != "" {
			require.True(t, ok, said)
			require.Equal(t, "product="+c.product+"\n", said)
			said, ok = run(kit)
			require.True(t, ok, said)
			require.Equal(t, "product="+c.product+", amd-"+c.product+"-cert_chain.pem\n", said)
			continue
		}
		require.False(t, ok, said)
		require.Contains(t, said, c.why)
		require.Equal(t, c.another, strings.Contains(said, "Destroy this deployment and deploy again"), said)
		require.Equal(t, c.another, again.MatchString(said), "whether the button's kit deploys again: %s", said)
		said, ok = run(kit)
		require.False(t, ok, said)
		require.Contains(t, said, c.why)
		t.Setenv("SAID", said)
		_, ok = run(`look_at() { echo "$SAID"; return 1; }; ` + unfit + "unfit server-3")
		require.Equal(t, c.another, ok, "whether the ring's kit asks for another host: %s", said)
	}
}
