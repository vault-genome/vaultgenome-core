// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The programs that Azure's guest meets here once it is installed. A boot's
// host is the word in the file host: the verifier takes a new one, refuses an
// old one, and gives a silent one no answer.
const (
	systemctlOfTheGuest = `[ "$1" != is-active ] || { echo active; exit 0; }
echo "systemctl $*" >> "$ASKED"; cd "$MACHINE" || exit 1
case "$*" in
  "start sagvd.service") mkdir -p var/audit var/queue; echo event >> var/audit/audit.db; echo job >> var/queue/jobs.db;;
  "enable "*) [ ! -e etc/DEPLOYED ] || echo "it is proven already" >> "$ASKED";;
  "start acp-compute.service")
    case "$(cat host)" in
      new) echo "sagvd session opened" >> journal-sagvd;;
      old) echo 'WARN return-path cycle failed {"err":"handshake: verification failed: azure-sev-snp: TCB floor: reported TCB snp 0x17 below 0x1b"}' >> journal-acp-compute;;
    esac;;
esac
`
	journalOfTheGuest = `cd "$MACHINE" || exit 1
case "$*" in *"-u sagvd"*) cat journal-sagvd;; *"-u acp-compute"*) cat journal-acp-compute;; esac
`
	acpctlOfTheGuest = `#!/bin/bash
cd "$MACHINE" || exit 1
files() { find "$@" -type f 2>/dev/null | wc -l | tr -d ' '; }
case "$*" in
  "provision -h") echo "-accept-without -fetch-amd-chain (one or more of milan,genoa,turin)";;
  "provision "*)
    echo "provision beside $(files etc) files and $(files var/audit var/queue) records" >> "$ASKED"
    mkdir -p etc/operator etc/secrets
    echo token > etc/operator/api_token; echo key > etc/operator/audit_public_key.pem
    [ "$(cat host)" != broken ] || exit 1
    echo '{"provider":"p","peer_provider":"p","sealer":"tpm2","vault":{"measurement_hex":"00","audit_kid":"k"},"worker":{"measurement_hex":"00"}}' > etc/provision.json;;
  "genome seal "*) echo "seal the genome" >> "$ASKED"; echo b > var/genomes/gen-0.genome; echo k > var/genomes/gen-0.key; echo '{"key_id":"k0"}';;
  "audit verify "*) echo '{"ok":true,"event_count":16}';;
  "audit query "*) cat events;;
esac
`
	pythonOfTheGuest = `#!/bin/bash
echo "train the genome" >> "$ASKED"; mkdir -p genome-0
`
	httpOfTheGuest = `for url; do :; done
out=/dev/stdout
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; *) shift;; esac; done
case "$url" in
  *tagsList*) echo '[{"name":"vg-tag","value":"v0.0.1"},{"name":"vg-stamp","value":"20261230T000000Z"},{"name":"vg-accept-without","value":"AMD-SB-3059"}]';;
  */v1/jobs) echo '{"job_id":"j1"}' > "$out"; echo 202;;
  */v1/jobs/j1) echo '{"status":"succeeded","gate":{"level":"EXACT","fixtures":6,"signed_verdict":{"verdict":{"n_exact":6}}}}' > "$out";;
  *) echo here;;
esac
`
	eventOfTheGuest = `{"kind":"TRUST_EVALUATED","payload":{"peer_detail":{"sev_snp":{"product":"Genoa","variant":"genoa",` +
		`"cpuid":{"family":25,"model":17,"stepping":1},"tcb":{"reported":{"snp":28,"microcode":88}},"firmware":{"current":"1.55.39"},` +
		`"platform_info":{"alias_check_complete":true},"mitigation_vector":{"current_hex":"0x7"},"floor":{"snp":27,"microcode":86}}}}}` + "\n"
)

// TestDeploy_EveryBootBeforeTheProofProvisionsAnew: on Azure a machine that is
// not proven yet may come up on another host, whose firmware is another boot.
// What a boot before sealed does not open there. So the guest provisions anew
// on each, keeps what is tied to no boot, and has the services start with the
// system once the deployment is proven.
func TestDeploy_EveryBootBeforeTheProofProvisionsAnew(t *testing.T) {
	t.Parallel()
	guest, err := os.ReadFile(filepath.Join(locateModuleRoot(t), "deploy", "azure", "guest.sh"))
	require.NoError(t, err)

	type machine struct {
		dir  string
		boot func(host, journal string) (did []string, out string, err error)
	}
	installed := func(t *testing.T) machine {
		t.Helper()
		dir := t.TempDir()
		bin := inPlace(t, dir, map[string]string{
			"systemctl": systemctlOfTheGuest, "journalctl": journalOfTheGuest, "curl": httpOfTheGuest, "tpm2_nvread": chipOfTheHost, "sync": "", "dmesg": "",
		})
		script := strings.NewReplacer(
			"> /dev/ttyS0", ">> "+dir+"/console", "/proc/sys/kernel/random/boot_id", dir+"/boot_id", "/root/vg-deploy", dir+"/work",
			"/etc/systemd/system", dir+"/units", "/etc/vaultgenome", dir+"/etc", "/opt/vaultgenome", dir+"/opt", "/var/lib/vaultgenome", dir+"/var",
			"/var/log/vaultgenome-deploy.log", dir+"/log", "/usr/local/bin/vg", dir+"/vg",
		).Replace(string(guest))
		for name, text := range map[string]string{
			"guest.sh": script, "boot_id": "a-boot\n", "events": eventOfTheGuest, "units/none": "", "var/.installed": "", "var/.product": "milan\n",
			"opt/bin/acpctl": acpctlOfTheGuest, "var/venv/bin/python3": pythonOfTheGuest,
		} {
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755))
		}
		return machine{dir, func(host, journal string) ([]string, string, error) {
			t.Helper()
			for name, text := range map[string]string{"host": host, "asked": "", "journal-sagvd": journal, "journal-acp-compute": "", "console": ""} {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
			}
			cmd := exec.Command("bash", filepath.Join(dir, "guest.sh"))
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "ASKED="+filepath.Join(dir, "asked"), "MACHINE="+dir)
			out, err := cmd.CombinedOutput()
			asked, readErr := os.ReadFile(filepath.Join(dir, "asked"))
			require.NoError(t, readErr)
			var did []string
			for line := range strings.Lines(string(asked)) {
				if !strings.HasPrefix(line, "waited ") {
					did = append(did, strings.TrimSpace(line))
				}
			}
			return did, string(out), err
		}}
	}
	is := func(t *testing.T, m machine, name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(m.dir, name))
		require.NoError(t, err)
		return string(raw)
	}
	anew := []string{"systemctl disable --now acp-compute.service sagvd.service", "systemctl start systemd-pcrphase.service", "provision beside 0 files and 0 records"}
	genome := []string{"train the genome", "seal the genome"}
	start := []string{"systemctl start sagvd.service", "systemctl start acp-compute.service"}
	units := []string{"systemctl daemon-reload"}

	t.Run("two hosts are refused, and the third is taken", func(t *testing.T) {
		t.Parallel()
		m := installed(t)
		did, out, err := m.boot("old", "")
		require.Error(t, err, out)
		require.Equal(t, slices.Concat(anew, genome, units, start), did, out)
		require.Equal(t, 2, strings.Count(is(t, m, "console"), "\n===VG-HOST-REFUSED=== chip=0cb310120b5a7f90 azure-sev-snp: TCB floor: "), is(t, m, "console"))

		did, out, err = m.boot("old", "")
		require.Error(t, err, out)
		require.Equal(t, slices.Concat(anew, units, start), did, "the genome is tied to no boot, and stays")

		did, out, err = m.boot("new", "")
		require.NoError(t, err, out)
		require.Equal(t, slices.Concat(anew, units, start, []string{"systemctl stop acp-compute.service sagvd.service"}, start,
			[]string{"systemctl enable sagvd.service acp-compute.service", "systemctl disable vaultgenome-deploy.service"}), did, out)
		require.Equal(t, "v0.0.1 20261230T000000Z azure-sev-snp\n", is(t, m, "etc/DEPLOYED"))
		require.Contains(t, is(t, m, "console"), "Azure Confidential VM, AMD SEV-SNP (genoa) under the paravisor\n", "it was installed on a Milan")
		require.Contains(t, is(t, m, "console"), "\n  host         number 3 that Azure gave: the verifier refused 2 before it\n")
		require.Contains(t, is(t, m, "console"), "\n===VG-DEPLOY-END===\n")

		did, out, err = m.boot("old", "")
		require.NoError(t, err, out)
		require.Equal(t, []string{"systemctl start sagvd.service acp-compute.service"}, did, "a deployment that is proven is left as it is")
		require.NotEmpty(t, is(t, m, "etc/provision.json"))
		require.NotEmpty(t, is(t, m, "var/audit/audit.db"))
	})
	t.Run("a boot that ended in the middle", func(t *testing.T) {
		t.Parallel()
		m := installed(t)
		did, out, err := m.boot("broken", "")
		require.Error(t, err, out)
		require.Equal(t, anew, did)
		require.NotEmpty(t, is(t, m, "etc/operator/api_token"), "it left a part")

		did, out, err = m.boot("new", "")
		require.NoError(t, err, out)
		require.Equal(t, anew, did[:len(anew)], "the next begins with nothing")
	})
	t.Run("a session from before does not count", func(t *testing.T) {
		t.Parallel()
		m := installed(t)
		_, out, err := m.boot("silent", "sagvd session opened\n")
		require.Error(t, err)
		require.Contains(t, out, "FAILED: the worker did not open a session with the authority in 120 s")
	})
}
