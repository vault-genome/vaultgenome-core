// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The programs that deploy.sh --attach meets here. The console of the machine
// is a file for each host: hosts/N, and before it, for one look, the console
// of the host before, as Azure may still show it.
const (
	azureWithHosts = `echo "az $*" >> "$ASKED"
case "$*" in
  "account show"*) echo "a subscription";;
  "vm show"*) printf 'v0.0.1\t20261230T000000Z\tStandard_DC4as_v5\twesteurope\t1\n';;
  "vm list-ip-addresses"*) echo 203.0.113.7;;
  "vm boot-diagnostics get-boot-log-uris"*) echo https://console.invalid/;;
  "vm start"*) n=$(( $(cat hosts/at) + 1 )); [ -f "hosts/$n" ] || { echo "no room" >&2; exit 1; }; echo "$n" > hosts/at; [ ! -f hosts/stopped ] || { rm hosts/stopped; touch hosts/new; };;
  "vm redeploy"*) n=$(( $(cat hosts/at) + 1 )); [ -f "hosts/$n" ] && [ ! -f "hosts/$n.not" ] || { echo "(VMRedeploymentFailed)" >&2; exit 1; }; echo "$n" > hosts/at; touch hosts/new;;
  "vm deallocate"*) touch hosts/stopped;;
esac
`
	consoleOfTheHost = `n=$(cat hosts/at)
if [ -f hosts/new ]; then rm hosts/new; n=$((n - 1)); fi
cat "hosts/$n" 2>/dev/null || exit 22
`
	chipOfTheHost = `[ "$*" = "-C o 0x1400001" ] || exit 1
head -c 448 /dev/zero; printf '\014\263\020\022\013\132\177\220'; head -c 1000 /dev/zero
`
	recordOfTheGuest = `for to; do :; done; cp -R guest "$to"
`
)

// TestDeploy_AHostThatIsRefusedIsLeftForAnother: Azure chooses the host of a
// machine, and where the verifier refuses it deploy.sh has Azure move the
// machine to another, where the guest goes on. It moves once for a refusal, five
// times at most, and what an earlier boot said does not count once a later one
// speaks.
func TestDeploy_AHostThatIsRefusedIsLeftForAnother(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	guest, err := os.ReadFile(filepath.Join(root, "deploy", "azure", "guest.sh"))
	require.NoError(t, err)
	// says is what the guest writes to the console by its own function.
	says := func(t *testing.T, function, boot, words string) string {
		t.Helper()
		dir := t.TempDir()
		body := regexp.MustCompile(`(?ms)^` + function + `\(\) \{\n.*?^\}\n`).FindString(string(guest))
		require.NotEmpty(t, body, function)
		body = strings.NewReplacer("/dev/ttyS0", dir+"/console", "/proc/sys/kernel/random/boot_id", dir+"/boot").Replace(body)
		require.NoError(t, os.WriteFile(dir+"/boot", []byte(boot+"\n"), 0o600))
		require.NoError(t, os.WriteFile(dir+"/log", []byte("== packages\n"), 0o600))
		cmd := exec.Command("bash", "-c", "note() { :; }; LOG="+dir+"/log STAMP=20261230T000000Z\n"+body+function+` "$1"`, "bash", words)
		cmd.Env = append(os.Environ(), "PATH="+inPlace(t, dir, map[string]string{"tpm2_nvread": chipOfTheHost})+string(os.PathListSeparator)+os.Getenv("PATH"))
		require.Error(t, cmd.Run(), "it ends the script")
		console, err := os.ReadFile(dir + "/console")
		require.NoError(t, err)
		return strings.ReplaceAll(string(console), "\n", "\r\n")
	}
	const old = "azure-sev-snp: TCB floor: reported TCB snp 0x17 below 0x1b (AMD bulletins read 2026-12-25 for Genoa)"
	refusal := func(t *testing.T, n int) string {
		return "== the daemons as systemd services\r\n" + says(t, "refused", fmt.Sprintf("%08d-0000-4000-8000-000000000000", n), old)
	}
	const notRedeployed = "Azure does not redeploy to this one:"
	const done = "== the gate job over the Return Path\r\n===VG-DEPLOY-BEGIN=== 20261230T000000Z\r\n===VG-DEPLOY-END===\r\n"

	run := func(t *testing.T, refused int, hosts ...string) (out, asked string, err error) {
		t.Helper()
		dir := t.TempDir()
		for _, of := range []string{"azure", "lib"} {
			require.NoError(t, os.CopyFS(filepath.Join(dir, "deploy", of), os.DirFS(filepath.Join(root, "deploy", of))))
		}
		bin := inPlace(t, dir, map[string]string{"az": azureWithHosts, "curl": consoleOfTheHost, "scp": recordOfTheGuest})
		write := func(name, text string) {
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
		}
		sums := ""
		for name, text := range map[string]string{
			"key": "", "key.pub": "ssh-ed25519 AAAA somebody\n", "hosts/at": "0\n",
			"guest/steps.txt":         strings.Repeat("REFUSED: "+old+"\n", refused) + "product=genoa\nsession_opened_after=1s\n",
			"guest/metadata.txt":      "machine=Standard_DC4as_v5\n",
			"guest/timeline.txt":      "boot=2026-12-30T00:00:00.000000000Z\n",
			"guest/provision.json":    `{"vault":{"measurement_hex":"00"},"worker":{"measurement_hex":"00"}}`,
			"guest/job.json":          `{"gate":{"level":"EXACT"}}`,
			"guest/audit-verify.json": `{"ok":true,"event_count":16}`,
			"guest/chip.txt":          "peer chip product=Genoa variant=genoa cpuid=0x19/0x11/0x1 snp=0x1c microcode=0x58 firmware=1.55.39 alias_check=true\n",
		} {
			write(name, text)
			if of, is := strings.CutPrefix(name, "guest/"); is {
				sums += fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(text)), of)
			}
		}
		write("guest/sha256sums.txt", sums)
		for i, console := range hosts {
			if after, not := strings.CutPrefix(console, notRedeployed); not {
				console = after
				write(fmt.Sprintf("hosts/%d.not", i+1), "")
			}
			write(fmt.Sprintf("hosts/%d", i+1), console)
		}
		cmd := exec.Command("bash", filepath.Join(dir, "deploy", "azure", "deploy.sh"), "--attach", "--tag", "v0.0.1", "--ssh-key", filepath.Join(dir, "key.pub"))
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+dir, "ASKED="+filepath.Join(dir, "asked"), "COLUMNS=80")
		raw, err := cmd.CombinedOutput()
		said, _ := os.ReadFile(filepath.Join(dir, "asked"))
		return string(raw), string(said), err
	}
	moves := func(t *testing.T, asked string) int {
		t.Helper()
		stops := strings.Count(asked, "az vm deallocate -g vaultgenome -n vaultgenome -o none\n")
		require.Equal(t, 1+stops, strings.Count(asked, "az vm start -g vaultgenome -n vaultgenome -o none\n"), "the machine may be stopped at first: %s", asked)
		return strings.Count(asked, "az vm redeploy -g vaultgenome -n vaultgenome -o none\n")
	}

	t.Run("the third host is taken", func(t *testing.T) {
		t.Parallel()
		first := refusal(t, 1)
		out, asked, err := run(t, 2, first, first+refusal(t, 2), done)
		require.NoError(t, err, out)
		require.Equal(t, 2, moves(t, asked))
		require.Equal(t, 2, strings.Count(out, "the verifier refuses the host that Azure gave: chip 0cb310120b5a7f90, azure-sev-snp: TCB floor: reported TCB snp 0x17 below 0x1b \n"), out)
		require.Contains(t, out, "the VM moves to another host, where the guest goes on (2 of 5)")
		require.Contains(t, out, "\n  host         number 3 that Azure gave: the verifier refused 2 before it")
	})
	t.Run("the first host is taken", func(t *testing.T) {
		t.Parallel()
		out, asked, err := run(t, 0, done)
		require.NoError(t, err, out)
		require.Zero(t, moves(t, asked))
		require.NotContains(t, out, "\n  host ")
	})
	t.Run("every host is refused", func(t *testing.T) {
		t.Parallel()
		var hosts []string
		for i := 1; i <= 7; i++ {
			hosts = append(hosts, refusal(t, i))
		}
		out, asked, err := run(t, 0, hosts...)
		require.Error(t, err)
		require.Equal(t, 5, moves(t, asked), out)
		require.Contains(t, out, "ERROR: the verifier refused all 6 hosts that Azure gave.")
	})
	t.Run("Azure does not redeploy", func(t *testing.T) {
		t.Parallel()
		first := refusal(t, 1)
		out, asked, err := run(t, 2, first, notRedeployed+first+refusal(t, 2), done)
		require.NoError(t, err, out)
		require.Equal(t, 2, moves(t, asked))
		require.Contains(t, asked, "az vm redeploy -g vaultgenome -n vaultgenome -o none\naz vm deallocate -g vaultgenome -n vaultgenome -o none\naz vm start -g vaultgenome -n vaultgenome -o none\n")
		require.Equal(t, 1, strings.Count(asked, "az vm deallocate "), "the next one goes as before")
		require.Contains(t, out, "Azure did not redeploy vaultgenome (see above): it is stopped and started instead\n")
	})
	t.Run("Azure has no room", func(t *testing.T) {
		t.Parallel()
		out, _, err := run(t, 0, refusal(t, 1))
		require.Error(t, err)
		require.Contains(t, out, "ERROR: vaultgenome did not move to another host (see above).")
	})
	t.Run("the guest stopped", func(t *testing.T) {
		t.Parallel()
		failed := says(t, "fail", "", "download of cosign")
		out, asked, err := run(t, 0, failed)
		require.Error(t, err)
		require.Zero(t, moves(t, asked))
		require.Contains(t, out, "ERROR: the guest stopped.")
		require.Contains(t, out, "download of cosign")

		out, _, err = run(t, 0, failed+done)
		require.NoError(t, err, "a later boot went on: %s", out)
	})
}
