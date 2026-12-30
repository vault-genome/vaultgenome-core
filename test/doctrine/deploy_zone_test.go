// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDeploy_OnAzureWhereTheVerifierTakesTheHost: Azure chooses the host of a
// machine, and many of its hosts have firmware that the verifier refuses. So a
// deployment to West Europe goes to the datacenter whose hosts it takes, under
// the number that the person's own subscription has for it, unless the person
// names a zone. Where Azure does not say the number the person is told so, and
// the choice is Azure's.
func TestDeploy_OnAzureWhereTheVerifierTakesTheHost(t *testing.T) {
	t.Parallel()
	root := locateModuleRoot(t)
	run := func(t *testing.T, says string, args ...string) (out, asked string, err error) {
		t.Helper()
		dir := t.TempDir()
		for _, of := range []string{"azure", "lib"} {
			require.NoError(t, os.CopyFS(filepath.Join(dir, "deploy", of), os.DirFS(filepath.Join(root, "deploy", of))))
		}
		bin := inPlace(t, dir, map[string]string{"az": `echo "az $*" >> "$ASKED"
case "$*" in "group show"*|"vm show"*) exit 3;; "account show"*) echo "a subscription";; version*) echo 2;;
  "account list-locations"*"[?name=='westeurope'].availabilityZoneMappings[] | [?physicalZone=='westeurope-az1'].logicalZone"*) [ -n "$SAYS" ] || exit 1; echo "$SAYS";;
  "deployment group create"*) echo "no room" >&2; exit 1;; esac
`})
		key := filepath.Join(dir, "key")
		require.NoError(t, os.WriteFile(key, nil, 0o600))
		require.NoError(t, os.WriteFile(key+".pub", []byte("ssh-ed25519 AAAA somebody\n"), 0o600))
		cmd := exec.Command("bash", append([]string{filepath.Join(dir, "deploy", "azure", "deploy.sh"), "--tag", "v0.0.1", "--ssh-key", key + ".pub", "--yes"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+dir,
			"ASKED="+filepath.Join(dir, "asked"), "ADDRESS=203.0.113.7", "FAILING=", "FAILS=0", "SAYS="+says)
		raw, err := cmd.CombinedOutput()
		said, _ := os.ReadFile(filepath.Join(dir, "asked"))
		return string(raw), string(said), err
	}

	for name, tt := range map[string]struct {
		says        string // the number that Azure gives, or nothing
		args        []string
		zone, where string
		asked, told bool
	}{
		"West Europe":                   {"2", nil, "2", "in zone 2 of westeurope,", true, false},
		"West Europe by its other name": {"3", []string{"--location", "West Europe"}, "3", "in zone 3 of West Europe,", true, false},
		"Azure gives no number":         {"", nil, "", "in westeurope,", true, true},
		"Azure answers something else":  {"none", nil, "", "in westeurope,", true, true},
		"another region":                {"2", []string{"--location", "northeurope"}, "", "in northeurope,", false, false},
		"a zone is named":               {"2", []string{"--zone", "1"}, "1", "in zone 1 of westeurope,", false, false},
		"no zone is wanted":             {"2", []string{"--zone", "none"}, "", "in westeurope,", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, asked, err := run(t, tt.says, tt.args...)
			require.Error(t, err, "Azure has no room")
			require.Contains(t, asked, " zone="+tt.zone+" vmSize=", out)
			require.Contains(t, out, " Confidential VM "+tt.where)
			require.Equal(t, tt.asked, strings.Contains(asked, "account list-locations"), asked)
			require.Equal(t, tt.told, strings.Contains(out, "note: Azure did not say which zone of "), out)
			require.Equal(t, tt.zone != "", strings.Contains(out, "where zone "+tt.zone+" has no room, --zone none leaves the choice to Azure"), out)
		})
	}

	out, asked, err := run(t, "2", "--zone", "7")
	require.Error(t, err)
	require.Equal(t, "ERROR: --zone is 1, 2 or 3, or none for Azure's choice\n", out)
	require.Empty(t, asked, "it stops before it asks anybody")
}

// TestDeploy_TheTemplateForAzureTakesAZone: the machine of the template stands
// in the zone that its parameter names, and where that is empty Azure chooses.
func TestDeploy_TheTemplateForAzureTakesAZone(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join(locateModuleRoot(t), "deploy", "azure", "azuredeploy.json"))
	require.NoError(t, err)
	var template struct {
		Parameters map[string]struct {
			Default any   `json:"defaultValue"`
			Allowed []any `json:"allowedValues"`
		}
		Resources []struct{ Type, Zones string }
	}
	require.NoError(t, json.Unmarshal(raw, &template))
	require.Equal(t, "", template.Parameters["zone"].Default)
	require.Equal(t, []any{"", "1", "2", "3"}, template.Parameters["zone"].Allowed)
	machines := 0
	for _, r := range template.Resources {
		if r.Type == "Microsoft.Compute/virtualMachines" {
			machines++
			require.Equal(t, "[if(empty(parameters('zone')), createArray(), createArray(parameters('zone')))]", r.Zones)
		}
	}
	require.Equal(t, 1, machines)
}
