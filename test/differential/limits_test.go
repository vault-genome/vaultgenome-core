//go:build differential

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package differential

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDifferential_TheTimesOfADeployment: how long a deployment takes at each
// cloud, and how long until its machine is back, is given on the page of limits
// as the least and the most of all runs on record. A host of Azure's that the
// verifier refuses on the way is no part of them: what each adds stands beside.
func TestDifferential_TheTimesOfADeployment(t *testing.T) {
	records := os.Getenv("VG_RECORDS")
	require.NotEmpty(t, records, "VG_RECORDS names a checkout of https://github.com/vault-genome/evidence")
	page, err := os.ReadFile("../../docs/operator/limits.md")
	require.NoError(t, err)

	number := func(of *regexp.Regexp, in, where string) int {
		t.Helper()
		found := of.FindStringSubmatch(in)
		require.NotNil(t, found, where)
		n, err := strconv.Atoi(found[1])
		require.NoError(t, err)
		return n
	}
	took, refused := regexp.MustCompile(`(?m)^deploy_seconds=(\d+)$`), regexp.MustCompile(`(?m)^hosts_refused_by_the_verifier=(\d+)$`)
	back := regexp.MustCompile(`^\S+ back after .* in (\d+) s\b`)
	moved := map[int][]int{} // the times of the deployments that left hosts, by how many
	span := func(of []int) string {
		if least, most := slices.Min(of), slices.Max(of); least != most {
			return fmt.Sprintf("%d to %d s", least, most)
		}
		return fmt.Sprintf("%d s", of[0])
	}
	spans := func(kit string, tdx bool) (deployed, returned []int) {
		t.Helper()
		runs, err := filepath.Glob(filepath.Join(records, "runs", kit, "*", "summary.txt"))
		require.NoError(t, err)
		var all [2][]int
		for _, summary := range runs {
			said, err := os.ReadFile(summary)
			require.NoError(t, err)
			if strings.Contains(string(said), "\nplatform=tdx\n") != tdx {
				continue
			}
			log, err := os.ReadFile(filepath.Join(filepath.Dir(summary), "runner.log"))
			require.NoError(t, err)
			// Before deploy.sh moved the machine, the kit deployed anew and took the time of the last deployment alone.
			seconds, left := number(took, string(said), summary), 0
			if strings.Contains(string(said), "\nhosts_refused_after_the_deployment=") {
				left = number(refused, string(said), summary)
			}
			if left == 0 {
				all[0] = append(all[0], seconds)
			} else {
				moved[left] = append(moved[left], seconds)
			}
			found, onTheWay := 0, false
			for _, line := range strings.Split(string(log), "\n") {
				switch {
				case strings.Contains(line, " the verifier refuses the host that Azure gave"):
					onTheWay = true
				case back.MatchString(line):
					if found++; !onTheWay {
						all[1] = append(all[1], number(back, line, summary))
					}
					onTheWay = false
				}
			}
			require.NotZero(t, found, summary)
		}
		require.NotEmpty(t, all[0], kit)
		return all[0], all[1]
	}
	google, googleBack := spans("gcp-deploy", false)
	azure, azureBack := spans("azure-deploy", false)
	amazon, amazonBack := spans("aws-deploy", false)
	tdx, tdxBack := spans("gcp-deploy", true)
	const row = "\n| %s | SEV-SNP: %s at Google Cloud, %s at Azure, %s at Amazon EC2%s. TDX: %s |"
	require.Contains(t, string(page), fmt.Sprintf(row, "From the deploy command to a model EXACT and a verified log", span(google), span(azure), span(amazon), "", span(tdx)))
	require.Contains(t, string(page), fmt.Sprintf(row, "That machine restarted, its power cut, or stopped and started, until both daemons serve again", span(googleBack), span(azureBack), span(amazonBack),
		", where a stop moves it to another host", span(tdxBack)))

	require.NotEmpty(t, moved)
	slices.Sort(azure)
	var with []string
	for _, left := range slices.Sorted(maps.Keys(moved)) {
		with = append(with, fmt.Sprintf("%s with %d", span(moved[left]), left))
		for _, seconds := range moved[left] {
			require.LessOrEqual(t, (seconds-azure[len(azure)/2])/left, 180, "%d s with %d, and three minutes for each on the page", seconds, left)
		}
	}
	require.Contains(t, string(page), "\n| The same at Azure where the verifier refused hosts on the way | "+strings.Join(with, ", ")+": up to three minutes for each |")
}
