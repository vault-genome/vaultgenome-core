// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package doctrine

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The token that GitHub gives a workflow's run is good for reading, and a job
// that has to write says so itself, for what it writes. Until 2026-12-26 the
// merge gate's own token could ask GitHub for an identity to sign with, in
// every job of it, and nothing there signed; and two of the rights to write
// on a pull request were a whole workflow's, or nobody's.

// writers is every right to write that a job has, and what it is for.
var writers = map[string]string{
	"bench.yml bench pull-requests":          "the comparison, as a comment on the pull request",
	"codeql.yml codeql security-events":      "its findings",
	"semgrep.yml semgrep security-events":    "its findings",
	"scorecard.yml analysis security-events": "its findings",
	"scorecard.yml analysis id-token":        "the published score is signed",
	"release.yml build-and-sign contents":    "the release and its files",
	"release.yml build-and-sign id-token":    "cosign signs under the workflow's identity",
	"release.yml pypi id-token":              "PyPI takes the package from this workflow alone",
	"release.yml slsa-provenance contents":   "the provenance goes to the release",
	"release.yml slsa-provenance id-token":   "the provenance is signed",
	"release.yml images contents":            "the images' digests go to the release",
	"release.yml images packages":            "the images",
	"release.yml images id-token":            "cosign signs the images",
	"release.yml slsa-images packages":       "the images' provenance",
	"release.yml slsa-images id-token":       "it is signed",
}

var (
	workflowKey  = regexp.MustCompile(`^( *)([A-Za-z][\w-]*):(?: +([^#]*?))? *(?:#.*)?$`)
	workflowLine = regexp.MustCompile(`^ *(#.*)?$`)
)

func Test_AWorkflowsTokenReadsAndAJobSaysWhatItWrites(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(locateModuleRoot(t), ".github", "workflows", "*.y*ml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	used := map[string]bool{}
	for _, file := range files {
		name := filepath.Base(file)
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		inJobs, job, rights, said := false, "", "", false
		for i, line := range strings.Split(string(raw), "\n") {
			if workflowLine.MatchString(line) {
				continue
			}
			m := workflowKey.FindStringSubmatch(line)
			depth := len(line) - len(strings.TrimLeft(line, " "))
			if rights != "" && depth <= len(rights)-1 {
				rights = "" // the list of rights has ended
			}
			switch {
			case m == nil:
			case rights != "":
				if m[3] == "read" || m[3] == "none" {
					break
				}
				at := name + " " + job + " " + m[2]
				if job == "" || m[3] != "write" {
					t.Errorf("%s:%d: every job of the workflow may %s %s: the job that needs it says so itself", name, i+1, m[3], m[2])
				} else if used[at] = true; writers[at] == "" {
					t.Errorf("%s:%d: the job %s may write %s, and nothing here says what for", name, i+1, job, m[2])
				}
			case m[2] == "permissions" && (depth == 0 || depth == 4 && inJobs):
				if depth == 0 {
					said = true
				}
				switch m[3] {
				case "":
					rights = strings.Repeat(" ", depth+1)
				case "read-all", "{}":
				default:
					t.Errorf("%s:%d: %s", name, i+1, strings.TrimSpace(line))
				}
			case depth == 0:
				inJobs, job = m[2] == "jobs", ""
			case depth == 2 && inJobs:
				job = m[2]
			}
		}
		if !said {
			t.Errorf("%s does not say what its token is good for", name)
		}
	}
	for at := range writers {
		if !used[at] {
			t.Errorf("%s is written by no job", at)
		}
	}
}
